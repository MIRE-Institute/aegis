//! Bounded local transaction pool.
//!
//! Admission runs `aegis_ledger::apply` against the next block height. A
//! nonce gap relative to the staged pool is rejected. Contiguous nonces can
//! queue up to the account quota. The same nonce cannot replace
//! a transaction that is already pooled. There is no replace-by-fee.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use aegis_codec::{Decoder, Encoder};
use aegis_crypto::commit;
use aegis_ledger::{apply, decode_transaction};
use aegis_primitives::{domain, HashPair, MAX_TX_BYTES};
use aegis_state::LedgerState;

pub const MAX_POOL_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_PENDING_PER_ACCOUNT: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    StorageUnavailable,
    Invalid,
    Duplicate,
    Full,
    Gap,
    Conflict,
}

#[derive(Debug, Default)]
pub struct Mempool {
    items: BTreeMap<HashPair, Vec<u8>>,
    by_account: BTreeMap<HashPair, usize>,
    bytes: usize,
    identities: BTreeMap<HashPair, aegis_chain::TransactionIdentity>,
    slots: BTreeMap<(HashPair, u64), HashPair>,
}

impl Mempool {
    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn byte_len(&self) -> usize {
        self.bytes
    }

    pub fn contains(&self, id: HashPair) -> bool {
        self.items.contains_key(&id)
    }

    pub fn get(&self, id: HashPair) -> Option<&[u8]> {
        self.items.get(&id).map(Vec::as_slice)
    }

    pub fn identity(&self, id: HashPair) -> Option<aegis_chain::TransactionIdentity> {
        self.identities.get(&id).copied()
    }
    pub fn pending_nonce(
        &self,
        subject: HashPair,
        nonce: u64,
    ) -> Option<aegis_chain::TransactionIdentity> {
        self.slots
            .get(&(subject, nonce))
            .and_then(|id| self.identity(*id))
    }

    /// Bounded rotating inventory, including entries missed on an earlier
    /// connection or rejected before the receiver caught up to our chain.
    pub(crate) fn inventory_after(&self, after: Option<HashPair>) -> Vec<HashPair> {
        use std::ops::Bound::{Excluded, Unbounded};
        let mut ids: Vec<_> = match after {
            Some(id) => self
                .items
                .range((Excluded(id), Unbounded))
                .take(8)
                .map(|(id, _)| *id)
                .collect(),
            None => self.items.keys().take(8).copied().collect(),
        };
        if ids.is_empty() && after.is_some() {
            ids.extend(self.items.keys().take(8).copied());
        }
        ids
    }

    pub fn admit(&mut self, state: &LedgerState, bytes: &[u8]) -> Result<HashPair, Reject> {
        let tx = decode_transaction(bytes).map_err(|_| Reject::Invalid)?;
        if tx.intent.network_id != state.network_id() {
            return Err(Reject::Invalid);
        }
        let id = commit(domain::WITNESS, bytes).map_err(|_| Reject::Invalid)?;
        if self.items.contains_key(&id) {
            return Err(Reject::Duplicate);
        }
        let pending = self
            .by_account
            .get(&tx.intent.subject)
            .copied()
            .unwrap_or(0);
        quota_allows(self.bytes, pending, bytes.len())?;
        let staged = self.staged(state)?;
        let expected = staged
            .account(tx.intent.subject)
            .map_err(|_| Reject::Invalid)?
            .nonce();
        if tx.intent.nonce > expected {
            return Err(Reject::Gap);
        }
        if tx.intent.nonce < expected {
            return Err(Reject::Conflict);
        }
        apply(&staged, bytes).map_err(|_| Reject::Invalid)?;
        let identity = aegis_chain::TransactionIdentity {
            transaction_id: id,
            intent_id: commit(domain::INTENT, &tx.intent_bytes).map_err(|_| Reject::Invalid)?,
            subject: tx.intent.subject,
            nonce: tx.intent.nonce,
        };
        self.bytes += bytes.len();
        *self.by_account.entry(tx.intent.subject).or_insert(0) += 1;
        self.items.insert(id, bytes.to_vec());
        self.identities.insert(id, identity);
        self.slots.insert((identity.subject, identity.nonce), id);
        Ok(id)
    }

    pub fn select(&self, state: &LedgerState) -> Vec<Vec<u8>> {
        let Ok(mut cursor) = next_state(state) else {
            return Vec::new();
        };
        let mut included = Vec::new();
        for tx in self.ordered() {
            if let Ok(outcome) = apply(&cursor, tx) {
                cursor = outcome.state;
                included.push(tx.clone());
            }
        }
        included
    }

    pub fn remove(&mut self, included: &[Vec<u8>]) {
        for tx in included {
            let Ok(id) = commit(domain::WITNESS, tx) else {
                continue;
            };
            self.take(id);
        }
    }

    pub fn revalidate(&mut self, state: &LedgerState) {
        let mut txs: Vec<Vec<u8>> = std::mem::take(&mut self.items).into_values().collect();
        self.by_account.clear();
        self.bytes = 0;
        self.identities.clear();
        self.slots.clear();
        txs.sort_by_key(|tx| tx_order(tx));
        for tx in txs {
            let _ = self.admit(state, &tx);
        }
    }

    pub fn reload(&mut self, home: &Path, state: &LedgerState) -> io::Result<()> {
        let path = home.join("pool.bin");
        if !path.exists() {
            return Ok(());
        }
        let meta = fs::metadata(&path)?;
        if meta.len() > MAX_POOL_BYTES as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "pool file exceeds 128 MiB",
            ));
        }
        let bytes = fs::read(path)?;
        let mut dec = Decoder::new(&bytes);
        let mut txs = Vec::new();
        while dec.remaining() > 0 {
            match dec.bytes(MAX_TX_BYTES) {
                Ok(tx) => txs.push(tx.to_vec()),
                Err(_) => break,
            }
        }
        for tx in txs {
            let _ = self.admit(state, &tx);
        }
        Ok(())
    }

    pub fn store(&self, home: &Path) -> io::Result<()> {
        let mut enc = Encoder::new();
        for tx in self.items.values() {
            enc.bytes(tx)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
        }
        fs::write(home.join("pool.bin"), enc.finish())
    }

    fn take(&mut self, id: HashPair) {
        let Some(tx) = self.items.remove(&id) else {
            return;
        };
        self.bytes = self.bytes.saturating_sub(tx.len());
        if let Some(identity) = self.identities.remove(&id) {
            self.slots.remove(&(identity.subject, identity.nonce));
        }
        if let Ok(decoded) = decode_transaction(&tx) {
            if let Some(count) = self.by_account.get_mut(&decoded.intent.subject) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.by_account.remove(&decoded.intent.subject);
                }
            }
        }
    }

    fn staged(&self, state: &LedgerState) -> Result<LedgerState, Reject> {
        let mut cursor = next_state(state)?;
        for tx in self.ordered() {
            if let Ok(outcome) = apply(&cursor, tx) {
                cursor = outcome.state;
            }
        }
        Ok(cursor)
    }

    fn ordered(&self) -> Vec<&Vec<u8>> {
        let mut txs: Vec<&Vec<u8>> = self.items.values().collect();
        txs.sort_by_key(|tx| tx_order(tx));
        txs
    }
}

fn next_state(state: &LedgerState) -> Result<LedgerState, Reject> {
    let mut next = state.clone();
    next.advance_for_block().map_err(|_| Reject::Invalid)?;
    Ok(next)
}

fn tx_order(bytes: &[u8]) -> (HashPair, u64) {
    match decode_transaction(bytes) {
        Ok(tx) => (tx.intent.subject, tx.intent.nonce),
        Err(_) => (HashPair::from_bytes([0xff; 96]), u64::MAX),
    }
}

/// Pure quota check used by admission and by tests that do not need a signature.
pub fn quota_allows(
    pooled_bytes: usize,
    account_pending: usize,
    incoming: usize,
) -> Result<(), Reject> {
    if incoming == 0 || incoming > MAX_TX_BYTES {
        return Err(Reject::Invalid);
    }
    if account_pending >= MAX_PENDING_PER_ACCOUNT {
        return Err(Reject::Full);
    }
    if pooled_bytes.saturating_add(incoming) > MAX_POOL_BYTES {
        return Err(Reject::Full);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_rotates_without_unbounded_advertisements() {
        let mut pool = Mempool::default();
        // Inventory indexing only; these dummy payloads never reach admission.
        for i in 0..20 {
            pool.items.insert(HashPair::from_bytes([i; 96]), Vec::new());
        }
        let first = pool.inventory_after(None);
        let second = pool.inventory_after(first.last().copied());
        let third = pool.inventory_after(second.last().copied());
        assert_eq!(first.len(), 8);
        assert_eq!(second.len(), 8);
        assert_eq!(third.len(), 4);
        let all: Vec<_> = first.iter().chain(&second).chain(&third).copied().collect();
        assert_eq!(all, pool.items.keys().copied().collect::<Vec<_>>());
        assert_eq!(pool.inventory_after(third.last().copied()), first);
        pool.items.clear();
        assert!(pool.inventory_after(third.last().copied()).is_empty());
    }

    #[test]
    fn quotas_stop_at_the_published_bounds() {
        assert_eq!(
            quota_allows(0, MAX_PENDING_PER_ACCOUNT, 32),
            Err(Reject::Full)
        );
        assert_eq!(quota_allows(MAX_POOL_BYTES - 1, 0, 2), Err(Reject::Full));
        assert_eq!(quota_allows(0, 0, MAX_TX_BYTES + 1), Err(Reject::Invalid));
        assert!(quota_allows(0, 31, 128).is_ok());
    }

    #[test]
    fn garbage_does_not_occupy_the_pool() {
        let mut pool = Mempool::default();
        let state = empty_state();
        for _ in 0..1000 {
            assert_eq!(pool.admit(&state, &[1, 2, 3, 4]), Err(Reject::Invalid));
        }
        assert_eq!(pool.len(), 0);
        assert_eq!(pool.byte_len(), 0);
    }

    fn empty_state() -> LedgerState {
        // A genesis-shaped state is built in the cluster test. This unit test
        // only needs `admit` to reject bytes that are not a transaction, which
        // happens before any account lookup. `network_id` is still required by
        // the type, so use a real empty-account constructor if one exists.
        // Fall through to a minimal devnet state from the ledger helpers in
        // the integration test when signatures are required. Here the decoder
        // rejects the payload first, but `admit` compares the network id only
        // after a successful decode. An empty LedgerState is enough if the
        // constructor is available. The call below uses the devnet helpers.
        devnet_state()
    }

    fn devnet_state() -> LedgerState {
        use aegis_ledger::{serialize_genesis, ConsensusParams, GenesisSpec};
        use aegis_policy::Policy;
        use aegis_primitives::{AlgorithmId, Amount, Role, DEVNET_NETWORK_ID};
        use aegis_state::{derive_account_id, Account, FeeSchedule, DEVNET_TIMELOCK};
        let spend = Policy::seal(
            Role::Spend,
            vec![
                (AlgorithmId::ML_DSA_65, vec![0x11; 1952]),
                (AlgorithmId::SLH_DSA_SHAKE_192S, vec![0x22; 48]),
            ],
        )
        .unwrap();
        let recovery = Policy::seal(
            Role::Recovery,
            vec![
                (AlgorithmId::ML_DSA_65, vec![0x33; 1952]),
                (AlgorithmId::SLH_DSA_SHAKE_192S, vec![0x44; 48]),
            ],
        )
        .unwrap();
        let spec = GenesisSpec {
            network_id: DEVNET_NETWORK_ID,
            timelock: DEVNET_TIMELOCK,
            fees: FeeSchedule::ZERO,
            allocation: Amount::new(1_000),
            salt: [9u8; 32],
            spend: spend.clone(),
            recovery: recovery.clone(),
            pops: Vec::new(),
            consensus: ConsensusParams::devnet(),
        };
        let (bytes, commitment) = serialize_genesis(&spec).unwrap();
        let treasury =
            derive_account_id(&DEVNET_NETWORK_ID, &[9u8; 32], &spend, &recovery).unwrap();
        let account = Account::genesis(treasury, Amount::new(1_000), spend, recovery).unwrap();
        let _ = bytes;
        LedgerState::from_accounts(
            DEVNET_NETWORK_ID,
            DEVNET_TIMELOCK,
            FeeSchedule::ZERO,
            treasury,
            commitment,
            vec![account],
        )
        .unwrap()
    }
}

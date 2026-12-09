//! Bounded local transaction pool.
//!
//! Admission runs `aegis_ledger::apply` against the next block height. A
//! nonce gap relative to the staged pool is rejected. Contiguous nonces can
//! queue up to the account quota. The same nonce cannot replace
//! a transaction that is already pooled. There is no replace-by-fee.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use aegis_crypto::commit;
use aegis_ledger::{apply, decode_transaction};
use aegis_primitives::{domain, HashPair, MAX_TX_BYTES};
use aegis_state::LedgerState;

// Shared real signer fixture; integration-only variants are unused here.
#[cfg(test)]
#[allow(dead_code)]
#[path = "../tests/support/retry_fixture.rs"]
mod signed;

pub const MAX_POOL_BYTES: usize = aegis_storage::MAX_PENDING_BYTES;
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

/// Single-writer pool. Reload an existing home before admitting new entries.
#[derive(Debug)]
pub struct Mempool {
    items: BTreeMap<HashPair, Vec<u8>>,
    by_account: BTreeMap<HashPair, usize>,
    bytes: usize,
    identities: BTreeMap<HashPair, aegis_chain::TransactionIdentity>,
    slots: BTreeMap<(HashPair, u64), HashPair>,
    storage_failed: bool,
    dirty: bool,
    replay: Option<ValidatedPrefix>,
}

/// Process-local result of ordinary ledger application. Exact state equality
/// binds reuse to every ledger field, including height and recovery state.
/// Only a strict append may reuse it; no cached signatures authorize a suffix.
#[derive(Debug)]
struct ValidatedPrefix {
    base: LedgerState,
    cursor: LedgerState,
    last: (HashPair, u64),
}

impl Default for Mempool {
    fn default() -> Self {
        Self {
            items: BTreeMap::new(),
            by_account: BTreeMap::new(),
            bytes: 0,
            identities: BTreeMap::new(),
            slots: BTreeMap::new(),
            storage_failed: false,
            dirty: true,
            replay: None,
        }
    }
}

impl Mempool {
    pub fn storage_ready(&self) -> bool {
        !self.storage_failed
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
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
        if !self.storage_ready() {
            return Err(Reject::StorageUnavailable);
        }
        let tx = decode_transaction(bytes).map_err(|_| Reject::Invalid)?;
        if tx.intent.network_id != state.network_id() {
            return Err(Reject::Invalid);
        }
        let id = commit(domain::WITNESS, bytes).map_err(|_| Reject::Invalid)?;
        if self.items.contains_key(&id) {
            return Err(Reject::Duplicate);
        }
        if self.items.len() >= aegis_storage::MAX_PENDING_TRANSACTIONS {
            return Err(Reject::Full);
        }
        let pending = self
            .by_account
            .get(&tx.intent.subject)
            .copied()
            .unwrap_or(0);
        quota_allows(self.bytes + 4 * self.items.len(), pending, bytes.len())?;
        let cursor = self.validate_candidate(state, bytes, tx.intent.subject, tx.intent.nonce)?;
        let identity = aegis_chain::TransactionIdentity {
            transaction_id: id,
            intent_id: commit(domain::INTENT, &tx.intent_bytes).map_err(|_| Reject::Invalid)?,
            subject: tx.intent.subject,
            nonce: tx.intent.nonce,
        };
        self.insert_verified(identity, bytes.to_vec());
        self.remember_prefix(state, cursor);
        Ok(id)
    }

    fn insert_verified(&mut self, identity: aegis_chain::TransactionIdentity, bytes: Vec<u8>) {
        self.replay = None;
        let id = identity.transaction_id;
        self.bytes += bytes.len();
        *self.by_account.entry(identity.subject).or_insert(0) += 1;
        self.items.insert(id, bytes);
        self.identities.insert(id, identity);
        self.slots.insert((identity.subject, identity.nonce), id);
        self.dirty = true;
    }

    fn remember_prefix(&mut self, state: &LedgerState, cursor: LedgerState) {
        self.replay = self
            .slots
            .last_key_value()
            .map(|(last, _)| ValidatedPrefix {
                base: state.clone(),
                cursor,
                last: *last,
            });
    }

    fn append_prefix(&self, state: &LedgerState, order: (HashPair, u64)) -> Option<&LedgerState> {
        self.replay
            .as_ref()
            .filter(|prefix| prefix.base == *state && order > prefix.last)
            .map(|prefix| &prefix.cursor)
    }

    // Input is sorted once. Every accepted prefix has already executed at this
    // checkpoint, so rebuilding need only apply the next candidate once.
    fn rebuild_sorted(state: &LedgerState, mut txs: Vec<Vec<u8>>) -> Self {
        let mut pool = Self::default();
        let Ok(mut cursor) = next_state(state) else {
            return pool;
        };
        txs.sort_by_key(|tx| tx_order(tx));
        for bytes in txs {
            if pool.len() >= aegis_storage::MAX_PENDING_TRANSACTIONS {
                break;
            }
            let Ok(identity) = aegis_chain::transaction_identity(&bytes) else {
                continue;
            };
            if pool.contains(identity.transaction_id) {
                continue;
            }
            let count = pool.by_account.get(&identity.subject).copied().unwrap_or(0);
            if quota_allows(pool.bytes + 4 * pool.len(), count, bytes.len()).is_err() {
                continue;
            }
            let Ok(outcome) = apply(&cursor, &bytes) else {
                continue;
            };
            cursor = outcome.state;
            pool.insert_verified(identity, bytes);
        }
        pool.remember_prefix(state, cursor);
        pool
    }

    pub fn admit_durable(
        &mut self,
        home: &Path,
        state: &LedgerState,
        bytes: &[u8],
    ) -> Result<HashPair, Reject> {
        self.admit_with(home, state, bytes, |pool, home| pool.store(home))
    }

    fn admit_with(
        &mut self,
        home: &Path,
        state: &LedgerState,
        bytes: &[u8],
        save: impl FnOnce(&mut Self, &Path) -> io::Result<()>,
    ) -> Result<HashPair, Reject> {
        let id = self.admit(state, bytes)?;
        if let Err(err) = save(self, home) {
            tracing::error!(%err,"pending admission persistence uncertain; restart required");
            self.take(id);
            self.storage_failed = true;
            return Err(Reject::StorageUnavailable);
        }
        Ok(id)
    }

    pub fn select(&self, state: &LedgerState) -> Vec<Vec<u8>> {
        self.select_with_budget(state, aegis_chain::block_transaction_budget())
    }

    fn select_with_budget(&self, state: &LedgerState, mut remaining: usize) -> Vec<Vec<u8>> {
        let Ok(mut cursor) = next_state(state) else {
            return Vec::new();
        };
        let mut included = Vec::new();
        for tx in self.ordered() {
            let bytes = tx.len().saturating_add(4);
            if bytes > remaining {
                continue;
            }
            if let Ok(outcome) = apply(&cursor, tx) {
                cursor = outcome.state;
                included.push(tx.clone());
                remaining -= bytes;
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
        if !self.storage_ready() {
            return;
        }
        let before: Vec<_> = self.items.keys().copied().collect();
        let was_dirty = self.dirty;
        let txs = std::mem::take(&mut self.items).into_values().collect();
        *self = Self::rebuild_sorted(state, txs);
        self.dirty = was_dirty || !before.iter().eq(self.items.keys());
    }

    pub fn reload(&mut self, home: &Path, state: &LedgerState) -> io::Result<()> {
        if !self.storage_ready() {
            return Err(io::Error::other(
                "pending storage unavailable; restart required",
            ));
        }
        let txs = match aegis_storage::load_pending(home) {
            Ok(txs) => txs,
            Err(err) => {
                self.storage_failed = true;
                self.replay = None;
                return Err(io::Error::other(err));
            }
        };
        *self = Self::rebuild_sorted(state, txs);
        Ok(())
    }

    pub fn store(&mut self, home: &Path) -> io::Result<()> {
        if !self.storage_ready() {
            return Err(io::Error::other(
                "pending storage unavailable; restart required",
            ));
        }
        if !self.dirty {
            return Ok(());
        }
        if let Err(err) =
            aegis_storage::save_pending(home, self.ordered().into_iter().map(Vec::as_slice))
        {
            self.storage_failed = true;
            self.replay = None;
            return Err(io::Error::other(format!(
                "pending commit uncertain; restart required: {err}"
            )));
        }
        self.dirty = false;
        Ok(())
    }

    fn take(&mut self, id: HashPair) {
        let Some(tx) = self.items.remove(&id) else {
            return;
        };
        self.replay = None;
        self.dirty = true;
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

    fn validate_candidate(
        &self,
        state: &LedgerState,
        bytes: &[u8],
        subject: HashPair,
        nonce: u64,
    ) -> Result<LedgerState, Reject> {
        let prefix = self.append_prefix(state, (subject, nonce));
        let mut cursor = match prefix {
            Some(cursor) => cursor.clone(),
            None => next_state(state)?,
        };
        let mut ordered: Vec<_> = if prefix.is_some() {
            Vec::new()
        } else {
            self.items
                .values()
                .map(|tx| (tx.as_slice(), false))
                .collect()
        };
        ordered.push((bytes, true));
        ordered.sort_by_key(|(tx, _)| tx_order(tx));
        for (tx, candidate) in ordered {
            if candidate {
                let expected = cursor
                    .account(subject)
                    .map_err(|_| Reject::Invalid)?
                    .nonce();
                if nonce > expected {
                    return Err(Reject::Gap);
                }
                if nonce < expected {
                    return Err(Reject::Conflict);
                }
            }
            // Acknowledged queues must replay in the same order used by reload
            // and mining. Do not silently skip an existing pending dependency.
            cursor = apply(&cursor, tx).map_err(|_| Reject::Invalid)?.state;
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
    if pooled_bytes.saturating_add(incoming).saturating_add(4) > MAX_POOL_BYTES {
        return Err(Reject::Full);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appended_candidates_match_full_replay_and_verify_new_witnesses() {
        let f = signed::fixture_with_variants();
        let mut cached = Mempool::default();
        let mut reference = Mempool::default();
        let mut invalid = Vec::new();
        for algorithm in [
            aegis_primitives::AlgorithmId::ML_DSA_65,
            aegis_primitives::AlgorithmId::SLH_DSA_SHAKE_192S,
        ] {
            let mut tx = decode_transaction(&f.transactions[1]).unwrap();
            let witness = tx
                .witnesses
                .iter_mut()
                .find(|w| w.algorithm == algorithm)
                .unwrap();
            witness.signature[0] ^= 1;
            invalid.push(aegis_ledger::seal(&tx.intent, tx.witnesses).unwrap());
        }
        let candidates = [
            f.transactions[0].clone(),
            invalid[0].clone(),
            invalid[1].clone(),
            f.transactions[1].clone(),
            f.transactions[1].clone(),
            f.variants[0].clone(),
            vec![1, 2, 3],
        ];
        for (index, tx) in candidates.iter().enumerate() {
            if (1..=3).contains(&index) {
                assert!(cached.append_prefix(&f.state, (f.sender, 1)).is_some());
            }
            // Run the original complete replay for every reference admission.
            reference.replay = None;
            let expected = reference.admit(&f.state, tx);
            let actual = cached.admit(&f.state, tx);
            assert_eq!(actual, expected);
            if index == 1 || index == 2 {
                assert_eq!(actual, Err(Reject::Invalid));
                assert_eq!(cached.len(), 1);
            }
            assert_eq!(cached.items, reference.items);
            assert_eq!(cached.identities, reference.identities);
            assert_eq!(cached.slots, reference.slots);
            assert_eq!(cached.by_account, reference.by_account);
            assert_eq!(cached.bytes, reference.bytes);
            assert_eq!(cached.dirty, reference.dirty);
        }
        let rebuilt = Mempool::rebuild_sorted(&f.state, cached.items.values().cloned().collect());
        assert_eq!(
            cached.replay.as_ref().unwrap().cursor,
            rebuilt.replay.unwrap().cursor
        );
        cached.remove(&[f.transactions[0].clone()]);
        assert!(cached.replay.is_none());
        assert!(cached.append_prefix(&f.state, (f.sender, 2)).is_none());
    }

    #[test]
    fn prefix_reuse_requires_the_entire_base_state_and_strict_append_order() {
        let f = signed::fixture_with_dependency();
        let mut pool = Mempool::default();
        pool.admit(&f.state, &f.transactions[0]).unwrap();
        assert!(pool
            .append_prefix(&f.state.clone(), (f.sender, 1))
            .is_some());
        assert!(pool.append_prefix(&f.state, (f.sender, 0)).is_none());
        assert!(pool.append_prefix(&f.state, (f.recipient, 0)).is_none());
        let before = pool.items.clone();
        // This transaction is valid after funding, but sorts before its funder.
        // An incorrect use of the cached final cursor would acknowledge it.
        assert_eq!(
            pool.admit(&f.state, f.dependency.as_ref().unwrap()),
            Err(Reject::Invalid)
        );
        assert_eq!(pool.items, before);
        let mut changed = f.state.clone();
        changed
            .effect_transfer(f.sender, f.recipient, aegis_primitives::Amount::new(999), 0)
            .unwrap();
        assert_eq!(changed.height(), f.state.height());
        assert!(pool.append_prefix(&changed, (f.sender, 1)).is_none());
        assert_eq!(
            pool.admit(&changed, &f.transactions[1]),
            Err(Reject::Invalid)
        );
        assert_eq!(pool.items, before);
        let mut later = f.state.clone();
        later.advance_for_block().unwrap();
        assert!(pool.append_prefix(&later, (f.sender, 1)).is_none());
        pool.revalidate(&later);
        assert!(pool.append_prefix(&f.state, (f.sender, 1)).is_none());
        assert!(pool.append_prefix(&later, (f.sender, 1)).is_some());
    }

    #[test]
    fn uncertain_pending_admission_rolls_back_memory_and_reopens_selected_snapshot() {
        let f = signed::fixture();
        for published in [false, true] {
            let home = std::env::temp_dir().join(format!(
                "aegis-pool-unit-{}-{published}",
                std::process::id()
            ));
            std::fs::create_dir_all(&home).unwrap();
            let mut pool = Mempool::default();
            let first = pool
                .admit_durable(&home, &f.state, &f.transactions[0])
                .unwrap();
            let second = aegis_chain::transaction_identity(&f.transactions[1])
                .unwrap()
                .transaction_id;
            let before = pool.byte_len();
            assert_eq!(
                pool.admit_with(&home, &f.state, &f.transactions[1], |pool, home| {
                    if published {
                        pool.store(home)?;
                    }
                    Err(io::Error::other("lost pending acknowledgement"))
                }),
                Err(Reject::StorageUnavailable)
            );
            assert!(!pool.storage_ready());
            assert!(pool.replay.is_none());
            assert_eq!(pool.len(), 1);
            assert_eq!(pool.byte_len(), before);
            assert!(pool.contains(first) && !pool.contains(second));
            assert!(pool.identity(second).is_none() && pool.pending_nonce(f.sender, 1).is_none());
            assert_eq!(
                pool.admit_durable(&home, &f.state, &f.transactions[1]),
                Err(Reject::StorageUnavailable)
            );
            assert!(pool.store(&home).is_err());
            assert!(pool.reload(&home, &f.state).is_err());
            let mut reopened = Mempool::default();
            reopened.reload(&home, &f.state).unwrap();
            assert!(reopened.contains(first));
            assert_eq!(reopened.contains(second), published);
            assert_eq!(reopened.pending_nonce(f.sender, 1).is_some(), published);
            if !published {
                reopened
                    .admit_durable(&home, &f.state, &f.transactions[1])
                    .unwrap();
            }
            assert_eq!(reopened.len(), 2);
            assert!(reopened.append_prefix(&f.state, (f.sender, 2)).is_some());
            let mut legacy = aegis_codec::Encoder::new();
            for tx in f.transactions.iter().rev() {
                legacy.bytes(tx).unwrap();
            }
            std::fs::write(home.join("pool.bin"), legacy.finish()).unwrap();
            let mut migrated = Mempool::default();
            migrated.reload(&home, &f.state).unwrap();
            assert_eq!(migrated.len(), 2);
            assert!(
                migrated.pending_nonce(f.sender, 0).is_some()
                    && migrated.pending_nonce(f.sender, 1).is_some()
            );
            migrated.store(&home).unwrap();
            let mut corrupt = std::fs::read(home.join("pool.bin")).unwrap();
            *corrupt.last_mut().unwrap() ^= 1;
            std::fs::write(home.join("pool.bin"), &corrupt).unwrap();
            assert!(reopened.reload(&home, &f.state).is_err());
            assert!(!reopened.storage_ready());
            assert!(reopened.replay.is_none());
            assert_eq!(reopened.len(), 2);
            assert!(reopened.store(&home).is_err());
            assert_eq!(std::fs::read(home.join("pool.bin")).unwrap(), corrupt);
            std::fs::remove_dir_all(home).unwrap();
        }
    }

    #[test]
    fn block_selection_keeps_overflowing_nonce_suffix_for_the_next_block() {
        let f = signed::fixture();
        let mut pool = Mempool::default();
        for tx in &f.transactions {
            pool.admit(&f.state, tx).unwrap();
        }
        let first_bytes = f.transactions[0].len() + 4;
        assert!(pool
            .select_with_budget(&f.state, first_bytes - 1)
            .is_empty());
        let first = pool.select_with_budget(&f.state, first_bytes);
        assert_eq!(first, vec![f.transactions[0].clone()]);
        assert_eq!(pool.len(), 2);
        let mut chain = aegis_chain::Chain::in_memory(&f.genesis, f.state.clone()).unwrap();
        let block = chain.mine(first.clone(), f.sender).unwrap();
        assert_eq!(
            chain.block_bytes(block.id).unwrap().len(),
            aegis_primitives::MAX_BLOCK_BYTES - aegis_chain::block_transaction_budget()
                + first_bytes
        );
        pool.remove(&first);
        pool.revalidate(chain.state());
        assert_eq!(pool.len(), 1);
        let second = pool.select(chain.state());
        assert_eq!(second, vec![f.transactions[1].clone()]);
        chain.mine(second.clone(), f.sender).unwrap();
        pool.remove(&second);
        assert!(pool.is_empty());
        assert_eq!(chain.state().account(f.sender).unwrap().nonce(), 2);
    }

    #[test]
    fn sorted_batch_rebuild_matches_full_replay_with_bad_witnesses_and_conflicts() {
        let f = signed::fixture_with_variants();
        let mut bad = f.transactions[0].clone();
        *bad.last_mut().unwrap() ^= 1;
        let mixed = vec![
            bad,
            f.transactions[1].clone(),
            vec![1, 2, 3],
            f.transactions[0].clone(),
            f.transactions[0].clone(),
            f.variants[0].clone(),
            f.variants[1].clone(),
        ];
        let reference = |state: &LedgerState| {
            let mut sorted = mixed.clone();
            sorted.sort_by_key(|tx| tx_order(tx));
            let mut pool = Mempool::default();
            for tx in sorted {
                let _ = pool.admit(state, &tx);
            }
            pool
        };
        let expected = reference(&f.state);
        let mut batch = Mempool::rebuild_sorted(&f.state, mixed.clone());
        assert_eq!(batch.items, expected.items);
        assert_eq!(batch.by_account, expected.by_account);
        assert_eq!(batch.identities, expected.identities);
        assert_eq!(batch.slots, expected.slots);
        assert_eq!(batch.byte_len(), expected.byte_len());
        assert_eq!(batch.len(), 2);
        let mut chain = aegis_chain::Chain::in_memory(&f.genesis, f.state.clone()).unwrap();
        chain
            .mine(vec![f.transactions[0].clone()], f.sender)
            .unwrap();
        batch.revalidate(chain.state());
        let expected = reference(chain.state());
        assert_eq!(batch.items, expected.items);
        assert_eq!(batch.len(), 1);
        assert!(batch.contains(
            aegis_chain::transaction_identity(&f.transactions[1])
                .unwrap()
                .transaction_id
        ));
    }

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

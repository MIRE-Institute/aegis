//! Block acceptance, proof of work, and fork choice.
//!
//! The canonical chain is the valid chain with the greatest cumulative work.
//! Equal work selects the smaller block id. A reorg swaps in the other chain's
//! stored post-state. It does not apply a partial block. Devnet targets are an
//! explicit genesis parameter. The easiest target makes a nonce search short,
//! which is not hashpower security and not finality.

#![forbid(unsafe_code)]

mod block;
mod pow;
mod receipts;
use receipts::ReceiptIndex;
pub use receipts::{
    transaction_identity, TransactionIdentity, TransactionInclusion, TransactionReceipt,
    MAX_RECEIPT_OBSERVATIONS,
};

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::Path;

use aegis_crypto::commit;
use aegis_ledger::{apply, link, ConsensusParams, GenesisView, LedgerError};
use aegis_primitives::{hex_encode, HashPair, MAX_BLOCK_BYTES};
use aegis_state::{LedgerState, StateError};
use aegis_storage::{Store, StoreError, Tip};

pub use block::HEADER_LEN;

/// Space for length-prefixed user transactions after the exact fixed header,
/// coinbase frame and transaction-count encoding for the current block format.
pub fn block_transaction_budget() -> usize {
    MAX_BLOCK_BYTES
        - HEADER_LEN
        - 4
        - block::coinbase_bytes(0, &HashPair::from_bytes([0; 96]), 0, 0).len()
        - 4
}
use block::{
    coinbase_bytes, coinbase_id, decode_body, encode_body, witness_root, Header, HEADER_VERSION,
};
pub use pow::Work;
use pow::{asert_target, block_work, meets_target, proof_hash, Target};

const NONCE_ATTEMPTS: u64 = 100_000;
const FUTURE_SKEW_SECONDS: u64 = 2 * 60 * 60;

#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    #[error("ledger: {0}")]
    Ledger(#[from] LedgerError),
    #[error("state: {0}")]
    State(#[from] StateError),
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error(
        "block {id} persistence outcome is uncertain; reopen the chain before retrying: {cause}"
    )]
    PersistenceUncertain {
        id: HashPair,
        cause: Box<ChainError>,
    },
    #[error("storage is unavailable after an uncertain write; reopen the chain before retrying")]
    StorageUnavailable,
    #[error("codec: {0}")]
    Codec(#[from] aegis_codec::CodecError),
    #[error("block fails consensus checks: {0}")]
    Consensus(&'static str),
    #[error("block timestamp is only too far ahead for local admission")]
    Future,
    #[error("no nonce met the target")]
    NonceSearch,
    #[error("crypto: {0}")]
    Crypto(#[from] aegis_crypto::CryptoError),
}

impl ChainError {
    pub fn is_storage_failure(&self) -> bool {
        matches!(
            self,
            Self::Store(_) | Self::PersistenceUncertain { .. } | Self::StorageUnavailable
        )
    }
}

pub struct Chain {
    store: Option<Store>,
    view: GenesisView,
    genesis_id: HashPair,
    genesis_state: LedgerState,
    state: LedgerState,
    work: Work,
    ids: Vec<HashPair>,
    records: BTreeMap<HashPair, Record>,
    storage_ready: bool,
    state_root: HashPair,
    receipts: ReceiptIndex,
}

struct Record {
    bytes: Vec<u8>,
    header: Header,
    post_state: LedgerState,
    cumulative: Work,
    dirty: bool,
    transactions: Vec<TransactionIdentity>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub id: HashPair,
    pub height: u64,
    pub reorg_depth: u64,
    pub became_canonical: bool,
}

/// Height, previous block id, and timestamp from a stored block encoding.
pub fn header_view(bytes: &[u8]) -> Option<(u64, HashPair, u64)> {
    let header = Header::parse(bytes)?;
    Some((header.height, header.previous, header.timestamp))
}

impl Chain {
    pub fn initialize(
        home: &Path,
        genesis: &[u8],
        state: &LedgerState,
    ) -> Result<Self, ChainError> {
        let store = Store::create(home, genesis, state)?;
        let chain = Self::from_loaded(Some(store), genesis, state.clone(), Tip::genesis())?;
        chain.write_blob(
            "snapshots",
            &hex_encode(chain.genesis_id.as_bytes()),
            &state.encode()?,
        )?;
        Ok(chain)
    }

    pub fn open(home: &Path) -> Result<Self, ChainError> {
        let (store, genesis, state, tip) = Store::open(home)?;
        let mut chain = Self::from_loaded(Some(store), &genesis, state, tip)?;
        chain.load_blocks()?;
        chain.check_tip()?;
        chain.rebuild_receipts()?;
        Ok(chain)
    }

    pub fn in_memory(genesis: &[u8], state: LedgerState) -> Result<Self, ChainError> {
        Self::from_loaded(None, genesis, state, Tip::genesis())
    }

    fn from_loaded(
        store: Option<Store>,
        genesis: &[u8],
        state: LedgerState,
        tip: Tip,
    ) -> Result<Self, ChainError> {
        let view = link(genesis, &state)?;
        view.consensus.check().map_err(ChainError::Consensus)?;
        if tip.ids.len() as u64 != state.height() {
            return Err(ChainError::Consensus("tip height does not match state"));
        }
        let state_root = state.commitment()?;
        Ok(Self {
            store,
            genesis_id: view.commitment,
            view,
            genesis_state: state.clone(),
            state,
            work: Work::from_bytes(tip.work),
            ids: tip.ids,
            records: BTreeMap::new(),
            storage_ready: true,
            state_root,
            receipts: ReceiptIndex::default(),
        })
    }

    pub fn state(&self) -> &LedgerState {
        &self.state
    }

    /// False after a failed persistence attempt. Cached views then describe the
    /// last acknowledged checkpoint, not the possibly newer state on disk.
    /// Construct a new chain with `open` to validate the selected disk checkpoint.
    pub fn storage_ready(&self) -> bool {
        self.storage_ready
    }

    pub fn state_root(&self) -> HashPair {
        self.state_root
    }

    pub fn transaction_receipt(&self, id: HashPair) -> Result<TransactionReceipt, ChainError> {
        self.require_storage()?;
        Ok(self.receipts.receipt(id, &self.records))
    }

    pub fn canonical_nonce(
        &self,
        subject: HashPair,
        nonce: u64,
    ) -> Result<Option<TransactionInclusion>, ChainError> {
        self.require_storage()?;
        Ok(self.receipts.slot(subject, nonce))
    }

    fn rebuild_receipts(&mut self) -> Result<(), ChainError> {
        let mut index = ReceiptIndex::default();
        for (id, record) in &self.records {
            index.record(*id, record);
        }
        let selection = index.plan(&self.records, &[], &self.ids, 0)?;
        index.select(selection);
        self.receipts = index;
        Ok(())
    }

    fn require_storage(&self) -> Result<(), ChainError> {
        if self.storage_ready {
            Ok(())
        } else {
            Err(ChainError::StorageUnavailable)
        }
    }

    pub fn view(&self) -> &GenesisView {
        &self.view
    }

    pub fn height(&self) -> u64 {
        self.state.height()
    }

    pub fn tip_id(&self) -> HashPair {
        self.ids.last().copied().unwrap_or(self.genesis_id)
    }

    pub fn cumulative_work(&self) -> Work {
        self.work
    }

    pub fn mine(
        &mut self,
        transactions: Vec<Vec<u8>>,
        recipient: HashPair,
    ) -> Result<Outcome, ChainError> {
        let parent = self.tip_id();
        let timestamp = self.scheduled_time(parent)?;
        self.mine_on(parent, timestamp, recipient, transactions, 0)
    }

    /// Timestamp `mine` would use for a child of `parent`.
    pub fn scheduled_time(&self, parent: HashPair) -> Result<u64, ChainError> {
        Ok(self
            .parent_time(parent)?
            .saturating_add(self.view.consensus.ideal_block_seconds)
            .max(self.median_time(parent)?.saturating_add(1)))
    }

    pub fn canonical_ids(&self) -> &[HashPair] {
        &self.ids
    }

    pub fn tip_time(&self) -> u64 {
        self.ids
            .last()
            .map(|id| self.records[id].header.timestamp)
            .unwrap_or(self.view.consensus.genesis_time)
    }

    /// User transactions in a stored block. The coinbase is not included.
    pub fn user_transactions(&self, id: HashPair) -> Option<Vec<Vec<u8>>> {
        let record = self.records.get(&id)?;
        let body = record.bytes.get(HEADER_LEN..)?;
        let (_, transactions) = decode_body(body).ok()?;
        Some(transactions)
    }

    pub fn mine_on(
        &mut self,
        parent: HashPair,
        timestamp: u64,
        recipient: HashPair,
        transactions: Vec<Vec<u8>>,
        nonce_start: u64,
    ) -> Result<Outcome, ChainError> {
        self.require_storage()?;
        let bytes = self.assemble(parent, timestamp, recipient, &transactions, nonce_start)?;
        self.ingest(bytes, None)
    }

    pub fn work_bytes(&self) -> [u8; 64] {
        self.work.to_bytes()
    }

    pub fn displayed_target(&self) -> [u8; 48] {
        match self.ids.last() {
            Some(id) => self.records[id].header.target.0,
            None => self.view.consensus.genesis_target,
        }
    }

    pub fn genesis_id(&self) -> HashPair {
        self.genesis_id
    }

    /// Whether adopting `tip` at `work` would replace the canonical tip.
    pub fn prefers(&self, work: Work, tip: HashPair) -> bool {
        match work.cmp(&self.work) {
            Ordering::Greater => true,
            Ordering::Equal => tip < self.tip_id(),
            Ordering::Less => false,
        }
    }

    pub fn block_bytes(&self, id: HashPair) -> Option<Vec<u8>> {
        self.records.get(&id).map(|record| record.bytes.clone())
    }

    pub fn has_block(&self, id: HashPair) -> bool {
        self.records.contains_key(&id)
    }

    /// A body left by an unacknowledged tip write can be known without being
    /// canonical. A better candidate must be fetched/ingested again and checked.
    pub fn needs_revalidation(&self, id: HashPair) -> bool {
        self.storage_ready
            && self
                .records
                .get(&id)
                .is_some_and(|r| self.prefers(r.cumulative, id))
    }

    /// Canonical headers beginning at `height`. Height 0 is the genesis state and has no header.
    pub fn headers_from(&self, height: u64, limit: usize) -> Vec<Vec<u8>> {
        if height == 0 || limit == 0 {
            return Vec::new();
        }
        let start = (height - 1) as usize;
        if start >= self.ids.len() {
            return Vec::new();
        }
        self.ids[start..]
            .iter()
            .take(limit)
            .filter_map(|id| self.records.get(id).map(|record| record.header.bytes()))
            .collect()
    }

    pub fn genesis_snapshot(&self) -> Result<Vec<u8>, ChainError> {
        let Some(store) = &self.store else {
            return Err(ChainError::Consensus("in-memory chain has no snapshot"));
        };
        let name = hex_encode(self.genesis_id.as_bytes());
        store
            .read_blob("snapshots", &name)?
            .ok_or(ChainError::Consensus("genesis snapshot is missing"))
    }

    pub fn ingest(&mut self, bytes: Vec<u8>, now: Option<u64>) -> Result<Outcome, ChainError> {
        self.ingest_with(bytes, now, |chain| chain.save())
    }

    // Private persistence seam: production always calls the real save sequence.
    fn ingest_with(
        &mut self,
        bytes: Vec<u8>,
        now: Option<u64>,
        save: impl FnOnce(&mut Self) -> Result<(), ChainError>,
    ) -> Result<Outcome, ChainError> {
        self.require_storage()?;
        if bytes.len() > MAX_BLOCK_BYTES {
            return Err(ChainError::Consensus("block exceeds 4 MiB"));
        }
        let header = Header::parse(&bytes).ok_or(ChainError::Consensus("truncated header"))?;
        if header.version != HEADER_VERSION || header.reserved != 0 {
            return Err(ChainError::Consensus("unsupported header"));
        }
        if header.network_id != self.view.network_id {
            return Err(ChainError::Consensus("network mismatch"));
        }
        let id = header.id();
        if header.bytes().as_slice() != &bytes[..HEADER_LEN] {
            return Err(ChainError::Consensus("header bytes are not canonical"));
        }
        if id == self.genesis_id
            || self
                .records
                .get(&id)
                .is_some_and(|record| !self.prefers(record.cumulative, id))
        {
            return Err(ChainError::Consensus("duplicate block"));
        }
        // A complete block/snapshot can survive a failed tip commit. Explicit
        // re-ingestion revalidates a better candidate; merely opening the disk
        // never adopts it. Known canonical/lighter records remain cheap duplicates.
        if let Some(now) = now {
            if header.timestamp > now.saturating_add(FUTURE_SKEW_SECONDS) {
                return Err(ChainError::Future);
            }
        }
        let parent_height = self.parent_height(header.previous)?;
        let parent_time = self.parent_time(header.previous)?;
        if header.height != parent_height + 1 {
            return Err(ChainError::Consensus("height does not follow the parent"));
        }
        if header.timestamp <= self.median_time(header.previous)? {
            return Err(ChainError::Consensus("timestamp is not after median time"));
        }
        let expected_target = self.required_target(parent_time, parent_height)?;
        if header.target != expected_target {
            return Err(ChainError::Consensus("target is not the asert target"));
        }
        let pow = proof_hash(&header.bytes());
        if !meets_target(&pow, &header.target) {
            return Err(ChainError::Consensus(
                "proof of work does not meet the target",
            ));
        }
        let parent_state = self.parent_state(header.previous)?.clone();
        let (post_state, tx_root, state_root) = execute(
            &parent_state,
            &self.view.consensus,
            &bytes[HEADER_LEN..],
            &header,
        )?;
        if tx_root != header.tx_root || state_root != header.state_root {
            return Err(ChainError::Consensus("commitment mismatch"));
        }
        let transactions = receipts::block_transactions(&bytes[HEADER_LEN..], header.tx_root)?;
        let block_work =
            block_work(&header.target).ok_or(ChainError::Consensus("invalid target"))?;
        let cumulative = self
            .parent_work(header.previous)?
            .checked_add(block_work)
            .ok_or(ChainError::Consensus("cumulative work overflow"))?;
        let old_ids = self.ids.clone();
        let old_state = self.state.clone();
        let old_work = self.work;
        let old_root = self.state_root;
        let displaced = self.records.insert(
            id,
            Record {
                bytes,
                header,
                post_state: post_state.clone(),
                cumulative,
                dirty: true,
                transactions,
            },
        );
        let better = cumulative > self.work || (cumulative == self.work && id < self.tip_id());
        let mut depth = 0;
        let mut selection = None;
        if better {
            let new_ids = match self.walk(id) {
                Ok(ids) => ids,
                Err(err) => {
                    if let Some(record) = displaced {
                        self.records.insert(id, record);
                    } else {
                        self.records.remove(&id);
                    }
                    return Err(err);
                }
            };
            depth = orphan_depth(&old_ids, &new_ids);
            selection = match self.receipts.plan(
                &self.records,
                &old_ids,
                &new_ids,
                old_ids.len() - depth as usize,
            ) {
                Ok(plan) => Some(plan),
                Err(err) => {
                    if let Some(record) = displaced {
                        self.records.insert(id, record);
                    } else {
                        self.records.remove(&id);
                    }
                    return Err(err);
                }
            };
            self.ids = new_ids;
            self.work = cumulative;
            self.state = post_state;
            self.state_root = state_root;
        }
        if let Err(cause) = save(self) {
            self.ids = old_ids;
            self.state = old_state;
            self.work = old_work;
            self.state_root = old_root;
            if let Some(record) = displaced {
                self.records.insert(id, record);
            } else {
                self.records.remove(&id);
            }
            self.storage_ready = false;
            return Err(ChainError::PersistenceUncertain {
                id,
                cause: Box::new(cause),
            });
        }
        self.receipts.record(id, &self.records[&id]);
        if let Some(plan) = selection {
            self.receipts.select(plan);
        }
        Ok(Outcome {
            id,
            height: self.records[&id].header.height,
            reorg_depth: depth,
            became_canonical: better,
        })
    }

    fn assemble(
        &self,
        parent: HashPair,
        timestamp: u64,
        recipient: HashPair,
        transactions: &[Vec<u8>],
        nonce_start: u64,
    ) -> Result<Vec<u8>, ChainError> {
        let parent_state = self.parent_state(parent)?.clone();
        let parent_height = self.parent_height(parent)?;
        let parent_time = self.parent_time(parent)?;
        let target = self.required_target(parent_time, parent_height)?;
        let (_post, tx_root, state_root, fees) = execute_txs(
            &parent_state,
            &self.view.consensus,
            parent_height + 1,
            &recipient,
            transactions,
        )?;
        let coinbase = coinbase_bytes(
            parent_height + 1,
            &recipient,
            self.view.consensus.subsidy,
            fees,
        );
        let body = encode_body(&coinbase, transactions)?;
        for offset in 0..NONCE_ATTEMPTS {
            let header = Header {
                version: HEADER_VERSION,
                network_id: self.view.network_id,
                height: parent_height + 1,
                previous: parent,
                tx_root,
                state_root,
                timestamp,
                target,
                nonce: nonce_start.saturating_add(offset),
                reserved: 0,
            };
            if meets_target(&proof_hash(&header.bytes()), &target) {
                let mut bytes = header.bytes();
                bytes.extend_from_slice(&body);
                return Ok(bytes);
            }
        }
        Err(ChainError::NonceSearch)
    }

    fn required_target(&self, parent_time: u64, parent_height: u64) -> Result<Target, ChainError> {
        let params = &self.view.consensus;
        let time_diff = i64::try_from(i128::from(parent_time) - i128::from(params.genesis_time))
            .map_err(|_| ChainError::Consensus("timestamp does not fit the retarget"))?;
        let height_diff = i64::try_from(parent_height)
            .map_err(|_| ChainError::Consensus("height does not fit the retarget"))?;
        asert_target(
            &Target(params.genesis_target),
            i64::try_from(params.ideal_block_seconds)
                .map_err(|_| ChainError::Consensus("interval does not fit"))?,
            time_diff,
            height_diff,
            &Target(params.pow_limit),
            i64::try_from(params.half_life_seconds)
                .map_err(|_| ChainError::Consensus("half-life does not fit"))?,
        )
        .ok_or(ChainError::Consensus("asert failed"))
    }

    fn parent_state(&self, parent: HashPair) -> Result<&LedgerState, ChainError> {
        if parent == self.genesis_id {
            Ok(&self.genesis_state)
        } else {
            self.records
                .get(&parent)
                .map(|record| &record.post_state)
                .ok_or(ChainError::Consensus("unknown parent"))
        }
    }

    fn parent_height(&self, parent: HashPair) -> Result<u64, ChainError> {
        if parent == self.genesis_id {
            Ok(0)
        } else {
            self.records
                .get(&parent)
                .map(|record| record.header.height)
                .ok_or(ChainError::Consensus("unknown parent"))
        }
    }

    fn parent_time(&self, parent: HashPair) -> Result<u64, ChainError> {
        if parent == self.genesis_id {
            Ok(self.view.consensus.genesis_time)
        } else {
            self.records
                .get(&parent)
                .map(|record| record.header.timestamp)
                .ok_or(ChainError::Consensus("unknown parent"))
        }
    }

    fn parent_work(&self, parent: HashPair) -> Result<Work, ChainError> {
        if parent == self.genesis_id {
            Ok(Work::ZERO)
        } else {
            self.records
                .get(&parent)
                .map(|record| record.cumulative)
                .ok_or(ChainError::Consensus("unknown parent"))
        }
    }

    fn median_time(&self, parent: HashPair) -> Result<u64, ChainError> {
        let mut times = Vec::new();
        let mut cursor = parent;
        while times.len() < 11 {
            if cursor == self.genesis_id {
                times.push(self.view.consensus.genesis_time);
                break;
            }
            let record = self
                .records
                .get(&cursor)
                .ok_or(ChainError::Consensus("unknown parent"))?;
            times.push(record.header.timestamp);
            cursor = record.header.previous;
        }
        times.sort_unstable();
        Ok(times[times.len() / 2])
    }

    fn walk(&self, tip: HashPair) -> Result<Vec<HashPair>, ChainError> {
        let mut ids = Vec::new();
        let mut cursor = tip;
        while cursor != self.genesis_id {
            ids.push(cursor);
            cursor = self
                .records
                .get(&cursor)
                .ok_or(ChainError::Consensus("broken parent link"))?
                .header
                .previous;
            if ids.len() > 1_000_000 {
                return Err(ChainError::Consensus("chain is too deep"));
            }
        }
        ids.reverse();
        Ok(ids)
    }

    fn save(&mut self) -> Result<(), ChainError> {
        if self.store.is_none() {
            return Ok(());
        }
        let mut dirty = Vec::new();
        for (id, record) in &self.records {
            if record.dirty {
                dirty.push((*id, record.bytes.clone(), record.post_state.encode()?));
            }
        }
        for (id, bytes, snapshot) in &dirty {
            let name = hex_encode(id.as_bytes());
            self.store
                .as_ref()
                .expect("store checked")
                .write_blob("blocks", &name, bytes)?;
            self.store
                .as_ref()
                .expect("store checked")
                .write_blob("snapshots", &name, snapshot)?;
        }
        self.store.as_ref().expect("store checked").commit_tip(
            &self.state,
            &Tip {
                work: self.work.to_bytes(),
                ids: self.ids.clone(),
            },
        )?;
        for (id, _, _) in dirty {
            if let Some(record) = self.records.get_mut(&id) {
                record.dirty = false;
            }
        }
        Ok(())
    }

    fn write_blob(&self, dir: &str, name: &str, bytes: &[u8]) -> Result<(), ChainError> {
        if let Some(store) = &self.store {
            store.write_blob(dir, name, bytes)?;
        }
        Ok(())
    }

    fn load_blocks(&mut self) -> Result<(), ChainError> {
        let genesis_name = hex_encode(self.genesis_id.as_bytes());
        let loaded = {
            let Some(store) = self.store.as_ref() else {
                return Ok(());
            };
            let genesis_snapshot = store.read_blob("snapshots", &genesis_name)?;
            let mut blocks = Vec::new();
            for (name, bytes) in store.list_blobs("blocks")? {
                let snapshot = store.read_blob("snapshots", &name)?;
                blocks.push((name, bytes, snapshot));
            }
            (genesis_snapshot, blocks)
        };
        let (genesis_snapshot, blocks) = loaded;
        if let Some(bytes) = genesis_snapshot {
            self.genesis_state = LedgerState::decode(&bytes)?;
        } else if self.state.height() != 0 {
            return Err(ChainError::Consensus("genesis snapshot is missing"));
        }
        if self.genesis_state.height() != 0
            || self.genesis_state.genesis_commitment() != self.genesis_id
        {
            return Err(ChainError::Consensus(
                "genesis snapshot does not match the manifest",
            ));
        }
        for (name, bytes, snapshot) in blocks {
            if bytes.len() > MAX_BLOCK_BYTES {
                continue;
            }
            let Some(header) = Header::parse(&bytes) else {
                continue;
            };
            if bytes.len() < HEADER_LEN || header.bytes().as_slice() != &bytes[..HEADER_LEN] {
                continue;
            }
            let id = header.id();
            if hex_encode(id.as_bytes()) != name {
                continue;
            }
            let Some(snapshot) = snapshot else {
                continue;
            };
            let post_state = match LedgerState::decode(&snapshot) {
                Ok(state) => state,
                Err(_) => continue,
            };
            let Some(added) = block_work(&header.target) else {
                continue;
            };
            let transactions =
                match receipts::block_transactions(&bytes[HEADER_LEN..], header.tx_root) {
                    Ok(txs) => txs,
                    Err(_) => continue,
                };
            self.records.insert(
                id,
                Record {
                    bytes,
                    header,
                    post_state,
                    cumulative: added,
                    dirty: false,
                    transactions,
                },
            );
        }
        let ids: Vec<HashPair> = self.records.keys().copied().collect();
        for id in ids {
            if let Some(cumulative) = cumulative_of(&self.records, self.genesis_id, id) {
                if let Some(record) = self.records.get_mut(&id) {
                    record.cumulative = cumulative;
                }
            } else {
                self.records.remove(&id);
            }
        }
        Ok(())
    }

    fn check_tip(&self) -> Result<(), ChainError> {
        if self.ids.is_empty() {
            return Ok(());
        }
        let mut previous = self.genesis_id;
        for id in &self.ids {
            let record = self
                .records
                .get(id)
                .ok_or(ChainError::Consensus("canonical block is missing"))?;
            if record.header.previous != previous {
                return Err(ChainError::Consensus("canonical link is broken"));
            }
            let pow = proof_hash(&record.header.bytes());
            if !meets_target(&pow, &record.header.target) {
                return Err(ChainError::Consensus("stored proof of work is invalid"));
            }
            if record.post_state.commitment()? != record.header.state_root {
                return Err(ChainError::Consensus(
                    "stored snapshot does not match the header",
                ));
            }
            previous = *id;
        }
        let tip = &self.records[&self.tip_id()];
        if self.state.commitment()? != tip.header.state_root {
            return Err(ChainError::Consensus(
                "tip state does not match the tip header",
            ));
        }
        if self.work != tip.cumulative {
            return Err(ChainError::Consensus("tip work does not match the headers"));
        }
        Ok(())
    }
}

fn cumulative_of(
    records: &BTreeMap<HashPair, Record>,
    genesis: HashPair,
    id: HashPair,
) -> Option<Work> {
    let mut total = Work::ZERO;
    let mut cursor = id;
    let mut guard = 0;
    while cursor != genesis {
        let record = records.get(&cursor)?;
        total = total.checked_add(block_work(&record.header.target)?)?;
        cursor = record.header.previous;
        guard += 1;
        if guard > 1_000_000 {
            return None;
        }
    }
    Some(total)
}

fn orphan_depth(old: &[HashPair], new: &[HashPair]) -> u64 {
    let mut shared = 0;
    while shared < old.len() && shared < new.len() && old[shared] == new[shared] {
        shared += 1;
    }
    (old.len() - shared) as u64
}

fn execute(
    parent: &LedgerState,
    params: &ConsensusParams,
    body: &[u8],
    header: &Header,
) -> Result<(LedgerState, HashPair, HashPair), ChainError> {
    let (coinbase, transactions) = decode_body(body)?;
    let (declared_height, recipient, subsidy, fees) =
        parse_coinbase(&coinbase).ok_or(ChainError::Consensus("malformed coinbase"))?;
    if declared_height != header.height || subsidy != params.subsidy {
        return Err(ChainError::Consensus("coinbase does not match the block"));
    }
    let (state, charged) = apply_block(parent, params, header.height, &recipient, &transactions)?;
    if charged != fees || coinbase != coinbase_bytes(header.height, &recipient, subsidy, fees) {
        return Err(ChainError::Consensus(
            "coinbase fees do not match execution",
        ));
    }
    let mut ids = vec![coinbase_id(&coinbase)];
    for tx in &transactions {
        ids.push(commit(aegis_primitives::domain::WITNESS, tx)?);
    }
    let tx_root = witness_root(&ids)?;
    let state_root = state.commitment()?;
    Ok((state, tx_root, state_root))
}

fn execute_txs(
    parent: &LedgerState,
    params: &ConsensusParams,
    height: u64,
    recipient: &HashPair,
    transactions: &[Vec<u8>],
) -> Result<(LedgerState, HashPair, HashPair, u128), ChainError> {
    let (state, fees) = apply_block(parent, params, height, recipient, transactions)?;
    let coinbase = coinbase_bytes(height, recipient, params.subsidy, fees);
    let mut ids = vec![coinbase_id(&coinbase)];
    for tx in transactions {
        ids.push(commit(aegis_primitives::domain::WITNESS, tx)?);
    }
    let tx_root = witness_root(&ids)?;
    let state_root = state.commitment()?;
    Ok((state, tx_root, state_root, fees))
}

fn apply_block(
    parent: &LedgerState,
    params: &ConsensusParams,
    height: u64,
    recipient: &HashPair,
    transactions: &[Vec<u8>],
) -> Result<(LedgerState, u128), ChainError> {
    if parent.height() + 1 != height {
        return Err(ChainError::Consensus("execution height mismatch"));
    }
    let mut next = parent.clone();
    next.advance_for_block()?;
    next.start_fee_escrow()?;
    for tx in transactions {
        next = apply(&next, tx)?.state;
    }
    let unlock = next
        .height()
        .checked_add(params.coinbase_maturity)
        .ok_or(ChainError::Consensus("maturity overflow"))?;
    let fees = next.seal_coinbase(*recipient, params.subsidy, unlock)?;
    Ok((next, fees))
}

fn parse_coinbase(bytes: &[u8]) -> Option<(u64, HashPair, u128, u128)> {
    let mut dec = aegis_codec::Decoder::new(bytes);
    if dec.u16().ok()? != 0 {
        return None;
    }
    let height = dec.u64().ok()?;
    let recipient = HashPair::from_bytes(dec.fixed().ok()?);
    let subsidy = dec.u128().ok()?;
    let fees = dec.u128().ok()?;
    dec.finish().ok()?;
    Some((height, recipient, subsidy, fees))
}

#[cfg(test)]
mod persistence_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_ledger::{serialize_genesis, GenesisSpec};
    use aegis_policy::Policy;
    use aegis_primitives::{AlgorithmId, Amount, Role, DEVNET_NETWORK_ID};
    use aegis_state::{derive_account_id, Account, FeeSchedule, DEVNET_TIMELOCK};
    use aegis_storage::{BAK_FILE, STATE_FILE, TMP_FILE};

    fn params(subsidy: u128, maturity: u64) -> ConsensusParams {
        let mut params = ConsensusParams::devnet();
        params.subsidy = subsidy;
        params.coinbase_maturity = maturity;
        params
    }

    pub(super) fn started(subsidy: u128, maturity: u64) -> (Chain, HashPair, Vec<u8>) {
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
        let consensus = params(subsidy, maturity);
        let spec = GenesisSpec {
            network_id: DEVNET_NETWORK_ID,
            timelock: DEVNET_TIMELOCK,
            fees: FeeSchedule::ZERO,
            allocation: Amount::new(1_000),
            salt: [9u8; 32],
            spend: spend.clone(),
            recovery: recovery.clone(),
            pops: Vec::new(),
            consensus,
        };
        let (bytes, commitment) = serialize_genesis(&spec).unwrap();
        let treasury =
            derive_account_id(&DEVNET_NETWORK_ID, &[9u8; 32], &spend, &recovery).unwrap();
        let account = Account::genesis(treasury, Amount::new(1_000), spend, recovery).unwrap();
        let state = LedgerState::from_accounts(
            DEVNET_NETWORK_ID,
            DEVNET_TIMELOCK,
            FeeSchedule::ZERO,
            treasury,
            commitment,
            vec![account],
        )
        .unwrap();
        let chain = Chain::in_memory(&bytes, state).unwrap();
        (chain, treasury, bytes)
    }

    #[test]
    fn competing_chains_follow_work_and_then_the_smaller_id() {
        let (mut chain, treasury, _) = started(50, 2);
        let time = chain.view().consensus.genesis_time;
        let genesis = chain.tip_id();
        let first = chain
            .mine_on(genesis, time + 60, treasury, Vec::new(), 0)
            .unwrap();
        let sibling = chain
            .mine_on(genesis, time + 60, treasury, Vec::new(), 50_000)
            .unwrap();
        let lighter = if sibling.id < first.id {
            first.id
        } else {
            sibling.id
        };
        let heavier_id = if sibling.id < first.id {
            sibling.id
        } else {
            first.id
        };
        assert_eq!(chain.tip_id(), heavier_id);
        assert_eq!(chain.cumulative_work(), chain.records[&first.id].cumulative);

        let second = chain
            .mine_on(heavier_id, time + 120, treasury, Vec::new(), 0)
            .unwrap();
        assert!(second.became_canonical);
        assert_eq!(chain.height(), 2);
        let side = chain
            .mine_on(lighter, time + 120, treasury, Vec::new(), 0)
            .unwrap();
        let winner = if side.id < second.id {
            side.id
        } else {
            second.id
        };
        assert_eq!(chain.tip_id(), winner);
        assert_eq!(side.reorg_depth > 0, side.became_canonical);

        let loser = if chain.tip_id() == second.id {
            side.id
        } else {
            second.id
        };
        let third = chain
            .mine_on(loser, time + 180, treasury, Vec::new(), 0)
            .unwrap();
        assert!(third.became_canonical);
        assert_eq!(chain.height(), 3);
        assert_eq!(chain.state().issued_supply().atomic(), 1_150);
        assert_eq!(chain.state().immature_total().unwrap(), 100);
        assert_eq!(
            chain.state().account(treasury).unwrap().balance().atomic(),
            1_050
        );
        assert!(chain.mine(vec![vec![1, 2, 3]], treasury).is_err());
        assert_eq!(chain.height(), 3);
    }

    #[test]
    fn a_shorter_chain_can_carry_more_work_than_a_taller_one() {
        let (mut chain, treasury, _) = started_with_half_life(30);
        let tall_tip = {
            chain.mine(Vec::new(), treasury).unwrap();
            chain.mine(Vec::new(), treasury).unwrap();
            chain.mine(Vec::new(), treasury).unwrap();
            chain.tip_id()
        };
        let tall_work = chain.cumulative_work();
        assert_eq!(chain.height(), 3);
        let time = chain.view().consensus.genesis_time;
        let genesis = chain.genesis_id();
        let first = chain
            .mine_on(genesis, time + 1, treasury, Vec::new(), 0)
            .unwrap();
        assert!(!first.became_canonical);
        let second = chain
            .mine_on(first.id, time + 2, treasury, Vec::new(), 0)
            .unwrap();
        assert!(second.became_canonical);
        assert_eq!(chain.height(), 2);
        assert!(chain.cumulative_work() > tall_work);
        assert_ne!(chain.tip_id(), tall_tip);
        assert_eq!(
            chain.state().account(treasury).unwrap().balance().atomic(),
            1_000
        );
        assert_eq!(chain.state().account(treasury).unwrap().nonce(), 0);
    }

    fn started_with_half_life(half_life: u64) -> (Chain, HashPair, Vec<u8>) {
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
        let mut consensus = params(0, 100);
        consensus.half_life_seconds = half_life;
        let spec = GenesisSpec {
            network_id: DEVNET_NETWORK_ID,
            timelock: DEVNET_TIMELOCK,
            fees: FeeSchedule::ZERO,
            allocation: Amount::new(1_000),
            salt: [4u8; 32],
            spend: spend.clone(),
            recovery: recovery.clone(),
            pops: Vec::new(),
            consensus,
        };
        let (bytes, commitment) = serialize_genesis(&spec).unwrap();
        let treasury =
            derive_account_id(&DEVNET_NETWORK_ID, &[4u8; 32], &spend, &recovery).unwrap();
        let account = Account::genesis(treasury, Amount::new(1_000), spend, recovery).unwrap();
        let state = LedgerState::from_accounts(
            DEVNET_NETWORK_ID,
            DEVNET_TIMELOCK,
            FeeSchedule::ZERO,
            treasury,
            commitment,
            vec![account],
        )
        .unwrap();
        (Chain::in_memory(&bytes, state).unwrap(), treasury, bytes)
    }

    #[test]
    fn headers_follow_the_canonical_chain() {
        let (mut chain, treasury, _) = started(0, 1);
        assert!(chain.headers_from(0, 8).is_empty());
        assert!(chain.headers_from(1, 8).is_empty());
        chain.mine(Vec::new(), treasury).unwrap();
        let headers = chain.headers_from(1, 8);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].len(), HEADER_LEN);
        let body = chain.block_bytes(chain.tip_id()).unwrap();
        assert!(body.starts_with(&headers[0]));
        assert_eq!(chain.genesis_id(), chain.view().commitment);
        assert!(!chain.prefers(chain.cumulative_work(), chain.tip_id()));
    }

    #[test]
    fn future_timestamp_is_not_stored() {
        let (mut chain, treasury, _) = started(0, 1);
        let time = chain.view().consensus.genesis_time;
        let bytes = chain
            .assemble(chain.tip_id(), time + 60, treasury, &[], 0)
            .unwrap();
        let err = chain.ingest(bytes, Some(0)).unwrap_err();
        assert!(matches!(err, ChainError::Future));
        assert_eq!(chain.height(), 0);
        assert!(chain.records.is_empty());
    }

    #[test]
    fn torn_tip_keeps_the_previous_commit_and_total_loss_stops() {
        let (chain, treasury, bytes) = started(0, 1);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("aegis-chain-{nanos}"));
        let mut disk = Chain::initialize(&dir, &bytes, chain.state()).unwrap();
        disk.mine(Vec::new(), treasury).unwrap();
        drop(disk);
        std::fs::write(dir.join(TMP_FILE), [7u8, 7, 7]).unwrap();
        let opened = Chain::open(&dir).unwrap();
        assert_eq!(opened.height(), 1);
        drop(opened);
        std::fs::write(dir.join(STATE_FILE), [1u8, 2, 3]).unwrap();
        let restored = Chain::open(&dir).unwrap();
        assert_eq!(restored.height(), 0);
        drop(restored);
        std::fs::write(dir.join(STATE_FILE), [1u8, 2, 3]).unwrap();
        std::fs::write(dir.join(BAK_FILE), [4u8, 5, 6]).unwrap();
        assert!(matches!(
            Chain::open(&dir),
            Err(ChainError::Store(aegis_storage::StoreError::Unrecoverable))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

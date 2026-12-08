//! Derived receipt indexes. No serialized index or consensus-format change.
use super::{
    block::{coinbase_id, decode_body, witness_root},
    ChainError, Record,
};
use aegis_crypto::commit;
use aegis_ledger::decode_transaction;
use aegis_primitives::{domain, HashPair};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_RECEIPT_OBSERVATIONS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactionIdentity {
    pub transaction_id: HashPair,
    pub intent_id: HashPair,
    pub subject: HashPair,
    pub nonce: u64,
}

pub fn transaction_identity(bytes: &[u8]) -> Result<TransactionIdentity, ChainError> {
    let tx = decode_transaction(bytes)?;
    Ok(TransactionIdentity {
        transaction_id: commit(domain::WITNESS, bytes)?,
        intent_id: commit(domain::INTENT, &tx.intent_bytes)?,
        subject: tx.intent.subject,
        nonce: tx.intent.nonce,
    })
}

pub(super) fn block_transactions(
    body: &[u8],
    expected: HashPair,
) -> Result<Vec<TransactionIdentity>, ChainError> {
    let (coinbase, transactions) = decode_body(body)?;
    let mut ids = vec![coinbase_id(&coinbase)];
    let mut identities = Vec::with_capacity(transactions.len());
    for bytes in transactions {
        let identity = transaction_identity(&bytes)?;
        ids.push(identity.transaction_id);
        identities.push(identity);
    }
    if witness_root(&ids)? != expected {
        return Err(ChainError::Consensus("stored transaction root mismatch"));
    }
    Ok(identities)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactionInclusion {
    pub transaction: TransactionIdentity,
    pub block_id: HashPair,
    pub height: u64,
    /// Zero-based user-transaction position; excludes coinbase.
    pub transaction_index: usize,
}

#[derive(Debug)]
pub struct TransactionReceipt {
    pub transaction_id: HashPair,
    pub identity: Option<TransactionIdentity>,
    pub canonical: Option<TransactionInclusion>,
    pub conflict: Option<TransactionInclusion>,
    pub observed: Vec<TransactionInclusion>,
    pub observed_total: usize,
}

#[derive(Default)]
pub(super) struct ReceiptIndex {
    occurrences: BTreeMap<HashPair, BTreeMap<(u64, HashPair), usize>>,
    canonical: BTreeMap<HashPair, TransactionInclusion>,
    slots: BTreeMap<(HashPair, u64), HashPair>,
}

pub(super) struct Selection {
    remove: Vec<HashPair>,
    add: Vec<TransactionInclusion>,
}

impl ReceiptIndex {
    pub fn record(&mut self, id: HashPair, record: &Record) {
        for (index, tx) in record.transactions.iter().enumerate() {
            self.occurrences
                .entry(tx.transaction_id)
                .or_default()
                .insert((record.header.height, id), index);
        }
    }

    pub fn plan(
        &self,
        records: &BTreeMap<HashPair, Record>,
        old: &[HashPair],
        new: &[HashPair],
        shared: usize,
    ) -> Result<Selection, ChainError> {
        let mut remove = Vec::new();
        for id in &old[shared..] {
            remove.extend(records[id].transactions.iter().map(|tx| tx.transaction_id));
        }
        let mut add = Vec::new();
        let mut ids = BTreeSet::new();
        let mut slots = BTreeSet::new();
        for id in &new[shared..] {
            let record = &records[id];
            for (index, tx) in record.transactions.iter().enumerate() {
                let slot = (tx.subject, tx.nonce);
                let retained = self
                    .slots
                    .get(&slot)
                    .and_then(|id| self.canonical.get(id))
                    .is_some_and(|p| p.height <= shared as u64);
                if retained || !slots.insert(slot) || !ids.insert(tx.transaction_id) {
                    return Err(ChainError::Consensus(
                        "duplicate canonical receipt nonce or transaction",
                    ));
                }
                add.push(TransactionInclusion {
                    transaction: *tx,
                    block_id: *id,
                    height: record.header.height,
                    transaction_index: index,
                });
            }
        }
        Ok(Selection { remove, add })
    }

    pub fn select(&mut self, selection: Selection) {
        for id in selection.remove {
            if let Some(old) = self.canonical.remove(&id) {
                self.slots
                    .remove(&(old.transaction.subject, old.transaction.nonce));
            }
        }
        for inclusion in selection.add {
            let tx = inclusion.transaction;
            self.slots.insert((tx.subject, tx.nonce), tx.transaction_id);
            self.canonical.insert(tx.transaction_id, inclusion);
        }
    }

    pub fn slot(&self, subject: HashPair, nonce: u64) -> Option<TransactionInclusion> {
        self.slots
            .get(&(subject, nonce))
            .and_then(|id| self.canonical.get(id))
            .copied()
    }

    pub fn receipt(
        &self,
        id: HashPair,
        records: &BTreeMap<HashPair, Record>,
    ) -> TransactionReceipt {
        let occurrences = self.occurrences.get(&id);
        let observed: Vec<_> = occurrences
            .into_iter()
            .flat_map(|items| items.iter().rev())
            .take(MAX_RECEIPT_OBSERVATIONS)
            .map(|((height, block_id), index)| TransactionInclusion {
                transaction: records[block_id].transactions[*index],
                block_id: *block_id,
                height: *height,
                transaction_index: *index,
            })
            .collect();
        let identity = observed.first().map(|p| p.transaction);
        let canonical = self.canonical.get(&id).copied();
        let conflict = identity
            .and_then(|tx| self.slot(tx.subject, tx.nonce))
            .filter(|p| p.transaction.transaction_id != id);
        TransactionReceipt {
            transaction_id: id,
            identity,
            canonical,
            conflict,
            observed,
            observed_total: occurrences.map_or(0, BTreeMap::len),
        }
    }
}

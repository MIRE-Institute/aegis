//! Checkpoint-scoped local observations, not finality or cryptographic proofs.
use crate::mempool::Mempool;
use aegis_chain::{Chain, ChainError, TransactionIdentity, TransactionInclusion};
use aegis_primitives::{hex_encode, HashPair};
use serde::Serialize;

#[derive(Serialize)]
pub struct Checkpoint {
    network_id: String,
    genesis: String,
    height: u64,
    tip: String,
    work: String,
    state_root: String,
}
impl Checkpoint {
    fn new(chain: &Chain) -> Self {
        Self {
            network_id: chain.view().network_id.to_string(),
            genesis: chain.genesis_id().to_string(),
            height: chain.height(),
            tip: chain.tip_id().to_string(),
            work: hex_encode(&chain.work_bytes()),
            state_root: chain.state_root().to_string(),
        }
    }
}
#[derive(Serialize)]
pub struct Identity {
    transaction_id: String,
    intent_id: String,
    subject: String,
    nonce: u64,
}
impl From<TransactionIdentity> for Identity {
    fn from(tx: TransactionIdentity) -> Self {
        Self {
            transaction_id: tx.transaction_id.to_string(),
            intent_id: tx.intent_id.to_string(),
            subject: tx.subject.to_string(),
            nonce: tx.nonce,
        }
    }
}
#[derive(Serialize)]
pub struct Inclusion {
    transaction: Identity,
    block_id: String,
    height: u64,
    transaction_index: usize,
    canonical: bool,
    confirmations: u64,
}
impl Inclusion {
    fn new(chain: &Chain, p: TransactionInclusion) -> Self {
        let canonical = chain
            .canonical_ids()
            .get(p.height.saturating_sub(1) as usize)
            == Some(&p.block_id);
        Self {
            transaction: p.transaction.into(),
            block_id: p.block_id.to_string(),
            height: p.height,
            transaction_index: p.transaction_index,
            canonical,
            confirmations: if canonical {
                chain.height() - p.height + 1
            } else {
                0
            },
        }
    }
}
#[derive(Serialize)]
pub struct Conflict {
    kind: &'static str,
    inclusion: Inclusion,
}
#[derive(Serialize)]
pub struct Receipt {
    checkpoint: Checkpoint,
    transaction_id: String,
    identity: Option<Identity>,
    status: &'static str,
    finality: &'static str,
    pending: bool,
    canonical: Option<Inclusion>,
    conflict: Option<Conflict>,
    observed: Vec<Inclusion>,
    observed_total: usize,
    observed_truncated: bool,
}
impl Receipt {
    pub fn new(chain: &Chain, pool: &Mempool, id: HashPair) -> Result<Self, ChainError> {
        if !pool.storage_ready() {
            return Err(ChainError::StorageUnavailable);
        }
        let receipt = chain.transaction_receipt(id)?;
        let identity = receipt.identity.or_else(|| pool.identity(id));
        let conflict = match identity {
            Some(tx) => chain
                .canonical_nonce(tx.subject, tx.nonce)?
                .filter(|p| p.transaction.transaction_id != id),
            None => None,
        };
        let pending = pool.contains(id);
        let status = if receipt.canonical.is_some() {
            "canonical"
        } else if conflict.is_some() {
            "conflicted"
        } else if pending {
            "pending"
        } else if identity.is_some() {
            "not_canonical"
        } else {
            "unknown"
        };
        Ok(Self {
            checkpoint: Checkpoint::new(chain),
            transaction_id: id.to_string(),
            identity: identity.map(Into::into),
            status,
            finality: "not_established",
            pending,
            canonical: receipt.canonical.map(|p| Inclusion::new(chain, p)),
            conflict: conflict.map(|p| Conflict {
                kind: if Some(p.transaction.intent_id) == identity.map(|tx| tx.intent_id) {
                    "same_intent_different_witness"
                } else {
                    "different_intent"
                },
                inclusion: Inclusion::new(chain, p),
            }),
            observed_total: receipt.observed_total,
            observed_truncated: receipt.observed_total > receipt.observed.len(),
            observed: receipt
                .observed
                .into_iter()
                .map(|p| Inclusion::new(chain, p))
                .collect(),
        })
    }
}
#[derive(Serialize)]
pub struct NonceReceipt {
    checkpoint: Checkpoint,
    subject: String,
    nonce: u64,
    account_exists: bool,
    finality: &'static str,
    canonical: Option<Inclusion>,
    pending: Option<Identity>,
}
impl NonceReceipt {
    pub fn new(
        chain: &Chain,
        pool: &Mempool,
        subject: HashPair,
        nonce: u64,
    ) -> Result<Self, ChainError> {
        if !pool.storage_ready() {
            return Err(ChainError::StorageUnavailable);
        }
        let canonical = chain.canonical_nonce(subject, nonce)?;
        Ok(Self {
            checkpoint: Checkpoint::new(chain),
            subject: subject.to_string(),
            nonce,
            account_exists: chain.state().account(subject).is_ok(),
            finality: "not_established",
            canonical: canonical.map(|p| Inclusion::new(chain, p)),
            pending: pool.pending_nonce(subject, nonce).map(Into::into),
        })
    }
}

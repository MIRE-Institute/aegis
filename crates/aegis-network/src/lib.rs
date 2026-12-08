//! Devnet peer transport, sync, mempool, and RPC.
//!
//! Consensus verification stays in `aegis-ledger` and `aegis-chain`. This crate
//! moves blocks between processes. It does not choose mainnet parameters, and
//! the devnet proof-of-work target is not hashpower security.

#![forbid(unsafe_code)]

mod admission;
mod budget;
mod frame;
mod identity;
mod mempool;
mod message;
mod node;
mod receipts;
mod rpc;
mod tls;

pub use identity::cert_path;
pub use mempool::{Mempool, Reject};
pub use node::{bootstrap, peer_identity, run, run_blocking, Bound, NetConfig, Seed};

use aegis_chain::ChainError;

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("chain: {0}")]
    Chain(#[from] ChainError),
    #[error("pending commit uncertain; restart required: {0}")]
    PendingStorage(std::io::Error),
    #[error("tls: {0}")]
    Tls(String),
    #[error("crypto: {0}")]
    Crypto(String),
    #[error("{0}")]
    Msg(&'static str),
    #[error("{0}")]
    Detail(String),
}

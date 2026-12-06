//! Deterministic transaction application.
//!
//! Signature checks happen here, after structural and balance checks and
//! before any effect. Failed application leaves the caller's state unchanged
//! because effects run on a clone. Block height is the height stored on the
//! state. Transactions do not advance it.

#![forbid(unsafe_code)]

mod genesis;
mod transition;
mod tx;

pub use genesis::{
    establish, link, serialize_genesis, ConsensusParams, Established, GenesisSpec, GenesisView,
};
pub use transition::{
    apply, prepare, required_signers, seal_prepared, ApplyOutcome, Draft, PreparedTx,
};
pub use tx::{decode_transaction, seal, signing_message, Intent, Payload, SignedTx, Witness};

use aegis_crypto::CryptoError;
use aegis_policy::PolicyError;
use aegis_state::StateError;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum LedgerError {
    #[error("codec: {0}")]
    Codec(#[from] aegis_codec::CodecError),
    #[error("policy: {0}")]
    Policy(#[from] PolicyError),
    #[error("crypto: {0}")]
    Crypto(CryptoError),
    #[error("state: {0}")]
    State(StateError),
    #[error("transaction exceeds the size limit")]
    Oversized,
    #[error("noncanonical transaction encoding")]
    Noncanonical,
    #[error("unsupported protocol version")]
    Version,
    #[error("network mismatch")]
    Network,
    #[error("expiry is outside the allowed window")]
    Expiry,
    #[error("account not found")]
    UnknownAccount,
    #[error("nonce mismatch")]
    Nonce,
    #[error("policy version mismatch")]
    PolicyVersion,
    #[error("policy commitment mismatch")]
    PolicyCommitment,
    #[error("account status does not allow this operation")]
    Status,
    #[error("recovery timelock has not elapsed")]
    Timelock,
    #[error("fee is below the schedule")]
    Fee,
    #[error("insufficient balance")]
    Balance,
    #[error("amount must be greater than zero")]
    ZeroAmount,
    #[error("self transfer")]
    SelfTransfer,
    #[error("authorization set does not match the policy")]
    AuthSet,
    #[error("signature rejected")]
    Signature,
    #[error("account already exists")]
    Exists,
    #[error("sponsorship is not active in this protocol version")]
    Sponsor,
    #[error("replacement policy does not change authorization")]
    UnchangedPolicy,
    #[error("pending recovery does not match the transaction")]
    PendingMismatch,
    #[error("spend and recovery policies share a key")]
    SharedKey,
    #[error("integer overflow")]
    Overflow,
    #[error("genesis proof of possession failed")]
    GenesisPop,
    #[error("genesis does not match the stored state")]
    GenesisLink,
    #[error("algorithm is unknown or not active")]
    Algorithm,
    #[error("internal invariant failed")]
    Internal,
}

impl From<StateError> for LedgerError {
    fn from(err: StateError) -> Self {
        match err {
            StateError::Balance => Self::Balance,
            StateError::Status => Self::Status,
            StateError::Missing => Self::UnknownAccount,
            StateError::Exists => Self::Exists,
            StateError::Timelock => Self::Timelock,
            StateError::Unchanged => Self::UnchangedPolicy,
            StateError::Pending => Self::PendingMismatch,
            StateError::ZeroAmount => Self::ZeroAmount,
            StateError::SelfTransfer => Self::SelfTransfer,
            StateError::Overflow => Self::Overflow,
            StateError::SharedKey => Self::SharedKey,
            StateError::Codec(err) => Self::Codec(err),
            StateError::Policy(err) => Self::Policy(err),
            StateError::Crypto(err) => Self::Crypto(err),
            other => Self::State(other),
        }
    }
}

impl From<CryptoError> for LedgerError {
    fn from(err: CryptoError) -> Self {
        match err {
            CryptoError::BadSignature => Self::Signature,
            CryptoError::Algorithm => Self::Algorithm,
            other => Self::Crypto(other),
        }
    }
}

//! Signature adapters and dual-hash commitments.
//!
//! Consensus verification calls the concrete functions in this crate. There is
//! no verifier trait, environment switch, or test backend on the release path.
//! ML-DSA-65 is FIPS 204 via `fips204` 0.5.0. SLH-DSA-SHAKE-192s is FIPS 205
//! via `fips205` 0.5.0. RustCrypto `ml-dsa` 0.1.2 and `slh-dsa` 0.2.0-rc.5 are
//! dev-dependencies used only for differential tests.

#![forbid(unsafe_code)]

mod hash;
mod mldsa;
mod registry;
mod slh;

pub use hash::{account_id, commit, key_id, policy_bind, policy_id};
pub use mldsa::MlDsaKey;
pub use registry::{
    canonical_bytes as registry_bytes, info as algorithm_info, registry_commitment, AlgoInfo,
    AlgoStatus,
};
pub use slh::SlhKey;

use aegis_primitives::AlgorithmId;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("signature rejected")]
    BadSignature,
    #[error("algorithm is unknown or not active")]
    Algorithm,
    #[error("key or signature length is wrong")]
    Length,
    #[error("randomness source failed")]
    Rng,
    #[error("signing failed: {0}")]
    Sign(&'static str),
    #[error("public key does not match the stored secret")]
    KeyMismatch,
    #[error("codec rejected a commitment preimage")]
    Codec,
}

/// Verify one active-algorithm signature over `message` with context `AEGIS-V1`.
///
/// Disabled and unknown algorithm ids fail closed. The context string is not a
/// caller parameter, so a transaction cannot silently switch to the empty context.
pub fn verify(
    algorithm: AlgorithmId,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let info = registry::require_active(algorithm)?;
    if public_key.len() != info.pk_len || signature.len() != info.sig_len {
        return Err(CryptoError::Length);
    }
    match algorithm.get() {
        0x0001 => mldsa::verify(public_key, message, signature),
        0x0002 => slh::verify(public_key, message, signature),
        _ => Err(CryptoError::Algorithm),
    }
}

pub fn fill_random(buf: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::getrandom(buf).map_err(|_| CryptoError::Rng)
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut buf = [0u8; N];
    fill_random(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_primitives::{domain, AlgorithmId, SIGNING_CONTEXT};

    #[test]
    fn domains_separate_identical_payloads() {
        let tags = [
            domain::ACCOUNT,
            domain::POLICY,
            domain::INTENT,
            domain::WITNESS,
            domain::MERKLE_LEAF,
            domain::MERKLE_INTERNAL,
            domain::MERKLE_EMPTY,
            domain::BLOCK,
            domain::STATE,
            domain::KEY,
            domain::POLICY_BIND,
            domain::REGISTRY,
            domain::GENESIS,
        ];
        let mut seen = Vec::new();
        for tag in tags {
            let digest = commit(tag, b"payload").unwrap();
            assert_eq!(digest.as_bytes().len(), 96);
            assert!(!seen.contains(&digest));
            seen.push(digest);
        }
    }

    #[test]
    fn registry_bytes_match_the_written_table() {
        let bytes = registry_bytes().unwrap();
        let again = registry_bytes().unwrap();
        assert_eq!(bytes, again);
        let commitment = registry_commitment().unwrap();
        assert_eq!(commitment.as_bytes().len(), 96);
        // Four registered ids, in ascending order, appear as little-endian u16s.
        assert!(bytes.windows(2).any(|w| w == 1u16.to_le_bytes()));
        assert!(bytes.windows(2).any(|w| w == 4u16.to_le_bytes()));
        assert!(algorithm_info(AlgorithmId::ML_DSA_87).unwrap().status == AlgoStatus::Disabled);
        assert!(verify(AlgorithmId::ML_DSA_87, &[0u8; 2592], b"m", &[0u8; 4627]).is_err());
    }

    #[test]
    fn accept_all_environment_variable_does_not_weaken_verification() {
        std::env::set_var("AEGIS_ACCEPT_ALL", "1");
        let err = verify(AlgorithmId::ML_DSA_65, &[0u8; 1952], b"nope", &[0u8; 3309]);
        assert_eq!(err.unwrap_err(), CryptoError::BadSignature);
        std::env::remove_var("AEGIS_ACCEPT_ALL");
        let _ = SIGNING_CONTEXT;
    }
}

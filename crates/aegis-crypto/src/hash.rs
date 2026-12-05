use aegis_codec::{domain_frame, CodecError};
use aegis_primitives::{domain, AlgorithmId, HashPair};
use sha2::{Digest, Sha384};
use sha3::Sha3_384;

use crate::CryptoError;

/// `SHA-384(frame) || SHA3-384(frame)` where `frame` is the domain codec preimage.
///
/// Both digests are checked by callers that compare the full [`HashPair`].
/// Concatenation is not claimed to prove every combined-security property; see
/// the hash-commitment ADR. A single hash is never a consensus id.
pub fn commit(domain_tag: u16, payload: &[u8]) -> Result<HashPair, CryptoError> {
    let framed = domain_frame(domain_tag, payload).map_err(map_codec)?;
    let left = Sha384::digest(&framed);
    let right = Sha3_384::digest(&framed);
    let mut out = [0u8; 96];
    out[..48].copy_from_slice(&left);
    out[48..].copy_from_slice(&right);
    Ok(HashPair::from_bytes(out))
}

pub fn key_id(algorithm: AlgorithmId, public_key: &[u8]) -> Result<HashPair, CryptoError> {
    let mut enc = aegis_codec::Encoder::new();
    enc.u16(algorithm.get());
    enc.bytes(public_key).map_err(map_codec)?;
    commit(domain::KEY, &enc.finish())
}

pub fn policy_id(canonical_policy: &[u8]) -> Result<HashPair, CryptoError> {
    commit(domain::POLICY, canonical_policy)
}

pub fn policy_bind(spend_id: &HashPair, recovery_id: &HashPair) -> Result<HashPair, CryptoError> {
    let mut body = [0u8; 192];
    body[..96].copy_from_slice(spend_id.as_bytes());
    body[96..].copy_from_slice(recovery_id.as_bytes());
    commit(domain::POLICY_BIND, &body)
}

pub fn account_id(descriptor: &[u8]) -> Result<HashPair, CryptoError> {
    commit(domain::ACCOUNT, descriptor)
}

fn map_codec(_: CodecError) -> CryptoError {
    CryptoError::Codec
}

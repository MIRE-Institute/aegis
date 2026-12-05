use aegis_codec::Encoder;
use aegis_primitives::{domain, AlgorithmId, Family, HashPair};

use crate::hash::commit;
use crate::CryptoError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AlgoStatus {
    Active = 1,
    NoNewKeys = 2,
    RecoveryOnly = 3,
    Disabled = 4,
}

#[derive(Clone, Copy, Debug)]
pub struct AlgoInfo {
    pub id: AlgorithmId,
    pub name: &'static str,
    pub family: Family,
    pub pk_len: usize,
    pub sig_len: usize,
    pub status: AlgoStatus,
    pub standard: &'static str,
}

const REGISTRY: &[AlgoInfo] = &[
    AlgoInfo {
        id: AlgorithmId::ML_DSA_65,
        name: "ML-DSA-65",
        family: Family::Lattice,
        pk_len: 1952,
        sig_len: 3309,
        status: AlgoStatus::Active,
        standard: "FIPS 204",
    },
    AlgoInfo {
        id: AlgorithmId::SLH_DSA_SHAKE_192S,
        name: "SLH-DSA-SHAKE-192s",
        family: Family::Hash,
        pk_len: 48,
        sig_len: 16224,
        status: AlgoStatus::Active,
        standard: "FIPS 205",
    },
    AlgoInfo {
        id: AlgorithmId::ML_DSA_87,
        name: "ML-DSA-87",
        family: Family::Lattice,
        pk_len: 2592,
        sig_len: 4627,
        status: AlgoStatus::Disabled,
        standard: "FIPS 204",
    },
    AlgoInfo {
        id: AlgorithmId::SLH_DSA_SHA2_192S,
        name: "SLH-DSA-SHA2-192s",
        family: Family::Hash,
        pk_len: 48,
        sig_len: 16224,
        status: AlgoStatus::Disabled,
        standard: "FIPS 205",
    },
];

pub fn info(id: AlgorithmId) -> Option<&'static AlgoInfo> {
    REGISTRY.iter().find(|item| item.id == id)
}

pub fn require_active(id: AlgorithmId) -> Result<&'static AlgoInfo, CryptoError> {
    match info(id) {
        Some(item) if item.status == AlgoStatus::Active => Ok(item),
        Some(_) | None => Err(CryptoError::Algorithm),
    }
}

/// Canonical registry document. Ids are immutable and sorted. Disabled
/// candidates are reserved here so their ids cannot be recycled later.
pub fn canonical_bytes() -> Result<Vec<u8>, CryptoError> {
    let mut enc = Encoder::new();
    let count = u32::try_from(REGISTRY.len()).map_err(|_| CryptoError::Codec)?;
    enc.u32(count);
    for item in REGISTRY {
        enc.u16(item.id.get());
        enc.u8(item.family as u8);
        enc.u8(item.status as u8);
        let pk = u16::try_from(item.pk_len).map_err(|_| CryptoError::Codec)?;
        let sig = u16::try_from(item.sig_len).map_err(|_| CryptoError::Codec)?;
        enc.u16(pk);
        enc.u16(sig);
        enc.bytes(item.name.as_bytes())
            .map_err(|_| CryptoError::Codec)?;
        enc.bytes(item.standard.as_bytes())
            .map_err(|_| CryptoError::Codec)?;
    }
    Ok(enc.finish())
}

pub fn registry_commitment() -> Result<HashPair, CryptoError> {
    commit(domain::REGISTRY, &canonical_bytes()?)
}

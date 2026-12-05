//! Version-1 authorization policies.
//!
//! The active floor is exactly two keys, threshold two, one from the lattice
//! family and one from the hash family. A second key in the same family does
//! not add a vote. Threshold one is rejected. This is 2-of-2: it tolerates
//! forgery of one family and does not tolerate that family's absence.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use aegis_codec::{CodecError, Decoder, Encoder};
use aegis_crypto::{algorithm_info, key_id, policy_id, AlgoStatus, CryptoError};
use aegis_primitives::{AlgorithmId, Family, HashPair, Role, MAX_PK_LEN, MAX_POLICY_KEYS};

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    #[error("codec: {0}")]
    Codec(#[from] CodecError),
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
    #[error("policy is below the 2-of-2 family floor")]
    Floor,
    #[error("duplicate family in one policy")]
    DuplicateFamily,
    #[error("duplicate key")]
    DuplicateKey,
    #[error("keys are not strictly sorted by key id")]
    Order,
    #[error("key id does not match the public key")]
    KeyId,
    #[error("policy role is not spend or recovery")]
    Role,
    #[error("algorithm is unknown or not active")]
    Algorithm,
    #[error("policy has more than the key cap")]
    TooMany,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyDesc {
    pub key_id: HashPair,
    pub algorithm: AlgorithmId,
    pub public_key: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    role: Role,
    threshold: u8,
    keys: Vec<KeyDesc>,
}

impl Policy {
    /// Build a v1 policy. Keys may arrive in any order; the result is sorted
    /// by key id. The threshold is fixed at 2.
    pub fn seal(role: Role, material: Vec<(AlgorithmId, Vec<u8>)>) -> Result<Self, PolicyError> {
        if !role.is_policy_role() {
            return Err(PolicyError::Role);
        }
        if material.len() > MAX_POLICY_KEYS {
            return Err(PolicyError::TooMany);
        }
        let mut keys = Vec::with_capacity(material.len());
        for (algorithm, public_key) in material {
            let info = algorithm_info(algorithm).ok_or(PolicyError::Algorithm)?;
            if info.status != AlgoStatus::Active {
                return Err(PolicyError::Algorithm);
            }
            if public_key.len() != info.pk_len {
                return Err(PolicyError::Algorithm);
            }
            let key_id = key_id(algorithm, &public_key)?;
            keys.push(KeyDesc {
                key_id,
                algorithm,
                public_key,
            });
        }
        keys.sort_by_key(|key| key.key_id);
        let policy = Self {
            role,
            threshold: 2,
            keys,
        };
        policy.check_floor()?;
        Ok(policy)
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    pub fn keys(&self) -> &[KeyDesc] {
        &self.keys
    }

    pub fn canonical(&self) -> Result<Vec<u8>, PolicyError> {
        let mut enc = Encoder::new();
        self.encode_into(&mut enc)?;
        Ok(enc.finish())
    }

    pub fn id(&self) -> Result<HashPair, PolicyError> {
        Ok(policy_id(&self.canonical()?)?)
    }

    pub fn encode_into(&self, enc: &mut Encoder) -> Result<(), PolicyError> {
        enc.u16(self.role as u16);
        enc.u8(self.threshold);
        let count = u32::try_from(self.keys.len()).map_err(|_| PolicyError::TooMany)?;
        enc.u32(count);
        for key in &self.keys {
            enc.fixed(key.key_id.as_bytes());
            enc.u16(key.algorithm.get());
            enc.bytes(&key.public_key)?;
        }
        Ok(())
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, PolicyError> {
        let role = Role::from_u16(dec.u16()?).ok_or(PolicyError::Role)?;
        if !role.is_policy_role() {
            return Err(PolicyError::Role);
        }
        let threshold = dec.u8()?;
        let count = dec.u32()? as usize;
        if count > MAX_POLICY_KEYS {
            return Err(PolicyError::TooMany);
        }
        let mut keys = Vec::with_capacity(count);
        for _ in 0..count {
            let key_id = HashPair::from_bytes(dec.fixed()?);
            let algorithm = AlgorithmId::new(dec.u16()?);
            let public_key = dec.bytes(MAX_PK_LEN)?.to_vec();
            let info = algorithm_info(algorithm).ok_or(PolicyError::Algorithm)?;
            if info.status != AlgoStatus::Active || public_key.len() != info.pk_len {
                return Err(PolicyError::Algorithm);
            }
            let computed = aegis_crypto::key_id(algorithm, &public_key)?;
            if computed != key_id {
                return Err(PolicyError::KeyId);
            }
            keys.push(KeyDesc {
                key_id,
                algorithm,
                public_key,
            });
        }
        if keys.windows(2).any(|w| w[0].key_id >= w[1].key_id) {
            return Err(PolicyError::Order);
        }
        let policy = Self {
            role,
            threshold,
            keys,
        };
        policy.check_floor()?;
        Ok(policy)
    }

    fn check_floor(&self) -> Result<(), PolicyError> {
        if self.threshold != 2 || self.keys.len() != 2 {
            return Err(PolicyError::Floor);
        }
        let mut families = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for key in &self.keys {
            let info = algorithm_info(key.algorithm).ok_or(PolicyError::Algorithm)?;
            if info.status != AlgoStatus::Active {
                return Err(PolicyError::Algorithm);
            }
            if !families.insert(info.family) {
                return Err(PolicyError::DuplicateFamily);
            }
            if !ids.insert(key.key_id) {
                return Err(PolicyError::DuplicateKey);
            }
        }
        if families != BTreeSet::from([Family::Lattice, Family::Hash]) {
            return Err(PolicyError::Floor);
        }
        Ok(())
    }
}

pub fn key_ids_disjoint(left: &Policy, right: &Policy) -> bool {
    let right_ids: BTreeSet<_> = right.keys.iter().map(|k| k.key_id).collect();
    left.keys.iter().all(|k| !right_ids.contains(&k.key_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_keys() -> Vec<(AlgorithmId, Vec<u8>)> {
        vec![
            (AlgorithmId::ML_DSA_65, vec![0x11; 1952]),
            (AlgorithmId::SLH_DSA_SHAKE_192S, vec![0x22; 48]),
        ]
    }

    #[test]
    fn floor_rejects_single_family_and_disabled_algorithms() {
        let one = vec![(AlgorithmId::ML_DSA_65, vec![0x11; 1952])];
        assert_eq!(
            Policy::seal(Role::Spend, one).unwrap_err(),
            PolicyError::Floor
        );
        let same_family = vec![
            (AlgorithmId::ML_DSA_65, vec![0x11; 1952]),
            (AlgorithmId::ML_DSA_65, vec![0x33; 1952]),
        ];
        assert_eq!(
            Policy::seal(Role::Spend, same_family).unwrap_err(),
            PolicyError::DuplicateFamily
        );
        let disabled = vec![
            (AlgorithmId::ML_DSA_87, vec![0; 2592]),
            (AlgorithmId::SLH_DSA_SHAKE_192S, vec![0x22; 48]),
        ];
        assert_eq!(
            Policy::seal(Role::Recovery, disabled).unwrap_err(),
            PolicyError::Algorithm
        );
    }

    #[test]
    fn canonical_roundtrip_sorts_keys() {
        let mut material = dummy_keys();
        material.reverse();
        let policy = Policy::seal(Role::Spend, material).unwrap();
        assert!(policy.keys()[0].key_id < policy.keys()[1].key_id);
        let bytes = policy.canonical().unwrap();
        let mut dec = Decoder::new(&bytes);
        let back = Policy::decode(&mut dec).unwrap();
        dec.finish().unwrap();
        assert_eq!(policy, back);
        let mut bad = bytes.clone();
        // Swap the two key records by rewriting is hard; appending a byte is enough
        // to show the outer decoder must consume exactly the policy when asked.
        bad.push(0);
        let mut dec = Decoder::new(&bad);
        Policy::decode(&mut dec).unwrap();
        assert_eq!(dec.finish().unwrap_err(), CodecError::Trailing);
    }
}

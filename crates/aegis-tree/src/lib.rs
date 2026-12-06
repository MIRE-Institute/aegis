//! Sorted binary Merkle tree.
//!
//! Leaves are committed in the order supplied by the caller. An odd trailing
//! node is promoted unchanged. It is not duplicated. The leaf index is inside
//! the leaf preimage, and the empty tree has its own domain. Inclusion and
//! adjacency proofs use those same hashes.

#![forbid(unsafe_code)]

use aegis_codec::Encoder;
use aegis_crypto::commit;
use aegis_primitives::{domain, HashPair};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// `sibling_is_right` is true when this node is the left child.
    Sibling {
        hash: HashPair,
        sibling_is_right: bool,
    },
    /// This node had no pair and was lifted to the next level.
    Promote,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub index: u64,
    pub steps: Vec<Step>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Built {
    pub root: HashPair,
    layers: Vec<Vec<HashPair>>,
}

pub fn empty_root() -> HashPair {
    commit(domain::MERKLE_EMPTY, &[]).expect("empty merkle preimage is bounded")
}

pub fn leaf_hash(index: u64, payload: &[u8]) -> Result<HashPair, aegis_crypto::CryptoError> {
    let mut enc = Encoder::new();
    enc.u64(index);
    enc.bytes(payload)
        .map_err(|_| aegis_crypto::CryptoError::Codec)?;
    commit(domain::MERKLE_LEAF, &enc.finish())
}

pub fn parent(left: &HashPair, right: &HashPair) -> HashPair {
    let mut body = [0u8; 192];
    body[..96].copy_from_slice(left.as_bytes());
    body[96..].copy_from_slice(right.as_bytes());
    commit(domain::MERKLE_INTERNAL, &body).expect("internal node preimage is bounded")
}

pub fn build(payloads: &[Vec<u8>]) -> Result<Built, aegis_crypto::CryptoError> {
    if payloads.is_empty() {
        return Ok(Built {
            root: empty_root(),
            layers: Vec::new(),
        });
    }
    let mut leaves = Vec::with_capacity(payloads.len());
    for (index, payload) in payloads.iter().enumerate() {
        leaves.push(leaf_hash(index as u64, payload)?);
    }
    let mut layers = vec![leaves];
    while layers.last().expect("layer exists").len() > 1 {
        let prev = layers.last().expect("layer exists");
        let mut next = Vec::new();
        let mut index = 0;
        while index + 1 < prev.len() {
            next.push(parent(&prev[index], &prev[index + 1]));
            index += 2;
        }
        if index < prev.len() {
            next.push(prev[index]);
        }
        layers.push(next);
    }
    let root = layers.last().expect("root layer")[0];
    Ok(Built { root, layers })
}

pub fn root(payloads: &[Vec<u8>]) -> Result<HashPair, aegis_crypto::CryptoError> {
    let built = build(payloads)?;
    counted_root(&built.root, built.count())
}

pub fn counted_root(raw: &HashPair, count: u64) -> Result<HashPair, aegis_crypto::CryptoError> {
    let mut enc = Encoder::new();
    enc.u64(count);
    enc.fixed(raw.as_bytes());
    commit(domain::MERKLE_COUNT, &enc.finish())
}

impl Built {
    pub fn prove(&self, index: usize) -> Option<Proof> {
        let leaves = self.layers.first()?;
        if index >= leaves.len() {
            return None;
        }
        let mut cursor = index;
        let mut steps = Vec::new();
        for layer in self.layers.iter().take(self.layers.len().saturating_sub(1)) {
            if cursor.is_multiple_of(2) {
                if cursor + 1 < layer.len() {
                    steps.push(Step::Sibling {
                        hash: layer[cursor + 1],
                        sibling_is_right: true,
                    });
                } else {
                    steps.push(Step::Promote);
                }
            } else {
                steps.push(Step::Sibling {
                    hash: layer[cursor - 1],
                    sibling_is_right: false,
                });
            }
            cursor /= 2;
        }
        Some(Proof {
            index: index as u64,
            steps,
        })
    }

    pub fn count(&self) -> u64 {
        self.layers
            .first()
            .map(|layer| layer.len() as u64)
            .unwrap_or(0)
    }
}

pub fn verify(
    root_hash: &HashPair,
    payload: &[u8],
    proof: &Proof,
) -> Result<bool, aegis_crypto::CryptoError> {
    let mut hash = leaf_hash(proof.index, payload)?;
    for step in &proof.steps {
        hash = match step {
            Step::Promote => hash,
            Step::Sibling {
                hash: sibling,
                sibling_is_right: true,
            } => parent(&hash, sibling),
            Step::Sibling {
                hash: sibling,
                sibling_is_right: false,
            } => parent(sibling, &hash),
        };
    }
    Ok(&hash == root_hash)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbsenceProof {
    pub left: Option<(Vec<u8>, Proof)>,
    pub right: Option<(Vec<u8>, Proof)>,
}

impl Built {
    /// Neighbor proof for a missing payload. `payloads` is the same sequence
    /// that was built, in strictly increasing order.
    pub fn prove_absence(&self, payloads: &[Vec<u8>], needle: &[u8]) -> Option<AbsenceProof> {
        if payloads.iter().any(|payload| payload.as_slice() == needle) {
            return None;
        }
        if payloads.is_empty() {
            return Some(AbsenceProof {
                left: None,
                right: None,
            });
        }
        let right = payloads
            .iter()
            .position(|payload| payload.as_slice() > needle);
        let left = match right {
            Some(0) => None,
            Some(index) => Some(index - 1),
            None => Some(payloads.len() - 1),
        };
        Some(AbsenceProof {
            left: match left {
                Some(index) => Some((payloads[index].clone(), self.prove(index)?)),
                None => None,
            },
            right: match right {
                Some(index) => Some((payloads[index].clone(), self.prove(index)?)),
                None => None,
            },
        })
    }
}

pub fn verify_absence(
    raw_root: &HashPair,
    count: u64,
    needle: &[u8],
    proof: &AbsenceProof,
) -> Result<bool, aegis_crypto::CryptoError> {
    if proof.left.is_none() && proof.right.is_none() {
        return Ok(count == 0 && raw_root == &empty_root());
    }
    if let Some((payload, inclusion)) = &proof.left {
        if payload.as_slice() >= needle || !verify(raw_root, payload, inclusion)? {
            return Ok(false);
        }
    }
    if let Some((payload, inclusion)) = &proof.right {
        if payload.as_slice() <= needle || !verify(raw_root, payload, inclusion)? {
            return Ok(false);
        }
    }
    match (&proof.left, &proof.right) {
        (Some((_, left)), Some((_, right))) => Ok(left.index + 1 == right.index),
        (None, Some((_, right))) => Ok(right.index == 0),
        (Some((_, left)), None) => Ok(left.index + 1 == count),
        (None, None) => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payloads(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| vec![i as u8, 0x5a]).collect()
    }

    #[test]
    fn empty_one_two_and_three_leaves_have_distinct_roots() {
        assert_eq!(
            empty_root().to_string(),
            "903b77acbe9262b3c51700b79e714c413676522ea45eb1c16ec91833089fc6a84ded49c4890780c1de67802327de6fe995851f9e3c01ecac9b4228a452aea28cd67a751cc336dcc49d2667ca12589d1b1965489c0ededadab09b5e03e08bf683"
        );
        let empty = root(&[]).unwrap();
        assert_eq!(empty, counted_root(&empty_root(), 0).unwrap());
        assert_ne!(empty, empty_root());
        let one = root(&payloads(1)).unwrap();
        let two = root(&payloads(2)).unwrap();
        let three = root(&payloads(3)).unwrap();
        assert_ne!(empty, one);
        assert_ne!(one, two);
        assert_ne!(two, three);
        // Promoting the third leaf is not the same as duplicating it.
        let promoted = parent(&parent_of_first_pair(), &leaf_of(2));
        assert_eq!(build(&payloads(3)).unwrap().root, promoted);
        let duplicated = parent(&parent_of_first_pair(), &parent(&leaf_of(2), &leaf_of(2)));
        assert_ne!(promoted, duplicated);
    }

    fn leaf_of(index: u64) -> HashPair {
        leaf_hash(index, &[index as u8, 0x5a]).unwrap()
    }

    fn parent_of_first_pair() -> HashPair {
        parent(&leaf_of(0), &leaf_of(1))
    }

    #[test]
    fn inclusion_proofs_cover_every_index_including_the_promoted_leaf() {
        for count in 1..8 {
            let items = payloads(count);
            let built = build(&items).unwrap();
            for (index, payload) in items.iter().enumerate() {
                let proof = built.prove(index).unwrap();
                assert!(verify(&built.root, payload, &proof).unwrap());
                let mut wrong = payload.clone();
                wrong[0] ^= 0xff;
                assert!(!verify(&built.root, &wrong, &proof).unwrap());
            }
        }
    }

    #[test]
    fn absence_is_the_gap_between_sorted_neighbors() {
        let items = payloads(3);
        let built = build(&items).unwrap();
        let missing = built.prove_absence(&items, &[0x10]).unwrap();
        assert!(verify_absence(&built.root, built.count(), &[0x10], &missing).unwrap());
        let between = vec![0x00, 0xff];
        let gap = built.prove_absence(&items, &between).unwrap();
        assert!(verify_absence(&built.root, built.count(), &between, &gap).unwrap());
        assert!(built.prove_absence(&items, &items[1]).is_none());
        let empty = build(&[]).unwrap();
        let proof = empty.prove_absence(&[], &[1]).unwrap();
        assert!(verify_absence(&empty.root, 0, &[1], &proof).unwrap());
    }
}

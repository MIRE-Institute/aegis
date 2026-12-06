//! Dev-only checks. This crate is not linked into the `aegis` binary.
//! Forgery tests use real signatures from a possessed key. They do not install
//! a verifier that returns true.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fam {
    Lattice,
    Hash,
    /// Abstract third family. Not registered in protocol version 1.
    Other,
}

/// Authorization predicate. A family contributes at most one vote.
pub fn authorized(members: &[Fam], threshold: usize, signed: &[Fam]) -> bool {
    let mut votes = BTreeSet::new();
    for family in signed {
        if !members.contains(family) {
            return false;
        }
        if !votes.insert(*family) {
            return false;
        }
    }
    votes.len() >= threshold
}

pub fn adversary_authorizes(
    members: &[Fam],
    threshold: usize,
    compromised: &BTreeSet<Fam>,
) -> bool {
    let signed: Vec<Fam> = members
        .iter()
        .copied()
        .filter(|family| compromised.contains(family))
        .collect();
    authorized(members, threshold, &signed)
}

pub fn honest_authorizes(members: &[Fam], threshold: usize, unavailable: &BTreeSet<Fam>) -> bool {
    let signed: Vec<Fam> = members
        .iter()
        .copied()
        .filter(|family| !unavailable.contains(family))
        .collect();
    authorized(members, threshold, &signed)
}

#[cfg(test)]
fn subsets(families: &[Fam]) -> Vec<BTreeSet<Fam>> {
    let n = families.len();
    let mut out = Vec::new();
    for mask in 0..(1u32 << n) {
        let mut set = BTreeSet::new();
        for (index, family) in families.iter().enumerate() {
            if mask & (1 << index) != 0 {
                set.insert(*family);
            }
        }
        out.push(set);
    }
    out
}

#[cfg(test)]
mod model {
    use super::*;

    #[test]
    fn two_of_two_blocks_one_compromised_family_and_loses_availability() {
        let members = [Fam::Lattice, Fam::Hash];
        for compromised in subsets(&members) {
            let can = adversary_authorizes(&members, 2, &compromised);
            assert_eq!(can, compromised.len() >= 2, "{compromised:?}");
            let available = honest_authorizes(&members, 2, &compromised);
            assert_eq!(available, compromised.is_empty(), "{compromised:?}");
        }
    }

    #[test]
    fn abstract_two_of_three_survives_one_family_fault() {
        let members = [Fam::Lattice, Fam::Hash, Fam::Other];
        for fault in subsets(&members) {
            if fault.len() == 1 {
                assert!(!adversary_authorizes(&members, 2, &fault));
                assert!(honest_authorizes(&members, 2, &fault));
            }
            if fault.len() >= 2 {
                assert!(adversary_authorizes(&members, 2, &fault));
            }
        }
        // A threshold of one would fail the property above. Lock the predicate
        // against that bug.
        assert!(authorized(&members, 1, &[Fam::Lattice]));
        assert!(!authorized(&members, 2, &[Fam::Lattice, Fam::Lattice]));
    }

    #[test]
    fn spend_family_compromise_does_not_skip_the_recovery_policy() {
        let spend = [Fam::Lattice, Fam::Hash];
        let recovery = [Fam::Lattice, Fam::Hash];
        let lattice_only = BTreeSet::from([Fam::Lattice]);
        assert!(adversary_authorizes(
            &spend,
            2,
            &BTreeSet::from([Fam::Lattice, Fam::Hash])
        ));
        assert!(!adversary_authorizes(&recovery, 2, &lattice_only));
        let _ = spend;
    }
}

#[cfg(test)]
mod scenario {
    use std::time::{SystemTime, UNIX_EPOCH};

    use aegis_crypto::{MlDsaKey, SlhKey};
    use aegis_ledger::{
        apply, establish, link, prepare, seal_prepared, signing_message, ConsensusParams, Draft,
        GenesisSpec, LedgerError, PreparedTx, Witness,
    };
    use aegis_policy::Policy;
    use aegis_primitives::{AlgorithmId, Amount, HashPair, Role, DEVNET_NETWORK_ID};
    use aegis_state::{FeeSchedule, LedgerState, Status, DEVNET_TIMELOCK};
    use aegis_storage::Store;

    struct Key {
        algorithm: AlgorithmId,
        public: Vec<u8>,
        signer: Signer,
    }

    enum Signer {
        Ml(Box<MlDsaKey>),
        Sl(Box<SlhKey>),
    }

    impl Key {
        fn mldsa() -> Self {
            let key = MlDsaKey::generate().unwrap();
            Self {
                algorithm: AlgorithmId::ML_DSA_65,
                public: key.public_key().to_vec(),
                signer: Signer::Ml(Box::new(key)),
            }
        }

        fn slh() -> Self {
            let key = SlhKey::generate().unwrap();
            Self {
                algorithm: AlgorithmId::SLH_DSA_SHAKE_192S,
                public: key.public_key().to_vec(),
                signer: Signer::Sl(Box::new(key)),
            }
        }

        fn id(&self) -> HashPair {
            aegis_crypto::key_id(self.algorithm, &self.public).unwrap()
        }

        fn sign(&self, message: &[u8]) -> Vec<u8> {
            match &self.signer {
                Signer::Ml(key) => key.sign(message).unwrap(),
                Signer::Sl(key) => key.sign(message).unwrap(),
            }
        }
    }

    struct Ring {
        keys: Vec<Key>,
    }

    impl Ring {
        fn policy(&self, role: Role, lattice: usize, hash: usize) -> Policy {
            Policy::seal(
                role,
                vec![
                    (
                        self.keys[lattice].algorithm,
                        self.keys[lattice].public.clone(),
                    ),
                    (self.keys[hash].algorithm, self.keys[hash].public.clone()),
                ],
            )
            .unwrap()
        }

        fn seal(&self, prepared: &PreparedTx, corrupt_slh: bool, omit_slh: bool) -> Vec<u8> {
            let mut witnesses = Vec::new();
            for required in &prepared.required {
                if omit_slh && required.algorithm == AlgorithmId::SLH_DSA_SHAKE_192S {
                    continue;
                }
                let key = self
                    .keys
                    .iter()
                    .find(|key| key.id() == required.key_id)
                    .expect("missing test key");
                let mut signature =
                    key.sign(&signing_message(required.role, &prepared.intent_bytes));
                if corrupt_slh && required.algorithm == AlgorithmId::SLH_DSA_SHAKE_192S {
                    signature[0] ^= 0xff;
                }
                witnesses.push(Witness {
                    role: required.role,
                    key_id: required.key_id,
                    algorithm: required.algorithm,
                    signature,
                });
            }
            seal_prepared(prepared, witnesses).unwrap()
        }
    }

    fn apply_ok(state: &LedgerState, bytes: &[u8]) -> LedgerState {
        let next = apply(state, bytes).unwrap().state;
        assert_eq!(next.issued_supply(), state.issued_supply());
        next
    }

    #[test]
    fn m1_real_signatures_recovery_and_restart() {
        let mut ring = Ring {
            keys: vec![Key::mldsa(), Key::slh(), Key::mldsa(), Key::slh()],
        };
        let spend = ring.policy(Role::Spend, 0, 1);
        let recovery = ring.policy(Role::Recovery, 2, 3);
        let salt = [7u8; 32];
        let preimage =
            aegis_state::descriptor(&DEVNET_NETWORK_ID, &salt, &spend, &recovery).unwrap();
        let mut pops = Vec::new();
        for (role, policy) in [(Role::PopSpend, &spend), (Role::PopRecovery, &recovery)] {
            for key_desc in policy.keys() {
                let key = ring
                    .keys
                    .iter()
                    .find(|key| key.id() == key_desc.key_id)
                    .unwrap();
                pops.push(Witness {
                    role,
                    key_id: key_desc.key_id,
                    algorithm: key_desc.algorithm,
                    signature: key.sign(&signing_message(role, &preimage)),
                });
            }
        }
        let established = establish(GenesisSpec {
            network_id: DEVNET_NETWORK_ID,
            timelock: DEVNET_TIMELOCK,
            fees: FeeSchedule {
                base: 7,
                ..FeeSchedule::ZERO
            },
            allocation: Amount::new(1_000_000),
            salt,
            spend,
            recovery,
            pops,
            consensus: ConsensusParams::devnet(),
        })
        .unwrap();
        let mut state = established.state;
        let treasury = established.treasury;

        ring.keys
            .extend([Key::mldsa(), Key::slh(), Key::mldsa(), Key::slh()]);
        let created = prepare(
            &state,
            Draft::CreateAccount {
                funding: treasury,
                salt: [9u8; 32],
                endowment: Amount::new(5_000),
                spend: ring.policy(Role::Spend, 4, 5),
                recovery: ring.policy(Role::Recovery, 6, 7),
                expiry_height: 100,
            },
        )
        .unwrap();
        state = apply_ok(&state, &ring.seal(&created, false, false));
        let account_b = state
            .accounts()
            .map(|account| account.id())
            .find(|id| *id != treasury)
            .unwrap();
        assert_eq!(state.account(account_b).unwrap().balance().atomic(), 5_000);

        let transfer = prepare(
            &state,
            Draft::Transfer {
                from: account_b,
                to: treasury,
                amount: Amount::new(100),
                expiry_height: 100,
            },
        )
        .unwrap();
        let tx = ring.seal(&transfer, false, false);
        state = apply_ok(&state, &tx);
        assert_eq!(state.account(account_b).unwrap().balance().atomic(), 4_893);
        assert_eq!(state.account(account_b).unwrap().nonce(), 1);
        assert_eq!(apply(&state, &tx).unwrap_err(), LedgerError::Nonce);

        let again = prepare(
            &state,
            Draft::Transfer {
                from: account_b,
                to: treasury,
                amount: Amount::new(1),
                expiry_height: 100,
            },
        )
        .unwrap();
        assert_eq!(
            apply(&state, &ring.seal(&again, false, true)).unwrap_err(),
            LedgerError::AuthSet
        );
        assert_eq!(
            apply(&state, &ring.seal(&again, true, false)).unwrap_err(),
            LedgerError::Signature
        );
        assert_eq!(state.account(account_b).unwrap().balance().atomic(), 4_893);

        let stale = ring.seal(&again, false, false);
        ring.keys.extend([Key::mldsa(), Key::slh()]);
        let rotated = prepare(
            &state,
            Draft::RotateSpend {
                subject: account_b,
                new_policy: ring.policy(Role::Spend, 8, 9),
                expiry_height: 100,
            },
        )
        .unwrap();
        state = apply_ok(&state, &ring.seal(&rotated, false, false));
        assert_eq!(
            apply(&state, &stale).unwrap_err(),
            LedgerError::PolicyVersion
        );

        let replacement = {
            ring.keys.extend([Key::mldsa(), Key::slh()]);
            ring.policy(Role::Spend, 10, 11)
        };
        let initiate = prepare(
            &state,
            Draft::InitiateRecovery {
                subject: account_b,
                new_spend: replacement.clone(),
                expiry_height: 1_440,
            },
        )
        .unwrap();
        state = apply_ok(&state, &ring.seal(&initiate, false, false));
        assert_eq!(state.account(account_b).unwrap().status(), Status::Frozen);
        let spend_while_frozen = prepare(
            &state,
            Draft::Transfer {
                from: account_b,
                to: treasury,
                amount: Amount::new(1),
                expiry_height: 1_440,
            },
        );
        assert_eq!(spend_while_frozen.unwrap_err(), LedgerError::Status);

        let cancel = prepare(
            &state,
            Draft::CancelRecovery {
                subject: account_b,
                expiry_height: 1_440,
            },
        )
        .unwrap();
        state = apply_ok(&state, &ring.seal(&cancel, false, false));
        assert_eq!(state.account(account_b).unwrap().status(), Status::Active);

        let initiate = prepare(
            &state,
            Draft::InitiateRecovery {
                subject: account_b,
                new_spend: replacement,
                expiry_height: 1_440,
            },
        )
        .unwrap();
        state = apply_ok(&state, &ring.seal(&initiate, false, false));
        let early = prepare(
            &state,
            Draft::FinalizeRecovery {
                subject: account_b,
                expiry_height: 1_440,
            },
        );
        assert_eq!(early.unwrap_err(), LedgerError::Timelock);
        // Empty height steps. The signature scenario does not grind proof of work.
        // Competing-chain tests in aegis-chain mine real blocks.
        for _ in 0..DEVNET_TIMELOCK {
            state.advance_for_block().unwrap();
        }
        let finalize = prepare(
            &state,
            Draft::FinalizeRecovery {
                subject: account_b,
                expiry_height: state.height() + 100,
            },
        )
        .unwrap();
        state = apply_ok(&state, &ring.seal(&finalize, false, false));
        assert_eq!(state.account(account_b).unwrap().status(), Status::Active);
        assert_eq!(
            state.account(account_b).unwrap().spend().id().unwrap(),
            ring.policy(Role::Spend, 10, 11).id().unwrap()
        );

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("aegis-m1-{nanos}"));
        let store = Store::create(&dir, &established.genesis_bytes, &state).unwrap();
        let (_reopened, genesis_bytes, loaded, _tip) = Store::open(&dir).unwrap();
        link(&genesis_bytes, &loaded).unwrap();
        assert_eq!(loaded.encode().unwrap(), state.encode().unwrap());
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

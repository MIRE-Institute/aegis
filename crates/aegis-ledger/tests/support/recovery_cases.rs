// Shared only by the isolated unit-test harness and ordinary-library tests.
// The parent supplies `ledger`; this file has no verifier injection mechanism.
use super::ledger::{apply, prepare, seal, signing_message, Draft, PreparedTx, Witness};
use aegis_crypto::{MlDsaKey, SlhKey};
use aegis_policy::Policy;
use aegis_primitives::{AlgorithmId, Amount, HashPair, Role, DEVNET_NETWORK_ID};
use aegis_state::{derive_account_id, Account, FeeSchedule, LedgerState, Status, DEVNET_TIMELOCK};

struct Keys {
    lattice: MlDsaKey,
    hash: SlhKey,
}

impl Keys {
    fn generate() -> Self {
        Self {
            lattice: MlDsaKey::generate().unwrap(),
            hash: SlhKey::generate().unwrap(),
        }
    }

    fn policy(&self, role: Role) -> Policy {
        Policy::seal(
            role,
            vec![
                (AlgorithmId::ML_DSA_65, self.lattice.public_key().to_vec()),
                (
                    AlgorithmId::SLH_DSA_SHAKE_192S,
                    self.hash.public_key().to_vec(),
                ),
            ],
        )
        .unwrap()
    }
}

fn sign(prepared: &PreparedTx, keys: &[&Keys]) -> Vec<Witness> {
    prepared
        .required
        .iter()
        .map(|required| {
            let message = signing_message(required.role, &prepared.intent_bytes);
            let signature = match required.algorithm {
                AlgorithmId::ML_DSA_65 => keys
                    .iter()
                    .find(|key| key.lattice.public_key().as_slice() == required.public_key)
                    .expect("fixture lattice key")
                    .lattice
                    .sign(&message)
                    .unwrap(),
                AlgorithmId::SLH_DSA_SHAKE_192S => keys
                    .iter()
                    .find(|key| key.hash.public_key().as_slice() == required.public_key)
                    .expect("fixture hash key")
                    .hash
                    .sign(&message)
                    .unwrap(),
                _ => panic!("unexpected fixture algorithm"),
            };
            Witness {
                role: required.role,
                key_id: required.key_id,
                algorithm: required.algorithm,
                signature,
            }
        })
        .collect()
}

pub(super) struct Case {
    pub name: &'static str,
    pub state: LedgerState,
    pub prepared: PreparedTx,
    pub valid: Vec<Witness>,
    pub expected: LedgerState,
    before: Vec<u8>,
    commitment: HashPair,
}

impl Case {
    fn new(name: &'static str, state: LedgerState, draft: Draft, keys: &[&Keys]) -> Self {
        let prepared = prepare(&state, draft).unwrap();
        let valid = sign(&prepared, keys);
        let bytes = seal(&prepared.intent, valid.clone()).unwrap();
        let before = state.encode().unwrap();
        let commitment = state.commitment().unwrap();
        // An ordinary all-valid application verifies every required signature.
        let expected = apply(&state, &bytes).unwrap().state;
        assert_eq!(state.encode().unwrap(), before);
        assert_ne!(expected.commitment().unwrap(), commitment);
        let id = prepared.intent.subject;
        assert_eq!(
            expected.account(id).unwrap().nonce(),
            state.account(id).unwrap().nonce() + 1
        );
        assert_eq!(
            expected.account(id).unwrap().policy_version(),
            state.account(id).unwrap().policy_version() + 1
        );
        assert_eq!(
            expected.account(id).unwrap().balance(),
            state.account(id).unwrap().balance()
        );
        Self {
            name,
            state,
            prepared,
            valid,
            expected,
            before,
            commitment,
        }
    }

    pub fn invalid_bytes(&self, target: usize, compromised: Option<AlgorithmId>) -> Vec<u8> {
        let mut witnesses = self.valid.clone();
        for (index, witness) in witnesses.iter_mut().enumerate() {
            if index == target || compromised == Some(witness.algorithm) {
                witness.signature.fill(0);
            }
            assert_eq!(
                witness.signature.len(),
                aegis_crypto::algorithm_info(witness.algorithm)
                    .unwrap()
                    .sig_len
            );
        }
        let required = &self.prepared.required[target];
        let message = signing_message(required.role, &self.prepared.intent_bytes);
        assert_eq!(
            aegis_crypto::verify(
                required.algorithm,
                &required.public_key,
                &message,
                &witnesses[target].signature
            ),
            Err(aegis_crypto::CryptoError::BadSignature),
        );
        seal(&self.prepared.intent, witnesses).unwrap()
    }

    pub fn assert_unchanged(&self) {
        // Includes every account, balance, nonce, policy version/bind, status,
        // pending replacement policy/unlock height, height and fee state.
        assert_eq!(self.state.encode().unwrap(), self.before, "{}", self.name);
        assert_eq!(
            self.state.commitment().unwrap(),
            self.commitment,
            "{}",
            self.name
        );
    }
}

pub(super) fn cases() -> Vec<Case> {
    let spend_keys = Keys::generate();
    let recovery_keys = Keys::generate();
    let replacement_keys = Keys::generate();
    let keys = [&spend_keys, &recovery_keys, &replacement_keys];
    let spend = spend_keys.policy(Role::Spend);
    let recovery = recovery_keys.policy(Role::Recovery);
    let new_spend = replacement_keys.policy(Role::Spend);
    let new_recovery = replacement_keys.policy(Role::Recovery);
    let id = derive_account_id(&DEVNET_NETWORK_ID, &[0x42; 32], &spend, &recovery).unwrap();
    let account =
        Account::genesis(id, Amount::new(1_000), spend.clone(), recovery.clone()).unwrap();
    // Deliberate structural genesis fixture; these tests concern transition
    // authorization, not genesis enrollment or chain mining.
    let state = LedgerState::from_accounts(
        DEVNET_NETWORK_ID,
        DEVNET_TIMELOCK,
        FeeSchedule::ZERO,
        id,
        HashPair::from_bytes([0x43; 96]),
        vec![account],
    )
    .unwrap();

    let rotate_recovery = Case::new(
        "rotate recovery",
        state.clone(),
        Draft::RotateRecovery {
            subject: id,
            new_policy: new_recovery.clone(),
            expiry_height: 20,
        },
        &keys,
    );
    assert_eq!(
        rotate_recovery.expected.account(id).unwrap().recovery(),
        &new_recovery
    );
    assert_eq!(
        rotate_recovery.expected.account(id).unwrap().spend(),
        &spend
    );
    assert_eq!(
        rotate_recovery.expected.account(id).unwrap().status(),
        Status::Active
    );
    assert!(rotate_recovery
        .expected
        .account(id)
        .unwrap()
        .pending()
        .is_none());

    let rotate_spend = Case::new(
        "rotate spend possession",
        state.clone(),
        Draft::RotateSpend {
            subject: id,
            new_policy: new_spend.clone(),
            expiry_height: 20,
        },
        &keys,
    );
    assert_eq!(
        rotate_spend.expected.account(id).unwrap().spend(),
        &new_spend
    );
    assert_eq!(
        rotate_spend.expected.account(id).unwrap().recovery(),
        &recovery
    );

    let initiate = prepare(
        &state,
        Draft::InitiateRecovery {
            subject: id,
            new_spend: new_spend.clone(),
            expiry_height: 20,
        },
    )
    .unwrap();
    let bytes = seal(&initiate.intent, sign(&initiate, &keys)).unwrap();
    let frozen = apply(&state, &bytes).unwrap().state;
    assert_eq!(frozen.account(id).unwrap().status(), Status::Frozen);
    assert_eq!(
        frozen.account(id).unwrap().pending().unwrap().spend,
        new_spend
    );

    let cancel = Case::new(
        "cancel recovery",
        frozen.clone(),
        Draft::CancelRecovery {
            subject: id,
            expiry_height: 20,
        },
        &keys,
    );
    assert_eq!(
        cancel.expected.account(id).unwrap().status(),
        Status::Active
    );
    assert!(cancel.expected.account(id).unwrap().pending().is_none());
    assert_eq!(cancel.expected.account(id).unwrap().spend(), &spend);
    assert_eq!(cancel.expected.account(id).unwrap().recovery(), &recovery);

    let mut matured = frozen;
    for _ in 0..DEVNET_TIMELOCK {
        matured.advance_for_block().unwrap();
    }
    let expiry_height = matured.height() + 20;
    let finalize = Case::new(
        "finalize recovery possession",
        matured,
        Draft::FinalizeRecovery {
            subject: id,
            expiry_height,
        },
        &keys,
    );
    assert_eq!(
        finalize.expected.account(id).unwrap().status(),
        Status::Active
    );
    assert!(finalize.expected.account(id).unwrap().pending().is_none());
    assert_eq!(finalize.expected.account(id).unwrap().spend(), &new_spend);
    assert_eq!(finalize.expected.account(id).unwrap().recovery(), &recovery);

    vec![rotate_recovery, rotate_spend, cancel, finalize]
}

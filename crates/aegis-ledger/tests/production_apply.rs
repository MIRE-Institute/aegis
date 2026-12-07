//! The library linked here is not built with `cfg(test)`.
//!
//! A full-length invalid signature must still fail, including when the process
//! environment asks for a fault. The unit-test skip is not in this artifact.

use aegis_crypto::fault_injection_compiled_in;
use aegis_ledger::Witness;
use aegis_ledger::{apply, prepare, seal, Draft, LedgerError};
use aegis_policy::Policy;
use aegis_primitives::{AlgorithmId, Amount, HashPair, Role, DEVNET_NETWORK_ID};
use aegis_state::{derive_account_id, Account, FeeSchedule, LedgerState, DEVNET_TIMELOCK};

#[test]
fn production_apply_rejects_full_length_garbage_for_both_families() {
    assert!(!fault_injection_compiled_in());
    std::env::set_var("AEGIS_FAULT_INJECTION", "both");
    std::env::set_var("AEGIS_ACCEPT_ALL", "1");
    let spend_lattice = aegis_crypto::MlDsaKey::generate().unwrap();
    let spend_hash = aegis_crypto::SlhKey::generate().unwrap();
    let recovery_lattice = aegis_crypto::MlDsaKey::generate().unwrap();
    let recovery_hash = aegis_crypto::SlhKey::generate().unwrap();
    let spend = Policy::seal(
        Role::Spend,
        vec![
            (AlgorithmId::ML_DSA_65, spend_lattice.public_key().to_vec()),
            (
                AlgorithmId::SLH_DSA_SHAKE_192S,
                spend_hash.public_key().to_vec(),
            ),
        ],
    )
    .unwrap();
    let recovery = Policy::seal(
        Role::Recovery,
        vec![
            (
                AlgorithmId::ML_DSA_65,
                recovery_lattice.public_key().to_vec(),
            ),
            (
                AlgorithmId::SLH_DSA_SHAKE_192S,
                recovery_hash.public_key().to_vec(),
            ),
        ],
    )
    .unwrap();
    let id = derive_account_id(&DEVNET_NETWORK_ID, &[8u8; 32], &spend, &recovery).unwrap();
    let account = Account::genesis(id, Amount::new(1_000), spend, recovery).unwrap();
    let mut state = LedgerState::from_accounts(
        DEVNET_NETWORK_ID,
        DEVNET_TIMELOCK,
        FeeSchedule::ZERO,
        id,
        HashPair::from_bytes([4u8; 96]),
        vec![account],
    )
    .unwrap();
    let other_spend = policy(Role::Spend, 0x61);
    let other_recovery = policy(Role::Recovery, 0x71);
    let other = derive_account_id(
        &DEVNET_NETWORK_ID,
        &[2u8; 32],
        &other_spend,
        &other_recovery,
    )
    .unwrap();
    state
        .effect_create(
            id,
            Account::genesis(other, Amount::ZERO, other_spend, other_recovery).unwrap(),
            Amount::new(10),
            0,
        )
        .unwrap();
    let before = state.commitment().unwrap();
    let balance = state.account(id).unwrap().balance().atomic();
    let nonce = state.account(id).unwrap().nonce();
    let spend_id = state.account(id).unwrap().spend().id().unwrap();
    let prepared = prepare(
        &state,
        Draft::Transfer {
            from: id,
            to: other,
            amount: Amount::new(1),
            expiry_height: 20,
        },
    )
    .unwrap();
    let witnesses: Vec<_> = prepared
        .required
        .iter()
        .map(|signer| Witness {
            role: signer.role,
            key_id: signer.key_id,
            algorithm: signer.algorithm,
            signature: vec![
                0u8;
                aegis_crypto::algorithm_info(signer.algorithm)
                    .unwrap()
                    .sig_len
            ],
        })
        .collect();
    let bytes = seal(&prepared.intent, witnesses).unwrap();
    assert_eq!(apply(&state, &bytes).unwrap_err(), LedgerError::Signature);
    assert_eq!(state.account(id).unwrap().balance().atomic(), balance);
    assert_eq!(state.account(id).unwrap().nonce(), nonce);
    assert_eq!(state.account(id).unwrap().spend().id().unwrap(), spend_id);
    assert_eq!(state.commitment().unwrap(), before);
    assert_eq!(balance, 990);
    assert_eq!(nonce, 1);
    std::env::remove_var("AEGIS_FAULT_INJECTION");
    std::env::remove_var("AEGIS_ACCEPT_ALL");
}

fn policy(role: Role, mark: u8) -> Policy {
    Policy::seal(
        role,
        vec![
            (AlgorithmId::ML_DSA_65, vec![mark; 1952]),
            (
                AlgorithmId::SLH_DSA_SHAKE_192S,
                vec![mark.wrapping_add(9); 48],
            ),
        ],
    )
    .unwrap()
}

use aegis_crypto::{MlDsaKey, SlhKey};
use aegis_ledger::{
    apply, prepare, seal, serialize_genesis, signing_message, ConsensusParams, Draft, GenesisSpec,
    Witness,
};
use aegis_policy::Policy;
use aegis_primitives::{AlgorithmId, Amount, HashPair, Role, DEVNET_NETWORK_ID};
use aegis_state::{derive_account_id, Account, FeeSchedule, LedgerState, DEVNET_TIMELOCK};

pub struct Fixture {
    pub genesis: Vec<u8>,
    pub state: LedgerState,
    pub sender: HashPair,
    pub recipient: HashPair,
    pub transactions: Vec<Vec<u8>>,
    pub variants: Vec<Vec<u8>>,
    pub dependency: Option<Vec<u8>>,
}

pub fn fixture() -> Fixture {
    make_fixture(false, false)
}

pub fn fixture_with_variants() -> Fixture {
    make_fixture(true, false)
}

pub fn fixture_with_dependency() -> Fixture {
    make_fixture(false, true)
}

fn make_fixture(variants: bool, dependency: bool) -> Fixture {
    let ml = MlDsaKey::generate().unwrap();
    let slh = SlhKey::generate().unwrap();
    let recovery_ml = MlDsaKey::generate().unwrap();
    let recovery_slh = SlhKey::generate().unwrap();
    let spend = Policy::seal(
        Role::Spend,
        vec![
            (AlgorithmId::ML_DSA_65, ml.public_key().to_vec()),
            (AlgorithmId::SLH_DSA_SHAKE_192S, slh.public_key().to_vec()),
        ],
    )
    .unwrap();
    let recovery = Policy::seal(
        Role::Recovery,
        vec![
            (AlgorithmId::ML_DSA_65, recovery_ml.public_key().to_vec()),
            (
                AlgorithmId::SLH_DSA_SHAKE_192S,
                recovery_slh.public_key().to_vec(),
            ),
        ],
    )
    .unwrap();
    let mut salt = [0x74; 32];
    let mut recipient_salt = [0x75; 32];
    if dependency
        && derive_account_id(&DEVNET_NETWORK_ID, &salt, &spend, &recovery).unwrap()
            < derive_account_id(&DEVNET_NETWORK_ID, &recipient_salt, &spend, &recovery).unwrap()
    {
        std::mem::swap(&mut salt, &mut recipient_salt);
    }
    let (genesis, commitment) = serialize_genesis(&GenesisSpec {
        network_id: DEVNET_NETWORK_ID,
        timelock: DEVNET_TIMELOCK,
        fees: FeeSchedule::ZERO,
        allocation: Amount::new(1_000),
        salt,
        spend: spend.clone(),
        recovery: recovery.clone(),
        pops: Vec::new(),
        consensus: ConsensusParams::devnet(),
    })
    .unwrap();
    let sender = derive_account_id(&DEVNET_NETWORK_ID, &salt, &spend, &recovery).unwrap();
    let recipient =
        derive_account_id(&DEVNET_NETWORK_ID, &recipient_salt, &spend, &recovery).unwrap();
    // Trusted structural genesis. All later transfer witnesses are real signatures.
    let state = LedgerState::from_accounts(
        DEVNET_NETWORK_ID,
        DEVNET_TIMELOCK,
        FeeSchedule::ZERO,
        sender,
        commitment,
        vec![
            Account::genesis(sender, Amount::new(1_000), spend.clone(), recovery.clone()).unwrap(),
            Account::genesis(recipient, Amount::ZERO, spend, recovery).unwrap(),
        ],
    )
    .unwrap();
    let mut alternatives = Vec::new();
    if variants {
        for amount in [1, 2] {
            let prepared = prepare(
                &state,
                Draft::Transfer {
                    from: sender,
                    to: recipient,
                    amount: Amount::new(amount),
                    expiry_height: 400,
                },
            )
            .unwrap();
            let witnesses = prepared
                .required
                .iter()
                .map(|r| {
                    let message = signing_message(r.role, &prepared.intent_bytes);
                    Witness {
                        role: r.role,
                        key_id: r.key_id,
                        algorithm: r.algorithm,
                        signature: if r.algorithm == AlgorithmId::ML_DSA_65 {
                            ml.sign(&message).unwrap()
                        } else {
                            slh.sign(&message).unwrap()
                        },
                    }
                })
                .collect();
            alternatives.push(seal(&prepared.intent, witnesses).unwrap());
        }
    }
    let mut planning = state.clone();
    let mut transactions = Vec::new();
    for _ in 0..2 {
        let prepared = prepare(
            &planning,
            Draft::Transfer {
                from: sender,
                to: recipient,
                amount: Amount::new(1),
                expiry_height: 400,
            },
        )
        .unwrap();
        let witnesses = prepared
            .required
            .iter()
            .map(|r| {
                let message = signing_message(r.role, &prepared.intent_bytes);
                Witness {
                    role: r.role,
                    key_id: r.key_id,
                    algorithm: r.algorithm,
                    signature: if r.algorithm == AlgorithmId::ML_DSA_65 {
                        ml.sign(&message).unwrap()
                    } else {
                        slh.sign(&message).unwrap()
                    },
                }
            })
            .collect();
        let tx = seal(&prepared.intent, witnesses).unwrap();
        planning = apply(&planning, &tx).unwrap().state;
        transactions.push(tx);
    }
    let dependency = if dependency {
        assert!(recipient < sender);
        let funded = apply(&state, &transactions[0]).unwrap().state;
        let prepared = prepare(
            &funded,
            Draft::Transfer {
                from: recipient,
                to: sender,
                amount: Amount::new(1),
                expiry_height: 400,
            },
        )
        .unwrap();
        let witnesses = prepared
            .required
            .iter()
            .map(|r| {
                let message = signing_message(r.role, &prepared.intent_bytes);
                Witness {
                    role: r.role,
                    key_id: r.key_id,
                    algorithm: r.algorithm,
                    signature: if r.algorithm == AlgorithmId::ML_DSA_65 {
                        ml.sign(&message).unwrap()
                    } else {
                        slh.sign(&message).unwrap()
                    },
                }
            })
            .collect();
        Some(seal(&prepared.intent, witnesses).unwrap())
    } else {
        None
    };
    Fixture {
        genesis,
        state,
        sender,
        recipient,
        transactions,
        variants: alternatives,
        dependency,
    }
}

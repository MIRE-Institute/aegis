//! Operation-lifecycle faults. Production has no selectable save callback.
use super::*;
use aegis_crypto::{MlDsaKey, SlhKey};
use aegis_ledger::{
    prepare, seal, serialize_genesis, signing_message, Draft, GenesisSpec, Witness,
};
use aegis_policy::Policy;
use aegis_primitives::{AlgorithmId, Amount, Role, DEVNET_NETWORK_ID};
use aegis_state::{derive_account_id, Account, FeeSchedule, DEVNET_TIMELOCK};

fn scratch(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "aegis-uncertain-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn signed_fixture() -> (Vec<u8>, LedgerState, HashPair, HashPair, Vec<u8>) {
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
    let salt = [0x72; 32];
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
    let recipient = derive_account_id(&DEVNET_NETWORK_ID, &[0x73; 32], &spend, &recovery).unwrap();
    // Trusted structural genesis; transfer signatures use ordinary real keys.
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
    let prepared = prepare(
        &state,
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
    (genesis, state, sender, recipient, tx)
}

#[test]
fn uncertain_commit_restart_and_identical_signed_retry_apply_at_most_once() {
    let (genesis, state, sender, recipient, tx) = signed_fixture();
    for stage in 0..4 {
        let home = scratch(&stage.to_string());
        let mut chain = Chain::initialize(&home, &genesis, &state).unwrap();
        let old_tip = chain.tip_id();
        let bytes = chain
            .assemble(
                old_tip,
                chain.scheduled_time(old_tip).unwrap(),
                sender,
                std::slice::from_ref(&tx),
                0,
            )
            .unwrap();
        let id = Header::parse(&bytes).unwrap().id();
        let err = chain
            .ingest_with(bytes.clone(), None, |chain| {
                let record = &chain.records[&id];
                let name = hex_encode(id.as_bytes());
                if stage >= 1 {
                    chain.write_blob("blocks", &name, &record.bytes)?;
                }
                if stage >= 2 {
                    chain.write_blob("snapshots", &name, &record.post_state.encode()?)?;
                }
                if stage == 3 {
                    chain.save()?;
                }
                Err(StoreError::Io(std::io::Error::other(
                    "injected operation acknowledgement loss",
                ))
                .into())
            })
            .unwrap_err();
        assert!(matches!(err,ChainError::PersistenceUncertain { id: failed,.. } if failed==id));
        assert!(!chain.storage_ready());
        assert_eq!(chain.tip_id(), old_tip);
        assert_eq!(chain.cumulative_work(), Work::ZERO);
        assert!(chain.state().encode().unwrap() == state.encode().unwrap());
        assert!(chain.block_bytes(id).is_none());
        assert!(matches!(
            chain.mine(vec![tx.clone()], sender),
            Err(ChainError::StorageUnavailable)
        ));
        assert!(matches!(
            chain.ingest(bytes.clone(), None),
            Err(ChainError::StorageUnavailable)
        ));
        let mut reopened = Chain::open(&home).unwrap();
        assert!(reopened.storage_ready());
        assert_eq!(reopened.height(), u64::from(stage == 3));
        if stage < 3 {
            // A complete uncommitted record must not be adopted on open, but an
            // explicit retry must revalidate it rather than fail as a duplicate.
            reopened.ingest(bytes.clone(), None).unwrap();
        }
        assert_eq!(reopened.height(), 1);
        assert_eq!(reopened.state().account(sender).unwrap().nonce(), 1);
        assert_eq!(
            reopened.state().account(sender).unwrap().balance(),
            Amount::new(999)
        );
        assert_eq!(
            reopened.state().account(recipient).unwrap().balance(),
            Amount::new(1)
        );
        assert_eq!(
            reopened.user_transactions(reopened.tip_id()).unwrap(),
            vec![tx.clone()]
        );
        let committed = reopened.state().encode().unwrap();
        assert!(reopened.mine(vec![tx.clone()], sender).is_err());
        assert!(reopened.ingest(bytes, None).is_err());
        assert!(reopened.storage_ready());
        assert_eq!(reopened.state().encode().unwrap(), committed);
        drop(reopened);
        assert_eq!(
            Chain::open(&home).unwrap().state().encode().unwrap(),
            committed
        );
        std::fs::remove_dir_all(home).unwrap();
    }
}

#[test]
fn uncertain_reorganization_keeps_cached_tip_work_and_state_together() {
    let (base, recipient, genesis) = tests::started(0, 1);
    let home = scratch("reorg");
    let mut chain = Chain::initialize(&home, &genesis, base.state()).unwrap();
    chain.mine(Vec::new(), recipient).unwrap();
    chain.mine(Vec::new(), recipient).unwrap();
    let mut fork = Chain::in_memory(&genesis, base.state().clone()).unwrap();
    for _ in 0..2 {
        let outcome = fork
            .mine_on(
                fork.tip_id(),
                fork.scheduled_time(fork.tip_id()).unwrap(),
                recipient,
                Vec::new(),
                50_000,
            )
            .unwrap();
        chain
            .ingest(fork.block_bytes(outcome.id).unwrap(), None)
            .unwrap();
    }
    let cached_ids = chain.canonical_ids().to_vec();
    let cached_work = chain.cumulative_work();
    let cached_state = chain.state().encode().unwrap();
    let next = fork.mine(Vec::new(), recipient).unwrap();
    let err = chain
        .ingest_with(fork.block_bytes(next.id).unwrap(), None, |chain| {
            chain.save()?;
            Err(StoreError::Io(std::io::Error::other("injected reorg acknowledgement loss")).into())
        })
        .unwrap_err();
    assert!(err.is_storage_failure());
    assert!(!chain.storage_ready());
    assert_eq!(chain.canonical_ids(), cached_ids);
    assert_eq!(chain.cumulative_work(), cached_work);
    assert_eq!(chain.state().encode().unwrap(), cached_state);
    let reopened = Chain::open(&home).unwrap();
    assert_eq!(reopened.tip_id(), next.id);
    assert_eq!(reopened.canonical_ids(), fork.canonical_ids());
    assert_eq!(reopened.cumulative_work(), fork.cumulative_work());
    assert_eq!(
        reopened.state().encode().unwrap(),
        fork.state().encode().unwrap()
    );
    std::fs::remove_dir_all(home).unwrap();
}

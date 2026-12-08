use std::collections::{BTreeMap, BTreeSet};

use aegis_crypto::{commit, verify, CryptoError};
use aegis_policy::{key_ids_disjoint, KeyDesc, Policy};
use aegis_primitives::{domain, AlgorithmId, Amount, HashPair, Role, MAX_EXPIRY_WINDOW};
use aegis_state::{derive_account_id, Account, LedgerState, Status};

use crate::tx::{
    encode_transaction, signing_message, witness_key, Intent, Payload, SignedTx, Witness,
};
use crate::{decode_transaction, seal, LedgerError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequiredSigner {
    pub role: Role,
    pub key_id: HashPair,
    pub algorithm: AlgorithmId,
    pub public_key: Vec<u8>,
}

#[derive(Clone, Debug)]
pub enum Draft {
    CreateAccount {
        funding: HashPair,
        salt: [u8; 32],
        endowment: Amount,
        spend: Policy,
        recovery: Policy,
        expiry_height: u64,
    },
    Transfer {
        from: HashPair,
        to: HashPair,
        amount: Amount,
        expiry_height: u64,
    },
    RotateSpend {
        subject: HashPair,
        new_policy: Policy,
        expiry_height: u64,
    },
    RotateRecovery {
        subject: HashPair,
        new_policy: Policy,
        expiry_height: u64,
    },
    InitiateRecovery {
        subject: HashPair,
        new_spend: Policy,
        expiry_height: u64,
    },
    FinalizeRecovery {
        subject: HashPair,
        expiry_height: u64,
    },
    CancelRecovery {
        subject: HashPair,
        expiry_height: u64,
    },
}

#[derive(Clone, Debug)]
pub struct PreparedTx {
    pub intent: Intent,
    pub intent_bytes: Vec<u8>,
    pub required: Vec<RequiredSigner>,
    pub fee: u128,
}

#[derive(Clone, Debug)]
pub struct ApplyOutcome {
    pub state: LedgerState,
    pub intent_id: HashPair,
    pub witness_id: HashPair,
    pub fee_charged: u128,
}

pub fn prepare(state: &LedgerState, draft: Draft) -> Result<PreparedTx, LedgerError> {
    let mut intent = intent_from_draft(state, draft, 0)?;
    let required = required_signers(state, &intent)?;
    let fee = quoted_fee(state, &intent, &required)?;
    intent.fee = fee;
    structural_precheck(state, &intent)?;
    let mut enc = aegis_codec::Encoder::new();
    crate::tx::encode_intent(&mut enc, &intent)?;
    let intent_bytes = enc.finish();
    Ok(PreparedTx {
        intent,
        intent_bytes,
        required,
        fee,
    })
}

pub fn apply(state: &LedgerState, tx_bytes: &[u8]) -> Result<ApplyOutcome, LedgerError> {
    let tx = decode_transaction(tx_bytes)?;
    structural_precheck(state, &tx.intent)?;
    verify_authorization(state, &tx)?;
    let mut next = state.clone();
    apply_effect(&mut next, &tx.intent)?;
    let intent_id = commit(domain::INTENT, &tx.intent_bytes)?;
    let witness_id = commit(domain::WITNESS, &tx.bytes)?;
    Ok(ApplyOutcome {
        state: next,
        intent_id,
        witness_id,
        fee_charged: tx.intent.fee,
    })
}

pub fn required_signers(
    state: &LedgerState,
    intent: &Intent,
) -> Result<Vec<RequiredSigner>, LedgerError> {
    let account = state.account(intent.subject)?;
    let mut out = Vec::new();
    match &intent.payload {
        Payload::Transfer { .. } => push_keys(&mut out, account.spend().keys(), Role::Spend),
        Payload::CreateAccount {
            spend, recovery, ..
        } => {
            push_keys(&mut out, account.spend().keys(), Role::Spend);
            push_keys(&mut out, spend.keys(), Role::PopSpend);
            push_keys(&mut out, recovery.keys(), Role::PopRecovery);
        }
        Payload::RotateSpend(policy) => {
            push_keys(&mut out, account.spend().keys(), Role::Spend);
            push_keys(&mut out, policy.keys(), Role::PopSpend);
        }
        Payload::RotateRecovery(policy) => {
            push_keys(&mut out, account.spend().keys(), Role::Spend);
            push_keys(&mut out, account.recovery().keys(), Role::Recovery);
            push_keys(&mut out, policy.keys(), Role::PopRecovery);
        }
        Payload::InitiateRecovery(_) | Payload::CancelRecovery => {
            push_keys(&mut out, account.recovery().keys(), Role::Recovery);
        }
        Payload::FinalizeRecovery(policy) => {
            push_keys(&mut out, account.recovery().keys(), Role::Recovery);
            push_keys(&mut out, policy.keys(), Role::PopSpend);
        }
    }
    out.sort_by_key(|signer| (signer.role as u16, signer.key_id));
    if out
        .windows(2)
        .any(|w| w[0].role == w[1].role && w[0].key_id == w[1].key_id)
    {
        return Err(LedgerError::AuthSet);
    }
    Ok(out)
}

fn push_keys(out: &mut Vec<RequiredSigner>, keys: &[KeyDesc], role: Role) {
    for key in keys {
        out.push(RequiredSigner {
            role,
            key_id: key.key_id,
            algorithm: key.algorithm,
            public_key: key.public_key.clone(),
        });
    }
}

fn intent_from_draft(state: &LedgerState, draft: Draft, fee: u128) -> Result<Intent, LedgerError> {
    let (subject, expiry_height, payload) = match draft {
        Draft::CreateAccount {
            funding,
            salt,
            endowment,
            spend,
            recovery,
            expiry_height,
        } => (
            funding,
            expiry_height,
            Payload::CreateAccount {
                salt,
                endowment,
                spend,
                recovery,
            },
        ),
        Draft::Transfer {
            from,
            to,
            amount,
            expiry_height,
        } => (from, expiry_height, Payload::Transfer { to, amount }),
        Draft::RotateSpend {
            subject,
            new_policy,
            expiry_height,
        } => (subject, expiry_height, Payload::RotateSpend(new_policy)),
        Draft::RotateRecovery {
            subject,
            new_policy,
            expiry_height,
        } => (subject, expiry_height, Payload::RotateRecovery(new_policy)),
        Draft::InitiateRecovery {
            subject,
            new_spend,
            expiry_height,
        } => (subject, expiry_height, Payload::InitiateRecovery(new_spend)),
        Draft::FinalizeRecovery {
            subject,
            expiry_height,
        } => {
            let pending = state
                .account(subject)?
                .pending()
                .cloned()
                .ok_or(LedgerError::PendingMismatch)?;
            (
                subject,
                expiry_height,
                Payload::FinalizeRecovery(pending.spend),
            )
        }
        Draft::CancelRecovery {
            subject,
            expiry_height,
        } => (subject, expiry_height, Payload::CancelRecovery),
    };
    let account = state.account(subject)?;
    Ok(Intent {
        protocol_version: state.protocol_version(),
        network_id: state.network_id(),
        subject,
        nonce: account.nonce(),
        policy_version: account.policy_version(),
        policy_commitment: account.policy_commitment()?,
        expiry_height,
        fee,
        payload,
    })
}

fn structural_precheck(state: &LedgerState, intent: &Intent) -> Result<(), LedgerError> {
    if intent.protocol_version != state.protocol_version() {
        return Err(LedgerError::Version);
    }
    if intent.network_id != state.network_id() {
        return Err(LedgerError::Network);
    }
    let window_end = state
        .height()
        .checked_add(MAX_EXPIRY_WINDOW)
        .ok_or(LedgerError::Overflow)?;
    if intent.expiry_height < state.height() || intent.expiry_height > window_end {
        return Err(LedgerError::Expiry);
    }
    let account = state.account(intent.subject)?;
    // A signature bound to a replaced policy is not reported as a replay.
    if intent.policy_version != account.policy_version() {
        return Err(LedgerError::PolicyVersion);
    }
    if intent.policy_commitment != account.policy_commitment()? {
        return Err(LedgerError::PolicyCommitment);
    }
    if intent.nonce != account.nonce() {
        return Err(LedgerError::Nonce);
    }
    match &intent.payload {
        Payload::Transfer { to, amount } => {
            if amount.atomic() == 0 {
                return Err(LedgerError::ZeroAmount);
            }
            if *to == intent.subject {
                return Err(LedgerError::SelfTransfer);
            }
            let recipient = state.account(*to)?;
            if !matches!(recipient.status(), Status::Active | Status::Frozen) {
                return Err(LedgerError::Status);
            }
            if account.status() != Status::Active {
                return Err(LedgerError::Status);
            }
        }
        Payload::CreateAccount {
            salt,
            endowment: _,
            spend,
            recovery,
        } => {
            if account.status() != Status::Active {
                return Err(LedgerError::Status);
            }
            if spend.role() != Role::Spend || recovery.role() != Role::Recovery {
                return Err(LedgerError::AuthSet);
            }
            if !key_ids_disjoint(spend, recovery) {
                return Err(LedgerError::SharedKey);
            }
            let id = derive_account_id(&intent.network_id, salt, spend, recovery)?;
            if state.account(id).is_ok() {
                return Err(LedgerError::Exists);
            }
        }
        Payload::RotateSpend(policy) => {
            if account.status() != Status::Active {
                return Err(LedgerError::Status);
            }
            if policy.role() != Role::Spend || policy.id()? == account.spend().id()? {
                return Err(LedgerError::UnchangedPolicy);
            }
            if !key_ids_disjoint(policy, account.recovery()) {
                return Err(LedgerError::SharedKey);
            }
        }
        Payload::RotateRecovery(policy) => {
            if account.status() != Status::Active {
                return Err(LedgerError::Status);
            }
            if policy.role() != Role::Recovery || policy.id()? == account.recovery().id()? {
                return Err(LedgerError::UnchangedPolicy);
            }
            if !key_ids_disjoint(account.spend(), policy) {
                return Err(LedgerError::SharedKey);
            }
        }
        Payload::InitiateRecovery(policy) => {
            if account.status() != Status::Active || account.pending().is_some() {
                return Err(LedgerError::Status);
            }
            if policy.role() != Role::Spend || policy.id()? == account.spend().id()? {
                return Err(LedgerError::UnchangedPolicy);
            }
            if !key_ids_disjoint(policy, account.recovery()) {
                return Err(LedgerError::SharedKey);
            }
        }
        Payload::FinalizeRecovery(policy) => {
            let pending = account.pending().ok_or(LedgerError::PendingMismatch)?;
            if account.status() != Status::Frozen {
                return Err(LedgerError::Status);
            }
            if state.height() < pending.unlock_height {
                return Err(LedgerError::Timelock);
            }
            if policy.canonical()? != pending.spend.canonical()? {
                return Err(LedgerError::PendingMismatch);
            }
        }
        Payload::CancelRecovery => {
            if account.status() != Status::Frozen || account.pending().is_none() {
                return Err(LedgerError::Status);
            }
        }
    }
    let required = required_signers(state, intent)?;
    let fee = quoted_fee(state, intent, &required)?;
    if intent.fee < fee {
        return Err(LedgerError::Fee);
    }
    let debit = debit_of(intent)?;
    if account.balance().atomic() < debit {
        return Err(LedgerError::Balance);
    }
    Ok(())
}

fn debit_of(intent: &Intent) -> Result<u128, LedgerError> {
    let extra = match &intent.payload {
        Payload::Transfer { amount, .. } => amount.atomic(),
        Payload::CreateAccount { endowment, .. } => endowment.atomic(),
        _ => 0,
    };
    extra.checked_add(intent.fee).ok_or(LedgerError::Overflow)
}

fn quoted_fee(
    state: &LedgerState,
    intent: &Intent,
    required: &[RequiredSigner],
) -> Result<u128, LedgerError> {
    let placeholders = placeholder_witnesses(required)?;
    let bytes = encode_transaction(intent, &placeholders)?;
    let mut mldsa = 0u128;
    let mut slh = 0u128;
    for signer in required {
        match signer.algorithm.get() {
            0x0001 => mldsa += 1,
            0x0002 => slh += 1,
            _ => return Err(LedgerError::Algorithm),
        }
    }
    let writes = write_units(state, intent)?;
    let schedule = state.fees();
    let mut fee = schedule.base;
    fee = fee
        .checked_add(
            schedule
                .per_byte
                .checked_mul(u128::try_from(bytes.len()).map_err(|_| LedgerError::Overflow)?)
                .ok_or(LedgerError::Overflow)?,
        )
        .ok_or(LedgerError::Overflow)?;
    fee = fee
        .checked_add(
            schedule
                .per_mldsa
                .checked_mul(mldsa)
                .ok_or(LedgerError::Overflow)?,
        )
        .ok_or(LedgerError::Overflow)?;
    fee = fee
        .checked_add(
            schedule
                .per_slh
                .checked_mul(slh)
                .ok_or(LedgerError::Overflow)?,
        )
        .ok_or(LedgerError::Overflow)?;
    fee = fee
        .checked_add(
            schedule
                .per_state_write
                .checked_mul(u128::from(writes))
                .ok_or(LedgerError::Overflow)?,
        )
        .ok_or(LedgerError::Overflow)?;
    Ok(fee)
}

fn write_units(state: &LedgerState, intent: &Intent) -> Result<u32, LedgerError> {
    let mut ids = BTreeSet::new();
    ids.insert(intent.subject);
    ids.insert(state.fee_sink());
    match &intent.payload {
        Payload::Transfer { to, .. } => {
            ids.insert(*to);
        }
        Payload::CreateAccount {
            salt,
            spend,
            recovery,
            ..
        } => {
            ids.insert(derive_account_id(
                &intent.network_id,
                salt,
                spend,
                recovery,
            )?);
        }
        _ => {}
    }
    u32::try_from(ids.len()).map_err(|_| LedgerError::Overflow)
}

fn placeholder_witnesses(required: &[RequiredSigner]) -> Result<Vec<Witness>, LedgerError> {
    let mut witnesses = Vec::with_capacity(required.len());
    for signer in required {
        let info = aegis_crypto::algorithm_info(signer.algorithm).ok_or(LedgerError::Algorithm)?;
        witnesses.push(Witness {
            role: signer.role,
            key_id: signer.key_id,
            algorithm: signer.algorithm,
            signature: vec![0u8; info.sig_len],
        });
    }
    witnesses.sort_by_key(witness_key);
    Ok(witnesses)
}

fn verify_witness(
    algorithm: aegis_primitives::AlgorithmId,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    // The release build always calls `verify`. The skip exists only in this
    // crate's unit-test build, and only after a length check. Disabled
    // algorithms still fail. Integration tests link the library without
    // `cfg(test)`, so they cannot take this branch.
    #[cfg(test)]
    if witness_fault::skips(algorithm) {
        let info = aegis_crypto::algorithm_info(algorithm).ok_or(CryptoError::Algorithm)?;
        if info.status != aegis_crypto::AlgoStatus::Active {
            return Err(CryptoError::Algorithm);
        }
        if public_key.len() != info.pk_len || signature.len() != info.sig_len {
            return Err(CryptoError::Length);
        }
        return Ok(());
    }
    verify(algorithm, public_key, message, signature)
}

#[cfg(test)]
mod witness_fault {
    use std::cell::Cell;

    use aegis_primitives::AlgorithmId;

    thread_local! {
        static MODE: Cell<u8> = const { Cell::new(0) };
    }

    pub fn set(mode: u8) {
        MODE.set(mode);
    }

    pub fn skips(algorithm: AlgorithmId) -> bool {
        match MODE.get() {
            1 => algorithm == AlgorithmId::ML_DSA_65,
            2 => algorithm == AlgorithmId::SLH_DSA_SHAKE_192S,
            3 => {
                algorithm == AlgorithmId::ML_DSA_65 || algorithm == AlgorithmId::SLH_DSA_SHAKE_192S
            }
            _ => false,
        }
    }
}

fn verify_authorization(state: &LedgerState, tx: &SignedTx) -> Result<(), LedgerError> {
    let required = required_signers(state, &tx.intent)?;
    let mut expected: BTreeMap<(Role, HashPair), &RequiredSigner> = BTreeMap::new();
    for signer in &required {
        if expected
            .insert((signer.role, signer.key_id), signer)
            .is_some()
        {
            return Err(LedgerError::AuthSet);
        }
    }
    if tx.witnesses.len() != expected.len() {
        return Err(LedgerError::AuthSet);
    }
    for witness in &tx.witnesses {
        let Some(signer) = expected.get(&(witness.role, witness.key_id)) else {
            return Err(LedgerError::AuthSet);
        };
        if signer.algorithm != witness.algorithm {
            return Err(LedgerError::AuthSet);
        }
    }
    let mut rejected = false;
    for witness in &tx.witnesses {
        let signer = expected
            .get(&(witness.role, witness.key_id))
            .ok_or(LedgerError::AuthSet)?;
        let message = signing_message(witness.role, &tx.intent_bytes);
        if let Err(err) = verify_witness(
            witness.algorithm,
            &signer.public_key,
            &message,
            &witness.signature,
        ) {
            if matches!(err, CryptoError::BadSignature) {
                rejected = true;
            } else {
                return Err(err.into());
            }
        }
    }
    if rejected {
        Err(LedgerError::Signature)
    } else {
        Ok(())
    }
}

fn apply_effect(state: &mut LedgerState, intent: &Intent) -> Result<(), LedgerError> {
    let fee = intent.fee;
    match &intent.payload {
        Payload::Transfer { to, amount } => {
            state.effect_transfer(intent.subject, *to, *amount, fee)?;
        }
        Payload::CreateAccount {
            salt,
            endowment,
            spend,
            recovery,
        } => {
            let id = derive_account_id(&state.network_id(), salt, spend, recovery)?;
            let account = Account::genesis(id, Amount::ZERO, spend.clone(), recovery.clone())?;
            state.effect_create(intent.subject, account, *endowment, fee)?;
        }
        Payload::RotateSpend(policy) => {
            state.effect_rotate_spend(intent.subject, policy.clone(), fee)?;
        }
        Payload::RotateRecovery(policy) => {
            state.effect_rotate_recovery(intent.subject, policy.clone(), fee)?;
        }
        Payload::InitiateRecovery(policy) => {
            state.effect_initiate_recovery(intent.subject, policy.clone(), fee)?;
        }
        Payload::FinalizeRecovery(policy) => {
            state.effect_finalize_recovery(intent.subject, policy.clone(), fee)?;
        }
        Payload::CancelRecovery => {
            state.effect_cancel_recovery(intent.subject, fee)?;
        }
    }
    Ok(())
}

/// Used by genesis and tests that already hold signatures.
pub fn seal_prepared(
    prepared: &PreparedTx,
    witnesses: Vec<Witness>,
) -> Result<Vec<u8>, LedgerError> {
    seal(&prepared.intent, witnesses)
}

#[cfg(test)]
mod tests {
    use crate as ledger;
    mod recovery_cases {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/recovery_cases.rs"
        ));
    }
    use super::witness_fault;
    use super::*;
    use aegis_primitives::{AlgorithmId, DEVNET_NETWORK_ID, TESTNET_NETWORK_ID};
    use aegis_state::{FeeSchedule, DEVNET_TIMELOCK};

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

    fn state_with(balance: u128, fees: FeeSchedule) -> (LedgerState, HashPair) {
        let spend = policy(Role::Spend, 0x11);
        let recovery = policy(Role::Recovery, 0x31);
        let salt = [8u8; 32];
        let id = derive_account_id(&DEVNET_NETWORK_ID, &salt, &spend, &recovery).unwrap();
        let account = Account::genesis(id, Amount::new(balance), spend, recovery).unwrap();
        let state = LedgerState::from_accounts(
            DEVNET_NETWORK_ID,
            DEVNET_TIMELOCK,
            fees,
            id,
            HashPair::from_bytes([4u8; 96]),
            vec![account],
        )
        .unwrap();
        (state, id)
    }

    fn state_on(network: aegis_primitives::NetworkId, balance: u128) -> (LedgerState, HashPair) {
        let spend = policy(Role::Spend, 0x11);
        let recovery = policy(Role::Recovery, 0x31);
        let salt = [8u8; 32];
        let id = derive_account_id(&network, &salt, &spend, &recovery).unwrap();
        let account = Account::genesis(id, Amount::new(balance), spend, recovery).unwrap();
        let state = LedgerState::from_accounts(
            network,
            DEVNET_TIMELOCK,
            FeeSchedule::ZERO,
            id,
            HashPair::from_bytes([4u8; 96]),
            vec![account],
        )
        .unwrap();
        (state, id)
    }

    #[test]
    fn authorization_sets_have_no_single_family_fallback() {
        let (state, id) = state_with(1_000, FeeSchedule::ZERO);
        let spend_b = policy(Role::Spend, 0x41);
        let recovery_b = policy(Role::Recovery, 0x51);
        let prepared = prepare(
            &state,
            Draft::CreateAccount {
                funding: id,
                salt: [2u8; 32],
                endowment: Amount::new(10),
                spend: spend_b,
                recovery: recovery_b,
                expiry_height: 10,
            },
        )
        .unwrap();
        let roles: Vec<_> = prepared.required.iter().map(|s| s.role).collect();
        assert!(roles.contains(&Role::Spend));
        assert!(roles.contains(&Role::PopSpend));
        assert!(roles.contains(&Role::PopRecovery));
        assert_eq!(prepared.required.len(), 6);
        let families: BTreeSet<_> = prepared.required.iter().map(|s| s.algorithm).collect();
        assert_eq!(families.len(), 2);

        let transfer = prepare(
            &state,
            Draft::Transfer {
                from: id,
                to: id,
                amount: Amount::new(1),
                expiry_height: 1,
            },
        );
        assert_eq!(transfer.unwrap_err(), LedgerError::SelfTransfer);

        let over = prepare(
            &state,
            Draft::Transfer {
                from: id,
                to: HashPair::from_bytes([9u8; 96]),
                amount: Amount::new(5000),
                expiry_height: 1,
            },
        );
        assert!(matches!(
            over.unwrap_err(),
            LedgerError::UnknownAccount | LedgerError::Balance
        ));
    }

    #[test]
    fn a_devnet_transaction_cannot_apply_on_the_testnet() {
        let (mut state, id) = state_with(1_000, FeeSchedule::ZERO);
        let spend_b = policy(Role::Spend, 0x21);
        let recovery_b = policy(Role::Recovery, 0x22);
        let salt = [2u8; 32];
        let id_b = derive_account_id(&DEVNET_NETWORK_ID, &salt, &spend_b, &recovery_b).unwrap();
        state
            .effect_create(
                id,
                Account::genesis(id_b, Amount::ZERO, spend_b, recovery_b).unwrap(),
                Amount::new(10),
                0,
            )
            .unwrap();
        let prepared = prepare(
            &state,
            Draft::Transfer {
                from: id,
                to: id_b,
                amount: Amount::new(1),
                expiry_height: 10,
            },
        )
        .unwrap();
        let bytes = seal_prepared(&prepared, Vec::new()).unwrap();
        assert_ne!(apply(&state, &bytes).unwrap_err(), LedgerError::Network);
        let (testnet, _) = state_on(TESTNET_NETWORK_ID, 1_000);
        assert_eq!(apply(&testnet, &bytes).unwrap_err(), LedgerError::Network);
    }

    #[test]
    fn missing_family_witness_is_rejected_before_it_can_authorize() {
        let (state, id) = state_with(1_000, FeeSchedule::ZERO);
        let spend_b = policy(Role::Spend, 0x61);
        let recovery_b = policy(Role::Recovery, 0x71);
        let id_b =
            derive_account_id(&DEVNET_NETWORK_ID, &[2u8; 32], &spend_b, &recovery_b).unwrap();
        let mut state = state;
        state
            .effect_create(
                id,
                Account::genesis(id_b, Amount::ZERO, spend_b, recovery_b).unwrap(),
                Amount::new(100),
                0,
            )
            .unwrap();
        let prepared = prepare(
            &state,
            Draft::Transfer {
                from: id_b,
                to: id,
                amount: Amount::new(1),
                expiry_height: 20,
            },
        )
        .unwrap();
        assert_eq!(prepared.required.len(), 2);
        let only_lattice: Vec<_> = prepared
            .required
            .iter()
            .filter(|s| s.algorithm == AlgorithmId::ML_DSA_65)
            .map(|s| Witness {
                role: s.role,
                key_id: s.key_id,
                algorithm: s.algorithm,
                signature: vec![0u8; 3309],
            })
            .collect();
        let bytes = seal(&prepared.intent, only_lattice).unwrap();
        let err = apply(&state, &bytes).unwrap_err();
        assert_eq!(err, LedgerError::AuthSet);
        assert_eq!(state.account(id_b).unwrap().balance().atomic(), 100);
    }

    #[test]
    fn quoted_fee_is_enforced() {
        let fees = FeeSchedule {
            base: 5,
            per_byte: 0,
            per_mldsa: 0,
            per_slh: 0,
            per_state_write: 0,
        };
        let (state, id) = state_with(10, fees);
        let err = prepare(
            &state,
            Draft::CreateAccount {
                funding: id,
                salt: [6u8; 32],
                endowment: Amount::new(6),
                spend: policy(Role::Spend, 0x81),
                recovery: policy(Role::Recovery, 0x92),
                expiry_height: 3,
            },
        )
        .unwrap_err();
        assert_eq!(err, LedgerError::Balance);
    }

    #[test]
    fn a_hash_only_witness_is_rejected_and_leaves_the_balance() {
        let (state, id) = state_with(1_000, FeeSchedule::ZERO);
        let spend_b = policy(Role::Spend, 0x61);
        let recovery_b = policy(Role::Recovery, 0x71);
        let id_b =
            derive_account_id(&DEVNET_NETWORK_ID, &[2u8; 32], &spend_b, &recovery_b).unwrap();
        let mut state = state;
        state
            .effect_create(
                id,
                Account::genesis(id_b, Amount::ZERO, spend_b, recovery_b).unwrap(),
                Amount::new(100),
                0,
            )
            .unwrap();
        let prepared = prepare(
            &state,
            Draft::Transfer {
                from: id_b,
                to: id,
                amount: Amount::new(1),
                expiry_height: 20,
            },
        )
        .unwrap();
        let only_hash: Vec<_> = prepared
            .required
            .iter()
            .filter(|signer| signer.algorithm == AlgorithmId::SLH_DSA_SHAKE_192S)
            .map(|signer| Witness {
                role: signer.role,
                key_id: signer.key_id,
                algorithm: signer.algorithm,
                signature: vec![0u8; 16224],
            })
            .collect();
        let bytes = seal(&prepared.intent, only_hash).unwrap();
        assert_eq!(apply(&state, &bytes).unwrap_err(), LedgerError::AuthSet);
        assert_eq!(state.account(id_b).unwrap().balance().atomic(), 100);
    }

    #[test]
    fn a_spent_nonce_is_rejected_before_signatures() {
        let (mut state, id) = state_with(1_000, FeeSchedule::ZERO);
        let spend_b = policy(Role::Spend, 0x62);
        let recovery_b = policy(Role::Recovery, 0x72);
        let id_b =
            derive_account_id(&DEVNET_NETWORK_ID, &[3u8; 32], &spend_b, &recovery_b).unwrap();
        state
            .effect_create(
                id,
                Account::genesis(id_b, Amount::ZERO, spend_b, recovery_b).unwrap(),
                Amount::new(50),
                0,
            )
            .unwrap();
        let prepared = prepare(
            &state,
            Draft::Transfer {
                from: id,
                to: id_b,
                amount: Amount::new(1),
                expiry_height: 20,
            },
        )
        .unwrap();
        let bytes = seal_prepared(&prepared, Vec::new()).unwrap();
        state.effect_transfer(id, id_b, Amount::new(1), 0).unwrap();
        let balance = state.account(id).unwrap().balance().atomic();
        assert_eq!(apply(&state, &bytes).unwrap_err(), LedgerError::Nonce);
        assert_eq!(state.account(id).unwrap().balance().atomic(), balance);
    }

    #[test]
    fn an_unchanged_spend_policy_is_rejected() {
        let (state, id) = state_with(1_000, FeeSchedule::ZERO);
        let err = prepare(
            &state,
            Draft::RotateSpend {
                subject: id,
                new_policy: policy(Role::Spend, 0x11),
                expiry_height: 10,
            },
        )
        .unwrap_err();
        assert_eq!(err, LedgerError::UnchangedPolicy);
        assert_eq!(state.account(id).unwrap().balance().atomic(), 1_000);
    }

    #[test]
    fn finalize_recovery_without_a_pending_request_is_rejected() {
        let (state, id) = state_with(1_000, FeeSchedule::ZERO);
        let err = prepare(
            &state,
            Draft::FinalizeRecovery {
                subject: id,
                expiry_height: 10,
            },
        )
        .unwrap_err();
        assert_eq!(err, LedgerError::PendingMismatch);
        assert_eq!(state.account(id).unwrap().balance().atomic(), 1_000);
    }

    #[test]
    fn cancel_recovery_on_an_active_account_is_rejected() {
        let (state, id) = state_with(1_000, FeeSchedule::ZERO);
        let err = prepare(
            &state,
            Draft::CancelRecovery {
                subject: id,
                expiry_height: 10,
            },
        )
        .unwrap_err();
        assert_eq!(err, LedgerError::Status);
        assert_eq!(state.account(id).unwrap().balance().atomic(), 1_000);
    }

    struct Picture {
        balance: u128,
        nonce: u64,
        spend: HashPair,
        recovery: HashPair,
        commitment: HashPair,
    }

    fn picture(state: &LedgerState, id: HashPair) -> Picture {
        let account = state.account(id).unwrap();
        Picture {
            balance: account.balance().atomic(),
            nonce: account.nonce(),
            spend: account.spend().id().unwrap(),
            recovery: account.recovery().id().unwrap(),
            commitment: state.commitment().unwrap(),
        }
    }

    fn real_policy(
        role: Role,
        lattice: &aegis_crypto::MlDsaKey,
        hash: &aegis_crypto::SlhKey,
    ) -> Policy {
        Policy::seal(
            role,
            vec![
                (AlgorithmId::ML_DSA_65, lattice.public_key().to_vec()),
                (AlgorithmId::SLH_DSA_SHAKE_192S, hash.public_key().to_vec()),
            ],
        )
        .unwrap()
    }

    fn full_length_zeros(algorithm: AlgorithmId) -> Vec<u8> {
        let info = aegis_crypto::algorithm_info(algorithm).unwrap();
        vec![0u8; info.sig_len]
    }

    /// Full-length zero signatures for every required key.
    ///
    /// The fault mode decides which verifiers are skipped. A single skipped
    /// family still leaves the other family's real `verify` call, and that
    /// call rejects these bytes. The public keys are real so the rejection is
    /// a bad signature, not a key-length failure.
    fn witnesses_for(
        required: &[RequiredSigner],
        _intent: &[u8],
        _fault: u8,
        _lattice_keys: &[&aegis_crypto::MlDsaKey],
        _hash_keys: &[&aegis_crypto::SlhKey],
    ) -> Vec<Witness> {
        required
            .iter()
            .map(|signer| Witness {
                role: signer.role,
                key_id: signer.key_id,
                algorithm: signer.algorithm,
                signature: full_length_zeros(signer.algorithm),
            })
            .collect()
    }

    fn apply_under(
        state: &LedgerState,
        bytes: &[u8],
        fault: u8,
    ) -> Result<ApplyOutcome, LedgerError> {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                witness_fault::set(0);
            }
        }
        let _reset = Reset;
        witness_fault::set(fault);
        apply(state, bytes)
    }

    #[test]
    fn each_recovery_role_requires_the_uncompromised_family() {
        let mut negatives = 0;
        let mut dual_controls = 0;
        for case in recovery_cases::cases() {
            for (fault, compromised) in [
                (1, AlgorithmId::ML_DSA_65),
                (2, AlgorithmId::SLH_DSA_SHAKE_192S),
            ] {
                for target in 0..case.valid.len() {
                    if case.valid[target].algorithm == compromised {
                        continue;
                    }
                    let bytes = case.invalid_bytes(target, Some(compromised));
                    assert_eq!(
                        apply_under(&case.state, &bytes, fault).unwrap_err(),
                        LedgerError::Signature,
                        "{} fault {fault} target {:?}",
                        case.name,
                        case.prepared.required[target]
                    );
                    case.assert_unchanged();
                    negatives += 1;
                    // Exactly the rejected transaction must produce the valid
                    // effect when both families are compromised in this harness.
                    let dual = apply_under(&case.state, &bytes, 3).unwrap();
                    assert_eq!(
                        dual.state.encode().unwrap(),
                        case.expected.encode().unwrap()
                    );
                    case.assert_unchanged();
                    dual_controls += 1;
                }
            }
        }
        assert_eq!(negatives, 16);
        assert_eq!(dual_controls, 16);
    }

    #[test]
    fn one_compromised_family_cannot_move_balance_policy_or_recovery() {
        let downgrade = Policy::seal(
            Role::Spend,
            vec![(AlgorithmId::ML_DSA_65, vec![0x11; 1952])],
        );
        assert!(downgrade.is_err(), "a one-family policy is below the floor");
        // Fault 1 skips ML-DSA-65, fault 2 skips SLH-DSA-SHAKE-192s, fault 3
        // skips both. Every attempt uses a correct-length zero signature.
        // Skipping one family cannot apply the transaction. Skipping both is
        // the control that the same bytes do apply.

        let spend_lattice = aegis_crypto::MlDsaKey::generate().unwrap();
        let spend_hash = aegis_crypto::SlhKey::generate().unwrap();
        let recovery_lattice = aegis_crypto::MlDsaKey::generate().unwrap();
        let recovery_hash = aegis_crypto::SlhKey::generate().unwrap();
        let next_lattice = aegis_crypto::MlDsaKey::generate().unwrap();
        let next_hash = aegis_crypto::SlhKey::generate().unwrap();
        let spend = real_policy(Role::Spend, &spend_lattice, &spend_hash);
        let recovery = real_policy(Role::Recovery, &recovery_lattice, &recovery_hash);
        let next_spend = real_policy(Role::Spend, &next_lattice, &next_hash);
        let salt = [9u8; 32];
        let id = derive_account_id(&DEVNET_NETWORK_ID, &salt, &spend, &recovery).unwrap();
        let account = Account::genesis(id, Amount::new(1_000), spend.clone(), recovery).unwrap();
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
        let lattice = [&spend_lattice, &recovery_lattice, &next_lattice];
        let hash = [&spend_hash, &recovery_hash, &next_hash];

        let before = picture(&state, id);
        let transfer = prepare(
            &state,
            Draft::Transfer {
                from: id,
                to: other,
                amount: Amount::new(1),
                expiry_height: 20,
            },
        )
        .unwrap();
        for fault in [1u8, 2] {
            let bytes = seal(
                &transfer.intent,
                witnesses_for(
                    &transfer.required,
                    &transfer.intent_bytes,
                    fault,
                    &lattice,
                    &hash,
                ),
            )
            .unwrap();
            assert_eq!(
                apply_under(&state, &bytes, fault).unwrap_err(),
                LedgerError::Signature
            );
            let after = picture(&state, id);
            assert_eq!(after.balance, before.balance);
            assert_eq!(after.nonce, before.nonce);
            assert_eq!(after.spend, before.spend);
            assert_eq!(after.recovery, before.recovery);
            assert_eq!(after.commitment, before.commitment);
        }
        let bytes = seal(
            &transfer.intent,
            witnesses_for(
                &transfer.required,
                &transfer.intent_bytes,
                3,
                &lattice,
                &hash,
            ),
        )
        .unwrap();
        let moved = apply_under(&state, &bytes, 3).unwrap();
        assert_eq!(
            moved.state.account(id).unwrap().balance().atomic(),
            before.balance - 1
        );
        assert_eq!(moved.state.account(id).unwrap().nonce(), before.nonce + 1);
        assert_ne!(moved.state.commitment().unwrap(), before.commitment);
        let state = moved.state;

        let before = picture(&state, id);
        let rotate = prepare(
            &state,
            Draft::RotateSpend {
                subject: id,
                new_policy: next_spend.clone(),
                expiry_height: 30,
            },
        )
        .unwrap();
        for fault in [1u8, 2] {
            let bytes = seal(
                &rotate.intent,
                witnesses_for(
                    &rotate.required,
                    &rotate.intent_bytes,
                    fault,
                    &lattice,
                    &hash,
                ),
            )
            .unwrap();
            assert_eq!(
                apply_under(&state, &bytes, fault).unwrap_err(),
                LedgerError::Signature
            );
            let after = picture(&state, id);
            assert_eq!(after.spend, before.spend);
            assert_eq!(after.nonce, before.nonce);
            assert_eq!(after.balance, before.balance);
            assert_eq!(after.commitment, before.commitment);
        }
        let bytes = seal(
            &rotate.intent,
            witnesses_for(&rotate.required, &rotate.intent_bytes, 3, &lattice, &hash),
        )
        .unwrap();
        let rotated = apply_under(&state, &bytes, 3).unwrap();
        assert_eq!(
            rotated.state.account(id).unwrap().spend().id().unwrap(),
            next_spend.id().unwrap()
        );
        assert_ne!(rotated.state.commitment().unwrap(), before.commitment);
        let state = rotated.state;

        let before = picture(&state, id);
        let initiate = prepare(
            &state,
            Draft::InitiateRecovery {
                subject: id,
                new_spend: spend.clone(),
                expiry_height: 40,
            },
        )
        .unwrap();
        for fault in [1u8, 2] {
            let bytes = seal(
                &initiate.intent,
                witnesses_for(
                    &initiate.required,
                    &initiate.intent_bytes,
                    fault,
                    &lattice,
                    &hash,
                ),
            )
            .unwrap();
            assert_eq!(
                apply_under(&state, &bytes, fault).unwrap_err(),
                LedgerError::Signature
            );
            let after = picture(&state, id);
            assert_eq!(after.spend, before.spend);
            assert_eq!(after.recovery, before.recovery);
            assert_eq!(after.nonce, before.nonce);
            assert_eq!(after.balance, before.balance);
            assert_eq!(after.commitment, before.commitment);
            assert_eq!(state.account(id).unwrap().status(), Status::Active);
            assert!(state.account(id).unwrap().pending().is_none());
        }
        let bytes = seal(
            &initiate.intent,
            witnesses_for(
                &initiate.required,
                &initiate.intent_bytes,
                3,
                &lattice,
                &hash,
            ),
        )
        .unwrap();
        let frozen = apply_under(&state, &bytes, 3).unwrap();
        assert_eq!(frozen.state.account(id).unwrap().status(), Status::Frozen);
        assert!(frozen.state.account(id).unwrap().pending().is_some());
        assert_ne!(frozen.state.commitment().unwrap(), before.commitment);
        let mut state = frozen.state;
        for _ in 0..DEVNET_TIMELOCK {
            state.advance_for_block().unwrap();
        }
        let before = picture(&state, id);
        assert_eq!(state.account(id).unwrap().status(), Status::Frozen);
        let expiry = state.height().saturating_add(10);
        let finalize = prepare(
            &state,
            Draft::FinalizeRecovery {
                subject: id,
                expiry_height: expiry,
            },
        )
        .unwrap();
        for fault in [1u8, 2] {
            let bytes = seal(
                &finalize.intent,
                witnesses_for(
                    &finalize.required,
                    &finalize.intent_bytes,
                    fault,
                    &lattice,
                    &hash,
                ),
            )
            .unwrap();
            assert_eq!(
                apply_under(&state, &bytes, fault).unwrap_err(),
                LedgerError::Signature
            );
            let after = picture(&state, id);
            assert_eq!(after.spend, before.spend);
            assert_eq!(after.recovery, before.recovery);
            assert_eq!(after.nonce, before.nonce);
            assert_eq!(after.balance, before.balance);
            assert_eq!(after.commitment, before.commitment);
            assert!(state.account(id).unwrap().pending().is_some());
        }
        let bytes = seal(
            &finalize.intent,
            witnesses_for(
                &finalize.required,
                &finalize.intent_bytes,
                3,
                &lattice,
                &hash,
            ),
        )
        .unwrap();
        let recovered = apply_under(&state, &bytes, 3).unwrap();
        assert_eq!(
            recovered.state.account(id).unwrap().status(),
            Status::Active
        );
        assert!(recovered.state.account(id).unwrap().pending().is_none());
        assert_eq!(
            recovered.state.account(id).unwrap().spend().id().unwrap(),
            spend.id().unwrap()
        );
        assert_ne!(recovered.state.commitment().unwrap(), before.commitment);
    }
}

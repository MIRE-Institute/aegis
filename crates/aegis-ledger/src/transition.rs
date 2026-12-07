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
        if let Err(err) = verify(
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
}

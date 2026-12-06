//! Deterministic account state.
//!
//! `effect_*` methods are the monetary and recovery transitions. They do not
//! verify signatures. `aegis_ledger::apply` is the authorization boundary used
//! by the node. Calling an effect directly builds a successor state; it does
//! not prove that an owner authorized it.
//!
//! `advance_for_block` moves height by one block. It is the step a block
//! executes. It is not proof of work and it is not finality. Callers outside
//! block execution should not use it to skip history.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use aegis_codec::{Decoder, Encoder};
use aegis_crypto::{account_id, policy_bind, registry_commitment, CryptoError};
use aegis_policy::{key_ids_disjoint, Policy, PolicyError};
use aegis_primitives::{
    domain, Amount, HashPair, NetworkId, Role, PROTOCOL_VERSION, RECOVERY_TIMELOCK_BLOCKS,
};

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum StateError {
    #[error("codec: {0}")]
    Codec(#[from] aegis_codec::CodecError),
    #[error("policy: {0}")]
    Policy(#[from] PolicyError),
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
    #[error("integer overflow")]
    Overflow,
    #[error("insufficient balance")]
    Balance,
    #[error("account not found")]
    Missing,
    #[error("account already exists")]
    Exists,
    #[error("account status does not allow this effect")]
    Status,
    #[error("state encoding is corrupt")]
    Corrupt,
    #[error("algorithm registry commitment does not match this build")]
    Registry,
    #[error("genesis parameters are invalid")]
    Genesis,
    #[error("supply invariant failed")]
    Supply,
    #[error("height change is invalid")]
    Height,
    #[error("replacement policy does not change authorization")]
    Unchanged,
    #[error("pending recovery does not match")]
    Pending,
    #[error("amount must be positive")]
    ZeroAmount,
    #[error("self transfer")]
    SelfTransfer,
    #[error("fee sink account is missing")]
    FeeSink,
    #[error("recovery timelock has not elapsed")]
    Timelock,
    #[error("spend and recovery policies share a key")]
    SharedKey,
    #[error("state is mid-block and cannot be committed")]
    MidBlock,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Status {
    Active = 1,
    Frozen = 2,
}

impl Status {
    fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::Active),
            2 => Some(Self::Frozen),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingRecovery {
    pub unlock_height: u64,
    pub spend: Policy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    id: HashPair,
    balance: Amount,
    nonce: u64,
    policy_version: u64,
    spend: Policy,
    recovery: Policy,
    status: Status,
    pending: Option<PendingRecovery>,
}

impl Account {
    pub fn genesis(
        id: HashPair,
        balance: Amount,
        spend: Policy,
        recovery: Policy,
    ) -> Result<Self, StateError> {
        if spend.role() != Role::Spend || recovery.role() != Role::Recovery {
            return Err(StateError::Genesis);
        }
        if !key_ids_disjoint(&spend, &recovery) {
            return Err(StateError::SharedKey);
        }
        Ok(Self {
            id,
            balance,
            nonce: 0,
            policy_version: 0,
            spend,
            recovery,
            status: Status::Active,
            pending: None,
        })
    }

    pub fn id(&self) -> HashPair {
        self.id
    }
    pub fn balance(&self) -> Amount {
        self.balance
    }
    pub fn nonce(&self) -> u64 {
        self.nonce
    }
    pub fn policy_version(&self) -> u64 {
        self.policy_version
    }
    pub fn spend(&self) -> &Policy {
        &self.spend
    }
    pub fn recovery(&self) -> &Policy {
        &self.recovery
    }
    pub fn status(&self) -> Status {
        self.status
    }
    pub fn pending(&self) -> Option<&PendingRecovery> {
        self.pending.as_ref()
    }

    pub fn policy_commitment(&self) -> Result<HashPair, StateError> {
        Ok(policy_bind(&self.spend.id()?, &self.recovery.id()?)?)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeSchedule {
    pub base: u128,
    pub per_byte: u128,
    pub per_mldsa: u128,
    pub per_slh: u128,
    pub per_state_write: u128,
}

impl FeeSchedule {
    pub const ZERO: Self = Self {
        base: 0,
        per_byte: 0,
        per_mldsa: 0,
        per_slh: 0,
        per_state_write: 0,
    };

    pub fn write(&self, enc: &mut Encoder) {
        enc.u128(self.base);
        enc.u128(self.per_byte);
        enc.u128(self.per_mldsa);
        enc.u128(self.per_slh);
        enc.u128(self.per_state_write);
    }

    pub fn read(dec: &mut Decoder<'_>) -> Result<Self, StateError> {
        Ok(Self {
            base: dec.u128()?,
            per_byte: dec.u128()?,
            per_mldsa: dec.u128()?,
            per_slh: dec.u128()?,
            per_state_write: dec.u128()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImmatureCredit {
    pub recipient: HashPair,
    pub amount: u128,
    pub unlock_height: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerState {
    network_id: NetworkId,
    protocol_version: u16,
    height: u64,
    issued_supply: Amount,
    timelock: u64,
    fees: FeeSchedule,
    fee_sink: HashPair,
    genesis_commitment: HashPair,
    accounts: BTreeMap<HashPair, Account>,
    immature: Vec<ImmatureCredit>,
    /// Fees taken during the current block. They are not spendable balances.
    escrow: u128,
    /// When set, fees leave the payer and enter `escrow` instead of the sink.
    collect_fees: bool,
}

impl LedgerState {
    pub fn from_accounts(
        network_id: NetworkId,
        timelock: u64,
        fees: FeeSchedule,
        fee_sink: HashPair,
        genesis_commitment: HashPair,
        accounts: Vec<Account>,
    ) -> Result<Self, StateError> {
        if timelock == 0 {
            return Err(StateError::Genesis);
        }
        let mut map = BTreeMap::new();
        for account in accounts {
            if account.status != Status::Active || account.pending.is_some() {
                return Err(StateError::Genesis);
            }
            if map.insert(account.id, account).is_some() {
                return Err(StateError::Exists);
            }
        }
        if !map.contains_key(&fee_sink) {
            return Err(StateError::FeeSink);
        }
        let issued = sum_balances(&map)?;
        let state = Self {
            network_id,
            protocol_version: PROTOCOL_VERSION,
            height: 0,
            issued_supply: issued,
            timelock,
            fees,
            fee_sink,
            genesis_commitment,
            accounts: map,
            immature: Vec::new(),
            escrow: 0,
            collect_fees: false,
        };
        state.check_invariants()?;
        Ok(state)
    }

    pub fn network_id(&self) -> NetworkId {
        self.network_id
    }
    pub fn protocol_version(&self) -> u16 {
        self.protocol_version
    }
    pub fn height(&self) -> u64 {
        self.height
    }
    pub fn issued_supply(&self) -> Amount {
        self.issued_supply
    }
    pub fn timelock(&self) -> u64 {
        self.timelock
    }
    pub fn fees(&self) -> FeeSchedule {
        self.fees
    }
    pub fn fee_sink(&self) -> HashPair {
        self.fee_sink
    }
    pub fn genesis_commitment(&self) -> HashPair {
        self.genesis_commitment
    }
    pub fn account(&self, id: HashPair) -> Result<&Account, StateError> {
        self.accounts.get(&id).ok_or(StateError::Missing)
    }
    pub fn accounts(&self) -> impl Iterator<Item = &Account> {
        self.accounts.values()
    }

    pub fn immature_total(&self) -> Result<u128, StateError> {
        sum_u128(self.immature.iter().map(|credit| credit.amount))
    }

    /// Mature credits whose unlock height has arrived, then move to the next height.
    ///
    /// This is one block step. A caller that loops it is replaying empty height,
    /// not mining. Block execution is what gives the step a proof of work.
    pub fn advance_for_block(&mut self) -> Result<(), StateError> {
        if self.collect_fees || self.escrow != 0 {
            return Err(StateError::MidBlock);
        }
        let next = self.height.checked_add(1).ok_or(StateError::Overflow)?;
        self.mature_through(next)?;
        self.height = next;
        self.check_invariants()
    }

    /// Subsequent fees in this block accrue to the coinbase escrow.
    pub fn start_fee_escrow(&mut self) -> Result<(), StateError> {
        if self.collect_fees || self.escrow != 0 {
            return Err(StateError::MidBlock);
        }
        self.collect_fees = true;
        Ok(())
    }

    /// Move escrow and the new subsidy into an immature credit. Returns the fee total.
    ///
    /// A zero credit still returns successfully and records no immature entry.
    /// The recipient must already exist. Coinbase does not create accounts.
    pub fn seal_coinbase(
        &mut self,
        recipient: HashPair,
        subsidy: u128,
        unlock_height: u64,
    ) -> Result<u128, StateError> {
        if !self.collect_fees {
            return Err(StateError::MidBlock);
        }
        if !self.accounts.contains_key(&recipient) {
            return Err(StateError::Missing);
        }
        let fees = self.escrow;
        let credit = subsidy.checked_add(fees).ok_or(StateError::Overflow)?;
        let issued = self
            .issued_supply
            .atomic()
            .checked_add(subsidy)
            .ok_or(StateError::Overflow)?;
        if credit > 0 {
            self.immature.push(ImmatureCredit {
                recipient,
                amount: credit,
                unlock_height,
            });
        }
        self.issued_supply = Amount::new(issued);
        self.escrow = 0;
        self.collect_fees = false;
        self.check_invariants()?;
        Ok(fees)
    }

    pub fn commitment(&self) -> Result<HashPair, StateError> {
        Ok(aegis_crypto::commit(domain::STATE, &self.encode_body()?)?)
    }

    pub fn effect_transfer(
        &mut self,
        from: HashPair,
        to: HashPair,
        amount: Amount,
        fee: u128,
    ) -> Result<(), StateError> {
        if amount.atomic() == 0 {
            return Err(StateError::ZeroAmount);
        }
        if from == to {
            return Err(StateError::SelfTransfer);
        }
        self.require_status(from, Status::Active)?;
        self.require_status_one_of(to, &[Status::Active, Status::Frozen])?;
        let debit = amount
            .atomic()
            .checked_add(fee)
            .ok_or(StateError::Overflow)?;
        self.reserve_escrow(fee)?;
        let mut credits = vec![(to, amount.atomic())];
        if let Some(credit) = self.sink_credit(fee) {
            credits.push(credit);
        }
        self.move_funds(from, debit, &credits)?;
        self.take_fee(fee)?;
        self.bump_nonce(from)?;
        self.check_invariants()
    }

    pub fn effect_create(
        &mut self,
        funding: HashPair,
        new_account: Account,
        endowment: Amount,
        fee: u128,
    ) -> Result<(), StateError> {
        self.require_status(funding, Status::Active)?;
        if self.accounts.contains_key(&new_account.id) {
            return Err(StateError::Exists);
        }
        if new_account.balance.atomic() != 0
            || new_account.nonce != 0
            || new_account.policy_version != 0
            || new_account.status != Status::Active
            || new_account.pending.is_some()
        {
            return Err(StateError::Genesis);
        }
        let debit = endowment
            .atomic()
            .checked_add(fee)
            .ok_or(StateError::Overflow)?;
        self.reserve_escrow(fee)?;
        let new_id = new_account.id;
        self.accounts.insert(new_id, new_account);
        let mut credits = vec![(new_id, endowment.atomic())];
        if let Some(credit) = self.sink_credit(fee) {
            credits.push(credit);
        }
        if let Err(err) = self.move_funds(funding, debit, &credits) {
            self.accounts.remove(&new_id);
            return Err(err);
        }
        if let Err(err) = self.take_fee(fee) {
            self.accounts.remove(&new_id);
            return Err(err);
        }
        self.bump_nonce(funding)?;
        self.check_invariants()
    }

    pub fn effect_rotate_spend(
        &mut self,
        subject: HashPair,
        new_policy: Policy,
        fee: u128,
    ) -> Result<(), StateError> {
        self.require_status(subject, Status::Active)?;
        self.ensure_changed_spend(subject, &new_policy)?;
        if !key_ids_disjoint(&new_policy, &self.account(subject)?.recovery) {
            return Err(StateError::SharedKey);
        }
        self.charge(subject, fee)?;
        self.accounts
            .get_mut(&subject)
            .ok_or(StateError::Missing)?
            .spend = new_policy;
        self.bump_nonce(subject)?;
        self.bump_version(subject)?;
        self.check_invariants()
    }

    pub fn effect_rotate_recovery(
        &mut self,
        subject: HashPair,
        new_policy: Policy,
        fee: u128,
    ) -> Result<(), StateError> {
        self.require_status(subject, Status::Active)?;
        {
            let account = self.accounts.get(&subject).ok_or(StateError::Missing)?;
            if new_policy.role() != Role::Recovery {
                return Err(StateError::Genesis);
            }
            if new_policy.id()? == account.recovery.id()? {
                return Err(StateError::Unchanged);
            }
            if !key_ids_disjoint(&account.spend, &new_policy) {
                return Err(StateError::SharedKey);
            }
        }
        self.charge(subject, fee)?;
        self.accounts
            .get_mut(&subject)
            .ok_or(StateError::Missing)?
            .recovery = new_policy;
        self.bump_nonce(subject)?;
        self.bump_version(subject)?;
        self.check_invariants()
    }

    pub fn effect_initiate_recovery(
        &mut self,
        subject: HashPair,
        new_spend: Policy,
        fee: u128,
    ) -> Result<(), StateError> {
        self.require_status(subject, Status::Active)?;
        self.ensure_changed_spend(subject, &new_spend)?;
        if !key_ids_disjoint(&new_spend, &self.account(subject)?.recovery) {
            return Err(StateError::SharedKey);
        }
        let unlock = self
            .height
            .checked_add(self.timelock)
            .ok_or(StateError::Overflow)?;
        self.charge(subject, fee)?;
        let account = self.accounts.get_mut(&subject).ok_or(StateError::Missing)?;
        account.status = Status::Frozen;
        account.pending = Some(PendingRecovery {
            unlock_height: unlock,
            spend: new_spend,
        });
        self.bump_nonce(subject)?;
        self.bump_version(subject)?;
        self.check_invariants()
    }

    pub fn effect_finalize_recovery(
        &mut self,
        subject: HashPair,
        new_spend: Policy,
        fee: u128,
    ) -> Result<(), StateError> {
        self.require_status(subject, Status::Frozen)?;
        let pending = self
            .accounts
            .get(&subject)
            .ok_or(StateError::Missing)?
            .pending
            .clone()
            .ok_or(StateError::Pending)?;
        if self.height < pending.unlock_height {
            return Err(StateError::Timelock);
        }
        if new_spend.canonical()? != pending.spend.canonical()? {
            return Err(StateError::Pending);
        }
        self.charge(subject, fee)?;
        {
            let account = self.accounts.get_mut(&subject).ok_or(StateError::Missing)?;
            account.spend = pending.spend;
            account.pending = None;
            account.status = Status::Active;
        }
        self.bump_nonce(subject)?;
        self.bump_version(subject)?;
        self.check_invariants()
    }

    pub fn effect_cancel_recovery(
        &mut self,
        subject: HashPair,
        fee: u128,
    ) -> Result<(), StateError> {
        self.require_status(subject, Status::Frozen)?;
        if self.account(subject)?.pending.is_none() {
            return Err(StateError::Pending);
        }
        self.charge(subject, fee)?;
        {
            let account = self.accounts.get_mut(&subject).ok_or(StateError::Missing)?;
            account.pending = None;
            account.status = Status::Active;
        }
        self.bump_nonce(subject)?;
        self.bump_version(subject)?;
        self.check_invariants()
    }

    pub fn encode(&self) -> Result<Vec<u8>, StateError> {
        let body = self.encode_body()?;
        let commitment = aegis_crypto::commit(domain::STATE, &body)?;
        let mut out = body;
        out.extend_from_slice(commitment.as_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, StateError> {
        if bytes.len() < HashPair::LEN {
            return Err(StateError::Corrupt);
        }
        let (body, tail) = bytes.split_at(bytes.len() - HashPair::LEN);
        let mut expected = [0u8; 96];
        expected.copy_from_slice(tail);
        let got = aegis_crypto::commit(domain::STATE, body)?;
        if got.as_bytes() != &expected {
            return Err(StateError::Corrupt);
        }
        let state = Self::decode_body(body)?;
        state.check_invariants()?;
        Ok(state)
    }

    fn encode_body(&self) -> Result<Vec<u8>, StateError> {
        if self.collect_fees || self.escrow != 0 {
            return Err(StateError::MidBlock);
        }
        let mut enc = Encoder::new();
        enc.u16(self.protocol_version);
        enc.fixed(self.network_id.as_bytes());
        enc.u64(self.height);
        enc.u128(self.issued_supply.atomic());
        enc.u64(self.timelock);
        self.fees.write(&mut enc);
        enc.fixed(self.fee_sink.as_bytes());
        enc.fixed(self.genesis_commitment.as_bytes());
        enc.fixed(registry_commitment()?.as_bytes());
        let count = u32::try_from(self.accounts.len()).map_err(|_| StateError::Overflow)?;
        enc.u32(count);
        let mut payloads = Vec::with_capacity(self.accounts.len());
        for account in self.accounts.values() {
            encode_account(&mut enc, account)?;
            payloads.push(account_bytes(account)?);
        }
        let immature_count =
            u32::try_from(self.immature.len()).map_err(|_| StateError::Overflow)?;
        enc.u32(immature_count);
        for credit in &self.immature {
            enc.fixed(credit.recipient.as_bytes());
            enc.u128(credit.amount);
            enc.u64(credit.unlock_height);
        }
        enc.fixed(account_root(&payloads)?.as_bytes());
        Ok(enc.finish())
    }

    fn decode_body(body: &[u8]) -> Result<Self, StateError> {
        let mut dec = Decoder::new(body);
        let protocol_version = dec.u16()?;
        if protocol_version != PROTOCOL_VERSION {
            return Err(StateError::Genesis);
        }
        let network_id = NetworkId::from_bytes(dec.fixed()?);
        let height = dec.u64()?;
        let issued_supply = Amount::new(dec.u128()?);
        let timelock = dec.u64()?;
        let fees = FeeSchedule::read(&mut dec)?;
        let fee_sink = HashPair::from_bytes(dec.fixed()?);
        let genesis_commitment = HashPair::from_bytes(dec.fixed()?);
        let stored_registry = HashPair::from_bytes(dec.fixed()?);
        if stored_registry != registry_commitment()? {
            return Err(StateError::Registry);
        }
        let count = dec.u32()? as usize;
        let mut accounts = BTreeMap::new();
        let mut previous: Option<HashPair> = None;
        for _ in 0..count {
            let account = decode_account(&mut dec)?;
            if let Some(prev) = previous {
                if account.id <= prev {
                    return Err(StateError::Corrupt);
                }
            }
            previous = Some(account.id);
            if accounts.insert(account.id, account).is_some() {
                return Err(StateError::Corrupt);
            }
        }
        let immature_count = dec.u32()? as usize;
        let mut immature = Vec::with_capacity(immature_count);
        for _ in 0..immature_count {
            immature.push(ImmatureCredit {
                recipient: HashPair::from_bytes(dec.fixed()?),
                amount: dec.u128()?,
                unlock_height: dec.u64()?,
            });
        }
        let stored_root = HashPair::from_bytes(dec.fixed()?);
        dec.finish()?;
        if !accounts.contains_key(&fee_sink) {
            return Err(StateError::FeeSink);
        }
        let payloads = accounts
            .values()
            .map(account_bytes)
            .collect::<Result<Vec<_>, _>>()?;
        if account_root(&payloads)? != stored_root {
            return Err(StateError::Corrupt);
        }
        let state = Self {
            network_id,
            protocol_version,
            height,
            issued_supply,
            timelock,
            fees,
            fee_sink,
            genesis_commitment,
            accounts,
            immature,
            escrow: 0,
            collect_fees: false,
        };
        state.check_invariants()?;
        Ok(state)
    }

    fn require_status(&self, id: HashPair, status: Status) -> Result<(), StateError> {
        if self.account(id)?.status != status {
            Err(StateError::Status)
        } else {
            Ok(())
        }
    }

    fn require_status_one_of(&self, id: HashPair, allowed: &[Status]) -> Result<(), StateError> {
        let status = self.account(id)?.status;
        if allowed.contains(&status) {
            Ok(())
        } else {
            Err(StateError::Status)
        }
    }

    fn ensure_changed_spend(&self, id: HashPair, new_policy: &Policy) -> Result<(), StateError> {
        if new_policy.role() != Role::Spend {
            return Err(StateError::Genesis);
        }
        if new_policy.id()? == self.account(id)?.spend.id()? {
            return Err(StateError::Unchanged);
        }
        Ok(())
    }

    fn charge(&mut self, payer: HashPair, fee: u128) -> Result<(), StateError> {
        if fee == 0 {
            return Ok(());
        }
        self.reserve_escrow(fee)?;
        if self.collect_fees {
            self.move_funds(payer, fee, &[])?;
            self.take_fee(fee)
        } else {
            self.move_funds(payer, fee, &[(self.fee_sink, fee)])
        }
    }

    fn sink_credit(&self, fee: u128) -> Option<(HashPair, u128)> {
        if self.collect_fees || fee == 0 {
            None
        } else {
            Some((self.fee_sink, fee))
        }
    }

    fn reserve_escrow(&self, fee: u128) -> Result<(), StateError> {
        if self.collect_fees && fee > 0 {
            self.escrow.checked_add(fee).ok_or(StateError::Overflow)?;
        }
        Ok(())
    }

    fn take_fee(&mut self, fee: u128) -> Result<(), StateError> {
        if self.collect_fees && fee > 0 {
            self.escrow = self.escrow.checked_add(fee).ok_or(StateError::Overflow)?;
        }
        Ok(())
    }

    fn mature_through(&mut self, height: u64) -> Result<(), StateError> {
        let pending = std::mem::take(&mut self.immature);
        let mut still = Vec::new();
        for credit in pending {
            if credit.unlock_height <= height {
                let account = self
                    .accounts
                    .get_mut(&credit.recipient)
                    .ok_or(StateError::Missing)?;
                account.balance = Amount::new(
                    account
                        .balance
                        .atomic()
                        .checked_add(credit.amount)
                        .ok_or(StateError::Overflow)?,
                );
            } else {
                still.push(credit);
            }
        }
        self.immature = still;
        Ok(())
    }

    fn move_funds(
        &mut self,
        payer: HashPair,
        debit: u128,
        credits: &[(HashPair, u128)],
    ) -> Result<(), StateError> {
        let mut credit_map: BTreeMap<HashPair, u128> = BTreeMap::new();
        for (id, amount) in credits {
            if *amount == 0 {
                continue;
            }
            if !self.accounts.contains_key(id) {
                return Err(StateError::Missing);
            }
            let entry = credit_map.entry(*id).or_insert(0);
            *entry = entry.checked_add(*amount).ok_or(StateError::Overflow)?;
        }
        let payer_balance = self.account(payer)?.balance.atomic();
        let debited = payer_balance
            .checked_sub(debit)
            .ok_or(StateError::Balance)?;
        let payer_credit = credit_map.remove(&payer).unwrap_or(0);
        let final_payer = debited
            .checked_add(payer_credit)
            .ok_or(StateError::Overflow)?;
        self.accounts
            .get_mut(&payer)
            .ok_or(StateError::Missing)?
            .balance = Amount::new(final_payer);
        for (id, amount) in credit_map {
            let account = self.accounts.get_mut(&id).ok_or(StateError::Missing)?;
            account.balance = Amount::new(
                account
                    .balance
                    .atomic()
                    .checked_add(amount)
                    .ok_or(StateError::Overflow)?,
            );
        }
        Ok(())
    }

    fn bump_nonce(&mut self, id: HashPair) -> Result<(), StateError> {
        let account = self.accounts.get_mut(&id).ok_or(StateError::Missing)?;
        account.nonce = account.nonce.checked_add(1).ok_or(StateError::Overflow)?;
        Ok(())
    }

    fn bump_version(&mut self, id: HashPair) -> Result<(), StateError> {
        let account = self.accounts.get_mut(&id).ok_or(StateError::Missing)?;
        account.policy_version = account
            .policy_version
            .checked_add(1)
            .ok_or(StateError::Overflow)?;
        Ok(())
    }

    fn check_invariants(&self) -> Result<(), StateError> {
        let liquid = sum_balances(&self.accounts)?.atomic();
        let immature = self.immature_total()?;
        let total = liquid
            .checked_add(immature)
            .and_then(|value| value.checked_add(self.escrow))
            .ok_or(StateError::Overflow)?;
        if total != self.issued_supply.atomic() {
            return Err(StateError::Supply);
        }
        if !self.accounts.contains_key(&self.fee_sink) {
            return Err(StateError::FeeSink);
        }
        for account in self.accounts.values() {
            if account.spend.role() != Role::Spend || account.recovery.role() != Role::Recovery {
                return Err(StateError::Genesis);
            }
            if !key_ids_disjoint(&account.spend, &account.recovery) {
                return Err(StateError::SharedKey);
            }
            match (account.status, account.pending.is_some()) {
                (Status::Active, false) | (Status::Frozen, true) => {}
                _ => return Err(StateError::Status),
            }
        }
        Ok(())
    }
}

pub fn descriptor(
    network: &NetworkId,
    salt: &[u8; 32],
    spend: &Policy,
    recovery: &Policy,
) -> Result<Vec<u8>, StateError> {
    let mut enc = Encoder::new();
    enc.fixed(network.as_bytes());
    enc.fixed(salt);
    spend.encode_into(&mut enc)?;
    recovery.encode_into(&mut enc)?;
    Ok(enc.finish())
}

pub fn derive_account_id(
    network: &NetworkId,
    salt: &[u8; 32],
    spend: &Policy,
    recovery: &Policy,
) -> Result<HashPair, StateError> {
    Ok(account_id(&descriptor(network, salt, spend, recovery)?)?)
}

fn sum_balances(accounts: &BTreeMap<HashPair, Account>) -> Result<Amount, StateError> {
    Ok(Amount::new(sum_u128(
        accounts.values().map(|account| account.balance.atomic()),
    )?))
}

fn sum_u128(values: impl Iterator<Item = u128>) -> Result<u128, StateError> {
    let mut total = 0u128;
    for value in values {
        total = total.checked_add(value).ok_or(StateError::Overflow)?;
    }
    Ok(total)
}

fn account_bytes(account: &Account) -> Result<Vec<u8>, StateError> {
    let mut enc = Encoder::new();
    encode_account(&mut enc, account)?;
    Ok(enc.finish())
}

fn account_root(payloads: &[Vec<u8>]) -> Result<HashPair, StateError> {
    Ok(aegis_tree::root(payloads)?)
}

fn encode_account(enc: &mut Encoder, account: &Account) -> Result<(), StateError> {
    enc.fixed(account.id.as_bytes());
    enc.u128(account.balance.atomic());
    enc.u64(account.nonce);
    enc.u64(account.policy_version);
    enc.u16(account.status as u16);
    account.spend.encode_into(enc)?;
    account.recovery.encode_into(enc)?;
    match &account.pending {
        None => enc.u8(0),
        Some(pending) => {
            enc.u8(1);
            enc.u64(pending.unlock_height);
            pending.spend.encode_into(enc)?;
        }
    }
    Ok(())
}

fn decode_account(dec: &mut Decoder<'_>) -> Result<Account, StateError> {
    let id = HashPair::from_bytes(dec.fixed()?);
    let balance = Amount::new(dec.u128()?);
    let nonce = dec.u64()?;
    let policy_version = dec.u64()?;
    let status = Status::from_u16(dec.u16()?).ok_or(StateError::Corrupt)?;
    let spend = Policy::decode(dec)?;
    let recovery = Policy::decode(dec)?;
    if spend.role() != Role::Spend || recovery.role() != Role::Recovery {
        return Err(StateError::Genesis);
    }
    let pending = match dec.u8()? {
        0 => None,
        1 => {
            let unlock_height = dec.u64()?;
            let spend = Policy::decode(dec)?;
            if spend.role() != Role::Spend {
                return Err(StateError::Genesis);
            }
            Some(PendingRecovery {
                unlock_height,
                spend,
            })
        }
        _ => return Err(StateError::Corrupt),
    };
    match (status, pending.is_some()) {
        (Status::Active, false) | (Status::Frozen, true) => {}
        _ => return Err(StateError::Status),
    }
    Ok(Account {
        id,
        balance,
        nonce,
        policy_version,
        spend,
        recovery,
        status,
        pending,
    })
}

/// Devnet timelock constant re-exported for callers that want the provisional value.
pub const DEVNET_TIMELOCK: u64 = RECOVERY_TIMELOCK_BLOCKS;

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_primitives::{AlgorithmId, DEVNET_NETWORK_ID};

    fn policy(role: Role, mark: u8) -> Policy {
        Policy::seal(
            role,
            vec![
                (AlgorithmId::ML_DSA_65, vec![mark; 1952]),
                (
                    AlgorithmId::SLH_DSA_SHAKE_192S,
                    vec![mark.wrapping_add(1); 48],
                ),
            ],
        )
        .unwrap()
    }

    fn fixture(balance: u128) -> (LedgerState, HashPair) {
        let spend = policy(Role::Spend, 0x11);
        let recovery = policy(Role::Recovery, 0x21);
        let salt = [9u8; 32];
        let id = derive_account_id(&DEVNET_NETWORK_ID, &salt, &spend, &recovery).unwrap();
        let account = Account::genesis(id, Amount::new(balance), spend, recovery).unwrap();
        let state = LedgerState::from_accounts(
            DEVNET_NETWORK_ID,
            DEVNET_TIMELOCK,
            FeeSchedule::ZERO,
            id,
            HashPair::from_bytes([7u8; 96]),
            vec![account],
        )
        .unwrap();
        (state, id)
    }

    #[test]
    fn transfer_conserves_supply_and_rejects_overspend() {
        let (mut state, id) = fixture(1_000);
        let spend_b = policy(Role::Spend, 0x31);
        let recovery_b = policy(Role::Recovery, 0x41);
        let salt = [3u8; 32];
        let id_b = derive_account_id(&DEVNET_NETWORK_ID, &salt, &spend_b, &recovery_b).unwrap();
        let fresh = Account::genesis(id_b, Amount::ZERO, spend_b, recovery_b).unwrap();
        state.effect_create(id, fresh, Amount::new(100), 0).unwrap();
        assert_eq!(state.account(id).unwrap().balance().atomic(), 900);
        assert_eq!(state.account(id_b).unwrap().balance().atomic(), 100);
        assert_eq!(state.issued_supply().atomic(), 1_000);
        let err = state
            .effect_transfer(id_b, id, Amount::new(101), 0)
            .unwrap_err();
        assert_eq!(err, StateError::Balance);
        assert_eq!(state.account(id_b).unwrap().balance().atomic(), 100);
    }

    #[test]
    fn recovery_timelock_and_restart_codec() {
        let (mut state, id) = fixture(500);
        let replacement = policy(Role::Spend, 0x51);
        state
            .effect_initiate_recovery(id, replacement.clone(), 0)
            .unwrap();
        assert_eq!(state.account(id).unwrap().status(), Status::Frozen);
        let err = state
            .effect_transfer(id, id, Amount::new(1), 0)
            .unwrap_err();
        assert!(matches!(err, StateError::SelfTransfer | StateError::Status));
        let early = state.effect_finalize_recovery(id, replacement.clone(), 0);
        assert_eq!(early.unwrap_err(), StateError::Timelock);
        for _ in 0..DEVNET_TIMELOCK {
            state.advance_for_block().unwrap();
        }
        state.effect_finalize_recovery(id, replacement, 0).unwrap();
        assert_eq!(state.account(id).unwrap().status(), Status::Active);
        let bytes = state.encode().unwrap();
        let loaded = LedgerState::decode(&bytes).unwrap();
        assert_eq!(loaded, state);
        let mut torn = bytes.clone();
        torn.pop();
        assert_eq!(LedgerState::decode(&torn).unwrap_err(), StateError::Corrupt);
        let mut flipped = bytes.clone();
        flipped[20] ^= 0xff;
        assert!(LedgerState::decode(&flipped).is_err());
    }

    #[test]
    fn fee_to_distinct_sink_conserves_supply() {
        let (mut state, treasury) = fixture(1_000);
        let spend_b = policy(Role::Spend, 0x61);
        let recovery_b = policy(Role::Recovery, 0x71);
        let id_b =
            derive_account_id(&DEVNET_NETWORK_ID, &[4u8; 32], &spend_b, &recovery_b).unwrap();
        state
            .effect_create(
                treasury,
                Account::genesis(id_b, Amount::ZERO, spend_b, recovery_b).unwrap(),
                Amount::new(200),
                0,
            )
            .unwrap();
        // Make the new account the fee sink by rebuilding is not supported.
        // Charge a fee while the sink is the treasury: payer is B.
        state
            .effect_transfer(id_b, treasury, Amount::new(50), 7)
            .unwrap();
        assert_eq!(state.account(id_b).unwrap().balance().atomic(), 143);
        assert_eq!(state.issued_supply().atomic(), 1_000);
        let sum: u128 = state.accounts().map(|a| a.balance().atomic()).sum();
        assert_eq!(sum, 1_000);
    }

    #[test]
    fn coinbase_stays_immature_until_its_unlock_block() {
        let (mut state, id) = fixture(1_000);
        state.advance_for_block().unwrap();
        state.start_fee_escrow().unwrap();
        let fees = state.seal_coinbase(id, 50, state.height() + 2).unwrap();
        assert_eq!(fees, 0);
        assert_eq!(state.issued_supply().atomic(), 1_050);
        assert_eq!(state.account(id).unwrap().balance().atomic(), 1_000);
        assert_eq!(state.immature_total().unwrap(), 50);
        state.advance_for_block().unwrap();
        assert_eq!(state.account(id).unwrap().balance().atomic(), 1_000);
        state.advance_for_block().unwrap();
        assert_eq!(state.account(id).unwrap().balance().atomic(), 1_050);
        assert_eq!(state.immature_total().unwrap(), 0);
        let loaded = LedgerState::decode(&state.encode().unwrap()).unwrap();
        assert_eq!(loaded, state);
    }

    #[test]
    fn block_fees_wait_in_escrow_instead_of_the_sink() {
        let (mut state, treasury) = fixture(1_000);
        let spend_b = policy(Role::Spend, 0x81);
        let recovery_b = policy(Role::Recovery, 0x91);
        let id_b =
            derive_account_id(&DEVNET_NETWORK_ID, &[8u8; 32], &spend_b, &recovery_b).unwrap();
        state
            .effect_create(
                treasury,
                Account::genesis(id_b, Amount::ZERO, spend_b, recovery_b).unwrap(),
                Amount::new(200),
                0,
            )
            .unwrap();
        state.advance_for_block().unwrap();
        state.start_fee_escrow().unwrap();
        state
            .effect_transfer(id_b, treasury, Amount::new(50), 7)
            .unwrap();
        assert_eq!(state.account(id_b).unwrap().balance().atomic(), 143);
        assert_eq!(state.account(treasury).unwrap().balance().atomic(), 850);
        assert_eq!(state.escrow, 7);
        let fees = state.seal_coinbase(treasury, 0, 90).unwrap();
        assert_eq!(fees, 7);
        assert_eq!(state.issued_supply().atomic(), 1_000);
        assert_eq!(state.immature_total().unwrap(), 7);
        assert!(state.encode().is_ok());
    }
}

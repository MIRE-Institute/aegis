use std::collections::BTreeMap;

use aegis_crypto::{commit, registry_commitment, verify};
use aegis_policy::Policy;
use aegis_primitives::{
    domain, Amount, HashPair, NetworkId, Role, ASERT_HALF_LIFE, COINBASE_MATURITY,
    DEVNET_BLOCK_INTERVAL, DEVNET_GENESIS_TIME,
};
use aegis_state::{derive_account_id, descriptor, Account, FeeSchedule, LedgerState};

use crate::tx::{signing_message, Witness};
use crate::LedgerError;

pub struct GenesisSpec {
    pub network_id: NetworkId,
    pub timelock: u64,
    pub fees: FeeSchedule,
    pub allocation: Amount,
    pub salt: [u8; 32],
    pub spend: Policy,
    pub recovery: Policy,
    pub pops: Vec<Witness>,
    pub consensus: ConsensusParams,
}

/// Block-production parameters committed by genesis. Devnet values are explicit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsensusParams {
    pub ideal_block_seconds: u64,
    pub half_life_seconds: u64,
    pub pow_limit: [u8; 48],
    pub genesis_target: [u8; 48],
    pub genesis_time: u64,
    pub subsidy: u128,
    pub coinbase_maturity: u64,
}

impl ConsensusParams {
    /// Easiest legal target. A nonce search here is not hashpower security.
    pub fn devnet() -> Self {
        Self {
            ideal_block_seconds: DEVNET_BLOCK_INTERVAL,
            half_life_seconds: ASERT_HALF_LIFE,
            pow_limit: [0xff; 48],
            genesis_target: [0xff; 48],
            genesis_time: DEVNET_GENESIS_TIME,
            subsidy: 0,
            coinbase_maturity: COINBASE_MATURITY,
        }
    }

    pub fn check(&self) -> Result<(), &'static str> {
        if self.ideal_block_seconds == 0
            || self.half_life_seconds == 0
            || self.coinbase_maturity == 0
        {
            return Err("consensus interval is zero");
        }
        if self.pow_limit == [0u8; 48] || self.genesis_target == [0u8; 48] {
            return Err("target is zero");
        }
        if self.genesis_target.as_slice() > self.pow_limit.as_slice() {
            return Err("genesis target exceeds the proof-of-work limit");
        }
        Ok(())
    }

    pub fn write(&self, enc: &mut aegis_codec::Encoder) {
        enc.u64(self.ideal_block_seconds);
        enc.u64(self.half_life_seconds);
        enc.fixed(&self.pow_limit);
        enc.fixed(&self.genesis_target);
        enc.u64(self.genesis_time);
        enc.u128(self.subsidy);
        enc.u64(self.coinbase_maturity);
    }

    pub fn read(dec: &mut aegis_codec::Decoder<'_>) -> Result<Self, aegis_codec::CodecError> {
        Ok(Self {
            ideal_block_seconds: dec.u64()?,
            half_life_seconds: dec.u64()?,
            pow_limit: dec.fixed()?,
            genesis_target: dec.fixed()?,
            genesis_time: dec.u64()?,
            subsidy: dec.u128()?,
            coinbase_maturity: dec.u64()?,
        })
    }
}

pub struct Established {
    pub genesis_bytes: Vec<u8>,
    pub state: LedgerState,
    pub treasury: HashPair,
}

#[derive(Clone, Debug)]
pub struct GenesisView {
    pub network_id: NetworkId,
    pub timelock: u64,
    pub fees: FeeSchedule,
    pub allocation: Amount,
    pub salt: [u8; 32],
    pub spend: Policy,
    pub recovery: Policy,
    pub commitment: HashPair,
    pub consensus: ConsensusParams,
}

pub fn establish(spec: GenesisSpec) -> Result<Established, LedgerError> {
    spec.consensus
        .check()
        .map_err(|_| LedgerError::State(aegis_state::StateError::Genesis))?;
    let preimage = descriptor(&spec.network_id, &spec.salt, &spec.spend, &spec.recovery)?;
    verify_pops(&preimage, &spec.spend, &spec.recovery, &spec.pops)?;
    let treasury = derive_account_id(&spec.network_id, &spec.salt, &spec.spend, &spec.recovery)?;
    let account = Account::genesis(
        treasury,
        spec.allocation,
        spec.spend.clone(),
        spec.recovery.clone(),
    )?;
    let (genesis_bytes, commitment) = serialize_genesis(&spec)?;
    let state = LedgerState::from_accounts(
        spec.network_id,
        spec.timelock,
        spec.fees,
        treasury,
        commitment,
        vec![account],
    )?;
    Ok(Established {
        genesis_bytes,
        state,
        treasury,
    })
}

/// Serializes a genesis manifest. This does not verify proofs of possession.
/// [`establish`] is the constructor that does.
pub fn serialize_genesis(spec: &GenesisSpec) -> Result<(Vec<u8>, HashPair), LedgerError> {
    let body = encode_body(spec)?;
    let commitment = commit(domain::GENESIS, &body)?;
    let mut genesis_bytes = body;
    genesis_bytes.extend_from_slice(commitment.as_bytes());
    Ok((genesis_bytes, commitment))
}

pub fn link(genesis_bytes: &[u8], state: &LedgerState) -> Result<GenesisView, LedgerError> {
    let view = decode_genesis(genesis_bytes)?;
    if state.genesis_commitment() != view.commitment
        || state.network_id() != view.network_id
        || state.timelock() != view.timelock
        || state.fees() != view.fees
    {
        return Err(LedgerError::GenesisLink);
    }
    Ok(view)
}

pub fn verify_pops(
    descriptor_bytes: &[u8],
    spend: &Policy,
    recovery: &Policy,
    pops: &[Witness],
) -> Result<(), LedgerError> {
    let mut expected: BTreeMap<(Role, HashPair), &[u8]> = BTreeMap::new();
    for key in spend.keys() {
        expected.insert((Role::PopSpend, key.key_id), key.public_key.as_slice());
    }
    for key in recovery.keys() {
        expected.insert((Role::PopRecovery, key.key_id), key.public_key.as_slice());
    }
    if pops.len() != expected.len() {
        return Err(LedgerError::GenesisPop);
    }
    for pop in pops {
        let Some(pk) = expected.get(&(pop.role, pop.key_id)) else {
            return Err(LedgerError::GenesisPop);
        };
        let message = signing_message(pop.role, descriptor_bytes);
        verify(pop.algorithm, pk, &message, &pop.signature).map_err(|_| LedgerError::GenesisPop)?;
    }
    Ok(())
}

fn encode_body(spec: &GenesisSpec) -> Result<Vec<u8>, LedgerError> {
    let mut enc = aegis_codec::Encoder::new();
    enc.u16(aegis_primitives::PROTOCOL_VERSION);
    enc.fixed(spec.network_id.as_bytes());
    enc.u64(spec.timelock);
    spec.fees.write(&mut enc);
    enc.u128(spec.allocation.atomic());
    enc.fixed(&spec.salt);
    spec.spend.encode_into(&mut enc)?;
    spec.recovery.encode_into(&mut enc)?;
    enc.fixed(registry_commitment()?.as_bytes());
    let count = u32::try_from(spec.pops.len()).map_err(|_| LedgerError::Oversized)?;
    enc.u32(count);
    for pop in &spec.pops {
        enc.u16(pop.role as u16);
        enc.fixed(pop.key_id.as_bytes());
        enc.u16(pop.algorithm.get());
        enc.bytes(&pop.signature)?;
    }
    spec.consensus.write(&mut enc);
    Ok(enc.finish())
}

fn decode_genesis(bytes: &[u8]) -> Result<GenesisView, LedgerError> {
    if bytes.len() < HashPair::LEN {
        return Err(LedgerError::GenesisLink);
    }
    let (body, tail) = bytes.split_at(bytes.len() - HashPair::LEN);
    let got = commit(domain::GENESIS, body)?;
    let mut expected = [0u8; 96];
    expected.copy_from_slice(tail);
    if got.as_bytes() != &expected {
        return Err(LedgerError::GenesisLink);
    }
    let mut dec = aegis_codec::Decoder::new(body);
    let version = dec.u16()?;
    if version != aegis_primitives::PROTOCOL_VERSION {
        return Err(LedgerError::Version);
    }
    let network_id = NetworkId::from_bytes(dec.fixed()?);
    let timelock = dec.u64()?;
    let fees = FeeSchedule::read(&mut dec)?;
    let allocation = Amount::new(dec.u128()?);
    let salt = dec.fixed()?;
    let spend = Policy::decode(&mut dec)?;
    let recovery = Policy::decode(&mut dec)?;
    let _registry = HashPair::from_bytes(dec.fixed()?);
    let count = dec.u32()? as usize;
    for _ in 0..count {
        let _role = dec.u16()?;
        let _key = dec.fixed::<96>()?;
        let _alg = dec.u16()?;
        let _sig = dec.bytes(aegis_primitives::MAX_SIG_LEN)?;
    }
    let consensus = ConsensusParams::read(&mut dec)?;
    dec.finish()?;
    consensus
        .check()
        .map_err(|_| LedgerError::State(aegis_state::StateError::Genesis))?;
    Ok(GenesisView {
        network_id,
        timelock,
        fees,
        allocation,
        salt,
        spend,
        recovery,
        commitment: got,
        consensus,
    })
}

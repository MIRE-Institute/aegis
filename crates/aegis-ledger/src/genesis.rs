use std::collections::BTreeMap;

use aegis_crypto::{commit, registry_commitment, verify};
use aegis_policy::Policy;
use aegis_primitives::{domain, Amount, HashPair, NetworkId, Role};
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
}

pub fn establish(spec: GenesisSpec) -> Result<Established, LedgerError> {
    let preimage = descriptor(&spec.network_id, &spec.salt, &spec.spend, &spec.recovery)?;
    verify_pops(&preimage, &spec.spend, &spec.recovery, &spec.pops)?;
    let treasury = derive_account_id(&spec.network_id, &spec.salt, &spec.spend, &spec.recovery)?;
    let account = Account::genesis(
        treasury,
        spec.allocation,
        spec.spend.clone(),
        spec.recovery.clone(),
    )?;
    let body = encode_body(&spec)?;
    let commitment = commit(domain::GENESIS, &body)?;
    let mut genesis_bytes = body;
    genesis_bytes.extend_from_slice(commitment.as_bytes());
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
    dec.finish()?;
    Ok(GenesisView {
        network_id,
        timelock,
        fees,
        allocation,
        salt,
        spend,
        recovery,
        commitment: got,
    })
}

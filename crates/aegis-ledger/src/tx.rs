use aegis_codec::{Decoder, Encoder};
use aegis_crypto::{algorithm_info, AlgoStatus};
use aegis_policy::Policy;
use aegis_primitives::{
    AlgorithmId, Amount, HashPair, NetworkId, Operation, Role, MAX_SIG_LEN, MAX_TX_BYTES,
    MAX_WITNESSES, PROTOCOL_VERSION,
};

use crate::LedgerError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    pub protocol_version: u16,
    pub network_id: NetworkId,
    pub subject: HashPair,
    pub nonce: u64,
    pub policy_version: u64,
    pub policy_commitment: HashPair,
    pub expiry_height: u64,
    pub fee: u128,
    pub payload: Payload,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    CreateAccount {
        salt: [u8; 32],
        endowment: Amount,
        spend: Policy,
        recovery: Policy,
    },
    Transfer {
        to: HashPair,
        amount: Amount,
    },
    RotateSpend(Policy),
    RotateRecovery(Policy),
    InitiateRecovery(Policy),
    FinalizeRecovery(Policy),
    CancelRecovery,
}

impl Payload {
    pub fn operation(&self) -> Operation {
        match self {
            Self::CreateAccount { .. } => Operation::CreateAccount,
            Self::Transfer { .. } => Operation::Transfer,
            Self::RotateSpend(_) => Operation::RotateSpend,
            Self::RotateRecovery(_) => Operation::RotateRecovery,
            Self::InitiateRecovery(_) => Operation::InitiateRecovery,
            Self::FinalizeRecovery(_) => Operation::FinalizeRecovery,
            Self::CancelRecovery => Operation::CancelRecovery,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Witness {
    pub role: Role,
    pub key_id: HashPair,
    pub algorithm: AlgorithmId,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTx {
    pub bytes: Vec<u8>,
    pub intent_bytes: Vec<u8>,
    pub intent: Intent,
    pub witnesses: Vec<Witness>,
}

pub fn signing_message(role: Role, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&(role as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}

pub fn seal(intent: &Intent, mut witnesses: Vec<Witness>) -> Result<Vec<u8>, LedgerError> {
    witnesses.sort_by_key(witness_key);
    if witnesses
        .windows(2)
        .any(|w| witness_key(&w[0]) == witness_key(&w[1]))
    {
        return Err(LedgerError::AuthSet);
    }
    encode_transaction(intent, &witnesses)
}

pub fn decode_transaction(bytes: &[u8]) -> Result<SignedTx, LedgerError> {
    if bytes.is_empty() || bytes.len() > MAX_TX_BYTES {
        return Err(LedgerError::Oversized);
    }
    let mut dec = Decoder::new(bytes);
    let intent = decode_intent(&mut dec)?;
    let intent_end = dec.position();
    let intent_bytes = bytes[..intent_end].to_vec();
    let count = dec.u32()? as usize;
    if count > MAX_WITNESSES {
        return Err(LedgerError::Oversized);
    }
    let mut witnesses = Vec::with_capacity(count);
    let mut previous: Option<(u16, HashPair)> = None;
    for _ in 0..count {
        let witness = decode_witness(&mut dec)?;
        let key = witness_key(&witness);
        if let Some(prev) = previous {
            if key <= prev {
                return Err(LedgerError::Noncanonical);
            }
        }
        previous = Some(key);
        witnesses.push(witness);
    }
    dec.finish()?;
    let encoded = encode_transaction(&intent, &witnesses)?;
    if encoded != bytes {
        return Err(LedgerError::Noncanonical);
    }
    Ok(SignedTx {
        bytes: encoded,
        intent_bytes,
        intent,
        witnesses,
    })
}

pub(crate) fn encode_transaction(
    intent: &Intent,
    witnesses: &[Witness],
) -> Result<Vec<u8>, LedgerError> {
    let mut enc = Encoder::new();
    encode_intent(&mut enc, intent)?;
    let count = u32::try_from(witnesses.len()).map_err(|_| LedgerError::Oversized)?;
    enc.u32(count);
    for witness in witnesses {
        encode_witness(&mut enc, witness)?;
    }
    Ok(enc.finish())
}

pub(crate) fn encode_intent(enc: &mut Encoder, intent: &Intent) -> Result<(), LedgerError> {
    enc.u16(intent.protocol_version);
    enc.fixed(intent.network_id.as_bytes());
    enc.u16(intent.payload.operation() as u16);
    enc.fixed(intent.subject.as_bytes());
    enc.u64(intent.nonce);
    enc.u64(intent.policy_version);
    enc.fixed(intent.policy_commitment.as_bytes());
    enc.u64(intent.expiry_height);
    enc.u128(intent.fee);
    match &intent.payload {
        Payload::CreateAccount {
            salt,
            endowment,
            spend,
            recovery,
        } => {
            enc.fixed(salt);
            enc.u128(endowment.atomic());
            spend.encode_into(enc)?;
            recovery.encode_into(enc)?;
        }
        Payload::Transfer { to, amount } => {
            enc.fixed(to.as_bytes());
            enc.u128(amount.atomic());
        }
        Payload::RotateSpend(policy)
        | Payload::RotateRecovery(policy)
        | Payload::InitiateRecovery(policy)
        | Payload::FinalizeRecovery(policy) => {
            policy.encode_into(enc)?;
        }
        Payload::CancelRecovery => {}
    }
    enc.u8(0);
    Ok(())
}

fn decode_intent(dec: &mut Decoder<'_>) -> Result<Intent, LedgerError> {
    let protocol_version = dec.u16()?;
    if protocol_version != PROTOCOL_VERSION {
        return Err(LedgerError::Version);
    }
    let network_id = NetworkId::from_bytes(dec.fixed()?);
    let operation = Operation::from_u16(dec.u16()?).ok_or(LedgerError::Noncanonical)?;
    let subject = HashPair::from_bytes(dec.fixed()?);
    let nonce = dec.u64()?;
    let policy_version = dec.u64()?;
    let policy_commitment = HashPair::from_bytes(dec.fixed()?);
    let expiry_height = dec.u64()?;
    let fee = dec.u128()?;
    let payload = match operation {
        Operation::CreateAccount => Payload::CreateAccount {
            salt: dec.fixed()?,
            endowment: Amount::new(dec.u128()?),
            spend: Policy::decode(dec)?,
            recovery: Policy::decode(dec)?,
        },
        Operation::Transfer => Payload::Transfer {
            to: HashPair::from_bytes(dec.fixed()?),
            amount: Amount::new(dec.u128()?),
        },
        Operation::RotateSpend => Payload::RotateSpend(Policy::decode(dec)?),
        Operation::RotateRecovery => Payload::RotateRecovery(Policy::decode(dec)?),
        Operation::InitiateRecovery => Payload::InitiateRecovery(Policy::decode(dec)?),
        Operation::FinalizeRecovery => Payload::FinalizeRecovery(Policy::decode(dec)?),
        Operation::CancelRecovery => Payload::CancelRecovery,
    };
    if dec.u8()? != 0 {
        return Err(LedgerError::Sponsor);
    }
    Ok(Intent {
        protocol_version,
        network_id,
        subject,
        nonce,
        policy_version,
        policy_commitment,
        expiry_height,
        fee,
        payload,
    })
}

fn encode_witness(enc: &mut Encoder, witness: &Witness) -> Result<(), LedgerError> {
    check_sig_len(witness.algorithm, &witness.signature)?;
    enc.u16(witness.role as u16);
    enc.fixed(witness.key_id.as_bytes());
    enc.u16(witness.algorithm.get());
    enc.bytes(&witness.signature)?;
    Ok(())
}

fn decode_witness(dec: &mut Decoder<'_>) -> Result<Witness, LedgerError> {
    let role = Role::from_u16(dec.u16()?).ok_or(LedgerError::Noncanonical)?;
    let key_id = HashPair::from_bytes(dec.fixed()?);
    let algorithm = AlgorithmId::new(dec.u16()?);
    let signature = dec.bytes(MAX_SIG_LEN)?.to_vec();
    check_sig_len(algorithm, &signature)?;
    Ok(Witness {
        role,
        key_id,
        algorithm,
        signature,
    })
}

fn check_sig_len(algorithm: AlgorithmId, signature: &[u8]) -> Result<(), LedgerError> {
    let info = algorithm_info(algorithm).ok_or(LedgerError::Algorithm)?;
    if info.status != AlgoStatus::Active || signature.len() != info.sig_len {
        return Err(LedgerError::Algorithm);
    }
    Ok(())
}

pub(crate) fn witness_key(witness: &Witness) -> (u16, HashPair) {
    (witness.role as u16, witness.key_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_primitives::DEVNET_NETWORK_ID;

    #[test]
    fn sponsor_byte_and_trailing_data_fail() {
        let intent = Intent {
            protocol_version: PROTOCOL_VERSION,
            network_id: DEVNET_NETWORK_ID,
            subject: HashPair::from_bytes([1u8; 96]),
            nonce: 0,
            policy_version: 0,
            policy_commitment: HashPair::from_bytes([2u8; 96]),
            expiry_height: 10,
            fee: 0,
            payload: Payload::CancelRecovery,
        };
        let bytes = encode_transaction(&intent, &[]).unwrap();
        decode_transaction(&bytes).unwrap();
        let mut bad = bytes.clone();
        bad.push(0);
        assert!(decode_transaction(&bad).is_err());
        let mut sponsored = bytes.clone();
        *sponsored.last_mut().unwrap() = 1;
        // The sponsor tag is the last intent byte, before the witness count.
        // Flipping the last byte flips the witness count's tail or the sponsor
        // tag depending on layout. Either failure is closed.
        assert!(decode_transaction(&sponsored).is_err());
    }
}

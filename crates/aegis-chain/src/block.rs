//! Canonical header and coinbase bytes.
//!
//! The block id is the dual commitment of the header. The proof-of-work hash
//! is a separate SHA3-384 of the same header and is not an identifier.

use aegis_codec::Encoder;
use aegis_crypto::commit;
use aegis_primitives::{domain, HashPair, NetworkId};

use crate::pow::Target;

pub const HEADER_VERSION: u16 = 1;
pub const HEADER_LEN: usize = 402;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: u16,
    pub network_id: NetworkId,
    pub height: u64,
    pub previous: HashPair,
    pub tx_root: HashPair,
    pub state_root: HashPair,
    pub timestamp: u64,
    pub target: Target,
    pub nonce: u64,
    pub reserved: u64,
}

impl Header {
    pub fn bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(HEADER_LEN);
        enc.u16(self.version);
        enc.fixed(self.network_id.as_bytes());
        enc.u64(self.height);
        enc.fixed(self.previous.as_bytes());
        enc.fixed(self.tx_root.as_bytes());
        enc.fixed(self.state_root.as_bytes());
        enc.u64(self.timestamp);
        enc.fixed(&self.target.0);
        enc.u64(self.nonce);
        enc.u64(self.reserved);
        let bytes = enc.finish();
        debug_assert_eq!(bytes.len(), HEADER_LEN);
        bytes
    }

    pub fn id(&self) -> HashPair {
        commit(domain::BLOCK, &self.bytes()).expect("header length fits in the domain frame")
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < HEADER_LEN {
            return None;
        }
        let mut dec = aegis_codec::Decoder::new(&bytes[..HEADER_LEN]);
        let header = Self {
            version: dec.u16().ok()?,
            network_id: NetworkId::from_bytes(dec.fixed().ok()?),
            height: dec.u64().ok()?,
            previous: HashPair::from_bytes(dec.fixed().ok()?),
            tx_root: HashPair::from_bytes(dec.fixed().ok()?),
            state_root: HashPair::from_bytes(dec.fixed().ok()?),
            timestamp: dec.u64().ok()?,
            target: Target(dec.fixed().ok()?),
            nonce: dec.u64().ok()?,
            reserved: dec.u64().ok()?,
        };
        dec.finish().ok()?;
        Some(header)
    }
}

pub fn coinbase_bytes(height: u64, recipient: &HashPair, subsidy: u128, fees: u128) -> Vec<u8> {
    let mut enc = Encoder::new();
    enc.u16(0);
    enc.u64(height);
    enc.fixed(recipient.as_bytes());
    enc.u128(subsidy);
    enc.u128(fees);
    enc.finish()
}

pub fn coinbase_id(bytes: &[u8]) -> HashPair {
    commit(domain::WITNESS, bytes).expect("coinbase length fits in the domain frame")
}

pub fn encode_body(
    coinbase: &[u8],
    transactions: &[Vec<u8>],
) -> Result<Vec<u8>, aegis_codec::CodecError> {
    let mut enc = Encoder::new();
    enc.bytes(coinbase)?;
    let count = u32::try_from(transactions.len()).map_err(|_| aegis_codec::CodecError::Overflow)?;
    enc.u32(count);
    for tx in transactions {
        enc.bytes(tx)?;
    }
    Ok(enc.finish())
}

pub fn decode_body(bytes: &[u8]) -> Result<(Vec<u8>, Vec<Vec<u8>>), aegis_codec::CodecError> {
    let mut dec = aegis_codec::Decoder::new(bytes);
    let coinbase = dec.bytes(1024)?.to_vec();
    let count = dec.u32()? as usize;
    // Every entry needs at least a four-byte length prefix. Reject impossible
    // counts before reserving memory, including when reopening stored bodies.
    if count > dec.remaining() / 4 {
        return Err(aegis_codec::CodecError::Limit);
    }
    let mut transactions = Vec::with_capacity(count);
    for _ in 0..count {
        transactions.push(dec.bytes(aegis_primitives::MAX_TX_BYTES)?.to_vec());
    }
    dec.finish()?;
    Ok((coinbase, transactions))
}

pub fn witness_root(ids: &[HashPair]) -> Result<HashPair, aegis_crypto::CryptoError> {
    let payloads = ids
        .iter()
        .map(|id| id.as_bytes().to_vec())
        .collect::<Vec<_>>();
    aegis_tree::root(&payloads)
}

#[cfg(test)]
mod tests {
    #[test]
    fn impossible_transaction_count_is_rejected_before_allocation() {
        let mut body = Vec::new();
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            super::decode_body(&body),
            Err(aegis_codec::CodecError::Limit)
        );
    }
}

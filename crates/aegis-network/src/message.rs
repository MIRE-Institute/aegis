//! Devnet peer messages.
//!
//! Length caps are enforced before a payload is retained. A header is the
//! canonical 402-byte block header. Its id is the dual block commitment.

use aegis_codec::{Decoder, Encoder};
use aegis_crypto::commit;
use aegis_primitives::{domain, HashPair, NetworkId, MAX_BLOCK_BYTES, MAX_TX_BYTES};

use crate::identity::{ML_DSA_PK_LEN, ML_DSA_SIG_LEN};

pub const HEADER_LEN: usize = aegis_chain::HEADER_LEN;
pub const MAX_HEADERS: usize = 64;
pub const MAX_IDS: usize = 32;
pub const MAX_PEERS: usize = 16;
const MAX_HOST: usize = 255;

const HELLO: u16 = 1;
const GET_HEADERS: u16 = 2;
const HEADERS: u16 = 3;
const GET_BLOCKS: u16 = 4;
const BLOCK: u16 = 5;
const TX_INV: u16 = 6;
const GET_TX: u16 = 7;
const TX: u16 = 8;
const PING: u16 = 9;
const PONG: u16 = 10;
const PEERS: u16 = 11;
const TIP: u16 = 12;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub version: u16,
    pub network_id: NetworkId,
    pub genesis: HashPair,
    pub tip: HashPair,
    pub height: u64,
    pub work: [u8; 64],
    pub peer_pk: Vec<u8>,
    pub peer_sig: Vec<u8>,
    pub listen_port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerAddr {
    pub host: String,
    pub port: u16,
    pub peer_id: HashPair,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderMeta {
    pub height: u64,
    pub previous: HashPair,
    pub id: HashPair,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Hello(Hello),
    GetHeaders {
        from_height: u64,
        max: u16,
    },
    Headers(Vec<Vec<u8>>),
    GetBlocks(Vec<HashPair>),
    Block(Vec<u8>),
    TxInv(Vec<HashPair>),
    GetTx(Vec<HashPair>),
    Tx(Vec<u8>),
    Ping(u64),
    Pong(u64),
    Peers(Vec<PeerAddr>),
    Tip {
        id: HashPair,
        height: u64,
        work: [u8; 64],
    },
}

pub fn parse_header(bytes: &[u8]) -> Option<HeaderMeta> {
    if bytes.len() != HEADER_LEN {
        return None;
    }
    let height = u64::from_le_bytes(bytes[34..42].try_into().ok()?);
    let mut previous = [0u8; 96];
    previous.copy_from_slice(&bytes[42..138]);
    let id = commit(domain::BLOCK, bytes).ok()?;
    Some(HeaderMeta {
        height,
        previous: HashPair::from_bytes(previous),
        id,
    })
}

pub fn encode(message: &Message) -> Result<Vec<u8>, aegis_codec::CodecError> {
    let mut enc = Encoder::new();
    match message {
        Message::Hello(hello) => {
            enc.u16(HELLO);
            enc.u16(hello.version);
            enc.fixed(hello.network_id.as_bytes());
            enc.fixed(hello.genesis.as_bytes());
            enc.fixed(hello.tip.as_bytes());
            enc.u64(hello.height);
            enc.fixed(&hello.work);
            write_exact(&mut enc, &hello.peer_pk, ML_DSA_PK_LEN)?;
            write_exact(&mut enc, &hello.peer_sig, ML_DSA_SIG_LEN)?;
            enc.u16(hello.listen_port);
        }
        Message::GetHeaders { from_height, max } => {
            enc.u16(GET_HEADERS);
            enc.u64(*from_height);
            enc.u16(*max);
        }
        Message::Headers(headers) => {
            enc.u16(HEADERS);
            write_fixed_list(&mut enc, headers, MAX_HEADERS, HEADER_LEN)?;
        }
        Message::GetBlocks(ids) => {
            enc.u16(GET_BLOCKS);
            write_ids(&mut enc, ids, MAX_IDS)?;
        }
        Message::Block(bytes) => {
            enc.u16(BLOCK);
            if bytes.len() > MAX_BLOCK_BYTES {
                return Err(aegis_codec::CodecError::Limit);
            }
            enc.bytes(bytes)?;
        }
        Message::TxInv(ids) => {
            enc.u16(TX_INV);
            write_ids(&mut enc, ids, MAX_IDS)?;
        }
        Message::GetTx(ids) => {
            enc.u16(GET_TX);
            write_ids(&mut enc, ids, MAX_IDS)?;
        }
        Message::Tx(bytes) => {
            enc.u16(TX);
            if bytes.len() > MAX_TX_BYTES {
                return Err(aegis_codec::CodecError::Limit);
            }
            enc.bytes(bytes)?;
        }
        Message::Ping(nonce) => {
            enc.u16(PING);
            enc.u64(*nonce);
        }
        Message::Pong(nonce) => {
            enc.u16(PONG);
            enc.u64(*nonce);
        }
        Message::Peers(peers) => {
            enc.u16(PEERS);
            if peers.len() > MAX_PEERS {
                return Err(aegis_codec::CodecError::Limit);
            }
            enc.u16(u16::try_from(peers.len()).unwrap_or(0));
            for peer in peers {
                if peer.host.len() > MAX_HOST || peer.host.is_empty() {
                    return Err(aegis_codec::CodecError::Limit);
                }
                enc.bytes(peer.host.as_bytes())?;
                enc.u16(peer.port);
                enc.fixed(peer.peer_id.as_bytes());
            }
        }
        Message::Tip { id, height, work } => {
            enc.u16(TIP);
            enc.fixed(id.as_bytes());
            enc.u64(*height);
            enc.fixed(work);
        }
    }
    Ok(enc.finish())
}

pub fn decode(bytes: &[u8]) -> Result<Message, aegis_codec::CodecError> {
    let mut dec = Decoder::new(bytes);
    let tag = dec.u16()?;
    let message = match tag {
        HELLO => {
            let hello = Hello {
                version: dec.u16()?,
                network_id: NetworkId::from_bytes(dec.fixed()?),
                genesis: HashPair::from_bytes(dec.fixed()?),
                tip: HashPair::from_bytes(dec.fixed()?),
                height: dec.u64()?,
                work: dec.fixed()?,
                peer_pk: dec.fixed::<ML_DSA_PK_LEN>()?.to_vec(),
                peer_sig: dec.fixed::<ML_DSA_SIG_LEN>()?.to_vec(),
                listen_port: dec.u16()?,
            };
            Message::Hello(hello)
        }
        GET_HEADERS => Message::GetHeaders {
            from_height: dec.u64()?,
            max: dec.u16()?.min(MAX_HEADERS as u16),
        },
        HEADERS => Message::Headers(read_fixed_list(&mut dec, MAX_HEADERS, HEADER_LEN)?),
        GET_BLOCKS => Message::GetBlocks(read_ids(&mut dec, MAX_IDS)?),
        BLOCK => {
            let body = dec.bytes(MAX_BLOCK_BYTES)?.to_vec();
            Message::Block(body)
        }
        TX_INV => Message::TxInv(read_ids(&mut dec, MAX_IDS)?),
        GET_TX => Message::GetTx(read_ids(&mut dec, MAX_IDS)?),
        TX => Message::Tx(dec.bytes(MAX_TX_BYTES)?.to_vec()),
        PING => Message::Ping(dec.u64()?),
        PONG => Message::Pong(dec.u64()?),
        PEERS => {
            let count = dec.u16()? as usize;
            if count > MAX_PEERS {
                return Err(aegis_codec::CodecError::Limit);
            }
            let mut peers = Vec::with_capacity(count);
            for _ in 0..count {
                let host_bytes = dec.bytes(MAX_HOST)?;
                if host_bytes.is_empty() {
                    return Err(aegis_codec::CodecError::Noncanonical);
                }
                let host = std::str::from_utf8(host_bytes)
                    .map_err(|_| aegis_codec::CodecError::Noncanonical)?
                    .to_string();
                peers.push(PeerAddr {
                    host,
                    port: dec.u16()?,
                    peer_id: HashPair::from_bytes(dec.fixed()?),
                });
            }
            Message::Peers(peers)
        }
        TIP => Message::Tip {
            id: HashPair::from_bytes(dec.fixed()?),
            height: dec.u64()?,
            work: dec.fixed()?,
        },
        _ => return Err(aegis_codec::CodecError::Tag),
    };
    dec.finish()?;
    Ok(message)
}

fn write_exact(enc: &mut Encoder, bytes: &[u8], len: usize) -> Result<(), aegis_codec::CodecError> {
    if bytes.len() != len {
        return Err(aegis_codec::CodecError::Noncanonical);
    }
    enc.fixed(bytes);
    Ok(())
}

fn write_ids(
    enc: &mut Encoder,
    ids: &[HashPair],
    max: usize,
) -> Result<(), aegis_codec::CodecError> {
    if ids.len() > max {
        return Err(aegis_codec::CodecError::Limit);
    }
    enc.u16(u16::try_from(ids.len()).unwrap_or(0));
    for id in ids {
        enc.fixed(id.as_bytes());
    }
    Ok(())
}

fn read_ids(dec: &mut Decoder<'_>, max: usize) -> Result<Vec<HashPair>, aegis_codec::CodecError> {
    let count = dec.u16()? as usize;
    if count > max {
        return Err(aegis_codec::CodecError::Limit);
    }
    let mut ids = Vec::with_capacity(count);
    for _ in 0..count {
        ids.push(HashPair::from_bytes(dec.fixed()?));
    }
    Ok(ids)
}

fn write_fixed_list(
    enc: &mut Encoder,
    items: &[Vec<u8>],
    max_count: usize,
    each: usize,
) -> Result<(), aegis_codec::CodecError> {
    if items.len() > max_count {
        return Err(aegis_codec::CodecError::Limit);
    }
    enc.u16(u16::try_from(items.len()).unwrap_or(0));
    for item in items {
        write_exact(enc, item, each)?;
    }
    Ok(())
}

fn read_fixed_list(
    dec: &mut Decoder<'_>,
    max_count: usize,
    each: usize,
) -> Result<Vec<Vec<u8>>, aegis_codec::CodecError> {
    let count = dec.u16()? as usize;
    if count > max_count {
        return Err(aegis_codec::CodecError::Limit);
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        items.push(dec.take(each)?.to_vec());
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_primitives::PROTOCOL_VERSION;

    #[test]
    fn hello_round_trip_rejects_a_short_key() {
        let hello = Message::Hello(Hello {
            version: PROTOCOL_VERSION,
            network_id: NetworkId::from_bytes([7; 32]),
            genesis: HashPair::from_bytes([1; 96]),
            tip: HashPair::from_bytes([2; 96]),
            height: 4,
            work: [3; 64],
            peer_pk: vec![9; ML_DSA_PK_LEN],
            peer_sig: vec![8; ML_DSA_SIG_LEN],
            listen_port: 7443,
        });
        let bytes = encode(&hello).unwrap();
        assert_eq!(decode(&bytes).unwrap(), hello);
        assert!(decode(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn oversized_block_message_is_rejected() {
        let message = Message::Block(vec![0; MAX_BLOCK_BYTES + 1]);
        assert!(encode(&message).is_err());
    }
}

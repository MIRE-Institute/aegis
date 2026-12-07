//! Length-extended Bech32m-style account addresses.
//!
//! BIP-350's 90-character limit does not fit a 96-byte account id. This
//! encoding keeps the Bech32 character set and the Bech32m polymod constant
//! (`0x2bc830a3`) and explicitly drops that length limit. Error-detection
//! strength is therefore not the BIP-350 guarantee. Consensus identity remains
//! the raw 96-byte id; this text is for display and entry.

use crate::HashPair;

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc830a3;
const GENERATORS: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

pub const DEVNET_HRP: &str = "aegisdev";
/// Display prefix for the private testnet. Not a mainnet prefix.
pub const TESTNET_HRP: &str = "aegistest";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AddressError {
    #[error("address human-readable part is invalid")]
    Hrp,
    #[error("address checksum failed")]
    Checksum,
    #[error("address characters are invalid")]
    Char,
    #[error("address payload length is not a 96-byte account id")]
    Length,
    #[error("address mixed case")]
    MixedCase,
    #[error("address separator missing")]
    Separator,
}

pub fn encode_account(hrp: &str, id: &HashPair) -> Result<String, AddressError> {
    encode(hrp, id.as_bytes())
}

pub fn decode_account(hrp: &str, text: &str) -> Result<HashPair, AddressError> {
    let payload = decode(hrp, text)?;
    if payload.len() != HashPair::LEN {
        return Err(AddressError::Length);
    }
    let mut bytes = [0u8; 96];
    bytes.copy_from_slice(&payload);
    Ok(HashPair::from_bytes(bytes))
}

fn encode(hrp: &str, payload: &[u8]) -> Result<String, AddressError> {
    validate_hrp(hrp)?;
    let data = convert_bits(payload, 8, 5, true).ok_or(AddressError::Char)?;
    let checksum = create_checksum(hrp, &data);
    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for value in data.iter().chain(checksum.iter()) {
        out.push(CHARSET[*value as usize] as char);
    }
    Ok(out)
}

fn decode(expected_hrp: &str, text: &str) -> Result<Vec<u8>, AddressError> {
    validate_hrp(expected_hrp)?;
    if text.chars().any(|c| c.is_ascii_uppercase()) && text.chars().any(|c| c.is_ascii_lowercase())
    {
        return Err(AddressError::MixedCase);
    }
    let text = text.to_ascii_lowercase();
    let (hrp, data_part) = text.rsplit_once('1').ok_or(AddressError::Separator)?;
    if hrp != expected_hrp {
        return Err(AddressError::Hrp);
    }
    if data_part.len() < 6 {
        return Err(AddressError::Length);
    }
    let mut data = Vec::with_capacity(data_part.len());
    for byte in data_part.bytes() {
        let pos = CHARSET
            .iter()
            .position(|c| *c == byte)
            .ok_or(AddressError::Char)?;
        data.push(pos as u8);
    }
    if !verify_checksum(hrp, &data) {
        return Err(AddressError::Checksum);
    }
    let payload = convert_bits(&data[..data.len() - 6], 5, 8, false).ok_or(AddressError::Char)?;
    Ok(payload)
}

fn validate_hrp(hrp: &str) -> Result<(), AddressError> {
    if hrp.is_empty() || hrp.len() > 83 {
        return Err(AddressError::Hrp);
    }
    if !hrp
        .bytes()
        .all(|b| (33..=126).contains(&b) && b != b'1' && !b.is_ascii_uppercase())
    {
        return Err(AddressError::Hrp);
    }
    Ok(())
}

fn polymod(values: &[u8]) -> u32 {
    let mut chk: u32 = 1;
    for value in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(*value);
        for (i, generator) in GENERATORS.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= generator;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for byte in hrp.bytes() {
        out.push(byte >> 5);
    }
    out.push(0);
    for byte in hrp.bytes() {
        out.push(byte & 31);
    }
    out
}

fn create_checksum(hrp: &str, data: &[u8]) -> [u8; 6] {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    let mod_value = polymod(&values) ^ BECH32M_CONST;
    let mut out = [0u8; 6];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = ((mod_value >> (5 * (5 - i))) & 31) as u8;
    }
    out
}

fn verify_checksum(hrp: &str, data: &[u8]) -> bool {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data);
    polymod(&values) == BECH32M_CONST
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv = (1u32 << to) - 1;
    let mut out = Vec::new();
    for value in data {
        let value = u32::from(*value);
        if value >> from != 0 {
            return None;
        }
        acc = (acc << from) | value;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip350_vector_roundtrips() {
        // BIP-350 Bech32m vector. Confirms the polymod constant, not the 90-char limit.
        let vector = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
        let payload = decode("bc", vector).unwrap();
        assert_eq!(encode("bc", &payload).unwrap(), vector);
    }

    #[test]
    fn account_address_roundtrip_does_not_truncate() {
        let mut raw = [0u8; 96];
        raw[0] = 0xff;
        raw[95] = 0x10;
        let id = HashPair::from_bytes(raw);
        let text = encode_account(DEVNET_HRP, &id).unwrap();
        assert!(
            text.len() > 90,
            "96-byte ids are longer than BIP-350's limit"
        );
        assert!(!text.contains('…'));
        assert_eq!(decode_account(DEVNET_HRP, &text).unwrap(), id);
        assert!(text.starts_with("aegisdev1"));
        let mut bad = text.clone();
        bad.pop();
        bad.push('q');
        assert_eq!(
            decode_account(DEVNET_HRP, &bad).unwrap_err(),
            AddressError::Checksum
        );
        assert_eq!(crate::hex_encode(&[0xff]), "ff");
    }
}

//! Bounded protocol types shared by every Aegis crate.
//!
//! Consensus identity is the full 96-byte dual hash. Nothing in this crate
//! truncates an identifier. Address text is a checksummed presentation of
//! those bytes, not a second identifier.

#![forbid(unsafe_code)]

mod address;

pub use address::{decode_account, encode_account, AddressError, DEVNET_HRP, TESTNET_HRP};

use core::fmt;

/// Protocol version implemented by this tree. Unknown versions fail closed.
pub const PROTOCOL_VERSION: u16 = 1;

/// Fixed context string passed to FIPS 204 / FIPS 205 pure signing.
pub const SIGNING_CONTEXT: &[u8] = b"AEGIS-V1";

/// Provisional recovery delay, in blocks. Wall-clock duration is not guaranteed.
pub const RECOVERY_TIMELOCK_BLOCKS: u64 = 1440;

/// Maximum `expiry_height - current_height` accepted by consensus.
pub const MAX_EXPIRY_WINDOW: u64 = 1440;

pub const MAX_POLICY_KEYS: usize = 8;
pub const MAX_WITNESSES: usize = 16;
pub const MAX_TX_BYTES: usize = 256 * 1024;
pub const MAX_BLOCK_BYTES: usize = 4 * 1024 * 1024;
/// Provisional devnet block interval. Not a promise of wall-clock time.
pub const DEVNET_BLOCK_INTERVAL: u64 = 60;
/// aserti3-2d half-life used by Bitcoin Cash. The formula is unchanged.
pub const ASERT_HALF_LIFE: u64 = 172_800;
pub const COINBASE_MATURITY: u64 = 100;
/// Fixed devnet genesis timestamp so difficulty tests do not read the clock.
pub const DEVNET_GENESIS_TIME: u64 = 1_700_000_000;
pub const MAX_PK_LEN: usize = 2592;
pub const MAX_SIG_LEN: usize = 16224;

/// Domain tags for `H(domain, bytes)`. Values are stable and must not be reused.
pub mod domain {
    pub const ACCOUNT: u16 = 1;
    pub const POLICY: u16 = 2;
    pub const INTENT: u16 = 3;
    pub const WITNESS: u16 = 4;
    pub const MERKLE_LEAF: u16 = 5;
    pub const MERKLE_INTERNAL: u16 = 6;
    pub const MERKLE_EMPTY: u16 = 7;
    pub const BLOCK: u16 = 8;
    pub const STATE: u16 = 9;
    pub const KEY: u16 = 10;
    pub const POLICY_BIND: u16 = 11;
    pub const REGISTRY: u16 = 12;
    pub const GENESIS: u16 = 13;
    /// SHA3-384 proof-of-work preimage. Not a block id.
    pub const POW: u16 = 14;
    /// Binds a Merkle root to its leaf count. Not an internal node.
    pub const MERKLE_COUNT: u16 = 15;
    /// Transport peer identity. Not an account key and not a block id.
    pub const PEER: u16 = 16;
}

/// Pre-genesis devnet identifier. It is an input to genesis, not a truncation
/// of a genesis hash. Mainnet must choose a distinct value; this is not it.
pub const DEVNET_NETWORK_ID: NetworkId =
    NetworkId::from_bytes(*b"AEGIS-DEVNET-NETWORK-ID-V1!!!!!!");

/// Private testnet identifier. Distinct from devnet so a signed transaction
/// cannot be applied on the other network. Not a mainnet id. Units are valueless.
pub const TESTNET_NETWORK_ID: NetworkId =
    NetworkId::from_bytes(*b"AEGIS-TESTNET-NETWORK-ID-V1!!!!!");

const _: () = assert!(b"AEGIS-DEVNET-NETWORK-ID-V1!!!!!!".len() == 32);
const _: () = assert!(b"AEGIS-TESTNET-NETWORK-ID-V1!!!!!".len() == 32);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NetworkId([u8; 32]);

impl NetworkId {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for NetworkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NetworkId({})", hex_encode(&self.0))
    }
}

impl fmt::Display for NetworkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex_encode(&self.0))
    }
}

/// Full dual-hash output. Consensus code compares all 96 bytes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashPair([u8; 96]);

impl HashPair {
    pub const LEN: usize = 96;

    pub const fn from_bytes(bytes: [u8; 96]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 96] {
        &self.0
    }
}

impl fmt::Debug for HashPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HashPair({})", hex_encode(&self.0))
    }
}

impl fmt::Display for HashPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex_encode(&self.0))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlgorithmId(u16);

impl AlgorithmId {
    pub const ML_DSA_65: Self = Self(0x0001);
    pub const SLH_DSA_SHAKE_192S: Self = Self(0x0002);
    pub const ML_DSA_87: Self = Self(0x0003);
    pub const SLH_DSA_SHA2_192S: Self = Self(0x0004);

    pub const fn new(id: u16) -> Self {
        Self(id)
    }

    pub const fn get(self) -> u16 {
        self.0
    }
}

impl fmt::Display for AlgorithmId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#06x}", self.0)
    }
}

/// Security-assumption class. Independence is a review assumption, not a
/// consequence of the algorithm name. `ML-DSA-87` is still [`Family::Lattice`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Family {
    Lattice = 1,
    Hash = 2,
}

impl Family {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Lattice),
            2 => Some(Self::Hash),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum Role {
    Spend = 1,
    Recovery = 2,
    PopSpend = 3,
    PopRecovery = 4,
}

impl Role {
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::Spend),
            2 => Some(Self::Recovery),
            3 => Some(Self::PopSpend),
            4 => Some(Self::PopRecovery),
            _ => None,
        }
    }

    pub fn is_policy_role(self) -> bool {
        matches!(self, Self::Spend | Self::Recovery)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum Operation {
    CreateAccount = 1,
    Transfer = 2,
    RotateSpend = 3,
    RotateRecovery = 4,
    InitiateRecovery = 5,
    FinalizeRecovery = 6,
    CancelRecovery = 7,
}

impl Operation {
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::CreateAccount),
            2 => Some(Self::Transfer),
            3 => Some(Self::RotateSpend),
            4 => Some(Self::RotateRecovery),
            5 => Some(Self::InitiateRecovery),
            6 => Some(Self::FinalizeRecovery),
            7 => Some(Self::CancelRecovery),
            _ => None,
        }
    }
}

/// Atomic units. Eight decimal digits is a display convention only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Amount(u128);

impl Amount {
    pub const ZERO: Self = Self(0);
    pub const DISPLAY_SCALE: u128 = 100_000_000;

    pub const fn new(atomic: u128) -> Self {
        Self(atomic)
    }

    pub const fn atomic(self) -> u128 {
        self.0
    }

    pub fn checked_add(self, other: Self) -> Option<Self> {
        self.0.checked_add(other.0).map(Self)
    }

    pub fn checked_sub(self, other: Self) -> Option<Self> {
        self.0.checked_sub(other.0).map(Self)
    }

    /// Display with a fixed 8-digit fraction. The atomic value stays authoritative.
    pub fn display_8dp(self) -> String {
        let whole = self.0 / Self::DISPLAY_SCALE;
        let frac = self.0 % Self::DISPLAY_SCALE;
        format!("{whole}.{frac:08}")
    }
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(text: &str) -> Result<Vec<u8>, HexError> {
    if !text.len().is_multiple_of(2) {
        return Err(HexError::Length);
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8, HexError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(HexError::Char),
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HexError {
    #[error("odd hex length")]
    Length,
    #[error("non-hex character")]
    Char,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amount_display_keeps_atomic_precision() {
        let amount = Amount::new(100);
        assert_eq!(amount.display_8dp(), "0.00000100");
        assert_eq!(amount.atomic(), 100);
    }

    #[test]
    fn hex_roundtrip() {
        let raw = [0x00u8, 0xff, 0x10, 0xab];
        let text = hex_encode(&raw);
        assert_eq!(text, "00ff10ab");
        assert_eq!(hex_decode(&text).unwrap(), raw);
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
    }

    #[test]
    fn devnet_network_id_is_32_explicit_bytes() {
        assert_eq!(DEVNET_NETWORK_ID.as_bytes().len(), 32);
        assert_ne!(*DEVNET_NETWORK_ID.as_bytes(), [0u8; 32]);
        assert_ne!(TESTNET_NETWORK_ID, DEVNET_NETWORK_ID);
        assert_eq!(TESTNET_NETWORK_ID.as_bytes().len(), 32);
    }
}

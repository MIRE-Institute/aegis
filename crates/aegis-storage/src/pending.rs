//! Single-writer queue snapshots. Acknowledgement follows flushed publication.
use super::{filesystem::OsFs, write_atomic_with, StoreError};
use aegis_codec::{Decoder, Encoder};
use aegis_primitives::MAX_TX_BYTES;
use sha2::{Digest, Sha384};
use std::{fs::File, io::Read, path::Path};

pub const MAX_PENDING_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_PENDING_TRANSACTIONS: usize = 16_384;
const MAGIC: &[u8; 12] = b"AEGISPOOL001";
const OVERHEAD: usize = 12 + 8 + 48;

fn invalid() -> StoreError {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "invalid or incomplete pending snapshot",
    )
    .into()
}

pub(super) fn encode<'a>(
    transactions: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Vec<u8>, StoreError> {
    let mut payload = Encoder::new();
    let mut len = 0usize;
    for (index, tx) in transactions.into_iter().enumerate() {
        if index >= MAX_PENDING_TRANSACTIONS {
            return Err(invalid());
        }
        len = len
            .checked_add(4)
            .and_then(|n| n.checked_add(tx.len()))
            .ok_or_else(invalid)?;
        if tx.is_empty() || tx.len() > MAX_TX_BYTES || len > MAX_PENDING_BYTES {
            return Err(invalid());
        }
        payload.bytes(tx).map_err(|_| invalid())?;
    }
    let mut enc = Encoder::new();
    enc.fixed(MAGIC);
    enc.u64(len as u64);
    enc.fixed(&payload.finish());
    let mut bytes = enc.finish();
    let digest = Sha384::digest(&bytes);
    bytes.extend_from_slice(&digest);
    Ok(bytes)
}

fn decode(bytes: &[u8]) -> Result<Vec<Vec<u8>>, StoreError> {
    let payload = if bytes.starts_with(MAGIC) {
        if bytes.len() < OVERHEAD {
            return Err(invalid());
        }
        let end = bytes.len() - 48;
        let digest = Sha384::digest(&bytes[..end]);
        if digest.as_slice() != &bytes[end..] {
            return Err(invalid());
        }
        let mut dec = Decoder::new(&bytes[12..20]);
        let len = dec.u64().map_err(|_| invalid())?;
        if len > MAX_PENDING_BYTES as u64 || len as usize != end - 20 {
            return Err(invalid());
        }
        &bytes[20..end]
    } else {
        // Legacy queues have no envelope. Require every frame, never a prefix.
        if bytes.len() > MAX_PENDING_BYTES {
            return Err(invalid());
        }
        bytes
    };
    let mut dec = Decoder::new(payload);
    let mut transactions = Vec::new();
    while dec.remaining() > 0 {
        if transactions.len() >= MAX_PENDING_TRANSACTIONS {
            return Err(invalid());
        }
        let tx = dec.bytes(MAX_TX_BYTES).map_err(|_| invalid())?;
        if tx.is_empty() {
            return Err(invalid());
        }
        transactions.push(tx.to_vec());
    }
    Ok(transactions)
}

/// Read only. A valid primary wins over leftover staging. Corrupt primaries and
/// staging without a primary fail closed; no uncommitted candidate is adopted.
pub fn load_pending(home: &Path) -> Result<Vec<Vec<u8>>, StoreError> {
    let file = match File::open(home.join("pool.bin")) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::symlink_metadata(home.join("pool.bin.tmp")) {
                Ok(_) => return Err(invalid()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(err) => return Err(err.into()),
            }
        }
        Err(err) => return Err(err.into()),
    };
    if !file.metadata()?.is_file() {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    file.take((MAX_PENDING_BYTES + OVERHEAD + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PENDING_BYTES + OVERHEAD {
        return Err(invalid());
    }
    decode(&bytes)
}

/// Atomic replacement using the platform contract in `durability_guarantee`.
/// Any error is uncertain: publication may already have occurred. Reopen before
/// another write. This does not promise device-level power-loss durability.
pub fn save_pending<'a>(
    home: &Path,
    transactions: impl IntoIterator<Item = &'a [u8]>,
) -> Result<(), StoreError> {
    let bytes = encode(transactions)?;
    write_atomic_with(
        &mut OsFs,
        &home.join("pool.bin"),
        &home.join("pool.bin.tmp"),
        &bytes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn envelope_and_legacy_require_complete_frames_and_checksum() {
        let txs = [vec![1; 32], vec![2; 48]];
        let bytes = encode(txs.iter().map(Vec::as_slice)).unwrap();
        assert_eq!(decode(&bytes).unwrap(), txs);
        for end in 1..bytes.len() {
            assert!(decode(&bytes[..end]).is_err(), "truncation {end}");
        }
        for at in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[at] ^= 1;
            assert!(decode(&bad).is_err(), "corruption {at}");
        }
        let mut legacy = Encoder::new();
        for tx in &txs {
            legacy.bytes(tx).unwrap();
        }
        let legacy = legacy.finish();
        assert_eq!(decode(&legacy).unwrap(), txs);
        assert!(decode(&legacy[..legacy.len() - 1]).is_err());
        assert!(encode(std::iter::repeat_n(&[1][..], MAX_PENDING_TRANSACTIONS + 1)).is_err());
        let mut excessive = Encoder::new();
        for _ in 0..=MAX_PENDING_TRANSACTIONS {
            excessive.bytes(&[1]).unwrap();
        }
        assert!(decode(&excessive.finish()).is_err());
    }
}

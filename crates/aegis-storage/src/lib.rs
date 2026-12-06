//! Crash-safe local files.
//!
//! A commit writes a temporary file, syncs it, and renames it into place.
//! Load prefers `state.bin`, then a leftover temporary file, then `state.bin.bak`.
//! If none of those decode, the node stops. This detects torn writes. The tip
//! file is the commit point: a heavier block file is not adopted on open.
//! The easy devnet target does not authenticate the disk.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use aegis_codec::{Decoder, Encoder};
use aegis_primitives::HashPair;
use aegis_state::{LedgerState, StateError};

pub const GENESIS_FILE: &str = "genesis.bin";
pub const STATE_FILE: &str = "state.bin";
pub const BAK_FILE: &str = "state.bin.bak";
pub const TMP_FILE: &str = "state.bin.tmp";
const TIP_MAGIC: &[u8; 12] = b"AEGISTIP0001";

/// Canonical chain committed together with the post-state of its tip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tip {
    pub work: [u8; 64],
    pub ids: Vec<HashPair>,
}

impl Tip {
    pub fn genesis() -> Self {
        Self {
            work: [0u8; 64],
            ids: Vec::new(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("state: {0}")]
    State(#[from] StateError),
    #[error("no recoverable state; refusing to continue")]
    Unrecoverable,
}

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn create(dir: &Path, genesis: &[u8], state: &LedgerState) -> Result<Self, StoreError> {
        fs::create_dir_all(dir)?;
        fs::create_dir_all(dir.join("vaults"))?;
        if dir.join(STATE_FILE).exists() {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "state.bin already exists",
            )));
        }
        write_atomic(&dir.join(GENESIS_FILE), genesis)?;
        let store = Self {
            dir: dir.to_path_buf(),
        };
        store.commit_tip(state, &Tip::genesis())?;
        Ok(store)
    }

    pub fn open(dir: &Path) -> Result<(Self, Vec<u8>, LedgerState, Tip), StoreError> {
        let genesis = fs::read(dir.join(GENESIS_FILE))?;
        let (state, tip) = load_committed(dir)?;
        Ok((
            Self {
                dir: dir.to_path_buf(),
            },
            genesis,
            state,
            tip,
        ))
    }

    /// Writes a tip whose chain id list is empty. Block acceptance must use [`Self::commit_tip`].
    pub fn commit(&self, state: &LedgerState) -> Result<(), StoreError> {
        self.commit_tip(state, &Tip::genesis())
    }

    pub fn commit_tip(&self, state: &LedgerState, tip: &Tip) -> Result<(), StoreError> {
        let bytes = encode_committed(state, tip)?;
        let tmp = self.dir.join(TMP_FILE);
        let primary = self.dir.join(STATE_FILE);
        let bak = self.dir.join(BAK_FILE);
        {
            let mut file = File::create(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        sync_dir(&self.dir)?;
        if primary.exists() {
            fs::rename(&primary, &bak)?;
        }
        fs::rename(&tmp, &primary)?;
        sync_dir(&self.dir)?;
        Ok(())
    }

    pub fn write_blob(&self, dir: &str, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
        let folder = self.dir.join(dir);
        fs::create_dir_all(&folder)?;
        write_atomic(&folder.join(name), bytes)
    }

    pub fn read_blob(&self, dir: &str, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let path = self.dir.join(dir).join(name);
        if !path.exists() {
            return Ok(None);
        }
        Ok(Some(fs::read(path)?))
    }

    pub fn list_blobs(&self, dir: &str) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        let folder = self.dir.join(dir);
        if !folder.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(folder)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".tmp") {
                continue;
            }
            out.push((name, fs::read(entry.path())?));
        }
        Ok(out)
    }
}

fn load_committed(dir: &Path) -> Result<(LedgerState, Tip), StoreError> {
    for name in [STATE_FILE, TMP_FILE, BAK_FILE] {
        let path = dir.join(name);
        if !path.exists() {
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(_) => continue,
        };
        if let Ok(decoded) = decode_committed(&bytes) {
            return Ok(decoded);
        }
    }
    Err(StoreError::Unrecoverable)
}

fn encode_committed(state: &LedgerState, tip: &Tip) -> Result<Vec<u8>, StoreError> {
    let state_bytes = state.encode()?;
    let mut enc = Encoder::new();
    enc.fixed(TIP_MAGIC);
    enc.fixed(&tip.work);
    let count = u32::try_from(tip.ids.len()).map_err(|_| StoreError::Unrecoverable)?;
    enc.u32(count);
    for id in &tip.ids {
        enc.fixed(id.as_bytes());
    }
    let mut out = enc.finish();
    out.extend_from_slice(&state_bytes);
    Ok(out)
}

fn decode_committed(bytes: &[u8]) -> Result<(LedgerState, Tip), StoreError> {
    let mut dec = Decoder::new(bytes);
    let magic: [u8; 12] = dec.fixed().map_err(|_| StoreError::Unrecoverable)?;
    if &magic != TIP_MAGIC {
        return Err(StoreError::Unrecoverable);
    }
    let work: [u8; 64] = dec.fixed().map_err(|_| StoreError::Unrecoverable)?;
    let count = dec.u32().map_err(|_| StoreError::Unrecoverable)? as usize;
    if count > 1_000_000 {
        return Err(StoreError::Unrecoverable);
    }
    let mut ids = Vec::with_capacity(count);
    for _ in 0..count {
        ids.push(HashPair::from_bytes(
            dec.fixed().map_err(|_| StoreError::Unrecoverable)?,
        ));
    }
    let state = LedgerState::decode(&bytes[dec.position()..])?;
    Ok((state, Tip { work, ids }))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let tmp = path.with_extension("tmp");
    {
        let mut file = File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

fn sync_dir(path: &Path) -> Result<(), StoreError> {
    let dir = File::open(path)?;
    dir.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_policy::Policy;
    use aegis_primitives::{AlgorithmId, Amount, HashPair, Role, DEVNET_NETWORK_ID};
    use aegis_state::{derive_account_id, Account, FeeSchedule, DEVNET_TIMELOCK};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn fixture() -> LedgerState {
        let spend = Policy::seal(
            Role::Spend,
            vec![
                (AlgorithmId::ML_DSA_65, vec![0xab; 1952]),
                (AlgorithmId::SLH_DSA_SHAKE_192S, vec![0xcd; 48]),
            ],
        )
        .unwrap();
        let recovery = Policy::seal(
            Role::Recovery,
            vec![
                (AlgorithmId::ML_DSA_65, vec![0x11; 1952]),
                (AlgorithmId::SLH_DSA_SHAKE_192S, vec![0x22; 48]),
            ],
        )
        .unwrap();
        let id = derive_account_id(&DEVNET_NETWORK_ID, &[1u8; 32], &spend, &recovery).unwrap();
        let account = Account::genesis(id, Amount::new(42), spend, recovery).unwrap();
        LedgerState::from_accounts(
            DEVNET_NETWORK_ID,
            DEVNET_TIMELOCK,
            FeeSchedule::ZERO,
            id,
            HashPair::from_bytes([3u8; 96]),
            vec![account],
        )
        .unwrap()
    }

    fn scratch() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("aegis-store-{nanos}"));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn torn_primary_falls_back_to_backup_and_total_loss_halts() {
        let dir = scratch();
        let state = fixture();
        let store = Store::create(&dir, b"genesis-bytes", &state).unwrap();
        let mut later = state.clone();
        for _ in 0..3 {
            later.advance_for_block().unwrap();
        }
        store.commit(&later).unwrap();
        let primary = dir.join(STATE_FILE);
        let bak = fs::read(dir.join(BAK_FILE)).unwrap();
        fs::write(&primary, [0u8, 1, 2, 3]).unwrap();
        let (_store, _genesis, loaded, tip) = Store::open(&dir).unwrap();
        assert_eq!(loaded.height(), 0);
        assert!(tip.ids.is_empty());
        assert_eq!(fs::read(dir.join(BAK_FILE)).unwrap(), bak);

        fs::write(dir.join(STATE_FILE), [9u8, 9]).unwrap();
        fs::write(dir.join(BAK_FILE), [8u8, 8]).unwrap();
        assert!(matches!(Store::open(&dir), Err(StoreError::Unrecoverable)));
        let _ = fs::remove_dir_all(&dir);
    }
}

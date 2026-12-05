//! Crash-safe local files.
//!
//! A commit writes a temporary file, syncs it, and renames it into place.
//! Load prefers `state.bin`, then a leftover temporary file, then `state.bin.bak`.
//! If none of those decode, the node stops. This detects torn writes. It does
//! not authenticate history against a malicious disk; that is the M2 tree.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use aegis_state::{LedgerState, StateError};

pub const GENESIS_FILE: &str = "genesis.bin";
pub const STATE_FILE: &str = "state.bin";
const BAK_FILE: &str = "state.bin.bak";
const TMP_FILE: &str = "state.bin.tmp";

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
        store.commit(state)?;
        Ok(store)
    }

    pub fn open(dir: &Path) -> Result<(Self, Vec<u8>, LedgerState), StoreError> {
        let genesis = fs::read(dir.join(GENESIS_FILE))?;
        let state = load_state(dir)?;
        Ok((
            Self {
                dir: dir.to_path_buf(),
            },
            genesis,
            state,
        ))
    }

    pub fn commit(&self, state: &LedgerState) -> Result<(), StoreError> {
        let bytes = state.encode()?;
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
}

fn load_state(dir: &Path) -> Result<LedgerState, StoreError> {
    for name in [STATE_FILE, TMP_FILE, BAK_FILE] {
        let path = dir.join(name);
        if !path.exists() {
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(_) => continue,
        };
        if let Ok(state) = LedgerState::decode(&bytes) {
            return Ok(state);
        }
    }
    Err(StoreError::Unrecoverable)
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
        later.harness_advance_height(3).unwrap();
        store.commit(&later).unwrap();
        let primary = dir.join(STATE_FILE);
        let bak = fs::read(dir.join(BAK_FILE)).unwrap();
        fs::write(&primary, [0u8, 1, 2, 3]).unwrap();
        let (_store, _genesis, loaded) = Store::open(&dir).unwrap();
        assert_eq!(loaded.height(), 0);
        assert_eq!(fs::read(dir.join(BAK_FILE)).unwrap(), bak);

        fs::write(dir.join(STATE_FILE), [9u8, 9]).unwrap();
        fs::write(dir.join(BAK_FILE), [8u8, 8]).unwrap();
        assert!(matches!(Store::open(&dir), Err(StoreError::Unrecoverable)));
        let _ = fs::remove_dir_all(&dir);
    }
}

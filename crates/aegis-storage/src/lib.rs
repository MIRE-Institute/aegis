//! Crash-safe local files.
//!
//! A commit writes a temporary file, flushes that file, and renames it into place.
//! Load prefers `state.bin`, then a leftover temporary file, then `state.bin.bak`.
//! If none of those decode, the node stops. This detects torn writes. The tip
//! file is the commit point: a heavier block file is not adopted on open.
//! The easy devnet target does not authenticate the disk.
//!
//! Open is read-only. Before a later commit reuses recovery files, a fallback
//! selected from temporary/backup storage is protected under the primary name
//! through separate repair staging. An I/O error can still follow publication;
//! callers must reopen before interpreting an uncertain higher-level outcome.
//!
//! # Durability
//!
//! [`durability_guarantee`] is the contract. A failed flush is an error. On
//! Windows, `FlushFileBuffers` of a directory handle is not a supported
//! persistence operation: `ERROR_INVALID_FUNCTION` (1) and `ERROR_ACCESS_DENIED`
//! (5) are not reported as a successful directory sync.
//!
//! Tests that rewrite, delete, or stop after a commit phase simulate a crash
//! image. The process-kill test stops a child with `TerminateProcess` after a
//! phase has returned. Neither kind of test cuts power, and neither proves that
//! a drive write cache honored the flush. The only persistence claim a passing
//! test makes is that the operating-system call returned success, or that
//! recovery chose the file the crash image left behind.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::path::{Path, PathBuf};

mod filesystem;
mod pending;
use filesystem::{read_optional_with, FileSystem, OsFs, ReadFileSystem};
pub use pending::{load_pending, save_pending, MAX_PENDING_BYTES, MAX_PENDING_TRANSACTIONS};

use aegis_codec::{Decoder, Encoder};
use aegis_primitives::HashPair;
use aegis_state::{LedgerState, StateError};

pub const GENESIS_FILE: &str = "genesis.bin";
pub const STATE_FILE: &str = "state.bin";
pub const BAK_FILE: &str = "state.bin.bak";
pub const TMP_FILE: &str = "state.bin.tmp";
const TIP_MAGIC: &[u8; 12] = b"AEGISTIP0001";
// Never a recovery candidate: a failed repair must leave the original candidate intact.
const REPAIR_FILE: &str = "state.bin.repair";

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
    #[error("directory flush is not a supported persistence operation on this platform")]
    DirectoryFlushUnsupported,
}

/// Platform persistence contract. `power_loss_proven_by_tests` is false on
/// every platform: userspace tests do not cut power.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DurabilityGuarantee {
    pub payload_sync: &'static str,
    pub directory_sync: &'static str,
    pub rename: &'static str,
    pub power_loss_proven_by_tests: bool,
}

pub fn durability_guarantee() -> DurabilityGuarantee {
    #[cfg(windows)]
    {
        DurabilityGuarantee {
            payload_sync: "CreateFile with FILE_FLAG_WRITE_THROUGH, then FlushFileBuffers on that file, before the name is published. A failed flush aborts the commit.",
            directory_sync: "Not used. FlushFileBuffers on a directory handle is unsupported. Errors 1 and 5 are not treated as a durable directory entry.",
            rename: "std::fs::rename in the same directory. The Rust standard library does not pass MOVEFILE_WRITE_THROUGH, and this crate does not add unsafe FFI to do so. open() recovers a flushed temporary file if the new name is missing.",
            power_loss_proven_by_tests: false,
        }
    }
    #[cfg(not(windows))]
    {
        DurabilityGuarantee {
            payload_sync: "File::sync_all on the temporary file before rename. A failed flush aborts the commit.",
            directory_sync: "sync_all on the parent directory after the temporary file is flushed and again after rename. A failed directory sync aborts the commit.",
            rename: "rename(2) in the same directory, then a parent-directory sync.",
            power_loss_proven_by_tests: false,
        }
    }
}

/// Where a simulated crash stops. `Published` is a finished commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitPhase {
    /// Payload bytes were flushed. The previous `state.bin` is still the name in place.
    AfterPayloadSync,
    /// The previous `state.bin` has been renamed to `state.bin.bak`. The new bytes are still `state.bin.tmp`.
    AfterBackupRename,
    /// The new bytes have the `state.bin` name.
    Published,
}

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn create(dir: &Path, genesis: &[u8], state: &LedgerState) -> Result<Self, StoreError> {
        Self::create_with(&mut OsFs, dir, genesis, state)
    }

    fn create_with<F: FileSystem + ReadFileSystem>(
        io: &mut F,
        dir: &Path,
        genesis: &[u8],
        state: &LedgerState,
    ) -> Result<Self, StoreError> {
        fs::create_dir_all(dir)?;
        fs::create_dir_all(dir.join("vaults"))?;
        for name in [STATE_FILE, TMP_FILE, BAK_FILE] {
            if io.exists(&dir.join(name))? {
                return Err(StoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "state or recovery candidate already exists",
                )));
            }
        }
        write_atomic_with(
            io,
            &dir.join(GENESIS_FILE),
            &dir.join("genesis.tmp"),
            genesis,
        )?;
        let store = Self {
            dir: dir.to_path_buf(),
        };
        store.commit_with(io, state, &Tip::genesis(), CommitPhase::Published)?;
        Ok(store)
    }

    pub fn open(dir: &Path) -> Result<(Self, Vec<u8>, LedgerState, Tip), StoreError> {
        Self::open_with(&mut OsFs, dir)
    }

    fn open_with<F: ReadFileSystem>(
        io: &mut F,
        dir: &Path,
    ) -> Result<(Self, Vec<u8>, LedgerState, Tip), StoreError> {
        let genesis = read_optional_with(io, &dir.join(GENESIS_FILE), None)?
            .ok_or(StoreError::Unrecoverable)?;
        let (state, tip) = load_committed_with(io, dir)?;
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
        self.commit_through(state, tip, CommitPhase::Published)
    }

    /// Runs the commit until `stop`. [`CommitPhase::Published`] is a normal commit.
    /// Earlier phases leave a crash image for recovery tests and for the process-kill test.
    pub(crate) fn commit_through(
        &self,
        state: &LedgerState,
        tip: &Tip,
        stop: CommitPhase,
    ) -> Result<(), StoreError> {
        self.commit_with(&mut OsFs, state, tip, stop)
    }

    fn commit_with<F: FileSystem + ReadFileSystem>(
        &self,
        io: &mut F,
        state: &LedgerState,
        tip: &Tip,
        stop: CommitPhase,
    ) -> Result<(), StoreError> {
        let bytes = encode_committed(state, tip)?;
        self.protect_recovered_with(io)?;
        let tmp = self.dir.join(TMP_FILE);
        let primary = self.dir.join(STATE_FILE);
        let bak = self.dir.join(BAK_FILE);
        write_payload_with(io, &tmp, &bytes)?;
        // Unix persists the temporary name before the commit can stop.
        // Windows has no supported directory flush; the payload flush above is the barrier.
        #[cfg(unix)]
        io.sync_dir(&self.dir)?;
        if stop == CommitPhase::AfterPayloadSync {
            return Ok(());
        }
        if io.exists(&primary)? {
            io.rename(&primary, &bak)?;
        }
        if stop == CommitPhase::AfterBackupRename {
            return Ok(());
        }
        io.rename(&tmp, &primary)?;
        sync_published_with(io, &primary)?;
        #[cfg(unix)]
        io.sync_dir(&self.dir)?;
        Ok(())
    }

    /// `open` remains read-only. Before reusing TMP or replacing BAK, protect
    /// whichever valid fallback `open` would return under the primary name.
    fn protect_recovered_with<F: FileSystem + ReadFileSystem>(
        &self,
        io: &mut F,
    ) -> Result<(), StoreError> {
        let primary = self.dir.join(STATE_FILE);
        let candidate = read_optional_with(io, &primary, None)?;
        if candidate
            .as_ref()
            .is_some_and(|bytes| decode_committed(bytes).is_ok())
        {
            return Ok(());
        }
        let mut seen = candidate.is_some();
        for name in [TMP_FILE, BAK_FILE] {
            if let Some(bytes) = read_optional_with(io, &self.dir.join(name), None)? {
                seen = true;
                if decode_committed(&bytes).is_ok() {
                    // A separate staging name avoids truncating the sole valid TMP.
                    return write_atomic_with(io, &primary, &self.dir.join(REPAIR_FILE), &bytes);
                }
            }
        }
        if seen {
            Err(StoreError::Unrecoverable)
        } else {
            Ok(())
        }
    }

    pub fn write_blob(&self, dir: &str, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
        let folder = self.dir.join(dir);
        fs::create_dir_all(&folder)?;
        write_atomic(&folder.join(name), bytes)
    }

    pub fn read_blob(&self, dir: &str, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        self.read_blob_with(&mut OsFs, dir, name)
    }

    fn read_blob_with<F: ReadFileSystem>(
        &self,
        io: &mut F,
        dir: &str,
        name: &str,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        read_optional_with(io, &self.dir.join(dir).join(name), None)
    }

    pub fn list_blobs(&self, dir: &str) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        self.list_blobs_with(&mut OsFs, dir)
    }

    fn list_blobs_with<F: ReadFileSystem>(
        &self,
        io: &mut F,
        dir: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        let folder = self.dir.join(dir);
        let mut out = Vec::new();
        for path in io.list_files(&folder)? {
            let name = path
                .file_name()
                .ok_or(StoreError::Unrecoverable)?
                .to_string_lossy()
                .into_owned();
            if name.ends_with(".tmp") {
                continue;
            }
            // Disappearance after enumeration is an uncertain read, not a
            // confirmed empty inventory. Refuse to silently omit that record.
            let bytes = read_optional_with(io, &path, None)?.ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "listed storage file disappeared",
                )
            })?;
            out.push((name, bytes));
        }
        Ok(out)
    }
}

fn load_committed_with<F: ReadFileSystem>(
    io: &mut F,
    dir: &Path,
) -> Result<(LedgerState, Tip), StoreError> {
    for name in [STATE_FILE, TMP_FILE, BAK_FILE] {
        let path = dir.join(name);
        let Some(bytes) = read_optional_with(io, &path, None)? else {
            continue;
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
    write_atomic_with(&mut OsFs, path, &tmp, bytes)
}

fn write_atomic_with<F: FileSystem>(
    io: &mut F,
    path: &Path,
    tmp: &Path,
    bytes: &[u8],
) -> Result<(), StoreError> {
    write_payload_with(io, tmp, bytes)?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            io.sync_dir(parent)?;
        }
    }
    io.rename(tmp, path)?;
    sync_published_with(io, path)?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            io.sync_dir(parent)?;
        }
    }
    Ok(())
}

fn write_payload_with<F: FileSystem>(
    io: &mut F,
    path: &Path,
    bytes: &[u8],
) -> Result<(), StoreError> {
    let mut file = io.create(path)?;
    io.write(path, &mut file, bytes)?;
    io.sync(path, &file)?;
    Ok(())
}

fn sync_published_with<F: FileSystem>(io: &mut F, path: &Path) -> Result<(), StoreError> {
    // A read-only handle cannot flush on Windows: FlushFileBuffers returns
    // ERROR_ACCESS_DENIED (5). Open for write, without truncating.
    let file = io.open_published(path)?;
    io.sync(path, &file)?;
    Ok(())
}

/// Parent-directory sync.
///
/// Unix: `sync_all` on the directory. Failure is an error.
/// Windows: [`StoreError::DirectoryFlushUnsupported`]. This is not success.
pub fn sync_directory(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        let dir = File::open(path)?;
        dir.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(StoreError::DirectoryFlushUnsupported)
    }
}

#[cfg(windows)]
fn create_payload(path: &Path) -> Result<File, StoreError> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_FLAG_WRITE_THROUGH. Writes are requested to bypass the system cache.
    // FlushFileBuffers still runs in `write_payload`. A failure here is an error.
    const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(FILE_FLAG_WRITE_THROUGH)
        .open(path)?;
    Ok(file)
}

#[cfg(not(windows))]
fn create_payload(path: &Path) -> Result<File, StoreError> {
    Ok(File::create(path)?)
}

#[cfg(test)]
mod fault_tests;
#[cfg(test)]
mod pending_tests;
#[cfg(test)]
mod read_fault_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_policy::Policy;
    use aegis_primitives::{AlgorithmId, Amount, HashPair, Role, DEVNET_NETWORK_ID};
    use aegis_state::{derive_account_id, Account, FeeSchedule, DEVNET_TIMELOCK};
    use std::time::{SystemTime, UNIX_EPOCH};

    pub(super) fn fixture() -> LedgerState {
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

    pub(super) fn scratch() -> PathBuf {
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

    #[test]
    fn directory_flush_is_not_treated_as_success_when_unsupported() {
        let guarantee = durability_guarantee();
        assert!(!guarantee.power_loss_proven_by_tests);
        let dir = scratch();
        #[cfg(windows)]
        {
            assert!(matches!(
                sync_directory(&dir),
                Err(StoreError::DirectoryFlushUnsupported)
            ));
            assert!(guarantee.directory_sync.contains("unsupported"));
            assert!(guarantee.payload_sync.contains("FILE_FLAG_WRITE_THROUGH"));
        }
        #[cfg(unix)]
        {
            sync_directory(&dir).expect("posix directory sync");
            assert!(guarantee.directory_sync.contains("sync_all"));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn simulated_crash_images_recover_tmp_or_backup_and_skip_bad_magic() {
        // Simulated: files are rewritten in-process. This does not kill the process
        // and does not prove a flush reached stable storage.
        let dir = scratch();
        let state = fixture();
        let store = Store::create(&dir, b"genesis-bytes", &state).unwrap();
        let mut later = state.clone();
        later.advance_for_block().unwrap();

        store
            .commit_through(&later, &Tip::genesis(), CommitPhase::AfterPayloadSync)
            .unwrap();
        let (_store, _, loaded, _) = Store::open(&dir).unwrap();
        assert_eq!(loaded.height(), 0);

        store
            .commit_through(&later, &Tip::genesis(), CommitPhase::AfterBackupRename)
            .unwrap();
        let (_store, _, loaded, _) = Store::open(&dir).unwrap();
        assert_eq!(loaded.height(), 1);

        store.commit(&later).unwrap();
        let mut torn = fs::read(dir.join(STATE_FILE)).unwrap();
        torn[..12].fill(0);
        fs::write(dir.join(STATE_FILE), &torn).unwrap();
        let (_store, _, loaded, _) = Store::open(&dir).unwrap();
        // The successful retry protected the recovered height-1 state as BAK.
        assert_eq!(loaded.encode().unwrap(), later.encode().unwrap());

        fs::remove_file(dir.join(STATE_FILE)).unwrap();
        let (_store, _, loaded, _) = Store::open(&dir).unwrap();
        assert_eq!(loaded.encode().unwrap(), later.encode().unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn abrupt_termination_at_each_boundary_recovers_exact_state_and_tip() {
        // Genuine process death: the child is stopped with TerminateProcess / kill
        // after the payload flush returned. It is not a power cut. The assertion
        // is about the crash image, not about a drive cache.
        if std::env::var("AEGIS_STORE_CRASH").is_ok() {
            crash_child();
        }
        for phase in ["payload", "backup", "published"] {
            for _ in 0..3 {
                kill_at_boundary(phase);
            }
        }
    }

    fn kill_at_boundary(phase: &str) {
        let dir = scratch();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("tests::abrupt_termination_at_each_boundary_recovers_exact_state_and_tip")
            .arg("--exact")
            .env("AEGIS_STORE_CRASH", phase)
            .env("AEGIS_STORE_DIR", &dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let ready = dir.join("ready");
        let deadline = SystemTime::now() + std::time::Duration::from_secs(60);
        while !ready.exists() {
            match child.try_wait() {
                Ok(Some(status)) => panic!("child exited before the crash point: {status}"),
                Ok(None) => {}
                Err(err) => panic!("child wait: {err}"),
            }
            if SystemTime::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("child did not reach the crash point");
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        child.kill().unwrap();
        let _ = child.wait();
        let (_store, genesis, loaded, tip) = Store::open(&dir).unwrap();
        let mut expected = fixture();
        let expected_tip = if phase == "payload" {
            Tip::genesis()
        } else {
            expected.advance_for_block().unwrap();
            crash_tip()
        };
        assert_eq!(
            loaded.encode().unwrap(),
            expected.encode().unwrap(),
            "{phase}"
        );
        assert_eq!(tip, expected_tip, "{phase}");
        assert_eq!(genesis, b"genesis-bytes");
        assert_eq!(dir.join(TMP_FILE).exists(), phase != "published");
        let _ = fs::remove_dir_all(&dir);
    }

    pub(super) fn crash_tip() -> Tip {
        Tip {
            work: [7; 64],
            ids: vec![HashPair::from_bytes([8; 96])],
        }
    }

    #[test]
    fn failed_payload_and_backup_writes_preserve_the_committed_state() {
        for blocked in [TMP_FILE, BAK_FILE] {
            let dir = scratch();
            let state = fixture();
            let store = Store::create(&dir, b"genesis-bytes", &state).unwrap();
            let primary = fs::read(dir.join(STATE_FILE)).unwrap();
            fs::create_dir(dir.join(blocked)).unwrap();
            let mut later = state.clone();
            later.advance_for_block().unwrap();
            assert!(matches!(
                store.commit_tip(&later, &crash_tip()),
                Err(StoreError::Io(_))
            ));
            assert_eq!(fs::read(dir.join(STATE_FILE)).unwrap(), primary);
            let (_, _, loaded, tip) = Store::open(&dir).unwrap();
            assert_eq!(loaded.encode().unwrap(), state.encode().unwrap());
            assert_eq!(tip, Tip::genesis());
            let _ = fs::remove_dir_all(dir);
        }
    }

    fn crash_child() -> ! {
        let dir = PathBuf::from(std::env::var("AEGIS_STORE_DIR").expect("dir"));
        fs::create_dir_all(&dir).unwrap();
        let state = fixture();
        let store = Store::create(&dir, b"genesis-bytes", &state).unwrap();
        let mut later = state;
        later.advance_for_block().unwrap();
        let phase = match std::env::var("AEGIS_STORE_CRASH").unwrap().as_str() {
            "payload" => CommitPhase::AfterPayloadSync,
            "backup" => CommitPhase::AfterBackupRename,
            "published" => CommitPhase::Published,
            _ => panic!("unknown crash boundary"),
        };
        store.commit_through(&later, &crash_tip(), phase).unwrap();
        fs::write(dir.join("ready"), b"1").unwrap();
        std::thread::sleep(std::time::Duration::from_secs(60));
        std::process::exit(2);
    }
}

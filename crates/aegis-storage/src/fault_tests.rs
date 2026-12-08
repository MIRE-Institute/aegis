//! Real disposable files, deterministic errors at the private syscall boundary.
use super::{
    tests::{crash_tip, fixture, scratch},
    *,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Before,
    After,
    PartialWrite,
}

#[derive(Default)]
struct FaultFs {
    events: Vec<String>,
    failure: Option<(usize, Mode)>,
}
impl ReadFileSystem for FaultFs {}

fn injected() -> StoreError {
    std::io::Error::other("injected storage operation failure").into()
}

fn label(op: &str, path: &Path) -> String {
    format!("{op}:{}", path.file_name().unwrap().to_string_lossy())
}

impl FaultFs {
    fn step<T>(
        &mut self,
        label: String,
        action: impl FnOnce(&mut OsFs) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let index = self.events.len();
        self.events.push(label);
        let mode = self
            .failure
            .filter(|(at, _)| *at == index)
            .map(|(_, mode)| mode);
        if mode == Some(Mode::Before) {
            return Err(injected());
        }
        let value = action(&mut OsFs)?;
        if mode == Some(Mode::After) {
            return Err(injected());
        }
        Ok(value)
    }
}

impl FileSystem for FaultFs {
    fn create(&mut self, path: &Path) -> Result<File, StoreError> {
        self.step(label("create", path), |io| io.create(path))
    }
    fn write(&mut self, path: &Path, file: &mut File, bytes: &[u8]) -> Result<(), StoreError> {
        if self.failure == Some((self.events.len(), Mode::PartialWrite)) {
            self.events.push(label("write", path));
            OsFs.write(path, file, &bytes[..17.min(bytes.len() / 2)])?;
            return Err(injected());
        }
        self.step(label("write", path), |io| io.write(path, file, bytes))
    }
    fn sync(&mut self, path: &Path, file: &File) -> Result<(), StoreError> {
        self.step(label("sync", path), |io| io.sync(path, file))
    }
    fn open_published(&mut self, path: &Path) -> Result<File, StoreError> {
        self.step(label("open", path), |io| io.open_published(path))
    }
    fn rename(&mut self, from: &Path, to: &Path) -> Result<(), StoreError> {
        self.step(
            format!(
                "rename:{}->{}",
                from.file_name().unwrap().to_string_lossy(),
                to.file_name().unwrap().to_string_lossy()
            ),
            |io| io.rename(from, to),
        )
    }
    #[cfg(unix)]
    fn sync_dir(&mut self, path: &Path) -> Result<(), StoreError> {
        self.step("sync_dir".into(), |io| io.sync_dir(path))
    }
}

fn next(state: &LedgerState) -> LedgerState {
    let mut state = state.clone();
    state.advance_for_block().unwrap();
    state
}

fn assert_loaded(dir: &Path, expected: &LedgerState, tip: &Tip) {
    let (_, genesis, loaded, loaded_tip) = Store::open(dir).unwrap();
    assert_eq!(genesis, b"genesis-bytes");
    assert!(
        loaded.encode().unwrap() == expected.encode().unwrap(),
        "complete state mismatch: loaded height {}, expected {}",
        loaded.height(),
        expected.height()
    );
    assert_eq!(&loaded_tip, tip);
}

#[test]
fn recovered_temporary_state_survives_a_partial_retry_write() {
    let dir = scratch();
    let old = fixture();
    let first = next(&old);
    let second = next(&first);
    let store = Store::create(&dir, b"genesis-bytes", &old).unwrap();
    store
        .commit_through(&first, &crash_tip(), CommitPhase::AfterBackupRename)
        .unwrap();
    assert_loaded(&dir, &first, &crash_tip());
    let (reopened, _, _, _) = Store::open(&dir).unwrap();
    // Locate the normal payload write, allowing recovery repair before it.
    let trace_dir = scratch();
    let trace_store = Store::create(&trace_dir, b"genesis-bytes", &old).unwrap();
    trace_store
        .commit_through(&first, &crash_tip(), CommitPhase::AfterBackupRename)
        .unwrap();
    let mut trace = FaultFs::default();
    trace_store
        .commit_with(&mut trace, &second, &crash_tip(), CommitPhase::Published)
        .unwrap();
    let at = trace
        .events
        .iter()
        .position(|e| e == "write:state.bin.tmp")
        .unwrap();
    let mut io = FaultFs {
        failure: Some((at, Mode::PartialWrite)),
        ..Default::default()
    };
    assert!(matches!(
        reopened.commit_with(&mut io, &second, &crash_tip(), CommitPhase::Published),
        Err(StoreError::Io(_))
    ));
    assert_loaded(&dir, &first, &crash_tip());
    reopened.commit_tip(&second, &crash_tip()).unwrap();
    assert_loaded(&dir, &second, &crash_tip());
    let _ = fs::remove_dir_all(dir);
    let _ = fs::remove_dir_all(trace_dir);
}

fn tip_for(state: &LedgerState) -> Tip {
    Tip {
        work: [state.height() as u8; 64],
        ids: vec![HashPair::from_bytes([state.height() as u8; 96])],
    }
}

#[derive(Clone, Copy, Debug)]
enum Layout {
    Healthy,
    Temporary,
    CorruptPrimaryBackup,
    MissingPrimaryBackup,
}

fn seed(dir: &Path, layout: Layout) -> Store {
    let old = fixture();
    let current = next(&old);
    let newer = next(&current);
    let store = Store::create(dir, b"genesis-bytes", &old).unwrap();
    match layout {
        Layout::Healthy => store.commit_tip(&current, &tip_for(&current)).unwrap(),
        Layout::Temporary => store
            .commit_through(&current, &tip_for(&current), CommitPhase::AfterBackupRename)
            .unwrap(),
        Layout::CorruptPrimaryBackup | Layout::MissingPrimaryBackup => {
            store.commit_tip(&current, &tip_for(&current)).unwrap();
            store.commit_tip(&newer, &tip_for(&newer)).unwrap();
            if matches!(layout, Layout::CorruptPrimaryBackup) {
                fs::write(dir.join(STATE_FILE), b"torn").unwrap();
            } else {
                fs::remove_file(dir.join(STATE_FILE)).unwrap();
            }
        }
    }
    assert_loaded(dir, &current, &tip_for(&current));
    store
}

#[test]
fn every_commit_and_repair_operation_propagates_failure_and_retries_safely() {
    let current = next(&fixture());
    let proposed = next(&current);
    let mut cases = 0;
    for layout in [
        Layout::Healthy,
        Layout::Temporary,
        Layout::CorruptPrimaryBackup,
        Layout::MissingPrimaryBackup,
    ] {
        let trace_dir = scratch();
        let store = seed(&trace_dir, layout);
        let mut trace = FaultFs::default();
        store
            .commit_with(
                &mut trace,
                &proposed,
                &tip_for(&proposed),
                CommitPhase::Published,
            )
            .unwrap();
        let backup = trace
            .events
            .iter()
            .position(|e| e == "rename:state.bin->state.bin.bak")
            .unwrap();
        for at in 0..trace.events.len() {
            let mut modes = vec![Mode::Before, Mode::After];
            if trace.events[at].starts_with("write:") {
                modes.push(Mode::PartialWrite);
            }
            for mode in modes {
                let dir = scratch();
                let store = seed(&dir, layout);
                let mut io = FaultFs {
                    failure: Some((at, mode)),
                    ..Default::default()
                };
                let err = store
                    .commit_with(
                        &mut io,
                        &proposed,
                        &tip_for(&proposed),
                        CommitPhase::Published,
                    )
                    .unwrap_err();
                assert!(
                    matches!(err,StoreError::Io(ref error) if error.to_string()=="injected storage operation failure"),
                    "{layout:?} {at} {mode:?}: {err}"
                );
                assert_eq!(
                    io.events,
                    trace.events[..=at],
                    "operations continued after failure"
                );
                let expected = if at > backup || (at == backup && mode == Mode::After) {
                    &proposed
                } else {
                    &current
                };
                assert_loaded(&dir, expected, &tip_for(expected));
                let (retry, _, _, _) = Store::open(&dir).unwrap();
                retry.commit_tip(&proposed, &tip_for(&proposed)).unwrap();
                assert_loaded(&dir, &proposed, &tip_for(&proposed));
                let later = next(&proposed);
                retry.commit_tip(&later, &tip_for(&later)).unwrap();
                assert_loaded(&dir, &later, &tip_for(&later));
                let (backup_state, backup_tip) =
                    decode_committed(&fs::read(dir.join(BAK_FILE)).unwrap()).unwrap();
                assert!(backup_state.encode().unwrap() == proposed.encode().unwrap());
                assert_eq!(backup_tip, tip_for(&proposed));
                fs::remove_dir_all(dir).unwrap();
                cases += 1;
            }
        }
        println!("layout={layout:?} operations={}", trace.events.len());
        fs::remove_dir_all(trace_dir).unwrap();
    }
    #[cfg(windows)]
    assert_eq!(cases, 99);
    #[cfg(unix)]
    assert_eq!(cases, 127);
    println!("commit_and_repair_fault_cases={cases}");
}

#[test]
fn atomic_blob_failures_preserve_old_or_published_bytes_and_retry() {
    let old = b"old blob payload";
    let new = b"new blob payload with different length";
    let trace_dir = scratch();
    let path = trace_dir.join("block.bin");
    let tmp = path.with_extension("tmp");
    fs::write(&path, old).unwrap();
    let mut trace = FaultFs::default();
    write_atomic_with(&mut trace, &path, &tmp, new).unwrap();
    let publish = trace
        .events
        .iter()
        .position(|e| e == "rename:block.tmp->block.bin")
        .unwrap();
    let mut cases = 0;
    for at in 0..trace.events.len() {
        let mut modes = vec![Mode::Before, Mode::After];
        if trace.events[at].starts_with("write:") {
            modes.push(Mode::PartialWrite);
        }
        for mode in modes {
            let dir = scratch();
            let path = dir.join("block.bin");
            let tmp = path.with_extension("tmp");
            fs::write(&path, old).unwrap();
            let mut io = FaultFs {
                failure: Some((at, mode)),
                ..Default::default()
            };
            assert!(matches!(
                write_atomic_with(&mut io, &path, &tmp, new),
                Err(StoreError::Io(_))
            ));
            assert_eq!(io.events, trace.events[..=at]);
            let expected: &[u8] = if at > publish || (at == publish && mode == Mode::After) {
                new
            } else {
                old
            };
            assert_eq!(fs::read(&path).unwrap(), expected);
            write_atomic(&path, new).unwrap();
            assert_eq!(fs::read(path).unwrap(), new);
            fs::remove_dir_all(dir).unwrap();
            cases += 1;
        }
    }
    #[cfg(windows)]
    assert_eq!(cases, 13);
    #[cfg(unix)]
    assert_eq!(cases, 17);
    println!("atomic_blob_fault_cases={cases}");
    fs::remove_dir_all(trace_dir).unwrap();
}

#[test]
fn unrecoverable_candidates_fail_closed_and_creation_does_not_overwrite_recovery() {
    let dir = scratch();
    let store = Store::create(&dir, b"genesis-bytes", &fixture()).unwrap();
    for name in [STATE_FILE, TMP_FILE, BAK_FILE] {
        fs::write(dir.join(name), b"invalid").unwrap();
    }
    // Repair staging is never promoted as an independent recovery candidate.
    fs::write(
        dir.join(REPAIR_FILE),
        encode_committed(&fixture(), &Tip::genesis()).unwrap(),
    )
    .unwrap();
    assert!(matches!(Store::open(&dir), Err(StoreError::Unrecoverable)));
    let mut io = FaultFs::default();
    assert!(matches!(
        store.commit_with(
            &mut io,
            &next(&fixture()),
            &crash_tip(),
            CommitPhase::Published
        ),
        Err(StoreError::Unrecoverable)
    ));
    assert!(io.events.is_empty());
    for name in [STATE_FILE, TMP_FILE, BAK_FILE] {
        assert_eq!(fs::read(dir.join(name)).unwrap(), b"invalid");
    }
    fs::remove_dir_all(dir).unwrap();
    for name in [STATE_FILE, TMP_FILE, BAK_FILE] {
        let dir = scratch();
        fs::write(dir.join(GENESIS_FILE), b"preserved genesis").unwrap();
        let bytes = encode_committed(&fixture(), &Tip::genesis()).unwrap();
        fs::write(dir.join(name), &bytes).unwrap();
        assert!(matches!(
            Store::create(&dir, b"replacement genesis", &fixture()),
            Err(StoreError::Io(_))
        ));
        assert_eq!(
            fs::read(dir.join(GENESIS_FILE)).unwrap(),
            b"preserved genesis"
        );
        assert_eq!(fs::read(dir.join(name)).unwrap(), bytes);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn pending_snapshots_preserve_acknowledged_entries_at_every_write_failure() {
    let old = vec![vec![0x31; 32]];
    let new = vec![old[0].clone(), vec![0x72; 48]];
    let encoded = super::pending::encode(new.iter().map(Vec::as_slice)).unwrap();
    let trace_dir = scratch();
    let mut trace = FaultFs::default();
    write_atomic_with(
        &mut trace,
        &trace_dir.join("pool.bin"),
        &trace_dir.join("pool.bin.tmp"),
        &encoded,
    )
    .unwrap();
    let publication = trace
        .events
        .iter()
        .position(|s| s == "rename:pool.bin.tmp->pool.bin")
        .unwrap();
    let mut cases = 0;
    for existing in [false, true] {
        for at in 0..trace.events.len() {
            let mut modes = vec![Mode::Before, Mode::After];
            if trace.events[at].starts_with("write:") {
                modes.push(Mode::PartialWrite);
            }
            for mode in modes {
                let dir = scratch();
                if existing {
                    save_pending(&dir, old.iter().map(Vec::as_slice)).unwrap();
                }
                let mut io = FaultFs {
                    failure: Some((at, mode)),
                    ..Default::default()
                };
                assert!(write_atomic_with(
                    &mut io,
                    &dir.join("pool.bin"),
                    &dir.join("pool.bin.tmp"),
                    &encoded
                )
                .is_err());
                assert_eq!(io.events, trace.events[..=at]);
                let published = at > publication || (at == publication && mode == Mode::After);
                let loaded = load_pending(&dir);
                if published {
                    assert_eq!(loaded.unwrap(), new);
                } else if existing {
                    assert_eq!(loaded.unwrap(), old);
                } else if dir.join("pool.bin.tmp").exists() {
                    assert!(loaded.is_err());
                } else {
                    assert!(loaded.unwrap().is_empty());
                }
                if existing || published {
                    save_pending(&dir, new.iter().map(Vec::as_slice)).unwrap();
                    assert_eq!(load_pending(&dir).unwrap(), new);
                }
                fs::remove_dir_all(dir).unwrap();
                cases += 1;
            }
        }
    }
    #[cfg(windows)]
    assert_eq!(cases, 26);
    #[cfg(unix)]
    assert_eq!(cases, 34);
    println!("pending_snapshot_fault_cases={cases}");
    fs::remove_dir_all(trace_dir).unwrap();
}

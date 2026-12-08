//! Real disposable files with errors at the private read/metadata boundary.
use super::*;
use std::{collections::BTreeMap, io::Read};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Before,
    After,
    Partial,
}
#[derive(Default)]
struct FaultRead {
    events: Vec<String>,
    failure: Option<(usize, Mode)>,
}
fn injected() -> StoreError {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "injected read/metadata failure",
    )
    .into()
}
fn label(op: &str, path: &Path) -> String {
    format!("{op}:{}", path.file_name().unwrap().to_string_lossy())
}
impl FaultRead {
    fn step<T>(
        &mut self,
        event: String,
        action: impl FnOnce(&mut OsFs) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let at = self.events.len();
        self.events.push(event);
        if self.failure == Some((at, Mode::Before)) {
            return Err(injected());
        }
        let value = action(&mut OsFs)?;
        if self.failure == Some((at, Mode::After)) {
            return Err(injected());
        }
        Ok(value)
    }
}
impl ReadFileSystem for FaultRead {
    fn open_read(&mut self, path: &Path) -> Result<Option<File>, StoreError> {
        self.step(label("open_read", path), |io| io.open_read(path))
    }
    fn regular_file(&mut self, path: &Path, file: &File) -> Result<bool, StoreError> {
        self.step(label("metadata", path), |io| io.regular_file(path, file))
    }
    fn read(
        &mut self,
        path: &Path,
        file: &mut File,
        limit: Option<usize>,
    ) -> Result<Vec<u8>, StoreError> {
        if self.failure == Some((self.events.len(), Mode::Partial)) {
            self.events.push(label("read", path));
            let mut partial = [0u8; 17];
            let _ = file.read(&mut partial)?;
            return Err(injected());
        }
        self.step(label("read", path), |io| io.read(path, file, limit))
    }
    fn exists(&mut self, path: &Path) -> Result<bool, StoreError> {
        self.step(label("exists", path), |io| io.exists(path))
    }
    fn list_files(&mut self, path: &Path) -> Result<Vec<PathBuf>, StoreError> {
        self.step(label("list_files", path), |io| io.list_files(path))
    }
}
impl FileSystem for FaultRead {
    fn create(&mut self, path: &Path) -> Result<File, StoreError> {
        self.events.push(label("WRITE_create", path));
        OsFs.create(path)
    }
    fn write(&mut self, path: &Path, file: &mut File, bytes: &[u8]) -> Result<(), StoreError> {
        self.events.push(label("WRITE_write", path));
        OsFs.write(path, file, bytes)
    }
    fn sync(&mut self, path: &Path, file: &File) -> Result<(), StoreError> {
        self.events.push(label("WRITE_sync", path));
        OsFs.sync(path, file)
    }
    fn open_published(&mut self, path: &Path) -> Result<File, StoreError> {
        self.events.push(label("WRITE_open", path));
        OsFs.open_published(path)
    }
    fn rename(&mut self, from: &Path, to: &Path) -> Result<(), StoreError> {
        self.events.push(label("WRITE_rename", from));
        OsFs.rename(from, to)
    }
    #[cfg(unix)]
    fn sync_dir(&mut self, path: &Path) -> Result<(), StoreError> {
        self.events.push(label("WRITE_sync_dir", path));
        OsFs.sync_dir(path)
    }
}

fn error<T>(result: Result<T, StoreError>) {
    assert!(
        matches!(result,Err(StoreError::Io(err)) if err.kind()==std::io::ErrorKind::PermissionDenied)
    );
}
fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(dir)
        .unwrap()
        .map(Result::unwrap)
        .filter(|e| e.file_type().unwrap().is_file())
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                fs::read(e.path()).unwrap(),
            )
        })
        .collect()
}
fn layout(kind: usize) -> (PathBuf, LedgerState) {
    let dir = tests::scratch();
    let old = tests::fixture();
    let mut new = old.clone();
    new.advance_for_block().unwrap();
    fs::write(dir.join(GENESIS_FILE), b"read-fixture").unwrap();
    fs::write(
        dir.join(BAK_FILE),
        encode_committed(&old, &Tip::genesis()).unwrap(),
    )
    .unwrap();
    match kind {
        0 => fs::write(
            dir.join(STATE_FILE),
            encode_committed(&new, &Tip::genesis()).unwrap(),
        )
        .unwrap(),
        1 => {
            fs::write(dir.join(STATE_FILE), b"torn").unwrap();
            fs::write(
                dir.join(TMP_FILE),
                encode_committed(&new, &Tip::genesis()).unwrap(),
            )
            .unwrap();
        }
        2 => return (dir, old),
        _ => unreachable!(),
    }
    (dir, new)
}
fn modes(event: &str) -> Vec<Mode> {
    let mut modes = vec![Mode::Before, Mode::After];
    if event.starts_with("read:") {
        modes.push(Mode::Partial);
    }
    modes
}

#[test]
fn committed_read_errors_never_select_an_older_checkpoint() {
    let mut cases = 0;
    for kind in 0..3 {
        let (dir, expected) = layout(kind);
        let before = snapshot(&dir);
        let mut trace = FaultRead::default();
        let (_, _, state, _) = Store::open_with(&mut trace, &dir).unwrap();
        assert_eq!(state.encode().unwrap(), expected.encode().unwrap());
        for (at, event) in trace.events.iter().enumerate() {
            for mode in modes(event) {
                let mut io = FaultRead {
                    failure: Some((at, mode)),
                    ..Default::default()
                };
                error(Store::open_with(&mut io, &dir));
                assert_eq!(io.events, trace.events[..=at]);
                assert_eq!(snapshot(&dir), before);
                cases += 1;
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }
    assert_eq!(cases, 53);
    println!("committed_read_fault_cases={cases}");
}

#[test]
fn repair_read_errors_abort_before_any_write() {
    let (trace_dir, state) = layout(1);
    let store = Store {
        dir: trace_dir.clone(),
    };
    let mut next = state.clone();
    next.advance_for_block().unwrap();
    let mut trace = FaultRead::default();
    store
        .commit_with(&mut trace, &next, &Tip::genesis(), CommitPhase::Published)
        .unwrap();
    let writes = trace
        .events
        .iter()
        .position(|s| s.starts_with("WRITE_"))
        .unwrap();
    let mut cases = 0;
    for (at, event) in trace.events[..writes].iter().enumerate() {
        for mode in modes(event) {
            let (dir, _) = layout(1);
            let before = snapshot(&dir);
            let mut io = FaultRead {
                failure: Some((at, mode)),
                ..Default::default()
            };
            error(Store { dir: dir.clone() }.commit_with(
                &mut io,
                &next,
                &Tip::genesis(),
                CommitPhase::Published,
            ));
            assert!(io.events.iter().all(|s| !s.starts_with("WRITE_")));
            assert_eq!(snapshot(&dir), before);
            fs::remove_dir_all(dir).unwrap();
            cases += 1;
        }
    }
    assert_eq!(cases, 14);
    println!("repair_read_fault_cases={cases}");
    fs::remove_dir_all(trace_dir).unwrap();
}

#[test]
fn post_payload_metadata_errors_preserve_the_previous_checkpoint() {
    let mut cases = 0;
    for kind in [0, 1] {
        let (dir, state) = layout(kind);
        let mut next = state.clone();
        next.advance_for_block().unwrap();
        let mut trace = FaultRead::default();
        Store { dir: dir.clone() }
            .commit_with(&mut trace, &next, &Tip::genesis(), CommitPhase::Published)
            .unwrap();
        let at = trace
            .events
            .iter()
            .position(|s| s == "exists:state.bin")
            .unwrap();
        for mode in [Mode::Before, Mode::After] {
            let (home, _) = layout(kind);
            let mut io = FaultRead {
                failure: Some((at, mode)),
                ..Default::default()
            };
            error(Store { dir: home.clone() }.commit_with(
                &mut io,
                &next,
                &Tip::genesis(),
                CommitPhase::Published,
            ));
            let (_, _, loaded, _) = Store::open(&home).unwrap();
            assert_eq!(loaded.encode().unwrap(), state.encode().unwrap());
            fs::remove_dir_all(home).unwrap();
            cases += 1;
        }
        fs::remove_dir_all(dir).unwrap();
    }
    assert_eq!(cases, 4);
    println!("commit_metadata_fault_cases={cases}");
}

#[test]
fn pending_read_errors_never_appear_as_an_empty_queue() {
    let mut cases = 0;
    for kind in 0..3 {
        let dir = tests::scratch();
        if kind == 0 {
            save_pending(&dir, [&[0x51; 32][..]]).unwrap();
        }
        if kind == 1 {
            fs::write(dir.join("pool.bin.tmp"), b"staging").unwrap();
        }
        let before = snapshot(&dir);
        let mut trace = FaultRead::default();
        let result = pending::load_with(&mut trace, &dir);
        if kind == 1 {
            assert!(result.is_err());
        } else {
            assert!(result.is_ok());
        }
        for (at, event) in trace.events.iter().enumerate() {
            for mode in modes(event) {
                let mut io = FaultRead {
                    failure: Some((at, mode)),
                    ..Default::default()
                };
                error(pending::load_with(&mut io, &dir));
                assert_eq!(snapshot(&dir), before);
                cases += 1;
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }
    assert_eq!(cases, 15);
    println!("pending_read_fault_cases={cases}");
}

#[test]
fn blob_read_and_enumeration_errors_do_not_hide_files() {
    let dir = tests::scratch();
    let store = Store { dir: dir.clone() };
    store.write_blob("blocks", "a", b"a-block").unwrap();
    store.write_blob("blocks", "b", b"b-block").unwrap();
    let mut cases = 0;
    for operation in 0..4 {
        let mut trace = FaultRead::default();
        match operation {
            0 => {
                store.read_blob_with(&mut trace, "blocks", "a").unwrap();
            }
            1 => {
                store
                    .read_blob_with(&mut trace, "blocks", "missing")
                    .unwrap();
            }
            2 => {
                store.list_blobs_with(&mut trace, "blocks").unwrap();
            }
            3 => {
                store.list_blobs_with(&mut trace, "absent").unwrap();
            }
            _ => unreachable!(),
        }
        let before = store.list_blobs("blocks").unwrap();
        for (at, event) in trace.events.iter().enumerate() {
            for mode in modes(event) {
                let mut io = FaultRead {
                    failure: Some((at, mode)),
                    ..Default::default()
                };
                match operation {
                    0 => error(store.read_blob_with(&mut io, "blocks", "a")),
                    1 => error(store.read_blob_with(&mut io, "blocks", "missing")),
                    2 => error(store.list_blobs_with(&mut io, "blocks")),
                    3 => error(store.list_blobs_with(&mut io, "absent")),
                    _ => unreachable!(),
                }
                assert_eq!(store.list_blobs("blocks").unwrap(), before);
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 27);
    println!("blob_read_fault_cases={cases}");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn creation_metadata_errors_do_not_overwrite_existing_material() {
    let dir = tests::scratch();
    let state = tests::fixture();
    fs::write(dir.join(GENESIS_FILE), b"preserved").unwrap();
    fs::write(
        dir.join(BAK_FILE),
        encode_committed(&state, &Tip::genesis()).unwrap(),
    )
    .unwrap();
    let before = snapshot(&dir);
    let mut trace = FaultRead::default();
    assert!(Store::create_with(&mut trace, &dir, b"replacement", &state).is_err());
    let mut cases = 0;
    for (at, event) in trace.events.iter().enumerate() {
        for mode in modes(event) {
            let mut io = FaultRead {
                failure: Some((at, mode)),
                ..Default::default()
            };
            error(Store::create_with(&mut io, &dir, b"replacement", &state));
            assert!(io.events.iter().all(|s| !s.starts_with("WRITE_")));
            assert_eq!(snapshot(&dir), before);
            cases += 1;
        }
    }
    assert_eq!(cases, 6);
    println!("creation_metadata_fault_cases={cases}");
    fs::remove_dir_all(dir).unwrap();
}

//! Private syscall boundary. Production always selects `OsFs`.
use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
};

use super::StoreError;

pub(super) trait FileSystem {
    fn create(&mut self, path: &Path) -> Result<File, StoreError>;
    fn write(&mut self, path: &Path, file: &mut File, bytes: &[u8]) -> Result<(), StoreError>;
    fn sync(&mut self, path: &Path, file: &File) -> Result<(), StoreError>;
    fn open_published(&mut self, path: &Path) -> Result<File, StoreError>;
    fn rename(&mut self, from: &Path, to: &Path) -> Result<(), StoreError>;
    #[cfg(unix)]
    fn sync_dir(&mut self, path: &Path) -> Result<(), StoreError>;
}

pub(super) struct OsFs;

/// Private read boundary. Only confirmed NotFound means absence; other errors
/// must not turn into an older checkpoint or an empty queue/blob inventory.
pub(super) trait ReadFileSystem {
    fn open_read(&mut self, path: &Path) -> Result<Option<File>, StoreError> {
        match File::open(path) {
            Ok(file) => Ok(Some(file)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }
    fn regular_file(&mut self, _path: &Path, file: &File) -> Result<bool, StoreError> {
        Ok(file.metadata()?.is_file())
    }
    fn read(
        &mut self,
        _path: &Path,
        file: &mut File,
        limit: Option<usize>,
    ) -> Result<Vec<u8>, StoreError> {
        let mut bytes = Vec::new();
        if let Some(limit) = limit {
            file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
        } else {
            file.read_to_end(&mut bytes)?;
        }
        Ok(bytes)
    }
    fn exists(&mut self, path: &Path) -> Result<bool, StoreError> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err.into()),
        }
    }
    fn list_files(&mut self, path: &Path) -> Result<Vec<PathBuf>, StoreError> {
        let entries = match std::fs::read_dir(path) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err.into()),
        };
        let mut files = Vec::new();
        for entry in entries {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                files.push(entry.path());
            }
        }
        files.sort();
        Ok(files)
    }
}
impl ReadFileSystem for OsFs {}

pub(super) fn read_optional_with<F: ReadFileSystem>(
    io: &mut F,
    path: &Path,
    limit: Option<usize>,
) -> Result<Option<Vec<u8>>, StoreError> {
    let Some(mut file) = io.open_read(path)? else {
        return Ok(None);
    };
    if !io.regular_file(path, &file)? {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "expected a regular storage file",
        )
        .into());
    }
    let bytes = io.read(path, &mut file, limit)?;
    if limit.is_some_and(|limit| bytes.len() > limit) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "storage file exceeds size limit",
        )
        .into());
    }
    Ok(Some(bytes))
}

impl FileSystem for OsFs {
    fn create(&mut self, path: &Path) -> Result<File, StoreError> {
        super::create_payload(path)
    }
    fn write(&mut self, _path: &Path, file: &mut File, bytes: &[u8]) -> Result<(), StoreError> {
        file.write_all(bytes)?;
        Ok(())
    }
    fn sync(&mut self, _path: &Path, file: &File) -> Result<(), StoreError> {
        file.sync_all()?;
        Ok(())
    }
    fn open_published(&mut self, path: &Path) -> Result<File, StoreError> {
        // Windows requires write access for FlushFileBuffers; do not truncate.
        Ok(std::fs::OpenOptions::new().write(true).open(path)?)
    }
    fn rename(&mut self, from: &Path, to: &Path) -> Result<(), StoreError> {
        std::fs::rename(from, to)?;
        Ok(())
    }
    #[cfg(unix)]
    fn sync_dir(&mut self, path: &Path) -> Result<(), StoreError> {
        super::sync_directory(path)
    }
}

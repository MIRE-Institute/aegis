//! Private syscall boundary. Production always selects `OsFs`.
use std::{fs::File, io::Write, path::Path};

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

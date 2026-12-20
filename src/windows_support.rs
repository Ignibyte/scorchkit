//! Small native-Windows filesystem contracts shared by scanner workspaces.

use std::fs;
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use crate::engine::error::{Result, ScorchError};

/// Request write-through on regular state files in addition to the caller's
/// explicit `sync_all`. Win32 cannot flush an ordinary read-only directory handle.
pub fn write_through(options: &mut fs::OpenOptions) {
    const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
    options.custom_flags(FILE_FLAG_WRITE_THROUGH);
}

/// Reject redirected publication directories. This checks the namespace,
/// distinct from the write-through and flush of the file contents.
pub fn check_publication_directory(path: &Path) -> io::Result<()> {
    check_directory_metadata(&fs::symlink_metadata(path)?)
}

pub fn check_directory_metadata(metadata: &fs::Metadata) -> io::Result<()> {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid state directory"));
    }
    Ok(())
}

pub fn set_directory_permissions(path: &Path) -> Result<()> {
    fs::metadata(path)?;
    Ok(())
}

pub fn require_private_directory(path: &Path) -> Result<()> {
    fs::metadata(path)?;
    Ok(())
}

pub fn ensure_same_filesystem(left: &Path, right: &Path) -> Result<()> {
    let left = left.canonicalize()?;
    let right = right.canonicalize()?;
    if left.components().next().ne(&right.components().next()) {
        return Err(ScorchError::Config(
            "provider snapshot staging must use the cache filesystem".to_string(),
        ));
    }
    Ok(())
}

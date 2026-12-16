//! Explicit local supply-chain target classification and bounded lockfile discovery.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};

use scorchkit_core::{SupplyChainTarget, SupplyChainTargetKind};

use crate::engine::error::{Result, ScorchError};

const MAX_DISCOVERY_ENTRIES: usize = 200_000;
const MAX_LOCKFILES: usize = 2_048;
const SKIPPED_DIRECTORIES: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "vendor",
    "dist",
    "build",
    ".gradle",
];
const SUPPORTED_LOCKFILES: &[&str] = &[
    "Cargo.lock",
    "Gemfile.lock",
    "Pipfile.lock",
    "bun.lock",
    "bun.lockb",
    "composer.lock",
    "go.mod",
    "gradle.lockfile",
    "package-lock.json",
    "pnpm-lock.yaml",
    "poetry.lock",
    "requirements.txt",
    "yarn.lock",
];

/// Verify that an already policy-canonicalized path has the exact requested local target shape.
///
/// This function never guesses a target kind from a string or extension and cannot represent an
/// image reference, registry, daemon, socket, or remote endpoint.
pub fn authorize_local_target_shape(
    canonical_path: &Path,
    kind: SupplyChainTargetKind,
    revision: Option<String>,
) -> Result<SupplyChainTarget> {
    if !canonical_path.is_absolute() {
        return Err(invalid_target(canonical_path, "target path must already be canonical"));
    }
    let metadata = fs::metadata(canonical_path).map_err(|error| ScorchError::InvalidTarget {
        target: canonical_path.display().to_string(),
        reason: format!("cannot inspect canonical local target: {error}"),
    })?;
    let expects_directory = matches!(
        kind,
        SupplyChainTargetKind::SourceDirectory
            | SupplyChainTargetKind::DirectoryArtifact
            | SupplyChainTargetKind::OciLayout
    );
    if expects_directory != metadata.is_dir() {
        return Err(invalid_target(
            canonical_path,
            if expects_directory {
                "selected target kind requires a directory"
            } else {
                "selected target kind requires a regular file"
            },
        ));
    }
    if !expects_directory && !metadata.is_file() {
        return Err(invalid_target(canonical_path, "target must be a regular file"));
    }

    let sha256 = if metadata.is_file() {
        Some(hash_bounded_file(canonical_path, 1024 * 1024 * 1024)?)
    } else {
        None
    };
    Ok(SupplyChainTarget { kind, canonical_path: canonical_path.to_path_buf(), revision, sha256 })
}

/// Discover supported source lockfiles without following links or broadening outside the target.
pub fn discover_supported_lockfiles(canonical_root: &Path) -> Result<Vec<PathBuf>> {
    if !canonical_root.is_absolute() || !canonical_root.is_dir() {
        return Err(invalid_target(
            canonical_root,
            "lockfile discovery requires a canonical source directory",
        ));
    }
    let mut queue = VecDeque::from([canonical_root.to_path_buf()]);
    let mut lockfiles = Vec::new();
    let mut entries_seen = 0usize;

    while let Some(directory) = queue.pop_front() {
        let mut entries = fs::read_dir(&directory)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            entries_seen = entries_seen.saturating_add(1);
            if entries_seen > MAX_DISCOVERY_ENTRIES {
                return Err(invalid_target(
                    canonical_root,
                    "lockfile discovery entry limit exceeded",
                ));
            }
            let file_type = entry.file_type()?;
            if file_type.is_symlink() {
                continue;
            }
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if file_type.is_dir() {
                if !SKIPPED_DIRECTORIES.contains(&name.as_ref()) {
                    queue.push_back(path);
                }
                continue;
            }
            if file_type.is_file() && SUPPORTED_LOCKFILES.contains(&name.as_ref()) {
                let canonical = path.canonicalize()?;
                if !canonical.starts_with(canonical_root) {
                    return Err(invalid_target(
                        canonical_root,
                        "discovered lockfile escaped the authorized source root",
                    ));
                }
                lockfiles.push(canonical);
                if lockfiles.len() > MAX_LOCKFILES {
                    return Err(invalid_target(canonical_root, "lockfile count limit exceeded"));
                }
            }
        }
    }
    lockfiles.sort();
    lockfiles.dedup();
    Ok(lockfiles)
}

fn hash_bounded_file(path: &Path, maximum_bytes: usize) -> Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;

    let mut file = fs::File::open(path)?;
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    let mut total = 0usize;
    let mut hasher = Sha256::new();
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read);
        if total > maximum_bytes {
            return Err(ScorchError::InvalidTarget {
                target: path.display().to_string(),
                reason: format!("local artifact exceeds {maximum_bytes} byte authorization limit"),
            });
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn invalid_target(path: &Path, reason: impl Into<String>) -> ScorchError {
    ScorchError::InvalidTarget { target: path.display().to_string(), reason: reason.into() }
}

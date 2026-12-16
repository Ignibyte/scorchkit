use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use scorchkit_core::{Result, ScorchError};
use tempfile::{Builder, TempDir};

use super::schema::ValidatedDastSchema;
#[cfg(windows)]
use crate::windows_support::set_directory_permissions;

pub const PLAN_FILE: &str = "plan.yaml";
pub const URL_REPORT_FILE: &str = "reports/urls.txt";
pub const TRAFFIC_REPORT_FILE: &str = "reports/traffic.har";
pub const ALERT_REPORT_FILE: &str = "reports/zap-report.json";
pub const PERSONA_REPORT_FILE: &str = "reports/auth-report.json";
pub const PRE_DISCOVERY_TRACE_FILE: &str = "reports/authentication.har";

pub struct DastWorkspace {
    root: TempDir,
    home: PathBuf,
}

impl DastWorkspace {
    pub(crate) fn create() -> Result<Self> {
        let root = Builder::new().prefix("scorchkit-dast-").tempdir()?;
        set_directory_permissions(root.path())?;
        let home = root.path().join("home");
        create_private_directory(&home)?;
        create_private_directory(&root.path().join("schemas"))?;
        create_private_directory(&root.path().join("reports"))?;
        Ok(Self { root, home })
    }

    pub(crate) fn root(&self) -> &Path {
        self.root.path()
    }

    pub(crate) fn home(&self) -> &Path {
        &self.home
    }

    pub(crate) fn copy_schemas(&self, schemas: &[ValidatedDastSchema]) -> Result<Vec<PathBuf>> {
        schemas
            .iter()
            .enumerate()
            .map(|(index, schema)| {
                let extension = match schema.identity.kind {
                    scorchkit_core::ApplicationDastSchemaKind::OpenApi => "yaml",
                    scorchkit_core::ApplicationDastSchemaKind::GraphQl => "graphql",
                };
                let relative = PathBuf::from(format!(
                    "schemas/schema-{:03}.{extension}",
                    index.saturating_add(1)
                ));
                write_private_file(&self.root.path().join(&relative), &schema.bytes)?;
                Ok(relative)
            })
            .collect()
    }

    pub(crate) fn write_plan(&self, bytes: &[u8]) -> Result<PathBuf> {
        let path = self.root.path().join(PLAN_FILE);
        write_private_file(&path, bytes)?;
        Ok(path)
    }

    pub(crate) fn read_artifact(&self, relative: &str, limit: usize) -> Result<Vec<u8>> {
        let root = self.root.path().canonicalize()?;
        let path = self.root.path().join(relative);
        let metadata =
            fs::symlink_metadata(&path).map_err(|error| ScorchError::ToolOutputParse {
                tool: "zap".to_string(),
                reason: format!("required artifact '{relative}' is unavailable: {error}"),
            })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(ScorchError::ToolOutputParse {
                tool: "zap".to_string(),
                reason: format!("required artifact '{relative}' is not a regular file"),
            });
        }
        let canonical = path.canonicalize()?;
        if !canonical.starts_with(&root) {
            return Err(ScorchError::ToolOutputParse {
                tool: "zap".to_string(),
                reason: format!("required artifact '{relative}' escaped its owned workspace"),
            });
        }
        let mut file = File::open(&canonical)?;
        let read_limit = u64::try_from(limit.saturating_add(1)).unwrap_or(u64::MAX);
        let mut bytes = Vec::with_capacity(limit.min(64 * 1024));
        Read::by_ref(&mut file).take(read_limit).read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err(ScorchError::ToolOutputParse {
                tool: "zap".to_string(),
                reason: format!("required artifact '{relative}' exceeds {limit} bytes"),
            });
        }
        Ok(bytes)
    }
}

fn create_private_directory(path: &Path) -> Result<()> {
    fs::create_dir(path)?;
    set_directory_permissions(path)
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn set_directory_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

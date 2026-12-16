//! Built-in JSONL audit-log subscriber for scan-lifecycle events.
//!
//! [`AuditLogHandler`] implements [`EventHandler`] and appends each received
//! [`ScanEvent`] to a file as a single JSON record followed by `\n`. The
//! sink is best-effort observability — I/O errors are logged at `warn` and
//! the scan continues uninterrupted.
//!
//! # Example
//!
//! ```no_run
//! # async fn example() -> scorchkit::engine::error::Result<()> {
//! use std::path::Path;
//! use std::sync::Arc;
//! use scorchkit::engine::audit_log::AuditLogHandler;
//! use scorchkit::engine::events::{subscribe_handler, EventBus};
//!
//! let bus = EventBus::default();
//! let handler = Arc::new(AuditLogHandler::new(Path::new("./audit.jsonl"))?);
//! let _join = subscribe_handler(&bus, handler);
//! # Ok(())
//! # }
//! ```

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tracing::warn;

use crate::config::AuditLogConfig;

use super::error::{Result, ScorchError};
use super::events::{subscribe_handler, EventBus, EventHandler, ScanEvent};

/// Appends [`ScanEvent`]s to a file as JSON Lines.
///
/// Uses a buffered writer protected by an async mutex so concurrent handler
/// invocations serialize their writes. Every event flushes the buffer so a
/// process crash loses at most the in-flight line.
pub struct AuditLogHandler {
    writer: Mutex<BufWriter<File>>,
}

impl AuditLogHandler {
    /// Open the audit log at `path` in append+create mode.
    ///
    /// # Errors
    ///
    /// Returns [`ScorchError::Io`] if the file cannot be opened — parent
    /// directory missing, insufficient permissions, etc.
    pub fn new(path: &Path) -> Result<Self> {
        let file =
            OpenOptions::new().create(true).append(true).open(path).map_err(ScorchError::from)?;
        Ok(Self { writer: Mutex::new(BufWriter::new(file)) })
    }
}

/// Construct and subscribe an [`AuditLogHandler`] if the configuration
/// enables audit logging.
///
/// Returns the subscriber's [`JoinHandle`] so the caller can decide whether
/// to await it (typically not — the task exits when the bus is dropped).
/// Returns `None` when the config is disabled, the path is missing, or the
/// file cannot be opened. File-open failures are logged at `warn` and do
/// not abort the scan.
#[must_use]
pub fn subscribe_audit_log_if_enabled(
    config: &AuditLogConfig,
    bus: &EventBus,
) -> Option<JoinHandle<()>> {
    if !config.enabled {
        return None;
    }
    let path = config.path.as_ref()?;
    match AuditLogHandler::new(path) {
        Ok(handler) => {
            let handler: Arc<dyn EventHandler> = Arc::new(handler);
            Some(subscribe_handler(bus, handler))
        }
        Err(e) => {
            warn!("audit log: failed to open {}: {e}", path.display());
            None
        }
    }
}

#[async_trait]
impl EventHandler for AuditLogHandler {
    async fn handle(&self, event: ScanEvent) -> std::result::Result<(), String> {
        let line = match serde_json::to_string(&event) {
            Ok(s) => s,
            Err(e) => {
                warn!("audit log: serialize failed: {e}");
                return Ok(());
            }
        };

        // Hold the lock only for the duration of the write + flush; drop
        // explicitly so clippy::significant_drop_tightening is satisfied.
        {
            let mut writer = self.writer.lock().await;
            if let Err(e) = writer.write_all(line.as_bytes()) {
                warn!("audit log: write failed: {e}");
                return Ok(());
            }
            if let Err(e) = writer.write_all(b"\n") {
                warn!("audit log: newline write failed: {e}");
                return Ok(());
            }
            if let Err(e) = writer.flush() {
                warn!("audit log: flush failed: {e}");
            }
        }
        Ok(())
    }
}

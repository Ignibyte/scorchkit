//! Compatibility re-exports for the extracted bounded executor.

pub(crate) use scorchkit_executor::{cancel_on_token, ensure_not_cancelled};
pub use scorchkit_executor::{CancellationToken, ExecutionBudget, JobExecutor, JobOutcome};

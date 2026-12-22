//! Application-only supply-chain orchestration and evidence validation.

mod adapters;
mod cache;
mod cyclonedx;
mod orchestrator;
mod refresh;
mod schema;
mod target;

fn record_now() -> crate::engine::error::Result<scorchkit_time::UtcTimestamp> {
    time::OffsetDateTime::now_utc()
        .try_into()
        .map_err(|error: &str| crate::engine::error::ScorchError::Config(error.to_owned()))
}

pub(crate) use cache::SupplyChainSnapshotStore;
pub(crate) use orchestrator::{SupplyChainOrchestrator, SupplyChainRun, SupplyChainRunWorkspace};
pub(crate) use refresh::ProviderRefreshService;
pub use refresh::{ProviderDownload, ProviderRefreshRequest, SupplyChainProvider};
pub(crate) use target::authorize_local_target_shape;

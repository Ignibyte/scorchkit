//! Digest-bound isolated extension registration and execution.

mod broker;
#[path = "catalog.rs"]
mod catalog_host;
mod lifecycle;
mod loader;
mod module;
mod runtime;
mod worker;

pub use lifecycle::{CatalogLifecycle, CatalogPreview, CatalogStatus};
pub use loader::LoadedExtension;
pub use module::WasmExtensionModule;
pub use scorchkit_extension::*;

/// Exact internal argument used to enter the owned extension worker.
#[doc(hidden)]
pub const EXTENSION_WORKER_ARGUMENT: &str = "__scorchkit-extension-worker-v1";

/// Run the internal worker protocol on standard input/output.
///
/// This entry point is called only by the official binary after matching the exact hidden worker
/// argument. It performs no target or storage effect.
#[doc(hidden)]
pub async fn run_worker_stdio() -> crate::Result<()> {
    worker::run_stdio().await
}

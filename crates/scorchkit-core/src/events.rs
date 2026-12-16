//! In-process event bus for scan lifecycle events.
//!
//! Provides a `tokio::broadcast`-based pub/sub channel so orchestrators can
//! emit typed lifecycle events and multiple subscribers can react to them
//! independently. Events are owned (no lifetimes) and `Clone` so the broadcast
//! channel can fan them out. Publishing is fire-and-forget — publishers never
//! block on handlers, and handler errors are logged but do not affect the scan.
//!
//! # Example
//!
//! ```no_run
//! # async fn example() {
//! use scorchkit_core::engine::events::{EventBus, ScanEvent};
//!
//! let bus = EventBus::default();
//! let mut rx = bus.subscribe();
//!
//! bus.publish(ScanEvent::ScanStarted {
//!     scan_id: "abc".to_string(),
//!     target: "https://example.com".to_string(),
//! });
//!
//! if let Ok(event) = rx.recv().await {
//!     println!("received: {event:?}");
//! }
//! # }
//! ```
//!
//! # Custom events
//!
//! Modules can publish arbitrary typed events via `ScanEvent::Custom`:
//!
//! ```no_run
//! use scorchkit_core::engine::events::{EventBus, ScanEvent};
//! use serde_json::json;
//!
//! # let bus = EventBus::default();
//! bus.publish(ScanEvent::Custom {
//!     kind: "crawler.depth-reached".to_string(),
//!     data: json!({ "depth": 3, "url": "https://example.com/admin" }),
//! });
//! ```

use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use super::finding::Finding;
use super::run_pipeline::RunProcessorOutcome;

/// Default capacity for the broadcast channel.
///
/// Large enough that normal scans won't lag any reasonable subscriber, small
/// enough to bound memory at ~a few KB per subscriber in the worst case.
pub const DEFAULT_CAPACITY: usize = 256;

/// Scan lifecycle events emitted by orchestrators.
///
/// All variants carry owned data so the event can be cloned and delivered to
/// multiple subscribers through a `tokio::broadcast` channel.
///
/// `Serialize` is derived so built-in handlers (e.g.
/// the composition layer's `AuditLogHandler`) can emit events as JSON.
/// Variant and field names are part of the on-the-wire format — renaming
/// is a breaking change for any consumer parsing the serialized output.
#[derive(Debug, Clone, serde::Serialize)]
pub enum ScanEvent {
    /// A scan has begun. Emitted once per orchestrator run before any modules.
    ScanStarted {
        /// UUID of the scan.
        scan_id: String,
        /// Target URL or path as a string.
        target: String,
    },
    /// A module is about to execute.
    ModuleStarted {
        /// UUID of the scan this module belongs to.
        scan_id: String,
        /// Module ID (e.g. `headers`, `ssl`).
        module_id: String,
        /// Human-readable module name.
        module_name: String,
    },
    /// A module completed successfully.
    ModuleCompleted {
        /// UUID of the scan this module belongs to.
        scan_id: String,
        /// Module ID.
        module_id: String,
        /// Number of findings produced by this module.
        findings_count: usize,
        /// Module execution time in milliseconds.
        duration_ms: u64,
    },
    /// A module was skipped — typically because a required external tool is
    /// not installed.
    ModuleSkipped {
        /// UUID of the scan.
        scan_id: String,
        /// Module ID.
        module_id: String,
        /// Human-readable reason.
        reason: String,
    },
    /// A module returned an error. The scan continues with other modules.
    ModuleError {
        /// UUID of the scan.
        scan_id: String,
        /// Module ID.
        module_id: String,
        /// Stringified error.
        error: String,
    },
    /// A single finding was produced by a module.
    FindingProduced {
        /// UUID of the scan.
        scan_id: String,
        /// Module that produced the finding.
        module_id: String,
        /// The finding (boxed so this variant doesn't dominate the enum size).
        ///
        /// Deref through the `Box` transparently: `finding.title` works as
        /// usual in pattern matches and accessors.
        finding: Box<Finding>,
    },
    /// A typed lifecycle processor proposal was accepted, ignored, rejected, or degraded.
    PipelineProcessorOutcome {
        /// UUID of the scan.
        scan_id: String,
        /// Bounded provider-neutral processor outcome.
        #[serde(serialize_with = "serialize_pipeline_outcome")]
        outcome: Box<RunProcessorOutcome>,
    },
    /// The scan has completed. Emitted once at the very end.
    ScanCompleted {
        /// UUID of the scan.
        scan_id: String,
        /// Total finding count across all modules.
        total_findings: usize,
        /// Total scan duration in milliseconds.
        duration_ms: u64,
    },
    /// A module-emitted custom event.
    ///
    /// Use for domain-specific telemetry that doesn't fit a core lifecycle
    /// variant. Kinds follow a dotted-namespace convention
    /// (e.g. `"crawler.depth-reached"`, `"waf.detected"`); the convention is
    /// documented, not enforced.
    Custom {
        /// Namespaced event kind identifier.
        kind: String,
        /// Arbitrary typed payload. Use `serde_json::to_value(my_struct)`
        /// to encode typed data and `serde_json::from_value(data)` to decode.
        data: serde_json::Value,
    },
}

fn serialize_pipeline_outcome<S>(
    outcome: &RunProcessorOutcome,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let normalized = outcome.clone().normalized().map_err(serde::ser::Error::custom)?;
    serde::Serialize::serialize(&normalized, serializer)
}

/// Broadcast channel for scan events.
///
/// Cheaply cloneable — each clone shares the same underlying channel so
/// publishers and subscribers created from clones all talk to the same bus.
#[derive(Clone)]
pub struct EventBus {
    sender: broadcast::Sender<ScanEvent>,
    durable_sinks: Arc<RwLock<Vec<Arc<dyn DurableEventSink>>>>,
}

impl std::fmt::Debug for EventBus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EventBus")
            .field("subscribers", &self.subscriber_count())
            .field("durable_sinks", &self.durable_sink_count())
            .finish()
    }
}

impl EventBus {
    /// Create an event bus with a custom buffer capacity.
    ///
    /// The capacity bounds how many events a slow subscriber can fall behind
    /// by before events are dropped for that subscriber. Publishing is never
    /// blocked by slow subscribers.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (sender, _rx) = broadcast::channel(capacity);
        Self { sender, durable_sinks: Arc::new(RwLock::new(Vec::new())) }
    }

    /// Publish an event to all current subscribers.
    ///
    /// Fire-and-forget: if there are no subscribers, the event is silently
    /// dropped. This is a normal, non-error condition — observability events
    /// without observers are a no-op.
    pub fn publish(&self, event: ScanEvent) {
        // `send` returns an error only when there are zero receivers. That is
        // a normal no-op for observability-style events — log at debug and
        // continue.
        if let Err(e) = self.sender.send(event) {
            debug!("event bus: no subscribers — {e}");
        }
    }

    /// Attach one awaited persistence boundary for lifecycle publication.
    pub fn add_durable_sink(&self, sink: Arc<dyn DurableEventSink>) {
        self.durable_sinks.write().unwrap_or_else(std::sync::PoisonError::into_inner).push(sink);
    }

    /// Persist an event to every durable sink before broadcasting it.
    ///
    /// Sink failures are advisory and must already be sanitized by the sink.
    /// They are logged but never replace the scan result. Awaiting the sink
    /// prevents the durable channel from inheriting broadcast lag or loss.
    pub async fn publish_durable(&self, event: ScanEvent) {
        let sinks =
            self.durable_sinks.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        for sink in sinks {
            if sink.persist(&event).await.is_err() {
                warn!("durable event sink persistence failed");
            }
        }
        self.publish(event);
    }

    /// Create a new subscriber receiver.
    ///
    /// Each subscriber receives every event published after it subscribed.
    /// If a subscriber falls more than `capacity` events behind, the oldest
    /// events are dropped and the receiver sees a `Lagged` error on the next
    /// `recv`.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<ScanEvent> {
        self.sender.subscribe()
    }

    /// Returns the current number of active subscribers.
    ///
    /// Primarily useful for tests and diagnostics.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.sender.receiver_count()
    }

    /// Return the number of awaited persistence sinks.
    #[must_use]
    pub fn durable_sink_count(&self) -> usize {
        self.durable_sinks.read().unwrap_or_else(std::sync::PoisonError::into_inner).len()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}

/// Async trait for event subscribers.
///
/// Implementations receive scan events as they are published. Handler return
/// values are advisory — errors are logged at `warn` and do not propagate
/// back to the publisher.
#[async_trait]
pub trait EventHandler: Send + Sync {
    /// Handle a single scan event.
    ///
    /// # Errors
    ///
    /// Implementations may return `Err(message)` for diagnostic purposes;
    /// errors are logged but do not abort the scan or other handlers.
    async fn handle(&self, event: ScanEvent) -> Result<(), String>;
}

/// Awaited provider-neutral persistence boundary for lifecycle events.
#[async_trait]
pub trait DurableEventSink: Send + Sync {
    /// Persist one event before it enters best-effort broadcast telemetry.
    ///
    /// Returned diagnostics must not contain event evidence or credentials.
    async fn persist(&self, event: &ScanEvent) -> Result<(), String>;
}

/// Spawn a background task that drives `handler` with every event published
/// on `bus` until the bus is dropped.
///
/// The returned `JoinHandle` can be awaited if the caller wants to wait for
/// the handler loop to finish (which happens when all `EventBus` clones are
/// dropped and the channel closes). Typically callers fire-and-forget.
#[must_use]
pub fn subscribe_handler(bus: &EventBus, handler: Arc<dyn EventHandler>) -> JoinHandle<()> {
    let mut rx = bus.subscribe();
    tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(event) => {
                    if let Err(e) = handler.handle(event).await {
                        warn!("event handler error: {e}");
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    warn!("event handler lagged — dropped {n} events");
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    })
}

/// Spawn a background task like [`subscribe_handler`], but only drive the
/// handler for events where `predicate(&event)` returns `true`.
///
/// The predicate is evaluated on the subscriber's receive task — filtering
/// is free for the publisher and for other subscribers. Lagged and closed
/// semantics are identical to [`subscribe_handler`].
///
/// ```no_run
/// # use std::sync::Arc;
/// # use scorchkit_core::engine::events::{EventBus, EventHandler, ScanEvent, subscribe_filtered};
/// # use scorchkit_core::engine::severity::Severity;
/// # async fn example(bus: &EventBus, handler: Arc<dyn EventHandler>) {
/// // Only deliver High/Critical FindingProduced events:
/// let join = subscribe_filtered(bus, handler, |event| {
///     matches!(
///         event,
///         ScanEvent::FindingProduced { finding, .. }
///             if matches!(finding.severity, Severity::High | Severity::Critical)
///     )
/// });
/// # drop(join);
/// # }
/// ```
#[must_use]
pub fn subscribe_filtered<F>(
    bus: &EventBus,
    handler: Arc<dyn EventHandler>,
    predicate: F,
) -> JoinHandle<()>
where
    F: Fn(&ScanEvent) -> bool + Send + Sync + 'static,
{
    let mut rx = bus.subscribe();
    tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(event) => {
                    if !predicate(&event) {
                        continue;
                    }
                    if let Err(e) = handler.handle(event).await {
                        warn!("event handler error: {e}");
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    warn!("event handler lagged — dropped {n} events");
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    })
}

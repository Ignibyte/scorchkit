//! Policy-owned durable webhook enqueue and delivery service.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{HeaderValue, AUTHORIZATION};
use scorchkit_time::UtcTimestamp;
use serde::Serialize;
use url::Url;
use uuid::Uuid;

use crate::config::WebhookConfig;
use crate::engine::error::{Result, ScorchError};
use crate::engine::events::{DurableEventSink, ScanEvent};
use crate::engine::observation::redact_text;
use crate::engine::policy::{Capability, EffectClass, Engagement};
use crate::engine::policy_http::{build_service_client, RedirectMode};
use scorchkit_executor::webhook::{
    WebhookDelivery, WebhookDeliveryAuditEvent, WebhookDeliveryState, WebhookStore,
};

const DEFAULT_LEASE_SECONDS: u64 = 30;
const LEASE_GRACE_SECONDS: u64 = 5;
const DELIVERY_LIST_LIMIT: usize = 1_000;
const EVENT_SCHEMA: &str = "scorchkit.webhook-event/v1";

/// Bounded result of one recovery and due-delivery worker pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct WebhookWorkerSummary {
    /// Expired claims returned to queued or exhausted state.
    pub recovered: usize,
    /// Due records successfully claimed.
    pub claimed: usize,
    /// Attempts that reached a successful terminal state.
    pub succeeded: usize,
    /// Attempts requeued for a later retry.
    pub retried: usize,
    /// Attempts that reached exhausted terminal state.
    pub exhausted: usize,
    /// Due records skipped after a concurrent writer won the claim.
    pub conflicts: usize,
}

#[derive(Debug)]
struct AttemptFailure {
    message: String,
    status: Option<u16>,
}

/// Application service for redacted enqueueing and authorized delivery.
#[derive(Clone)]
pub struct WebhookService {
    destinations: Arc<BTreeMap<String, WebhookConfig>>,
    store: Arc<dyn WebhookStore>,
    owner_id: Uuid,
}

impl std::fmt::Debug for WebhookService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WebhookService")
            .field("destination_ids", &self.destinations.keys().collect::<Vec<_>>())
            .field("owner_id", &self.owner_id)
            .finish_non_exhaustive()
    }
}

impl WebhookService {
    /// Validate destinations and bind an arbitrary durable store.
    ///
    /// # Errors
    ///
    /// Returns a credential-safe configuration error before any store or network effect.
    pub fn new(destinations: &[WebhookConfig], store: Arc<dyn WebhookStore>) -> Result<Self> {
        let mut configured = BTreeMap::new();
        for destination in destinations {
            destination.validate().map_err(ScorchError::Config)?;
            let id = destination.destination_id();
            if configured.insert(id.clone(), destination.clone()).is_some() {
                return Err(ScorchError::Config(format!(
                    "duplicate webhook destination id '{id}'"
                )));
            }
        }
        Ok(Self { destinations: Arc::new(configured), store, owner_id: Uuid::new_v4() })
    }

    /// Whether the service has any configured destination.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        !self.destinations.is_empty()
    }

    /// Borrow the provider-neutral store.
    #[must_use]
    pub const fn store(&self) -> &Arc<dyn WebhookStore> {
        &self.store
    }

    /// Build a sink bound to the exact engagement that produced its events.
    #[must_use]
    pub fn sink(self: &Arc<Self>, engagement: Engagement) -> Arc<dyn DurableEventSink> {
        Arc::new(WebhookEventSink { service: Arc::clone(self), engagement })
    }

    /// Redact and enqueue one event for every matching destination.
    ///
    /// Redaction and size checks complete before the first call to the store.
    ///
    /// # Errors
    ///
    /// Returns a sanitized serialization, bound, capacity, or storage error.
    pub async fn enqueue_event(&self, event: &ScanEvent, engagement: &Engagement) -> Result<usize> {
        let kind = event_kind(event);
        let matching: Vec<_> =
            self.destinations.values().filter(|destination| destination.accepts(kind)).collect();
        if matching.is_empty() {
            return Ok(0);
        }

        let serialized = serde_json::to_string(event)?;
        let redacted = redact_text(&serialized);
        let event_value: serde_json::Value = serde_json::from_str(&redacted).map_err(|_| {
            ScorchError::Webhook("redacted webhook event was not valid JSON".to_string())
        })?;
        let payload = serde_json::json!({
            "schema": EVENT_SCHEMA,
            "event_kind": kind,
            "event": event_value,
        });
        let payload_size = serde_json::to_vec(&payload)?.len();
        for destination in &matching {
            if payload_size > destination.max_payload_bytes {
                return Err(ScorchError::Webhook(format!(
                    "destination '{}' rejected an event above its redacted payload bound",
                    destination.destination_id()
                )));
            }
        }

        let mut enqueued = 0usize;
        let mut failed = 0usize;
        for destination in matching {
            let delivery = WebhookDelivery::new(
                destination.destination_id(),
                kind.to_string(),
                payload.clone(),
                engagement.clone(),
                destination.max_attempts,
            );
            match self.store.create(&delivery, destination.max_pending).await {
                Ok(()) => enqueued = enqueued.saturating_add(1),
                Err(_) => failed = failed.saturating_add(1),
            }
        }
        if failed > 0 {
            return Err(ScorchError::Webhook(format!(
                "failed to persist {failed} of {} matching webhook deliveries",
                enqueued.saturating_add(failed)
            )));
        }
        Ok(enqueued)
    }

    /// Load one queue record.
    ///
    /// # Errors
    ///
    /// Returns a storage error or a typed not-found error.
    pub async fn get(&self, id: Uuid) -> Result<WebhookDelivery> {
        self.store
            .get(id)
            .await?
            .ok_or_else(|| ScorchError::Webhook(format!("delivery {id} was not found")))
    }

    /// List at most 1,000 queue records in deterministic creation order.
    ///
    /// # Errors
    ///
    /// Returns an error when the durable store cannot be read.
    pub async fn list(&self) -> Result<Vec<WebhookDelivery>> {
        self.store.list().await
    }

    /// Return immutable audit history for one queue record.
    ///
    /// # Errors
    ///
    /// Returns a storage error or a typed not-found error.
    pub async fn audit_events(&self, id: Uuid) -> Result<Vec<WebhookDeliveryAuditEvent>> {
        if self.store.get(id).await?.is_none() {
            return Err(ScorchError::Webhook(format!("delivery {id} was not found")));
        }
        self.store.audit_events(id).await
    }

    /// Recover expired claims, then process one bounded due batch.
    ///
    /// # Errors
    ///
    /// Returns an error for durable-store failure or lost worker ownership.
    pub async fn run_due(&self) -> Result<WebhookWorkerSummary> {
        let mut summary = WebhookWorkerSummary {
            recovered: self.recover_expired().await?,
            ..WebhookWorkerSummary::default()
        };
        let due = self.store.list_due(UtcTimestamp::now(), 100).await?;
        let mut destination_claims = BTreeMap::<String, usize>::new();
        for queued in due {
            let batch_size = self
                .destinations
                .get(&queued.destination_id)
                .map_or(1, |destination| destination.batch_size);
            let claimed_for_destination =
                destination_claims.get(&queued.destination_id).copied().unwrap_or_default();
            if claimed_for_destination >= batch_size {
                continue;
            }
            let destination_id = queued.destination_id.clone();
            let Some(claimed) = self.claim(queued).await? else {
                summary.conflicts = summary.conflicts.saturating_add(1);
                continue;
            };
            destination_claims.insert(destination_id, claimed_for_destination.saturating_add(1));
            summary.claimed = summary.claimed.saturating_add(1);
            match self.attempt(&claimed).await {
                Ok(status) => {
                    self.finish_success(claimed, status).await?;
                    summary.succeeded = summary.succeeded.saturating_add(1);
                }
                Err(failure) => {
                    let state = self.finish_failure(claimed, failure).await?;
                    if state == WebhookDeliveryState::Exhausted {
                        summary.exhausted = summary.exhausted.saturating_add(1);
                    } else {
                        summary.retried = summary.retried.saturating_add(1);
                    }
                }
            }
        }
        Ok(summary)
    }

    async fn recover_expired(&self) -> Result<usize> {
        let records = self.store.list_recoverable(UtcTimestamp::now(), DELIVERY_LIST_LIMIT).await?;
        let mut recovered = 0usize;
        for record in records {
            if self.recover_one(record).await? {
                recovered = recovered.saturating_add(1);
            }
        }
        Ok(recovered)
    }

    async fn recover_one(&self, mut delivery: WebhookDelivery) -> Result<bool> {
        let expected_revision = delivery.revision;
        let now = UtcTimestamp::now();
        let terminal = delivery.attempts >= delivery.max_attempts;
        scorchkit_executor::webhook_integration::transition_delivery(
            &mut delivery,
            if terminal { WebhookDeliveryState::Exhausted } else { WebhookDeliveryState::Queued },
            now,
        )?;
        delivery.owner_id = None;
        delivery.lease_expires_at = None;
        delivery.next_attempt_at = (!terminal).then_some(now);
        delivery.last_error = Some("delivery owner exited before attempt commit".to_string());
        delivery.last_status = None;
        delivery.updated_at = now;
        delivery.revision = next_revision(delivery.id, delivery.revision)?;
        self.store.compare_and_swap(expected_revision, &delivery).await
    }

    async fn claim(&self, mut delivery: WebhookDelivery) -> Result<Option<WebhookDelivery>> {
        let expected_revision = delivery.revision;
        let now = UtcTimestamp::now();
        scorchkit_executor::webhook_integration::transition_delivery(
            &mut delivery,
            WebhookDeliveryState::Delivering,
            now,
        )?;
        delivery.attempts = delivery.attempts.checked_add(1).ok_or_else(|| {
            ScorchError::Webhook(format!("delivery {} attempt overflow", delivery.id))
        })?;
        delivery.owner_id = Some(self.owner_id);
        let lease_seconds = self
            .destinations
            .get(&delivery.destination_id)
            .map_or(DEFAULT_LEASE_SECONDS, |destination| {
                destination.timeout_seconds.saturating_add(LEASE_GRACE_SECONDS)
            });
        delivery.lease_expires_at = Some(delivery_deadline(now, lease_seconds)?);
        delivery.next_attempt_at = None;
        delivery.updated_at = now;
        delivery.revision = next_revision(delivery.id, delivery.revision)?;
        if self.store.compare_and_swap(expected_revision, &delivery).await? {
            Ok(Some(delivery))
        } else {
            Ok(None)
        }
    }

    async fn attempt(
        &self,
        delivery: &WebhookDelivery,
    ) -> std::result::Result<u16, AttemptFailure> {
        let Some(destination) = self.destinations.get(&delivery.destination_id) else {
            return Err(AttemptFailure {
                message: "configured destination is unavailable".to_string(),
                status: None,
            });
        };
        if destination.validate().is_err() {
            return Err(AttemptFailure {
                message: "configured destination is invalid".to_string(),
                status: None,
            });
        }
        let endpoint = Url::parse(&destination.url).map_err(|_| AttemptFailure {
            message: "configured destination is invalid".to_string(),
            status: None,
        })?;
        let client = build_service_client(
            Arc::new(delivery.engagement.clone()),
            &endpoint,
            Capability::WebhookDelivery,
            EffectClass::ActiveSafe,
            "scorchkit-webhook/3",
            Duration::from_secs(destination.timeout_seconds),
            RedirectMode::Follow { max_redirects: destination.max_redirects },
        )
        .map_err(|_| AttemptFailure {
            message: "destination denied or client construction failed".to_string(),
            status: None,
        })?;

        let serialized_payload =
            serde_json::to_string(&delivery.payload).map_err(|_| AttemptFailure {
                message: "stored redacted payload is invalid".to_string(),
                status: None,
            })?;
        let redacted_payload = redact_text(&serialized_payload);
        let request_payload: serde_json::Value =
            serde_json::from_str(&redacted_payload).map_err(|_| AttemptFailure {
                message: "stored redacted payload is invalid".to_string(),
                status: None,
            })?;
        let payload_size = serde_json::to_vec(&request_payload)
            .map_err(|_| AttemptFailure {
                message: "stored redacted payload is invalid".to_string(),
                status: None,
            })?
            .len();
        if payload_size > destination.max_payload_bytes {
            return Err(AttemptFailure {
                message: "stored redacted payload exceeds the current destination bound"
                    .to_string(),
                status: None,
            });
        }

        let mut request = client
            .post(endpoint)
            .header("x-scorchkit-delivery-id", delivery.id.to_string())
            .header("x-scorchkit-delivery-attempt", delivery.attempts.to_string())
            .json(&request_payload);
        if let Some(environment) = &destination.authorization_env {
            let secret = std::env::var(environment).map_err(|_| AttemptFailure {
                message: "authorization environment variable is unavailable".to_string(),
                status: None,
            })?;
            if secret.is_empty() || secret.len() > 8_192 {
                return Err(AttemptFailure {
                    message: "authorization header value is invalid".to_string(),
                    status: None,
                });
            }
            let value = HeaderValue::from_str(&secret).map_err(|_| AttemptFailure {
                message: "authorization header value is invalid".to_string(),
                status: None,
            })?;
            request = request.header(AUTHORIZATION, value);
        }
        let response = request.send().await.map_err(|_| AttemptFailure {
            message: "destination transport failed".to_string(),
            status: None,
        })?;
        let status = response.status();
        drop(response);
        if status.is_success() {
            Ok(status.as_u16())
        } else {
            Err(AttemptFailure {
                message: format!("destination returned HTTP status {}", status.as_u16()),
                status: Some(status.as_u16()),
            })
        }
    }

    async fn finish_success(&self, mut delivery: WebhookDelivery, status: u16) -> Result<()> {
        let expected_revision = delivery.revision;
        let now = UtcTimestamp::now();
        scorchkit_executor::webhook_integration::transition_delivery(
            &mut delivery,
            WebhookDeliveryState::Succeeded,
            now,
        )?;
        delivery.owner_id = None;
        delivery.lease_expires_at = None;
        delivery.next_attempt_at = None;
        delivery.last_error = None;
        delivery.last_status = Some(status);
        delivery.updated_at = now;
        delivery.revision = next_revision(delivery.id, delivery.revision)?;
        if self.store.compare_and_swap(expected_revision, &delivery).await? {
            Ok(())
        } else {
            Err(ScorchError::Webhook(format!(
                "delivery {} success commit lost ownership",
                delivery.id
            )))
        }
    }

    async fn finish_failure(
        &self,
        mut delivery: WebhookDelivery,
        failure: AttemptFailure,
    ) -> Result<WebhookDeliveryState> {
        let expected_revision = delivery.revision;
        let now = UtcTimestamp::now();
        let exhausted = delivery.attempts >= delivery.max_attempts;
        let state =
            if exhausted { WebhookDeliveryState::Exhausted } else { WebhookDeliveryState::Queued };
        scorchkit_executor::webhook_integration::transition_delivery(&mut delivery, state, now)?;
        delivery.owner_id = None;
        delivery.lease_expires_at = None;
        delivery.next_attempt_at = if exhausted {
            None
        } else {
            Some(delivery_deadline(now, self.retry_delay_seconds(&delivery))?)
        };
        delivery.last_error = Some(redact_text(&failure.message).chars().take(512).collect());
        delivery.last_status = failure.status;
        delivery.updated_at = now;
        delivery.revision = next_revision(delivery.id, delivery.revision)?;
        if self.store.compare_and_swap(expected_revision, &delivery).await? {
            Ok(state)
        } else {
            Err(ScorchError::Webhook(format!(
                "delivery {} failure commit lost ownership",
                delivery.id
            )))
        }
    }

    fn retry_delay_seconds(&self, delivery: &WebhookDelivery) -> u64 {
        let (initial, maximum) = self
            .destinations
            .get(&delivery.destination_id)
            .map_or((5_u64, 300_u64), |destination| {
                (destination.backoff_seconds, destination.max_backoff_seconds)
            });
        let exponent = delivery.attempts.saturating_sub(1).min(20);
        let multiplier = 1_u64.checked_shl(exponent).unwrap_or(u64::MAX);
        initial.saturating_mul(multiplier).min(maximum)
    }
}

fn delivery_deadline(now: UtcTimestamp, seconds: u64) -> Result<UtcTimestamp> {
    i64::try_from(seconds)
        .ok()
        .and_then(|seconds| now.checked_add(time::Duration::seconds(seconds)))
        .ok_or_else(|| {
            ScorchError::Webhook("delivery deadline exceeds the supported date range".into())
        })
}

fn next_revision(id: Uuid, revision: u64) -> Result<u64> {
    revision
        .checked_add(1)
        .ok_or_else(|| ScorchError::Webhook(format!("delivery {id} revision overflow")))
}

const fn event_kind(event: &ScanEvent) -> &'static str {
    match event {
        ScanEvent::ScanStarted { .. } => "scan_started",
        ScanEvent::ModuleStarted { .. } => "module_started",
        ScanEvent::ModuleCompleted { .. } => "module_completed",
        ScanEvent::ModuleSkipped { .. } => "module_skipped",
        ScanEvent::ModuleError { .. } => "module_error",
        ScanEvent::FindingProduced { .. } => "finding_produced",
        ScanEvent::PipelineProcessorOutcome { .. } => "pipeline_processor_outcome",
        ScanEvent::ScanCompleted { .. } => "scan_completed",
        ScanEvent::Custom { .. } => "custom",
    }
}

struct WebhookEventSink {
    service: Arc<WebhookService>,
    engagement: Engagement,
}

#[async_trait]
impl DurableEventSink for WebhookEventSink {
    async fn persist(&self, event: &ScanEvent) -> std::result::Result<(), String> {
        self.service
            .enqueue_event(event, &self.engagement)
            .await
            .map(|_| ())
            .map_err(|_| "webhook enqueue failed; inspect durable queue diagnostics".to_string())
    }
}

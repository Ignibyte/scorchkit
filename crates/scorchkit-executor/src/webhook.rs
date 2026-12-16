//! Provider-neutral durable webhook delivery lifecycle.
//!
//! The queue owns redacted payloads, authorization snapshots, optimistic
//! revisions, recoverable leases, bounded attempts, and immutable audit state.
//! HTTP, `PostgreSQL`, CLI, and MCP remain composition adapters.

use std::collections::HashMap;

use async_trait::async_trait;
use scorchkit_time::UtcTimestamp;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use uuid::Uuid;

use scorchkit_core::error::{Result, ScorchError};
use scorchkit_policy::Engagement;

const DELIVERY_LIST_LIMIT: usize = 1_000;

/// Durable delivery lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookDeliveryState {
    /// Persisted and waiting for its due time.
    Queued,
    /// Claimed by a live worker under a bounded lease.
    Delivering,
    /// Destination returned a successful status.
    Succeeded,
    /// Every configured attempt was consumed.
    Exhausted,
}

impl WebhookDeliveryState {
    /// Stable database and wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Delivering => "delivering",
            Self::Succeeded => "succeeded",
            Self::Exhausted => "exhausted",
        }
    }

    /// Whether no later delivery attempt is legal.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Exhausted)
    }

    const fn allows(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Queued, Self::Delivering)
                | (Self::Delivering, Self::Queued | Self::Succeeded | Self::Exhausted)
        )
    }
}

/// One durable, already-redacted webhook delivery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookDelivery {
    /// Queue identity.
    pub id: Uuid,
    /// Stable runtime destination lookup key; never the configured URL.
    pub destination_id: String,
    /// Exact serialized event discriminator.
    pub event_kind: String,
    /// Redacted event object, bounded before construction.
    pub payload: serde_json::Value,
    /// Exact engagement snapshot that must authorize every attempt.
    pub engagement: Engagement,
    /// Current lifecycle state.
    pub state: WebhookDeliveryState,
    /// Optimistic-lock revision.
    pub revision: u64,
    /// Number of claims already started.
    pub attempts: u32,
    /// Hard attempt ceiling captured at enqueue time.
    pub max_attempts: u32,
    /// Worker that currently owns a delivering record.
    pub owner_id: Option<Uuid>,
    /// Crash-recovery deadline for current ownership.
    pub lease_expires_at: Option<UtcTimestamp>,
    /// Earliest time a queued record may be claimed.
    pub next_attempt_at: Option<UtcTimestamp>,
    /// Sanitized bounded diagnostic from the most recent failure.
    pub last_error: Option<String>,
    /// Last HTTP status, without response headers or body.
    pub last_status: Option<u16>,
    /// Creation time.
    pub created_at: UtcTimestamp,
    /// Last committed mutation time.
    pub updated_at: UtcTimestamp,
    /// Terminal commit time.
    pub finished_at: Option<UtcTimestamp>,
}

impl WebhookDelivery {
    /// Create one immediately due redacted record.
    #[must_use]
    pub fn new(
        destination_id: String,
        event_kind: String,
        payload: serde_json::Value,
        engagement: Engagement,
        max_attempts: u32,
    ) -> Self {
        let now = UtcTimestamp::now();
        Self {
            id: Uuid::new_v4(),
            destination_id,
            event_kind,
            payload,
            engagement,
            state: WebhookDeliveryState::Queued,
            revision: 0,
            attempts: 0,
            max_attempts,
            owner_id: None,
            lease_expires_at: None,
            next_attempt_at: Some(now),
            last_error: None,
            last_status: None,
            created_at: now,
            updated_at: now,
            finished_at: None,
        }
    }

    pub(crate) fn transition(
        &mut self,
        next: WebhookDeliveryState,
        now: UtcTimestamp,
    ) -> Result<()> {
        if !self.state.allows(next) {
            return Err(ScorchError::Webhook(format!(
                "illegal delivery transition {} -> {}",
                self.state.as_str(),
                next.as_str()
            )));
        }
        self.state = next;
        if next.is_terminal() {
            self.finished_at = Some(now);
        }
        Ok(())
    }

    pub(crate) fn validate_create(&self) -> Result<()> {
        if self.destination_id.is_empty()
            || self.destination_id.len() > 64
            || self.event_kind.is_empty()
            || self.event_kind.len() > 128
            || self.state != WebhookDeliveryState::Queued
            || self.revision != 0
            || self.attempts != 0
            || !(1..=20).contains(&self.max_attempts)
            || self.owner_id.is_some()
            || self.lease_expires_at.is_some()
            || self.next_attempt_at.is_none_or(|due| due < self.created_at)
            || self.last_error.is_some()
            || self.last_status.is_some()
            || self.finished_at.is_some()
        {
            return Err(ScorchError::Webhook(format!(
                "delivery {} is not a valid queued record",
                self.id
            )));
        }
        if !self.payload.is_object() {
            return Err(ScorchError::Webhook(format!(
                "delivery {} payload must be a JSON object",
                self.id
            )));
        }
        Ok(())
    }

    pub(crate) fn validate_replacement(
        &self,
        existing: &Self,
        expected_revision: u64,
    ) -> Result<()> {
        let immutable = self.id == existing.id
            && self.destination_id == existing.destination_id
            && self.event_kind == existing.event_kind
            && self.payload == existing.payload
            && self.engagement == existing.engagement
            && self.max_attempts == existing.max_attempts
            && self.created_at == existing.created_at;
        if !immutable
            || existing.revision != expected_revision
            || expected_revision.checked_add(1) != Some(self.revision)
            || !existing.state.allows(self.state)
            || self.updated_at < existing.updated_at
            || self.last_error.as_ref().is_some_and(|error| error.len() > 512)
        {
            return Err(ScorchError::Webhook(format!(
                "delivery {} replacement violates immutable or revision invariants",
                self.id
            )));
        }
        match (existing.state, self.state) {
            (WebhookDeliveryState::Queued, WebhookDeliveryState::Delivering) => {
                if self.attempts != existing.attempts.saturating_add(1)
                    || self.attempts > self.max_attempts
                    || self.owner_id.is_none()
                    || self.lease_expires_at.is_none_or(|deadline| deadline <= self.updated_at)
                    || self.next_attempt_at.is_some()
                    || self.finished_at.is_some()
                {
                    return Err(ScorchError::Webhook(format!(
                        "delivery {} has an invalid claim",
                        self.id
                    )));
                }
            }
            (WebhookDeliveryState::Delivering, WebhookDeliveryState::Queued) => {
                if self.attempts != existing.attempts
                    || self.attempts >= self.max_attempts
                    || self.owner_id.is_some()
                    || self.lease_expires_at.is_some()
                    || self.next_attempt_at.is_none_or(|due| due < self.updated_at)
                    || self.finished_at.is_some()
                    || self.last_error.is_none()
                {
                    return Err(ScorchError::Webhook(format!(
                        "delivery {} has an invalid retry",
                        self.id
                    )));
                }
            }
            (
                WebhookDeliveryState::Delivering,
                WebhookDeliveryState::Succeeded | WebhookDeliveryState::Exhausted,
            ) => {
                if self.attempts != existing.attempts
                    || self.owner_id.is_some()
                    || self.lease_expires_at.is_some()
                    || self.next_attempt_at.is_some()
                    || self.finished_at.is_none()
                {
                    return Err(ScorchError::Webhook(format!(
                        "delivery {} has an invalid terminal commit",
                        self.id
                    )));
                }
                if self.state == WebhookDeliveryState::Succeeded
                    && (self.last_error.is_some()
                        || !self.last_status.is_some_and(|status| (200..300).contains(&status)))
                {
                    return Err(ScorchError::Webhook(format!(
                        "delivery {} has an invalid success result",
                        self.id
                    )));
                }
                if self.state == WebhookDeliveryState::Exhausted
                    && (self.attempts < self.max_attempts || self.last_error.is_none())
                {
                    return Err(ScorchError::Webhook(format!(
                        "delivery {} exhausted before its attempt bound",
                        self.id
                    )));
                }
            }
            _ => {
                return Err(ScorchError::Webhook(format!(
                    "delivery {} has an invalid state replacement",
                    self.id
                )));
            }
        }
        Ok(())
    }
}

/// Compact immutable audit event paired with one delivery revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookDeliveryAuditEvent {
    /// Delivery whose mutation committed.
    pub delivery_id: Uuid,
    /// Exact committed revision.
    pub revision: u64,
    /// State at that revision.
    pub state: WebhookDeliveryState,
    /// Started attempt count at that revision.
    pub attempts: u32,
    /// Sanitized diagnostic present on retry or exhaustion revisions.
    #[serde(default)]
    pub last_error: Option<String>,
    /// Remote status metadata without headers or body.
    #[serde(default)]
    pub last_status: Option<u16>,
    /// Mutation timestamp.
    pub occurred_at: UtcTimestamp,
}

impl From<&WebhookDelivery> for WebhookDeliveryAuditEvent {
    fn from(delivery: &WebhookDelivery) -> Self {
        Self {
            delivery_id: delivery.id,
            revision: delivery.revision,
            state: delivery.state,
            attempts: delivery.attempts,
            last_error: delivery.last_error.clone(),
            last_status: delivery.last_status,
            occurred_at: delivery.updated_at,
        }
    }
}

/// Durable queue contract independent of its storage provider.
#[async_trait]
pub trait WebhookStore: Send + Sync {
    /// Persist an initial record and its audit event if capacity remains.
    async fn create(&self, delivery: &WebhookDelivery, max_pending: usize) -> Result<()>;
    /// Load one record.
    async fn get(&self, id: Uuid) -> Result<Option<WebhookDelivery>>;
    /// List a deterministic bounded projection.
    async fn list(&self) -> Result<Vec<WebhookDelivery>>;
    /// List queued work whose due time has arrived.
    async fn list_due(&self, now: UtcTimestamp, limit: usize) -> Result<Vec<WebhookDelivery>>;
    /// List delivering work whose ownership lease expired.
    async fn list_recoverable(
        &self,
        now: UtcTimestamp,
        limit: usize,
    ) -> Result<Vec<WebhookDelivery>>;
    /// Replace exactly one expected revision and append its audit event atomically.
    async fn compare_and_swap(
        &self,
        expected_revision: u64,
        delivery: &WebhookDelivery,
    ) -> Result<bool>;
    /// Read immutable audit history for one delivery.
    async fn audit_events(&self, id: Uuid) -> Result<Vec<WebhookDeliveryAuditEvent>>;
}

/// Deterministic in-memory store for contract and composition tests.
#[derive(Debug, Default)]
pub struct InMemoryWebhookStore {
    state: RwLock<InMemoryWebhookState>,
}

#[derive(Debug, Default)]
struct InMemoryWebhookState {
    deliveries: HashMap<Uuid, WebhookDelivery>,
    audits: HashMap<Uuid, Vec<WebhookDeliveryAuditEvent>>,
}

impl InMemoryWebhookStore {
    /// Create an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

fn sort_deliveries(deliveries: &mut [WebhookDelivery]) {
    deliveries.sort_by_key(|delivery| (delivery.created_at, delivery.id));
}

#[async_trait]
impl WebhookStore for InMemoryWebhookStore {
    async fn create(&self, delivery: &WebhookDelivery, max_pending: usize) -> Result<()> {
        delivery.validate_create()?;
        let mut state = self.state.write().await;
        if state.deliveries.contains_key(&delivery.id) {
            return Err(ScorchError::Webhook(format!("delivery {} already exists", delivery.id)));
        }
        let pending = state
            .deliveries
            .values()
            .filter(|existing| {
                existing.destination_id == delivery.destination_id && !existing.state.is_terminal()
            })
            .count();
        if pending >= max_pending {
            return Err(ScorchError::Webhook(format!(
                "destination '{}' pending queue reached its configured bound",
                delivery.destination_id
            )));
        }
        state.deliveries.insert(delivery.id, delivery.clone());
        state.audits.insert(delivery.id, vec![WebhookDeliveryAuditEvent::from(delivery)]);
        drop(state);
        Ok(())
    }

    async fn get(&self, id: Uuid) -> Result<Option<WebhookDelivery>> {
        Ok(self.state.read().await.deliveries.get(&id).cloned())
    }

    async fn list(&self) -> Result<Vec<WebhookDelivery>> {
        let mut deliveries: Vec<_> = self.state.read().await.deliveries.values().cloned().collect();
        sort_deliveries(&mut deliveries);
        deliveries.truncate(DELIVERY_LIST_LIMIT);
        Ok(deliveries)
    }

    async fn list_due(&self, now: UtcTimestamp, limit: usize) -> Result<Vec<WebhookDelivery>> {
        let mut deliveries: Vec<_> = self
            .state
            .read()
            .await
            .deliveries
            .values()
            .filter(|delivery| {
                delivery.state == WebhookDeliveryState::Queued
                    && delivery.next_attempt_at.is_some_and(|due| due <= now)
            })
            .cloned()
            .collect();
        deliveries
            .sort_by_key(|delivery| (delivery.next_attempt_at, delivery.created_at, delivery.id));
        deliveries.truncate(limit.min(DELIVERY_LIST_LIMIT));
        Ok(deliveries)
    }

    async fn list_recoverable(
        &self,
        now: UtcTimestamp,
        limit: usize,
    ) -> Result<Vec<WebhookDelivery>> {
        let mut deliveries: Vec<_> = self
            .state
            .read()
            .await
            .deliveries
            .values()
            .filter(|delivery| {
                delivery.state == WebhookDeliveryState::Delivering
                    && delivery.lease_expires_at.is_none_or(|deadline| deadline <= now)
            })
            .cloned()
            .collect();
        deliveries
            .sort_by_key(|delivery| (delivery.lease_expires_at, delivery.created_at, delivery.id));
        deliveries.truncate(limit.min(DELIVERY_LIST_LIMIT));
        Ok(deliveries)
    }

    async fn compare_and_swap(
        &self,
        expected_revision: u64,
        delivery: &WebhookDelivery,
    ) -> Result<bool> {
        let mut state = self.state.write().await;
        let Some(existing) = state.deliveries.get(&delivery.id) else {
            return Ok(false);
        };
        if existing.revision != expected_revision {
            return Ok(false);
        }
        delivery.validate_replacement(existing, expected_revision)?;
        state.deliveries.insert(delivery.id, delivery.clone());
        state
            .audits
            .entry(delivery.id)
            .or_default()
            .push(WebhookDeliveryAuditEvent::from(delivery));
        drop(state);
        Ok(true)
    }

    async fn audit_events(&self, id: Uuid) -> Result<Vec<WebhookDeliveryAuditEvent>> {
        Ok(self.state.read().await.audits.get(&id).cloned().unwrap_or_default())
    }
}

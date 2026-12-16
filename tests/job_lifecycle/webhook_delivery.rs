//! Follow a durable event through enqueue, worker claims, retries, and terminal audit.

use std::sync::Arc;
use std::time::Duration;

use httpmock::MockServer;
use scorchkit::config::WebhookConfig;
use scorchkit::engine::events::{EventBus, ScanEvent};
use scorchkit::webhooks::WebhookService;
use scorchkit::{Capability, EffectClass, Engagement, EngagementPolicy, ScopeRule};
use scorchkit_executor::webhook::{
    InMemoryWebhookStore, WebhookDelivery, WebhookDeliveryState as State, WebhookStore,
};
use serde_json::json;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn local() -> Engagement {
    Engagement::new(
        "notifications",
        EngagementPolicy::default()
            .allow_scope(ScopeRule::Exact("127.0.0.1".into()))
            .allow_capability(Capability::WebhookDelivery)
            .allow_effect(EffectClass::ActiveSafe),
    )
}

fn destination(server: &MockServer) -> TestResult<WebhookConfig> {
    Ok(serde_json::from_value(json!({
        "id":"review","url":server.url("/events"),"events":["custom"],"max_attempts":2,
        "timeout_seconds":3,"backoff_seconds":1,"max_backoff_seconds":1,"max_redirects":0,"batch_size":1,
    }))?)
}

fn event() -> ScanEvent {
    ScanEvent::Custom {
        kind: "review.saved".into(),
        data: json!({"status":"incomplete","password":"private-webhook-fixture"}),
    }
}

#[tokio::test]
async fn competing_workers_deliver_a_scrubbed_event_once_and_record_ownership() -> TestResult {
    let server = MockServer::start();
    let store = Arc::new(InMemoryWebhookStore::new());
    let config = destination(&server)?;
    let sender = Arc::new(WebhookService::new(std::slice::from_ref(&config), store.clone())?);
    let bus = EventBus::default();
    bus.add_durable_sink(sender.sink(local()));
    bus.publish_durable(ScanEvent::ScanCompleted {
        scan_id: "unselected".into(),
        total_findings: 0,
        duration_ms: 1,
    })
    .await;
    assert!(sender.list().await?.is_empty());
    bus.publish_durable(event()).await;
    let queued = sender.list().await?;
    assert_eq!(queued.len(), 1);
    let id = queued[0].id;
    let payload = queued[0].payload.to_string();
    assert!(payload.contains("[REDACTED]"), "{payload}");
    assert!(!payload.contains("private-webhook-fixture"));
    assert!(!serde_json::to_string(&queued)?.contains(&config.url));
    let receiver = server.mock(|when, then| {
        when.method("POST")
            .path("/events")
            .header("x-scorchkit-delivery-id", id.to_string())
            .header("x-scorchkit-delivery-attempt", "1")
            .json_body(queued[0].payload.clone());
        then.status(204);
    });
    let second = WebhookService::new(&[config], store)?;
    let (left, right) = tokio::join!(sender.run_due(), second.run_due());
    let (left, right) = (left?, right?);
    assert_eq!(left.succeeded + right.succeeded, 1);
    assert_eq!(left.claimed + right.claimed, 1);
    assert_eq!(sender.run_due().await?.claimed, 0);
    receiver.assert_calls(1);
    let saved = second.get(id).await?;
    assert_eq!(saved.state, State::Succeeded);
    assert_eq!(saved.last_status, Some(204));
    assert!(
        saved.finished_at.is_some() && saved.owner_id.is_none() && saved.lease_expires_at.is_none()
    );
    let audit = sender.audit_events(id).await?;
    assert_eq!(
        audit.iter().map(|item| (item.revision, item.state)).collect::<Vec<_>>(),
        [(0, State::Queued), (1, State::Delivering), (2, State::Succeeded)]
    );
    Ok(())
}

#[tokio::test]
async fn retry_preserves_delivery_id_and_does_not_reenqueue_a_terminal_failure() -> TestResult {
    let server = MockServer::start();
    let service =
        WebhookService::new(&[destination(&server)?], Arc::new(InMemoryWebhookStore::new()))?;
    service.enqueue_event(&event(), &local()).await?;
    let id = service.list().await?[0].id;
    let attempts = ["1", "2"].map(|attempt| {
        server.mock(|when, then| {
            when.method("POST")
                .path("/events")
                .header("x-scorchkit-delivery-id", id.to_string())
                .header("x-scorchkit-delivery-attempt", attempt);
            then.status(503).body("private-response-body");
        })
    });
    assert_eq!(service.run_due().await?.retried, 1);
    let deferred = service.get(id).await?;
    assert_eq!(deferred.state, State::Queued);
    assert_eq!(deferred.last_status, Some(503));
    let deadline = deferred.next_attempt_at.ok_or("retry deadline missing")?;
    assert_eq!(deadline.duration_since(deferred.updated_at).whole_seconds(), 1);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if service.run_due().await?.exhausted == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        TestResult::Ok(())
    })
    .await??;
    let terminal = service.get(id).await?;
    assert_eq!(terminal.state, State::Exhausted);
    assert!(terminal.next_attempt_at.is_none() && terminal.finished_at.is_some());
    assert_eq!(service.run_due().await?.claimed, 0);
    for endpoint in attempts {
        endpoint.assert_calls(1);
    }
    let history = service.audit_events(id).await?;
    assert_eq!(history.len(), 5);
    assert!(!serde_json::to_string(&history)?.contains("private-response-body"));
    Ok(())
}

#[tokio::test]
async fn persisted_denials_and_changed_destination_limits_prevent_delivery() -> TestResult {
    let server = MockServer::start();
    let endpoint = server.mock(|when, then| {
        when.any_request();
        then.status(200);
    });
    let mut config = destination(&server)?;
    config.max_attempts = 1;
    config.max_pending = 1;
    let store = Arc::new(InMemoryWebhookStore::new());
    let service = WebhookService::new(std::slice::from_ref(&config), store.clone())?;
    let no_grant = Engagement::new("denied", EngagementPolicy::default());
    service.enqueue_event(&event(), &no_grant).await?;
    assert!(service.enqueue_event(&event(), &local()).await.is_err());
    assert_eq!(service.run_due().await?.exhausted, 1);
    service.enqueue_event(&event(), &local()).await?;
    let mut smaller = config.clone();
    smaller.max_payload_bytes = 1;
    let narrowed = WebhookService::new(&[smaller], store.clone())?;
    assert!(narrowed.enqueue_event(&event(), &local()).await.is_err());
    assert_eq!(narrowed.run_due().await?.exhausted, 1);
    service.enqueue_event(&event(), &local()).await?;
    let removed = WebhookService::new(&[], store.clone())?;
    assert_eq!(removed.run_due().await?.exhausted, 1);
    assert_eq!(removed.list().await?.len(), 3);
    assert!(removed
        .list()
        .await?
        .iter()
        .all(|record| record.state == State::Exhausted && record.last_status.is_none()));
    assert!(WebhookService::new(&[config.clone(), config], store).is_err());
    endpoint.assert_calls(0);
    Ok(())
}

#[tokio::test]
async fn expired_worker_claims_recover_only_the_remaining_attempt_budget() -> TestResult {
    use scorchkit_executor::webhook_integration::transition_delivery;
    let server = MockServer::start();
    let endpoint = server.mock(|when, then| {
        when.path("/events").header("x-scorchkit-delivery-attempt", "2");
        then.status(202);
    });
    let store = Arc::new(InMemoryWebhookStore::new());
    let worker = WebhookService::new(&[destination(&server)?], store.clone())?;
    for max_attempts in [1, 2] {
        let mut record = WebhookDelivery::new(
            "review".into(),
            "custom".into(),
            json!({"event":"fixture"}),
            local(),
            max_attempts,
        );
        let start = "2020-01-01T00:00:00Z".parse()?;
        record.created_at = start;
        record.updated_at = start;
        record.next_attempt_at = Some(start);
        store.create(&record, 2).await?;
        transition_delivery(&mut record, State::Delivering, start)?;
        record.owner_id = Some(uuid::Uuid::new_v4());
        record.attempts = 1;
        record.revision = 1;
        record.next_attempt_at = None;
        record.lease_expires_at = Some("2020-01-01T00:01:00Z".parse()?);
        assert!(store.compare_and_swap(0, &record).await?);
        let result = worker.run_due().await?;
        assert_eq!(result.recovered, 1);
        let current = worker.get(record.id).await?;
        assert_eq!(current.attempts, max_attempts);
        assert_eq!(
            current.state,
            if max_attempts == 1 { State::Exhausted } else { State::Succeeded }
        );
        assert!(current.owner_id.is_none());
        assert!(!store.compare_and_swap(0, &record).await?);
    }
    endpoint.assert_calls(1);
    Ok(())
}

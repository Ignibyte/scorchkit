//! Integration tests for the project model storage layer.
//!
//! These tests require a running `PostgreSQL` instance and `DATABASE_URL`
//! environment variable. If `DATABASE_URL` is not set, tests skip
//! gracefully with a message (not a failure).

#![cfg(feature = "storage")]

use scorchkit::config::DatabaseConfig;
use scorchkit::engine::attack_path::{
    correlate_attack_paths, AttackPath, VerificationAttempt, VerificationConditions,
    VerificationCoverage, VerificationOutcome,
};
use scorchkit::engine::evidence::HttpEvidence;
use scorchkit::engine::finding::Finding;
use scorchkit::engine::observation::{
    CodeFlow, CodeFlowStep, CorrelationKey, ObservationLocation, ScannerProvenance, SourceRegion,
    ThreadFlow,
};
use scorchkit::engine::policy::{Capability, EffectClass, Engagement, EngagementPolicy};
use scorchkit::engine::scope::ScopeRule;
use scorchkit::engine::severity::Severity;
use scorchkit::runner::job::{DastJobRequest, JobStore, ScanJob};
use scorchkit::storage;
use scorchkit::storage::jobs::PostgresJobStore;
use scorchkit::storage::models::VulnStatus;
use scorchkit::storage::webhooks::PostgresWebhookStore;
use scorchkit_executor::webhook::{WebhookDelivery, WebhookDeliveryState, WebhookStore};

/// Helper to get a database pool or skip the test.
///
/// Uses the `let-else` early-return pattern: if `DATABASE_URL` is not
/// set, prints a message and returns `Ok(())` (counted as passed, not
/// skipped/ignored). This follows the established `ScorchKit` convention.
async fn get_pool_or_skip() -> Option<sqlx::PgPool> {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("DATABASE_URL not set — skipping integration test");
        return None;
    };
    let pool = storage::connect(&url)
        .await
        .unwrap_or_else(|error| panic!("failed to connect to test database: {error}"));
    storage::migrate::run_migrations(&pool)
        .await
        .unwrap_or_else(|error| panic!("test database migration failed: {error}"));
    Some(pool)
}

fn stored_job_request() -> DastJobRequest {
    let policy = EngagementPolicy::default()
        .allow_scope(ScopeRule::Exact("example.com".to_string()))
        .allow_capability(Capability::DastScan)
        .allow_effect(EffectClass::ActiveSafe);
    DastJobRequest::new(
        "https://example.com",
        "quick",
        Engagement::new("postgres-job-store", policy),
    )
}

#[tokio::test]
async fn postgres_job_store_matches_compare_and_swap_contract() {
    let Some(pool) = get_pool_or_skip().await else { return };
    let store = PostgresJobStore::new(pool.clone());
    let mut job = ScanJob::new(stored_job_request(), uuid::Uuid::new_v4());
    let created = "2016-12-31T18:59:60.123456789-05:00".parse().unwrap();
    job.created_at = created;
    job.updated_at = created;
    store.create(&job).await.expect("create scan job");

    let loaded = store.get(job.id).await.expect("load scan job").expect("stored job");
    assert_eq!(loaded.id, job.id);
    assert_eq!(
        serde_json::to_value(&loaded).unwrap()["created_at"],
        "2016-12-31T23:59:60.123456789Z"
    );
    assert_eq!(loaded.revision, 0);

    let mut updated = loaded.clone();
    updated.revision = 1;
    updated.state = scorchkit::runner::job::ScanJobState::Running;
    let started = "2017-01-01T00:00:00.100000001Z".parse().unwrap();
    let deadline = "2017-01-01T00:00:15.100001Z".parse().unwrap();
    updated.lease_expires_at = Some(deadline);
    updated.started_at = Some(started);
    updated.updated_at = started;
    updated.error = Some("conformance update".to_string());
    assert!(store.compare_and_swap(0, &updated).await.expect("current revision update"));
    assert!(!store.compare_and_swap(0, &loaded).await.expect("stale revision rejection"));
    assert!(store.list().await.expect("list scan jobs").iter().any(|item| item.id == job.id));
    for (cutoff, expired) in
        [("2017-01-01T00:00:15.100000Z".parse().unwrap(), false), (deadline, true)]
    {
        let jobs = store.list_recoverable(cutoff).await.expect("list recoverable jobs");
        assert_eq!(jobs.iter().any(|item| item.id == job.id), expired);
    }
    let mut illegal = updated.clone();
    illegal.revision = 2;
    illegal.request.target = "https://changed.example".to_string();
    illegal.updated_at = scorchkit_time::UtcTimestamp::now();
    assert!(
        store.compare_and_swap(1, &illegal).await.is_err(),
        "immutable requests must be enforced by the store"
    );
    let audit = store.audit_events(job.id).await.expect("list scan job audit events");
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[0].revision, 0);
    assert_eq!(audit[1].revision, 1);
    assert_eq!([audit[0].occurred_at, audit[1].occurred_at], [created, started]);

    let mut interrupted = updated.clone();
    interrupted.revision = 2;
    interrupted.state = scorchkit::runner::job::ScanJobState::Interrupted;
    interrupted.owner_id = None;
    interrupted.lease_expires_at = None;
    interrupted.updated_at = scorchkit_time::UtcTimestamp::now();
    interrupted.finished_at = Some(scorchkit_time::UtcTimestamp::now());
    assert!(store.compare_and_swap(1, &interrupted).await.expect("interrupt root job"));
    let successor = ScanJob::successor(&interrupted, uuid::Uuid::new_v4());
    store.create(&successor).await.expect("create unique successor");
    let continuation = store.list_page(Some(job.id), 1_000).await.expect("list job continuation");
    assert!(continuation.iter().any(|candidate| candidate.id == successor.id));
    assert!(store.list_page(Some(uuid::Uuid::new_v4()), 10).await.is_err());
    let competing_successor = ScanJob::successor(&interrupted, uuid::Uuid::new_v4());
    assert!(
        store.create(&competing_successor).await.is_err(),
        "a parent attempt must not fork concurrent successors"
    );
    let mut forged_successor = ScanJob::successor(&interrupted, uuid::Uuid::new_v4());
    forged_successor.attempt = 99;
    assert!(
        store.create(&forged_successor).await.is_err(),
        "successor lineage must be validated before insertion"
    );

    sqlx::query("DELETE FROM scan_jobs WHERE id = $1")
        .bind(successor.id)
        .execute(&pool)
        .await
        .expect("delete successor fixture");
    sqlx::query("DELETE FROM scan_jobs WHERE id = $1")
        .bind(job.id)
        .execute(&pool)
        .await
        .expect("delete scan job fixture");
}

#[tokio::test]
async fn postgres_webhook_reopens_v1_dates_and_honours_indexed_deadlines() {
    let Some(pool) = get_pool_or_skip().await else { return };
    let store = PostgresWebhookStore::new(pool.clone());
    let mut delivery = WebhookDelivery::new(
        format!("clock-{}", uuid::Uuid::new_v4()),
        "scan_completed".to_owned(),
        serde_json::json!({"event":"fixture"}),
        Engagement::new("clock", EngagementPolicy::default()),
        2,
    );
    let start = "2016-12-31T18:59:60.123456789-05:00".parse().unwrap();
    let due = "2017-01-01T00:00:01.600001Z".parse().unwrap();
    delivery.created_at = start;
    delivery.updated_at = start;
    delivery.next_attempt_at = Some(due);
    store.create(&delivery, 1).await.unwrap();
    let saved = store.get(delivery.id).await.unwrap().unwrap();
    assert_eq!(saved.created_at, start);
    assert_eq!(saved.next_attempt_at, Some(due));
    let created_json = serde_json::to_value(&saved).unwrap();
    assert_eq!(created_json["created_at"], "2016-12-31T23:59:60.123456789Z");
    for (cutoff, expected) in
        [("2017-01-01T00:00:01.600000Z", false), ("2017-01-01T00:00:01.600001Z", true)]
    {
        let due = store.list_due(cutoff.parse().unwrap(), 1000).await.unwrap();
        assert_eq!(due.iter().any(|item| item.id == delivery.id), expected);
    }
    scorchkit_executor::webhook_integration::transition_delivery(
        &mut delivery,
        WebhookDeliveryState::Delivering,
        due,
    )
    .unwrap();
    delivery.updated_at = due;
    delivery.revision = 1;
    delivery.attempts = 1;
    delivery.owner_id = Some(uuid::Uuid::new_v4());
    delivery.next_attempt_at = None;
    delivery.lease_expires_at = Some("2017-01-01T00:00:16.600001Z".parse().unwrap());
    assert!(store.compare_and_swap(0, &delivery).await.unwrap());
    for (cutoff, expected) in
        [("2017-01-01T00:00:16.600000Z", false), ("2017-01-01T00:00:16.600001Z", true)]
    {
        let records = store.list_recoverable(cutoff.parse().unwrap(), 1000).await.unwrap();
        assert_eq!(records.iter().any(|item| item.id == delivery.id), expected);
    }
    let audits = store.audit_events(delivery.id).await.unwrap();
    assert_eq!(audits.iter().map(|event| event.occurred_at).collect::<Vec<_>>(), [start, due]);
    sqlx::query("DELETE FROM webhook_deliveries WHERE id = $1")
        .bind(delivery.id)
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn postgres_webhook_store_enforces_capacity_cas_and_atomic_audits() {
    let Some(pool) = get_pool_or_skip().await else { return };
    sqlx::query("DELETE FROM webhook_deliveries WHERE destination_id LIKE 'fixture-%'")
        .execute(&pool)
        .await
        .expect("delete stale webhook fixtures");
    let store = PostgresWebhookStore::new(pool.clone());
    let engagement = Engagement::new("postgres-webhook-store", EngagementPolicy::default());
    let delivery = WebhookDelivery::new(
        format!("fixture-{}", uuid::Uuid::new_v4()),
        "scan_completed".to_string(),
        serde_json::json!({"schema":"scorchkit.webhook-event/v1","event":"redacted"}),
        engagement,
        2,
    );
    store.create(&delivery, 1).await.expect("create delivery");
    assert_eq!(store.get(delivery.id).await.expect("get delivery").unwrap().id, delivery.id);
    assert!(store.list().await.expect("list deliveries").iter().any(|item| item.id == delivery.id));
    assert!(store
        .list_due(scorchkit_time::UtcTimestamp::now(), 1_000)
        .await
        .expect("list due deliveries")
        .iter()
        .any(|item| item.id == delivery.id));
    let competing = WebhookDelivery::new(
        delivery.destination_id.clone(),
        delivery.event_kind.clone(),
        delivery.payload.clone(),
        delivery.engagement.clone(),
        2,
    );
    assert!(store.create(&competing, 1).await.is_err(), "capacity must be atomic");

    let mut claimed = delivery.clone();
    let now = scorchkit_time::UtcTimestamp::now();
    scorchkit_executor::webhook_integration::transition_delivery(
        &mut claimed,
        WebhookDeliveryState::Delivering,
        now,
    )
    .expect("legal claim transition");
    claimed.revision = 1;
    claimed.attempts = 1;
    claimed.owner_id = Some(uuid::Uuid::new_v4());
    claimed.lease_expires_at = Some(now.checked_add(time::Duration::seconds(15)).unwrap());
    claimed.next_attempt_at = None;
    claimed.updated_at = now;
    assert!(store.compare_and_swap(0, &claimed).await.expect("claim current revision"));
    assert!(!store.compare_and_swap(0, &claimed).await.expect("reject stale claim"));
    assert_eq!(
        sqlx::query_scalar::<_, i32>("SELECT attempts FROM webhook_deliveries WHERE id = $1")
            .bind(delivery.id)
            .fetch_one(&pool)
            .await
            .expect("read indexed attempts"),
        1
    );
    assert!(!store
        .list_due(now.checked_add(time::Duration::seconds(30)).unwrap(), 10)
        .await
        .expect("claimed delivery is not due")
        .iter()
        .any(|item| item.id == delivery.id));
    assert_eq!(store.audit_events(delivery.id).await.expect("delivery audits").len(), 2);
    assert!(store
        .list_recoverable(now.checked_add(time::Duration::seconds(30)).unwrap(), 10)
        .await
        .expect("recoverable deliveries")
        .iter()
        .any(|item| item.id == delivery.id));

    sqlx::query("DELETE FROM webhook_deliveries WHERE id = $1")
        .bind(delivery.id)
        .execute(&pool)
        .await
        .expect("delete webhook fixture");
}

/// Generate a unique project name to avoid collisions in parallel test runs.
fn unique_name(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::new_v4())
}

/// Verify `connect_from_config` resolves URL from config, falls back to env var.
#[tokio::test]
async fn test_connect_from_config() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("DATABASE_URL not set — skipping integration test");
        return;
    };

    // Config with explicit URL
    let config =
        DatabaseConfig { url: Some(url.clone()), max_connections: 2, migrate_on_startup: false };
    let pool = storage::connect_from_config(&config, None).await;
    assert!(pool.is_ok(), "connect_from_config with explicit URL should succeed");

    // Override via parameter takes precedence
    let config_no_url = DatabaseConfig { url: None, max_connections: 2, migrate_on_startup: false };
    let pool = storage::connect_from_config(&config_no_url, Some(&url)).await;
    assert!(pool.is_ok(), "connect_from_config with url_override should succeed");
}

#[tokio::test]
async fn archived_schedule_keeps_its_fractional_midnight_deadline(
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(pool) = get_pool_or_skip().await else { return Ok(()) };
    let project =
        storage::projects::create_project(&pool, &unique_name("calendar-replay"), "").await?;
    let id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO scan_schedules (project_id, target_url, cron_expression, enabled, last_run, next_run)
         VALUES ($1, 'https://example.invalid', '0 0 * * *', false,
                 '2026-12-31T23:59:59.900001Z', '2027-01-01T00:00:00.900001Z') RETURNING id",
    ).bind(project.id).fetch_one(&pool).await?;
    let saved = storage::schedules::get_schedule(&pool, id).await?;
    storage::projects::delete_project(&pool, project.id).await?;
    let saved = saved.expect("saved schedule");
    assert!(!saved.enabled);
    assert!(saved.engagement_snapshot.is_none());
    let base = saved.last_run.expect("stored last run").to_string().parse()?;
    let expected = saved.next_run.to_string().parse()?;
    assert_eq!(saved.next_run.to_string(), "2027-01-01T00:00:00.900001Z");
    assert_eq!(
        storage::schedules::compute_next_run_after(&saved.cron_expression, &base),
        Some(expected)
    );
    Ok(())
}

#[tokio::test]
async fn project_target_reads_match_across_postgres_protocols() {
    use scorchkit::storage::models::ProjectTarget;
    use sqlx::FromRow;

    let Some(pool) = get_pool_or_skip().await else { return };
    let mut transaction = pool.begin().await.expect("start isolated time zone fixture");
    sqlx::raw_sql("SET LOCAL TIME ZONE 'Asia/Kathmandu'")
        .execute(&mut *transaction)
        .await
        .expect("set a non-UTC session offset");
    let query = "SELECT gen_random_uuid() AS id, gen_random_uuid() AS project_id,
                        ''::text AS url, ''::text AS label,
                        created_at FROM (VALUES
                          (TIMESTAMPTZ '0001-01-01 00:00:00+00 BC'),
                          (TIMESTAMPTZ '2000-01-01 00:00:00+00'),
                          (TIMESTAMPTZ '10001-01-01 01:00:00.000001+01')
                        ) AS dates(created_at) ORDER BY created_at";
    let binary: Vec<ProjectTarget> =
        sqlx::query_as(query).fetch_all(&mut *transaction).await.expect("read prepared rows");
    let rows = sqlx::raw_sql(query).fetch_all(&mut *transaction).await.expect("read text rows");
    let expected =
        ["0000-01-01T00:00:00Z", "2000-01-01T00:00:00Z", "+10001-01-01T00:00:00.000001Z"];
    assert_eq!(binary.len(), expected.len());
    assert_eq!(rows.len(), expected.len());
    for ((row, prepared), expected) in rows.iter().zip(binary).zip(expected) {
        let text = ProjectTarget::from_row(row).expect("decode text timestamp");
        assert_eq!(prepared.created_at.to_string(), expected);
        assert_eq!(text.created_at, prepared.created_at);
    }

    let invalid = "SELECT gen_random_uuid() AS id, gen_random_uuid() AS project_id,
                          ''::text AS url, ''::text AS label, created_at FROM (VALUES
                          (TIMESTAMPTZ '262143-01-01 00:00:00+00'), (TIMESTAMPTZ 'infinity'),
                          (TIMESTAMPTZ '-infinity'), (NULL::timestamptz)) AS dates(created_at)";
    let binary = sqlx::query(invalid).fetch_all(&mut *transaction).await.expect("read binary rows");
    let text = sqlx::raw_sql(invalid).fetch_all(&mut *transaction).await.expect("read text rows");
    assert_eq!((binary.len(), text.len()), (4, 4));
    for row in binary.iter().chain(&text) {
        assert!(matches!(ProjectTarget::from_row(row), Err(sqlx::Error::ColumnDecode { .. })));
    }
    transaction.rollback().await.expect("reset session offset");
}

#[tokio::test]
async fn nullable_storage_time_distinguishes_missing_and_invalid_dates() {
    use scorchkit::storage::models::ScanSchedule;
    use sqlx::FromRow;

    let Some(pool) = get_pool_or_skip().await else { return };
    let query = "SELECT gen_random_uuid() AS id, gen_random_uuid() AS project_id,
                        ''::text AS target_url, ''::text AS profile, ''::text AS cron_expression,
                        NULL::jsonb AS engagement_snapshot, false AS enabled, last_run,
                        now() AS next_run, now() AS created_at FROM (VALUES
                          (1, NULL::timestamptz), (2, TIMESTAMPTZ '1999-12-31 23:59:59.999999+00'),
                          (3, TIMESTAMPTZ 'infinity'), (4, TIMESTAMPTZ '-infinity'),
                          (5, TIMESTAMPTZ '262143-01-01 00:00:00+00')
                        ) AS dates(seq, last_run) ORDER BY seq";
    let binary = sqlx::query(query).fetch_all(&pool).await.expect("fetch prepared rows");
    let text = sqlx::raw_sql(query).fetch_all(&pool).await.expect("fetch text rows");
    for rows in [&binary, &text] {
        assert_eq!(rows.len(), 5);
        assert_eq!(ScanSchedule::from_row(&rows[0]).expect("decode absent date").last_run, None);
        let present = ScanSchedule::from_row(&rows[1]).expect("decode historical date");
        assert_eq!(
            present.last_run.expect("present date").to_string(),
            "1999-12-31T23:59:59.999999Z"
        );
        for row in &rows[2..] {
            assert!(matches!(
                ScanSchedule::from_row(row),
                Err(sqlx::Error::ColumnDecode { index, .. }) if index.contains("last_run")
            ));
        }
    }
}

#[tokio::test]
async fn canonical_review_restores_after_postgres_jsonb_conversion() {
    use scorchkit::prelude::{
        compile_exploration_ledger, ExplorationCoverageRequirement, ExplorationGoal,
        ExplorationGoalState, ExplorationLedger, ExplorationLedgerInput, ExplorationNode,
        ExplorationRunState,
    };
    use scorchkit::ExplorationValidationError;

    let Some(pool) = get_pool_or_skip().await else { return };
    let review = compile_exploration_ledger(ExplorationLedgerInput {
        run_state: ExplorationRunState::Paused,
        nodes: vec![ExplorationNode::Goal(ExplorationGoal {
            id: "record-review".into(),
            statement: "Review the stored observation".into(),
            state: ExplorationGoalState::Open,
            proof: vec![],
        })],
        edges: vec![],
        coverage_requirements: vec![ExplorationCoverageRequirement {
            surface: "saved report".into(),
            risk_area: "record integrity".into(),
        }],
        coverage_entries: vec![],
    })
    .expect("compile paused review");
    let (saved, altered): (serde_json::Value, serde_json::Value) = sqlx::query_as(
        "SELECT doc, jsonb_set(doc, '{nodes,0,record,proof}', '[]'::jsonb)
         FROM (SELECT $1::jsonb AS doc) AS review",
    )
    .bind(serde_json::to_value(&review).expect("serialize review"))
    .fetch_one(&pool)
    .await
    .expect("read both JSONB documents");
    let restore = |value: &serde_json::Value| {
        ExplorationLedger::from_document(value, &review.schema, &review.identity)
    };
    assert_eq!(restore(&saved), Ok(review.clone()));
    assert_eq!(restore(&altered), Err(ExplorationValidationError::NonCanonical));

    let ambiguous = serde_json::to_string(&review).expect("serialize original bytes").replacen(
        r#""statement":"#,
        r#""statement":"Conflicting decision","statement":"#,
        1,
    );
    assert_eq!(
        ExplorationLedger::from_json_bytes(ambiguous.as_bytes(), &review.schema, &review.identity),
        Err(ExplorationValidationError::NonCanonical)
    );
    let collapsed: serde_json::Value = sqlx::query_scalar("SELECT $1::text::jsonb")
        .bind(ambiguous)
        .fetch_one(&pool)
        .await
        .expect("convert ambiguous raw text inside PostgreSQL");
    assert_eq!(collapsed, saved);
}

/// Full project CRUD lifecycle: create → get by name → update → list → delete.
#[tokio::test]
async fn test_project_crud_lifecycle() {
    let Some(pool) = get_pool_or_skip().await else { return };
    let name = unique_name("test-proj");

    // Create
    let project = storage::projects::create_project(&pool, &name, "test description").await;
    assert!(project.is_ok(), "create_project should succeed");
    let project = project.unwrap();
    assert_eq!(project.name, name);

    sqlx::query(
        "UPDATE projects SET created_at = TIMESTAMPTZ '1970-01-01 00:59:59.999999+01',
                             updated_at = TIMESTAMPTZ '2000-01-01 00:00:00+00'
         WHERE id = $1",
    )
    .bind(project.id)
    .execute(&pool)
    .await
    .expect("set historical project timestamps");

    // Get by name
    let found = storage::projects::get_project_by_name(&pool, &name).await;
    assert!(found.is_ok());
    let found = found.unwrap();
    assert!(found.is_some(), "get_project_by_name should find the project");
    let found = found.unwrap();
    assert_eq!(found.id, project.id);
    let record = serde_json::to_value(found).expect("serialize project");
    assert_eq!(record["created_at"], "1969-12-31T23:59:59.999999Z");
    assert_eq!(record["updated_at"], "2000-01-01T00:00:00Z");

    // Update
    let updated = storage::projects::update_project(&pool, project.id, &name, "updated desc").await;
    assert!(updated.is_ok());
    let updated = updated.unwrap();
    assert!(updated.is_some());
    assert_eq!(updated.unwrap().description, "updated desc");

    // List
    let all = storage::projects::list_projects(&pool).await;
    assert!(all.is_ok());
    assert!(all.unwrap().iter().any(|p| p.id == project.id));

    // Delete
    let deleted = storage::projects::delete_project(&pool, project.id).await;
    assert!(deleted.is_ok());
    assert!(deleted.unwrap());

    // Verify gone
    let gone = storage::projects::get_project(&pool, project.id).await;
    assert!(gone.is_ok());
    assert!(gone.unwrap().is_none());
}

/// Target CRUD lifecycle: add → list → remove.
#[tokio::test]
async fn test_target_crud_lifecycle() {
    let Some(pool) = get_pool_or_skip().await else { return };
    let name = unique_name("test-target");

    let project = storage::projects::create_project(&pool, &name, "").await.unwrap();

    // Add target
    let target =
        storage::projects::add_target(&pool, project.id, "https://example.com", "main").await;
    assert!(target.is_ok());
    let target = target.unwrap();
    assert_eq!(target.url, "https://example.com");
    assert_eq!(target.label, "main");

    // List targets
    let targets = storage::projects::list_targets(&pool, project.id).await;
    assert!(targets.is_ok());
    assert_eq!(targets.unwrap().len(), 1);

    // Remove target
    let removed = storage::projects::remove_target(&pool, project.id, target.id).await;
    assert!(removed.is_ok());
    assert!(removed.unwrap());

    // Verify gone
    let targets = storage::projects::list_targets(&pool, project.id).await;
    assert!(targets.is_ok());
    assert!(targets.unwrap().is_empty());

    // Cleanup
    storage::projects::delete_project(&pool, project.id).await.unwrap();
}

/// Page through tied and microsecond-adjacent timestamps outside the four-digit year range.
#[tokio::test]
async fn target_cursor_preserves_extended_years_and_microsecond_order() {
    let Some(pool) = get_pool_or_skip().await else { return };
    let project = storage::projects::create_project(&pool, &unique_name("cursor-time"), "")
        .await
        .expect("create cursor fixture");
    let mut ids = Vec::new();
    for path in ["a", "b", "c"] {
        let target = storage::projects::add_target(
            &pool,
            project.id,
            &format!("https://example.test/{path}"),
            path,
        )
        .await
        .expect("add target");
        ids.push(target.id);
    }
    ids.sort_unstable();
    // Put the smallest UUID last by one microsecond. The other two tie on time.
    sqlx::query(
        "UPDATE project_targets
         SET created_at = CASE WHEN id = $2 THEN TIMESTAMPTZ '10001-01-01 00:00:00.123457+00'
                               ELSE TIMESTAMPTZ '10001-01-01 00:00:00.123456+00' END
         WHERE project_id = $1",
    )
    .bind(project.id)
    .bind(ids[0])
    .execute(&pool)
    .await
    .expect("set extended-year timestamps");
    let mut cursor = None;
    for expected in [ids[1], ids[2], ids[0]] {
        let page = storage::projects::list_targets_page(&pool, project.id, cursor, 1)
            .await
            .expect("read one target");
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].id, expected);
        let timestamp = if expected == ids[0] {
            "+10001-01-01T00:00:00.123457Z"
        } else {
            "+10001-01-01T00:00:00.123456Z"
        };
        assert_eq!(page[0].created_at.to_string(), timestamp);
        cursor = Some(expected);
    }
    assert!(storage::projects::list_targets_page(&pool, project.id, cursor, 1)
        .await
        .expect("read past the last target")
        .is_empty());
    storage::projects::delete_project(&pool, project.id).await.expect("remove cursor fixture");
}

/// Save a scan record and findings, then query them back.
#[tokio::test]
async fn test_scan_persist_and_query() {
    let Some(pool) = get_pool_or_skip().await else { return };
    let name = unique_name("test-scan");

    let project = storage::projects::create_project(&pool, &name, "").await.unwrap();
    let now = scorchkit_time::UtcTimestamp::now();

    let scan = storage::scans::save_scan(
        &pool,
        project.id,
        "https://example.com",
        "standard",
        now,
        None,
        &["headers".to_string(), "ssl".to_string()],
        &[],
        &serde_json::json!({"total_findings": 1}),
    )
    .await;
    assert!(scan.is_ok());
    let scan = scan.unwrap();

    let findings = vec![Finding::new(
        "xss",
        Severity::High,
        "Reflected XSS",
        "XSS in search param",
        "https://example.com/search?q=test",
    )
    .with_evidence("<script>alert(1)</script>")
    .with_remediation("Encode output")];

    let new_count = storage::findings::save_findings(&pool, project.id, scan.id, &findings).await;
    assert!(new_count.is_ok());
    assert_eq!(new_count.unwrap(), 1);

    // Query by scan
    let scan_findings = storage::findings::find_by_scan(&pool, scan.id).await;
    assert!(scan_findings.is_ok());
    assert_eq!(scan_findings.unwrap().len(), 1);

    sqlx::query("UPDATE scan_records SET completed_at = TIMESTAMPTZ '262143-01-01 00:00:00+00' WHERE id = $1")
        .bind(scan.id)
        .execute(&pool)
        .await
        .expect("store an out-of-range completion time");
    let later = Finding::new("fixture", Severity::Low, "Another observation", "review", "local");
    let failed = storage::findings::save_findings(&pool, project.id, scan.id, &[later]).await;
    assert!(matches!(failed, Err(scorchkit::engine::error::ScorchError::Database(_))));
    assert_eq!(storage::findings::find_by_scan(&pool, scan.id).await.unwrap().len(), 1);

    // Cleanup
    storage::projects::delete_project(&pool, project.id).await.unwrap();
}

#[tokio::test]
async fn isolated_extension_provenance_round_trips_through_postgres() {
    let Some(pool) = get_pool_or_skip().await else { return };
    let project =
        storage::projects::create_project(&pool, &unique_name("test-extension-provenance"), "")
            .await
            .expect("create extension persistence project");
    let now = scorchkit_time::UtcTimestamp::now();
    let scan = storage::scans::save_scan(
        &pool,
        project.id,
        "https://example.com/extension",
        "standard",
        now,
        Some(now),
        &["fixture.extension".to_string()],
        &[],
        &serde_json::json!({"total_findings": 1}),
    )
    .await
    .expect("save extension scan");
    let digest = "a".repeat(64);
    let finding = Finding::new(
        "fixture.extension",
        Severity::Medium,
        "Extension persistence fixture",
        "Engine-normalized extension proposal",
        "https://example.com/extension",
    )
    .with_confidence(0.75)
    .with_provenance(
        ScannerProvenance::new("fixture.extension", now)
            .with_version("1.2.3")
            .with_rule("extension-module", Some(digest.clone()))
            .with_config("extension-invocation:fixture-1;parser:validated"),
    );

    let created = storage::findings::save_findings(&pool, project.id, scan.id, &[finding])
        .await
        .expect("save extension finding");
    assert_eq!(created, 1);
    let stored =
        storage::findings::find_by_scan(&pool, scan.id).await.expect("read extension finding");
    assert_eq!(stored.len(), 1);
    let restored: Finding =
        serde_json::from_value(stored[0].raw_finding.clone()).expect("decode stored finding");
    assert_eq!(restored.module_id, "fixture.extension");
    assert_eq!(restored.appsec.provenance.scanner_version.as_deref(), Some("1.2.3"));
    assert_eq!(restored.appsec.provenance.rule_digest.as_deref(), Some(digest.as_str()));
    assert_eq!(
        restored.appsec.provenance.config_identity.as_deref(),
        Some("extension-invocation:fixture-1;parser:validated")
    );

    storage::projects::delete_project(&pool, project.id)
        .await
        .expect("delete extension persistence project");
}

#[tokio::test]
async fn test_scan_execution_evidence_round_trips() {
    let Some(pool) = get_pool_or_skip().await else {
        return;
    };
    let project = storage::projects::create_project(&pool, &unique_name("test-scan-evidence"), "")
        .await
        .expect("create project");
    // Keep both sides of the Unix epoch and PostgreSQL's full microsecond precision.
    let started = "1969-12-31T23:59:59.123456Z".parse().expect("start timestamp");
    let finished = "1970-01-01T01:00:00.654321+01:00".parse().expect("finish timestamp");
    let evidence = serde_json::json!({
        "schema": "scorchkit.scan-execution-evidence.v1",
        "execution_status": "incomplete",
        "module_outcomes": [],
        "supply_chain": {
            "coverage_status": "incomplete",
            "gaps": [{"kind": "missing_provider_snapshot"}]
        }
    });

    let scan = storage::scans::save_scan_with_evidence(
        &pool,
        project.id,
        "file:///owned/source",
        "standard",
        started,
        Some(finished),
        &[],
        &[],
        &serde_json::json!({"total_findings": 0}),
        &evidence,
    )
    .await
    .expect("save scan evidence");
    assert_eq!(scan.execution_evidence, evidence);

    let restored =
        storage::scans::get_scan(&pool, scan.id).await.expect("read scan").expect("stored scan");
    assert_eq!(restored.execution_evidence, evidence);
    assert_eq!(restored.started_at.to_string(), "1969-12-31T23:59:59.123456Z");
    assert_eq!(
        restored.completed_at.expect("completion time").to_string(),
        "1970-01-01T00:00:00.654321Z"
    );
    // Compare to database-native literals independently of the Rust timestamp codec.
    let matches: bool = sqlx::query_scalar(
        "SELECT started_at = TIMESTAMPTZ '1969-12-31 23:59:59.123456+00'
            AND completed_at = TIMESTAMPTZ '1970-01-01 00:00:00.654321+00'
         FROM scan_records WHERE id = $1",
    )
    .bind(scan.id)
    .fetch_one(&pool)
    .await
    .expect("read database timestamps");
    assert!(matches);

    let scoped = storage::scans::get_project_scan(&pool, project.id, scan.id)
        .await
        .expect("read own scan")
        .expect("stored project scan");
    assert_eq!(scoped.id, scan.id);
    let other = storage::projects::create_project(&pool, &unique_name("other-scan-owner"), "")
        .await
        .expect("create second project");
    assert!(storage::scans::get_project_scan(&pool, other.id, scan.id)
        .await
        .expect("check scan ownership")
        .is_none());
    storage::projects::delete_project(&pool, other.id).await.expect("delete second project");
    storage::projects::delete_project(&pool, project.id).await.expect("delete project");
}

fn reproduced_storage_path(observed_at: scorchkit::UtcTimestamp) -> AttackPath {
    let source = Finding::new(
        "semgrep",
        Severity::High,
        "SQL input reaches query",
        "typed source proof",
        "src/users.rs:18",
    )
    .with_location(ObservationLocation::Source {
        path: "src/users.rs".to_string(),
        region: Some(SourceRegion::new(18)),
    })
    .with_cwe(89)
    .with_correlation_key(CorrelationKey::new("route", "/users"))
    .with_provenance(
        ScannerProvenance::new("semgrep", observed_at).with_target_revision("revision-1"),
    )
    .with_code_flows(vec![CodeFlow {
        message: None,
        thread_flows: vec![ThreadFlow {
            message: None,
            steps: vec![
                CodeFlowStep::new(ObservationLocation::Source {
                    path: "src/users.rs".to_string(),
                    region: Some(SourceRegion::new(8)),
                }),
                CodeFlowStep::new(ObservationLocation::Source {
                    path: "src/users.rs".to_string(),
                    region: Some(SourceRegion::new(18)),
                }),
            ],
        }],
    }]);
    let runtime = Finding::new(
        "nuclei",
        Severity::Critical,
        "Runtime SQL behavior",
        "typed runtime proof",
        "https://example.test/users?id=7",
    )
    .with_location(ObservationLocation::Runtime {
        uri: "https://example.test/users?id=7".to_string(),
        route: Some("/users".to_string()),
        parameter: None,
    })
    .with_cwe(89)
    .with_provenance(
        ScannerProvenance::new("nuclei", observed_at).with_target_revision("revision-1"),
    )
    .with_http_evidence(HttpEvidence::new("GET", "https://example.test/users?id=7", 500));
    let mut paths = correlate_attack_paths(&[source, runtime]).paths;
    assert_eq!(paths.len(), 1);
    paths.remove(0)
}

#[tokio::test]
async fn saved_history_reopens_in_recorded_order_across_a_leap_second(
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(pool) = get_pool_or_skip().await else { return Ok(()) };
    let project = storage::projects::create_project(&pool, &unique_name("path-order"), "").await?;
    let mut path = reproduced_storage_path("2016-12-31T23:59:60.900000001Z".parse()?);
    let verification = VerificationAttempt::new(
        &path.identity.value,
        &path.focused_verification.identity,
        VerificationCoverage::CompleteComparable,
        VerificationOutcome::NotReproduced,
        VerificationConditions {
            deployment_identity: Some("revision-1".into()),
            config_identities: Vec::new(),
        },
        vec!["negative-proof".into()],
        "2017-01-01T00:00:00.100000001Z".parse()?,
    );
    assert_eq!(path.apply_verification(verification), Ok(true));
    storage::attack_paths::save_attack_paths(&pool, project.id, std::slice::from_ref(&path))
        .await?;
    let indexed: Vec<String> = sqlx::query_scalar(
        "SELECT t.transition_identity FROM attack_path_transitions t JOIN attack_paths p
         ON p.id = t.attack_path_id WHERE p.project_id = $1 ORDER BY t.observed_at",
    )
    .bind(project.id)
    .fetch_all(&pool)
    .await?;
    assert_eq!(
        indexed,
        [path.transitions[1].identity.clone(), path.transitions[0].identity.clone()]
    );
    let reopened = storage::attack_paths::list_attack_paths(&pool, project.id).await;
    storage::projects::delete_project(&pool, project.id).await?;
    assert_eq!(reopened?, [path]);
    Ok(())
}

#[tokio::test]
async fn saved_history_requires_exact_child_records_on_read_and_replay(
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(pool) = get_pool_or_skip().await else { return Ok(()) };
    let path = reproduced_storage_path("2016-12-31T23:59:60.9Z".parse()?);
    for mutation in [
        "DELETE FROM attack_path_transitions WHERE attack_path_id = $1",
        "UPDATE attack_path_transitions SET transition_identity = 'different' WHERE attack_path_id = $1",
        "UPDATE attack_path_transitions SET transition_schema = 'different' WHERE attack_path_id = $1",
        "UPDATE attack_path_transitions SET raw_transition = '{}' WHERE attack_path_id = $1",
        "UPDATE attack_path_transitions SET observed_at = observed_at + interval '1 microsecond' WHERE attack_path_id = $1",
    ] {
        let project = storage::projects::create_project(&pool, &unique_name("history-child"), "").await?;
        let paths = std::slice::from_ref(&path);
        storage::attack_paths::save_attack_paths(&pool, project.id, paths).await?;
        let id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM attack_paths WHERE project_id = $1")
            .bind(project.id).fetch_one(&pool).await?;
        assert_eq!(sqlx::query(mutation).bind(id).execute(&pool).await?.rows_affected(), 1);
        let read = storage::attack_paths::list_attack_paths(&pool, project.id).await;
        let write = storage::attack_paths::save_attack_paths(&pool, project.id, paths).await;
        storage::projects::delete_project(&pool, project.id).await?;
        assert!(read.is_err(), "{mutation}");
        assert!(write.is_err(), "{mutation}");
    }
    Ok(())
}

#[tokio::test]
async fn replay_cannot_reorder_two_decisions_at_the_same_instant(
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(pool) = get_pool_or_skip().await else { return Ok(()) };
    let project =
        storage::projects::create_project(&pool, &unique_name("history-prefix"), "").await?;
    let observed = "2017-01-01T00:00:00Z".parse()?;
    let mut path = reproduced_storage_path(observed);
    for label in ["first review", "second review"] {
        let attempt = VerificationAttempt::new(
            &path.identity.value,
            &path.focused_verification.identity,
            VerificationCoverage::Incomplete,
            VerificationOutcome::NotReproduced,
            VerificationConditions { deployment_identity: None, config_identities: Vec::new() },
            vec![label.into()],
            observed,
        );
        assert_eq!(path.apply_verification(attempt), Ok(true));
    }
    storage::attack_paths::save_attack_paths(&pool, project.id, std::slice::from_ref(&path))
        .await?;
    let mut reordered = path.clone();
    reordered.transitions.swap(1, 2);
    assert_eq!(reordered.validate(), Ok(()));
    let write = storage::attack_paths::save_attack_paths(&pool, project.id, &[reordered]).await;
    let read = storage::attack_paths::list_attack_paths(&pool, project.id).await?;
    storage::projects::delete_project(&pool, project.id).await?;
    assert!(write.is_err());
    assert_eq!(read, [path]);
    Ok(())
}

#[tokio::test]
async fn attack_paths_round_trip_and_append_transition_history() {
    let Some(pool) = get_pool_or_skip().await else {
        return;
    };
    let project = storage::projects::create_project(&pool, &unique_name("test-attack-path"), "")
        .await
        .expect("create attack-path project");
    let observed_at = "1999-12-30T23:59:59.999999789Z".parse().expect("historical observation");
    let mut path = reproduced_storage_path(observed_at);
    let stale = path.clone();
    assert_eq!(
        storage::attack_paths::save_attack_paths(&pool, project.id, &[path.clone()])
            .await
            .expect("insert attack path"),
        1
    );

    sqlx::query("UPDATE attack_paths SET path_schema = 'wrong-schema' WHERE project_id = $1")
        .bind(project.id)
        .execute(&pool)
        .await
        .expect("tamper stored path schema");
    assert!(
        storage::attack_paths::save_attack_paths(&pool, project.id, &[path.clone()]).await.is_err(),
        "a stored path schema mismatch must fail closed"
    );
    sqlx::query("UPDATE attack_paths SET path_schema = $1 WHERE project_id = $2")
        .bind(&path.schema)
        .bind(project.id)
        .execute(&pool)
        .await
        .expect("restore stored path schema");

    sqlx::query("UPDATE attack_paths SET identity_schema = 'wrong-schema' WHERE project_id = $1")
        .bind(project.id)
        .execute(&pool)
        .await
        .expect("tamper stored identity schema");
    assert!(
        storage::attack_paths::save_attack_paths(&pool, project.id, &[path.clone()]).await.is_err(),
        "a stored identity schema mismatch must fail closed"
    );
    sqlx::query("UPDATE attack_paths SET identity_schema = $1 WHERE project_id = $2")
        .bind(&path.identity.schema)
        .bind(project.id)
        .execute(&pool)
        .await
        .expect("restore stored identity schema");

    let attempt = VerificationAttempt::new(
        path.identity.value.clone(),
        path.focused_verification.identity.clone(),
        VerificationCoverage::CompleteComparable,
        VerificationOutcome::NotReproduced,
        VerificationConditions {
            deployment_identity: Some("revision-1".to_string()),
            config_identities: Vec::new(),
        },
        vec!["negative-proof-1".to_string()],
        "1999-12-31T00:00:00.999999789Z".parse().expect("verification time"),
    );
    assert!(path.apply_verification(attempt).expect("apply complete negative"));
    assert_eq!(
        [&path.transitions[0].identity[..], &path.transitions[1].identity[..]],
        [
            "1b17f76e9db258abc8d386784ba8a5d96ad104268f50dcef7c99cb5dd4a884fa",
            "4ed3611a7071cff94185e4a76410b0203866bce542058d4bcc8968395d2b478a"
        ]
    );
    assert_eq!(
        storage::attack_paths::save_attack_paths(&pool, project.id, &[path.clone()])
            .await
            .expect("append verification transition"),
        0
    );

    let restored = storage::attack_paths::list_attack_paths(&pool, project.id)
        .await
        .expect("list attack paths");
    assert_eq!(restored, vec![path]);
    assert!(
        storage::attack_paths::save_attack_paths(&pool, project.id, &[stale]).await.is_err(),
        "a stale snapshot must not erase stored transition history"
    );
    sqlx::query(
        "UPDATE attack_path_transitions SET observed_at = observed_at + interval '1 microsecond'
         WHERE attack_path_id IN (SELECT id FROM attack_paths WHERE project_id = $1)",
    )
    .bind(project.id)
    .execute(&pool)
    .await
    .expect("alter indexed observation times");
    assert!(storage::attack_paths::list_attack_paths(&pool, project.id).await.is_err());

    storage::projects::delete_project(&pool, project.id).await.expect("delete attack-path project");
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM attack_paths WHERE project_id = $1")
            .bind(project.id)
            .fetch_one(&pool)
            .await
            .expect("verify attack-path cascade");
    assert_eq!(remaining, 0);
}

/// Verify that saving the same finding twice increments `seen_count` via dedup.
#[tokio::test]
async fn test_finding_dedup_increments() {
    let Some(pool) = get_pool_or_skip().await else { return };
    let name = unique_name("test-dedup");

    let project = storage::projects::create_project(&pool, &name, "").await.unwrap();
    let now = scorchkit_time::UtcTimestamp::now();

    let scan1 = storage::scans::save_scan(
        &pool,
        project.id,
        "https://example.com",
        "standard",
        now,
        Some(now),
        &["xss".to_string()],
        &[],
        &serde_json::json!({}),
    )
    .await
    .unwrap();

    let scan2 = storage::scans::save_scan(
        &pool,
        project.id,
        "https://example.com",
        "standard",
        now,
        Some(now),
        &["xss".to_string()],
        &[],
        &serde_json::json!({}),
    )
    .await
    .unwrap();

    let finding = vec![Finding::new(
        "xss",
        Severity::High,
        "Reflected XSS",
        "desc",
        "https://example.com/search",
    )];

    // First save — should be new
    let count1 =
        storage::findings::save_findings(&pool, project.id, scan1.id, &finding).await.unwrap();
    assert_eq!(count1, 1, "first save should create 1 new finding");

    // Second save — same fingerprint, should update
    let count2 =
        storage::findings::save_findings(&pool, project.id, scan2.id, &finding).await.unwrap();
    assert_eq!(count2, 0, "second save should create 0 new (dedup)");

    // Verify seen_count incremented
    let all = storage::findings::list_findings(&pool, project.id).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].seen_count, 2, "seen_count should be 2 after dedup");

    // Cleanup
    storage::projects::delete_project(&pool, project.id).await.unwrap();
}

/// Verify finding status lifecycle transitions.
#[tokio::test]
async fn test_finding_status_lifecycle() {
    let Some(pool) = get_pool_or_skip().await else { return };
    let name = unique_name("test-status");

    let project = storage::projects::create_project(&pool, &name, "").await.unwrap();
    let now = scorchkit_time::UtcTimestamp::now();

    let scan = storage::scans::save_scan(
        &pool,
        project.id,
        "https://example.com",
        "standard",
        now,
        Some(now),
        &[],
        &[],
        &serde_json::json!({}),
    )
    .await
    .unwrap();

    let finding =
        vec![Finding::new("ssl", Severity::Medium, "Weak cipher", "desc", "https://example.com")];
    storage::findings::save_findings(&pool, project.id, scan.id, &finding).await.unwrap();

    let all = storage::findings::list_findings(&pool, project.id).await.unwrap();
    assert_eq!(all.len(), 1);
    let finding_id = all[0].id;
    assert_eq!(all[0].status, "new");

    // Transition through lifecycle
    for (status, expected_str) in [
        (VulnStatus::Acknowledged, "acknowledged"),
        // The canonical `fixed` state has one compatibility projection; both legacy
        // remediated and verified inputs therefore read back as verified.
        (VulnStatus::Remediated, "verified"),
        (VulnStatus::Verified, "verified"),
    ] {
        let ok = storage::findings::update_finding_status(&pool, finding_id, status, None)
            .await
            .unwrap();
        assert!(ok);
        let updated = storage::findings::get_finding(&pool, finding_id).await.unwrap().unwrap();
        assert_eq!(updated.status, expected_str);
    }

    // Cleanup
    storage::projects::delete_project(&pool, project.id).await.unwrap();
}

/// Verify `list_findings` returns all findings for a project (unfiltered).
#[tokio::test]
async fn test_list_findings_unfiltered() {
    let Some(pool) = get_pool_or_skip().await else { return };
    let name = unique_name("test-listall");

    let project = storage::projects::create_project(&pool, &name, "").await.unwrap();
    let now = scorchkit_time::UtcTimestamp::now();

    let scan = storage::scans::save_scan(
        &pool,
        project.id,
        "https://example.com",
        "standard",
        now,
        Some(now),
        &[],
        &[],
        &serde_json::json!({}),
    )
    .await
    .unwrap();

    let findings_data = vec![
        Finding::new("xss", Severity::High, "XSS", "desc", "https://example.com/a"),
        Finding::new("ssl", Severity::Low, "Weak TLS", "desc", "https://example.com/b"),
        Finding::new("csrf", Severity::Medium, "CSRF", "desc", "https://example.com/c"),
    ];
    let new_count =
        storage::findings::save_findings(&pool, project.id, scan.id, &findings_data).await.unwrap();
    assert_eq!(new_count, 3);

    let all = storage::findings::list_findings(&pool, project.id).await.unwrap();
    assert_eq!(all.len(), 3, "list_findings should return all 3 findings");

    // Cleanup
    storage::projects::delete_project(&pool, project.id).await.unwrap();
}

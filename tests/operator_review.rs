//! Operator-facing review scenarios, each with its own disposable `PostgreSQL` database.
#![cfg(feature = "storage")]

use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::time::Duration;

use futures_util::FutureExt;
use scorchkit::{Capability, EffectClass, Engagement, EngagementPolicy, ScopeRule};
use uuid::Uuid;

#[cfg(feature = "control-api")]
#[path = "operator_review/http.rs"]
mod http;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn engagement() -> Engagement {
    let policy = EngagementPolicy::default()
        .allow_scope(ScopeRule::Exact("127.0.0.1".into()))
        .allow_capability(Capability::LocalState)
        .allow_effect(EffectClass::ActiveSafe);
    Engagement::new("Evidence review", policy)
}

/// Give each client an empty migrated database and clean it up on failure or panic.
async fn with_database<F: Future<Output = TestResult>>(
    scenario: impl FnOnce(String) -> F,
) -> TestResult {
    let Ok(base) = std::env::var("DATABASE_URL") else {
        eprintln!("DATABASE_URL unset, PostgreSQL operator scenario requires the database lane");
        return Ok(());
    };
    let mut url = url::Url::parse(&base)?;
    if !matches!(url.scheme(), "postgres" | "postgresql") {
        return Err("PostgreSQL test URL required".into());
    }
    url.set_path("/postgres");
    let admin = scorchkit::storage::connect(url.as_str()).await?;
    // SQL identifiers are generated exclusively from a UUID, never from configuration.
    let database = format!("scorchkit_review_{}", Uuid::new_v4().simple());
    let create = format!("CREATE DATABASE \"{database}\"");
    sqlx::query(sqlx::AssertSqlSafe(create)).execute(&admin).await?;
    url.set_path(&format!("/{database}"));
    let result = AssertUnwindSafe(async {
        let pool = scorchkit::storage::connect(url.as_str()).await?;
        scorchkit::storage::migrate::run_migrations(&pool).await?;
        pool.close().await;
        tokio::time::timeout(Duration::from_mins(1), scenario(url.to_string())).await?
    })
    .catch_unwind()
    .await;
    let cleanup = format!("DROP DATABASE \"{database}\" WITH (FORCE)");
    sqlx::query(sqlx::AssertSqlSafe(cleanup)).execute(&admin).await?;
    admin.close().await;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[path = "operator_review/cli.rs"]
mod cli;

const LOCAL_TARGET: &str = "http://127.0.0.1/";

async fn seed_evidence(pool: &sqlx::PgPool, project_id: Uuid) -> TestResult<(Uuid, Uuid)> {
    use scorchkit::storage::{findings, intelligence, scans};
    use scorchkit::{Finding, ScanResult, Severity, Target, UtcTimestamp};
    let finding = Finding::new(
        "settings",
        Severity::High,
        "Check configuration",
        "Review defaults",
        LOCAL_TARGET,
    )
    .with_evidence("Observed mode: preview")
    .with_remediation("Confirm deployment settings")
    .with_owasp("A05:2021")
    .with_cwe(16);
    let result = ScanResult::new(
        Uuid::new_v4().to_string(),
        Target::parse(LOCAL_TARGET)?,
        UtcTimestamp::now(),
        vec![finding],
        vec!["settings".into()],
        vec![],
    );
    let scan = scans::save_scan(
        pool,
        project_id,
        LOCAL_TARGET,
        "quick",
        result.started_at,
        Some(result.completed_at),
        &result.modules_run,
        &["optional".into()],
        &serde_json::to_value(&result.summary)?,
    )
    .await?;
    assert_eq!(findings::save_findings(pool, project_id, scan.id, &result.findings).await?, 1);
    intelligence::update_intelligence(pool, project_id, &result).await?;
    let saved = findings::find_by_scan(pool, scan.id).await?;
    assert_eq!(saved.len(), 1);
    Ok((scan.id, saved[0].id))
}

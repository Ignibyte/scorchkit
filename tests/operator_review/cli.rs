//! Start a fresh process on each operator action, reusing only the config and database.

use scorchkit::config::AppConfig;
use scorchkit::storage::{projects, schedules};
use tokio::process::Command;

use super::{engagement, seed_evidence, with_database, TestResult, LOCAL_TARGET};

pub struct Operator {
    home: tempfile::TempDir,
    database: String,
}

impl Operator {
    fn new(database: String) -> TestResult<Self> {
        Self::bound(database, engagement())
    }

    pub fn bound(database: String, policy: scorchkit::Engagement) -> TestResult<Self> {
        Self::configured(database, &AppConfig { engagement: Some(policy), ..AppConfig::default() })
    }

    fn configured(database: String, config: &AppConfig) -> TestResult<Self> {
        let home = tempfile::tempdir()?;
        std::fs::write(home.path().join("scorchkit.toml"), toml::to_string(config)?)?;
        Ok(Self { home, database })
    }

    async fn invoke(&self, args: &[&str], success: bool) -> TestResult<String> {
        let output = Command::new(env!("CARGO_BIN_EXE_scorchkit"))
            .kill_on_drop(true)
            .current_dir(self.home.path())
            .args(["--config", "scorchkit.toml"])
            .args(args)
            .env("DATABASE_URL", &self.database)
            .env("HOME", self.home.path())
            .env("XDG_CONFIG_HOME", self.home.path())
            .env("NO_COLOR", "1")
            .env("NO_PROXY", "127.0.0.1")
            .output()
            .await?;
        let stdout = String::from_utf8(output.stdout)?;
        let stderr = String::from_utf8(output.stderr)?;
        assert_eq!(output.status.success(), success, "{args:?}: {stdout} {stderr}");
        Ok(if success { stdout } else { stderr })
    }

    pub async fn check(&self, args: &[&str], expected: &[&str]) -> TestResult {
        let text = self.invoke(args, true).await?;
        for marker in expected {
            assert!(text.contains(marker), "{args:?}: missing {marker} in {text}");
        }
        Ok(())
    }
}

#[tokio::test]
async fn command_line_registration_and_deletion_require_scope_and_confirmation() -> TestResult {
    with_database(|database| async move {
        let pool = scorchkit::storage::connect(&database).await?;
        let cli = Operator::new(database)?;
        cli.check(&["project", "list"], &["No projects found"]).await?;
        cli.check(
            &["project", "create", "demo", "--description", "Release review"],
            &["Project created", "Release review"],
        )
        .await?;
        let project = projects::get_project_by_name(&pool, "demo").await?.ok_or("project")?;
        let id = project.id.to_string();
        cli.check(&["project", "list"], &["demo", "Release review"]).await?;
        cli.check(&["project", "target", "list", "demo"], &["No targets"]).await?;
        cli.invoke(&["project", "target", "add", "demo", "http://127.0.0.2/"], false).await?;
        assert!(projects::list_targets(&pool, project.id).await?.is_empty());
        cli.check(
            &["project", "target", "add", &id, LOCAL_TARGET, "--label", "local"],
            &["Target added", LOCAL_TARGET],
        )
        .await?;
        let targets = projects::list_targets(&pool, project.id).await?;
        assert_eq!(targets.len(), 1);
        let target_id = targets[0].id.to_string();
        cli.check(&["project", "target", "list", "demo"], &[LOCAL_TARGET, "local"]).await?;
        cli.check(
            &["project", "show", "demo"],
            &["Targets: 1", "Scans: 0", "Findings: 0", LOCAL_TARGET],
        )
        .await?;
        cli.check(&["project", "scans", "demo"], &["No scans found"]).await?;
        cli.check(&["project", "intelligence", "demo"], &["No module data"]).await?;
        cli.check(&["project", "delete", "demo"], &["--force"]).await?;
        assert!(projects::get_project(&pool, project.id).await?.is_some());
        cli.check(&["project", "target", "remove", "demo", &target_id], &["Target removed"])
            .await?;
        cli.check(&["project", "delete", &id, "--force"], &["deleted"]).await?;
        assert!(projects::get_project(&pool, project.id).await?.is_none());
        pool.close().await;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn command_line_review_links_posture_scan_and_finding_history() -> TestResult {
    with_database(|database| async move {
        let pool = scorchkit::storage::connect(&database).await?;
        let cli = Operator::new(database)?;
        let project = projects::create_project(&pool, "demo", "Review").await?;
        projects::add_target(&pool, project.id, LOCAL_TARGET, "local").await?;
        let (scan_id, finding_id) = seed_evidence(&pool, project.id).await?;
        let id = finding_id.to_string();
        cli.check(
            &["project", "status", "demo"],
            &["By Severity", "By Status", "Top Unresolved", "Check configuration"],
        )
        .await?;
        cli.check(&["project", "show", "demo"], &["Scans: 1", "Findings: 1"]).await?;
        cli.check(&["project", "intelligence", "demo"], &["Total scans: 1", "settings"]).await?;
        cli.check(&["project", "scans", "demo"], &["quick", &scan_id.to_string()]).await?;
        cli.check(
            &["project", "scan-show", &scan_id.to_string()],
            &[LOCAL_TARGET, "Total findings: 1", "High: 1", "settings", "optional"],
        )
        .await?;
        cli.check(
            &["finding", "list", "demo", "--severity", "high"],
            &[&id, "Check configuration", "seen 1x"],
        )
        .await?;
        cli.check(&["finding", "list", "demo", "--severity", "low"], &["No findings"]).await?;
        cli.check(&["finding", "list", "demo", "--status", "new"], &[&id]).await?;
        cli.check(
            &["finding", "show", &id],
            &[
                "Observed mode: preview",
                "Confirm deployment settings",
                "A05:2021",
                "CWE-16",
                "Triage: needs_context",
                "Transitions: 1",
            ],
        )
        .await?;
        for args in [
            &["finding", "status", &id, "invalid"][..],
            &["finding", "list", "demo", "--status", "invalid"],
            &["finding", "show", "malformed"],
        ] {
            cli.invoke(args, false).await?;
        }
        cli.check(
            &["finding", "status", &id, "acknowledged", "--note", "Reviewed by operator"],
            &["acknowledged", "Reviewed by operator"],
        )
        .await?;
        cli.check(&["finding", "list", "demo", "--status", "new"], &["No findings"]).await?;
        cli.check(
            &["finding", "show", &id],
            &[
                "Reviewed by operator",
                "Triage: validated",
                "Transitions: 2",
                "Observed mode: preview",
            ],
        )
        .await?;
        pool.close().await;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn local_state_permission_can_manage_a_saved_schedule_but_cannot_create_one() -> TestResult {
    with_database(|database| async move {
        let pool = scorchkit::storage::connect(&database).await?;
        let cli = Operator::new(database)?;
        let project = projects::create_project(&pool, "demo", "Review").await?;
        let cron = "0 0 8 * * *";
        let create = ["schedule", "create", "demo", LOCAL_TARGET, cron, "--profile", "quick"];
        let unregistered = cli.invoke(&create, false).await?;
        assert!(unregistered.contains("not registered"), "{unregistered}");
        projects::add_target(&pool, project.id, LOCAL_TARGET, "local").await?;
        cli.invoke(&create, false).await?;
        assert!(schedules::list_schedules(&pool, project.id).await?.is_empty());
        let schedule = schedules::create_schedule(
            &pool,
            project.id,
            LOCAL_TARGET,
            "quick",
            cron,
            &engagement(),
        )
        .await?;
        let id = schedule.id.to_string();
        cli.check(&["schedule", "list", "demo"], &[LOCAL_TARGET, cron]).await?;
        cli.check(&["schedule", "show", &id], &["Schedule Details", &id, "quick", cron]).await?;
        for (action, enabled) in [("disable", false), ("enable", true)] {
            cli.check(&["schedule", action, &id], &[&format!("Schedule {action}d")]).await?;
            assert_eq!(
                schedules::get_schedule(&pool, schedule.id).await?.ok_or("schedule")?.enabled,
                enabled
            );
        }
        cli.check(&["schedule", "delete", &id], &["Schedule deleted"]).await?;
        assert!(schedules::get_schedule(&pool, schedule.id).await?.is_none());
        pool.close().await;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn fresh_cli_workers_reopen_durable_delivery_and_preserve_one_audit_trail() -> TestResult {
    use std::sync::Arc;

    use scorchkit::engine::events::ScanEvent;
    use scorchkit::storage::webhooks::PostgresWebhookStore;
    use scorchkit::webhooks::WebhookService;
    use scorchkit::Capability;
    use serde_json::{json, Value};

    with_database(|database| async move {
        let server = httpmock::MockServer::start_async().await;
        let mut policy = engagement();
        policy.policy.capabilities.insert(Capability::WebhookDelivery);
        let config = AppConfig {
            engagement: Some(policy.clone()),
            webhooks: vec![serde_json::from_value(json!({
                "id":"review","url":server.url("/review"),"events":["custom"],
                "max_attempts":2,"timeout_seconds":4,"backoff_seconds":1,
                "max_backoff_seconds":1,"max_redirects":0,"batch_size":1
            }))?],
            ..AppConfig::default()
        };
        let pool = scorchkit::storage::connect(&database).await?;
        let service = WebhookService::new(
            &config.webhooks,
            Arc::new(PostgresWebhookStore::new(pool.clone())),
        )?;
        let event = ScanEvent::Custom {
            kind: "review.saved".into(),
            data: json!({"password":"fixture-private-value","result":"saved"}),
        };
        assert_eq!(service.enqueue_event(&event, &policy).await?, 1);
        let deliveries = service.list().await?;
        let [delivery] = deliveries.as_slice() else {
            return Err("expected one queued event".into());
        };
        let id = delivery.id.to_string();
        let endpoint = server.mock(|when, then| {
            when.method("POST")
                .path("/review")
                .header("x-scorchkit-delivery-id", &id)
                .header("x-scorchkit-delivery-attempt", "1")
                .json_body(delivery.payload.clone());
            then.status(204);
        });
        pool.close().await;
        let cli = Operator::configured(database, &config)?;
        let before = cli.invoke(&["webhook", "list"], true).await?;
        assert_eq!(serde_json::from_str::<Value>(&before)?[0]["state"], "queued");
        let args = ["webhook", "run-due"];
        let (a, b) = tokio::try_join!(cli.invoke(&args, true), cli.invoke(&args, true))?;
        let first: Value = serde_json::from_str(&a)?;
        let second: Value = serde_json::from_str(&b)?;
        for metric in ["claimed", "succeeded"] {
            assert_eq!(
                first[metric].as_u64().ok_or("first worker count")?
                    + second[metric].as_u64().ok_or("second worker count")?,
                1
            );
        }
        endpoint.assert_calls(1);
        let status = cli.invoke(&["webhook", "status", &id], true).await?;
        let saved: Value = serde_json::from_str(&status)?;
        assert_eq!(saved["state"], "succeeded");
        assert_eq!(saved["last_status"], 204);
        assert_eq!(saved["payload"], delivery.payload);
        let history = cli.invoke(&["webhook", "audit", &id], true).await?;
        let rows: Vec<Value> = serde_json::from_str(&history)?;
        assert_eq!(rows.len(), 3);
        for (revision, (row, state)) in
            rows.iter().zip(["queued", "delivering", "succeeded"]).enumerate()
        {
            assert_eq!(row["revision"], revision);
            assert_eq!(row["state"], state);
            assert_eq!(row["delivery_id"], id);
        }
        for output in [before, status, history] {
            assert!(!output.contains("fixture-private-value"));
            assert!(!output.contains(&server.url("/review")));
        }
        Ok(())
    })
    .await
}

//! Observe stored jobs through the live control service, including SSE and cursor replay.
//! No job is submitted for execution.

use std::collections::BTreeSet;

use scorchkit::runner::job::{DastJobRequest, JobStore, ScanJob, ScanJobState};
use scorchkit::storage::jobs::PostgresJobStore;
use scorchkit::{Engagement, Finding, Severity, UtcTimestamp};
use scorchkit_control::ControlEventV1;
use uuid::Uuid;

use super::super::{cli::Operator, LOCAL_TARGET};
use super::{
    engagement, with_database, Code, Command, Data, EventCursorV1, Outcome, PageRequestV1, Query,
    Request, Server, StatusCode, TestResult,
};

async fn queued(
    store: &PostgresJobStore,
    policy: &Engagement,
    target: &str,
) -> TestResult<ScanJob> {
    let job = ScanJob::new(DastJobRequest::new(target, "quick", policy.clone()), Uuid::new_v4());
    store.create(&job).await?;
    Ok(job)
}

async fn abandon(store: &PostgresJobStore, mut job: ScanJob) -> TestResult<Uuid> {
    let now = UtcTimestamp::now();
    job.state = ScanJobState::Running;
    job.started_at = Some(now);
    job.updated_at = now;
    job.revision = 1;
    job.lease_expires_at = Some(now.checked_add(-time::Duration::SECOND).ok_or("lease timestamp")?);
    job.progress.total_modules = 2;
    job.progress.completed_modules.push("inventory".into());
    job.progress.active_modules.push("settings".into());
    job.progress.findings.push(Finding::new(
        "inventory",
        Severity::Low,
        "Stored review",
        "Fixture detail",
        LOCAL_TARGET,
    ));
    assert!(store.compare_and_swap(0, &job).await?);
    Ok(job.id)
}

async fn read_event(response: &mut reqwest::Response) -> TestResult<ControlEventV1> {
    let mut data = Vec::new();
    while let Some(bytes) = response.chunk().await? {
        data.extend_from_slice(&bytes);
        if data.len() > 16384 {
            return Err("oversized control event".into());
        }
        if data.windows(2).any(|end| end == b"\n\n") {
            let frame = std::str::from_utf8(&data)?;
            assert!(frame.contains("event: control"));
            let payload = frame
                .lines()
                .find_map(|line| line.strip_prefix("data: "))
                .ok_or("missing event data")?;
            let event: ControlEventV1 = serde_json::from_str(payload)?;
            assert!(frame.contains(&format!("id: {}\n", event.sequence)));
            return Ok(event);
        }
    }
    Err("event stream ended before an event".into())
}

async fn job_ids(server: &Server) -> TestResult<BTreeSet<Uuid>> {
    let mut ids = BTreeSet::new();
    let mut page = PageRequestV1 { limit: 1, cursor: None };
    for _ in 0..3 {
        let Data::Jobs(jobs) = server.query(Query::ListJobs { page: page.clone() }).await? else {
            return Err("missing job page".into());
        };
        assert_eq!(jobs.items.len(), 1);
        assert!(ids.insert(jobs.items[0].id), "duplicate job across pages");
        if jobs.next_cursor.is_none() {
            return Ok(ids);
        }
        page.cursor = jobs.next_cursor;
    }
    Err("unexpected additional page".into())
}

#[tokio::test]
async fn interruption_and_cancellation_agree_across_live_stream_replay_and_cli() -> TestResult {
    with_database(|database| async move {
        let pool = scorchkit::storage::connect(&database).await?;
        let store = PostgresJobStore::new(pool.clone());
        let policy = engagement();
        let server = Server::start(&database, policy.clone()).await?;
        let first = queued(&store, &policy, LOCAL_TARGET).await?;
        let abandoned = abandon(&store, first).await?;
        let waiting = queued(&store, &policy, LOCAL_TARGET).await?.id;
        let cli = Operator::bound(database, policy)?;
        assert_eq!(job_ids(&server).await?, [abandoned, waiting].into());
        let mut stream = server.get("events?after=0").send().await?.error_for_status()?;
        assert_eq!(
            server.command(Command::RecoverJobs).await?,
            Data::Acknowledged { changed: true, affected: 1 }
        );
        let recovered = read_event(&mut stream).await?;
        assert_eq!(recovered.resource_id, abandoned);
        assert_eq!(recovered.resource_revision, 2);
        assert_eq!(recovered.payload["state"], "interrupted");
        assert_eq!(recovered.payload["findingCount"], 1);
        assert!(!recovered.payload.to_string().contains("Fixture detail"));
        let Data::Job(interrupted) = server.query(Query::GetJob { id: abandoned }).await? else {
            return Err("interrupted job".into());
        };
        assert_eq!(interrupted.state, "interrupted");
        assert_eq!(interrupted.progress.finding_count, 1);
        assert!(interrupted.progress.active_modules.is_empty());
        assert_eq!(interrupted.progress.completed_modules, ["inventory"]);
        assert_eq!(
            server.command(Command::RecoverJobs).await?,
            Data::Acknowledged { changed: false, affected: 0 }
        );
        let cancel = Command::CancelJob { id: waiting };
        let job = server.command(cancel.clone()).await?;
        assert_eq!(server.command(cancel).await?, job);
        let cancelled = read_event(&mut stream).await?;
        assert_eq!(cancelled.resource_id, waiting);
        assert_eq!(cancelled.payload["state"], "cancelled");
        assert_eq!(cancelled.sequence, recovered.sequence + 1);
        drop(stream);
        for (after, expected, more) in
            [(0, &recovered, true), (recovered.sequence, &cancelled, false)]
        {
            let cursor = EventCursorV1 { after_sequence: after, limit: 1 };
            let Data::Events(batch) = server.query(Query::ReadEvents { cursor }).await? else {
                return Err("event replay".into());
            };
            assert_eq!(batch.events.as_slice(), std::slice::from_ref(expected));
            assert_eq!(batch.has_more, more);
        }
        server.stop().await?;
        cli.check(&["job", "status", &abandoned.to_string()], &["interrupted", "Stored review"])
            .await?;
        cli.check(&["job", "list"], &[&waiting.to_string(), &abandoned.to_string(), "cancelled"])
            .await?;
        cli.check(&["job", "recover"], &["[]"]).await?;
        pool.close().await;
        Ok(())
    })
    .await
}

#[tokio::test]
async fn recovery_checks_the_entire_candidate_set_before_mutating_a_single_job() -> TestResult {
    with_database(|database| async move {
        let pool = scorchkit::storage::connect(&database).await?;
        let store = PostgresJobStore::new(pool.clone());
        let policy = engagement();
        let server = Server::start(&database, policy.clone()).await?;
        let mut ids = vec![];
        for target in [LOCAL_TARGET, "http://127.0.0.2/"] {
            let job = queued(&store, &policy, target).await?;
            ids.push(abandon(&store, job).await?);
        }
        for command in [Command::RecoverJobs, Command::CancelJob { id: ids[1] }] {
            let request = Request::command(command, policy.id);
            let Outcome::Error(error) = server.send(&request, StatusCode::FORBIDDEN).await? else {
                return Err("unexpected authority".into());
            };
            assert_eq!(error.code, Code::PolicyDenied);
        }
        for id in ids {
            let job = store.get(id).await?.ok_or("lost job")?;
            assert_eq!(job.state, ScanJobState::Running);
            assert_eq!(job.revision, 1);
            assert_eq!(job.progress.findings.len(), 1);
        }
        let cursor = EventCursorV1 { after_sequence: 0, limit: 10 };
        let Data::Events(batch) = server.query(Query::ReadEvents { cursor }).await? else {
            return Err("missing replay".into());
        };
        assert!(batch.events.is_empty());
        server.stop().await?;
        pool.close().await;
        Ok(())
    })
    .await
}

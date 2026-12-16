//! Exercise the authenticated public API through the actual CLI and a literal loopback listener.

use std::process::Stdio;
use std::time::Duration;

use reqwest::{Client, RequestBuilder, Response, StatusCode};
use scorchkit::config::AppConfig;
use scorchkit::Engagement;
use scorchkit_control::{
    ControlCommandV1 as Command, ControlErrorCodeV1 as Code, ControlErrorV1,
    ControlQueryV1 as Query, ControlRequestV1 as Request, ControlResponseOutcomeV1 as Outcome,
    ControlResponseV1, ControlResultV1 as Data, EventCursorV1, PageRequestV1,
    CONTROL_API_SCHEMA_V1,
};
use tokio::process::Child;
use uuid::Uuid;

use super::{engagement, with_database, TestResult};

struct Server {
    home: tempfile::TempDir,
    child: Child,
    client: Client,
    base: String,
    engagement_id: Uuid,
    token: String,
}

impl Server {
    async fn start(database: &str, policy: Engagement) -> TestResult<Self> {
        let home = tempfile::tempdir()?;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let address = listener.local_addr()?;
        let token = Uuid::new_v4().to_string();
        let engagement_id = policy.id;
        let mut settings = AppConfig::default().control_api;
        settings.bind = Some(address);
        settings.token_env = Some("SCORCHKIT_TEST_REVIEW_BEARER".into());
        settings.subject = Some("reviewer".into());
        settings.engagement_id = Some(engagement_id);
        settings.max_body_bytes = 2048;
        settings.max_subscribers = 1;
        let config = home.path().join("scorchkit.toml");
        std::fs::write(
            &config,
            toml::to_string(&AppConfig {
                engagement: Some(policy),
                control_api: settings,
                ..AppConfig::default()
            })?,
        )?;
        drop(listener);
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_scorchkit"))
            .current_dir(home.path())
            .arg("--config")
            .arg(config)
            .arg("control-api")
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path())
            .env("DATABASE_URL", database)
            .env("SCORCHKIT_TEST_REVIEW_BEARER", &token)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        while tokio::net::TcpStream::connect(address).await.is_err() {
            if let Some(status) = child.try_wait()? {
                return Err(format!("control server exited during startup: {status}").into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(Self {
            home,
            child,
            base: format!("http://{address}/v1"),
            token,
            engagement_id,
            client: Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(8))
                .build()?,
        })
    }

    async fn stop(mut self) -> TestResult {
        #[cfg(unix)]
        {
            let id = self.child.id().ok_or("control process missing")?;
            let pid = rustix::process::Pid::from_raw(i32::try_from(id)?).ok_or("invalid PID")?;
            rustix::process::kill_process(pid, rustix::process::Signal::INT)?;
            assert!(self.child.wait().await?.success());
        }
        #[cfg(not(unix))]
        self.child.kill().await?;
        self.home.close()?;
        Ok(())
    }

    fn get(&self, path: &str) -> RequestBuilder {
        self.client.get(format!("{}/{path}", self.base)).bearer_auth(&self.token)
    }

    fn post(&self) -> RequestBuilder {
        self.client
            .post(format!("{}/control", self.base))
            .bearer_auth(&self.token)
            .header("x-scorchkit-subject", "untrusted")
            .header("x-scorchkit-engagement-id", Uuid::new_v4().to_string())
    }

    async fn checked_body(&self, reply: Response, status: StatusCode) -> TestResult<Vec<u8>> {
        let actual = reply.status();
        assert_eq!(reply.headers()["cache-control"], "no-store");
        assert_eq!(reply.headers()["x-content-type-options"], "nosniff");
        let body = reply.bytes().await?;
        assert!(!String::from_utf8_lossy(&body).contains(&self.token));
        assert_eq!(actual, status, "{}", String::from_utf8_lossy(&body));
        Ok(body.to_vec())
    }

    async fn send(&self, request: &Request, status: StatusCode) -> TestResult<Outcome> {
        let body = self.checked_body(self.post().json(request).send().await?, status).await?;
        let envelope: ControlResponseV1 = serde_json::from_slice(&body)?;
        assert_eq!(envelope.schema_version, CONTROL_API_SCHEMA_V1);
        assert_eq!(envelope.request_id, request.request_id);
        assert_eq!(envelope.principal.subject, "reviewer");
        assert_eq!(envelope.principal.engagement_id, Some(self.engagement_id));
        Ok(envelope.result)
    }

    async fn success(&self, request: &Request) -> TestResult<Data> {
        match self.send(request, StatusCode::OK).await? {
            Outcome::Success(data) => Ok(*data),
            Outcome::Error(error) => Err(format!("unexpected API error: {error:?}").into()),
        }
    }

    async fn query(&self, query: Query) -> TestResult<Data> {
        self.success(&Request::query(query, Some(self.engagement_id))).await
    }

    async fn command(&self, command: Command) -> TestResult<Data> {
        self.success(&Request::command(command, self.engagement_id)).await
    }
}

async fn transport_contract(server: &Server) -> TestResult {
    let unauthorized =
        server.client.post(format!("{}/control", server.base)).body("malformed").send().await?;
    assert_eq!(unauthorized.headers()["www-authenticate"], "Bearer");
    let body = server.checked_body(unauthorized, StatusCode::UNAUTHORIZED).await?;
    assert_eq!(serde_json::from_slice::<ControlErrorV1>(&body)?.code, Code::Unauthenticated);
    for (request, status, code) in [
        (
            server.get("description").header("host", "outside.invalid"),
            StatusCode::FORBIDDEN,
            Code::InvalidRequest,
        ),
        (server.get("unknown"), StatusCode::NOT_FOUND, Code::NotFound),
        (server.get("control"), StatusCode::METHOD_NOT_ALLOWED, Code::InvalidRequest),
        (server.post().body("{}"), StatusCode::UNSUPPORTED_MEDIA_TYPE, Code::InvalidRequest),
        (
            server.post().header("content-type", "application/json").body("{"),
            StatusCode::BAD_REQUEST,
            Code::InvalidRequest,
        ),
        (server.post().json(&"a".repeat(2049)), StatusCode::PAYLOAD_TOO_LARGE, Code::LimitExceeded),
    ] {
        let body = server.checked_body(request.send().await?, status).await?;
        assert_eq!(serde_json::from_slice::<ControlErrorV1>(&body)?.code, code);
    }
    let foreign = Request::query(Query::GetEngagement, Some(Uuid::new_v4()));
    let Outcome::Error(error) = server.send(&foreign, StatusCode::FORBIDDEN).await? else {
        return Err("accepted a different engagement".into());
    };
    assert_eq!(error.code, Code::PrincipalBindingMismatch);
    let body = server.checked_body(server.get("description").send().await?, StatusCode::OK).await?;
    let envelope: ControlResponseV1 = serde_json::from_slice(&body)?;
    let Outcome::Success(data) = envelope.result else {
        return Err("description unavailable".into());
    };
    let Data::Description(description) = *data else {
        return Err("description result".into());
    };
    assert_eq!(description, scorchkit_control::description_v1()?);
    let Data::Engagement(view) = server.query(Query::GetEngagement).await? else {
        return Err("engagement result".into());
    };
    assert_eq!(view.id, server.engagement_id);
    assert_eq!(view.name, "Evidence review");
    Ok(())
}

async fn event_contract(server: &Server) -> TestResult {
    for request in [
        server.get("events?after=0").header("last-event-id", "0"),
        server.get("events").header("last-event-id", "bad"),
        server.get("events?after=x"),
        server.get("events?limit=x"),
        server.get("events?limit=2&limit=3"),
        server.get("events?unknown=true"),
    ] {
        let body = server.checked_body(request.send().await?, StatusCode::BAD_REQUEST).await?;
        assert_eq!(serde_json::from_slice::<ControlErrorV1>(&body)?.code, Code::InvalidRequest);
    }
    let future = server.get("events?after=1").send().await?;
    let body = server.checked_body(future, StatusCode::CONFLICT).await?;
    assert_eq!(serde_json::from_slice::<ControlErrorV1>(&body)?.code, Code::EventCursorFuture);
    let first = server.get("events?limit=1").header("last-event-id", "0").send().await?;
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(first.headers()["content-type"], "text/event-stream");
    let second = server.get("events?after=0").send().await?;
    let body = server.checked_body(second, StatusCode::SERVICE_UNAVAILABLE).await?;
    let busy: ControlErrorV1 = serde_json::from_slice(&body)?;
    assert_eq!(busy.code, Code::Busy);
    assert!(busy.retryable);
    drop(first);
    let Data::Events(batch) = server
        .query(Query::ReadEvents { cursor: EventCursorV1 { after_sequence: 0, limit: 1 } })
        .await?
    else {
        return Err("event batch".into());
    };
    assert!(batch.events.is_empty());
    Ok(())
}

#[tokio::test]
async fn authenticated_review_recovers_from_bad_requests_and_bounds_event_subscriptions(
) -> TestResult {
    with_database(|database| async move {
        let server = Server::start(&database, engagement()).await?;
        transport_contract(&server).await?;
        event_contract(&server).await?;
        let Data::ModelReadiness(roles) = server.query(Query::GetModelReadiness).await? else {
            return Err("readiness projection".into());
        };
        assert!(!roles.is_empty());
        let mut page = PageRequestV1 { cursor: None, limit: 5 };
        let mut modules = Vec::new();
        for _ in 0..20 {
            let Data::Modules(batch) = server
                .query(Query::ListModules { family: Some("code".into()), page: page.clone() })
                .await?
            else {
                return Err("module inventory".into());
            };
            assert!(batch.items.len() <= 5);
            for item in batch.items {
                assert_eq!(item.family, "code");
                modules.push(item.id);
            }
            page.cursor = batch.next_cursor;
            if page.cursor.is_none() {
                break;
            }
        }
        assert!(page.cursor.is_none());
        assert!(modules.len() > 5);
        assert!(modules.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(modules.iter().any(|id| id == "semgrep"));
        server.stop().await
    })
    .await
}

#[tokio::test]
async fn local_project_survives_server_restart_and_stays_within_scope() -> TestResult {
    with_database(|database| async move {
        let policy = engagement();
        let first = Server::start(&database, policy.clone()).await?;
        let Data::Project(project) = first
            .command(Command::CreateProject {
                name: "review".into(),
                description: "Local evidence".into(),
            })
            .await?
        else {
            return Err("project creation".into());
        };
        let project_id = project.id;
        let denied = Request::command(
            Command::AddTarget {
                project_id,
                url: "http://127.0.0.2/".into(),
                label: "outside".into(),
            },
            policy.id,
        );
        let Outcome::Error(error) = first.send(&denied, StatusCode::FORBIDDEN).await? else {
            return Err("accepted target outside the engagement".into());
        };
        assert_eq!(error.code, Code::PolicyDenied);
        let Data::Target(target) = first
            .command(Command::AddTarget {
                project_id,
                url: "http://127.0.0.1/".into(),
                label: "local".into(),
            })
            .await?
        else {
            return Err("target creation".into());
        };
        first.stop().await?;
        let next = Server::start(&database, policy).await?;
        let Data::Projects(projects) =
            next.query(Query::ListProjects { page: PageRequestV1::default() }).await?
        else {
            return Err("project list".into());
        };
        assert_eq!(projects.items.len(), 1);
        assert_eq!(projects.items[0].id, project_id);
        let Data::Targets(targets) =
            next.query(Query::ListTargets { project_id, page: PageRequestV1::default() }).await?
        else {
            return Err("target list".into());
        };
        assert_eq!(targets.items, std::slice::from_ref(&target));
        let Data::Report(report) = next.query(Query::GetProjectReport { project_id }).await? else {
            return Err("project report".into());
        };
        assert_eq!(report.target_count, 1);
        assert_eq!(report.scan_count, 0);
        assert_eq!(report.finding_count, 0);
        for command in [
            Command::RemoveTarget { project_id, target_id: target.id },
            Command::DeleteProject { id: project_id },
        ] {
            assert_eq!(
                next.command(command).await?,
                Data::Acknowledged { changed: true, affected: 1 }
            );
        }
        let missing =
            Request::query(Query::GetProject { id: project_id }, Some(next.engagement_id));
        let Outcome::Error(error) = next.send(&missing, StatusCode::NOT_FOUND).await? else {
            return Err("project remained visible after deletion".into());
        };
        assert_eq!(error.code, Code::NotFound);
        next.stop().await
    })
    .await
}

#[tokio::test]
async fn configuration_layers_narrow_the_bound_review_and_cannot_restore_removed_work() -> TestResult
{
    use scorchkit_control::{
        ConfigLayerName, ConfigPatchV1, ConfigurationResolutionRequestV1, ControlBudgetsV1,
        ControlCapabilityV1, ControlEffectV1, ControlTargetKindV1, ControlTargetV1,
        ResolutionCeilingV1,
    };
    with_database(|database| async move {
        let server = Server::start(&database, engagement()).await?;
        let request = ConfigurationResolutionRequestV1 {
            ceiling: ResolutionCeilingV1 {
                targets: vec![ControlTargetV1 {
                    kind: ControlTargetKindV1::Web,
                    value: "http://127.0.0.1".into(),
                }],
                capabilities: vec![ControlCapabilityV1::LocalState],
                effects: vec![ControlEffectV1::ActiveSafe],
                modules: vec!["headers".into(), "semgrep".into()],
                budgets: ControlBudgetsV1 {
                    timeout_seconds: 5,
                    max_concurrent_modules: 2,
                    max_result_bytes: 8192,
                    max_event_bytes: 2048,
                },
            },
            organization: Some(ConfigPatchV1 {
                timeout_seconds: Some(4),
                modules: Some(vec!["semgrep".into()]),
                ..ConfigPatchV1::default()
            }),
            project: Some(ConfigPatchV1 {
                max_concurrent_modules: Some(1),
                max_event_bytes: Some(1024),
                ..ConfigPatchV1::default()
            }),
            run: Some(ConfigPatchV1 {
                max_result_bytes: Some(4096),
                timeout_seconds: Some(2),
                ..ConfigPatchV1::default()
            }),
        };
        let resolve = |settings| Query::ResolveConfiguration(Box::new(settings));
        let Data::Configuration(result) = server.query(resolve(request.clone())).await? else {
            return Err("configuration".into());
        };
        assert_eq!(result.targets[0].value, super::LOCAL_TARGET);
        assert_eq!(result.modules, ["semgrep"]);
        assert_eq!(
            result.budgets,
            ControlBudgetsV1 {
                timeout_seconds: 2,
                max_concurrent_modules: 1,
                max_result_bytes: 4096,
                max_event_bytes: 1024
            }
        );
        for layer in [ConfigLayerName::Organization, ConfigLayerName::Project, ConfigLayerName::Run]
        {
            assert!(result
                .decisions
                .iter()
                .any(|item| item.layer == layer && item.before > item.after));
        }
        let mut restore_module = request.clone();
        restore_module.run = Some(ConfigPatchV1 {
            modules: Some(vec!["headers".into()]),
            ..ConfigPatchV1::default()
        });
        let mut raise_timeout = request.clone();
        raise_timeout.run =
            Some(ConfigPatchV1 { timeout_seconds: Some(5), ..ConfigPatchV1::default() });
        let mut extra_capability = request.clone();
        extra_capability.ceiling.capabilities.push(ControlCapabilityV1::ExternalTool);
        let mut other_target = request.clone();
        other_target.ceiling.targets[0].value = "http://127.0.0.2/".into();
        for (settings, expected) in [
            (restore_module, Code::ConfigurationWidening),
            (raise_timeout, Code::ConfigurationWidening),
            (extra_capability, Code::ConfigurationWidening),
            (other_target, Code::PolicyDenied),
        ] {
            let rejected = Request::query(resolve(settings), Some(server.engagement_id));
            let Outcome::Error(error) = server.send(&rejected, StatusCode::FORBIDDEN).await? else {
                return Err("accepted wider configuration".into());
            };
            assert_eq!(error.code, expected);
        }
        assert_eq!(server.query(resolve(request)).await?, Data::Configuration(result));
        server.stop().await
    })
    .await
}

#[tokio::test]
async fn cli_decision_updates_the_live_http_report_without_replacing_evidence() -> TestResult {
    use scorchkit::storage::{connect, projects};

    with_database(|database| async move {
        let pool = connect(&database).await?;
        let project_id = projects::create_project(&pool, "handoff", "Review").await?.id;
        let (scan_id, finding_id) = super::seed_evidence(&pool, project_id).await?;
        pool.close().await;
        let policy = engagement();
        let server = Server::start(&database, policy.clone()).await?;
        let cli = super::cli::Operator::bound(database, policy)?;
        let list = Query::ListFindings { project_id, page: PageRequestV1::default() };
        let evidence = Query::ListEvidence { finding_id, page: PageRequestV1::default() };
        let report = Query::GetProjectReport { project_id };
        let Data::Findings(first) = server.query(list.clone()).await? else {
            return Err("finding page".into());
        };
        let [original] = first.items.as_slice() else {
            return Err("expected one finding".into());
        };
        assert_eq!(original.id, finding_id);
        assert_eq!(original.scan_id, scan_id);
        assert_eq!(original.triage.current_state, "needs_context");
        let Data::Evidence(proof) = server.query(evidence.clone()).await? else {
            return Err("evidence page".into());
        };
        assert_eq!(proof.items.len(), 1);
        assert_eq!(proof.items[0].finding_id, finding_id);
        assert_eq!(proof.items[0].scan_id, scan_id);
        assert!(proof.items[0].canonical.to_string().contains("Observed mode: preview"));
        let Data::Report(before) = server.query(report.clone()).await? else {
            return Err("initial report".into());
        };
        assert_eq!(before.scan_count, 1);
        assert_eq!(before.finding_count, 1);
        assert_eq!(before.triage_state_counts["needs_context"], 1);
        cli.check(
            &[
                "finding",
                "status",
                &finding_id.to_string(),
                "acknowledged",
                "--note",
                "Seen at handoff",
            ],
            &["acknowledged", "Seen at handoff"],
        )
        .await?;
        let Data::Finding(current) = server.query(Query::GetFinding { id: finding_id }).await?
        else {
            return Err("updated finding".into());
        };
        assert_eq!(current.canonical, original.canonical);
        assert_eq!(current.stable_identity, original.stable_identity);
        assert_eq!(current.triage.current_state, "validated");
        assert_eq!(current.triage.transitions.len(), 2);
        assert_eq!(current.status_note.as_deref(), Some("Seen at handoff"));
        assert_eq!(server.query(evidence).await?, Data::Evidence(proof));
        let Data::Findings(updated_page) = server.query(list).await? else {
            return Err("updated page".into());
        };
        assert_eq!(updated_page.items, vec![current]);
        let Data::Report(after) = server.query(report).await? else {
            return Err("updated report".into());
        };
        assert_eq!(after.severity_counts, before.severity_counts);
        assert_eq!(after.triage_state_counts["validated"], 1);
        assert!(!after.triage_state_counts.contains_key("needs_context"));
        server.stop().await
    })
    .await
}

#[path = "jobs.rs"]
mod jobs;

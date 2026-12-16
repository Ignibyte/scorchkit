//! Review schema and report consistency with a file copier in place of a scanner.
//! The placeholder origin is a local listener that must receive zero connections.

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use scorchkit::config::AppConfig;
use scorchkit::{
    ApplicationDastCoverageStatus as Coverage, ApplicationDastGapKind as Gap,
    ApplicationDastPhaseStatus as Status, ApplicationDastProfile as Profile,
    ApplicationDastRequest as Request, ApplicationDastSchemaKind as Kind,
    ApplicationDastSchemaRequest as Schema, Engine, ScanResult, ScopeRule,
};
use serde_json::{json, Value};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const COPY_REPORTS: &str = r#"#!/bin/sh
set -eu
source_dir=${0%/*}
printf 'called\n' >> "$source_dir/calls"
for arg do
    if [ "$arg" = -version ]; then /bin/cat "$source_dir/version"; exit 0; fi
done
for name in zap-report.json traffic.har urls.txt; do
    if [ -f "$source_dir/$name" ]; then /bin/cat "$source_dir/$name" > "reports/$name"; fi
done
exit "$(/bin/cat "$source_dir/status")"
"#;

const API: &str = r"openapi: 3.0.3
info:
  title: Preferences
  version: 1.0.0
paths:
  /theme:
    get:
      operationId: readTheme
      responses:
        '200':
          description: ok
    post:
      operationId: saveTheme
      responses:
        '204':
          description: saved
";

struct Review {
    _dir: tempfile::TempDir,
    root: PathBuf,
    listener: TcpListener,
    target: String,
    engine: Engine,
}

impl Review {
    fn new() -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        listener.set_nonblocking(true)?;
        let target = format!("http://{}/app", listener.local_addr()?);
        let tool = root.join("copy-reports");
        fs::write(&tool, COPY_REPORTS)?;
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700))?;
        fs::write(root.join("version"), "2.17.0\n")?;
        fs::write(root.join("status"), "0")?;
        fs::write(root.join("urls.txt"), format!("{target}/theme\n{target}/theme\n"))?;
        fs::write(root.join("traffic.har"), br#"{"log":{"entries":[]}}"#)?;
        fs::write(
            root.join("zap-report.json"),
            br#"{"afPlanErrors":[],"afPlanWarns":[],"site":[]}"#,
        )?;
        let mut config = AppConfig::default();
        config.tools.zap = Some(tool.display().to_string());
        let engine = super::engine(config, Some(ScopeRule::path_prefix(&root)?), false)
            .ok_or("local fixture policy")?;
        Ok(Self { _dir: dir, root, listener, target, engine })
    }

    fn schema(&self, kind: Kind, contents: &str) -> TestResult<Schema> {
        let (name, endpoint) = match kind {
            Kind::OpenApi => ("api.yaml", None),
            Kind::GraphQl => ("api.graphql", Some(format!("{}/graphql", self.target))),
        };
        let path = self.root.join(name);
        fs::write(&path, contents)?;
        Ok(Schema { kind, path, sha256: scorchkit_core::sha256_hex(contents.as_bytes()), endpoint })
    }

    fn request(&self) -> Request {
        Request::new(&self.target, Profile::Passive)
    }

    fn write(&self, name: &str, value: &Value) -> TestResult {
        fs::write(self.root.join(name), serde_json::to_vec(value)?)?;
        Ok(())
    }

    async fn run(&self, request: &Request) -> scorchkit::Result<ScanResult> {
        let result = self.engine.application_dast(request).await;
        assert!(
            matches!(self.listener.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock)
        );
        result
    }
}

#[tokio::test]
async fn schema_coverage_needs_a_recorded_exchange_for_each_method() -> TestResult {
    let review = Review::new()?;
    let mut request = review.request();
    request.schemas.push(review.schema(Kind::OpenApi, API)?);
    let url = format!("{}/theme", review.target);
    let read = json!({"request":{"url":url,"method":"GET"}});
    let save = json!({"request":{"url":url,"method":"POST"}});
    review.write("traffic.har", &json!({"log":{"entries":[read,read]}}))?;
    let result = review.run(&request).await?;
    assert!(!result.execution_successful());
    let partial = result.application_dast.ok_or("missing assessment")?;
    assert_eq!(partial.coverage_status, Coverage::Incomplete, "{:?}", partial.gaps);
    assert_eq!(partial.gaps.len(), 1);
    assert_eq!(partial.gaps[0].kind, Gap::RouteUnobserved);
    let routes = &partial.personas[0].routes;
    assert_eq!(routes.len(), 2);
    for route in routes {
        assert_eq!(route.route, "/app/theme");
        assert_eq!(route.observed, route.method.as_deref() == Some("GET"));
        assert_eq!(route.schema_sha256.as_deref(), Some(request.schemas[0].sha256.as_str()));
    }
    review.write("traffic.har", &json!({"log":{"entries":[save,read]}}))?;
    let result = review.run(&request).await?;
    let full = result.application_dast.as_ref().ok_or("missing completed assessment")?;
    assert_eq!(full.coverage_status, Coverage::Complete, "{:?}", full.gaps);
    assert!(result.execution_successful());
    assert!(full.personas[0].routes.iter().all(|route| route.observed));
    assert_eq!(full.schemas, partial.schemas);
    assert!(full.gaps.is_empty());
    Ok(())
}

#[tokio::test]
async fn stored_alert_retains_schema_provenance_and_redacts_diagnostic_content() -> TestResult {
    let review = Review::new()?;
    let mut request = review.request();
    request.schemas.push(review.schema(Kind::OpenApi, API)?);
    let url = format!("{}/theme", review.target);
    let instance = json!({
        "uri":format!("{url}?token=fixture-private-query"),"method":"GET","param":"theme",
        "evidence":"color=blue","requestHeader":"Cookie: session=fixture-private-cookie\r\n",
        "responseHeader":"HTTP/1.1 200 OK\r\nSet-Cookie: id=fixture-private-response\r\n",
        "requestBody":"password=fixture-private-body","responseBody":"token=fixture-private-value"
    });
    let alert = json!({
        "pluginid":"101","alert":"Review display preference","riskcode":"1","confidence":"2",
        "cweid":"16","desc":"Historical observation","solution":"Document the setting",
        "instances":[instance]
    });
    review.write(
        "zap-report.json",
        &json!({
            "af":{"errors":[],"warnings":[{"message":"Incomplete optional output"}]},
            "site":[{"alerts":[alert]}]
        }),
    )?;
    fs::write(review.root.join("status"), "2")?;
    review.write(
        "traffic.har",
        &json!({"log":{"entries":[
            {"request":{"method":"GET","url":url}},{"request":{"method":"POST","url":url}}
        ]}}),
    )?;
    let result = review.run(&request).await?;
    assert!(!result.execution_successful());
    let bytes = serde_json::to_string(&result)?;
    assert!(!bytes.contains("fixture-private"));
    let reopened: ScanResult = serde_json::from_str(&bytes)?;
    check_rendered_warning(&reopened)?;
    let evidence = reopened.application_dast.ok_or("missing assessment")?;
    assert_eq!(evidence.gaps.len(), 1, "{:?}", evidence.gaps);
    assert_eq!(evidence.gaps[0].kind, Gap::PlanWarning);
    assert_eq!(evidence.personas[0].warnings, ["Incomplete optional output"]);
    assert_eq!(reopened.findings.len(), 1);
    let finding = &reopened.findings[0];
    assert_eq!(finding.cwe_id, Some(16));
    assert_eq!(finding.title, "Review display preference");
    let record = finding.canonical_appsec();
    assert_eq!(record.provenance.rule_id.as_deref(), Some("101"));
    assert_eq!(record.provenance.config_identity.as_ref(), Some(&evidence.personas[0].plan_sha256));
    assert!(serde_json::to_string(&record)?.contains(&request.schemas[0].sha256));
    let http = finding.http_evidence.as_ref().ok_or("missing HTTP evidence")?;
    assert_eq!(http.route.as_deref(), Some("/app/theme"));
    assert_eq!(http.method, "GET");
    Ok(())
}

#[tokio::test]
async fn bad_schema_identity_external_references_or_missing_grants_prevent_any_launch() -> TestResult
{
    let review = Review::new()?;
    let mut request = review.request();
    let mut schema = review.schema(Kind::OpenApi, API)?;
    schema.sha256 = "0".repeat(64);
    request.schemas = vec![schema];
    assert!(review.run(&request).await.is_err());
    for (kind, contents) in [
        (Kind::OpenApi, "openapi: 9.0.0\npaths: {}"),
        (Kind::OpenApi, "openapi: 3.0.3\npaths: {}\ncomponents: { $ref: 'other.yaml' }"),
        (Kind::OpenApi, "openapi: 3.0.3\npaths: { /theme: { get: false } }"),
        (Kind::GraphQl, "type Preference { label: String }"),
        (Kind::GraphQl, "#import \"other.graphql\"\ntype Query { label: String }"),
    ] {
        request.schemas = vec![review.schema(kind, contents)?];
        assert!(review.run(&request).await.is_err(), "accepted {contents}");
    }
    let graph = review.schema(Kind::GraphQl, "type Query { theme: String }")?;
    for endpoint in [
        None,
        Some(format!("{}/other", review.target.replace("/app", "/outside"))),
        Some("http://127.0.0.2/app/graphql".into()),
    ] {
        request.schemas = vec![Schema { endpoint, ..graph.clone() }];
        assert!(review.run(&request).await.is_err());
    }
    request.schemas = vec![graph];
    let denied =
        super::engine(review.engine.config().clone(), None, false).ok_or("fixture policy")?;
    assert!(denied.application_dast(&request).await.is_err());
    assert!(!review.root.join("calls").exists());
    Ok(())
}

#[tokio::test]
async fn broken_artifacts_and_ambiguous_version_output_fail_closed() -> TestResult {
    for (name, contents, expected) in [
        ("version", Some("2.17.0\n2.16.0\n"), Gap::ExecutionFailed),
        ("zap-report.json", None, Gap::ArtifactMissing),
        ("zap-report.json", Some("{}"), Gap::ArtifactInvalid),
        (
            "zap-report.json",
            Some(r#"{"afPlanWarns":[],"afPlanErrors":{},"site":[]}"#),
            Gap::ArtifactInvalid,
        ),
        ("traffic.har", Some(r#"{"log":{"entries":[{}]}}"#), Gap::ArtifactInvalid),
        (
            "traffic.har",
            Some(
                r#"{"log":{"entries":[{"request":{"url":"http://127.0.0.2/app","method":"GET"}}]}}"#,
            ),
            Gap::ArtifactInvalid,
        ),
        ("urls.txt", Some("http://127.0.0.2/app"), Gap::ArtifactInvalid),
        ("status", Some("2"), Gap::ArtifactInvalid),
    ] {
        let review = Review::new()?;
        let path = review.root.join(name);
        if let Some(text) = contents {
            fs::write(path, text)?;
        } else {
            fs::remove_file(path)?;
        }
        let result = review.run(&review.request()).await?;
        assert!(!result.execution_successful());
        assert!(result.findings.is_empty());
        let evidence = result.application_dast.ok_or("missing failure details")?;
        assert_eq!(evidence.coverage_status, Coverage::Degraded, "{name}");
        assert_eq!(evidence.gaps.len(), 1);
        assert_eq!(evidence.gaps[0].kind, expected, "{name}: {:?}", evidence.gaps);
        assert!(evidence.personas[0].phases.iter().any(|phase| phase.status == Status::Failed));
    }
    Ok(())
}

#[tokio::test]
async fn an_inventory_of_urls_alone_does_not_verify_schema_operations() -> TestResult {
    let review = Review::new()?;
    let mut request = review.request();
    let open = review.schema(Kind::OpenApi, API)?;
    let graph = review.schema(
        Kind::GraphQl,
        r"
        schema { query: Preferences }
        type Preferences { theme: String, language: String }
        type Metadata { label: String }
    ",
    )?;
    request.schemas = vec![open.clone(), graph.clone()];
    fs::write(
        review.root.join("urls.txt"),
        format!("{0}/graphql\n{0}/theme\n{0}/help\n", review.target),
    )?;
    let result = review.run(&request).await?;
    assert!(!result.execution_successful());
    let assessment = result.application_dast.ok_or("schema assessment")?;
    assert_eq!(assessment.schemas.len(), 2);
    assert_eq!(assessment.coverage_status, Coverage::Incomplete, "{:?}", assessment.gaps);
    let routes = &assessment.personas[0].routes;
    assert_eq!(routes.len(), 5, "{routes:?}");
    for (name, digest) in [
        ("graphql:query:theme", &graph.sha256),
        ("graphql:query:language", &graph.sha256),
        ("readTheme", &open.sha256),
        ("saveTheme", &open.sha256),
    ] {
        let route = routes
            .iter()
            .find(|item| item.operation_id.as_deref() == Some(name))
            .ok_or_else(|| format!("operation {name} missing"))?;
        assert_eq!(route.schema_sha256.as_ref(), Some(digest));
        assert!(!route.observed);
    }
    let help = routes.iter().find(|r| r.route == "/app/help").ok_or("listed URL")?;
    assert!(help.method.is_none() && help.schema_sha256.is_none());
    assert_eq!(assessment.gaps.len(), 4);
    assert!(assessment.gaps.iter().all(|gap| gap.kind == Gap::RouteUnobserved));
    Ok(())
}

#[tokio::test]
async fn invalid_metadata_and_limits_are_checked_before_the_fixture_is_started() -> TestResult {
    let review = Review::new()?;
    let base = review.request();
    let open = review.schema(Kind::OpenApi, API)?;
    let link = review.root.join("linked-api.yaml");
    std::os::unix::fs::symlink(&open.path, &link)?;
    for request in [
        Request { target: format!("{}?choice=ignored", review.target), ..base.clone() },
        Request { include_anonymous: false, ..base.clone() },
        Request { personas: vec!["anonymous".into()], ..base.clone() },
        Request { personas: vec!["not configured".into()], ..base.clone() },
        Request { personas: vec!["missing".into()], ..base.clone() },
        Request { schemas: vec![Schema { path: link, ..open.clone() }], ..base.clone() },
        Request {
            schemas: vec![Schema { path: review.root.clone(), ..open.clone() }],
            ..base.clone()
        },
        Request {
            schemas: vec![Schema { endpoint: Some(review.target.clone()), ..open.clone() }],
            ..base.clone()
        },
    ] {
        assert!(review.run(&request).await.is_err());
    }
    let request = Request { schemas: vec![open], ..base };
    let root = ScopeRule::path_prefix(&review.root)?;
    for key in ["artifact_limit_bytes", "timeout_seconds", "browser_id", "schema_limit_bytes"] {
        let mut config = review.engine.config().clone();
        match key {
            "artifact_limit_bytes" => config.dast.artifact_limit_bytes = 0,
            "timeout_seconds" => config.dast.timeout_seconds = 0,
            "browser_id" => config.dast.browser_id = "unsupported".into(),
            _ => config.dast.schema_limit_bytes = 8,
        }
        let restricted =
            super::engine(config, Some(root.clone()), false).ok_or("fixture policy")?;
        let error = restricted
            .application_dast(&request)
            .await
            .err()
            .ok_or_else(|| format!("accepted invalid {key}"))?;
        let diagnostic = if key == "schema_limit_bytes" { "exceeds" } else { key };
        assert!(error.to_string().contains(diagnostic), "{error}");
    }
    assert!(!review.root.join("calls").exists());
    Ok(())
}

fn check_rendered_warning(reopened: &ScanResult) -> TestResult {
    use scorchkit::report::{html, pdf, sarif};
    let dir = tempfile::tempdir()?;
    let config =
        scorchkit::config::ReportConfig { output_dir: dir.path().into(), ..Default::default() };
    let report: Value = serde_json::from_slice(&fs::read(sarif::save_report(reopened, &config)?)?)?;
    let invocation = &report["runs"][0]["invocations"][0];
    assert_eq!(invocation["executionSuccessful"], false);
    assert_eq!(
        invocation["properties"]["scorchkit/applicationDast"],
        serde_json::to_value(&reopened.application_dast)?
    );
    assert!(!report.to_string().contains("fixture-private"));
    let assessment = reopened.application_dast.as_ref().ok_or("missing assessment")?;
    let persona = assessment.personas.first().ok_or("missing persona")?;
    let observed = persona.routes.iter().filter(|route| route.observed).count();
    let routes = format!("{observed}/{} routes observed", persona.routes.len());
    for rendered in
        [fs::read_to_string(html::save_report(reopened, &config)?)?, pdf::render_pdf_html(reopened)]
    {
        assert!(rendered.contains("Application DAST coverage"));
        assert!(rendered.contains(&routes));
        assert!(rendered.contains("plan_warning"));
        assert!(rendered.contains("Review display preference"));
        assert!(!rendered.contains("fixture-private"));
    }
    Ok(())
}

//! Exercise one managed review through the authenticated team API, stdio and CLI.
use super::{
    evidence_ownership, other_error,
    review_archive::{expire_report, save_report, start},
};
use reqwest::{Client, StatusCode};
use scorchkit::{config::AppConfig, engine::policy::Capability, team::TeamService};
use serde_json::{json, Value};
use std::{error::Error, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::process::Command;
use uuid::Uuid;

#[cfg(feature = "mcp")]
#[path = "../support/host_inventory.rs"]
mod host_inventory;

#[path = "inventory.rs"]
pub mod inventory;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
const LOCK:&[u8]=b"version = 4\n[[package]]\nname='opal'\nversion='1.0.0'\n[[package]]\nname='jade'\nversion='2.0.1'\n";
const BOM: &[u8] = br#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}"#;

struct Lane {
    client: Client,
    base: String,
    writer: String,
}

impl Lane {
    async fn send(&self, body: &Value, token: &str, status: StatusCode) -> TestResult<Value> {
        let response = self
            .client
            .post(format!("{}/reviews", self.base))
            .bearer_auth(token)
            .json(body)
            .send()
            .await?;
        let actual = response.status();
        let value: Value = response.json().await?;
        assert_eq!(actual, status, "{body} returned {value}");
        Ok(value)
    }
    async fn ok(&self, body: &Value) -> TestResult<Value> {
        self.send(body, &self.writer, StatusCode::OK).await
    }
    async fn denied(&self, body: &Value) -> TestResult {
        self.send(body, &self.writer, StatusCode::FORBIDDEN).await?;
        Ok(())
    }
    async fn upload(&self, bytes: &[u8]) -> TestResult<String> {
        Ok(save_report(&self.client, &format!("{}/objects", self.base), &self.writer, bytes)
            .await?
            .object_id)
    }
}

fn new_review(name: &str, module: &str, id: &str) -> Value {
    json!({"name":name,"action":{"kind":"open","artifact":id,"module":module,
        "objective":"Count packages <img src=x> for this snapshot"}})
}

fn show(name: &str) -> Value {
    json!({"name":name,"action":{"kind":"show"}})
}

fn step(report: &Value, action: Value) -> Value {
    let mut edit = json!({"name":report["name"],"revision":report["revision"],"run_id":report["review"]["run"]["task"]["run_id"]});
    edit["action"] = action;
    edit
}

fn select() -> Value {
    json!({"kind":"select","module":"cargo_lock"})
}
fn collect(id: &str) -> Value {
    json!({"kind":"collect","revision":id})
}
fn assess(record: &Value) -> Value {
    json!({"kind":"evaluate","citation":record["review"]["citation"],"assessment":"Inventory examined. token=fixture-private-error"})
}
fn resolve() -> Value {
    json!({"kind":"close","outcome":"achieved","reason":"Count supported by the retained inventory"})
}

async fn imported(lane: &Lane, id: &str, link: &Value) -> TestResult {
    let mut opening = new_review("bill", "cyclone_dx", id);
    opening["action"]["linked_run"] = link.clone();
    let run = lane.ok(&opening).await?;
    let choice = lane.ok(&step(&run, json!({"kind":"select","module":"cyclone_dx"}))).await?;
    let read = lane.ok(&step(&choice, collect(id))).await?;
    let observed = &read["events"][2]["observed"];
    assert_eq!(observed["origin"], "imported_bom");
    assert_eq!(observed["packages"], 0);
    assert!(read["review"]["citation"].is_string());
    let evaluated = lane.ok(&step(&read, assess(&read))).await?;
    let closed = lane.ok(&step(&evaluated, resolve())).await?;
    assert_eq!(closed["review"]["outcome"], "achieved");
    assert_eq!(closed["events"][0]["action"]["linked_run"], *link);
    assert!(!closed.to_string().contains("fixture-private-error"));
    Ok(())
}

async fn gaps(lane: &Lane, id: &str) -> TestResult {
    let run = lane.ok(&new_review("gaps", "cargo_lock", id)).await?;
    let choice = lane.ok(&step(&run, select())).await?;
    let gap = lane.ok(&step(&choice, collect(&"f".repeat(64)))).await?;
    assert_eq!(gap["review"]["gap"], "Input revision mismatch");
    let again = lane
        .ok(&step(&gap, json!({"kind":"detour","reason":"Request the original record"})))
        .await?;
    let choice = lane.ok(&step(&again, select())).await?;
    let skipped =
        lane.ok(&step(&choice, json!({"kind":"gap","reason":"Input incomplete"}))).await?;
    let evaluated = lane.ok(&step(&skipped, assess(&skipped))).await?;
    lane.denied(&step(&evaluated, resolve())).await?;
    let end = lane
        .ok(&step(&evaluated, json!({"kind":"close","outcome":"unmet","reason":"Missing data"})))
        .await?;
    assert_eq!(end["review"]["outcome"], "unmet");
    assert_eq!(end["events"][3]["action"]["reason"], "Request the original record");
    let run = lane.ok(&new_review("paused", "cargo_lock", id)).await?;
    let end = lane
        .ok(&step(
            &run,
            json!({"kind":"close","outcome":"interrupted","reason":"Stopped by operator"}),
        ))
        .await?;
    assert_eq!(end["review"]["outcome"], "interrupted");
    Ok(())
}

async fn concurrent(lane: &Lane, id: &str, pool: &sqlx::PgPool) -> TestResult {
    let run = lane.ok(&new_review("race", "cargo_lock", id)).await?;
    sqlx::query(
        "ALTER TABLE team_review_events ADD CONSTRAINT fixture_stop CHECK (name <> 'race' OR sequence < 2)"
    ).execute(pool).await?;
    lane.send(&step(&run, select()), &lane.writer, StatusCode::INTERNAL_SERVER_ERROR).await?;
    assert_eq!(lane.ok(&show("race")).await?["events"], run["events"]);
    sqlx::query("ALTER TABLE team_review_events DROP CONSTRAINT fixture_stop")
        .execute(pool)
        .await?;
    let a = step(&run, select());
    let b = step(&run, json!({"kind":"follow_up","reason":"A separate objective"}));
    let mut transaction = pool.begin().await?;
    sqlx::query("LOCK TABLE team_review_events IN SHARE MODE").execute(&mut *transaction).await?;
    let send = |body: Value| {
        lane.client
            .post(format!("{}/reviews", lane.base))
            .bearer_auth(&lane.writer)
            .json(&body)
            .send()
    };
    let first = tokio::spawn(send(a.clone()));
    let second = tokio::spawn(send(b.clone()));
    tokio::time::timeout(Duration::from_secs(3),async{
        loop {
            let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_locks WHERE relation='team_review_events'::regclass AND NOT granted)").fetch_one(pool).await?;
            if waiting {break}
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        Ok::<(),sqlx::Error>(())
    }).await??;
    transaction.rollback().await?;
    let left = first.await??;
    let right = second.await??;
    let (winner, other, request) =
        if left.status().is_success() { (left, right, a) } else { (right, left, b) };
    assert_eq!(winner.status(), StatusCode::OK);
    assert_eq!(other.status(), StatusCode::CONFLICT);
    drop(winner);
    let current = lane.ok(&show("race")).await?;
    assert_eq!(current["revision"], 2);
    let interrupted =
        step(&current, json!({"kind":"close","outcome":"interrupted","reason":"End race"}));
    let end = lane.ok(&interrupted).await?;
    assert_eq!(end["revision"], 3);
    let retry = lane.ok(&request).await?;
    assert_eq!(retry["revision"], 2);
    assert_eq!(retry["events"], current["events"]);
    assert_eq!(lane.ok(&show("race")).await?["events"], end["events"]);
    Ok(())
}

async fn project_boundary(lane: &Lane, id: &str) -> TestResult<Value> {
    let open = new_review("sample", "cargo_lock", id);
    let reader = "a".repeat(32);
    lane.send(&open, &reader, StatusCode::FORBIDDEN).await?;
    let opened = lane.ok(&open).await?;
    let beta = "d".repeat(32);
    lane.send(&show("sample"), &beta, StatusCode::NOT_FOUND).await?;
    let other = save_report(&lane.client, &format!("{}/objects", lane.base), &beta, LOCK).await?;
    assert_eq!(other.object_id, id);
    let second = lane.send(&open, &beta, StatusCode::OK).await?;
    assert_ne!(second["review"]["run"], opened["review"]["run"]);
    assert_eq!(opened["review"]["stage"], "select");
    lane.denied(&step(&opened, collect(id))).await?;
    lane.denied(&step(&opened, json!({"kind":"select","module":"runtime"}))).await?;
    let pending = lane
        .ok(&step(
            &opened,
            json!({"kind":"follow_up","reason":"Consider the imported inventory separately"}),
        ))
        .await?;
    assert_eq!(pending["revision"], 2);
    assert_eq!(pending["review"]["run"], opened["review"]["run"]);
    assert!(pending["events"][1]["denial"].is_string());
    assert!(pending["events"][2]["denial"].is_string());
    Ok(pending)
}

async fn view(lane: &Lane, closed: &Value) -> TestResult<String> {
    let address = format!("{}/reviews/sample/{}", lane.base, closed["revision"]);
    assert_eq!(lane.client.get(&address).send().await?.status(), StatusCode::UNAUTHORIZED);
    let response = lane.client.get(&address).bearer_auth("a".repeat(32)).send().await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert!(response.headers()["content-security-policy"]
        .to_str()?
        .contains("frame-ancestors 'none'"));
    let html = response.text().await?;
    assert!(!html.contains("<img"));
    assert!(html.contains("&lt;img src=x&gt;"));
    assert!(!html.contains("fixture-private-error"));
    assert!(html.contains("2 entries"));
    assert!(html.contains("Achieved"));
    assert!(html.contains("Denied"));
    assert!(html.contains(
        closed["review"]["citation"].as_str().ok_or_else(|| other_error("citation missing"))?
    ));
    let mut earlier = show("sample");
    earlier["revision"] = json!(1);
    let early = lane.ok(&earlier).await?;
    assert_eq!(early["events"].as_array().map(Vec::len), Some(1));
    assert_eq!(early["eligible"], json!(["show"]));
    Ok(html)
}
fn command(path: &Path, token: &str, name: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_scorchkit"));
    command
        .arg("--config")
        .arg(path)
        .arg("review")
        .arg(name)
        .env("SCORCHKIT_TEAM_REVIEW_TOKEN", token)
        .kill_on_drop(true);
    command
}

#[cfg(feature = "mcp")]
async fn managed_client(path: &Path, id: &str) -> TestResult<Value> {
    use rmcp::{model::CallToolRequestParams as Call, ServiceExt};
    use std::process::Stdio;
    async fn invoke(
        client: &rmcp::service::Peer<rmcp::RoleClient>,
        body: &Value,
        rejected: bool,
    ) -> TestResult<Value> {
        let params = serde_json::from_value(json!({"request_json":body.to_string()}))?;
        let result = client.call_tool(Call::new("review_step").with_arguments(params)).await?;
        assert_eq!(result.is_error == Some(true), rejected, "{result:?}");
        result.structured_content.ok_or_else(|| other_error("missing review response").into())
    }
    let tools = tempfile::tempdir()?;
    let marker = tools.path().join("invoked");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let hint = tools.path().join("syft");
        std::fs::write(&hint, "#!/bin/sh\n: > \"$REVIEW_MARKER\"\n")?;
        std::fs::set_permissions(hint, std::fs::Permissions::from_mode(0o700))?;
    }
    let mut child = command(path, &"b".repeat(32), "sample")
        .env("PATH", tools.path())
        .env("REVIEW_MARKER", &marker)
        .arg("--managed")
        .arg(id)
        .args(["--module", "cargo_lock"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let client = ()
        .serve((
            child.stdout.take().ok_or_else(|| other_error("stdout missing"))?,
            child.stdin.take().ok_or_else(|| other_error("stdin missing"))?,
        ))
        .await?;
    let mut tools = client
        .list_all_tools()
        .await?
        .into_iter()
        .map(|tool| tool.name.to_string())
        .collect::<Vec<_>>();
    tools.sort();
    assert_eq!(tools, ["review_catalog", "review_step"]);
    let (release, mut observed) = host_inventory::observe()?;
    observed["managed_stdio"] = json!({"complete": true, "tools": tools});
    observed["steps"] = json!([{"workflow":"managed-review","transport":"managed_stdio","operation":"review_catalog"}]);
    let checked = host_inventory::compare(&release, &observed, true)?;
    assert_eq!(checked["managed_stdio"], "matched");
    assert_eq!(checked["steps"][0]["reason"], "published_read");
    for absent in ["list_modules", "shell", "object_write", "control_command"] {
        assert!(client.call_tool(Call::new(absent)).await.is_err());
    }
    let catalog = client
        .call_tool(Call::new("review_catalog"))
        .await?
        .structured_content
        .ok_or_else(|| other_error("catalog missing"))?;
    assert_eq!(catalog["artifact"], id);
    assert_eq!(catalog["available"], json!(["cargo_lock"]));
    assert_eq!(catalog["pinned_module"], "cargo_lock");
    assert_eq!(catalog["examples"][1]["action"]["module"], "cargo_lock");
    #[cfg(unix)]
    assert_eq!(catalog["modules"]["tools"][0]["installed"], true);
    assert_eq!(catalog["modules"]["tools"][1]["installed"], false);
    assert!(!marker.exists());
    assert_eq!(catalog["modules"]["tools"][0]["mode"], "import_only");
    assert_eq!(catalog["modules"]["tools"][0]["can_execute"], false);
    invoke(&client, &show("other"), true).await?;
    let prior = invoke(&client, &show("sample"), false).await?;
    assert_eq!(prior["revision"], 2);
    invoke(&client, &step(&prior, collect(id)), true).await?;
    let selected = invoke(&client, &step(&prior, select()), false).await?;
    let read = invoke(&client, &step(&selected, collect(id)), false).await?;
    assert_eq!(
        read["events"]
            .as_array()
            .and_then(|v| v.last())
            .ok_or_else(|| other_error("missing event"))?["observed"]["packages"],
        2
    );
    let mut wrong = assess(&read);
    wrong["citation"] = json!("b".repeat(64));
    invoke(&client, &step(&read, wrong), true).await?;
    let decided = invoke(&client, &step(&read, assess(&read)), false).await?;
    let closed = invoke(&client, &step(&decided, resolve()), false).await?;
    assert_eq!(closed["review"]["outcome"], "achieved");
    assert_eq!(closed["review"]["ledger"]["nodes"][0]["record"]["state"], "proven");
    assert!(!closed.to_string().contains("fixture-private-error"));
    client.cancel().await?;
    assert!(child.wait().await?.success());
    assert!(!marker.exists());
    Ok(closed)
}

#[cfg(not(feature = "mcp"))]
async fn managed_client(path: &Path, id: &str) -> TestResult<Value> {
    let config = AppConfig::load(Some(path))?;
    let bind = config
        .team
        .as_ref()
        .and_then(|team| team.bind)
        .ok_or_else(|| other_error("missing bind"))?;
    let (mut child, client) = start(path, bind).await?;
    let lane = Lane { client, base: format!("http://{bind}/v1/team"), writer: "b".repeat(32) };
    let before = lane.ok(&show("sample")).await?;
    let selected = lane.ok(&step(&before, select())).await?;
    let read = lane.ok(&step(&selected, collect(id))).await?;
    let decided = lane.ok(&step(&read, assess(&read))).await?;
    let closed = lane.ok(&step(&decided, resolve())).await?;
    child.kill().await?;
    Ok(closed)
}

async fn exports(path: &Path, expected: &Value) -> TestResult<String> {
    let mut html = String::new();
    for format in ["json", "html", "terminal"] {
        let result =
            command(path, &"a".repeat(32), "sample").arg("--output").arg(format).output().await?;
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        let report = String::from_utf8(result.stdout)?;
        assert!(!report.contains("fixture-private-error"));
        assert!(report.contains(
            expected["review"]["citation"]
                .as_str()
                .ok_or_else(|| other_error("missing citation"))?
        ));
        match format {
            "json" => {
                assert_eq!(serde_json::from_str::<Value>(&report)?["events"], expected["events"]);
            }
            "html" => html = report.trim().to_string(),
            _ => assert!(report.contains("Achieved") && report.contains("Denied")),
        }
    }
    Ok(html)
}

async fn observation(config: &AppConfig, alpha: &str, beta: &str) -> TestResult<(Value, Value)> {
    async fn seed(service: &TeamService, token: &str, url: &str) -> TestResult<Value> {
        let session = service.authenticate(token).ok_or_else(|| other_error("binding missing"))?;
        let (finding, scans) = evidence_ownership::record_observations(
            url,
            &session,
            &["2026-01-03T00:00:00Z", "2026-01-04T00:00:00Z"],
        )
        .await?;
        let pool = scorchkit::storage::connect(url).await?;
        let (observation,identity):(Uuid,String)=sqlx::query_as("SELECT id,evidence_identity FROM finding_evidence WHERE tracked_finding_id=$1 AND scan_id=$2").bind(finding).bind(scans[0]).fetch_one(&pool).await?;
        pool.close().await;
        Ok(
            json!({"kind":"reopen","reason":"A new observation needs review","observation":observation,"identity":identity,"finding":finding,"scan":scans[0]}),
        )
    }
    let service = TeamService::from_app_config(Arc::new(config.clone())).await?;
    let owned = seed(&service, &"a".repeat(32), alpha).await?;
    let other = seed(&service, &"d".repeat(32), beta).await?;
    assert_eq!(owned["identity"], other["identity"]);
    Ok((owned, other))
}

async fn history_boundaries(
    lane: &Lane,
    closed: &Value,
    proofs: (Value, Value),
    pool: &sqlx::PgPool,
    id: &str,
) -> TestResult {
    let (owned, foreign) = proofs;
    lane.send(&step(closed, foreign), &lane.writer, StatusCode::NOT_FOUND).await?;
    let mut invalid = owned.clone();
    invalid["scan"] = json!(Uuid::new_v4());
    lane.send(&step(closed, invalid), &lane.writer, StatusCode::NOT_FOUND).await?;
    let reopened = lane.ok(&step(closed, owned.clone())).await?;
    assert_eq!(reopened["review"]["stage"], "select");
    let selected = lane.ok(&step(&reopened, select())).await?;
    let read = lane.ok(&step(&selected, collect(id))).await?;
    let decided = lane.ok(&step(&read, assess(&read))).await?;
    let end = lane.ok(&step(&decided, resolve())).await?;
    lane.denied(&step(&end, owned)).await?;
    let retained = lane.ok(&show("sample")).await?;
    assert_eq!(retained["revision"], end["revision"]);
    assert!(sqlx::query("DELETE FROM team_review_events WHERE name='sample'")
        .execute(pool)
        .await
        .is_err());
    assert!(sqlx::query("UPDATE team_review_events SET revision=1 WHERE name='sample'")
        .execute(pool)
        .await
        .is_err());
    // Even an owner-written extra row cannot impersonate the next committed step.
    let forged=sqlx::query(
        "INSERT INTO team_review_events(name,run_id,sequence,revision,accepted,artifact,digest,document)
         SELECT name,run_id,sequence+1,revision+1,true,artifact,digest,document || decode('20','hex')
         FROM team_review_events WHERE name='race' AND sequence=3"
    ).execute(pool).await?;
    assert_eq!(forged.rows_affected(), 1);
    lane.send(&show("race"), &lane.writer, StatusCode::CONFLICT).await?;
    expire_report(pool, id).await?;
    lane.send(&show("sample"), &lane.writer, StatusCode::NOT_FOUND).await?;
    let response = lane
        .client
        .post(format!("{}/retention", lane.base))
        .bearer_auth("c".repeat(32))
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(lane.upload(LOCK).await?, id);
    lane.send(&show("sample"), &lane.writer, StatusCode::NOT_FOUND).await?;
    let fresh = lane.ok(&new_review("sample", "cargo_lock", id)).await?;
    assert_ne!(fresh["review"]["run"]["task"]["run_id"], closed["review"]["run"]["task"]["run_id"]);
    Ok(())
}

pub async fn exercise(base: &AppConfig, bind: SocketAddr, alpha: &str, beta: &str) -> TestResult {
    let root = tempfile::tempdir()?;
    let path = root.path().join("review.toml");
    let mut config = base.clone();
    let team = config.team.as_mut().ok_or_else(|| other_error("team config missing"))?;
    for cell in &mut team.cells {
        cell.engagement.policy.capabilities.insert(Capability::CodeScan);
    }
    team.bindings[3].role = super::TeamRoleV1::Operator;
    std::fs::write(&path, toml::to_string(&config)?)?;
    let writer = "b".repeat(32);
    let pool = scorchkit::storage::connect(alpha).await?;
    let (mut child, client) = start(&path, bind).await?;
    let lane = Lane { client, base: format!("http://{bind}/v1/team"), writer: writer.clone() };
    let id = lane.upload(LOCK).await?;
    let bom = lane.upload(BOM).await?;
    let pending = Box::pin(project_boundary(&lane, &id)).await?;
    Box::pin(imported(&lane, &bom, &pending["review"]["run"]["task"]["run_id"])).await?;
    Box::pin(gaps(&lane, &id)).await?;
    Box::pin(concurrent(&lane, &id, &pool)).await?;
    child.kill().await?;
    assert!(tokio::net::TcpStream::connect(bind).await.is_err());

    let restricted = root.path().join("restricted.toml");
    std::fs::write(&restricted, toml::to_string(base)?)?;
    let (mut revoked, client) = start(&restricted, bind).await?;
    let limited = Lane { client, base: lane.base.clone(), writer: writer.clone() };
    limited.denied(&step(&pending, select())).await?;
    let mut requested = new_review("ungranted", "cargo_lock", &id);
    requested["action"]["linked_run"] = pending["review"]["run"]["task"]["run_id"].clone();
    limited.denied(&requested).await?;
    limited.send(&show("ungranted"), &writer, StatusCode::NOT_FOUND).await?;
    let state = limited.ok(&show("sample")).await?;
    assert_eq!(state["eligible"], json!(["show"]));
    assert_eq!(state["revision"], 2);
    revoked.kill().await?;

    let closed =
        tokio::time::timeout(Duration::from_secs(20), Box::pin(managed_client(&path, &id)))
            .await??;
    let html = Box::pin(exports(&path, &closed)).await?;
    #[cfg(feature = "mcp")]
    snapshot(&html, &closed)?;
    let proofs = Box::pin(observation(&config, alpha, beta)).await?;
    let (mut restarted, client) = start(&path, bind).await?;
    let second = Lane { client, base: lane.base, writer };
    assert_eq!(Box::pin(view(&second, &closed)).await?, html);
    Box::pin(history_boundaries(&second, &closed, proofs, &pool, &id)).await?;
    restarted.kill().await?;
    pool.close().await;
    Ok(())
}
/// Pin all rendered output except the disposable cell's identities and clock.
#[cfg(feature = "mcp")]
fn snapshot(html: &str, response: &Value) -> TestResult {
    let task = &response["review"]["run"]["task"];
    let mut stable = html.to_owned();
    for (field, value) in [
        (&task["run_id"], "1".repeat(64)),
        (&task["engagement_id"], "7f7202f4-9620-43f0-9e14-075099545d6f".to_string()),
        (&response["events"][0]["expires"], "2027-01-15T12:00:00Z".to_string()),
    ] {
        stable = stable.replace(field.as_str().ok_or_else(|| other_error("field absent"))?, &value);
    }
    for (index, event) in response["events"]
        .as_array()
        .ok_or_else(|| other_error("events absent"))?
        .iter()
        .enumerate()
    {
        let at = event["at"].as_str().ok_or_else(|| other_error("time missing"))?;
        stable = stable.replacen(at, &format!("2026-12-16T12:{index:02}:00Z"), 1);
    }
    assert_eq!(stable, include_str!("../fixtures/console/review.html").trim());
    Ok(())
}

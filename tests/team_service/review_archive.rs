//! Save a paused review through the team HTTP API and read it after the CLI process exits.

use std::{error::Error, net::SocketAddr, path::Path, time::Duration};

use reqwest::{header, Client, StatusCode};
use scorchkit::config::AppConfig;
use scorchkit::control_contract::{TeamObjectKindV1, TeamObjectViewV1};
use scorchkit::engine::observation::sha256_hex;
use scorchkit::{
    compile_exploration_ledger, ExplorationLedger, ExplorationLedgerInput, ExplorationNode,
    ExplorationRunState, ExplorationValidationError,
};
use tokio::process::{Child, Command};
use uuid::Uuid;

use super::other_error;

pub async fn start(config: &Path, bind: SocketAddr) -> Result<(Child, Client), Box<dyn Error>> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_scorchkit"))
        .arg("--config")
        .arg(config)
        .arg("team-api")
        .kill_on_drop(true)
        .spawn()?;
    let mut headers = header::HeaderMap::new();
    headers.insert(header::HOST, header::HeaderValue::from_static("security.example.test"));
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .default_headers(headers)
        .build()?;
    let url = format!("http://{bind}/v1/team/description");
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(status) = child.try_wait()? {
                return Err(
                    other_error(format!("team API exited during startup ({status})")).into()
                );
            }
            match client.get(&url).send().await {
                Ok(response) if response.status() == StatusCode::UNAUTHORIZED => return Ok(()),
                Ok(response) => {
                    return Err(other_error(format!(
                        "unexpected team API readiness status {}",
                        response.status()
                    ))
                    .into())
                }
                Err(error) if error.is_connect() => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(error) => return Err(Box::<dyn Error>::from(error)),
            }
        }
    })
    .await??;
    Ok((child, client))
}

fn upload(client: &Client, base: &str, writer: &str, bytes: &[u8]) -> reqwest::RequestBuilder {
    client
        .put(format!("{base}/report"))
        .bearer_auth(writer)
        .header("x-scorchkit-request-id", Uuid::new_v4().to_string())
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(bytes.to_vec())
}

pub async fn save_report(
    client: &Client,
    base: &str,
    writer: &str,
    bytes: &[u8],
) -> Result<TeamObjectViewV1, Box<dyn Error>> {
    let response = upload(client, base, writer, bytes).send().await?;
    assert_eq!(response.status(), StatusCode::CREATED);
    Ok(response.json().await?)
}

pub async fn expire_report(
    pool: &sqlx::PgPool,
    object_id: &str,
) -> Result<time::OffsetDateTime, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE team_objects SET created_at = now() - interval '2 days',
         expires_at = now() - interval '1 day' WHERE object_id = $1 RETURNING expires_at",
    )
    .bind(object_id)
    .fetch_one(pool)
    .await
}

async fn check_expiration(
    client: &Client,
    base: &str,
    database_url: &str,
    credentials: (&str, &str),
    bytes: &[u8],
    original: &TeamObjectViewV1,
    revised: &TeamObjectViewV1,
) -> Result<(), Box<dyn Error>> {
    let (writer, administrator) = credentials;
    let pool = scorchkit::storage::connect(database_url).await?;
    let deadline = expire_report(&pool, &original.object_id).await?;
    let read = |object_id: &str| {
        client
            .get(format!("{base}/objects/{object_id}"))
            .bearer_auth(writer)
            .header("x-scorchkit-request-id", Uuid::new_v4().to_string())
    };
    let objects = format!("{base}/objects");
    assert_eq!(read(&original.object_id).send().await?.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let current = read(&revised.object_id).send().await?.error_for_status()?.bytes().await?;
    assert_eq!(sha256_hex(&current), revised.object_id);
    assert_eq!(
        upload(client, &objects, writer, bytes).send().await?.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let after_retry: time::OffsetDateTime =
        sqlx::query_scalar("SELECT expires_at FROM team_objects WHERE object_id = $1")
            .bind(&original.object_id)
            .fetch_one(&pool)
            .await?;
    assert_eq!(after_retry, deadline);
    expire_report(&pool, &revised.object_id).await?;
    let cleanup: serde_json::Value = client
        .post(format!("{base}/retention"))
        .bearer_auth(administrator)
        .header("x-scorchkit-request-id", Uuid::new_v4().to_string())
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(cleanup["removed"], 2);
    for id in [&original.object_id, &revised.object_id] {
        assert_eq!(read(id).send().await?.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
    let recreated = save_report(client, &objects, writer, bytes).await?;
    assert_eq!(recreated.object_id, original.object_id);
    assert!(recreated.created_at > deadline.try_into()?);
    assert!(recreated.expires_at > recreated.created_at);
    assert_eq!(
        read(&original.object_id).send().await?.error_for_status()?.bytes().await?.as_ref(),
        bytes
    );
    pool.close().await;
    Ok(())
}

pub async fn check(
    config: &AppConfig,
    bind: SocketAddr,
    writer: &str,
    reader: &str,
    other_cell_reader: &str,
    administrator: &str,
    database_url: &str,
) -> Result<(), Box<dyn Error>> {
    let input: ExplorationLedgerInput = serde_json::from_value(serde_json::json!({
        "run_state": "paused",
        "nodes": [
            {"kind": "goal", "record": {"id":"review", "state":"open", "statement":"Review the saved report"}},
            {"kind": "hypothesis", "record": {"id":"question", "goal_id":"review", "state":"open",
                "statement":"Does the report identify its source?",
                "transitions":[{"sequence":0, "to":"open", "reason":"Source still needs review"}]}}
        ],
        "edges": [{"from":"review","relation":"spawns","to":"question"}],
        "coverage_requirements": [{"surface":"report","risk_area":"provenance"}],
        "coverage_entries": []
    }))?;
    let review = compile_exploration_ledger(input)?;
    let bytes = serde_json::to_vec(&review)?;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("scorchkit.toml");
    std::fs::write(&path, toml::to_string(config)?)?;
    let (mut first, client) = start(&path, bind).await?;
    let team_base = format!("http://{bind}/v1/team");
    let base = format!("{team_base}/objects");
    let view = save_report(&client, &base, writer, &bytes).await?;
    assert_eq!(view.kind, TeamObjectKindV1::Report);
    assert_eq!(view.object_id, sha256_hex(&bytes));
    first.kill().await?;
    drop(client);

    let (mut second, client) = start(&path, bind).await?;
    let get = |token: &str, object_id: &str| {
        client
            .get(format!("{base}/{object_id}"))
            .bearer_auth(token)
            .header("x-scorchkit-request-id", Uuid::new_v4().to_string())
    };
    let foreign = get(other_cell_reader, &view.object_id).send().await?;
    let missing = get(other_cell_reader, &"0".repeat(64)).send().await?;
    assert_eq!(foreign.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(foreign.status(), missing.status());
    assert_eq!(foreign.bytes().await?, missing.bytes().await?);
    let response = get(reader, &view.object_id).send().await?.error_for_status()?;
    assert_eq!(response.headers()["x-scorchkit-object-id"], view.object_id.as_str());
    let restored = response.bytes().await?;
    assert_eq!(restored.as_ref(), bytes);
    assert_eq!(sha256_hex(&restored), view.object_id);
    let prior = ExplorationLedger::from_json_bytes(&restored, &review.schema, &review.identity)?;
    assert_eq!(prior, review);
    let mut edit = prior.begin_revision()?;
    edit.input.run_state = ExplorationRunState::Running;
    let resumed = edit.finish()?;
    assert_eq!(resumed.run_state, ExplorationRunState::Running);
    assert_ne!(resumed.identity, prior.identity);
    let mut rewrite = resumed.begin_revision()?;
    let goal = rewrite
        .input
        .nodes
        .iter_mut()
        .find_map(|node| match node {
            ExplorationNode::Goal(goal) => Some(goal),
            _ => None,
        })
        .ok_or_else(|| other_error("expected a goal in the archived review"))?;
    goal.statement = "Review a different report".into();
    assert_eq!(rewrite.finish(), Err(ExplorationValidationError::History));
    let revised_bytes = serde_json::to_vec(&resumed)?;
    let revised = save_report(&client, &base, writer, &revised_bytes).await?;
    assert_ne!(revised.object_id, view.object_id);
    let response = get(reader, &revised.object_id).send().await?.error_for_status()?;
    assert_eq!(response.headers()["x-scorchkit-object-id"], revised.object_id.as_str());
    let stored = response.bytes().await?;
    assert_eq!(sha256_hex(&stored), revised.object_id);
    let reopened = ExplorationLedger::from_json_bytes(&stored, &resumed.schema, &resumed.identity)?;
    assert_eq!(reopened, resumed);
    reopened.validate_history_since(&prior)?;
    assert_eq!(
        get(reader, &view.object_id).send().await?.error_for_status()?.bytes().await?,
        bytes
    );
    assert_eq!(save_report(&client, &base, writer, &bytes).await?, view);
    Box::pin(archive_audit::check(&client, &team_base, reader, administrator, &view)).await?;
    check_expiration(
        &client,
        &team_base,
        database_url,
        (writer, administrator),
        &bytes,
        &view,
        &revised,
    )
    .await?;
    second.kill().await?;
    Ok(())
}

#[path = "archive_audit.rs"]
mod archive_audit;

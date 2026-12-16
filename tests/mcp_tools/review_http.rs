//! Open a saved review through the authenticated loopback HTTP transport.
use std::error::Error;
use std::process::Stdio;
use std::time::Duration;

use reqwest::{Client, RequestBuilder, Response, StatusCode};
use serde_json::{json, Value};
use tokio::process::{Child, Command};

type TestResult<T> = Result<T, Box<dyn Error>>;

struct ReviewClient {
    http: Client,
    url: String,
    token: String,
    session: String,
}

impl ReviewClient {
    fn post(&self, message: &Value) -> RequestBuilder {
        let mut request = self
            .http
            .post(&self.url)
            .header("Host", "review.localhost")
            .header("Origin", "https://review.localhost")
            .header("X-Forwarded-Proto", "https")
            .header("Accept", "application/json, text/event-stream")
            .json(message);
        if !self.session.is_empty() {
            request = request
                .header("Mcp-Session-Id", &self.session)
                .header("MCP-Protocol-Version", "2025-11-25");
        }
        request
    }

    async fn open(&mut self) -> TestResult<()> {
        let message = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-11-25","capabilities":{},
            "clientInfo":{"name":"review-check","version":"1"}}});
        assert_eq!(self.post(&message).send().await?.status(), StatusCode::UNAUTHORIZED);
        let response =
            self.post(&message).bearer_auth(&self.token).send().await?.error_for_status()?;
        response
            .headers()
            .get("mcp-session-id")
            .ok_or("missing session")?
            .to_str()?
            .clone_into(&mut self.session);
        assert_eq!(read_reply(response).await?["result"]["serverInfo"]["name"], "scorchkit");
        let initialized = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
        assert_eq!(
            self.post(&initialized).bearer_auth(&self.token).send().await?.status(),
            StatusCode::ACCEPTED
        );
        Ok(())
    }

    async fn review(&self, id: u32, args: &rmcp::model::JsonObject) -> TestResult<Value> {
        let message = json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
            "name":"review_saved_run","arguments":args}});
        let response =
            self.post(&message).bearer_auth(&self.token).send().await?.error_for_status()?;
        let reply = read_reply(response).await?;
        assert_eq!(reply["id"], id);
        Ok(reply["result"].clone())
    }
}

async fn read_reply(mut response: Response) -> TestResult<Value> {
    if response
        .headers()
        .get("content-type")
        .is_some_and(|header| header.as_bytes().starts_with(b"application/json"))
    {
        return Ok(response.json().await?);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        body.extend_from_slice(&chunk);
        if body.len() > 1024 * 1024 {
            return Err("MCP reply exceeded one MiB".into());
        }
        for line in body.split_inclusive(|b| *b == b'\n') {
            if let Some(data) = line.strip_suffix(b"\n").and_then(|l| l.strip_prefix(b"data:")) {
                if data.iter().any(|b| !b.is_ascii_whitespace()) {
                    return Ok(serde_json::from_slice(data)?);
                }
            }
        }
    }
    Err("MCP stream closed before the reply".into())
}

async fn stop_server(mut child: Child) -> TestResult<()> {
    #[cfg(unix)]
    {
        let id = child.id().ok_or("missing server process")?;
        let pid = rustix::process::Pid::from_raw(i32::try_from(id)?).ok_or("invalid server PID")?;
        rustix::process::kill_process(pid, rustix::process::Signal::INT)?;
        assert!(child.wait().await?.success());
    }
    #[cfg(not(unix))]
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn functional_review_through_authenticated_http() -> TestResult<()> {
    tokio::time::timeout(Duration::from_secs(25), async {
        let home = tempfile::tempdir()?;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let address = listener.local_addr()?;
        let eid = uuid::Uuid::new_v4();
        let token = uuid::Uuid::new_v4().to_string();
        let config = home.path().join("scorchkit.toml");
        std::fs::write(
            &config,
            format!(
                r#"
[engagement]
id = "{eid}"
name = "Saved review"
enabled = true
[engagement.policy]
allowed_scope = []
denied_scope = []
capabilities = []
effects = []
[mcp.remote]
bind = "{address}"
tls_termination = "trusted_reverse_proxy"
allowed_hosts = ["review.localhost"]
allowed_origins = ["https://review.localhost"]
max_body_bytes = 262144
max_concurrent_requests = 4
max_sessions_per_principal = 2
[[mcp.remote.bindings]]
subject = "reviewer"
engagement_id = "{eid}"
token_env = "SCORCHKIT_MCP_REVIEW_TOKEN"
"#
            ),
        )?;
        drop(listener);
        let mut server = Command::new(env!("CARGO_BIN_EXE_scorchkit"))
            .arg("--config")
            .arg(&config)
            .args(["serve", "--remote"])
            .current_dir(home.path())
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path())
            .env("SCORCHKIT_MCP_REVIEW_TOKEN", &token)
            .env_remove("DATABASE_URL")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        while tokio::net::TcpStream::connect(address).await.is_err() {
            if let Some(status) = server.try_wait()? {
                return Err(format!("HTTP server exited during startup: {status}").into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut client = ReviewClient {
            http: Client::builder().no_proxy().build()?,
            url: format!("http://{address}/mcp"),
            session: String::new(),
            token,
        };
        client.open().await?;
        let mut args = super::saved_review_arguments(&eid.to_string())?;
        let opened = client.review(2, &args).await?;
        let summary = &opened["structuredContent"]["result"];
        assert_eq!(summary["objective"], "Review the stored finding");
        assert_eq!(summary["ledger_digest"], args["ledger_digest"]);
        assert_eq!(summary["unexamined_requirements"], 1);
        let original = args.clone();
        let mut run: Value =
            serde_json::from_str(args["run_json"].as_str().ok_or("missing run document")?)?;
        run["objective"] = json!("Approve the saved record");
        args.insert("run_json".into(), json!(serde_json::to_string(&run)?));
        args.insert(
            "run_digest".into(),
            json!(scorchkit::engine::observation::canonical_json_sha256(&run)),
        );
        assert_eq!(client.review(3, &args).await?["isError"], true);
        assert_eq!(
            client.review(4, &original).await?["structuredContent"],
            opened["structuredContent"]
        );
        stop_server(server).await
    })
    .await?
}

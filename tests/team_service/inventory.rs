//! Distinguish observed installation paths, imported package lists and unusable inputs.
use super::{
    assess, collect, new_review, other_error, resolve, show, start, step, AppConfig, Capability,
    Lane, SocketAddr, TestResult,
};
use serde_json::{json, Value};

const NPM: &[u8] = br#"{"lockfileVersion":3,"packages":{
    "":{"name":"orchard"},"packages/a":{"name":"a"},
    "node_modules/a":{"link":true,"resolved":"packages/a"},
    "node_modules/@test/b":{"version":"1.0.0"},
    "node_modules/a/node_modules/b":{"version":"2.0.0"},
    "packages/a/node_modules/b":{"version":"3.0.0"}
}}"#;
const SPDX: &[u8] = br#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[
    {"name":"apple","SPDXID":"SPDXRef-a"},{"name":"apple","SPDXID":"SPDXRef-b"}
]}"#;

async fn count(
    lane: &Lane,
    name: &str,
    module: &str,
    bytes: &[u8],
    expected: Option<usize>,
) -> TestResult<Value> {
    let id = lane.upload(bytes).await?;
    let run = lane.ok(&new_review(name, module, &id)).await?;
    let selected = lane.ok(&step(&run, json!({"kind":"select","module":module}))).await?;
    let read = lane.ok(&step(&selected, collect(&id))).await?;
    let obs = &read["events"][2]["observed"];
    if let Some(n) = expected {
        assert_eq!(obs["packages"], n, "{name}");
        let (origin, caption) = if module == "npm_lock" {
            ("observed_npm_lockfile", "Observed npm installation paths")
        } else {
            ("imported_spdx", "Imported SPDX package list")
        };
        assert_eq!(obs["origin"], origin);
        assert_eq!(obs["citation"], read["review"]["citation"]);
        assert!(obs["citation"].is_string());
        let assessed = lane.ok(&step(&read, assess(&read))).await?;
        let end = lane.ok(&step(&assessed, resolve())).await?;
        let html = lane
            .client
            .get(format!("{}/reviews/{name}/5", lane.base))
            .bearer_auth(&lane.writer)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        assert!(html.contains(caption) && html.contains(&format!("{n} entries")));
        assert_eq!(end["review"]["outcome"], "achieved");
        return Ok(end);
    }
    assert!(obs.is_null() && read["review"]["citation"].is_null(), "{name}");
    assert!(read["review"]["gap"].is_string());
    let assessed = lane.ok(&step(&read, assess(&read))).await?;
    lane.denied(&step(&assessed, resolve())).await?;
    Ok(assessed)
}

async fn malformed(lane: &Lane, module: &str, cases: &[&[u8]]) -> TestResult {
    for (i, bytes) in cases.iter().enumerate() {
        let name = format!("invalid-{i}");
        Box::pin(count(lane, &name, module, bytes, None)).await?;
    }
    Ok(())
}

#[cfg(feature = "mcp")]
async fn pin(
    path: &std::path::Path,
    id: &str,
    name: &str,
    module: &str,
    exists: bool,
) -> TestResult {
    use rmcp::{model::CallToolRequestParams as Call, ServiceExt};
    use std::process::Stdio;
    let mut child = super::command(path, &"b".repeat(32), name)
        .args(["--managed", id, "--module", module])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let client = ()
        .serve((
            child.stdout.take().ok_or_else(|| other_error("stdout absent"))?,
            child.stdin.take().ok_or_else(|| other_error("stdin absent"))?,
        ))
        .await?;
    let catalog = client
        .call_tool(Call::new("review_catalog"))
        .await?
        .structured_content
        .ok_or_else(|| other_error("catalog absent"))?;
    assert_eq!(catalog["available"], json!([module]));
    assert_eq!(catalog["examples"][1]["action"]["module"], module);
    assert_eq!(catalog["modules"]["npm_lock"]["capability"], "code-scan");
    assert_eq!(catalog["modules"]["spdx"]["capability"], "local-state");
    assert_eq!(catalog["modules"]["tools"][0]["imports"], json!(["cyclone_dx", "spdx"]));
    let body = if exists { show(name) } else { new_review(name, "spdx", id) };
    let params = serde_json::from_value(json!({"request_json":body.to_string()}))?;
    let response = client.call_tool(Call::new("review_step").with_arguments(params)).await?;
    assert_eq!(response.is_error, Some(true));
    assert!(response
        .structured_content
        .ok_or_else(|| other_error("denial absent"))?
        .to_string()
        .contains("managed session"));
    client.cancel().await?;
    assert!(child.wait().await?.success());
    Ok(())
}

pub async fn exercise(mut config: AppConfig, bind: SocketAddr) -> TestResult {
    let root = tempfile::tempdir()?;
    let path = root.path().join("inventory.toml");
    let original = root.path().join("limited.toml");
    std::fs::write(&original, toml::to_string(&config)?)?;
    let team = config.team.as_mut().ok_or_else(|| other_error("missing team"))?;
    team.cells[0].engagement.policy.capabilities.insert(Capability::CodeScan);
    team.bindings[3].role = crate::TeamRoleV1::Operator;
    std::fs::write(&path, toml::to_string(&config)?)?;
    let (mut child, client) = start(&path, bind).await?;
    let base = format!("http://{bind}/v1/team");
    let source = Lane { base: base.clone(), client: client.clone(), writer: "b".repeat(32) };
    let import = Lane { base: base.clone(), client, writer: "d".repeat(32) };
    let npm = Box::pin(count(&source, "npm", "npm_lock", NPM, Some(4))).await?;
    let id = npm["review"]["run"]["task"]["target_id"]
        .as_str()
        .ok_or_else(|| other_error("artifact absent"))?;
    Box::pin(count(
        &source,
        "empty",
        "npm_lock",
        br#"{"lockfileVersion":2,"packages":{"":{}}}"#,
        Some(0),
    ))
    .await?;
    Box::pin(malformed(&source,"npm_lock",&[
        br#"{"lockfileVersion":1,"packages":{"":{}}}"#,
        br#"{"lockfileVersion":3,"packages":{"":{},"node_modules/b":{"version":"1"},"node_modules/b":{"version":"2"}}}"#,
        br#"{"lockfileVersion":3,"packages":{"":{},"node_modules/../a":{"version":"1"}}}"#,
        br#"{"lockfileVersion":3,"packages":{"":{},"node_modules/@bad":{}}}"#,
        br#"{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"link":true}}}"#,
        br#"{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"2"}}}"#,
    ])).await?;
    let spdx = Box::pin(count(&import, "spdx", "spdx", SPDX, Some(2))).await?;
    Box::pin(count(
        &import,
        "empty",
        "spdx",
        br#"{"spdxVersion":"SPDX-2.2","SPDXID":"SPDXRef-DOCUMENT","packages":[]}"#,
        Some(0),
    ))
    .await?;
    Box::pin(malformed(&import,"spdx",&[
        br#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"name":"a","SPDXID":"SPDXRef-a"},{"name":"b","SPDXID":"SPDXRef-a"}]}"#,
        br#"{"spdxVersion":"SPDX-3.0","SPDXID":"SPDXRef-DOCUMENT","packages":[]}"#,
        br#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT"}"#,
        br#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"name":"a","SPDXID":"SPDXRef-DOCUMENT"}]}"#,
        br#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[["SPDXRef-a","a"]]}"#,
    ])).await?;
    child.kill().await?;
    #[cfg(feature = "mcp")]
    {
        Box::pin(pin(&path, id, "npm", "spdx", true)).await?;
        Box::pin(pin(&path, id, "fresh", "npm_lock", false)).await?;
        assert!(!super::command(&path, &"b".repeat(32), "npm")
            .args(["--managed", id, "--module", "unknown"])
            .output()
            .await?
            .status
            .success());
    }
    let (mut child, client) = start(&original, bind).await?;
    let limited = Lane { base: base.clone(), client: client.clone(), writer: source.writer };
    limited.denied(&new_review("fresh", "npm_lock", id)).await?;
    limited.send(&show("fresh"), &limited.writer, reqwest::StatusCode::NOT_FOUND).await?;
    assert_eq!(limited.ok(&show("npm")).await?["events"], npm["events"]);
    let reader = Lane { base, client, writer: import.writer };
    assert_eq!(reader.ok(&show("spdx")).await?["events"], spdx["events"]);
    child.kill().await?;
    Ok(())
}

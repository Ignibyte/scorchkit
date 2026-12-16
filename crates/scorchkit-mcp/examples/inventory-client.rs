//! Small, single-threaded reference client for the isolated inventory profile.
//! It has no file, credential, network or subprocess dependencies. Its only output
//! is the managed protocol. The trusted operator reads the committed record separately.
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};

type Result<T> = std::result::Result<T, &'static str>;
const MAX_REPLY: u64 = 2 * 1024 * 1024;

struct Stream<R, W> {
    input: R,
    output: W,
    id: u32,
}

impl<R: BufRead, W: Write> Stream<R, W> {
    fn send(&mut self, message: &Value) -> Result<()> {
        writeln!(self.output, "{message}")
            .and_then(|()| self.output.flush())
            .map_err(|_| "review stream unavailable")
    }

    fn call(&mut self, method: &str, params: &Value) -> Result<Value> {
        self.id += 1;
        self.send(&json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params}))?;
        let mut line = Vec::new();
        self.input
            .by_ref()
            .take(MAX_REPLY)
            .read_until(b'\n', &mut line)
            .map_err(|_| "read failed")?;
        if line.last() != Some(&b'\n') {
            return Err("incomplete or oversized response");
        }
        let mut reply: Value = serde_json::from_slice(&line).map_err(|_| "invalid response")?;
        if reply["jsonrpc"] != "2.0"
            || reply["id"] != self.id
            || reply.get("error").is_some()
            || !reply["result"].is_object()
        {
            return Err("unexpected response");
        }
        Ok(reply["result"].take())
    }

    fn tool(&mut self, name: &str, args: &Value) -> Result<Value> {
        let mut result = self.call("tools/call", &json!({"name":name,"arguments":args}))?;
        if result["isError"] == true || !result["structuredContent"].is_object() {
            return Err("review request rejected");
        }
        Ok(result["structuredContent"].take())
    }

    fn step(&mut self, request: &Value) -> Result<Value> {
        self.tool("review_step", &json!({"request_json":request.to_string()}))
    }

    fn inventory(&mut self) -> Result<()> {
        let init = self.call(
            "initialize",
            &json!({
                "protocolVersion":"2025-11-25","capabilities":{},
                "clientInfo":{"name":"inventory-client","version":env!("CARGO_PKG_VERSION")}
            }),
        )?;
        if init["serverInfo"]["name"] != "scorchkit-managed-review" {
            return Err("wrong service");
        }
        self.send(&json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}))?;
        let catalog = self.tool("review_catalog", &json!({}))?;
        let name = catalog["name"].as_str().ok_or("missing name")?;
        let artifact = catalog["artifact"].as_str().ok_or("missing digest")?;
        let module = catalog["pinned_module"].as_str().ok_or("module pin required")?;
        if catalog["available"] != json!([module]) {
            return Err("module unavailable");
        }
        let objective =
            catalog["modules"][module]["criterion"].as_str().ok_or("missing criterion")?;
        // An identical open is idempotent. Always read the current head before continuing.
        let opened = self.step(&json!({"name":name,"action":{"kind":"open","module":module,
            "artifact":artifact,"objective":objective}}))?;
        let run = opened["review"]["run"]["task"]["run_id"].as_str().ok_or("missing run")?;
        let mut record = self.step(&json!({"name":name,"run_id":run,"action":{"kind":"show"}}))?;
        for _ in 0..5 {
            let review = &record["review"];
            if record["name"] != name
                || review["module"] != module
                || review["run"]["task"]["target_id"] != artifact
                || review["run"]["task"]["run_id"] != run
            {
                return Err("binding changed");
            }
            let action = next_action(&record)?;
            let Some(action) = action else { return Ok(()) };
            if !record["eligible"]
                .as_array()
                .is_some_and(|actions| actions.contains(&action["kind"]))
            {
                return Err("step unavailable");
            }
            record = self.step(&json!({"name":name,"run_id":run,
                "revision":record["revision"],"action":action}))?;
        }
        Err("step budget reached")
    }
}

fn next_action(record: &Value) -> Result<Option<Value>> {
    let review = &record["review"];
    let citation = &review["citation"];
    let gap = review["gap"].is_string();
    let action = match review["stage"].as_str() {
        Some("select") => json!({"kind":"select","module":review["module"]}),
        Some("collect") => json!({"kind":"collect","revision":review["run"]["task"]["target_id"]}),
        Some("evaluate") if gap => {
            json!({"kind":"evaluate","assessment":"The input did not establish a count."})
        }
        Some("evaluate") if citation.is_string() => {
            let latest = record["events"]
                .as_array()
                .and_then(|events| events.iter().rev().find(|e| e["action"]["kind"] == "collect"))
                .ok_or("missing observation")?;
            let count = latest["observed"]["packages"].as_u64().ok_or("missing count")?;
            if latest["observed"]["citation"] != *citation {
                return Err("citation mismatch");
            }
            json!({"kind":"evaluate","citation":citation,
                "assessment":format!("The retained inventory contains {count} entries under the selected counting rule.")})
        }
        Some("decide") if gap => {
            json!({"kind":"close","outcome":"unmet","reason":"No usable inventory."})
        }
        Some("decide")
            if citation.is_string()
                && record["close_outcomes"]
                    .as_array()
                    .is_some_and(|allowed| allowed.iter().any(|value| value == "achieved")) =>
        {
            json!({"kind":"close","outcome":"achieved","reason":"The inventory count is supported by the cited result."})
        }
        Some("closed") if review["outcome"] == "achieved" || review["outcome"] == "unmet" => {
            return Ok(None)
        }
        _ => return Err("operator review required"),
    };
    Ok(Some(action))
}

fn main() -> Result<()> {
    Stream { input: io::stdin().lock(), output: io::stdout().lock(), id: 0 }.inventory()
}

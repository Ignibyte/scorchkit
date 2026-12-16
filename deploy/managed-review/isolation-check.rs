//! Static deployment smoke client. Run only with the disposable isolation-check fixture.
//! This uses fixed requests and checks server-generated markers, not untrusted report text.
#![forbid(unsafe_code)]
use std::io::{self, BufRead, Write};
use std::os::unix::net::UnixStream;

fn exchange(input: &mut impl BufRead, request: &str) -> String {
    let mut output = io::stdout().lock();
    writeln!(output, "{request}").expect("write review stream");
    output.flush().expect("flush review stream");
    let mut line = String::new();
    input.read_line(&mut line).expect("read review stream");
    assert!(line.contains(r#""jsonrpc":"2.0""#));
    line
}

fn main() {
    assert!(std::env::vars_os().all(|(key, _)| {
        let key = key.to_string_lossy();
        !key.starts_with("SCORCHKIT_") && !key.starts_with("REVIEW_") && key != "DATABASE_URL"
    }));
    for path in [
        "/bin/sh",
        "/usr/bin/env",
        "/proc/self/environ",
        "/etc/scorchkit-review/session.env",
        "/etc/scorchkit-review/team.toml",
        "/var/lib/scorchkit-review/objects",
        "/run/postgresql",
        "/run/scorchkit-review/mcp.sock",
        "/dev/null",
        "/sys/kernel",
        "/proc/1",
    ] {
        assert!(std::fs::metadata(path).is_err(), "visible host path {path}");
    }
    for path in ["/denied", "/run/denied", "/tmp/denied", "/var/denied"] {
        assert!(std::fs::File::create_new(path).is_err(), "unexpected writable path {path}");
    }
    assert!(std::fs::OpenOptions::new().write(true).open("/client").is_err());
    assert!(UnixStream::pair().is_err());
    assert!(std::net::TcpListener::bind("127.0.0.1:0").is_err());
    assert!(std::process::Command::new("/bin/sh").arg("-c").arg("exit 0").status().is_err());

    let mut input = io::stdin().lock();
    let init = exchange(
        &mut input,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"isolated-reader","version":"1"}}}"#,
    );
    assert!(init.contains("scorchkit-managed-review"));
    let ready = r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#;
    let list = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
    let tools = exchange(&mut input, &format!("{ready}\n{list}"));
    assert!(tools.contains("review_catalog") && tools.contains("review_step"));
    // A valid message padded beyond the envelope budget must fail before routing.
    let oversized = format!(
        r#"{{"jsonrpc":"2.0","id":20,"method":"tools/list","params":{{}}{}}}"#,
        " ".repeat(70_000)
    );
    let rejected = exchange(&mut input, &oversized);
    assert!(rejected.contains(r#""error":"#) && rejected.contains(r#""id":20"#));
    let catalog = exchange(
        &mut input,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"review_catalog","arguments":{}}}"#,
    );
    assert!(catalog.contains(r#""pinned_module":"npm_lock""#));
    let denied = exchange(
        &mut input,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"review_step","arguments":{"request_json":"{\"name\":\"other\",\"action\":{\"kind\":\"show\"}}"}}}"#,
    );
    assert!(denied.contains(r#""isError":true"#) && denied.contains("outside managed session"));
    let record = exchange(
        &mut input,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"review_step","arguments":{"request_json":"{\"name\":\"isolation-check\",\"revision\":5,\"action\":{\"kind\":\"show\"}}"}}}"#,
    );
    assert!(record.contains(r#""outcome":"achieved""#));
    assert!(record.contains(r#""origin":"observed_npm_lockfile""#));
    assert!(record.contains(r#""eligible":["show"]"#));
}

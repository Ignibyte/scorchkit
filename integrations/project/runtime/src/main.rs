//! ScorchKit review service. Access is local to one private Compose project.
//! Only selected local documents enter the readers. Raw bytes never enter storage.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use postgres::{Client, NoTls};
use scorchkit_core::exploration::review;
use scorchkit_core::{
    canonical_json_sha256,
    exploration::review::{Decision, Inventory, Outcome, Review},
    sha256_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use shared::controls::issuer;
use std::{
    env, fs,
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::net::{UnixListener, UnixStream},
    time::Duration,
};

use toml::from_str as parse_toml;

mod capabilities;
#[path = "../../../../src/supply_chain/cyclonedx.rs"]
mod cyclonedx;
mod footprint;
#[path = "../../../../src/imported.rs"]
pub mod imported;
#[path = "../../../../src/team/service/reviews/inventory.rs"]
mod inventory;
#[path = "../../../../src"]
pub mod shared {
    use ring::signature;
    pub mod controls;
}
mod ledger;
mod managed;
#[path = "../../../defense/src/measurement.rs"]
mod measurement;
mod report;
mod worker;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const VERSION: &str = env!("CARGO_PKG_VERSION");
const SOCKET: &str = "/tmp/project.sock";
const MAX_INPUT: usize = 1 << 20;
const MAX_FRAME: u64 = 2 << 20;
const MAX_ROWS: usize = 512;
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Status,
    Observe { module: Inventory, input: String, source: Option<String>, build: Option<String> },
    History,
    Managed { request: String, auth: Option<managed::Authority>, operation: Value },
    Review { operation: ledger::Operation },
    Worker { operation: worker::Operation },
    Capabilities { context: capabilities::Context },
    Recon {
        request: String,
        engagement: Box<capabilities::EngagementSpec>,
        operation: String,
        binding: String,
        facts: Value,
    },
    ReconHistory,
    Footprint { operation: footprint::Operation },
    Restore { records: Vec<Record> },
    Render { wasm: String, digest: String, fixture: Option<String> },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    module: Inventory,
    sha256: String,
    packages: usize,
    citation: String,
    source: Option<String>,
    build: Option<String>,
    // Set only at collection or from the separate occurrence record, never from a backup.
    #[serde(skip)]
    locally_measured: bool,
}

fn hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn verified_count(
    project: &str,
    module: Inventory,
    sha256: &str,
    citation: &str,
) -> Result<Review> {
    let run = sha256_hex(format!("{project}:{}:{sha256}", module.id()).as_bytes());
    let mut review = Review::open(run, project.into(), sha256, module.objective(), module)?;
    review.apply(Decision::Select(module.id()))?;
    review.apply(Decision::Observed(citation))?;
    review.apply(Decision::Evaluate(Some(citation)))?;
    review.apply(Decision::Close(Outcome::Achieved, "Counted the supplied inventory"))?;
    Ok(review)
}

impl Record {
    fn check(&self) -> Result<()> {
        if self.packages > MAX_INPUT
            || !hex(&self.sha256, 64)
            || self.citation != self.module.citation(&self.sha256, self.packages)
            || [&self.source, &self.build].into_iter().flatten().any(|id| !hex(id, 40))
        {
            return Err("invalid observation".into());
        }
        Ok(())
    }

    fn observe(
        module: Inventory,
        bytes: &[u8],
        source: Option<String>,
        build: Option<String>,
        project: &str,
    ) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_INPUT {
            return Err("invalid input size".into());
        }
        let count = inventory::observe(module, bytes).ok_or("invalid inventory")?;
        let sha256 = sha256_hex(bytes);
        let review = verified_count(project, module, &sha256, &count.citation)?;
        let record = Self {
            module,
            sha256,
            packages: count.packages,
            citation: review.citation.ok_or("missing citation")?,
            source,
            build,
            locally_measured: true,
        };
        record.check()?;
        Ok(record)
    }
}

fn database() -> Result<Client> {
    let mut client = postgres::Config::new()
        .host_path("/var/run/postgresql")
        .user("nobody")
        .dbname("postgres")
        .connect_timeout(Duration::from_secs(3))
        .connect(NoTls)?;
    client.batch_execute(
        "SET statement_timeout = '4s'; SET lock_timeout = '2s';
        CREATE TABLE IF NOT EXISTS review.events (
            sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            record jsonb NOT NULL, checksum text NOT NULL
        )",
    )?;
    Ok(client)
}

fn history(client: &mut Client) -> Result<Vec<Record>> {
    let mut records = vec![];
    for row in client.query(
        "SELECT e.record, e.checksum, m.checksum FROM review.events e
        LEFT JOIN review.inventory_measurements m USING (sequence) ORDER BY e.sequence LIMIT 513",
        &[],
    )? {
        let mut record: Record = serde_json::from_value(row.try_get(0)?)?;
        record.check()?;
        let digest: String = row.try_get(1)?;
        if digest != sha256_hex(&serde_json::to_vec(&record)?) || records.len() == MAX_ROWS {
            return Err("stored history mismatch".into());
        }
        if let Some(measurement) = row.try_get::<_, Option<String>>(2)? {
            if measurement != digest {
                return Err("measurement mismatch".into());
            }
            record.locally_measured = true;
        }
        records.push(record);
    }
    Ok(records)
}

fn append(client: &mut Client, previous: usize, records: &[Record]) -> Result<()> {
    let mut tx = client.transaction()?;
    if records.iter().any(|record| !record.locally_measured) {
        footprint::require_empty(&mut tx)?;
    }
    insert_events(&mut tx, previous, records)?;
    tx.commit()?;
    Ok(())
}

fn insert_events(
    tx: &mut postgres::Transaction<'_>,
    previous: usize,
    records: &[Record],
) -> Result<()> {
    if previous + records.len() > MAX_ROWS {
        return Err("project full".into());
    }
    tx.batch_execute("LOCK TABLE review.events IN EXCLUSIVE MODE")?;
    let size: i64 = tx.query_one("SELECT count(*) FROM review.events", &[])?.try_get(0)?;
    if usize::try_from(size)? != previous {
        return Err("history changed".into());
    }
    for record in records {
        record.check()?;
        let digest = sha256_hex(&serde_json::to_vec(record)?);
        let row = tx.query_one(
            "INSERT INTO review.events (record, checksum) VALUES ($1, $2) RETURNING sequence",
            &[&serde_json::to_value(record)?, &digest],
        )?;
        if record.locally_measured {
            let sequence: i64 = row.try_get(0)?;
            tx.execute(
                "INSERT INTO review.inventory_measurements VALUES ($1, $2)",
                &[&sequence, &digest],
            )?;
        }
    }
    Ok(())
}

fn handle(bytes: &[u8]) -> Result<Value> {
    let project = env::var("PROJECT_ID")?;
    if !hex(&project, 32) {
        return Err("unbound project".into());
    }
    let request: Request = serde_json::from_slice(bytes)?;
    let mut client = database()?;
    let owner: String = client
        .query_one("SELECT uid FROM public.project_identity WHERE singleton", &[])?
        .try_get(0)?;
    if owner != project {
        return Err("wrong project storage".into());
    }
    let mut rows = history(&mut client)?;
    let status = |rows: &[Record]| {
        json!({
            "version": VERSION, "project": project, "records": rows.len(), "latest": rows.last(),
            "formats": Inventory::ALL.map(Inventory::id),
        })
    };
    match request {
        Request::Managed { request, auth, operation } => {
            managed::execute(&mut client, &project, &rows, &request, auth, operation)
        }
        Request::Review { operation } => ledger::execute(&mut client, &project, &rows, operation),
        Request::Worker { operation } => worker::execute(&mut client, &project, &rows, operation),
        Request::Capabilities { context } => {
            let mut tx = client.transaction()?;
            footprint::lock(&mut tx)?;
            let (revision, policy) = footprint::current(&mut tx, &project, &rows)?;
            tx.commit()?;
            context.resolve(&project, revision.as_deref(), policy.as_deref())
        }
        Request::Recon { request, engagement, operation, binding, facts } => {
            if !hex(&request, 32) {
                return Err("invalid recon request id".into());
            }
            if serde_json::to_vec(&facts)?.len() > 8192 {
                return Err("recon facts too large".into());
            }
            let mut tx = client.transaction()?;
            footprint::lock(&mut tx)?;
            let (revision, policy) = footprint::current(&mut tx, &project, &rows)?;
            let authorization =
                capabilities::authorize_offensive(&engagement, &operation, revision.as_deref(), policy.as_deref())
                    .map_err(|gap| format!("offensive run not authorized: {gap}"))?;
            let recorded = worker::clock(&mut tx)?;
            // Chain over the prior tip so any later edit to the ledger is detectable.
            let tip: Option<String> = tx
                .query_opt("SELECT checksum FROM review.recon_runs ORDER BY ordinal DESC LIMIT 1", &[])?
                .map(|row| row.get(0));
            let record = json!({
                "request": request, "recorded": recorded, "project": project,
                "binding": binding, "authorization": authorization, "facts": facts,
            });
            let checksum = canonical_json_sha256(&json!([tip, record]));
            let ordinal: i64 = tx
                .query_one(
                    "INSERT INTO review.recon_runs (request_id, data, checksum)
                     VALUES ($1, $2, $3) RETURNING ordinal",
                    &[&request, &record, &checksum],
                )?
                .try_get(0)?;
            tx.commit()?;
            Ok(json!({"schema":"scorchkit.recon-record/v1","project":project,
                      "ordinal":ordinal,"checksum":checksum,"record":record}))
        }
        Request::ReconHistory => {
            let mut verified = true;
            let mut tip: Option<String> = None;
            let mut runs = Vec::new();
            for row in client.query(
                "SELECT ordinal, data, checksum FROM review.recon_runs ORDER BY ordinal",
                &[],
            )? {
                let ordinal: i64 = row.try_get(0)?;
                let data: Value = row.try_get(1)?;
                let checksum: String = row.try_get(2)?;
                if canonical_json_sha256(&json!([tip, data])) != checksum {
                    verified = false;
                }
                tip = Some(checksum.clone());
                runs.push(json!({"ordinal":ordinal,"checksum":checksum,"record":data}));
            }
            Ok(json!({"schema":"scorchkit.recon-history/v1","project":project,
                      "verified":verified,"runs":runs}))
        }
        Request::Footprint { operation } => {
            let action = operation.name();
            eprintln!("footprint action={action} state=requested");
            let result = footprint::execute(&mut client, &project, &rows, operation);
            eprintln!("footprint action={action} accepted={}", result.is_ok());
            result
        }
        Request::Status => Ok(status(&rows)),
        Request::History => Ok(json!({"project":project,"records":rows})),
        Request::Observe { module, input, source, build } => {
            let record =
                Record::observe(module, &STANDARD.decode(input)?, source, build, &project)?;
            append(&mut client, rows.len(), std::slice::from_ref(&record))?;
            rows.push(record);
            Ok(status(&rows))
        }
        Request::Restore { records } => {
            if !rows.is_empty() || records.is_empty() {
                return Err("restore needs an empty destination and a nonempty snapshot".into());
            }
            append(&mut client, 0, &records)?;
            Ok(status(&history(&mut client)?))
        }
        Request::Render { wasm, digest, fixture } => {
            let bytes = STANDARD.decode(wasm)?;
            let sample = fixture
                .map(|data| {
                    Record::observe(
                        Inventory::CycloneDx,
                        &STANDARD.decode(data)?,
                        None,
                        None,
                        &project,
                    )
                })
                .transpose()?;
            let row = sample.as_ref().or_else(|| rows.last()).ok_or("missing report input")?;
            if sha256_hex(&bytes) != digest {
                return Err("report digest mismatch".into());
            }
            let text = report::render(&bytes, i32::try_from(row.packages)?)?;
            Ok(
                json!({"project":project,"report":text,"module_sha256":digest,"citation":row.citation,"fixture":sample.is_some()}),
            )
        }
    }
}

fn frame(reader: impl Read) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    reader.take(MAX_FRAME + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FRAME {
        return Err("frame too large".into());
    }
    Ok(bytes)
}

fn serve() -> Result<()> {
    if fs::symlink_metadata(SOCKET).is_ok() {
        fs::remove_file(SOCKET)?;
    }
    let listener = UnixListener::bind(SOCKET)?;
    for client in listener.incoming() {
        let mut stream = client?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        let response = frame(&stream).and_then(|bytes| handle(&bytes));
        eprintln!("project request accepted={}", response.is_ok());
        let mut value = response.unwrap_or_else(|err| {
            if let Some(reason) = err.downcast_ref::<footprint::Denied>() {
                json!({"error":"footprint", "reason":reason.to_string()})
            } else {
                json!({"error":"request rejected"})
            }
        });
        if let Some(event) = value.as_object_mut().and_then(|obj| obj.remove("audit_log")) {
            eprintln!("managed decision {event}");
        }
        let _ = stream.write_all(&serde_json::to_vec(&value)?);
    }
    Ok(())
}

fn main() -> Result<()> {
    match env::args().nth(1).as_deref() {
        Some("serve") => serve()?,
        Some("version") => println!("ScorchKit project {VERSION}"),
        Some("request" | "ready") => {
            let mut socket = UnixStream::connect(SOCKET)?;
            socket.set_read_timeout(Some(TIMEOUT))?;
            socket.set_write_timeout(Some(TIMEOUT))?;
            let ready = env::args().nth(1).as_deref() == Some("ready");
            if ready {
                socket.write_all(br#"{"action":"status"}"#)?;
            } else {
                socket.write_all(&frame(io::stdin())?)?;
            }
            socket.shutdown(Shutdown::Write)?;
            let response: Value = serde_json::from_slice(&frame(socket)?)?;
            if response.get("error").is_some() {
                if response["error"] == "footprint" {
                    eprintln!(
                        "footprint-denied {}",
                        response["reason"].as_str().unwrap_or("unknown")
                    );
                }
                return Err("project request rejected".into());
            }
            if !ready {
                println!("{response}");
            }
        }
        _ => return Err("expected serve, request, version or ready".into()),
    }
    Ok(())
}

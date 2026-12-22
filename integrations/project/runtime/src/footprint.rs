//! One project database, one linear history. The project service checks ownership first.
use super::{hex, sha256_hex, Client, Record, Result, STANDARD};
use base64::Engine as _;
use postgres::Transaction;
use scorchkit_core::footprint::{Observation, Snapshot, MAX_BYTES, MAX_SNAPSHOTS};
use serde::Deserialize;
use serde_json::{json, Value};

/// Only fixed reason codes may leave the service. Database and parser errors stay private.
#[derive(Debug)]
pub(super) struct Denied(&'static str);

impl std::fmt::Display for Denied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Denied {}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Operation {
    Show { at: Option<String>, since: Option<String> },
    Preview { parent: Option<String>, input: String },
    Apply { parent: Option<String>, input: String, approval: String },
}

impl Operation {
    pub(super) const fn name(&self) -> &'static str {
        match self {
            Self::Show { .. } => "show",
            Self::Preview { .. } => "preview",
            Self::Apply { .. } => "apply",
        }
    }
}

struct Revision {
    identity: String,
    approval_hash: String,
    snapshot: Snapshot,
}

pub(super) fn lock(tx: &mut Transaction<'_>) -> Result<()> {
    tx.query_one("SELECT pg_advisory_xact_lock(9401)", &[])?;
    Ok(())
}

pub(super) fn require_empty(tx: &mut Transaction<'_>) -> Result<()> {
    lock(tx)?;
    if tx.query_opt("SELECT 1 FROM review.footprints LIMIT 1", &[])?.is_some() {
        return Err("restore requires an empty project".into());
    }
    Ok(())
}

fn checksum(revision: i32, identity: &str, approval_hash: &str) -> String {
    sha256_hex(format!("footprint/v1:{revision}:{identity}:{approval_hash}").as_bytes())
}

fn load(
    tx: &mut Transaction<'_>,
    project: &str,
    evidence: &[Observation<'_>],
) -> Result<Vec<Revision>> {
    let mut chain = Vec::new();
    for row in tx.query(
        "SELECT revision, identity, approval_hash, snapshot, checksum FROM review.footprints
         ORDER BY revision LIMIT 129",
        &[],
    )? {
        let position: i32 = row.try_get(0)?;
        let identity: String = row.try_get(1)?;
        let approval_hash: String = row.try_get(2)?;
        if usize::try_from(position)? != chain.len() + 1
            || chain.len() == MAX_SNAPSHOTS
            || !hex(&approval_hash, 64)
            || row.try_get::<_, String>(4)? != checksum(position, &identity, &approval_hash)
        {
            return Err("invalid project history".into());
        }
        let parent = chain.last().map(|r: &Revision| r.identity.as_str());
        let snapshot = Snapshot::restore(&row.try_get(3)?, &identity, project, parent, evidence)?;
        chain.push(Revision { identity, approval_hash, snapshot });
    }
    Ok(chain)
}

fn show(chain: &[Revision], at: Option<&str>, since: Option<&str>) -> Result<Value> {
    if chain.is_empty() && at.is_none() && since.is_none() {
        return Ok(json!({"state":"unknown", "history":[], "snapshot":null}));
    }
    let find = |id: &str| chain.iter().position(|r| r.identity == id).ok_or(Denied("revision"));
    let index = match at {
        Some(id) => find(id)?,
        None => chain.len().checked_sub(1).ok_or(Denied("revision"))?,
    };
    let previous = match since {
        Some(id) => Some(find(id)?),
        None => index.checked_sub(1),
    };
    if previous.is_some_and(|p| p >= index) {
        return Err(Denied("revision").into());
    }
    let selected = &chain[index];
    let base = previous.map(|i| &chain[i]);
    Ok(json!({
        "state":"accepted", "identity":selected.identity, "snapshot":selected.snapshot,
        "history":chain.iter().map(|r| &r.identity).collect::<Vec<_>>(),
        "since":base.map(|r| &r.identity),
        "changes":selected.snapshot.changes(base.map(|r| &r.snapshot))
    }))
}

fn reserve(tx: &mut Transaction<'_>, identity: &str) -> Result<String> {
    tx.execute("DELETE FROM review.footprint_previews WHERE expires <= clock_timestamp()", &[])?;
    let count: i64 =
        tx.query_one("SELECT count(*) FROM review.footprint_previews", &[])?.try_get(0)?;
    if count >= 128 {
        return Err(Denied("pending").into());
    }
    let approval: String =
        tx.query_one("SELECT replace(gen_random_uuid()::text, '-', '')", &[])?.try_get(0)?;
    tx.execute(
        "INSERT INTO review.footprint_previews VALUES ($1, $2, clock_timestamp() + interval '5 minutes')",
        &[&sha256_hex(approval.as_bytes()), &identity],
    )?;
    Ok(approval)
}

fn propose(
    tx: &mut Transaction<'_>,
    chain: &[Revision],
    project: &str,
    evidence: &[Observation<'_>],
    parent: Option<&str>,
    input: &str,
    approval: Option<&str>,
) -> Result<Value> {
    if input.len() > MAX_BYTES.div_ceil(3) * 4 || approval.is_some_and(|a| !hex(a, 32)) {
        return Err(Denied("input").into());
    }
    let bytes = STANDARD.decode(input).map_err(|_| Denied("input"))?;
    let snapshot =
        Snapshot::propose(&bytes, project, parent, evidence).map_err(|_| Denied("input"))?;
    let identity = snapshot.identity();
    let approval_hash = approval.map(|a| sha256_hex(a.as_bytes()));
    if let Some(hash) = &approval_hash {
        if let Some(old) = chain.iter().find(|r| &r.approval_hash == hash) {
            if old.identity != identity {
                return Err(Denied("approval").into());
            }
            return Ok(json!({"state":"accepted", "identity":identity, "snapshot":old.snapshot}));
        }
    }
    let latest = chain.last();
    if latest.map(|r| r.identity.as_str()) != parent {
        return Err(Denied("parent").into());
    }
    if chain.len() == MAX_SNAPSHOTS {
        return Err(Denied("full").into());
    }
    if let Some(hash) = approval_hash {
        let used = tx.execute(
            "DELETE FROM review.footprint_previews WHERE approval_hash=$1 AND identity=$2
             AND expires > clock_timestamp()",
            &[&hash, &identity],
        )?;
        if used != 1 {
            return Err(Denied("approval").into());
        }
        let revision = i32::try_from(chain.len() + 1)?;
        let pin = checksum(revision, &identity, &hash);
        tx.execute(
            "INSERT INTO review.footprints (revision, identity, approval_hash, checksum, snapshot)
             VALUES ($1, $2, $3, $4, $5)",
            &[&revision, &identity, &hash, &pin, &json!(snapshot)],
        )?;
        Ok(json!({"state":"accepted", "identity":identity, "snapshot":snapshot}))
    } else {
        let approval = reserve(tx, &identity)?;
        Ok(json!({"state":"preview", "identity":identity, "snapshot":snapshot,
            "changes":snapshot.changes(latest.map(|r| &r.snapshot)),
            "approval":approval, "valid_seconds":300}))
    }
}

pub(super) fn current(
    tx: &mut Transaction<'_>,
    project: &str,
    rows: &[Record],
) -> Result<(Option<String>, Option<String>)> {
    let chain = load(tx, project, &observations(rows))?;
    Ok(chain
        .last()
        .map(|item| (Some(item.identity.clone()), Some(item.snapshot.policy().to_owned())))
        .unwrap_or_default())
}

pub(super) fn accepted(
    tx: &mut Transaction<'_>,
    project: &str,
    rows: &[Record],
    revision: &str,
) -> Result<Value> {
    let chain = load(tx, project, &observations(rows))?;
    let latest = chain.last().filter(|r| r.identity == revision).ok_or("stale revision")?;
    Ok(json!(latest.snapshot))
}

pub(super) fn prior(
    tx: &mut Transaction<'_>,
    project: &str,
    rows: &[Record],
    revision: &str,
) -> Result<Value> {
    let mut chain = load(tx, project, &observations(rows))?;
    chain.pop();
    let item = chain.iter().find(|r| r.identity == revision).ok_or("unknown baseline")?;
    Ok(json!(item.snapshot))
}

pub(super) fn summary(
    tx: &mut Transaction<'_>,
    project: &str,
    rows: &[Record],
    revision: &str,
) -> Result<Value> {
    let chain = load(tx, project, &observations(rows))?;
    let view = show(&chain, Some(revision), None)?;
    let changes: Vec<_> = view["changes"].as_object().ok_or("missing changes")?.keys().collect();
    Ok(json!({"release":view["snapshot"]["declaration"]["release"],"origin":"declared",
               "since":view["since"],"changes":changes}))
}

pub(super) fn subject(
    tx: &mut Transaction<'_>,
    project: &str,
    rows: &[Record],
    revision: &str,
    policy: &str,
    id: &str,
) -> Result<bool> {
    let chain = load(tx, project, &observations(rows))?;
    let view = show(&chain, Some(revision), None)?;
    Ok(view["snapshot"]["declaration"]["policy"] == policy
        && view["snapshot"]["declaration"]["components"]
            .as_array()
            .is_some_and(|items| items.iter().any(|c| c["id"] == id)))
}

fn observations(rows: &[Record]) -> Vec<Observation<'_>> {
    rows.iter()
        .map(|r| Observation {
            citation: &r.citation,
            digest: &r.sha256,
            locally_measured: r.locally_measured,
        })
        .collect()
}

pub(super) fn execute(
    client: &mut Client,
    project: &str,
    rows: &[Record],
    operation: Operation,
) -> Result<Value> {
    let evidence = observations(rows);
    let mut tx = client.transaction()?;
    // All footprint writers in this database take the same transaction-scoped lock.
    lock(&mut tx)?;
    let chain = load(&mut tx, project, &evidence)?;
    let mut result = match operation {
        Operation::Show { at, since } => show(&chain, at.as_deref(), since.as_deref())?,
        Operation::Preview { parent, input } => {
            propose(&mut tx, &chain, project, &evidence, parent.as_deref(), &input, None)?
        }
        Operation::Apply { parent, input, approval } => propose(
            &mut tx,
            &chain,
            project,
            &evidence,
            parent.as_deref(),
            &input,
            Some(&approval),
        )?,
    };
    result["project"] = json!(project);
    tx.commit()?;
    Ok(result)
}

pub(super) fn comparison(
    tx: &mut Transaction<'_>,
    project: &str,
    rows: &[Record],
    revision: &str,
    since: Option<&str>,
) -> Result<Value> {
    let chain = load(tx, project, &observations(rows))?;
    show(&chain, Some(revision), since)
}

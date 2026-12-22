//! Supplementary saved metadata only. Only a closed vocabulary can enter the receipt.
use super::super::plan::Plan;
use super::{bytes, canonical_json_sha256, hex, json, optional, Result, Selection, Value};
use serde::{Deserialize, Serialize};

type Check<T> = std::result::Result<T, &'static str>;

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Response {
    Success,
    Redirect,
    ClientError,
    ServerError,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pins {
    sha256: String,
    record: Option<String>,
    response_class: Response,
    header: String,
    expected: String,
    max_age_seconds: i64,
}

fn supported(key: &str, value: &str) -> bool {
    match key {
        "cache-control" => {
            matches!(value, "no-store" | "no-cache" | "private" | "public" | "absent")
        }
        "x-content-type-options" => matches!(value, "nosniff" | "absent"),
        "x-frame-options" => matches!(value, "deny" | "sameorigin" | "absent"),
        "referrer-policy" => matches!(
            value,
            "no-referrer"
                | "strict-origin"
                | "strict-origin-when-cross-origin"
                | "same-origin"
                | "origin"
                | "origin-when-cross-origin"
                | "no-referrer-when-downgrade"
                | "absent"
        ),
        "cross-origin-resource-policy" => {
            matches!(value, "same-origin" | "same-site" | "cross-origin" | "absent")
        }
        _ => false,
    }
}
impl Pins {
    pub(crate) fn valid(&self) -> bool {
        hex(&self.sha256, 64)
            && self.record.as_ref().is_none_or(|v| hex(v, 64))
            && (1..=2_592_000).contains(&self.max_age_seconds)
            && supported(&self.header, &self.expected)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    project: String,
    revision: String,
    policy: String,
    subject: String,
    build: String,
    deployment: String,
    environment: String,
}

impl Scope {
    fn check(&self, plan: &Plan, release: &Value) -> Check<()> {
        if self.project != plan.project || self.subject != plan.subject {
            return Err("wrong_subject");
        }
        if self.policy != plan.policy {
            return Err("stale_policy");
        }
        super::check_deployment(
            release,
            plan,
            &self.deployment,
            &self.environment,
            Some(&self.build),
        )?;
        if self.revision != plan.revision {
            return Err("stale_release");
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Field {
    name: String,
    value: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    schema: String,
    scope: Scope,
    response_class: Response,
    headers: Vec<Field>,
    captured_at: Option<i64>,
    complete: Option<bool>,
}

fn parse(data: &[u8], pins: &Pins, plan: &Plan, release: &Value, capture: bool) -> Check<Document> {
    let raw: Value = serde_json::from_slice(data).map_err(|_| "invalid_metadata")?;
    if !raw["scope"].is_object()
        || !raw["headers"]
            .as_array()
            .is_some_and(|a| a.len() <= 16 && a.iter().all(Value::is_object))
    {
        return Err("invalid_metadata");
    }
    let doc: Document = serde_json::from_slice(data).map_err(|_| "invalid_metadata")?;
    let schema = if capture { "scorchkit.headers/v1" } else { "scorchkit.settings/v1" };
    if doc.schema != schema
        || (!capture && (raw.get("captured_at").is_some() || raw.get("complete").is_some()))
    {
        return Err("invalid_metadata");
    }
    doc.scope.check(plan, release)?;
    if doc.response_class != pins.response_class {
        return Err("wrong_response_class");
    }
    Ok(doc)
}

fn field(doc: &Document, pins: &Pins) -> Check<String> {
    let mut selected = None;
    let mut repeated = false;
    for item in &doc.headers {
        let key = item.name.to_ascii_lowercase();
        let value = match &item.value {
            Value::Null => "absent".to_owned(),
            Value::String(text) => {
                let token = text.trim_matches([' ', '\t']).to_ascii_lowercase();
                if token == "absent" {
                    return Err("invalid_token");
                }
                token
            }
            _ => return Err("invalid_token"),
        };
        if !supported(&key, &value) {
            return Err("unsupported_metadata");
        }
        if key == pins.header && selected.replace(value).is_some() {
            repeated = true;
        }
    }
    if repeated {
        return Err("ambiguous_field");
    }
    selected.ok_or("missing_field")
}

fn observe(doc: &Document, pins: &Pins, now: i64, deadline: i64, out: &mut Value) -> Check<String> {
    let value = field(doc, pins);
    if doc.complete != Some(true) {
        return Err("incomplete_capture");
    }
    let time = doc.captured_at.filter(|t| *t > 0 && *t <= now).ok_or("invalid_capture_time")?;
    let expires = time.checked_add(pins.max_age_seconds).ok_or("invalid_capture_time")?;
    out["captured_at"] = json!(time);
    out["expires_at"] = json!(expires);
    if expires <= now {
        return Err("stale_capture");
    }
    if expires < deadline {
        return Err("insufficient_freshness");
    }
    value
}

pub(super) fn inspect(
    pins: &Pins,
    selected: &Selection,
    plan: &Plan,
    snapshot: &Value,
    now: i64,
    deadline: i64,
) -> Result<Value> {
    if selected.workspace.is_some() {
        return Err("unexpected input".into());
    }
    let raw = bytes(&selected.input, 16384, &pins.sha256)?;
    let settings = optional(selected.record.as_deref(), 16384, pins.record.as_deref())?;
    let release = &snapshot["declaration"];
    let dep = &release["deployment"];
    let rule = canonical_json_sha256(&json!([
        "scorchkit.header-rule/v1",
        plan.policy,
        pins.response_class,
        pins.header,
        pins.expected,
        pins.max_age_seconds
    ]));
    let mut out = json!({"operation":"configuration","scope":"supplementary","status":"open","next_owner":"config",
        "rule":rule,"policy":plan.policy,"response_class":pins.response_class,"header":pins.header,"expected":pins.expected,
        "deployment":dep["id"],"environment":dep["environment"],"revision":plan.revision,
        "capture":pins.sha256,"intent":pins.record,"comparison":"unknown"});
    let intent = settings
        .as_ref()
        .map(|data| parse(data, pins, plan, release, false).and_then(|doc| field(&doc, pins)));
    match &intent {
        Some(Ok(value)) => out["declared"] = json!(value),
        Some(Err(reason)) => out["intent_gap"] = json!(reason),
        None => out["intent_gap"] = json!("not_selected"),
    }
    let observed = parse(&raw, pins, plan, release, true)
        .and_then(|doc| observe(&doc, pins, now, deadline, &mut out));
    let reason = match observed {
        Err(reason) => reason,
        Ok(value) => {
            out["observed"] = json!(value);
            let matches = value == pins.expected;
            out["comparison"] = json!(if matches { "matched" } else { "different" });
            match intent {
                Some(Err(_)) => "unresolved_intent",
                Some(Ok(declared)) if declared != value => "intent_conflict",
                _ if !matches && value == "absent" => "explicit_absence",
                _ if !matches => "policy_mismatch",
                _ => {
                    out["status"] = json!("established");
                    out["next_owner"] = json!("manager");
                    "policy_match"
                }
            }
        }
    };
    out["reason"] = json!(reason);
    Ok(out)
}

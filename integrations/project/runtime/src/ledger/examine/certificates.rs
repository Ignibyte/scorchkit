//! Public dates at a pinned instant. No verification of issuer, name, or live deployment.
use super::super::plan::Plan;
use super::{bytes, check_deployment, hex, json, sha256_hex, Result, Selection, Value, STANDARD};
use base64::Engine as _;
use scorchkit_core::footprint::label;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use x509_parser::{certificate::X509CertificateParser, nom::Parser};

const MAX_REFERENCE: i64 = 253_402_300_799;

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pins {
    sha256: String,
    deployment: String,
    environment: String,
    reference_time: i64,
    warning_seconds: i64,
}

impl Pins {
    pub(crate) fn valid(&self) -> bool {
        hex(&self.sha256, 64)
            && label(&self.deployment)
            && label(&self.environment)
            && (0..=MAX_REFERENCE).contains(&self.reference_time)
            && (1..=366 * 86400).contains(&self.warning_seconds)
    }
}

// Generic PEM readers can skip arbitrary preambles and additional documents.
fn public_der(raw: &[u8]) -> Option<Cow<'_, [u8]>> {
    if raw.first() == Some(&0x30) {
        return Some(Cow::Borrowed(raw));
    }
    let mut lines = std::str::from_utf8(raw).ok()?.lines();
    if lines.next()? != "-----BEGIN CERTIFICATE-----"
        || lines.next_back()? != "-----END CERTIFICATE-----"
    {
        return None;
    }
    let mut body = String::new();
    for line in lines {
        if line.is_empty() || line.len() > 76 {
            return None;
        }
        body.push_str(line);
    }
    STANDARD.decode(body).ok().map(Cow::Owned)
}

fn dates(raw: &[u8]) -> Option<(i64, i64, String)> {
    let der = public_der(raw)?;
    if der.windows(8).any(|s| s == b"-----BEG" || s == b"-----END") {
        return None;
    }
    let (rest, cert) =
        X509CertificateParser::new().with_deep_parse_extensions(false).parse(&der).ok()?;
    // Require the outer sequence to end with its signature, with no unparsed payload.
    let signature = &cert.signature_value.data;
    if !rest.is_empty()
        || signature.is_empty()
        || signature.as_ptr_range().end != der.as_ptr_range().end
    {
        return None;
    }
    let first = cert.validity().not_before.timestamp();
    let last = cert.validity().not_after.timestamp();
    (first <= last).then(|| (first, last, sha256_hex(&der)))
}

pub(super) fn inspect(
    pins: &Pins,
    selected: &Selection,
    plan: &Plan,
    snapshot: &Value,
) -> Result<Value> {
    if selected.workspace.is_some() || selected.record.is_some() {
        return Err("unexpected input".into());
    }
    let raw = bytes(&selected.input, 16384, &pins.sha256)?;
    let mut out = json!({"operation":"certificates","scope":"supplementary_dates",
        "reader":"x509-parser/0.16.0","status":"open","next_owner":"config",
        "revision":plan.revision,"policy":plan.policy,"deployment":pins.deployment,"environment":pins.environment,
        "input":pins.sha256,"reference_time":pins.reference_time,"warning_seconds":pins.warning_seconds});
    if let Err(reason) =
        check_deployment(&snapshot["declaration"], plan, &pins.deployment, &pins.environment, None)
    {
        out["reason"] = json!(reason);
        return Ok(out);
    }
    let Some((first, last, fingerprint)) = dates(&raw) else {
        out["reason"] = json!("invalid_public_certificate");
        return Ok(out);
    };
    let warning = last - pins.warning_seconds;
    let (state, next) = if pins.reference_time < first {
        ("not_yet_valid", Some(first))
    } else if pins.reference_time > last {
        ("expired", None)
    } else if pins.reference_time >= warning {
        ("expiring_soon", Some(last + 1))
    } else {
        out["status"] = json!("established");
        out["next_owner"] = json!("manager");
        ("current", Some(warning))
    };
    out["reason"] = json!(state);
    out["next_transition"] = json!(next.filter(|time| *time <= MAX_REFERENCE));
    out["not_before"] = json!(first);
    out["not_after"] = json!(last);
    out["certificate"] = json!(fingerprint);
    Ok(out)
}

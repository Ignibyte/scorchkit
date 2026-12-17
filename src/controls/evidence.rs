//! Evaluate bounded, typed case records from an external issuer.
use super::{digest, hex, inputs::Matches, Checked, Control, Kind, Plan};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Ord, PartialOrd, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Case {
    Allow,
    Deny,
    SignOut,
    Completeness,
    Attribution,
    Redaction,
    Binding,
}

impl Control {
    const fn required(self) -> &'static [Case] {
        match self {
            Self::Tenant => &[Case::Allow, Case::Deny],
            Self::Audit => &[Case::Completeness, Case::Attribution, Case::Redaction],
            Self::Session => &[Case::SignOut],
            Self::Build => &[Case::Binding],
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Passed,
    Failed,
    Skipped,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultRow {
    case: Case,
    result: Outcome,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    control: Control,
    plan_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "producer_id")]
    producer_id: Option<String>,
    evidence: String,
    build: Option<String>,
    inventory: Option<String>,
    summary: Outcome,
    cases: Vec<ResultRow>,
}

// Legacy signatures cover no producer field. A present field must be a real string.
fn producer_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Check {
    claim: Claim,
    signature: Option<String>,
}

#[derive(Serialize)]
pub(super) struct Assessment {
    claim: Claim,
    verified_issuer: bool,
    issuer_key_sha256: Option<String>,
    missing: Vec<Case>,
    decision: &'static str,
}

impl Assessment {
    pub(super) fn producer(&self) -> Option<(&str, Control)> {
        Some((self.claim.producer_id.as_deref()?, self.claim.control))
    }

    pub(super) fn passed(&self) -> bool {
        self.decision == "verified_pass"
    }

    pub(super) fn depends_on(&self, input: &str) -> Option<Control> {
        (self.claim.evidence == input || self.claim.inventory.as_deref() == Some(input))
            .then_some(self.claim.control)
    }
}

pub(super) fn key_bytes(key: &str) -> Checked<[u8; 32]> {
    STANDARD
        .decode(key)
        .ok()
        .and_then(|v| v.try_into().ok())
        .filter(|k| *k != [0; 32])
        .ok_or("invalid issuer public key")
}

pub(super) fn authentic(key: Option<&[u8; 32]>, signature: Option<&str>, message: &str) -> bool {
    let (Some(key), Some(sig)) = (key, signature) else {
        return false;
    };
    sig.len() == 88
        && STANDARD.decode(sig).is_ok_and(|bytes| {
            UnparsedPublicKey::new(&ED25519, key).verify(message.as_bytes(), &bytes).is_ok()
        })
}

impl Claim {
    fn missing(&self) -> Checked<Vec<Case>> {
        if !hex(&self.plan_id, 64)
            || !hex(&self.evidence, 64)
            || [&self.build, &self.inventory]
                .iter()
                .any(|h| h.as_ref().is_some_and(|s| !hex(s, 64)))
        {
            return Err("invalid control reference");
        }
        let mut required: BTreeSet<_> = self.control.required().iter().copied().collect();
        for row in &self.cases {
            if !required.remove(&row.case) {
                return Err("duplicate or unrelated control case");
            }
        }
        Ok(required.into_iter().collect())
    }

    fn mismatch(&self, plan: &Plan, pin: &str, inputs: &Matches) -> Option<&'static str> {
        if self.plan_id != pin {
            return Some("wrong_plan");
        }
        if self.build != plan.release_sha256 {
            return Some("wrong_build");
        }
        let kind = inputs.records.get(&self.evidence).map(|m| m.kind);
        if self.control == Control::Build {
            if kind != Some(Kind::BuildProvenance)
                || self.build.is_none()
                || !self
                    .inventory
                    .as_ref()
                    .and_then(|k| inputs.records.get(k))
                    .is_some_and(|a| a.kind.inventory())
            {
                return Some("missing_build_binding");
            }
        } else if kind != Some(Kind::ControlTest) || self.inventory.is_some() {
            return Some("missing_test_binding");
        }
        None
    }
}

// Never combine two partial suites into a pass. Preserve even an unsigned
// reported failure as a reason for investigation, separate from verified proof.
fn decision(claim: &Claim, missing: &[Case], verified: bool) -> &'static str {
    if claim.summary == Outcome::Failed || claim.cases.iter().any(|c| c.result == Outcome::Failed) {
        "reported_failure"
    } else if !missing.is_empty()
        || claim.summary == Outcome::Skipped
        || claim.cases.iter().any(|c| c.result == Outcome::Skipped)
    {
        "incomplete"
    } else if !verified {
        "unverified"
    } else {
        "verified_pass"
    }
}

pub(super) fn evaluate(
    plan: &Plan,
    pin: &str,
    inputs: &Matches,
    checks: Vec<Check>,
    issuer: Option<&str>,
    coverage: &mut BTreeMap<Control, &'static str>,
) -> Checked<BTreeMap<String, Assessment>> {
    if checks.len() > 128 {
        return Err("too many control reports");
    }
    let key = issuer.map(key_bytes).transpose()?;
    let mut assessments = BTreeMap::new();
    let mut states: BTreeMap<Control, BTreeSet<&str>> = BTreeMap::new();
    for Check { claim, signature } in checks {
        let rule = plan.controls.get(&claim.control).ok_or("undeclared control")?;
        match &claim.producer_id {
            Some(id) if plan.approved_producers.contains_key(id) => {}
            None if plan.approved_producers.is_empty() => {}
            _ => return Err("check does not identify an approved producer"),
        }
        let missing = claim.missing()?;
        let id = digest(&("scorchkit.control-check/v1", &claim))?;
        let verified_issuer = authentic(key.as_ref(), signature.as_deref(), &id);
        let result = if rule.exclude.is_some() {
            "excluded"
        } else if let Some(reason) = claim.mismatch(plan, pin, inputs) {
            reason
        } else {
            let result = decision(&claim, &missing, verified_issuer);
            states.entry(claim.control).or_default().insert(result);
            result
        };
        if assessments
            .insert(
                id,
                Assessment {
                    claim,
                    verified_issuer,
                    issuer_key_sha256: key.as_ref().map(|k| scorchkit_core::sha256_hex(k)),
                    missing,
                    decision: result,
                },
            )
            .is_some()
        {
            return Err("duplicate control report");
        }
    }
    for (control, results) in states {
        let outcome = if results.contains("reported_failure") && results.contains("verified_pass") {
            "conflict"
        } else if results.contains("reported_failure") {
            "reported_failure"
        } else if results.contains("incomplete") {
            "incomplete"
        } else if results.contains("unverified") {
            "unverified"
        } else {
            "verified_pass"
        };
        coverage.insert(control, outcome);
    }
    Ok(assessments)
}

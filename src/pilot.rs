//! Read-only owner handoff for approved release records. Never grants an effect.
use crate::controls::{self, issuer, Checked};
use crate::imported::hex;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use scorchkit_core::{canonical_json_sha256, sha256_hex};
use scorchkit_time::UtcTimestamp;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Maximum bytes of an approved packet, including the encoded control documents.
pub const LIMIT: usize = 1536 * 1024;
const SCHEMA: &str = "scorchkit.pilot-report/v1";

fn rollout() -> Value {
    json!({
        "authorized":false,
        "local_use":{"decision":"hold","owner":"operator","requires":[
            "owner_confirmed_scope_and_gaps","approved_local_version_and_platform",
            "retention_and_recipients","independent_backup","restore_rehearsal","rollback_point","deployment_authorization"]},
        "live_manager":{"decision":"hold","owner":"product_owner","requires":[
            "provider_and_data_permission","approved_model_and_client","observed_live_receipt"]},
        "distribution":{"decision":"hold","owner":"release_maintainer","requires":[
            "qualified_native_platforms","signed_release_and_inventory","post_archive_receipt",
            "rollback_point","publication_authorization"]}
    })
}

/// Describe missing permissions without consulting any evidence.
pub fn pending() -> Value {
    json!({"schema":SCHEMA,"pilot":"pending","owner":"product_owner",
        "requires":["independently_trusted_owner_key","exact_packet_sha256","signed_read_scope_and_expiry",
            "project_revision_build_environment_and_policy","approved_issuers_and_withdrawals",
            "evidence_date_retention_and_recipients","separate_report_acknowledgment"],
        "verification":{"state":"unresolved","requires":"independent_post_change_receipt"},
        "audit":{"operation":"pilot","decision":"pending","input_read":false},"rollout":rollout()})
}

/// Permission to replay one digest in one mode before the owner's deadline.
pub struct Approval<'a> {
    key: [u8; 32],
    pin: &'a str,
    until: i64,
    fixture: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet {
    schema: String,
    fixture: bool,
    deployment_sha256: String,
    environment_sha256: String,
    captured_at: i64,
    retain_until: i64,
    recipients: Vec<String>,
    current: Record,
    change: Option<Change>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    plan_id: String,
    issuer_key: String,
    revoked_producers: Vec<String>,
    document_base64: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    case_id: String,
    scope_id: String,
    prior: Record,
}

struct Reading {
    report: Value,
    issuer: String,
    document: String,
}

impl Record {
    fn read(&self, fixture: bool) -> Checked<Reading> {
        let key = issuer::key_bytes(&self.issuer_key)?;
        let raw = STANDARD.decode(&self.document_base64).map_err(|_| "invalid pilot input")?;
        if raw.len() > 512 * 1024 || !hex(&self.plan_id, 64) {
            return Err("invalid pilot control record");
        }
        let request = serde_json::from_slice(&raw).map_err(|_| "invalid pilot control record")?;
        let report = controls::review(
            request,
            fixture,
            Some(&self.plan_id),
            Some(&self.issuer_key),
            &self.revoked_producers,
        )
        .map_err(|_| "cannot verify pilot controls")?;
        let report = serde_json::to_value(report).map_err(|_| "cannot project pilot record")?;
        Ok(Reading { report, issuer: sha256_hex(&key), document: sha256_hex(&raw) })
    }
}

impl Reading {
    fn release(&self) -> Checked<Value> {
        let plan = &self.report["plan"];
        if plan["purpose"] != "release_review" || !plan["release_sha256"].is_string() {
            return Err("pilot requires a release and build identity");
        }
        let mut gaps = Vec::new();
        let mut established = Vec::new();
        let mut excluded = Vec::new();
        for role in ["BUILD", "TENANT", "SESSION", "AUDIT"] {
            let coverage = self.report["coverage"][role].as_str().unwrap_or("not_in_plan");
            let row = json!({"control":role,"coverage":coverage});
            match coverage {
                "verified_pass" => established.push(row),
                "excluded" => excluded.push(json!({
                    "control":role,"reason":plan["controls"][role]["exclude"]
                })),
                _ => gaps.push(row),
            }
        }
        let checks = self.report["checks"].as_object().ok_or("missing pilot controls")?;
        let citations: Vec<_> = checks
            .iter()
            .map(|(id, check)| {
                let claim = &check["claim"];
                let control = claim["control"].as_str().unwrap_or_default();
                json!({
                    "citation":id,"control":control,"original_decision":check["decision"],
                    "current_coverage":self.report["coverage"][control],
                    "evidence_sha256":claim["evidence"],"inventory_sha256":claim["inventory"],
                    "producer_id":claim["producer_id"],
                    "issuer_verified":check["verified_issuer"]
                })
            })
            .collect();
        Ok(json!({
            "project_sha256":canonical_json_sha256(&plan["project"]),
            "engagement_sha256":canonical_json_sha256(&plan["engagement_id"]),
            "revision":plan["revision"],"build":plan["release_sha256"],
            "plan_id":self.report["plan_id"],"policy_version":plan["policy_version"],
            "issuer_sha256":self.issuer,"document_sha256":self.document,
            "established":established,"excluded":excluded,"open_questions":gaps,"checks":citations,
            "withdrawals":self.report["revoked_producers"],"disputed":self.report["session"]["disputed"],
            "panel_outstanding":self.report["handoff"]["outstanding"],"closing":self.report["handoff"]["closing"],
            "declared_workflow":{"decision":self.report["workflow"]["decision"],"next":self.report["workflow"]["next"]},
            "open_cases":self.report["remediation"]["open_cases"]
        }))
    }
}

impl Change {
    // The checkpoint covers all cases. Expose only this scope's signed citation IDs
    // in replay order, grouped by opaque part identity. Outcomes come from the reader.
    fn parts(&self, saved: &Value, repair: &Value) -> Vec<Value> {
        if repair["scope_id"] != self.scope_id {
            return Vec::new();
        }
        let mut parts = Vec::new();
        if let Some(outcomes) = repair["outcomes"].as_object() {
            for (part, outcome) in outcomes {
                let receipts: Vec<_> = saved["history"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|row| {
                        let claim = &row["claim"];
                        claim["case_id"] == self.case_id
                            && claim["retest"]["scope_id"] == self.scope_id
                            && claim["retest"]["part"] == *part
                    })
                    .map(|row| &row["id"])
                    .collect();
                parts.push(json!({"part_sha256":sha256_hex(part.as_bytes()),
                    "outcome":outcome,"receipts":receipts}));
            }
        }
        parts
    }

    fn verify(&self, current: &Reading, fixture: bool, captured: i64) -> Checked<Value> {
        if !hex(&self.case_id, 64) || !hex(&self.scope_id, 64) {
            return Err("invalid pilot repair selection");
        }
        let prior = self.prior.read(fixture)?;
        let plan = &current.report["plan"];
        let old = &prior.report["plan"];
        if old["project"] != plan["project"] || old["engagement_id"] != plan["engagement_id"] {
            return Err("wrong pilot repair owner");
        }
        let saved = &prior.report["remediation"];
        let repair = &saved["repairs"][&self.case_id];
        let decision = &saved["decisions"][&self.case_id];
        let scope = &repair["scope"];
        let latest =
            repair["last_checked_at"].as_str().and_then(|s| s.parse::<UtcTimestamp>().ok());
        let reason = if repair.is_null() {
            "missing_repair"
        } else if repair["scope_id"] != self.scope_id
            || scope["revision"] != plan["revision"]
            || old["revision"] == plan["revision"]
        {
            "stale_or_different_scope"
        } else if latest.is_none() {
            "missing_retest"
        } else if latest.is_some_and(|t| t.unix_parts() > (captured, 0)) {
            "after_capture"
        } else {
            decision.as_str().ok_or("missing repair state")?
        };
        let verified = reason == "independently_confirmed";
        Ok(json!({"state":if verified {"independently_confirmed"} else {"unresolved"},
            "reason":reason,"case_id":self.case_id,"scope_id":self.scope_id,"prior_revision":old["revision"],
            "prior_plan":prior.report["plan_id"],"prior_document":prior.document,"issuer_sha256":prior.issuer,
            "history_head":saved["head"],"parts":self.parts(saved,repair),
            "prior_open_cases":saved["open_cases"],"last_checked_at":repair["last_checked_at"]}))
    }
}

impl<'a> Approval<'a> {
    /// Authenticate the read grant against the independently pinned public key.
    pub fn verify(
        key: &str,
        pin: &'a str,
        until: i64,
        signature: &str,
        fixture: bool,
        now: UtcTimestamp,
    ) -> Checked<Self> {
        let key = issuer::key_bytes(key)?;
        let mode = if fixture { "fixture" } else { "private" };
        let message = format!("scorchkit.pilot-scope/v1:{mode}:{pin}:{until}");
        if !hex(pin, 64) || !issuer::authentic(Some(&key), Some(signature), &message) {
            return Err("pilot scope approval rejected");
        }
        let approval = Self { key, pin, until, fixture };
        approval.valid_at(now)?;
        Ok(approval)
    }

    /// Guard each read and the final handoff against expiry.
    pub const fn valid_at(&self, now: UtcTimestamp) -> Checked<()> {
        if now.unix_parts().0 >= self.until {
            return Err("expired pilot scope approval");
        }
        Ok(())
    }

    fn project(&self, packet: &Packet, now: UtcTimestamp) -> Checked<Value> {
        let recipients: BTreeSet<_> = packet.recipients.iter().collect();
        if packet.schema != "scorchkit.pilot/v1"
            || packet.fixture != self.fixture
            || !hex(&packet.environment_sha256, 64)
            || !hex(&packet.deployment_sha256, 64)
            || !(1..=16).contains(&recipients.len())
            || recipients.len() != packet.recipients.len()
            || recipients.iter().any(|id| !hex(id, 64))
            || packet.captured_at <= 0
            || packet.captured_at > now.unix_parts().0
            || packet.retain_until < self.until
        {
            return Err("invalid pilot scope, capture or retention");
        }
        let current = packet.current.read(self.fixture)?;
        let verification = match &packet.change {
            Some(change) => change.verify(&current, self.fixture, packet.captured_at)?,
            None => json!({"state":"unresolved","reason":"missing_post_change_receipt"}),
        };
        let release = current.release()?;
        let mut follow_up = Vec::new();
        if release["open_questions"].as_array().is_some_and(|questions| !questions.is_empty()) {
            follow_up.push("resolve_control_gaps_or_confirm_scope");
        }
        if release["open_cases"] != 0 {
            follow_up.push("review_or_supply_case_history");
        }
        if verification["state"] == "unresolved" {
            follow_up.push("obtain_independent_post_change_evidence");
        }
        follow_up.push("record_owner_decision_on_scope_and_residual_gaps");
        Ok(json!({"schema":SCHEMA,"fixture":self.fixture,"set_sha256":self.pin,
            "owner_sha256":sha256_hex(&self.key),"read_until":self.until,
            "captured_at":packet.captured_at,"retain_until":packet.retain_until,
            "recipients":recipients,"environment_sha256":packet.environment_sha256,
            "deployment_sha256":packet.deployment_sha256,"release":release,
            "verification":verification,"owner_review":follow_up,"rollout":rollout()}))
    }

    /// Replay exactly the approved packet and verify any separate acknowledgment.
    pub fn review(
        &self,
        bytes: &[u8],
        confirmation: Option<&str>,
        now: UtcTimestamp,
    ) -> Checked<Value> {
        self.valid_at(now)?;
        if bytes.len() > LIMIT || sha256_hex(bytes) != self.pin {
            return Err("pilot packet does not match approval");
        }
        let packet = serde_json::from_slice(bytes).map_err(|_| "invalid pilot packet")?;
        let mut report = self.project(&packet, now)?;
        let id = canonical_json_sha256(&report);
        let message = format!("scorchkit.pilot-report/v1:{id}");
        if confirmation.is_some() && !issuer::authentic(Some(&self.key), confirmation, &message) {
            return Err("pilot report acknowledgment rejected");
        }
        report["report_id"] = json!(id);
        report["owner_confirmation"] =
            json!(if confirmation.is_some() { "acknowledged" } else { "required" });
        report["pilot"] = json!(if self.fixture {
            "fictional_rehearsal"
        } else if confirmation.is_some() {
            "review_acknowledged"
        } else {
            "awaiting_owner"
        });
        report["audit"] = json!({"operation":"pilot","decision":report["pilot"],"input_read":true,"report_id":id});
        Ok(report)
    }
}

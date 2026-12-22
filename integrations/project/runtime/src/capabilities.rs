//! Pure project readiness rules. A report is never an execution grant.
use scorchkit_core::{canonical_json_sha256, exploration::review::Inventory};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Closed catalog for the pinned 093 inventory image.
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub(super) enum Operation {
    InventoryScan,
    InventoryReview,
    ReportVerify,
    WorkerInventory,
}

const OPERATIONS: [Operation; 4] = [
    Operation::InventoryScan,
    Operation::InventoryReview,
    Operation::ReportVerify,
    Operation::WorkerInventory,
];
pub(super) const WORKER: &str = include_str!("worker.id");

/// Private launcher facts. No values here are accepted as parameters on an MCP tool.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Context {
    pub(super) session: String,
    pub(super) image: String,
    pub(super) present: bool,
    pub(super) grants: Vec<Operation>,
    pub(super) format: Option<Inventory>,
    pub(super) inventory: Option<String>,
    pub(super) report: Option<String>,
}

impl Context {
    pub(super) fn resolve(
        &self,
        project: &str,
        revision: Option<&str>,
        policy: Option<&str>,
    ) -> super::Result<Value> {
        if !super::hex(&self.session, 32)
            || self.grants.len() > OPERATIONS.len()
            || self.grants.iter().collect::<BTreeSet<_>>().len() != self.grants.len()
            || !self.image.strip_prefix("sha256:").is_some_and(|id| super::hex(id, 64))
            || [&self.inventory, &self.report].into_iter().flatten().any(|id| !super::hex(id, 64))
        {
            return Err("invalid capability context".into());
        }
        let pinned = self.image == WORKER.trim();
        let installed = pinned && self.present;
        let mut callable = Vec::new();
        let mut operations = Vec::new();
        for op in OPERATIONS {
            let needs_report = op == Operation::ReportVerify;
            let application = op != Operation::WorkerInventory;
            let granted = self.grants.contains(&op);
            let mut gaps = Vec::new();
            for (missing, reason) in [
                (revision.is_none() || policy.is_none(), "missing_footprint"),
                (!pinned, "unqualified_worker"),
                (!self.present, "worker_unavailable"),
                (application && self.inventory.is_none(), "missing_inventory"),
                (application && self.format.is_none(), "missing_format"),
                (needs_report && self.report.is_none(), "missing_report"),
                (!granted, "missing_grant"),
            ] {
                if missing {
                    gaps.push(reason);
                }
            }
            if gaps.is_empty() {
                callable.push(op);
            }
            operations.push(json!({
                "name":op, "in_source":true, "registered":true, "packaged":installed,
                "granted":granted, "allowed":gaps.is_empty(), "gaps":gaps,
                "requires_report":needs_report, "requires_inventory":application, "provider_required":false,
                "formats":if application { json!(Inventory::ALL.map(Inventory::id)) } else { json!([]) }
            }));
        }
        let binding = canonical_json_sha256(&json!([project, revision, policy, self]));
        Ok(json!({
            "schema":"scorchkit.capabilities/v1", "project":project, "session":self.session,
            "binding":binding, "revision":revision, "policy":policy, "image":self.image,
            "worker":"scorchkit-worker", "worker_available":installed,
            "format":self.format, "operations":operations, "callable":callable,
            "utilities":[
                {"name":"sqv", "packaged":installed, "registered":false},
                {"name":"dpkg-query", "packaged":installed, "registered":true, "operation":"worker_inventory"},
                {"name":"jq", "packaged":false, "registered":false}
            ]
        }))
    }
}

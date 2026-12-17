//! Host-specific release assets stay in this adapter. The actual general router and this
//! preflight share the same published inventory. Historical routes never become capabilities.
use super::Transport;
use scorchkit_core::sha256_hex;
use scorchkit_mcp::contract::{tool_contracts, McpToolClass, PUBLISHED_TOOLS};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize)]
pub(super) struct Manifest {
    schema: &'static str,
    pub(super) files: BTreeMap<&'static str, String>,
    pub(super) workflows: BTreeMap<&'static str, Workflow>,
    pub(super) general_stdio: BTreeMap<&'static str, McpToolClass>,
    pub(super) managed_stdio: BTreeMap<&'static str, McpToolClass>,
    pub(super) retired: BTreeSet<&'static str>,
}

#[derive(Serialize)]
pub(super) struct Workflow {
    pub(super) transport: Transport,
    pub(super) operations: &'static [&'static str],
}

macro_rules! asset {
    ($files:ident, $path:expr) => {
        $files.insert($path, sha256_hex(include_bytes!(concat!("../../../", $path))))
    };
}
fn packaged(
    files: &mut BTreeMap<&'static str, String>,
    workflows: &mut BTreeMap<&'static str, Workflow>,
) {
    macro_rules! packaged {
        ($name:literal, $($op:literal),+) => {{
            asset!(files, concat!("plugins/scorchkit/skills/", $name, "/SKILL.md"));
            asset!(files, concat!("plugins/scorchkit/skills/", $name, "/agents/openai.yaml"));
            workflows.insert($name, Workflow { transport: Transport::GeneralStdio, operations: &[$($op),+] });
        }};
    }
    asset!(files, "plugins/scorchkit/.codex-plugin/plugin.json");
    asset!(files, "plugins/scorchkit/.mcp.json");
    packaged!(
        "prepare-security-engagement",
        "project_list",
        "project_show",
        "project_create",
        "db_migrate",
        "target_list",
        "target_add"
    );
    packaged!(
        "plan-security-engagement",
        "project_show",
        "target_list",
        "list_modules",
        "list_code_modules",
        "check_tools"
    );
    packaged!(
        "run-security-engagement",
        "project_show",
        "target_list",
        "list_modules",
        "check_tools",
        "scan_job_status",
        "scan_progress",
        "scan_job_cancel"
    );
    packaged!(
        "run-application-security-workflow",
        "project_show",
        "list_code_modules",
        "supply_chain_cache_status",
        "review_saved_run",
        "project_findings",
        "finding_show",
        "correlate_findings"
    );
    packaged!(
        "report-security-findings",
        "project_show",
        "project_status",
        "project_findings",
        "finding_show",
        "correlate_findings"
    );
    packaged!(
        "verify-security-remediation",
        "project_show",
        "target_list",
        "project_findings",
        "finding_show",
        "project_status",
        "list_modules",
        "finding_update_status"
    );
}
fn repository(
    files: &mut BTreeMap<&'static str, String>,
    workflows: &mut BTreeMap<&'static str, Workflow>,
) {
    macro_rules! local {
        ($name:literal, $($op:literal),+) => {{
            asset!(files, concat!(".agents/skills/", $name, "/SKILL.md"));
            workflows.insert($name, Workflow { transport: Transport::Host, operations: &[$($op),+] });
        }};
    }
    asset!(files, ".agents/skills/scorchkit-pipeline/agents/openai.yaml");
    local!("scorchkit-pipeline", "bin/pipeline.sh");
    local!(
        "scorchkit-daybreak-review",
        "defense_factory_bootstrap",
        "defense_factory_github_search",
        "defense_factory_scan_history",
        "defense_factory_canonical_findings_list",
        "defense_factory_workflow_get",
        "defense_factory_monitoring_scan_get",
        "review-findings",
        "review-controls"
    );
    local!("scorchkit-manage-review", "review-controls", "review-hook");
    local!("scorchkit-review-tenancy", "TENANT");
    local!("scorchkit-review-session", "SESSION");
    local!("scorchkit-review-audit", "AUDIT");
    local!("scorchkit-review-build", "BUILD");
    local!("scorchkit-review-close", "closing");
}
pub(super) fn reviewed() -> Manifest {
    let mut files = BTreeMap::new();
    let mut workflows = BTreeMap::new();
    packaged(&mut files, &mut workflows);
    repository(&mut files, &mut workflows);
    workflows.insert(
        "managed-review",
        Workflow {
            transport: Transport::ManagedStdio,
            operations: &["review_catalog", "review_step"],
        },
    );

    let mut general_stdio = BTreeMap::new();
    let mut retired = BTreeSet::new();
    for tool in tool_contracts() {
        if PUBLISHED_TOOLS.contains(&tool.name) {
            general_stdio.insert(tool.name, tool.tool_class);
        } else {
            retired.insert(tool.name);
        }
    }
    let managed_stdio = BTreeMap::from([
        ("review_catalog", McpToolClass::Read),
        ("review_step", McpToolClass::LocalState),
    ]);
    Manifest {
        schema: "scorchkit.host-manifest/v1",
        files,
        workflows,
        general_stdio,
        managed_stdio,
        retired,
    }
}

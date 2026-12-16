//! MCP prompt messages for reviewing saved project evidence.

use rmcp::model::{GetPromptResult, PromptMessage, Role};

/// Start a web assessment by defining its objective and reviewing existing evidence.
#[must_use]
pub fn build_full_assessment_prompt(target: &str) -> GetPromptResult {
    let target = serde_json::Value::String(target.to_owned());
    GetPromptResult::new(vec![
        PromptMessage::new_text(
            Role::User,
            format!("Requested assessment target (JSON string): {target}"),
        ),
        PromptMessage::new_text(
            Role::Assistant,
            "I will record the assessment objective, the authorized scope, and the evidence \
             needed to finish. I will review existing reports for the selected target and \
             distinguish covered areas from gaps. A gap remains open until there is evidence for it.",
        ),
    ])
    .with_description("Define a web assessment and review its recorded coverage")
}

/// Review a stored finding and the evidence needed to establish remediation.
#[must_use]
pub fn build_investigate_prompt(finding_id: &str) -> GetPromptResult {
    let finding_id = serde_json::Value::String(finding_id.to_owned());
    GetPromptResult::new(vec![
        PromptMessage::new_text(
            Role::User,
            format!("Requested finding ID (JSON string): {finding_id}"),
        ),
        PromptMessage::new_text(
            Role::Assistant,
            "I will review the saved finding and cite the original observation, affected \
             revision, and recorded fix if available. I will report what that evidence supports \
             and leave the conclusion open when verification is missing.",
        ),
    ])
    .with_description("Review a finding and its remediation evidence")
}

/// Build the remediation plan prompt.
#[must_use]
pub fn build_remediation_prompt(project: &str) -> GetPromptResult {
    GetPromptResult::new(vec![
        PromptMessage::new_text(
            Role::User,
            format!(
                "Generate a prioritized remediation plan for project '{project}'. \
                 List all findings from project_findings, then: \
                 1) Group by severity and exploitability \
                 2) Identify quick wins (low effort, high impact) \
                 3) Create a phased remediation timeline \
                 4) Include specific fix steps with code examples \
                 5) Estimate effort for each fix"
            ),
        ),
        PromptMessage::new_text(
            Role::Assistant,
            format!(
                "I'll create a prioritized remediation plan for '{project}'. \
                 Let me pull the findings and analyze them."
            ),
        ),
    ])
    .with_description(format!("Remediation plan for project {project}"))
}

/// Build the scan comparison prompt.
#[must_use]
pub fn build_compare_prompt(project: &str) -> GetPromptResult {
    GetPromptResult::new(vec![
        PromptMessage::new_text(
            Role::User,
            format!(
                "Compare the most recent scans for project '{project}'. \
                 Use project_show to find scan IDs, then: \
                 1) Identify new findings since the previous scan \
                 2) List findings absent from the newer scan and mark a fix verified only with supporting evidence \
                 3) Identify persistent findings (present in both) \
                 4) Assess trend direction (improving/declining) \
                 5) Highlight any severity escalations"
            ),
        ),
        PromptMessage::new_text(
            Role::Assistant,
            format!(
                "I'll compare the recent scans for '{project}'. \
                 Let me retrieve the scan history and findings."
            ),
        ),
    ])
    .with_description(format!("Scan comparison for project {project}"))
}

/// Build the executive summary prompt.
#[must_use]
pub fn build_executive_prompt(project: &str) -> GetPromptResult {
    GetPromptResult::new(vec![
        PromptMessage::new_text(
            Role::User,
            format!(
                "Generate a client-ready executive summary for project '{project}'. \
                 Use project_status for posture metrics and project_findings for details. \
                 The summary should include: \
                 1) Overall risk rating (Critical/High/Medium/Low) \
                 2) Key statistics (total findings by severity) \
                 3) Top 3-5 most critical issues with business impact \
                 4) Positive findings (what's done well) \
                 5) Strategic recommendations \
                 Format for a non-technical audience."
            ),
        ),
        PromptMessage::new_text(
            Role::Assistant,
            format!(
                "I'll generate an executive summary for '{project}'. \
                 Let me gather the security posture data."
            ),
        ),
    ])
    .with_description(format!("Executive summary for project {project}"))
}

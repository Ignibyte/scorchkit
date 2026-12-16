//! Operating instructions returned to clients during the MCP handshake.

/// Describe the live evidence and inventory interface on both transports.
pub const INSTRUCTIONS: &str = "\
Use ScorchKit to review recorded security evidence and manage project records. Start with
tools/list to discover the operations available in this session. list_modules and
list_code_modules describe scanner capabilities. check_tools reports local availability.
A catalog entry describes a tool and grants no permission to execute it.

Select a project with project_list and project_show. Use project_status and project_findings
to identify recorded observations. Use finding_show to inspect the underlying evidence.
Keep scanner observations separate from your interpretation. Cite the finding or evidence
identifier when explaining a conclusion. Record missing coverage as an open question.
Use correlate_findings to review possible relationships between recorded findings.

Use review_saved_run with the original run and ledger JSON and their saved digests. It
checks the two documents agree and returns the run state and coverage gaps. The result
describes the supplied records. It grants no permissions and changes no project data.

Use scan_job_status or scan_progress to check existing work. Direct scan launches,
scheduling and resumption are retired on both transports. If an operation is unavailable,
report the gap to the caller. A project registration, client name, or supplied run ID grants
no execution authority. Do not substitute a host shell for an unavailable operation.

Use the structuredContent result to check the schema version, tool, principal and outcome.
A protocol error means the request did not produce a tool result. Distinguish a failed
read from an empty result. Preserve the original evidence when recording a triage decision.";

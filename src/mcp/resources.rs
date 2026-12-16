//! MCP resource implementations.
//!
//! Exposes `ScorchKit` project data as read-only browsable MCP resources.
//! Resources complement the tool interface by allowing MCP clients to
//! discover and browse project data without knowing which tools to call.
//!
//! # URI Scheme
//!
//! Project resources use the `scorchkit://` protocol prefix. The optional conversation-native
//! workbench uses the MCP Apps `ui://` scheme:
//!
//! - `scorchkit://projects` — list all projects
//! - `scorchkit://projects/{id}` — single project details
//! - `scorchkit://projects/{id}/scans` — scan history
//! - `scorchkit://projects/{id}/scans/{scan_id}` — single scan
//! - `scorchkit://projects/{id}/findings` — tracked findings
//! - `scorchkit://projects/{id}/findings/{finding_id}` — single finding
//! - `ui://scorchkit/conversation-workbench/v1` — self-contained conversation workbench

use rmcp::model::{
    Annotations, JsonObject, ListResourceTemplatesResult, ListResourcesResult, MetaObject,
    ReadResourceResult, Resource, ResourceContents, ResourceTemplate,
};
use serde_json::Value;
use uuid::Uuid;

use super::server::ScorchKitServer;
use crate::storage::{findings, projects, scans};
use scorchkit_control::{ControlQueryV1, ControlRequestV1, ControlResultV1, PageRequestV1};
use scorchkit_mcp::contract::{CONVERSATION_WORKBENCH_RESOURCE_URI, MCP_UI_RESOURCE_MIME};

/// URI prefix for all `ScorchKit` resources.
const URI_PREFIX: &str = "scorchkit://";

const CONVERSATION_WORKBENCH_HTML: &str = include_str!("conversation-workbench.html");

/// Parsed resource URI identifying what data to return.
enum ResourceKind {
    /// Self-contained optional MCP Apps conversation workbench.
    ConversationWorkbench,
    /// List all projects.
    Projects,
    /// Single project by UUID.
    Project(Uuid),
    /// All scans for a project.
    ProjectScans(Uuid),
    /// Single scan by project UUID and scan UUID.
    Scan(Uuid, Uuid),
    /// All findings for a project.
    ProjectFindings(Uuid),
    /// Single finding by project UUID and finding UUID.
    Finding(Uuid, Uuid),
}

/// Parse a resource URI into a [`ResourceKind`].
///
/// Returns `None` if the URI is not the exact workbench URI and does not match a recognized
/// `scorchkit://` path.
fn parse_resource_uri(uri: &str) -> Option<ResourceKind> {
    if uri == CONVERSATION_WORKBENCH_RESOURCE_URI {
        return Some(ResourceKind::ConversationWorkbench);
    }
    let path = uri.strip_prefix(URI_PREFIX)?;
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

    match segments.as_slice() {
        ["projects"] => Some(ResourceKind::Projects),
        ["projects", id] => {
            let uuid = Uuid::parse_str(id).ok()?;
            Some(ResourceKind::Project(uuid))
        }
        ["projects", id, "scans"] => {
            let uuid = Uuid::parse_str(id).ok()?;
            Some(ResourceKind::ProjectScans(uuid))
        }
        ["projects", id, "scans", scan_id] => {
            let project_uuid = Uuid::parse_str(id).ok()?;
            let scan_uuid = Uuid::parse_str(scan_id).ok()?;
            Some(ResourceKind::Scan(project_uuid, scan_uuid))
        }
        ["projects", id, "findings"] => {
            let uuid = Uuid::parse_str(id).ok()?;
            Some(ResourceKind::ProjectFindings(uuid))
        }
        ["projects", id, "findings", finding_id] => {
            let project_uuid = Uuid::parse_str(id).ok()?;
            let finding_uuid = Uuid::parse_str(finding_id).ok()?;
            Some(ResourceKind::Finding(project_uuid, finding_uuid))
        }
        _ => None,
    }
}

/// Build a JSON text resource content for a given URI.
fn json_content(uri: &str, json: &str) -> ResourceContents {
    ResourceContents::text(json, uri).with_mime_type("application/json")
}

fn conversation_workbench_meta() -> MetaObject {
    let mut csp = JsonObject::new();
    for key in ["connectDomains", "resourceDomains", "frameDomains", "baseUriDomains"] {
        csp.insert(key.to_string(), Value::Array(Vec::new()));
    }
    let mut ui = JsonObject::new();
    ui.insert("prefersBorder".to_string(), Value::Bool(true));
    ui.insert("csp".to_string(), Value::Object(csp));
    let mut meta = JsonObject::new();
    meta.insert("ui".to_string(), Value::Object(ui));
    MetaObject(meta)
}

fn conversation_workbench_resource() -> Resource {
    let mut resource =
        Resource::new(CONVERSATION_WORKBENCH_RESOURCE_URI, "ScorchKit Conversation Workbench")
            .with_title("ScorchKit Security Workbench")
            .with_description("Optional posture, finding evidence, triage, and attack-path views")
            .with_mime_type(MCP_UI_RESOURCE_MIME)
            .with_meta(conversation_workbench_meta());
    resource.size = u64::try_from(CONVERSATION_WORKBENCH_HTML.len()).ok();
    resource
}

fn conversation_workbench_content() -> ResourceContents {
    ResourceContents::text(CONVERSATION_WORKBENCH_HTML, CONVERSATION_WORKBENCH_RESOURCE_URI)
        .with_mime_type(MCP_UI_RESOURCE_MIME)
        .with_meta(conversation_workbench_meta())
}

/// Build the static list of resource templates.
///
/// Templates describe parameterized URI patterns that clients can
/// fill in to access specific resources.
#[must_use]
fn resource_templates() -> Vec<ResourceTemplate> {
    vec![
        ResourceTemplate::new("scorchkit://projects/{project_id}", "Project Details")
            .with_description("View a specific security assessment project")
            .with_mime_type("application/json"),
        ResourceTemplate::new("scorchkit://projects/{project_id}/scans", "Project Scans")
            .with_description("Scan history for a project")
            .with_mime_type("application/json"),
        ResourceTemplate::new("scorchkit://projects/{project_id}/scans/{scan_id}", "Scan Details")
            .with_description("View a specific scan record")
            .with_mime_type("application/json"),
        ResourceTemplate::new("scorchkit://projects/{project_id}/findings", "Project Findings")
            .with_description("Tracked vulnerability findings for a project")
            .with_mime_type("application/json"),
        ResourceTemplate::new(
            "scorchkit://projects/{project_id}/findings/{finding_id}",
            "Finding Details",
        )
        .with_description("View a specific vulnerability finding")
        .with_mime_type("application/json"),
    ]
}

/// Convert a [`ScorchError`](crate::engine::error::ScorchError) into an
/// MCP JSON-RPC error for resource operations.
/// This function is used as a function pointer with `map_err(db_error)`,
/// which requires taking ownership of the error value.
// JUSTIFICATION: map_err requires this exact by-value function-pointer signature.
#[allow(clippy::needless_pass_by_value)]
fn db_error(e: crate::engine::error::ScorchError) -> rmcp::ErrorData {
    rmcp::ErrorData::internal_error(format!("database error: {e}"), None)
}

/// Verify a project exists, returning a not-found error if absent.
async fn require_project(pool: &sqlx::PgPool, id: Uuid) -> Result<(), rmcp::ErrorData> {
    projects::get_project(pool, id).await.map_err(db_error)?.ok_or_else(|| {
        rmcp::ErrorData::resource_not_found(format!("project '{id}' not found"), None)
    })?;
    Ok(())
}

/// Serialize a value to pretty JSON, mapping errors to MCP internal errors.
fn to_json(value: &impl serde::Serialize) -> Result<String, rmcp::ErrorData> {
    serde_json::to_string_pretty(value)
        .map_err(|e| rmcp::ErrorData::internal_error(e.to_string(), None))
}

/// Public business logic methods for MCP resources.
impl ScorchKitServer {
    /// List all available resources.
    ///
    /// Always returns the database-free conversation workbench. When a database is attached, also
    /// returns the static `scorchkit://projects` collection and one resource per project.
    ///
    /// # Errors
    ///
    /// Returns an error if an attached database query fails.
    pub async fn do_list_resources(&self) -> Result<ListResourcesResult, rmcp::ErrorData> {
        let mut resources = vec![conversation_workbench_resource()];
        let Some(pool) = self.pool.as_ref() else {
            return Ok(ListResourcesResult::with_all_items(resources));
        };
        let project_list = projects::list_projects(pool).await.map_err(db_error)?;

        resources.push(
            Resource::new("scorchkit://projects", "All Projects")
                .with_description("List of all security assessment projects")
                .with_mime_type("application/json"),
        );

        for project in &project_list {
            let uri = format!("scorchkit://projects/{}", project.id);
            let mut annotations = Annotations::default();
            annotations.last_modified = Some(project.updated_at.to_string());
            resources.push(
                Resource::new(&uri, &project.name)
                    .with_description(if project.description.is_empty() {
                        format!("Project: {}", project.name)
                    } else {
                        project.description.clone()
                    })
                    .with_mime_type("application/json")
                    .with_annotations(annotations),
            );
        }

        Ok(ListResourcesResult::with_all_items(resources))
    }

    /// List all resource templates.
    ///
    /// Returns the static set of URI templates for parameterized
    /// resource access.
    #[must_use]
    pub fn do_list_resource_templates(&self) -> ListResourceTemplatesResult {
        ListResourceTemplatesResult::with_all_items(resource_templates())
    }

    /// Read a resource by URI.
    ///
    /// Parses the URI, fetches the requested data from the database,
    /// and returns it as JSON text content.
    ///
    /// # Errors
    ///
    /// Returns an error if the URI is invalid, the requested resource
    /// does not exist, or the database query fails.
    pub async fn do_read_resource(&self, uri: &str) -> Result<ReadResourceResult, rmcp::ErrorData> {
        let kind = parse_resource_uri(uri).ok_or_else(|| {
            rmcp::ErrorData::invalid_params(format!("invalid resource URI: {uri}"), None)
        })?;

        if matches!(kind, ResourceKind::ConversationWorkbench) {
            return Ok(ReadResourceResult::new(vec![conversation_workbench_content()]));
        }

        let json = self.read_resource_json(&kind).await?;
        Ok(ReadResourceResult::new(vec![json_content(uri, &json)]))
    }

    /// Fetch the JSON content for a parsed resource kind.
    async fn read_resource_json(&self, kind: &ResourceKind) -> Result<String, rmcp::ErrorData> {
        let pool = self.pool.as_ref().ok_or_else(|| {
            rmcp::ErrorData::internal_error(
                "database unavailable: project resources require an attached database",
                None,
            )
        })?;
        match kind {
            ResourceKind::ConversationWorkbench => Err(rmcp::ErrorData::internal_error(
                "conversation workbench must be read through its static resource path",
                None,
            )),
            ResourceKind::Projects => {
                let list = projects::list_projects(pool).await.map_err(db_error)?;
                to_json(&list)
            }
            ResourceKind::Project(id) => {
                let project =
                    projects::get_project(pool, *id).await.map_err(db_error)?.ok_or_else(|| {
                        rmcp::ErrorData::resource_not_found(
                            format!("project '{id}' not found"),
                            None,
                        )
                    })?;
                let targets = projects::list_targets(pool, project.id).await.map_err(db_error)?;
                let scan_list = scans::list_scans(pool, project.id).await.map_err(db_error)?;
                let finding_list =
                    findings::list_findings(pool, project.id).await.map_err(db_error)?;
                to_json(&serde_json::json!({
                    "project": project,
                    "targets": targets,
                    "scan_count": scan_list.len(),
                    "finding_count": finding_list.len(),
                    "recent_scans": scan_list.iter().take(5).collect::<Vec<_>>(),
                }))
            }
            ResourceKind::ProjectScans(project_id) => {
                require_project(pool, *project_id).await?;
                let list = scans::list_scans(pool, *project_id).await.map_err(db_error)?;
                to_json(&list)
            }
            ResourceKind::Scan(project_id, scan_id) => {
                require_project(pool, *project_id).await?;
                let scan = scans::get_project_scan(pool, *project_id, *scan_id)
                    .await
                    .map_err(db_error)?
                    .ok_or_else(|| {
                        rmcp::ErrorData::resource_not_found(
                            format!("scan '{scan_id}' not found"),
                            None,
                        )
                    })?;
                to_json(&scan)
            }
            ResourceKind::ProjectFindings(project_id) => {
                require_project(pool, *project_id).await?;
                let list = self.control_resource_findings(*project_id).await?;
                to_json(&list)
            }
            ResourceKind::Finding(project_id, finding_id) => {
                require_project(pool, *project_id).await?;
                let belongs_to_project = findings::get_finding(pool, *finding_id)
                    .await
                    .map_err(db_error)?
                    .is_some_and(|finding| finding.project_id == *project_id);
                if !belongs_to_project {
                    return Err(rmcp::ErrorData::resource_not_found(
                        format!("finding '{finding_id}' not found"),
                        None,
                    ));
                }
                let result = self
                    .execute_control(ControlRequestV1::query(
                        ControlQueryV1::GetFinding { id: *finding_id },
                        self.config.engagement.as_ref().map(|engagement| engagement.id),
                    ))
                    .await
                    .map_err(control_resource_error)?;
                let ControlResultV1::Finding(finding) = result else {
                    return Err(rmcp::ErrorData::internal_error(
                        "control service returned an unexpected finding resource",
                        None,
                    ));
                };
                to_json(&finding)
            }
        }
    }

    async fn control_resource_findings(
        &self,
        project_id: Uuid,
    ) -> Result<Vec<scorchkit_control::FindingViewV1>, rmcp::ErrorData> {
        let mut findings = Vec::new();
        let mut cursor = None;
        loop {
            let result = self
                .execute_control(ControlRequestV1::query(
                    ControlQueryV1::ListFindings {
                        project_id,
                        page: PageRequestV1 {
                            cursor,
                            limit: self.config.control_api.default_page_size,
                        },
                    },
                    self.config.engagement.as_ref().map(|engagement| engagement.id),
                ))
                .await
                .map_err(control_resource_error)?;
            let ControlResultV1::Findings(page) = result else {
                return Err(rmcp::ErrorData::internal_error(
                    "control service returned an unexpected finding resource page",
                    None,
                ));
            };
            findings.extend(page.items);
            if findings.len() > 10_000 {
                return Err(rmcp::ErrorData::internal_error(
                    "finding resource exceeds the bounded 10000-item compatibility limit",
                    None,
                ));
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                return Ok(findings);
            }
        }
    }
}

fn control_resource_error(message: String) -> rmcp::ErrorData {
    rmcp::ErrorData::internal_error(message, None)
}

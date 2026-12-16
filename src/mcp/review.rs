//! A separate, deliberately narrow stdio router for one host-bound investigation.
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig};
use rmcp::{tool, tool_handler, tool_router, ServerHandler, ServiceExt};
use scorchkit_mcp::types::ReviewStepParams;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::engine::error::ScorchError;
use crate::review::Inventory;
use crate::team::{ReviewRequest, TeamSession};

#[derive(Clone)]
struct Managed {
    session: TeamSession,
    name: String,
    artifact: String,
    pin: Option<Inventory>,
    limits: (usize, usize),
}

fn failure(message: &str) -> CallToolResult {
    CallToolResult::structured_error(json!({"error":message}))
}

impl Managed {
    fn response(&self, value: Value) -> CallToolResult {
        if serde_json::to_vec(&value).is_ok_and(|bytes| bytes.len() <= self.limits.1) {
            CallToolResult::structured(value)
        } else {
            failure("review exceeds the response budget")
        }
    }
}

#[tool_router]
impl Managed {
    #[tool(
        description = "List this review's bound input, supported inventory formats, tool availability and action examples. No external tools run.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn review_catalog(&self) -> CallToolResult {
        match self.session.bound_catalog(self.pin).await {
            Ok(mut catalog) => {
                catalog["name"] = json!(self.name);
                catalog["artifact"] = json!(self.artifact);
                let mut examples = vec![json!({"name":self.name,"action":{"kind":"show"}})];
                if let Some(modules) = catalog["available"].as_array() {
                    for module in modules.iter().filter_map(Value::as_str) {
                        examples.push(json!({"name":self.name,"action":{"kind":"open",
                            "artifact":self.artifact,"module":module,
                            "objective":catalog["modules"][module]["criterion"]}}));
                        examples.push(json!({"kind":"select","module":module}));
                    }
                    if !modules.is_empty() {
                        examples.extend([
                            json!({"kind":"collect","revision":self.artifact}),
                            json!({"kind":"evaluate","citation":"copy review.citation","assessment":"Describe only the retained inventory"}),
                            json!({"kind":"close","outcome":"achieved","reason":"Inventory counted and evaluated"})
                        ]);
                    }
                }
                catalog["examples"] = Value::Array(examples);
                self.response(catalog)
            }
            Err(error) => failure(&error.message),
        }
    }

    #[tool(
        description = "Read or advance this review. Pass one JSON document in request_json. After open include name, run_id from review.run.task, parent revision and action. Check close_outcomes before closing. Use show to resume. Only listed eligible steps are permitted.",
        annotations(read_only_hint = false, destructive_hint = false, open_world_hint = false)
    )]
    async fn review_step(&self, params: Parameters<ReviewStepParams>) -> CallToolResult {
        let raw = params.0.request_json;
        if raw.len() > self.limits.0.min(8192) {
            return failure("review request too large");
        }
        let Ok(request) = serde_json::from_str::<ReviewRequest>(&raw) else {
            return failure("invalid review request");
        };
        if request.name != self.name {
            return failure("name outside managed session");
        }
        match self
            .session
            .bound_review(Uuid::new_v4(), request, Some((&self.artifact, self.pin)))
            .await
        {
            Ok(response) => serde_json::to_value(response)
                .map_or_else(|_| failure("could not encode review"), |value| self.response(value)),
            Err(error) => CallToolResult::structured_error(json!(error)),
        }
    }
}

#[tool_handler(router = Self::tool_router())]
impl ServerHandler for Managed {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("scorchkit-managed-review",env!("CARGO_PKG_VERSION")))
            .with_instructions("Use review_catalog, then review_step. Respect the primary objective, report gaps and preserve citations. Imported records never establish that an external tool ran here. No shell or tool launch is available.".to_string())
    }
}

/// Serve the authenticated session over a dedicated stdio stream.
pub async fn serve(
    session: TeamSession,
    name: String,
    artifact: String,
    module: Option<&str>,
    limits: (usize, usize),
) -> crate::engine::error::Result<()> {
    if name.is_empty()
        || !name.as_bytes()[0].is_ascii_alphanumeric()
        || name.len() > 63
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
        || artifact.len() != 64
        || !artifact.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(ScorchError::Config("invalid review name or digest".into()));
    }
    let pin = module
        .map(|id| {
            Inventory::ALL
                .into_iter()
                .find(|m| m.id() == id)
                .ok_or_else(|| ScorchError::Config("unknown review module".into()))
        })
        .transpose()?;
    let managed = Managed { session, name, artifact, pin, limits };
    // Bound the entire JSON-RPC envelope before deserialization. The nested edit
    // has its own smaller cap even when a client escapes every character.
    let (input, output) = rmcp::transport::io::stdio();
    let transport =
        rmcp::transport::async_rw::AsyncRwTransport::<rmcp::RoleServer, _, _>::new(input, output)
            .with_max_line_length(limits.0.min(64 * 1024));
    let service = Box::pin(managed.serve(transport))
        .await
        .map_err(|_| ScorchError::Config("review MCP initialization failed".into()))?;
    service.waiting().await.map_err(|_| ScorchError::Config("review MCP session failed".into()))?;
    Ok(())
}

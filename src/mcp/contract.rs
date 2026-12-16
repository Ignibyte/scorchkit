//! Router integration for package-owned MCP contracts.

use std::sync::Arc;

use rmcp::handler::server::common::FromContextPart;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::{IntoCallToolResult, ToolCallContext};
use rmcp::model::{
    CallToolResponse, CallToolResult, ClientCapabilities, ContentBlock, JsonObject, Tool,
};
use serde_json::Value;

use super::server::McpTransportPrincipal;
use super::server::ScorchKitServer;
use crate::report::terminal::escape_terminal_text;

pub use scorchkit_mcp::contract::{
    conversation_view, tool_contract, tool_contracts, McpClientAttribution, McpConversationView,
    McpPrincipalContext, McpToolClass, McpToolContract, McpToolEnvelope, McpToolError,
    McpToolOutcome, CONVERSATION_WORKBENCH_RESOURCE_URI, MCP_OUTPUT_SCHEMA_VERSION,
    MCP_UI_EXTENSION_ID, MCP_UI_RESOURCE_MIME,
};
use scorchkit_mcp::integration::{
    error_envelope, success_envelope, tool_contract_meta, v1_output_schema,
};

const TOOL_CONTRACTS: &[McpToolContract] = tool_contracts();

fn call_principal(context: &ToolCallContext<'_, ScorchKitServer>) -> McpPrincipalContext {
    let client_attribution =
        context.request_context().peer.peer_info().map(|info| McpClientAttribution {
            name: info.client_info.name.clone(),
            version: info.client_info.version.clone(),
            trusted: false,
        });
    let (kind, subject) = match &context.service.transport_principal {
        McpTransportPrincipal::LocalProcess => {
            ("local_process".to_string(), "local-mcp-process".to_string())
        }
        McpTransportPrincipal::AuthenticatedBearer { subject } => {
            ("authenticated_bearer".to_string(), subject.clone())
        }
    };
    McpPrincipalContext { kind, subject, client_attribution }
}

/// Routed name and local principal extracted from rmcp's request context.
pub(crate) struct McpCallContext {
    tool: String,
    principal: McpPrincipalContext,
}

impl FromContextPart<ToolCallContext<'_, ScorchKitServer>> for McpCallContext {
    fn from_context_part(
        context: &mut ToolCallContext<'_, ScorchKitServer>,
    ) -> Result<Self, rmcp::ErrorData> {
        Ok(Self { tool: context.name().to_string(), principal: call_principal(context) })
    }
}

/// Adapter that retains legacy text and adds the native structured envelope.
pub(crate) struct McpToolCallResult {
    text: String,
    envelope: McpToolEnvelope,
}

impl IntoCallToolResult for McpToolCallResult {
    fn into_call_tool_result(self) -> Result<CallToolResponse, rmcp::ErrorData> {
        let structured = serde_json::to_value(&self.envelope).map_err(|error| {
            rmcp::ErrorData::internal_error(
                format!("failed to serialize ScorchKit MCP result: {error}"),
                None,
            )
        })?;
        let mut result = match self.envelope.outcome {
            McpToolOutcome::Success => CallToolResult::structured(structured),
            McpToolOutcome::Error => CallToolResult::structured_error(structured),
        };
        result.content = vec![ContentBlock::text(self.text)];
        Ok(CallToolResponse::Complete(result))
    }
}

/// Decorate all macro-generated routes from the canonical contract inventory.
pub(crate) fn decorate_tool_router(router: &mut ToolRouter<ScorchKitServer>) -> Result<(), String> {
    if router.map.len() != TOOL_CONTRACTS.len() {
        return Err(format!(
            "MCP tool router has {} routes but contract inventory has {}",
            router.map.len(),
            TOOL_CONTRACTS.len()
        ));
    }
    let output_schema: Arc<JsonObject> = v1_output_schema()?;
    for (name, route) in &mut router.map {
        let contract = tool_contract(name)
            .ok_or_else(|| format!("MCP tool '{name}' has no contract classification"))?;
        let annotations = contract.annotations();
        route.attr.title.clone_from(&annotations.title);
        route.attr.annotations = Some(annotations);
        route.attr.output_schema = Some(Arc::clone(&output_schema));
        route.attr.meta = Some(tool_contract_meta(contract));
    }
    for contract in TOOL_CONTRACTS {
        if !router.map.contains_key(contract.name) {
            return Err(format!("MCP contract '{}' has no routed tool", contract.name));
        }
    }
    Ok(())
}

/// Whether an initialized peer explicitly negotiated this workbench MIME type.
pub(crate) fn client_supports_conversation_workbench(
    capabilities: Option<&ClientCapabilities>,
) -> bool {
    capabilities
        .and_then(|capabilities| capabilities.extensions.as_ref())
        .and_then(|extensions| extensions.get(MCP_UI_EXTENSION_ID))
        .and_then(|settings| settings.get("mimeTypes"))
        .and_then(Value::as_array)
        .is_some_and(|mime_types| {
            mime_types.iter().any(|mime| mime.as_str() == Some(MCP_UI_RESOURCE_MIME))
        })
}

/// Return the canonical tool inventory, withholding app-only metadata from headless peers.
pub(crate) fn tools_for_client(capabilities: Option<&ClientCapabilities>) -> Vec<Tool> {
    let mut tools = ScorchKitServer::contract_tool_router().list_all();
    if !client_supports_conversation_workbench(capabilities) {
        for tool in &mut tools {
            if let Some(meta) = &mut tool.meta {
                meta.0.remove("ui");
            }
        }
    }
    tools
}

impl ScorchKitServer {
    pub(crate) fn contract_tool_router() -> ToolRouter<Self> {
        let mut router = Self::tool_router();
        decorate_tool_router(&mut router)
            .unwrap_or_else(|error| panic!("invalid ScorchKit MCP tool contract: {error}"));
        router
            .map
            .retain(|name, _| scorchkit_mcp::contract::PUBLISHED_TOOLS.contains(&name.as_ref()));
        router
    }

    pub(crate) fn mcp_tool_result(
        context: McpCallContext,
        result: Result<String, String>,
    ) -> McpToolCallResult {
        let contract = tool_contract(&context.tool)
            .unwrap_or_else(|| panic!("routed MCP tool '{}' has no contract", context.tool));
        match result {
            Ok(text) => McpToolCallResult {
                envelope: success_envelope(
                    &context.tool,
                    contract.tool_class,
                    context.principal,
                    &text,
                ),
                text,
            },
            Err(message) => {
                let message =
                    escape_terminal_text(&crate::engine::observation::redact_text(&message));
                McpToolCallResult {
                    envelope: error_envelope(
                        &context.tool,
                        contract.tool_class,
                        context.principal,
                        message.clone(),
                    ),
                    text: message,
                }
            }
        }
    }
}

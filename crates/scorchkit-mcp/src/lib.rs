//! Stable MCP input schemas, result envelopes, and host instructions.

pub mod contract;
pub mod instructions;
pub mod review_prompts;
pub mod types;

/// Narrow cross-package helpers used by the root MCP transport adapter.
#[doc(hidden)]
pub mod integration {
    use std::sync::Arc;

    use rmcp::handler::server::common::schema_for_input;
    use rmcp::model::{JsonObject, MetaObject};

    use crate::contract::{McpPrincipalContext, McpToolClass, McpToolContract, McpToolEnvelope};

    /// Return the published v1 envelope schema.
    ///
    /// v1 describes the object a client can deserialize. The SDK's input schema
    /// generator retains that contract, including optional nullable fields.
    ///
    /// # Errors
    ///
    /// Returns an error if the envelope schema has a non-object root.
    pub fn v1_output_schema() -> Result<Arc<JsonObject>, String> {
        schema_for_input::<McpToolEnvelope>()
    }

    /// Build a successful structured result envelope.
    #[must_use]
    pub fn success_envelope(
        tool: &str,
        tool_class: McpToolClass,
        principal: McpPrincipalContext,
        text: &str,
    ) -> McpToolEnvelope {
        McpToolEnvelope::success(tool, tool_class, principal, text)
    }

    /// Build an error structured result envelope.
    #[must_use]
    pub fn error_envelope(
        tool: &str,
        tool_class: McpToolClass,
        principal: McpPrincipalContext,
        message: String,
    ) -> McpToolEnvelope {
        McpToolEnvelope::error(tool, tool_class, principal, message)
    }

    /// Build the MCP metadata attached to one routed tool.
    #[must_use]
    pub fn tool_contract_meta(contract: McpToolContract) -> MetaObject {
        contract.meta()
    }

    /// Build the presentation title used by generated MCP routes.
    #[must_use]
    pub fn tool_title(name: &str) -> String {
        crate::contract::tool_title(name)
    }
}

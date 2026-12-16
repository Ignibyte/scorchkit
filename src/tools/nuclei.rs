use async_trait::async_trait;
use scorchkit_core::{
    AdapterExecutionAssessment, AdapterExecutionGap, AdapterExecutionGapKind,
    AdapterExecutionStatus, AdapterInputIdentity, AdapterParseOutcome,
};
use scorchkit_policy::EffectClass;

use crate::engine::error::{Result, ScorchError};
use crate::engine::events::ScanEvent;
use crate::engine::finding::Finding;
use crate::engine::module_trait::{ModuleCategory, ScanModule};
use crate::engine::observation::redact_text;
use crate::engine::scan_context::ScanContext;
use crate::trusted_nuclei::collection::{load_collection, VerifiedNucleiCollection};
use crate::trusted_nuclei::invocation::{
    probe_version, resolve_target, scan_templates, validate_templates, verify_scan_trust,
};
use crate::trusted_nuclei::parser::parse_nuclei_output;
use crate::trusted_nuclei::workspace::NucleiWorkspace;

/// Trusted, application-only Nuclei template execution.
#[derive(Debug)]
pub struct NucleiModule;

#[async_trait]
impl ScanModule for NucleiModule {
    fn name(&self) -> &'static str {
        "Nuclei Vulnerability Scanner"
    }

    fn id(&self) -> &'static str {
        "nuclei"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::Scanner
    }

    fn description(&self) -> &'static str {
        "Trusted application-only template scanning via Nuclei"
    }

    fn requires_external_tool(&self) -> bool {
        true
    }

    fn required_tool(&self) -> Option<&str> {
        Some("nuclei")
    }

    async fn run(&self, context: &ScanContext) -> Result<Vec<Finding>> {
        run_trusted_nuclei(context).await
    }
}

#[allow(clippy::too_many_lines)] // JUSTIFICATION: linear fail-closed trust stages make bypass review explicit.
async fn run_trusted_nuclei(context: &ScanContext) -> Result<Vec<Finding>> {
    let config = &context.config.nuclei;
    let Some(manifest) = config.collection_manifest.as_deref() else {
        return fail(
            context,
            AdapterExecutionAssessment::new("nuclei"),
            AdapterExecutionStatus::Incomplete,
            AdapterExecutionGapKind::ConfigurationUnavailable,
            "collection",
            ScorchError::Config("trusted Nuclei requires nuclei.collection_manifest".to_string()),
        );
    };

    let collection = match load_collection(context, manifest, config) {
        Ok(collection) => collection,
        Err(error) => {
            let kind = collection_gap_kind(&error);
            return fail(
                context,
                AdapterExecutionAssessment::new("nuclei"),
                AdapterExecutionStatus::Degraded,
                kind,
                "collection",
                error,
            );
        }
    };
    let mut assessment = collection_assessment(&collection);
    let effect = collection.strongest_effect;
    context.events.publish(ScanEvent::Custom {
        kind: "nuclei.collection_verified".to_string(),
        data: serde_json::json!({
            "collection_identity": collection.identity,
            "signer_identity": collection.signer_identity,
            "template_count": collection.templates.len(),
            "effect": effect_name(effect),
        }),
    });

    if let Err(error) = context.authorize_adapter_effect(effect) {
        return fail(
            context,
            assessment,
            AdapterExecutionStatus::Incomplete,
            AdapterExecutionGapKind::UnsupportedCapability,
            "authorization",
            error,
        );
    }

    let target = match resolve_target(context, effect).await {
        Ok(target) => target,
        Err(error) => {
            let kind = if matches!(&error, ScorchError::Policy(_)) {
                AdapterExecutionGapKind::UnsupportedCapability
            } else {
                AdapterExecutionGapKind::ConfigurationUnavailable
            };
            return fail(
                context,
                assessment,
                AdapterExecutionStatus::Incomplete,
                kind,
                "target",
                error,
            );
        }
    };
    let workspace = match NucleiWorkspace::create(&collection) {
        Ok(workspace) => workspace,
        Err(error) => {
            return fail(
                context,
                assessment,
                AdapterExecutionStatus::Degraded,
                AdapterExecutionGapKind::ExecutionFailed,
                "workspace",
                error,
            );
        }
    };
    let program = context.config.tools.get_path("nuclei");
    let version = match probe_version(context, &program, &workspace, config, effect).await {
        Ok(version) => version,
        Err(error) => {
            return fail(
                context,
                assessment,
                AdapterExecutionStatus::Degraded,
                AdapterExecutionGapKind::VersionUnsupported,
                "version",
                error,
            );
        }
    };
    assessment.tool_version = Some(version.clone());

    if let Err(error) = validate_templates(context, &program, &workspace, config, effect).await {
        return fail(
            context,
            assessment,
            AdapterExecutionStatus::Degraded,
            AdapterExecutionGapKind::SignatureRejected,
            "native-signature",
            error,
        );
    }
    let scan_output =
        match scan_templates(context, &program, &workspace, config, effect, &target).await {
            Ok(output) => output,
            Err(error) => {
                return fail(
                    context,
                    assessment,
                    AdapterExecutionStatus::Degraded,
                    AdapterExecutionGapKind::ExecutionFailed,
                    "scan",
                    error,
                );
            }
        };
    if let Err(error) =
        verify_scan_trust(&scan_output, collection.templates.len(), &collection.signer_identity)
    {
        return fail(
            context,
            assessment,
            AdapterExecutionStatus::Degraded,
            AdapterExecutionGapKind::SignatureRejected,
            "native-signature",
            error,
        );
    }
    let output = match workspace.read_results(config.output_limit_bytes) {
        Ok(output) => output,
        Err(error) => {
            return fail(
                context,
                assessment,
                AdapterExecutionStatus::Degraded,
                AdapterExecutionGapKind::ExecutionFailed,
                "output",
                error,
            );
        }
    };
    let output = match std::str::from_utf8(&output) {
        Ok(output) => output,
        Err(error) => {
            return fail(
                context,
                assessment,
                AdapterExecutionStatus::Degraded,
                AdapterExecutionGapKind::OutputInvalid,
                "output",
                ScorchError::ToolOutputParse {
                    tool: "nuclei".to_string(),
                    reason: format!("JSONL output is not UTF-8: {error}"),
                },
            );
        }
    };
    let findings = match parse_nuclei_output(output, &target, &collection, &version) {
        AdapterParseOutcome::Findings(findings) => findings,
        AdapterParseOutcome::NoFindings => Vec::new(),
        AdapterParseOutcome::Malformed { reason } => {
            return fail(
                context,
                assessment,
                AdapterExecutionStatus::Degraded,
                AdapterExecutionGapKind::OutputInvalid,
                "output",
                ScorchError::ToolOutputParse { tool: "nuclei".to_string(), reason },
            );
        }
    };

    context.events.publish(ScanEvent::Custom {
        kind: "nuclei.execution_completed".to_string(),
        data: serde_json::json!({
            "collection_identity": collection.identity,
            "tool_version": version,
            "template_count": collection.templates.len(),
            "finding_count": findings.len(),
        }),
    });
    context.shared_data.publish_adapter_assessment(assessment);
    Ok(findings)
}

fn collection_assessment(collection: &VerifiedNucleiCollection) -> AdapterExecutionAssessment {
    let mut assessment = AdapterExecutionAssessment::new("nuclei");
    assessment.configuration_identity = Some(collection.identity.clone());
    assessment.strongest_effect = Some(effect_name(collection.strongest_effect).to_string());
    assessment.inputs = collection
        .templates
        .iter()
        .map(|template| {
            AdapterInputIdentity::new("nuclei_template", &template.id, &template.sha256)
                .with_signer(&collection.signer_identity)
        })
        .collect();
    assessment
}

#[allow(clippy::needless_pass_by_value)] // JUSTIFICATION: consuming the source error prevents unredacted reuse.
fn fail<T>(
    context: &ScanContext,
    assessment: AdapterExecutionAssessment,
    status: AdapterExecutionStatus,
    kind: AdapterExecutionGapKind,
    component: &str,
    error: ScorchError,
) -> Result<T> {
    let message = redact_text(&error.to_string());
    context.shared_data.publish_adapter_assessment(
        assessment.with_gap(status, AdapterExecutionGap::new(kind, component, &message)),
    );
    let detail = message.strip_prefix("configuration error: ").unwrap_or(&message).to_string();
    Err(ScorchError::Config(detail))
}

fn collection_gap_kind(error: &ScorchError) -> AdapterExecutionGapKind {
    let message = error.to_string().to_ascii_lowercase();
    if message.contains("signature")
        || message.contains("signer")
        || message.contains("digest")
        || message.contains("certificate")
    {
        AdapterExecutionGapKind::SignatureRejected
    } else {
        AdapterExecutionGapKind::InputRejected
    }
}

const fn effect_name(effect: EffectClass) -> &'static str {
    match effect {
        EffectClass::Passive => "passive",
        EffectClass::ActiveSafe => "active-safe",
        EffectClass::Intrusive => "intrusive",
        EffectClass::CredentialTest => "credential-test",
        EffectClass::Exploit => "exploit",
    }
}

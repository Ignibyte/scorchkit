use std::collections::BTreeSet;

use futures_util::StreamExt;
use scorchkit_core::{sha256_hex, Finding, ScannerProvenance, Severity};
use scorchkit_extension::{
    ExtensionCapabilityV1, ExtensionEffectDecisionV1, ExtensionEffectRequestV1,
    ExtensionEffectResultV1, ExtensionEffectV1, ExtensionFindingV1, ExtensionHttpMethodV1,
    ExtensionInvocationV1, ExtensionManifestV1, ExtensionOutputV1,
};
use url::Url;

use super::loader::LoadedExtension;
use crate::engine::error::{Result, ScorchError};
use crate::engine::events::ScanEvent;
use crate::engine::observation::redact_text;
use crate::engine::scan_context::ScanContext;

const MAX_EXTENSION_FINDINGS: usize = 256;
const MAX_EXTENSION_NESTED_ITEMS: usize = 256;
const MAX_EXTENSION_VALUE_BYTES: usize = 64 * 1024;

pub(super) async fn broker_effect(
    context: &ScanContext,
    loaded: &LoadedExtension,
    invocation: &ExtensionInvocationV1,
    request: &ExtensionEffectRequestV1,
) -> ExtensionEffectResultV1 {
    let manifest = &loaded.manifest;
    let prepared = prepare_effect(context, loaded, invocation, request);
    let (decision, denial) = match &prepared {
        Ok(_) => (ExtensionEffectDecisionV1::Allowed, None),
        Err(reason) => (ExtensionEffectDecisionV1::Denied, Some(redact_text(reason))),
    };
    context
        .events
        .publish_durable(ScanEvent::Custom {
            kind: "extension.effect_decision".to_string(),
            data: serde_json::json!({
                "extension_id": manifest.id,
                "invocation_id": invocation.invocation_id,
                "request_id": redact_text(&request.request_id),
                "effect_kind": effect_kind(&request.effect),
                "decision": decision,
                "reason": denial.as_deref(),
            }),
        })
        .await;
    match prepared {
        Ok(prepared) => execute_prepared_effect(context, manifest, request, prepared)
            .await
            .unwrap_or_else(|reason| empty_effect_result(request, decision, Some(reason))),
        Err(_) => empty_effect_result(request, decision, denial),
    }
}

enum PreparedEffect {
    Http { method: ExtensionHttpMethodV1, url: Url },
    Input { media_type: String, bytes: Vec<u8> },
}

fn prepare_effect(
    context: &ScanContext,
    loaded: &LoadedExtension,
    invocation: &ExtensionInvocationV1,
    request: &ExtensionEffectRequestV1,
) -> std::result::Result<PreparedEffect, String> {
    let manifest = &loaded.manifest;
    if !valid_id(&request.request_id) {
        return Err("extension effect request identity is invalid".to_string());
    }
    match &request.effect {
        ExtensionEffectV1::Http { method, url } => {
            require_capability(manifest, ExtensionCapabilityV1::NetworkHttp)?;
            let url = safe_url(url)?;
            if let Some(identity) = &loaded.catalog_identity {
                let origin = url.origin().ascii_serialization();
                if !identity.network_endpoints.iter().any(|allowed| allowed == &origin) {
                    return Err(
                        "extension HTTP endpoint is outside its approved catalog allowance"
                            .to_string(),
                    );
                }
            }
            context
                .authorize_extension_target(&url, manifest.adapter.strongest_effect)
                .map_err(|error| error.to_string())?;
            Ok(PreparedEffect::Http { method: *method, url })
        }
        ExtensionEffectV1::Input { input_id } => {
            require_capability(manifest, ExtensionCapabilityV1::InputRead)?;
            if !valid_id(input_id) {
                return Err("extension input identity is invalid".to_string());
            }
            let input = invocation
                .inputs
                .iter()
                .find(|input| input.id == *input_id)
                .ok_or_else(|| "extension input identity is unavailable".to_string())?;
            Ok(PreparedEffect::Input {
                media_type: input.media_type.clone(),
                bytes: input.bytes.clone(),
            })
        }
        ExtensionEffectV1::Filesystem { operation } => {
            require_capability(manifest, ExtensionCapabilityV1::Filesystem)?;
            if !valid_id(operation) {
                return Err("extension filesystem operation is invalid".to_string());
            }
            Err("filesystem effects are unsupported by extension protocol v1".to_string())
        }
        ExtensionEffectV1::Credential { operation } => {
            require_capability(manifest, ExtensionCapabilityV1::Credential)?;
            if !valid_id(operation) {
                return Err("extension credential operation is invalid".to_string());
            }
            Err("credential effects are unsupported by extension protocol v1".to_string())
        }
        ExtensionEffectV1::Subprocess { operation } => {
            require_capability(manifest, ExtensionCapabilityV1::Subprocess)?;
            if !valid_id(operation) {
                return Err("extension subprocess operation is invalid".to_string());
            }
            Err("subprocess effects are unsupported by extension protocol v1".to_string())
        }
    }
}

async fn execute_prepared_effect(
    context: &ScanContext,
    manifest: &ExtensionManifestV1,
    request: &ExtensionEffectRequestV1,
    prepared: PreparedEffect,
) -> std::result::Result<ExtensionEffectResultV1, String> {
    match prepared {
        PreparedEffect::Http { method, url } => {
            let client = context
                .extension_http_client(&url, manifest.adapter.strongest_effect)
                .map_err(|_| "extension HTTP client authorization failed".to_string())?;
            let builder = match method {
                ExtensionHttpMethodV1::Get => client.get(url),
                ExtensionHttpMethodV1::Head => client.head(url),
            };
            let response =
                builder.send().await.map_err(|_| "extension HTTP request failed".to_string())?;
            let status = response.status().as_u16();
            let media_type = response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .map(str::to_string);
            let limit = usize::try_from(manifest.budgets.input_bytes)
                .map_err(|_| "extension response limit is unsupported".to_string())?;
            let body = read_bounded_body(response.bytes_stream(), limit).await?;
            Ok(ExtensionEffectResultV1 {
                request_id: request.request_id.clone(),
                decision: ExtensionEffectDecisionV1::Allowed,
                status: Some(status),
                media_type,
                body,
                reason: None,
            })
        }
        PreparedEffect::Input { media_type, bytes } => Ok(ExtensionEffectResultV1 {
            request_id: request.request_id.clone(),
            decision: ExtensionEffectDecisionV1::Allowed,
            status: None,
            media_type: Some(media_type),
            body: bytes,
            reason: None,
        }),
    }
}

fn empty_effect_result(
    request: &ExtensionEffectRequestV1,
    decision: ExtensionEffectDecisionV1,
    reason: Option<String>,
) -> ExtensionEffectResultV1 {
    ExtensionEffectResultV1 {
        request_id: request.request_id.clone(),
        decision,
        status: None,
        media_type: None,
        body: Vec::new(),
        reason: reason.map(|reason| redact_text(&reason)),
    }
}

fn require_capability(
    manifest: &ExtensionManifestV1,
    capability: ExtensionCapabilityV1,
) -> std::result::Result<(), String> {
    manifest
        .capabilities
        .contains(&capability)
        .then_some(())
        .ok_or_else(|| "extension effect was not declared".to_string())
}

fn safe_url(value: &str) -> std::result::Result<Url, String> {
    let url = Url::parse(value).map_err(|_| "extension HTTP URL is invalid".to_string())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err("extension HTTP URL is not a credential-free HTTP target".to_string());
    }
    Ok(url)
}

async fn read_bounded_body<S, B, E>(
    mut stream: S,
    limit: usize,
) -> std::result::Result<Vec<u8>, String>
where
    S: futures_util::Stream<Item = std::result::Result<B, E>> + Unpin,
    B: AsRef<[u8]>,
{
    let mut body = Vec::with_capacity(limit.min(64 * 1024));
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| "extension HTTP body read failed".to_string())?;
        let chunk = chunk.as_ref();
        if body.len().saturating_add(chunk.len()) > limit {
            return Err("extension HTTP body exceeds its byte limit".to_string());
        }
        body.extend_from_slice(chunk);
    }
    Ok(body)
}

pub(super) fn convert_output(
    context: &ScanContext,
    manifest: &ExtensionManifestV1,
    invocation: &ExtensionInvocationV1,
    output: ExtensionOutputV1,
) -> Result<Vec<Finding>> {
    convert_output_with_identity(context, manifest, invocation, output, None)
}

pub(super) fn convert_loaded_output(
    context: &ScanContext,
    loaded: &LoadedExtension,
    invocation: &ExtensionInvocationV1,
    output: ExtensionOutputV1,
) -> Result<Vec<Finding>> {
    if loaded.catalog_identity.is_none() {
        return convert_output(context, &loaded.manifest, invocation, output);
    }
    convert_output_with_identity(
        context,
        &loaded.manifest,
        invocation,
        output,
        loaded.catalog_identity.as_ref(),
    )
}

fn convert_output_with_identity(
    context: &ScanContext,
    manifest: &ExtensionManifestV1,
    invocation: &ExtensionInvocationV1,
    output: ExtensionOutputV1,
    catalog_identity: Option<&super::catalog_host::CatalogExecutionIdentity>,
) -> Result<Vec<Finding>> {
    if output.findings.len() > MAX_EXTENSION_FINDINGS
        || output.diagnostics.len() > MAX_EXTENSION_NESTED_ITEMS
        || output.diagnostics.iter().any(|value| !valid_required_text(value))
    {
        return Err(output_error("extension output collection exceeds its limit"));
    }
    let artifact_count = output
        .findings
        .iter()
        .try_fold(0_usize, |total, finding| total.checked_add(finding.source_artifacts.len()))
        .ok_or_else(|| output_error("extension source artifact count overflowed"))?;
    let artifact_bytes = output
        .findings
        .iter()
        .flat_map(|finding| &finding.source_artifacts)
        .try_fold(0_u64, |total, artifact| {
            u64::try_from(artifact.bytes.len()).ok().and_then(|length| total.checked_add(length))
        })
        .ok_or_else(|| output_error("extension source artifact bytes overflowed"))?;
    if artifact_count > usize::try_from(manifest.budgets.artifacts).unwrap_or(usize::MAX)
        || artifact_bytes > manifest.budgets.artifact_bytes
    {
        return Err(output_error("extension source artifacts exceed invocation budgets"));
    }
    let mut findings = Vec::with_capacity(output.findings.len());
    for proposed in output.findings {
        findings.push(convert_finding(context, manifest, invocation, proposed, catalog_identity)?);
    }
    Ok(findings)
}

fn convert_finding(
    context: &ScanContext,
    manifest: &ExtensionManifestV1,
    invocation: &ExtensionInvocationV1,
    proposed: ExtensionFindingV1,
    catalog_identity: Option<&super::catalog_host::CatalogExecutionIdentity>,
) -> Result<Finding> {
    validate_finding(manifest, &proposed)?;
    let affected = safe_url(&proposed.affected_target)
        .map_err(|_| output_error("extension finding target is invalid"))?;
    context.authorize_extension_target(&affected, manifest.adapter.strongest_effect)?;
    let severity = parse_severity(&proposed.severity)?;
    let catalog_provenance = catalog_identity.map_or_else(
        || "registration=explicit".to_string(),
        |identity| {
            format!(
                "registration=catalog;approval={};catalog={};publisher={};key={};sequence={};payload={};release={};manifest={};permissions={};revision={};build={};conformance={}",
                identity.approval_id,
                identity.catalog_id,
                identity.publisher_id,
                identity.key_id,
                identity.catalog_sequence,
                identity.payload_sha256,
                identity.release_id,
                identity.manifest_sha256,
                identity.permissions_sha256,
                identity.provenance_revision,
                identity.provenance_build_sha256,
                identity.conformance_report_sha256,
            )
        },
    );
    let provenance = ScannerProvenance::new(&manifest.id, scorchkit_time::UtcTimestamp::now())
        .with_version(&manifest.version)
        .with_rule("extension-module", Some(manifest.module.sha256.clone()))
        .with_config(format!(
            "extension-invocation:{};parser:validated;{}",
            invocation.invocation_id, catalog_provenance
        ));
    let mut finding = Finding::new(
        &manifest.id,
        severity,
        proposed.title,
        proposed.description,
        affected.as_str(),
    )
    .with_confidence(proposed.confidence)
    .with_provenance(provenance);
    if let Some(remediation) = proposed.remediation {
        finding = finding.with_remediation(remediation);
    }
    if let Some(category) = proposed.owasp_category {
        finding = finding.with_owasp(redact_text(&category));
    }
    if let Some(cwe) = proposed.cwe_id {
        finding = finding.with_cwe(cwe);
    }
    for observation in proposed.observations {
        finding = finding.with_structured_evidence(serde_json::json!({
            "kind": "extension_observation",
            "observationKind": redact_text(&observation.kind),
            "message": redact_text(&observation.message),
            "location": observation.location.map(|value| redact_text(&value)),
        }));
    }
    for evidence in proposed.evidence {
        finding = finding.with_structured_evidence(serde_json::json!({
            "kind": redact_text(&evidence.kind),
            "value": evidence.value,
            "sourceArtifactIds": evidence.source_artifact_ids,
        }));
    }
    for artifact in proposed.source_artifacts {
        finding = finding.with_structured_evidence(serde_json::json!({
            "kind": "extension_source_artifact",
            "id": redact_text(&artifact.id),
            "mediaType": redact_text(&artifact.media_type),
            "sha256": artifact.sha256,
        }));
    }
    Ok(finding)
}

fn validate_finding(manifest: &ExtensionManifestV1, proposed: &ExtensionFindingV1) -> Result<()> {
    for value in
        [proposed.title.as_str(), proposed.description.as_str(), proposed.affected_target.as_str()]
    {
        if !valid_required_text(value) {
            return Err(output_error("extension finding contains an invalid required value"));
        }
    }
    for value in
        [proposed.remediation.as_deref(), proposed.owasp_category.as_deref()].into_iter().flatten()
    {
        if !valid_required_text(value) {
            return Err(output_error("extension finding contains an invalid optional value"));
        }
    }
    if !proposed.confidence.is_finite() || !(0.0..=1.0).contains(&proposed.confidence) {
        return Err(output_error("extension finding confidence is invalid"));
    }
    if proposed.observations.len() > MAX_EXTENSION_NESTED_ITEMS
        || proposed.evidence.len() > MAX_EXTENSION_NESTED_ITEMS
        || proposed.source_artifacts.len()
            > usize::try_from(manifest.budgets.artifacts).unwrap_or(usize::MAX)
    {
        return Err(output_error("extension finding nested collection exceeds its limit"));
    }
    for observation in &proposed.observations {
        if !valid_id(&observation.kind)
            || !valid_required_text(&observation.message)
            || observation.location.as_deref().is_some_and(|value| !valid_required_text(value))
        {
            return Err(output_error("extension observation is invalid"));
        }
    }
    let mut artifact_ids = BTreeSet::new();
    for artifact in &proposed.source_artifacts {
        if !valid_id(&artifact.id)
            || !valid_required_text(&artifact.media_type)
            || !lower_sha256(&artifact.sha256)
            || !artifact_ids.insert(artifact.id.clone())
            || sha256_hex(&artifact.bytes) != artifact.sha256
        {
            return Err(output_error("extension source artifact identity is invalid"));
        }
    }
    for evidence in &proposed.evidence {
        let mut references = BTreeSet::new();
        if !valid_id(&evidence.kind)
            || serde_json::to_vec(&evidence.value)
                .map_or(true, |value| value.len() > MAX_EXTENSION_VALUE_BYTES)
            || evidence.source_artifact_ids.iter().any(|identity| {
                !valid_id(identity)
                    || !artifact_ids.contains(identity)
                    || !references.insert(identity.as_str())
            })
        {
            return Err(output_error("extension evidence identity is invalid"));
        }
    }
    Ok(())
}

fn valid_required_text(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_EXTENSION_VALUE_BYTES
        && !value.chars().any(char::is_control)
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'-' | b'_' | b'.' | b'/')
        })
}

fn lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn parse_severity(value: &str) -> Result<Severity> {
    match value {
        "critical" => Ok(Severity::Critical),
        "high" => Ok(Severity::High),
        "medium" => Ok(Severity::Medium),
        "low" => Ok(Severity::Low),
        "info" => Ok(Severity::Info),
        _ => Err(output_error("extension finding severity is invalid")),
    }
}

const fn effect_kind(effect: &ExtensionEffectV1) -> &'static str {
    match effect {
        ExtensionEffectV1::Http { .. } => "http",
        ExtensionEffectV1::Input { .. } => "input",
        ExtensionEffectV1::Filesystem { .. } => "filesystem",
        ExtensionEffectV1::Credential { .. } => "credential",
        ExtensionEffectV1::Subprocess { .. } => "subprocess",
    }
}

fn output_error(reason: &str) -> ScorchError {
    ScorchError::ToolOutputParse {
        tool: "scorchkit-extension".to_string(),
        reason: reason.to_string(),
    }
}

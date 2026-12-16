use std::path::PathBuf;

use crate::config::ReportConfig;
use crate::engine::error::Result;
use crate::engine::observation::{redact_text, redact_url, ObservationLocation};
use crate::engine::scan_result::ScanResult;
use crate::engine::severity::Severity;

/// Save a scan result as a SARIF (Static Analysis Results Interchange Format) file.
/// SARIF is consumed by GitHub Advanced Security, Azure DevOps, and other CI/CD tools.
///
/// # Errors
///
/// Returns an error if serialization fails or the file cannot be written.
pub fn save_report(result: &ScanResult, config: &ReportConfig) -> Result<PathBuf> {
    let output_dir = &config.output_dir;
    std::fs::create_dir_all(output_dir)?;

    let filename = format!("scorchkit-{}.sarif", result.scan_id);
    let path = output_dir.join(&filename);

    let sarif = build_sarif(result);
    let json = serde_json::to_string_pretty(&sarif)?;
    std::fs::write(&path, json)?;

    Ok(path)
}

fn build_sarif(result: &ScanResult) -> serde_json::Value {
    let execution_status = projected_execution_status(result);
    let rules: Vec<serde_json::Value> = result
        .findings
        .iter()
        .map(|f| {
            let title = redact_text(&f.title);
            let description = redact_text(&f.description);
            let mut rule = serde_json::json!({
                "id": format!("scorchkit/{}", f.module_id),
                "name": title,
                "shortDescription": { "text": title },
                "fullDescription": { "text": description },
                "defaultConfiguration": {
                    "level": severity_to_sarif_level(f.severity)
                },
            });

            if let Some(ref owasp) = f.owasp_category {
                rule["properties"] = serde_json::json!({
                    "tags": [owasp, f.module_id],
                });
            }

            if let Some(cwe) = f.cwe_id {
                rule["relationships"] = serde_json::json!([{
                    "target": {
                        "id": format!("CWE-{cwe}"),
                        "index": -1,
                        "toolComponent": { "name": "CWE" }
                    },
                    "kinds": ["superset"]
                }]);
            }

            rule
        })
        .collect();

    let results: Vec<serde_json::Value> = result
        .findings
        .iter()
        .map(|f| {
            let appsec = f.canonical_appsec();
            let description = redact_text(&f.description);
            let affected_target = redact_url(&f.affected_target).0;
            let mut r = serde_json::json!({
                "ruleId": format!("scorchkit/{}", f.module_id),
                "level": severity_to_sarif_level(f.severity),
                "message": { "text": description },
                "locations": [sarif_location(&appsec.location, &affected_target)],
                "partialFingerprints": {
                    "scorchkitFinding/v2": appsec.identity.value,
                },
                "properties": {
                    "scorchkit/schema": appsec.schema,
                    "scorchkit/provenance": appsec.provenance,
                    "scorchkit/correlationKeys": appsec.correlation_keys,
                    "scorchkit/evidence": appsec.evidence,
                    "scorchkit/agentAnalysis": appsec.agent_analysis,
                },
            });
            if !appsec.code_flows.is_empty() {
                r["codeFlows"] = serde_json::Value::Array(
                    appsec.code_flows.iter().map(sarif_code_flow).collect(),
                );
            }

            // SARIF rank: confidence mapped to 0–100 integer scale
            // JUSTIFICATION: confidence is 0.0–1.0, result fits in u8
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let rank = (f.confidence * 100.0) as u8;
            r["rank"] = serde_json::json!(rank);

            if let Some(ref remediation) = f.remediation {
                let remediation = redact_text(remediation);
                r["fixes"] = serde_json::json!([{
                    "description": { "text": remediation }
                }]);
            }

            r
        })
        .collect();

    serde_json::json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ScorchKit",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/chadpeppers/scorchkit",
                    "rules": rules,
                }
            },
            "results": results,
            "invocations": [sarif_invocation(result, execution_status)]
        }]
    })
}

fn sarif_invocation(
    result: &ScanResult,
    execution_status: crate::engine::scan_result::ScanExecutionStatus,
) -> serde_json::Value {
    serde_json::json!({
        "executionSuccessful": result.execution_successful(),
        "startTimeUtc": result.started_at.to_rfc3339(),
        "endTimeUtc": result.completed_at.to_rfc3339(),
        "properties": {
            "scorchkit/executionStatus": execution_status,
            "scorchkit/moduleOutcomes": result.module_outcomes,
            "scorchkit/supplyChain": result.supply_chain,
            "scorchkit/applicationDast": result.application_dast,
            "scorchkit/applicationPentest": result.application_pentest,
            "scorchkit/adapterExecutions": result.adapter_executions,
        },
    })
}

const fn projected_execution_status(
    result: &ScanResult,
) -> crate::engine::scan_result::ScanExecutionStatus {
    result.execution_status
}

fn sarif_code_flow(flow: &crate::engine::observation::CodeFlow) -> serde_json::Value {
    let mut encoded = serde_json::json!({
        "threadFlows": flow
            .thread_flows
            .iter()
            .map(|thread| {
                let mut encoded = serde_json::json!({
                    "locations": thread
                        .steps
                        .iter()
                        .map(|step| {
                            let mut encoded = serde_json::json!({
                                "location": sarif_location(&step.location, "source://unknown"),
                            });
                            if let Some(message) = &step.message {
                                encoded["location"]["message"] =
                                    serde_json::json!({ "text": message });
                            }
                            if !step.kinds.is_empty() {
                                encoded["kinds"] = serde_json::json!(step.kinds);
                            }
                            if let Some(level) = step.nesting_level {
                                encoded["nestingLevel"] = serde_json::json!(level);
                            }
                            if let Some(order) = step.execution_order {
                                encoded["executionOrder"] = serde_json::json!(order);
                            }
                            encoded
                        })
                        .collect::<Vec<_>>(),
                });
                if let Some(message) = &thread.message {
                    encoded["message"] = serde_json::json!({ "text": message });
                }
                encoded
            })
            .collect::<Vec<_>>(),
    });
    if let Some(message) = &flow.message {
        encoded["message"] = serde_json::json!({ "text": message });
    }
    encoded
}

fn sarif_location(location: &ObservationLocation, fallback: &str) -> serde_json::Value {
    match location {
        ObservationLocation::Source { path, region } => {
            let mut physical = serde_json::json!({
                "artifactLocation": { "uri": path },
            });
            if let Some(region) = region {
                let mut sarif_region = serde_json::json!({ "startLine": region.start_line });
                if let Some(column) = region.start_column {
                    sarif_region["startColumn"] = serde_json::json!(column);
                }
                if let Some(line) = region.end_line {
                    sarif_region["endLine"] = serde_json::json!(line);
                }
                if let Some(column) = region.end_column {
                    sarif_region["endColumn"] = serde_json::json!(column);
                }
                physical["region"] = sarif_region;
            }
            serde_json::json!({ "physicalLocation": physical })
        }
        ObservationLocation::Runtime { uri, route, parameter } => serde_json::json!({
            "physicalLocation": { "artifactLocation": { "uri": uri } },
            "logicalLocations": [{
                "name": route.as_deref().unwrap_or(uri),
                "kind": "route",
                "properties": { "parameter": parameter },
            }],
        }),
        ObservationLocation::Package { ecosystem, name, version, manifest_path } => {
            let version = version.as_deref().map_or_else(String::new, |value| format!("@{value}"));
            serde_json::json!({
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": manifest_path.as_deref().unwrap_or(fallback),
                    }
                },
                "logicalLocations": [{
                    "fullyQualifiedName": format!("pkg:{ecosystem}/{name}{version}"),
                    "kind": "package",
                }],
            })
        }
        ObservationLocation::Artifact { uri, digest } => serde_json::json!({
            "physicalLocation": { "artifactLocation": { "uri": uri } },
            "properties": { "digest": digest },
        }),
        ObservationLocation::Legacy { value } => serde_json::json!({
            "physicalLocation": {
                "artifactLocation": { "uri": if value.is_empty() { fallback } else { value } }
            }
        }),
    }
}

const fn severity_to_sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

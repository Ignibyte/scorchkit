//! AWS `CloudTrail` posture checks — multi-region, encryption, log validation.
//!
//! Uses `aws-sdk-cloudtrail` to enumerate trails and check each for
//! security best practices per CIS AWS Foundations Benchmark.

use std::sync::Arc;

use async_trait::async_trait;

use crate::engine::cloud_context::CloudContext;
use crate::engine::cloud_evidence::{enrich_cloud_finding, CloudEvidence};
use crate::engine::cloud_module::{CloudCategory, CloudModule, CloudProvider};
use crate::engine::error::Result;
use crate::engine::finding::Finding;
use crate::engine::severity::Severity;

use super::{build_aws_sdk_config, TrailStatus};

/// Built-in AWS `CloudTrail` posture module.
///
/// Checks trail configuration for multi-region coverage, KMS
/// encryption, log file validation, and active logging.
#[derive(Debug, Default)]
pub struct CloudTrailCloudModule {
    api_override: Option<Arc<dyn CloudTrailApi>>,
}

impl CloudTrailCloudModule {
}

#[async_trait]
impl CloudModule for CloudTrailCloudModule {
    fn name(&self) -> &'static str {
        "AWS CloudTrail Posture"
    }

    fn id(&self) -> &'static str {
        "aws-cloudtrail"
    }

    fn category(&self) -> CloudCategory {
        CloudCategory::Compliance
    }

    fn description(&self) -> &'static str {
        "Built-in AWS CloudTrail checks: multi-region, encryption, log validation"
    }

    fn providers(&self) -> &'static [CloudProvider] {
        &[CloudProvider::Aws]
    }

    async fn run(&self, ctx: &CloudContext) -> Result<Vec<Finding>> {
        let target_label = ctx.target.display_raw();
        if let Some(api) = &self.api_override {
            return Ok(findings_from_api(api.as_ref(), &target_label).await);
        }

        let sdk_config = build_aws_sdk_config(&ctx.target, ctx.credentials.as_deref()).await?;
        let client = aws_sdk_cloudtrail::Client::new(&sdk_config);
        let api = AwsCloudTrailApi { client: &client };
        Ok(findings_from_api(&api, &target_label).await)
    }
}

async fn findings_from_api(api: &dyn CloudTrailApi, target_label: &str) -> Vec<Finding> {
    let trails = match fetch_trail_statuses(api).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("aws-cloudtrail: failed to describe trails: {e}");
            return vec![permission_finding(target_label)];
        }
    };

    check_trails(&trails, target_label)
}

/// Fetch trail configuration and status for all trails.
#[derive(Debug)]
struct TrailDescription {
    name: String,
    is_multi_region: bool,
    kms_key_id: Option<String>,
    log_file_validation: bool,
    arn: Option<String>,
}

#[async_trait]
trait CloudTrailApi: std::fmt::Debug + Send + Sync {
    async fn describe_trails(&self) -> std::result::Result<Vec<TrailDescription>, String>;
    async fn logging_status(&self, arn: &str) -> std::result::Result<bool, String>;
}

struct AwsCloudTrailApi<'a> {
    client: &'a aws_sdk_cloudtrail::Client,
}

impl std::fmt::Debug for AwsCloudTrailApi<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("AwsCloudTrailApi").finish_non_exhaustive()
    }
}

#[async_trait]
impl CloudTrailApi for AwsCloudTrailApi<'_> {
    async fn describe_trails(&self) -> std::result::Result<Vec<TrailDescription>, String> {
        self.client
            .describe_trails()
            .send()
            .await
            .map(|response| {
                response
                    .trail_list()
                    .iter()
                    .map(|trail| TrailDescription {
                        name: trail.name().unwrap_or("unnamed").to_string(),
                        is_multi_region: trail.is_multi_region_trail.unwrap_or(false),
                        kms_key_id: trail.kms_key_id().map(String::from),
                        log_file_validation: trail.log_file_validation_enabled.unwrap_or(false),
                        arn: trail.trail_arn().map(String::from),
                    })
                    .collect()
            })
            .map_err(|error| error.to_string())
    }

    async fn logging_status(&self, arn: &str) -> std::result::Result<bool, String> {
        self.client
            .get_trail_status()
            .name(arn)
            .send()
            .await
            .map(|status| status.is_logging.unwrap_or(false))
            .map_err(|error| error.to_string())
    }
}

async fn fetch_trail_statuses(
    client: &dyn CloudTrailApi,
) -> std::result::Result<Vec<TrailStatus>, String> {
    let trails = client.describe_trails().await?;
    let mut statuses = Vec::new();

    for trail in trails {
        let is_logging = if let Some(arn) = trail.arn.as_deref() {
            match client.logging_status(arn).await {
                Ok(is_logging) => Some(is_logging),
                Err(error) => {
                    tracing::warn!(trail = %trail.name, "aws-cloudtrail: failed to read trail status: {error}");
                    None
                }
            }
        } else {
            None
        };

        statuses.push(TrailStatus {
            name: trail.name,
            is_multi_region: trail.is_multi_region,
            kms_key_id: trail.kms_key_id,
            log_file_validation: trail.log_file_validation,
            is_logging,
        });
    }

    Ok(statuses)
}

/// Generate an Info-level "insufficient permissions" finding.
fn permission_finding(target_label: &str) -> Finding {
    let finding = Finding::new(
        "aws-cloudtrail",
        Severity::Info,
        "AWS CloudTrail: Insufficient permissions for DescribeTrails",
        "The credentials lack cloudtrail:DescribeTrails permission.",
        format!("cloud://{target_label}"),
    )
    .with_evidence(
        CloudEvidence::new(CloudProvider::Aws, "cloudtrail")
            .with_check_id("cloudtrail-permission-describetrails")
            .to_string(),
    )
    .with_confidence(0.5);
    enrich_cloud_finding(finding, "cloudtrail")
}

// ---------------------------------------------------------------
// Pure check functions — testable without AWS SDK
// ---------------------------------------------------------------

/// Check all trails and produce findings.
#[must_use]
pub fn check_trails(trails: &[TrailStatus], target_label: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    if trails.is_empty() {
        let evidence = CloudEvidence::new(CloudProvider::Aws, "cloudtrail")
            .with_check_id("cloudtrail-no-trail");
        let finding = Finding::new(
            "aws-cloudtrail",
            Severity::Critical,
            "AWS CloudTrail: No trails configured",
            "No CloudTrail trails exist in this account. API activity is not being logged.",
            format!("cloud://{target_label}"),
        )
        .with_evidence(evidence.to_string())
        .with_remediation(
            "Create a multi-region CloudTrail trail with KMS encryption and log file validation.",
        )
        .with_confidence(0.95);
        findings.push(enrich_cloud_finding(finding, "cloudtrail"));
        return findings;
    }

    // Check if at least one multi-region trail exists
    let has_multi_region = trails.iter().any(|t| t.is_multi_region);
    if !has_multi_region {
        let evidence = CloudEvidence::new(CloudProvider::Aws, "cloudtrail")
            .with_check_id("cloudtrail-no-multi-region");
        let finding = Finding::new(
            "aws-cloudtrail",
            Severity::High,
            "AWS CloudTrail: No multi-region trail",
            "No CloudTrail trail is configured for multi-region logging. \
             API calls in other regions are not captured.",
            format!("cloud://{target_label}"),
        )
        .with_evidence(evidence.to_string())
        .with_remediation("Enable multi-region on at least one CloudTrail trail.")
        .with_confidence(0.9);
        findings.push(enrich_cloud_finding(finding, "cloudtrail"));
    }

    // Per-trail checks
    for trail in trails {
        if trail.kms_key_id.is_none() {
            let evidence = CloudEvidence::new(CloudProvider::Aws, "cloudtrail")
                .with_check_id("cloudtrail-no-encryption")
                .with_resource(&trail.name);
            let finding = Finding::new(
                "aws-cloudtrail",
                Severity::High,
                format!("AWS CloudTrail: Trail '{}' not encrypted", trail.name),
                format!(
                    "CloudTrail trail '{}' is not using KMS encryption. \
                     Log files at rest are not protected.",
                    trail.name
                ),
                format!("cloud://{target_label}"),
            )
            .with_evidence(evidence.to_string())
            .with_remediation("Configure SSE-KMS encryption on this CloudTrail trail.")
            .with_confidence(0.9);
            findings.push(enrich_cloud_finding(finding, "cloudtrail"));
        }

        if !trail.log_file_validation {
            let evidence = CloudEvidence::new(CloudProvider::Aws, "cloudtrail")
                .with_check_id("cloudtrail-no-log-validation")
                .with_resource(&trail.name);
            let finding = Finding::new(
                "aws-cloudtrail",
                Severity::Medium,
                format!("AWS CloudTrail: Trail '{}' log file validation disabled", trail.name),
                format!(
                    "CloudTrail trail '{}' does not have log file validation enabled. \
                     Tampered logs cannot be detected.",
                    trail.name
                ),
                format!("cloud://{target_label}"),
            )
            .with_evidence(evidence.to_string())
            .with_remediation("Enable log file validation on this CloudTrail trail.")
            .with_confidence(0.9);
            findings.push(enrich_cloud_finding(finding, "cloudtrail"));
        }

        if let Some(finding) = logging_status_finding(trail, target_label) {
            findings.push(finding);
        }
    }

    findings
}

fn logging_status_finding(trail: &TrailStatus, target_label: &str) -> Option<Finding> {
    match trail.is_logging {
        Some(false) => {
            let evidence = CloudEvidence::new(CloudProvider::Aws, "cloudtrail")
                .with_check_id("cloudtrail-not-logging")
                .with_resource(&trail.name);
            let finding = Finding::new(
                "aws-cloudtrail",
                Severity::Critical,
                format!("AWS CloudTrail: Trail '{}' is not logging", trail.name),
                format!(
                    "CloudTrail trail '{}' exists but is not actively logging. \
                     API activity is not being captured.",
                    trail.name
                ),
                format!("cloud://{target_label}"),
            )
            .with_evidence(evidence.to_string())
            .with_remediation("Start logging on this CloudTrail trail.")
            .with_confidence(0.95);
            Some(enrich_cloud_finding(finding, "cloudtrail"))
        }
        None => {
            let evidence = CloudEvidence::new(CloudProvider::Aws, "cloudtrail")
                .with_check_id("cloudtrail-permission-gettrailstatus")
                .with_resource(&trail.name);
            let finding = Finding::new(
                "aws-cloudtrail",
                Severity::Info,
                format!("AWS CloudTrail: Trail '{}' logging status unavailable", trail.name),
                "The credentials could describe this trail but could not read its active logging status.",
                format!("cloud://{target_label}"),
            )
            .with_evidence(evidence.to_string())
            .with_confidence(0.5);
            Some(enrich_cloud_finding(finding, "cloudtrail"))
        }
        Some(true) => None,
    }
}

//! AWS S3 posture checks — public access, encryption, versioning, logging.
//!
//! Uses `aws-sdk-s3` to enumerate buckets and check each for security
//! best practices per CIS AWS Foundations Benchmark.

use std::sync::Arc;

use async_trait::async_trait;

use crate::engine::cloud_context::CloudContext;
use crate::engine::cloud_evidence::{enrich_cloud_finding, CloudEvidence};
use crate::engine::cloud_module::{CloudCategory, CloudModule, CloudProvider};
use crate::engine::error::Result;
use crate::engine::finding::Finding;
use crate::engine::severity::Severity;

use super::{build_aws_sdk_config, S3BucketPosture};

/// Built-in AWS S3 posture module.
///
/// Checks every bucket in the account for public access blocks,
/// server-side encryption, versioning, and access logging.
#[derive(Debug, Default)]
pub struct S3CloudModule {
    api_override: Option<Arc<dyn S3Api>>,
}

impl S3CloudModule {
}

#[async_trait]
impl CloudModule for S3CloudModule {
    fn name(&self) -> &'static str {
        "AWS S3 Posture"
    }

    fn id(&self) -> &'static str {
        "aws-s3"
    }

    fn category(&self) -> CloudCategory {
        CloudCategory::Storage
    }

    fn description(&self) -> &'static str {
        "Built-in AWS S3 checks: public access, encryption, versioning, logging"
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
        let client = aws_sdk_s3::Client::new(&sdk_config);
        let api = AwsS3Api { client: &client };
        Ok(findings_from_api(&api, &target_label).await)
    }
}

#[async_trait]
trait S3Api: std::fmt::Debug + Send + Sync {
    async fn bucket_postures(&self) -> std::result::Result<Vec<S3BucketPosture>, String>;
}

#[derive(Debug)]
struct AwsS3Api<'a> {
    client: &'a aws_sdk_s3::Client,
}

#[async_trait]
impl S3Api for AwsS3Api<'_> {
    async fn bucket_postures(&self) -> std::result::Result<Vec<S3BucketPosture>, String> {
        let buckets = self.client.list_buckets().send().await.map_err(|error| error.to_string())?;

        let mut postures = Vec::new();
        for bucket in buckets.buckets() {
            let name = bucket.name().unwrap_or("unnamed");
            postures.push(fetch_bucket_posture(self.client, name).await);
        }
        Ok(postures)
    }
}

async fn findings_from_api(api: &dyn S3Api, target_label: &str) -> Vec<Finding> {
    let postures = match api.bucket_postures().await {
        Ok(postures) => postures,
        Err(error) => {
            tracing::warn!("aws-s3: failed to list buckets: {error}");
            return vec![permission_finding("ListBuckets", target_label)];
        }
    };

    let mut findings = Vec::new();
    for posture in postures {
        findings.extend(check_bucket_posture(&posture, target_label));
    }
    findings
}

/// Fetch posture details for a single bucket. Gracefully degrades
/// on permission errors (returns worst-case assumptions).
async fn fetch_bucket_posture(client: &aws_sdk_s3::Client, name: &str) -> S3BucketPosture {
    let public_access_blocked =
        client.get_public_access_block().bucket(name).send().await.is_ok_and(|r| {
            r.public_access_block_configuration().is_some_and(|c| {
                all_public_access_controls_enabled([
                    c.block_public_acls.unwrap_or(false),
                    c.block_public_policy.unwrap_or(false),
                    c.ignore_public_acls.unwrap_or(false),
                    c.restrict_public_buckets.unwrap_or(false),
                ])
            })
        });

    let encryption_enabled =
        client.get_bucket_encryption().bucket(name).send().await.is_ok_and(|r| {
            encryption_rules_enabled(
                r.server_side_encryption_configuration()
                    .map(|configuration| configuration.rules().len()),
            )
        });

    let versioning_enabled = client
        .get_bucket_versioning()
        .bucket(name)
        .send()
        .await
        .is_ok_and(|r| versioning_status_enabled(r.status()));

    let logging_enabled = client
        .get_bucket_logging()
        .bucket(name)
        .send()
        .await
        .is_ok_and(|r| r.logging_enabled().is_some());

    S3BucketPosture {
        name: name.to_string(),
        public_access_blocked,
        encryption_enabled,
        versioning_enabled,
        logging_enabled,
    }
}

fn all_public_access_controls_enabled(controls: [bool; 4]) -> bool {
    controls.into_iter().all(std::convert::identity)
}

fn encryption_rules_enabled(rule_count: Option<usize>) -> bool {
    rule_count.is_some_and(|count| count > 0)
}

fn versioning_status_enabled(status: Option<&aws_sdk_s3::types::BucketVersioningStatus>) -> bool {
    status.is_some_and(|value| *value == aws_sdk_s3::types::BucketVersioningStatus::Enabled)
}

/// Generate an Info-level "insufficient permissions" finding.
fn permission_finding(api_call: &str, target_label: &str) -> Finding {
    let finding = Finding::new(
        "aws-s3",
        Severity::Info,
        format!("AWS S3: Insufficient permissions for {api_call}"),
        format!("The credentials lack permission to call s3:{api_call}."),
        format!("cloud://{target_label}"),
    )
    .with_evidence(
        CloudEvidence::new(CloudProvider::Aws, "s3")
            .with_check_id(format!("s3-permission-{}", api_call.to_lowercase()))
            .to_string(),
    )
    .with_confidence(0.5);
    enrich_cloud_finding(finding, "s3")
}

// ---------------------------------------------------------------
// Pure check functions — testable without AWS SDK
// ---------------------------------------------------------------

/// Check a single bucket's posture and produce findings.
#[must_use]
pub fn check_bucket_posture(bucket: &S3BucketPosture, target_label: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    if !bucket.public_access_blocked {
        let evidence = CloudEvidence::new(CloudProvider::Aws, "s3")
            .with_check_id("s3-public-access")
            .with_resource(&bucket.name);
        let finding = Finding::new(
            "aws-s3",
            Severity::Critical,
            format!("AWS S3: Bucket '{}' public access not blocked", bucket.name),
            format!(
                "S3 bucket '{}' does not have all public access block settings enabled. \
                 Data may be publicly accessible.",
                bucket.name
            ),
            format!("cloud://{target_label}"),
        )
        .with_evidence(evidence.to_string())
        .with_remediation("Enable all four S3 Block Public Access settings on this bucket.")
        .with_confidence(0.9);
        findings.push(enrich_cloud_finding(finding, "s3"));
    }

    if !bucket.encryption_enabled {
        let evidence = CloudEvidence::new(CloudProvider::Aws, "s3")
            .with_check_id("s3-no-encryption")
            .with_resource(&bucket.name);
        let finding = Finding::new(
            "aws-s3",
            Severity::High,
            format!("AWS S3: Bucket '{}' not encrypted", bucket.name),
            format!(
                "S3 bucket '{}' does not have server-side encryption configured. \
                 Data at rest is not protected.",
                bucket.name
            ),
            format!("cloud://{target_label}"),
        )
        .with_evidence(evidence.to_string())
        .with_remediation("Enable default SSE-S3 or SSE-KMS encryption on this bucket.")
        .with_confidence(0.9);
        findings.push(enrich_cloud_finding(finding, "s3"));
    }

    if !bucket.versioning_enabled {
        let evidence = CloudEvidence::new(CloudProvider::Aws, "s3")
            .with_check_id("s3-no-versioning")
            .with_resource(&bucket.name);
        let finding = Finding::new(
            "aws-s3",
            Severity::Medium,
            format!("AWS S3: Bucket '{}' versioning disabled", bucket.name),
            format!(
                "S3 bucket '{}' does not have versioning enabled. \
                 Deleted or overwritten objects cannot be recovered.",
                bucket.name
            ),
            format!("cloud://{target_label}"),
        )
        .with_evidence(evidence.to_string())
        .with_remediation(
            "Enable versioning on this bucket to protect against accidental deletion.",
        )
        .with_confidence(0.85);
        findings.push(enrich_cloud_finding(finding, "s3"));
    }

    if !bucket.logging_enabled {
        let evidence = CloudEvidence::new(CloudProvider::Aws, "s3")
            .with_check_id("s3-no-logging")
            .with_resource(&bucket.name);
        let finding = Finding::new(
            "aws-s3",
            Severity::Medium,
            format!("AWS S3: Bucket '{}' access logging disabled", bucket.name),
            format!(
                "S3 bucket '{}' does not have server access logging enabled. \
                 Access patterns cannot be audited.",
                bucket.name
            ),
            format!("cloud://{target_label}"),
        )
        .with_evidence(evidence.to_string())
        .with_remediation("Enable server access logging to an audit bucket.")
        .with_confidence(0.85);
        findings.push(enrich_cloud_finding(finding, "s3"));
    }

    findings
}

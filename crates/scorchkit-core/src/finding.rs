use scorchkit_time::UtcTimestamp;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::evidence::HttpEvidence;
use super::observation::{
    redact_text, redact_url, AgentAnalysisRecord, CodeFlow, CorrelationKey, EvidenceRecord,
    FindingRecordV2, ObservationLocation, ScannerProvenance,
};
use super::severity::Severity;

/// Default confidence score for findings (medium — unknown detection strength).
const fn default_confidence() -> f64 {
    0.5
}

/// A single finding from a scan module.
#[derive(Debug, Clone)]
pub struct Finding {
    /// Which module produced this finding.
    pub module_id: String,
    /// Severity classification.
    pub severity: Severity,
    /// Short title (e.g., "Missing HSTS Header").
    pub title: String,
    /// Detailed description of the issue.
    pub description: String,
    /// The affected URL, header, parameter, etc.
    pub affected_target: String,
    /// Raw evidence (response snippet, header value, tool output).
    pub evidence: Option<String>,
    /// Remediation suggestion.
    pub remediation: Option<String>,
    /// OWASP category reference (e.g., "A05:2021").
    pub owasp_category: Option<String>,
    /// CWE ID if applicable.
    pub cwe_id: Option<u32>,
    /// Compliance framework control references (NIST, PCI-DSS, SOC2, HIPAA).
    pub compliance: Option<Vec<String>>,
    /// Captured HTTP request/response pair for `PoC` replay.
    pub http_evidence: Option<HttpEvidence>,
    /// Confidence score (0.0–1.0) indicating false-positive likelihood.
    ///
    /// Higher values mean higher confidence the finding is a true positive.
    /// Defaults to 0.5 for unknown detection strength.
    pub confidence: f64,
    /// Timestamp when found.
    pub timestamp: UtcTimestamp,
    /// Canonical versioned application-security observation.
    pub appsec: FindingRecordV2,
}

impl Finding {
    /// Create a new finding with required fields; optional fields default to `None`.
    pub fn new(
        module_id: impl Into<String>,
        severity: Severity,
        title: impl Into<String>,
        description: impl Into<String>,
        affected_target: impl Into<String>,
    ) -> Self {
        let module_id = module_id.into();
        let title = redact_text(&title.into());
        let description = redact_text(&description.into());
        let affected_target = redact_url(&affected_target.into()).0;
        let timestamp = UtcTimestamp::now();
        let appsec =
            FindingRecordV2::from_legacy(&module_id, &title, &affected_target, None, timestamp);
        Self {
            module_id,
            severity,
            title,
            description,
            affected_target,
            evidence: None,
            remediation: None,
            owasp_category: None,
            cwe_id: None,
            compliance: None,
            http_evidence: None,
            confidence: default_confidence(),
            timestamp,
            appsec,
        }
    }

    #[must_use]
    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        let evidence = redact_text(&evidence.into());
        self.evidence = Some(evidence.clone());
        self.appsec.evidence.push(EvidenceRecord::text(evidence, self.appsec.provenance.clone()));
        self
    }

    #[must_use]
    pub fn with_remediation(mut self, remediation: impl Into<String>) -> Self {
        self.remediation = Some(redact_text(&remediation.into()));
        self
    }

    #[must_use]
    pub fn with_owasp(mut self, category: impl Into<String>) -> Self {
        self.owasp_category = Some(category.into());
        self
    }

    #[must_use]
    pub fn with_cwe(mut self, cwe_id: u32) -> Self {
        self.cwe_id = Some(cwe_id);
        self.appsec.refresh_identity(&self.module_id, &self.title, self.cwe_id);
        self
    }

    /// Attach compliance framework control references to this finding.
    #[must_use]
    pub fn with_compliance(mut self, controls: Vec<String>) -> Self {
        self.compliance = Some(controls);
        self
    }

    /// Attach an HTTP request/response evidence capture to this finding.
    #[must_use]
    pub fn with_http_evidence(mut self, evidence: HttpEvidence) -> Self {
        let evidence = evidence.redacted();
        self.appsec
            .evidence
            .push(EvidenceRecord::http(evidence.clone(), self.appsec.provenance.clone()));
        self.http_evidence = Some(evidence);
        self
    }

    /// Attach scanner-native structured evidence after recursive redaction.
    #[must_use]
    pub fn with_structured_evidence(mut self, evidence: serde_json::Value) -> Self {
        self.appsec
            .evidence
            .push(EvidenceRecord::structured(evidence, self.appsec.provenance.clone()));
        self
    }

    /// Attach scanner-reported source-to-sink flows without changing finding identity.
    #[must_use]
    pub fn with_code_flows(mut self, flows: Vec<CodeFlow>) -> Self {
        self.appsec.code_flows = flows.into_iter().map(CodeFlow::normalized).collect();
        self
    }

    /// Replace the conservatively inferred location with scanner-supplied precision.
    #[must_use]
    pub fn with_location(mut self, location: ObservationLocation) -> Self {
        self.appsec.location = location.redacted();
        self.appsec.refresh_identity(&self.module_id, &self.title, self.cwe_id);
        self
    }

    /// Attach scanner, rule, configuration, and target-revision provenance.
    #[must_use]
    pub fn with_provenance(mut self, provenance: ScannerProvenance) -> Self {
        self.appsec.evidence = self
            .appsec
            .evidence
            .into_iter()
            .map(|evidence| evidence.with_provenance(provenance.clone()))
            .collect();
        self.appsec.provenance = provenance;
        self.appsec.refresh_identity(&self.module_id, &self.title, self.cwe_id);
        self
    }

    /// Add an explicit cross-scanner correlation key.
    #[must_use]
    pub fn with_correlation_key(mut self, key: CorrelationKey) -> Self {
        self.appsec.correlation_keys.push(key);
        self.appsec.refresh_identity(&self.module_id, &self.title, self.cwe_id);
        self
    }

    /// Attach explicitly labeled agent interpretation without modifying scanner evidence.
    #[must_use]
    pub fn with_agent_analysis(mut self, analysis: AgentAnalysisRecord) -> Self {
        self.appsec.agent_analysis.push(analysis);
        self
    }

    /// Return a normalized v2 record derived from the current compatibility fields.
    ///
    /// This is the consumption boundary used by reports and storage. It protects callers that
    /// mutate public legacy fields after construction from producing stale identities.
    #[must_use]
    pub fn canonical_appsec(&self) -> FindingRecordV2 {
        let mut record = self.appsec.clone();
        let title = redact_text(&self.title);
        if record.provenance.scanner_id.is_empty() {
            record.provenance.scanner_id.clone_from(&self.module_id);
        }
        if let ObservationLocation::Legacy { value } = &record.location {
            if value != &self.affected_target {
                record.location = ObservationLocation::infer(&self.affected_target);
            }
        }
        record.location = record.location.redacted();
        record.code_flows = record.code_flows.into_iter().map(CodeFlow::normalized).collect();

        record.evidence = record.evidence.into_iter().map(EvidenceRecord::normalized).collect();
        if let Some(evidence) = &self.evidence {
            record.evidence.push(EvidenceRecord::text(evidence, record.provenance.clone()));
        }
        if let Some(evidence) = &self.http_evidence {
            record.evidence.push(EvidenceRecord::http(evidence.clone(), record.provenance.clone()));
        }
        record.evidence.sort_by(|left, right| left.identity.cmp(&right.identity));
        record.evidence.dedup_by(|left, right| left.identity == right.identity);
        record.agent_analysis =
            record.agent_analysis.into_iter().map(AgentAnalysisRecord::normalized).collect();
        record.agent_analysis.sort_by(|left, right| left.identity.cmp(&right.identity));
        record.agent_analysis.dedup_by(|left, right| left.identity == right.identity);
        record.refresh_identity(&self.module_id, &title, self.cwe_id);
        record
    }

    /// Set the confidence score (0.0–1.0) for this finding.
    ///
    /// Values are clamped to the valid range. Higher values indicate
    /// greater certainty the finding is a true positive.
    #[must_use]
    pub const fn with_confidence(mut self, confidence: f64) -> Self {
        self.confidence = confidence.clamp(0.0, 1.0);
        self
    }
}

#[derive(Serialize)]
struct FindingSerialize<'a> {
    module_id: &'a str,
    severity: Severity,
    title: &'a str,
    description: &'a str,
    affected_target: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remediation: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    owasp_category: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwe_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compliance: Option<&'a Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_evidence: Option<HttpEvidence>,
    confidence: f64,
    timestamp: UtcTimestamp,
    appsec: FindingRecordV2,
}

impl Serialize for Finding {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let title = redact_text(&self.title);
        let description = redact_text(&self.description);
        let evidence = self.evidence.as_deref().map(redact_text);
        let remediation = self.remediation.as_deref().map(redact_text);
        let affected_target = redact_url(&self.affected_target).0;
        FindingSerialize {
            module_id: &self.module_id,
            severity: self.severity,
            title: &title,
            description: &description,
            affected_target: &affected_target,
            evidence: evidence.as_deref(),
            remediation: remediation.as_deref(),
            owasp_category: self.owasp_category.as_deref(),
            cwe_id: self.cwe_id,
            compliance: self.compliance.as_ref(),
            http_evidence: self.http_evidence.clone().map(HttpEvidence::redacted),
            confidence: self.confidence,
            timestamp: self.timestamp,
            appsec: self.canonical_appsec(),
        }
        .serialize(serializer)
    }
}

#[derive(Deserialize)]
struct FindingDeserialize {
    module_id: String,
    severity: Severity,
    title: String,
    description: String,
    affected_target: String,
    evidence: Option<String>,
    remediation: Option<String>,
    owasp_category: Option<String>,
    cwe_id: Option<u32>,
    compliance: Option<Vec<String>>,
    http_evidence: Option<HttpEvidence>,
    #[serde(default = "default_confidence")]
    confidence: f64,
    timestamp: UtcTimestamp,
    #[serde(default)]
    appsec: Option<FindingRecordV2>,
}

impl<'de> Deserialize<'de> for Finding {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = FindingDeserialize::deserialize(deserializer)?;
        let title = redact_text(&wire.title);
        let description = redact_text(&wire.description);
        let evidence = wire.evidence.map(|value| redact_text(&value));
        let remediation = wire.remediation.map(|value| redact_text(&value));
        let affected_target = redact_url(&wire.affected_target).0;
        let http_evidence = wire.http_evidence.map(HttpEvidence::redacted);
        let appsec = wire.appsec.unwrap_or_else(|| {
            FindingRecordV2::from_legacy(
                &wire.module_id,
                &title,
                &affected_target,
                wire.cwe_id,
                wire.timestamp,
            )
        });
        let mut finding = Self {
            module_id: wire.module_id,
            severity: wire.severity,
            title,
            description,
            affected_target,
            evidence,
            remediation,
            owasp_category: wire.owasp_category,
            cwe_id: wire.cwe_id,
            compliance: wire.compliance,
            http_evidence,
            confidence: wire.confidence,
            timestamp: wire.timestamp,
            appsec,
        };
        finding.appsec = finding.canonical_appsec();
        Ok(finding)
    }
}

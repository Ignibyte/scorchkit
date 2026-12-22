//! Project-local release declarations. A declaration is context and conveys no permission.
//! Only the inventory digest comparison uses an independent measurement.

use crate::observation::{canonical_json_sha256, redact_text, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Maximum original declaration size, including whitespace.
pub const MAX_BYTES: usize = 16 * 1024;
/// Upper bound on accepted revisions per project.
pub const MAX_SNAPSHOTS: usize = 128;

/// Safe errors for untrusted declaration and history inputs.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FootprintError {
    /// The schema, values or bounds do not match the profile.
    #[error("invalid release declaration")]
    Invalid,
    /// A project or observation binding failed.
    #[error("release reference does not belong to this project")]
    Scope,
    /// A stored snapshot failed canonical replay.
    #[error("invalid release history")]
    History,
}

use FootprintError::{History, Invalid, Scope};

/// An inventory occurrence in project history order.
pub struct Observation<'a> {
    /// Citation recomputed by the inventory reader.
    pub citation: &'a str,
    /// Retained digest of the selected input.
    pub digest: &'a str,
    /// True only for an occurrence with a project-local measurement receipt.
    pub locally_measured: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Component {
    id: String,
    source: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Build {
    id: String,
    components: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Deployment {
    id: String,
    environment: Option<String>,
    build: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryLink {
    position: usize,
    citation: String,
    sha256: String,
    build: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlPolicy {
    plan_id: String,
    fixture: bool,
    issuer_sha256: Option<String>,
    #[serde(default)]
    revoked_producers: Vec<String>,
}

impl ControlPolicy {
    fn validate(&mut self) -> Result<(), FootprintError> {
        let digest = |s: &str| hex(s, 64) && s.bytes().any(|c| c != b'0');
        self.revoked_producers.sort();
        if !digest(&self.plan_id)
            || self.issuer_sha256.as_ref().is_some_and(|s| !digest(s))
            || self.revoked_producers.len() > 32
            || self.revoked_producers.iter().any(|s| !digest(s))
            || self.revoked_producers.windows(2).any(|pair| pair[0] == pair[1])
        {
            return Err(Invalid);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Declaration {
    schema: String,
    project: String,
    release: String,
    policy: String,
    components: Vec<Component>,
    build: Option<Build>,
    deployment: Option<Deployment>,
    inventory: Option<InventoryLink>,
    #[serde(skip_serializing_if = "Option::is_none")]
    control_policy: Option<ControlPolicy>,
}

fn hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// Whether this label is admissible in a declared release or a reference to it.
#[must_use]
pub fn label(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.split(['-', '.']).all(|part| {
            !part.is_empty() && part.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
        && redact_text(value) == value
}

const fn declared(known: bool) -> &'static str {
    if known {
        "declared"
    } else {
        "unknown"
    }
}

impl Declaration {
    fn relationships(
        &mut self,
        project: &str,
        observations: &[Observation<'_>],
    ) -> Result<Value, FootprintError> {
        if self.project != project || !hex(project, 32) {
            return Err(Scope);
        }
        if self.schema != "scorchkit.footprint/v1"
            || !label(&self.release)
            || !label(&self.policy)
            || !(1..=32).contains(&self.components.len())
        {
            return Err(Invalid);
        }
        if let Some(policy) = &mut self.control_policy {
            policy.validate()?;
        }
        self.components.sort_by(|a, b| a.id.cmp(&b.id));
        let mut names = BTreeSet::new();
        for item in &self.components {
            if !label(&item.id)
                || !names.insert(&item.id)
                || item.source.as_ref().is_some_and(|s| !hex(s, 40) && !hex(s, 64))
            {
                return Err(Invalid);
            }
        }
        if let Some(build) = &mut self.build {
            build.components.sort();
            if !label(&build.id)
                || build.components.iter().any(|id| !names.contains(id))
                || build.components.windows(2).any(|pair| pair[0] == pair[1])
            {
                return Err(Invalid);
            }
        }
        let build_id = self.build.as_ref().map(|b| &b.id);
        if let Some(d) = &self.deployment {
            if !label(&d.id)
                || d.environment.as_ref().is_some_and(|s| !label(s))
                || d.build.as_ref().is_some_and(|id| Some(id) != build_id)
            {
                return Err(Invalid);
            }
        }
        let inventory = if let Some(link) = &self.inventory {
            let source =
                observations.get(link.position.checked_sub(1).ok_or(Scope)?).ok_or(Scope)?;
            if !hex(&link.citation, 64)
                || !hex(&link.sha256, 64)
                || !hex(source.digest, 64)
                || source.citation != link.citation
                || link.build.as_ref().is_some_and(|id| Some(id) != build_id)
            {
                return Err(Scope);
            }
            if source.digest != link.sha256 {
                "conflicting"
            } else if source.locally_measured {
                "corroborated"
            } else {
                "declared"
            }
        } else {
            "unknown"
        };
        let components: Vec<_> = self.components.iter().map(|c| {
            json!({"id": c.id, "source": declared(c.source.is_some()),
                   "in_build": declared(self.build.as_ref().is_some_and(|b| b.components.contains(&c.id)))})
        }).collect();
        let deployment = self.deployment.as_ref();
        Ok(json!({
            "components": components,
            "release_build": declared(build_id.is_some()),
            "release_deployment": declared(deployment.is_some()),
            "deployment_build": declared(deployment.is_some_and(|d| d.build.is_some())),
            "deployment_environment": declared(deployment.is_some_and(|d| d.environment.is_some())),
            "inventory_build": declared(self.inventory.as_ref().is_some_and(|i| i.build.is_some())),
            "inventory_digest": inventory
        }))
    }
}

/// Canonical proposal or accepted snapshot. Acceptance belongs to the project service.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    declaration: Declaration,
    input_sha256: String,
    parent: Option<String>,
    links: Value,
}

impl Snapshot {
    /// Policy revision declared for this release. Authority is checked separately.
    #[must_use]
    pub fn policy(&self) -> &str {
        &self.declaration.policy
    }

    /// Bind the original bytes to a parent and resolve references against this project's history.
    ///
    /// # Errors
    /// Rejects invalid or oversized input, duplicate fields and ambiguous or foreign links.
    pub fn propose(
        bytes: &[u8],
        project: &str,
        parent: Option<&str>,
        observations: &[Observation<'_>],
    ) -> Result<Self, FootprintError> {
        if bytes.len() > MAX_BYTES || parent.is_some_and(|id| !hex(id, 64)) {
            return Err(Invalid);
        }
        // Decode the original bytes to reject repeated keys. Serde also accepts positional
        // structs, so check container shapes independently before normalizing optional fields.
        let mut declaration: Declaration = serde_json::from_slice(bytes).map_err(|_| Invalid)?;
        let raw: Value = serde_json::from_slice(bytes).map_err(|_| Invalid)?;
        if !raw.is_object()
            || raw["components"].as_array().is_none_or(|items| items.iter().any(|c| !c.is_object()))
            || ["build", "deployment", "inventory", "control_policy"]
                .iter()
                .any(|key| raw[key].is_array())
        {
            return Err(Invalid);
        }
        let links = declaration.relationships(project, observations)?;
        Ok(Self {
            declaration,
            input_sha256: sha256_hex(bytes),
            parent: parent.map(str::to_owned),
            links,
        })
    }

    /// Stable identity including the exact input digest and the derived comparison.
    #[must_use]
    pub fn identity(&self) -> String {
        canonical_json_sha256(&json!(self))
    }

    /// Replay a stored snapshot with the independently selected owner, parent and checksum.
    ///
    /// # Errors
    /// Rejects a changed history, a noncanonical document or a broken evidence reference.
    pub fn restore(
        document: &Value,
        expected: &str,
        project: &str,
        parent: Option<&str>,
        observations: &[Observation<'_>],
    ) -> Result<Self, FootprintError> {
        let mut snapshot: Self = serde_json::from_value(document.clone()).map_err(|_| History)?;
        let links = snapshot.declaration.relationships(project, observations)?;
        if snapshot.parent.as_deref() != parent
            || !hex(&snapshot.input_sha256, 64)
            || snapshot.links != links
            || &json!(snapshot) != document
            || snapshot.identity() != expected
        {
            return Err(History);
        }
        Ok(snapshot)
    }

    /// Compare normalized owner fields. Formatting-only changes still have distinct input digests.
    #[must_use]
    pub fn changes(&self, previous: Option<&Self>) -> Value {
        let before = previous.map_or(Value::Null, |s| json!(s.declaration));
        let after = json!(self.declaration);
        let mut changes = serde_json::Map::new();
        for key in [
            "release",
            "policy",
            "components",
            "build",
            "deployment",
            "inventory",
            "control_policy",
        ] {
            if before[key] != after[key] {
                changes.insert(key.to_owned(), json!({"before":before[key], "after":after[key]}));
            }
        }
        Value::Object(changes)
    }
}

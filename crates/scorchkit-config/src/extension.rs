use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Maximum explicitly registered isolated extensions.
pub const MAX_EXTENSION_REGISTRATIONS: usize = 64;
/// Maximum locally configured signed catalogs and publisher trust bindings.
pub const MAX_EXTENSION_CATALOGS: usize = 16;

/// Locally configured Ed25519 key bound to exactly one publisher identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionTrustKeyConfig {
    pub key_id: String,
    pub publisher_id: String,
    pub public_key_base64: String,
}

/// Disabled-by-default isolated extension registrations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExtensionConfig {
    /// Exact manifest paths, in deterministic registration order.
    pub manifests: Vec<PathBuf>,
    /// Exact local signed catalog paths. URLs and discovery are intentionally unsupported.
    pub catalogs: Vec<PathBuf>,
    /// Local trust roots. Catalog payloads cannot enroll or replace these keys.
    pub trust_keys: Vec<ExtensionTrustKeyConfig>,
    /// Exact private local root for immutable approvals and atomic active pointers.
    pub lifecycle_root: Option<PathBuf>,
}

impl ExtensionConfig {
    /// Validate count, duplicates, and nonempty path shape before filesystem access.
    ///
    /// # Errors
    ///
    /// Returns a stable reason when the registration list is oversized or contains an empty or
    /// duplicate manifest path.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.manifests.len() > MAX_EXTENSION_REGISTRATIONS {
            return Err("too many extension manifests");
        }
        for (index, path) in self.manifests.iter().enumerate() {
            if path.as_os_str().is_empty() {
                return Err("extension manifest path is empty");
            }
            if self.manifests[..index].contains(path) {
                return Err("duplicate extension manifest path");
            }
        }
        if self.catalogs.len() > MAX_EXTENSION_CATALOGS
            || self.trust_keys.len() > MAX_EXTENSION_CATALOGS
        {
            return Err("too many extension catalogs or trust keys");
        }
        for (index, path) in self.catalogs.iter().enumerate() {
            if path.as_os_str().is_empty() || self.catalogs[..index].contains(path) {
                return Err("invalid or duplicate extension catalog path");
            }
        }
        for (index, key) in self.trust_keys.iter().enumerate() {
            if !valid_id(&key.key_id)
                || !valid_id(&key.publisher_id)
                || key.public_key_base64.is_empty()
                || key.public_key_base64.len() > 128
                || self.trust_keys[..index].iter().any(|prior| prior.key_id == key.key_id)
            {
                return Err("invalid or duplicate extension trust key");
            }
        }
        if let Some(root) = &self.lifecycle_root {
            if root.as_os_str().is_empty() {
                return Err("extension lifecycle root is empty");
            }
        }
        Ok(())
    }
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'-' | b'_' | b'.' | b'/')
        })
}

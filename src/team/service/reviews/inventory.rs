//! Local parsers operate only on authenticated, size-bounded report bytes.
use super::{parse_toml, sha256_hex, Inventory};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Count {
    pub(super) packages: usize,
    pub(super) origin: String,
    pub(super) citation: String,
}

#[derive(Deserialize)]
struct Lock {
    version: u8,
    package: Vec<Package>,
}
#[derive(Deserialize)]
struct Package {
    name: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ComponentList {
    bom_format: String,
    spec_version: String,
    components: Vec<Component>,
}

#[derive(Deserialize)]
struct Component {
    name: String,
    #[serde(rename = "type")]
    kind: String,
}

#[path = "inventory/formats.rs"]
mod formats;

pub(super) fn observe(module: Inventory, bytes: &[u8]) -> Option<Count> {
    let (packages, origin) = match module {
        Inventory::NpmLock => (formats::npm(bytes)?, "observed_npm_lockfile"),
        Inventory::Spdx => (formats::spdx(bytes)?, "imported_spdx"),
        Inventory::CargoLock => {
            let lock: Lock = parse_toml(std::str::from_utf8(bytes).ok()?).ok()?;
            if !(1..=4).contains(&lock.version)
                || lock.package.is_empty()
                || lock
                    .package
                    .iter()
                    .any(|p| p.name.trim().is_empty() || p.version.trim().is_empty())
            {
                return None;
            }
            (lock.package.len(), "observed_lockfile")
        }
        Inventory::CycloneDx => {
            let bom: ComponentList = serde_json::from_slice(bytes).ok()?;
            if bom.bom_format != "CycloneDX"
                || !matches!(bom.spec_version.as_str(), "1.3" | "1.4" | "1.5" | "1.6" | "1.7")
                || bom
                    .components
                    .iter()
                    .any(|item| item.name.trim().is_empty() || item.kind.trim().is_empty())
            {
                return None;
            }
            (bom.components.len(), "imported_bom")
        }
    };
    let citation = module.citation(&sha256_hex(bytes), packages);
    Some(Count { packages, origin: origin.into(), citation })
}

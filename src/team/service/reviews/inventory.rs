//! Local parsers operate only on authenticated, size-bounded report bytes.
use super::{sha256_hex, Inventory};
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

mod formats;

pub(super) fn observe(module: Inventory, bytes: &[u8]) -> Option<Count> {
    let (packages, origin) = match module {
        Inventory::NpmLock => (formats::npm(bytes)?, "observed_npm_lockfile"),
        Inventory::Spdx => (formats::spdx(bytes)?, "imported_spdx"),
        Inventory::CargoLock => {
            let lock: Lock = toml::from_str(std::str::from_utf8(bytes).ok()?).ok()?;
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
    let citation = sha256_hex(
        format!("inventory/v1:{}:{}:{packages}", module.id(), sha256_hex(bytes)).as_bytes(),
    );
    Some(Count { packages, origin: origin.into(), citation })
}

pub(super) fn guidance() -> serde_json::Value {
    // Use the same fixed-name resolver as doctor. No version flags or probe processes.
    let tools = [("syft", "Software bill of materials"), ("trivy", "Component inventory")].map(
        |(name, purpose)| {
            serde_json::json!({"tool":name,"purpose":purpose,
            "installed":crate::runner::subprocess::is_tool_available(name),
            "mode":"import_only","format":"CycloneDX JSON","can_execute":false,
            "imports":["cyclone_dx","spdx"],"guidance":"Use a prepared JSON bill of materials. Match the declared format and version. Do not infer installation or execution from the file."})
        },
    );
    let mut catalog = serde_json::json!({
        "tools":tools,
        "limits":"Select then collect against the retained digest. A count does not establish security or completeness."
    });
    for module in Inventory::ALL {
        let (format, origin) = match module {
            Inventory::CargoLock => ("Cargo.lock versions 1–4", "host reads package entries"),
            Inventory::CycloneDx => ("CycloneDX JSON 1.3–1.7", "imported top-level components"),
            Inventory::NpmLock => ("package-lock.json versions 2–3", "host counts node_modules paths including links, excluding root and workspace definitions"),
            Inventory::Spdx => ("SPDX JSON 2.2–2.3", "imported packages with distinct SPDX identifiers"),
        };
        catalog[module.id()] = serde_json::json!({
            "format":format,"origin":origin,"criterion":module.objective(),
            "capability":module.capability(),"effect":"passive"
        });
    }
    catalog
}

//! Local executable availability is independent of the pure inventory parser.
use super::Inventory;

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

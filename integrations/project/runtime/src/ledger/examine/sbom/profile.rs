//! Flat, local package profiles. No nested inventories, external documents or schema lookups.
use super::{canonical_json_sha256, hex, json, measurement, Index, Inventory, Value, Verdict};
use jsonschema::Validator;
use std::{collections::BTreeSet, sync::OnceLock};

// The service is long lived. Compile the immutable, embedded schema only once.
static SCHEMA: OnceLock<std::result::Result<Validator, String>> = OnceLock::new();

fn fields(v: &Value, allowed: &[&str]) -> Verdict<()> {
    if v.as_object().is_some_and(|o| o.keys().all(|k| allowed.contains(&k.as_str()))) {
        Ok(())
    } else {
        Err("unsupported_shape")
    }
}
fn text(v: &Value) -> Verdict<&str> {
    v.as_str()
        .filter(|s| {
            s.len() <= 256
                && s.trim() == *s
                && measurement::present(Some(s))
                && !s.chars().any(char::is_control)
        })
        .ok_or("missing_field")
}
fn spdx(doc: &Value) -> Verdict<()> {
    if doc["spdxVersion"] != "SPDX-2.3" {
        return Err("validator_unavailable");
    }
    fields(
        doc,
        &[
            "spdxVersion",
            "SPDXID",
            "dataLicense",
            "name",
            "documentNamespace",
            "creationInfo",
            "packages",
        ],
    )?;
    text(&doc["name"])?;
    let ns = text(&doc["documentNamespace"])?;
    let info = &doc["creationInfo"];
    fields(info, &["created", "creators"])?;
    let date = text(&info["created"])?;
    if doc["dataLicense"] != "CC0-1.0"
        || ns.contains('#')
        || ns.chars().any(char::is_whitespace)
        || !ns.strip_prefix("https://").is_some_and(|s| {
            s.split_once('/').is_some_and(|(host, id)| !host.is_empty() && !id.is_empty())
        })
        || date.len() != 20
        || !date.ends_with('Z')
        || scorchkit_time::UtcTimestamp::parse_from_rfc3339(date).is_err()
        || !info["creators"].as_array().is_some_and(|a| {
            !a.is_empty()
                && a.iter().all(|item| {
                    text(item).is_ok_and(|v| {
                        v.strip_prefix("Tool: ").is_some_and(|s| !s.trim().is_empty())
                    })
                })
        })
    {
        return Err("invalid_document");
    }
    Ok(())
}
fn cyclone(doc: &Value) -> Verdict<()> {
    if doc["specVersion"] != "1.6" {
        return Err("validator_unavailable");
    }
    fields(
        doc,
        &["specVersion", "bomFormat", "version", "serialNumber", "components", "metadata"],
    )?;
    if let Some(meta) = doc.get("metadata") {
        fields(meta, &["tools", "properties", "timestamp"])?;
        if let Some(tools) = meta.get("tools") {
            for tool in tools.as_array().ok_or("unsupported_shape")? {
                fields(tool, &["name", "vendor", "version"])?;
            }
        }
    }
    Ok(())
}

pub(super) fn validate(doc: &Value, module: Inventory) -> Verdict<Index> {
    let cdx = module == Inventory::CycloneDx;
    let (list, version, hashes, algorithm, content) = if cdx {
        cyclone(doc)?;
        ("components", "version", "hashes", "alg", "content")
    } else {
        spdx(doc)?;
        ("packages", "versionInfo", "checksums", "algorithm", "checksumValue")
    };
    let rows = doc[list].as_array().ok_or("invalid_document")?;
    if rows.is_empty() || rows.len() > 4096 {
        return Err("entry_limit");
    }
    let mut refs = BTreeSet::new();
    let mut index = Index::new();
    for row in rows {
        if cdx {
            fields(row, &["type", "group", "name", "version", "bom-ref", "hashes"])?;
            if let Some(id) = row.get("bom-ref") {
                let id = text(id)?;
                if id.starts_with("urn:cdx:") || !refs.insert(id) {
                    return Err("invalid_reference");
                }
            }
        } else {
            fields(
                row,
                &[
                    "SPDXID",
                    "name",
                    "versionInfo",
                    "downloadLocation",
                    "filesAnalyzed",
                    "checksums",
                ],
            )?;
            if row["filesAnalyzed"] != false || row["downloadLocation"] != "NOASSERTION" {
                return Err("invalid_package");
            }
        }
        let group = row.get("group").map(text).transpose()?;
        let key = canonical_json_sha256(&json!([row["type"], group, text(&row["name"])?]));
        let mut fingerprint = String::new();
        if let Some(values) = row.get(hashes) {
            let [item] = values.as_array().ok_or("invalid_fingerprint")?.as_slice() else {
                return Err("invalid_fingerprint");
            };
            fields(item, &[algorithm, content])?;
            let value = text(&item[content])?;
            if item[algorithm] != if cdx { "SHA-256" } else { "SHA256" } || !hex(value, 64) {
                return Err("invalid_fingerprint");
            }
            fingerprint = value.into();
        }
        if index.insert(key, (text(&row[version])?.into(), fingerprint)).is_some() {
            return Err("ambiguous_identity");
        }
    }
    if cdx
        && !SCHEMA
            .get_or_init(crate::cyclonedx::compiler)
            .as_ref()
            .map_err(|_| "validator_unavailable")?
            .is_valid(doc)
    {
        return Err("schema_invalid");
    }
    Ok(index)
}

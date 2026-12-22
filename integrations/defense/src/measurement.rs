//! Shared counting and metadata rules for the fixed checker and its project verifier.
use super::{inventory, parse_toml, sha256_hex, Inventory};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Default)]
struct Coverage {
    total: usize,
    versions: usize,
    fingerprint_fields: usize,
}

impl Coverage {
    fn row(&mut self, version: Option<&str>, fingerprint: bool) {
        self.total += 1;
        self.versions += usize::from(present(version));
        self.fingerprint_fields += usize::from(fingerprint);
    }
}

pub(crate) fn present(value: Option<&str>) -> bool {
    value.is_some_and(|s| !matches!(s.trim(), "" | "NOASSERTION" | "NONE"))
}

#[derive(Deserialize)]
struct CargoFile {
    package: Vec<CargoEntry>,
}
#[derive(Deserialize)]
struct CargoEntry {
    version: String,
    checksum: Option<String>,
}

// Require actual JSON objects and reject duplicate fields, including optional metadata.
// Value alone silently retains the last spelling of a repeated key.
pub(crate) struct Unique(pub(crate) Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::{Error, MapAccess, SeqAccess, Visitor};
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = Unique;
            fn expecting(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                fmt.write_str("a JSON value")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
                let mut obj = serde_json::Map::new();
                while let Some((k, Unique(v))) = map.next_entry::<String, Unique>()? {
                    if obj.insert(k, v).is_some() {
                        return Err(A::Error::custom("duplicate field"));
                    }
                }
                Ok(Unique(Value::Object(obj)))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
                let mut list = Vec::new();
                while let Some(Unique(v)) = seq.next_element()? {
                    list.push(v);
                }
                Ok(Unique(Value::Array(list)))
            }
            fn visit_str<E: Error>(self, s: &str) -> Result<Unique, E> {
                Ok(Unique(json!(s)))
            }
            fn visit_bool<E: Error>(self, b: bool) -> Result<Unique, E> {
                Ok(Unique(json!(b)))
            }
            fn visit_u64<E: Error>(self, n: u64) -> Result<Unique, E> {
                Ok(Unique(json!(n)))
            }
            fn visit_i64<E: Error>(self, n: i64) -> Result<Unique, E> {
                Ok(Unique(json!(n)))
            }
            fn visit_f64<E: Error>(self, n: f64) -> Result<Unique, E> {
                Ok(Unique(json!(n)))
            }
            fn visit_unit<E: Error>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
        }
        d.deserialize_any(Fields)
    }
}

fn coverage(module: Inventory, bytes: &[u8]) -> Option<Coverage> {
    let mut fields = Coverage::default();
    if module == Inventory::CargoLock {
        let doc: CargoFile = parse_toml(std::str::from_utf8(bytes).ok()?).ok()?;
        for p in doc.package {
            fields.row(Some(&p.version), present(p.checksum.as_deref()));
        }
        return Some(fields);
    }
    let Unique(doc) = serde_json::from_slice(bytes).ok()?;
    let root = doc.as_object()?;
    if module == Inventory::NpmLock {
        for (path, row) in root.get("packages")?.as_object()? {
            // The shared parser has already checked every installation path and link.
            if path.split('/').any(|part| part == "node_modules") {
                fields.row(row["version"].as_str(), present(row["integrity"].as_str()));
            }
        }
    } else {
        let (rows, version, hashes, algorithm, value) = match module {
            Inventory::CycloneDx => ("components", "version", "hashes", "alg", "content"),
            Inventory::Spdx => {
                ("packages", "versionInfo", "checksums", "algorithm", "checksumValue")
            }
            _ => return None,
        };
        for row in root.get(rows)?.as_array()? {
            let row = row.as_object()?;
            let has_pair = row.get(hashes).and_then(Value::as_array).is_some_and(|list| {
                list.iter().any(|v| present(v[algorithm].as_str()) && present(v[value].as_str()))
            });
            fields.row(row.get(version).and_then(Value::as_str), has_pair);
        }
    }
    Some(fields)
}

pub(crate) fn measure(module: Inventory, bytes: &[u8]) -> Option<Value> {
    let observed = inventory::observe(module, bytes)?;
    let fields = coverage(module, bytes)?;
    if fields.total != observed.packages {
        return None;
    }
    Some(json!({
        "format":module.id(), "sha256":sha256_hex(bytes), "citation":observed.citation,
        "packages":fields.total, "declared_versions":fields.versions,
        "declared_fingerprints":fields.fingerprint_fields
    }))
}

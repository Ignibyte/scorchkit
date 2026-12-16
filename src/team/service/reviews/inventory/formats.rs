//! Passive counts only. Package paths and links are data and are never opened.
use serde::de::{self, value::MapAccessDeserializer, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::collections::BTreeSet;
use std::fmt;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Npm {
    lockfile_version: u8,
    #[serde(deserialize_with = "package_paths")]
    packages: usize,
}

#[derive(Deserialize)]
struct Entry {
    version: Option<String>,
    link: Option<bool>,
    resolved: Option<String>,
}

fn installation(path: &str) -> Option<bool> {
    if path.is_empty() {
        return Some(false);
    }
    if path.contains('\\')
        || path.chars().any(char::is_control)
        || path.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return None;
    }
    // Only the final installation counts, even when it is nested under a workspace.
    let mut parts = path.split('/');
    let mut installed = false;
    while let Some(part) = parts.next() {
        if part == "node_modules" {
            let first = parts.next()?;
            let name =
                if first.starts_with('@') && first.len() > 1 { parts.next()? } else { first };
            if name.starts_with('@') || name == "node_modules" {
                return None;
            }
            installed = true;
        } else if installed {
            return None;
        }
    }
    Some(installed)
}

fn package_paths<'de, D: Deserializer<'de>>(decoder: D) -> Result<usize, D::Error> {
    struct Paths;
    impl<'de> Visitor<'de> for Paths {
        type Value = usize;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("npm package paths")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut rows: A) -> Result<usize, A::Error> {
            // A normal map would silently keep the last record for a duplicate path.
            let mut seen = BTreeSet::new();
            let mut count = 0;
            while let Some(path) = rows.next_key::<String>()? {
                let installed =
                    installation(&path).ok_or_else(|| de::Error::custom("invalid path"))?;
                if !seen.insert(path) {
                    return Err(de::Error::custom("repeated path"));
                }
                let entry: Object<Entry> = rows.next_value()?;
                if installed {
                    let value =
                        if entry.0.link == Some(true) { entry.0.resolved } else { entry.0.version };
                    if value.is_none_or(|s| s.trim().is_empty()) {
                        return Err(de::Error::custom("missing installation metadata"));
                    }
                    count += 1;
                }
            }
            if !seen.contains("") {
                return Err(de::Error::custom("missing root package"));
            }
            Ok(count)
        }
    }
    decoder.deserialize_map(Paths)
}

// Derived structs also accept positional sequences. Inventory records require named fields.
struct Object<T>(T);
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Named<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Named<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        decoder.deserialize_map(Named(std::marker::PhantomData))
    }
}

pub(super) fn npm(bytes: &[u8]) -> Option<usize> {
    let Object(lock) = serde_json::from_slice::<Object<Npm>>(bytes).ok()?;
    matches!(lock.lockfile_version, 2 | 3).then_some(lock.packages)
}

#[derive(Deserialize)]
struct Document {
    #[serde(rename = "spdxVersion")]
    version: String,
    #[serde(rename = "SPDXID")]
    id: String,
    packages: Vec<Object<Package>>,
}

#[derive(Deserialize)]
struct Package {
    #[serde(rename = "SPDXID")]
    id: String,
    name: String,
}

pub(super) fn spdx(bytes: &[u8]) -> Option<usize> {
    let Object(doc) = serde_json::from_slice::<Object<Document>>(bytes).ok()?;
    if doc.id != "SPDXRef-DOCUMENT" || !matches!(doc.version.as_str(), "SPDX-2.2" | "SPDX-2.3") {
        return None;
    }
    let mut ids = BTreeSet::new();
    for Object(package) in &doc.packages {
        let suffix = package.id.strip_prefix("SPDXRef-")?;
        if package.name.trim().is_empty()
            || suffix.is_empty()
            || !suffix.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            || package.id == doc.id
            || !ids.insert(suffix)
        {
            return None;
        }
    }
    Some(ids.len())
}

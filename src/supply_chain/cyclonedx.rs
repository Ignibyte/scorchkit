//! Shared offline schema compiler. Schema references resolve only to embedded bytes.
use jsonschema::{Retrieve, Uri};
use serde_json::Value;
use std::{collections::HashMap, error::Error};

const BOM_SCHEMA: &str = include_str!("schemas/bom-1.6.schema.json");
const SPDX_SCHEMA: &str = include_str!("schemas/spdx.schema.json");
const JSF_SCHEMA: &str = include_str!("schemas/jsf-0.82.schema.json");
const SPDX_SCHEMA_ID: &str = "http://cyclonedx.org/schema/spdx.schema.json";
const JSF_SCHEMA_ID: &str = "http://cyclonedx.org/schema/jsf-0.82.schema.json";

#[derive(Debug)]
struct EmbeddedCycloneDxRetriever {
    schemas: HashMap<&'static str, Value>,
}

impl EmbeddedCycloneDxRetriever {
    fn new() -> std::result::Result<Self, serde_json::Error> {
        Ok(Self {
            schemas: HashMap::from([
                (SPDX_SCHEMA_ID, serde_json::from_str(SPDX_SCHEMA)?),
                (JSF_SCHEMA_ID, serde_json::from_str(JSF_SCHEMA)?),
            ]),
        })
    }
}

impl Retrieve for EmbeddedCycloneDxRetriever {
    fn retrieve(
        &self,
        uri: &Uri<String>,
    ) -> std::result::Result<Value, Box<dyn Error + Send + Sync>> {
        self.schemas
            .get(uri.as_str())
            .cloned()
            .ok_or_else(|| format!("external CycloneDX schema retrieval denied: {uri}").into())
    }
}

pub(super) fn compiler() -> Result<jsonschema::Validator, String> {
    let schema: Value = serde_json::from_str(BOM_SCHEMA)
        .map_err(|error| format!("embedded BOM schema is invalid: {error}"))?;
    let retriever = EmbeddedCycloneDxRetriever::new()
        .map_err(|error| format!("embedded reference schema is invalid: {error}"))?;
    jsonschema::options()
        .with_draft(jsonschema::Draft::Draft7)
        .with_retriever(retriever)
        .build(&schema)
        .map_err(|error| format!("embedded BOM schema did not compile: {error}"))
}

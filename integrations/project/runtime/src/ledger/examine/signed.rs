//! Only the review plan supplies the approved issuer. Never retain the submitted key.
use super::{canonical_json_sha256, json, sha256_hex, Value};
use crate::issuer;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement<T> {
    key: String,
    signature: String,
    claim: T,
}

pub(super) fn verify<T: DeserializeOwned + Serialize>(
    data: &[u8],
    pin: &str,
    domain: &str,
) -> std::result::Result<T, &'static str> {
    let value: Value = serde_json::from_slice(data).map_err(|_| "invalid_statement")?;
    if !value["claim"].is_object() || value["claim"].get("artifact").is_some_and(|v| !v.is_object())
    {
        return Err("invalid_statement");
    }
    let statement: Statement<T> = serde_json::from_slice(data).map_err(|_| "invalid_statement")?;
    let key = issuer::key_bytes(&statement.key).map_err(|_| "invalid_key")?;
    let digest = canonical_json_sha256(&json!([domain, statement.claim]));
    if sha256_hex(&key) != pin
        || !issuer::authentic(Some(&key), Some(&statement.signature), &digest)
    {
        return Err("unverified_issuer");
    }
    Ok(statement.claim)
}

//! Shared offline verification for independently selected Ed25519 issuer keys.
use super::signature::{UnparsedPublicKey, ED25519};
use base64::{engine::general_purpose::STANDARD, Engine as _};

pub fn key_bytes(key: &str) -> Result<[u8; 32], &'static str> {
    STANDARD
        .decode(key)
        .ok()
        .and_then(|v| v.try_into().ok())
        .filter(|k| *k != [0; 32])
        .ok_or("invalid issuer public key")
}

pub fn authentic(key: Option<&[u8; 32]>, signature: Option<&str>, message: &str) -> bool {
    let (Some(key), Some(sig)) = (key, signature) else {
        return false;
    };
    sig.len() == 88
        && STANDARD.decode(sig).is_ok_and(|bytes| {
            UnparsedPublicKey::new(&ED25519, key).verify(message.as_bytes(), &bytes).is_ok()
        })
}

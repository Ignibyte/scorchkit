//! Typed provider augmentation for deterministic attack-chain correlation.
//!
//! The rule engine remains authoritative and always runs. A valid typed AI
//! response may add chains, but provider failure cannot remove rule results or
//! change scan success.

use crate::ai::contracts::{AiTask, CorrelationRequest};
use crate::ai::provider::AiProvider;
use crate::engine::correlation::{correlate, AttackChain};
use crate::engine::finding::Finding;

/// Correlate findings with deterministic rules and optional typed AI augmentation.
///
/// Callers that use a process-backed provider must authorize its external-tool
/// effect before calling this function. An unavailable or failed provider is a
/// no-op over the deterministic rule result.
pub async fn correlate_with_provider(
    provider: &dyn AiProvider,
    findings: &[Finding],
) -> Vec<AttackChain> {
    let mut chains = correlate(findings);
    if !provider.is_available() {
        return chains;
    }

    let request = CorrelationRequest::new(findings);
    match provider.correlate(&request).await {
        Ok(response) if response.validate_envelope(AiTask::Correlate).is_ok() => {
            for candidate in response.payload {
                if !chains.iter().any(|chain| chain.name == candidate.name) {
                    chains.push(candidate);
                }
            }
        }
        Ok(_) | Err(_) => {}
    }
    chains
}

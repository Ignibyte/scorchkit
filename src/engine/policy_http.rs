//! Engagement-bound HTTP client construction.
//!
//! This is the single network-policy seam for native HTTP clients. Direct
//! destinations are authorized before client construction; redirects and every
//! DNS answer are reauthorized before a connection is followed or opened.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use url::Url;

use super::error::{Result, ScorchError};
use super::policy::{Capability, EffectClass, Engagement, PolicyTarget};
use super::policy_network::PolicyNetwork;

/// Redirect behavior for an engagement-bound HTTP client.
#[derive(Debug, Clone, Copy)]
pub enum RedirectMode {
    /// Do not follow redirects.
    None,
    /// Follow at most the given number of authorized redirects.
    Follow { max_redirects: usize },
}

/// Attach DNS and redirect authorization to an existing client builder.
pub fn bind_builder(
    builder: reqwest::ClientBuilder,
    engagement: Arc<Engagement>,
    capability: Capability,
    effect: EffectClass,
    redirects: RedirectMode,
) -> reqwest::ClientBuilder {
    let resolver = Arc::new(PolicyNetwork::new(Arc::clone(&engagement), capability, effect));
    let builder = builder.dns_resolver(resolver);

    match redirects {
        RedirectMode::None => builder.redirect(reqwest::redirect::Policy::none()),
        RedirectMode::Follow { max_redirects } => {
            builder.redirect(reqwest::redirect::Policy::custom(move |attempt| {
                if redirect_limit_reached(attempt.previous().len(), max_redirects) {
                    return attempt.error("too many redirects");
                }
                let decision = engagement.authorize(
                    PolicyTarget::Web(attempt.url().clone()),
                    capability,
                    effect,
                );
                if decision.allowed {
                    attempt.follow()
                } else {
                    attempt.error(format!("redirect denied by engagement policy: {decision:?}"))
                }
            }))
        }
    }
}

const fn redirect_limit_reached(previous_redirects: usize, max_redirects: usize) -> bool {
    previous_redirects >= max_redirects
}

/// Build a credential-free client for a policy-authorized service endpoint.
///
/// # Errors
///
/// Returns a target, policy, or client-construction error before the client is
/// returned.
pub fn build_service_client(
    engagement: Arc<Engagement>,
    endpoint: &Url,
    capability: Capability,
    effect: EffectClass,
    user_agent: &str,
    timeout: Duration,
    redirects: RedirectMode,
) -> Result<reqwest::Client> {
    engagement.authorize(PolicyTarget::Web(endpoint.clone()), capability, effect).require()?;
    let builder = reqwest::Client::builder().no_proxy().user_agent(user_agent).timeout(timeout);
    bind_builder(builder, engagement, capability, effect, redirects)
        .build()
        .map_err(|error| ScorchError::Config(format!("failed to build HTTP client: {error}")))
}

/// Digest and size of one provider artifact written to owned staging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedProviderArtifact {
    pub bytes_written: usize,
    pub sha256: String,
}

/// Stream one response into a new staging file while enforcing the hard byte limit.
///
/// The client must come from [`build_service_client`], which binds endpoint, DNS-answer, and
/// redirect authorization to the engagement. The destination must be a separately authorized
/// same-filesystem staging path. Partial files are removed on every response or write failure.
pub async fn download_to_staging(
    client: &reqwest::Client,
    url: &Url,
    destination: &std::path::Path,
    maximum_bytes: usize,
) -> Result<DownloadedProviderArtifact> {
    let response = client
        .get(url.clone())
        .send()
        .await
        .map_err(|source| ScorchError::Http { url: url.to_string(), source })?
        .error_for_status()
        .map_err(|source| ScorchError::Http { url: url.to_string(), source })?;
    if response
        .content_length()
        .is_some_and(|length| length > u64::try_from(maximum_bytes).unwrap_or(u64::MAX))
    {
        return Err(ScorchError::ProviderDownloadLimit {
            url: url.to_string(),
            limit_bytes: maximum_bytes,
        });
    }

    let mut file =
        tokio::fs::OpenOptions::new().write(true).create_new(true).open(destination).await?;
    let mut stream = response.bytes_stream();
    let mut hasher = Sha256::new();
    let mut bytes_written = 0usize;
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(source) => {
                drop(file);
                let _ = tokio::fs::remove_file(destination).await;
                return Err(ScorchError::Http { url: url.to_string(), source });
            }
        };
        bytes_written = bytes_written.saturating_add(chunk.len());
        if bytes_written > maximum_bytes {
            drop(file);
            let _ = tokio::fs::remove_file(destination).await;
            return Err(ScorchError::ProviderDownloadLimit {
                url: url.to_string(),
                limit_bytes: maximum_bytes,
            });
        }
        if let Err(error) = file.write_all(&chunk).await {
            drop(file);
            let _ = tokio::fs::remove_file(destination).await;
            return Err(ScorchError::Io(error));
        }
        hasher.update(&chunk);
    }
    if let Err(error) = file.sync_all().await {
        drop(file);
        let _ = tokio::fs::remove_file(destination).await;
        return Err(ScorchError::Io(error));
    }
    Ok(DownloadedProviderArtifact { bytes_written, sha256: format!("{:x}", hasher.finalize()) })
}

//! Engagement-bound native network resolution and TCP connection.
//!
//! HTTP clients use the same resolver through [`reqwest::dns::Resolve`].
//! Native DNS, TLS, and infrastructure probes call [`PolicyNetwork::resolve`]
//! or [`PolicyNetwork::connect`] so a derived hostname is authorized before
//! DNS and every returned address is authorized before a socket is opened.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::error::{Result, ScorchError};
use super::policy::{Capability, EffectClass, Engagement, PolicyTarget};

#[async_trait]
trait NetworkResolver: fmt::Debug + Send + Sync {
    async fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>>;
}

#[derive(Debug)]
struct SystemNetworkResolver;

#[async_trait]
impl NetworkResolver for SystemNetworkResolver {
    async fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        tokio::net::lookup_host((host, port)).await.map(Iterator::collect)
    }
}

/// Policy owner for native hostname resolution and TCP connections.
#[derive(Clone)]
pub struct PolicyNetwork {
    engagement: Arc<Engagement>,
    capability: Capability,
    effect: EffectClass,
    resolver: Arc<dyn NetworkResolver>,
}

impl fmt::Debug for PolicyNetwork {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PolicyNetwork")
            .field("engagement_id", &self.engagement.id)
            .field("capability", &self.capability)
            .field("effect", &self.effect)
            .field("resolver", &self.resolver)
            .finish()
    }
}

impl PolicyNetwork {
    /// Bind native network work to one engagement decision class.
    #[must_use]
    pub fn new(engagement: Arc<Engagement>, capability: Capability, effect: EffectClass) -> Self {
        Self { engagement, capability, effect, resolver: Arc::new(SystemNetworkResolver) }
    }

    /// Authorize a hostname or address before using it as a native network target.
    pub fn authorize(&self, target: &str) -> Result<()> {
        let target = normalize_host(target);
        self.engagement
            .authorize(PolicyTarget::network(target), self.capability, self.effect)
            .require()?;
        Ok(())
    }

    /// Resolve a hostname within one wall-clock budget.
    ///
    /// The hostname is authorized before the resolver is called. All returned
    /// addresses are authorized as a set before any caller can connect to one.
    pub async fn resolve(
        &self,
        host: &str,
        port: u16,
        budget: Duration,
    ) -> Result<Vec<SocketAddr>> {
        timeout(budget, self.resolve_unbounded(host, port))
            .await
            .map_err(|_| timed_out("DNS resolution", host, port))?
    }

    /// Resolve and connect to an authorized address within one wall-clock budget.
    ///
    /// Connections use concrete [`SocketAddr`] values, so the operating system
    /// cannot perform a second unchecked hostname lookup between authorization
    /// and `connect`.
    pub async fn connect(&self, host: &str, port: u16, budget: Duration) -> Result<TcpStream> {
        timeout(budget, async {
            let addresses = self.resolve_unbounded(host, port).await?;
            let mut last_error = None;
            for address in addresses {
                match TcpStream::connect(address).await {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last_error = Some(error),
                }
            }
            Err(ScorchError::Io(last_error.unwrap_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("DNS returned no addresses for {host}:{port}"),
                )
            })))
        })
        .await
        .map_err(|_| timed_out("TCP connection", host, port))?
    }

    async fn resolve_unbounded(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        let host = normalize_host(host);
        self.authorize(host)?;
        let mut addresses = self.resolver.resolve(host, port).await?;
        addresses.sort_unstable();
        addresses.dedup();
        if addresses.is_empty() {
            return Err(ScorchError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("DNS returned no addresses for {host}:{port}"),
            )));
        }
        for address in &addresses {
            self.authorize(&address.ip().to_string())?;
        }
        Ok(addresses)
    }
}

impl reqwest::dns::Resolve for PolicyNetwork {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let hostname = name.as_str().to_string();
        let policy = self.clone();
        Box::pin(async move {
            let addresses = policy
                .resolve_unbounded(&hostname, 0)
                .await
                .map_err(|error| -> Box<dyn std::error::Error + Send + Sync> { Box::new(error) })?;
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn normalize_host(host: &str) -> &str {
    host.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.')
}

fn timed_out(operation: &str, host: &str, port: u16) -> ScorchError {
    ScorchError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("{operation} for {host}:{port} timed out"),
    ))
}

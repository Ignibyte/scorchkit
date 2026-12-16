//! Authenticated Streamable HTTP MCP transport.
//!
//! The first remote profile is intentionally narrow: a same-host reverse proxy
//! terminates TLS and forwards to a loopback-only listener. Bearer credentials
//! select isolated principal/session services before rmcp receives a request.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use rmcp::model::{ClientJsonRpcMessage, GetMeta, ProtocolVersion};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{
    SessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, Semaphore};
use tokio_util::sync::CancellationToken;
use url::Url;
use zeroize::Zeroizing;

use crate::config::AppConfig;
use crate::engine::error::{Result, ScorchError};
use crate::mcp::server::ScorchKitServer;

const MCP_PATH: &str = "/mcp";
const FORWARDED_PROTOCOL_HEADER: &str = "x-forwarded-proto";
const SESSION_HEADER: &str = "mcp-session-id";
const MIN_BEARER_TOKEN_BYTES: usize = 32;
const MAX_BEARER_TOKEN_BYTES: usize = 4_096;
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

type HttpMcpService = StreamableHttpService<ScorchKitServer, LocalSessionManager>;

#[derive(Clone)]
struct PreparedBinding {
    subject: String,
    engagement_id: uuid::Uuid,
    token_digest: [u8; 32],
}

/// Validated, credential-resolved remote host configuration.
pub(crate) struct PreparedRemoteMcp {
    bind: SocketAddr,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
    max_body_bytes: usize,
    max_concurrent_requests: usize,
    max_sessions_per_principal: usize,
    bindings: Vec<PreparedBinding>,
}

impl std::fmt::Debug for PreparedRemoteMcp {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedRemoteMcp")
            .field("bind", &self.bind)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("allowed_origins", &self.allowed_origins)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_concurrent_requests", &self.max_concurrent_requests)
            .field("max_sessions_per_principal", &self.max_sessions_per_principal)
            .field("binding_count", &self.bindings.len())
            .finish_non_exhaustive()
    }
}

impl PreparedRemoteMcp {
    /// Validate remote configuration, engagement eligibility, and runtime credentials.
    pub(crate) fn from_app_config(config: &AppConfig) -> Result<Self> {
        Self::from_app_config_with(config, |name| std::env::var(name).ok())
    }

    fn from_app_config_with(
        config: &AppConfig,
        mut resolve_environment: impl FnMut(&str) -> Option<String>,
    ) -> Result<Self> {
        let remote = config.mcp.remote.as_ref().ok_or_else(|| {
            ScorchError::Config(
                "remote MCP requires an explicit [mcp.remote] configuration".to_string(),
            )
        })?;
        remote.validate().map_err(ScorchError::Config)?;
        let engagement = config.engagement.as_ref().ok_or_else(|| {
            ScorchError::Config(
                "remote MCP requires an explicit engagement authorization".to_string(),
            )
        })?;
        if !engagement.enabled {
            return Err(ScorchError::Config(
                "remote MCP configured engagement is disabled".to_string(),
            ));
        }
        if engagement.is_expired() {
            return Err(ScorchError::Config(
                "remote MCP configured engagement is expired".to_string(),
            ));
        }

        let mut bindings = Vec::with_capacity(remote.bindings.len());
        for binding in &remote.bindings {
            if binding.engagement_id != engagement.id {
                return Err(ScorchError::Config(format!(
                    "remote MCP principal '{}' is not bound to the configured engagement",
                    binding.subject
                )));
            }
            let token =
                Zeroizing::new(resolve_environment(&binding.token_env).ok_or_else(|| {
                    ScorchError::Config(format!(
                        "remote MCP token environment '{}' is unavailable",
                        binding.token_env
                    ))
                })?);
            validate_token(&token).map_err(|message| {
                ScorchError::Config(format!(
                    "remote MCP token environment '{}' {message}",
                    binding.token_env
                ))
            })?;
            let token_digest = token_digest(&token);
            if bindings
                .iter()
                .any(|existing: &PreparedBinding| existing.token_digest == token_digest)
            {
                return Err(ScorchError::Config(
                    "remote MCP principal bindings contain duplicate credentials".to_string(),
                ));
            }
            bindings.push(PreparedBinding {
                subject: binding.subject.clone(),
                engagement_id: binding.engagement_id,
                token_digest,
            });
        }

        let bind = remote.bind.ok_or_else(|| {
            ScorchError::Config("remote MCP requires an explicit backend bind address".to_string())
        })?;
        Ok(Self {
            bind,
            allowed_hosts: remote.allowed_hosts.clone(),
            allowed_origins: remote.allowed_origins.clone(),
            max_body_bytes: remote.max_body_bytes,
            max_concurrent_requests: remote.max_concurrent_requests,
            max_sessions_per_principal: remote.max_sessions_per_principal,
            bindings,
        })
    }

    pub(crate) const fn bind(&self) -> SocketAddr {
        self.bind
    }
}

fn validate_token(token: &str) -> std::result::Result<(), &'static str> {
    if !(MIN_BEARER_TOKEN_BYTES..=MAX_BEARER_TOKEN_BYTES).contains(&token.len()) {
        return Err("must contain 32-4096 bytes");
    }
    if !token.is_ascii()
        || token.bytes().any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        return Err("must contain only non-whitespace printable ASCII");
    }
    Ok(())
}

fn token_digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

struct RemoteEndpoint {
    subject: String,
    engagement_id: uuid::Uuid,
    token_digest: [u8; 32],
    manager: Arc<LocalSessionManager>,
    service: HttpMcpService,
    initialize_lock: Mutex<()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyReadFailure {
    Limit,
    Timeout,
}

/// Cloneable authenticated remote request host.
#[derive(Clone)]
pub(crate) struct RemoteMcpHost {
    inner: Arc<RemoteMcpHostInner>,
}

struct RemoteMcpHostInner {
    endpoints: Vec<RemoteEndpoint>,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
    max_body_bytes: usize,
    max_sessions_per_principal: usize,
    concurrency: Arc<Semaphore>,
    shutdown: CancellationToken,
    engagement: Arc<crate::engine::policy::Engagement>,
}

impl RemoteMcpHost {
    pub(crate) fn new(prepared: PreparedRemoteMcp, server: &ScorchKitServer) -> Result<Self> {
        let engagement = Arc::new(server.config.engagement.clone().ok_or_else(|| {
            ScorchError::Config(
                "remote MCP requires an explicit engagement authorization".to_string(),
            )
        })?);
        if !engagement.enabled || engagement.is_expired() {
            return Err(ScorchError::Config(
                "remote MCP composed engagement is disabled or expired".to_string(),
            ));
        }
        if prepared.bindings.iter().any(|binding| binding.engagement_id != engagement.id) {
            return Err(ScorchError::Config(
                "remote MCP runtime bindings do not match the composed engagement".to_string(),
            ));
        }
        let shutdown = CancellationToken::new();
        let endpoints = prepared
            .bindings
            .into_iter()
            .map(|binding| {
                let manager = Arc::new(LocalSessionManager::default());
                let service_server = server.clone().with_remote_principal(binding.subject.clone());
                let transport_config = StreamableHttpServerConfig::default()
                    .with_legacy_session_mode(true)
                    .with_max_request_body_bytes(prepared.max_body_bytes)
                    .with_allowed_hosts(prepared.allowed_hosts.clone())
                    .with_allowed_origins(prepared.allowed_origins.clone())
                    .with_cancellation_token(shutdown.child_token());
                let service = StreamableHttpService::new(
                    move || Ok(service_server.clone()),
                    Arc::clone(&manager),
                    transport_config,
                );
                RemoteEndpoint {
                    subject: binding.subject,
                    engagement_id: binding.engagement_id,
                    token_digest: binding.token_digest,
                    manager,
                    service,
                    initialize_lock: Mutex::new(()),
                }
            })
            .collect();
        Ok(Self {
            inner: Arc::new(RemoteMcpHostInner {
                endpoints,
                allowed_hosts: prepared.allowed_hosts,
                allowed_origins: prepared.allowed_origins,
                max_body_bytes: prepared.max_body_bytes,
                max_sessions_per_principal: prepared.max_sessions_per_principal,
                concurrency: Arc::new(Semaphore::new(prepared.max_concurrent_requests)),
                shutdown,
                engagement,
            }),
        })
    }

    pub(crate) fn router(self) -> Router {
        Router::new().fallback(remote_request).with_state(self)
    }

    fn shutdown(&self) {
        self.inner.shutdown.cancel();
    }

    async fn handle(&self, mut request: Request) -> Response {
        if request.uri().path() != MCP_PATH || request.uri().query().is_some() {
            return rejection(StatusCode::NOT_FOUND, "mcp_path_rejected");
        }
        if !one_exact_header(request.headers(), FORWARDED_PROTOCOL_HEADER, "https") {
            return rejection(StatusCode::BAD_REQUEST, "mcp_tls_assertion_rejected");
        }
        if !allowed_host(request.headers(), &self.inner.allowed_hosts) {
            return rejection(StatusCode::FORBIDDEN, "mcp_host_rejected");
        }
        if !allowed_origin(request.headers(), &self.inner.allowed_origins) {
            return rejection(StatusCode::FORBIDDEN, "mcp_origin_rejected");
        }
        let Some(endpoint) = self.authenticate(request.headers()) else {
            return authentication_rejection();
        };
        request.headers_mut().remove(header::AUTHORIZATION);
        if !self.inner.engagement.enabled
            || endpoint.engagement_id != self.inner.engagement.id
            || self.inner.engagement.is_expired()
        {
            return rejection(StatusCode::FORBIDDEN, "mcp_engagement_binding_rejected");
        }
        let Ok(_request_permit) = Arc::clone(&self.inner.concurrency).try_acquire_owned() else {
            return rejection(StatusCode::SERVICE_UNAVAILABLE, "mcp_concurrency_exhausted");
        };
        if content_length_exceeds(request.headers(), self.inner.max_body_bytes) {
            return rejection(StatusCode::PAYLOAD_TOO_LARGE, "mcp_body_limit_exceeded");
        }

        let (parts, body) = request.into_parts();
        let bytes =
            match read_bounded_body(body, self.inner.max_body_bytes, BODY_READ_TIMEOUT).await {
                Ok(bytes) => bytes,
                Err(BodyReadFailure::Limit) => {
                    return rejection(StatusCode::PAYLOAD_TOO_LARGE, "mcp_body_limit_exceeded");
                }
                Err(BodyReadFailure::Timeout) => {
                    return rejection(StatusCode::REQUEST_TIMEOUT, "mcp_body_timeout");
                }
            };
        if !session_protocol_allowed(&parts.headers, &parts.method, &bytes) {
            return rejection(StatusCode::BAD_REQUEST, "mcp_session_protocol_rejected");
        }
        let request = Request::from_parts(parts, Body::from(bytes));
        tracing::info!(
            event = "mcp.remote.authenticated",
            subject = endpoint.subject,
            engagement_id = %endpoint.engagement_id,
            "authenticated remote MCP request"
        );

        if request.method() == Method::POST && request.headers().get(SESSION_HEADER).is_none() {
            let _initialize_guard = endpoint.initialize_lock.lock().await;
            if endpoint.manager.sessions.read().await.len() >= self.inner.max_sessions_per_principal
            {
                return rejection(StatusCode::TOO_MANY_REQUESTS, "mcp_session_limit_exceeded");
            }
            let sessions_before =
                endpoint.manager.sessions.read().await.keys().cloned().collect::<Vec<_>>();
            let response = endpoint.service.handle(request).await;
            if response.headers().get(SESSION_HEADER).is_none() {
                let leaked_sessions = endpoint
                    .manager
                    .sessions
                    .read()
                    .await
                    .keys()
                    .filter(|id| !sessions_before.contains(id))
                    .cloned()
                    .collect::<Vec<_>>();
                for session_id in leaked_sessions {
                    if endpoint.manager.close_session(&session_id).await.is_err() {
                        tracing::warn!(
                            event = "mcp.remote.failed_initialization_cleanup",
                            "failed to close rejected remote MCP session"
                        );
                    }
                }
            }
            response.map(Body::new)
        } else {
            endpoint.service.handle(request).await.map(Body::new)
        }
    }

    fn authenticate(&self, headers: &HeaderMap) -> Option<&RemoteEndpoint> {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let authorization = values.next()?.to_str().ok()?;
        if values.next().is_some() {
            return None;
        }
        let token = authorization.strip_prefix("Bearer ")?;
        if validate_token(token).is_err() {
            return None;
        }
        let candidate = token_digest(token);
        let mut matched = None;
        for (index, endpoint) in self.inner.endpoints.iter().enumerate() {
            if bool::from(candidate.ct_eq(&endpoint.token_digest)) {
                matched = Some(index);
            }
        }
        matched.map(|index| &self.inner.endpoints[index])
    }
}

async fn remote_request(State(host): State<RemoteMcpHost>, request: Request) -> Response {
    host.handle(request).await
}

// The SDK can select stateless dispatch from either the HTTP header or JSON-RPC
// request metadata. All remote work here requires the principal's session manager.
fn session_protocol_allowed(headers: &HeaderMap, method: &Method, body: &[u8]) -> bool {
    let mut versions = headers.get_all("mcp-protocol-version").iter();
    if let Some(version) = versions.next() {
        if versions.next().is_some()
            || !ProtocolVersion::known_up_to(&ProtocolVersion::V_2025_11_25)
                .iter()
                .any(|supported| supported.as_str().as_bytes() == version.as_bytes())
        {
            return false;
        }
    }
    if method != Method::POST {
        return true;
    }
    match serde_json::from_slice::<ClientJsonRpcMessage>(body) {
        Ok(ClientJsonRpcMessage::Request(message)) => {
            message.request.get_meta().protocol_version().is_none()
        }
        Ok(_) => true,
        Err(_) => false,
    }
}

fn one_exact_header(headers: &HeaderMap, name: &str, expected: &str) -> bool {
    let mut values = headers.get_all(name).iter();
    let matches =
        values.next().and_then(|value| value.to_str().ok()).is_some_and(|value| value == expected);
    matches && values.next().is_none()
}

fn allowed_host(headers: &HeaderMap, allowed: &[String]) -> bool {
    let mut values = headers.get_all(header::HOST).iter();
    let matches = values
        .next()
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| allowed.iter().any(|item| item.eq_ignore_ascii_case(value)));
    matches && values.next().is_none()
}

fn allowed_origin(headers: &HeaderMap, allowed: &[String]) -> bool {
    let mut values = headers.get_all(header::ORIGIN).iter();
    let Some(value) = values.next() else {
        return true;
    };
    let Some(origin) = value.to_str().ok().and_then(|value| Url::parse(value).ok()) else {
        return false;
    };
    values.next().is_none()
        && allowed.iter().filter_map(|item| Url::parse(item).ok()).any(|item| item == origin)
}

fn content_length_exceeds(headers: &HeaderMap, maximum: usize) -> bool {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(value) = values.next() else {
        return false;
    };
    let valid = value
        .to_str()
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|length| length <= maximum);
    !valid || values.next().is_some()
}

async fn read_bounded_body(
    body: Body,
    maximum: usize,
    deadline: Duration,
) -> std::result::Result<Bytes, BodyReadFailure> {
    match tokio::time::timeout(deadline, to_bytes(body, maximum)).await {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(_)) => Err(BodyReadFailure::Limit),
        Err(_) => Err(BodyReadFailure::Timeout),
    }
}

fn authentication_rejection() -> Response {
    tracing::warn!(event = "mcp.remote.authentication_rejected");
    (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Bearer")], "Unauthorized")
        .into_response()
}

fn rejection(status: StatusCode, event: &'static str) -> Response {
    tracing::warn!(event = event, "remote MCP request rejected");
    (status, status.canonical_reason().unwrap_or("Request rejected")).into_response()
}

/// Start the authenticated remote listener after all validation and composition succeeds.
pub(crate) async fn listen(prepared: PreparedRemoteMcp, server: &ScorchKitServer) -> Result<()> {
    let bind = prepared.bind();
    let host = RemoteMcpHost::new(prepared, server)?;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|error| ScorchError::Config(format!("remote MCP listener failed: {error}")))?;
    tracing::info!(address = %listener.local_addr().unwrap_or(bind), "remote MCP listener ready");
    let shutdown_host = host.clone();
    let shutdown_after_serve = host.clone();
    let result = axum::serve(listener, host.router())
        .with_graceful_shutdown(async move {
            if tokio::signal::ctrl_c().await.is_err() {
                tracing::warn!("remote MCP shutdown signal handler failed");
            }
            shutdown_host.shutdown();
        })
        .await;
    shutdown_after_serve.shutdown();
    result.map_err(|error| ScorchError::Config(format!("remote MCP server failed: {error}")))
}

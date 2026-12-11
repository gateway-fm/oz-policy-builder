//! Streamable-HTTP transport: the same `PolicyBuilderServer` stdio serves, behind the guard a
//! hosted, self-hostable endpoint needs (architecture §4.6, §4.11).
//!
//! Every request passes bearer authentication, then a global request quota, then a request-body
//! bound, in that order: an unauthenticated request spends no quota and its body is never read.

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::{http_session_factory, require_allowlisted_sources, RpcEndpointPolicy};

/// Requests admitted per fixed window, across every client. Per-client limits belong to the
/// reverse proxy in front of the server, which is the only component that knows the client.
pub(crate) struct RequestQuota {
    limit: u32,
    window: Duration,
    /// Start of the current window and the requests admitted in it.
    state: Mutex<(Instant, u32)>,
}

impl RequestQuota {
    pub(crate) fn per_minute(limit: u32) -> Self {
        Self::starting_at(limit, Instant::now())
    }

    fn starting_at(limit: u32, start: Instant) -> Self {
        Self {
            limit,
            window: Duration::from_secs(60),
            state: Mutex::new((start, 0)),
        }
    }

    pub(crate) fn admit(&self) -> bool {
        self.admit_at(Instant::now())
    }

    /// A fixed window: at most `limit` in one window, so at most twice that across a window
    /// boundary. A poisoned lock refuses rather than admits.
    fn admit_at(&self, now: Instant) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if now.saturating_duration_since(state.0) >= self.window {
            *state = (now, 0);
        }
        if state.1 >= self.limit {
            return false;
        }
        state.1 += 1;
        true
    }
}

/// What the guard checks, shared by every request the router serves.
#[derive(Clone)]
pub(crate) struct HttpSecurity {
    bearer: Arc<str>,
    quota: Arc<RequestQuota>,
    max_body_bytes: usize,
    body_readers: Arc<tokio::sync::Semaphore>,
    body_timeout: Duration,
}

impl HttpSecurity {
    pub(crate) fn new(bearer: &str, quota: RequestQuota, max_body_bytes: usize) -> Self {
        Self {
            bearer: Arc::from(bearer),
            quota: Arc::new(quota),
            max_body_bytes,
            body_readers: Arc::new(tokio::sync::Semaphore::new(8)),
            body_timeout: Duration::from_secs(30),
        }
    }
}

async fn enforce_http_security(
    State(security): State<HttpSecurity>,
    request: Request,
    next: Next,
) -> Response {
    let expected = format!("Bearer {}", security.bearer);
    let authorized = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|provided| constant_time_eq(provided.as_bytes(), expected.as_bytes()));
    if !authorized {
        return (StatusCode::UNAUTHORIZED, "missing or invalid bearer token").into_response();
    }
    if !security.quota.admit() {
        return (StatusCode::TOO_MANY_REQUESTS, "request quota exceeded").into_response();
    }
    // The bound is applied here, behind authentication, the quota, a reader slot and a deadline;
    // axum's `DefaultBodyLimit` configures only axum's own extractors. rmcp buffers the whole
    // body again and bounds that read itself, with the same limit (`serve` passes it on), so
    // buffering it here first is bounded by the same limit.
    let Ok(reader) = security.body_readers.try_acquire() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "request body capacity exceeded",
        )
            .into_response();
    };
    let (parts, body) = request.into_parts();
    let limited = http_body_util::Limited::new(body, security.max_body_bytes);
    let bytes: Bytes = match tokio::time::timeout(
        security.body_timeout,
        http_body_util::BodyExt::collect(limited),
    )
    .await
    {
        Err(_) => return (StatusCode::REQUEST_TIMEOUT, "request body timed out").into_response(),
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(error)) if error.is::<http_body_util::LengthLimitError>() => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeds the limit",
            )
                .into_response();
        }
        Ok(Err(_)) => return (StatusCode::BAD_REQUEST, "unreadable request body").into_response(),
    };
    drop(reader);
    next.run(Request::from_parts(parts, Body::from(bytes)))
        .await
}

/// Where the MCP service is mounted. Versioned so a breaking transport change can be served
/// beside the old one.
pub(crate) const MCP_PATH: &str = "/v1/mcp";

/// Put every route of `routes` behind the guard. `serve` and the tests both build the MCP route
/// with `nest_service(MCP_PATH, …)` and pass it here, so the tests exercise the served layering.
pub(crate) fn guard(routes: axum::Router, security: HttpSecurity) -> axum::Router {
    routes.layer(middleware::from_fn_with_state(
        security,
        enforce_http_security,
    ))
}

/// A positive integer setting, or `default` when unset. Zero and garbage stop startup rather
/// than silently disabling the bound.
pub(crate) fn parse_positive(name: &str, value: Option<&str>, default: u32) -> anyhow::Result<u32> {
    let Some(value) = value else {
        return Ok(default);
    };
    let parsed = value
        .parse::<u32>()
        .map_err(|error| anyhow::anyhow!("invalid {name}: {error}"))?;
    if parsed == 0 {
        anyhow::bail!("{name} must be positive");
    }
    Ok(parsed)
}

/// One environment variable: `None` when unset, an error when set but not Unicode, so a
/// mangled value stops startup rather than silently falling back to a default.
fn env_var(name: &str) -> anyhow::Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(anyhow::Error::new(error)),
    }
}

/// The limits a hosted server enforces, as `serve` uses them.
pub(crate) struct HostedLimits {
    pub(crate) requests_per_minute: u32,
    pub(crate) max_body_bytes: usize,
    pub(crate) tool_limits: crate::tool_limits::ToolLimitConfig,
    /// The operator's build configuration plus one set of build slots. rmcp builds a handler
    /// per session and each holds a clone; clones share the slots, so the limit holds across
    /// sessions rather than per session.
    pub(crate) build_config: ozpb_toolkit::BuildConfig,
}

/// Read and check the hosted limits. `get` is the environment, so tests need no process-wide
/// mutation; `available_cpus` is the machine's parallelism.
pub(crate) fn hosted_limits<F>(
    get: F,
    build_config: ozpb_toolkit::BuildConfig,
    available_cpus: usize,
) -> anyhow::Result<HostedLimits>
where
    F: Fn(&str) -> anyhow::Result<Option<String>>,
{
    let positive = |name: &str, default: u32| -> anyhow::Result<u32> {
        parse_positive(name, get(name)?.as_deref(), default)
    };
    let requests_per_minute = positive("OZPB_HTTP_REQUESTS_PER_MINUTE", 60)?;
    let tool_limits = crate::tool_limits::ToolLimitConfig::parse(
        positive("OZPB_HTTP_TOOL_REQUESTS_PER_MINUTE", 60)?,
        // Empty means no overrides: the compose file passes the variable through unset as "".
        get("OZPB_HTTP_TOOL_LIMITS_JSON")?
            .as_deref()
            .filter(|json| !json.trim().is_empty()),
    )?;
    // Builds are CPU- and memory-heavy. The build slots and Cargo's worker count form one
    // resource budget; validating their product prevents four simultaneous builds from each
    // starting an almost-machine-wide compile. Operators can trade build concurrency for
    // per-build parallelism explicitly. With the one shared build cache, cargo's lock
    // serializes compiles anyway, so more than one slot queues builds rather than overlapping
    // them.
    let max_concurrency = positive("OZPB_HTTP_MAX_CONCURRENCY", 1)?;
    let build_workers = usize::try_from(build_config.jobs).unwrap_or(usize::MAX);
    let requested_workers = usize::try_from(max_concurrency)
        .unwrap_or(usize::MAX)
        .checked_mul(build_workers)
        .ok_or_else(|| anyhow::anyhow!("HTTP/build concurrency budget overflows"))?;
    if requested_workers > available_cpus {
        anyhow::bail!(
            "OZPB_HTTP_MAX_CONCURRENCY ({max_concurrency}) × OZPB_BUILD_JOBS ({build_workers}) \
             exceeds available parallelism ({available_cpus})"
        );
    }
    let max_body_bytes = positive("OZPB_HTTP_MAX_BODY_BYTES", 1_048_576)? as usize;
    if max_body_bytes > 24 * 1024 * 1024 {
        anyhow::bail!("OZPB_HTTP_MAX_BODY_BYTES must not exceed 25165824");
    }
    Ok(HostedLimits {
        requests_per_minute,
        max_body_bytes,
        tool_limits,
        build_config: ozpb_toolkit::BuildConfig {
            slots: Some(ozpb_toolkit::BuildSlots::new(max_concurrency)?),
            shared_server: true,
            ..build_config
        },
    })
}

/// The operator's acceptance that a hosted server compiles in its own trust domain.
pub(crate) const UNISOLATED_BUILDS: &str = "OZPB_HTTP_UNISOLATED_BUILDS";

/// A hosted server compiles every client's spec. Without a disposable-worker launcher it would
/// do so beside the API, with its credentials, network and other clients' work, which the
/// Compose package does for one operator with trusted clients and says so. Anything else
/// configured that way is a missing launcher, so it starts only with the operator's explicit
/// `OZPB_HTTP_UNISOLATED_BUILDS=accept`; any other value of it is refused, as a typo would be.
pub(crate) fn require_build_isolation<F>(
    get: F,
    build_config: &ozpb_toolkit::BuildConfig,
) -> anyhow::Result<()>
where
    F: Fn(&str) -> anyhow::Result<Option<String>>,
{
    match (
        get(UNISOLATED_BUILDS)?.as_deref(),
        &build_config.worker_launcher,
    ) {
        (Some("accept"), _) | (None, Some(_)) => Ok(()),
        (Some(_), _) => anyhow::bail!("{UNISOLATED_BUILDS} must be unset or exactly `accept`"),
        (None, None) => anyhow::bail!(
            "an HTTP server compiles its clients' specs, and without OZPB_BUILD_WORKER_LAUNCHER \
             it would compile them in its own trust domain. Configure the disposable-worker \
             launcher (docs/ISOLATED-BUILDS.md), or set {UNISOLATED_BUILDS}=accept for one \
             operator with trusted clients, as the Compose package does (docs/SELF-HOSTING.md)"
        ),
    }
}

/// What a session's keep-alive allows beyond one build: the rest of the call around it (the
/// worker launcher's startup and cleanup grace, toolchain probes, RPC reads).
const SESSION_IDLE_MARGIN: Duration = Duration::from_secs(300);

/// The session store a hosted server uses. rmcp closes a session that exchanges no message for
/// its keep-alive (five minutes by default), and closing it cancels the request's build. A tool
/// call that builds sends nothing until it answers, for up to `build_timeout`, so the keep-alive
/// is that timeout plus [`SESSION_IDLE_MARGIN`]: a session stays open through a build of the
/// operator's timeout and still ends once its client has gone.
fn session_manager(
    build_timeout: Duration,
) -> rmcp::transport::streamable_http_server::session::local::LocalSessionManager {
    let mut sessions =
        rmcp::transport::streamable_http_server::session::local::LocalSessionManager::default();
    sessions.session_config.keep_alive = Some(build_timeout.saturating_add(SESSION_IDLE_MARGIN));
    sessions
}

/// Serve the MCP handler over streamable HTTP. Refuses to start without a bearer token, an RPC
/// allowlist, and limits that fit the machine.
pub(crate) async fn serve(
    addr: &str,
    registry_trust: Option<ozpb_toolkit::RegistryTrust>,
    rpc_sources: Arc<std::collections::BTreeMap<String, ozpb_toolkit::RpcSource>>,
    build_config: ozpb_toolkit::BuildConfig,
) -> anyhow::Result<()> {
    use rmcp::transport::streamable_http_server::StreamableHttpService;

    let allowed_hosts = env_var("OZPB_HTTP_ALLOWED_HOSTS")?;
    let (socket, hosts) = listen_policy(addr, allowed_hosts.as_deref())?;
    let bearer = std::env::var("OZPB_HTTP_BEARER_TOKEN")
        .map_err(|_| anyhow::anyhow!("OZPB_HTTP_BEARER_TOKEN is required for HTTP mode"))?;
    if bearer.len() < 32 {
        anyhow::bail!("OZPB_HTTP_BEARER_TOKEN must contain at least 32 bytes");
    }
    let rpc_allowlist = std::env::var("OZPB_RPC_ALLOWLIST")
        .map_err(|_| anyhow::anyhow!("OZPB_RPC_ALLOWLIST is required for HTTP mode"))?;
    let rpc_policy = RpcEndpointPolicy::from_csv(&rpc_allowlist)?;
    require_allowlisted_sources(&rpc_policy, &rpc_sources)?;
    let available_cpus = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);
    let limits = hosted_limits(env_var, build_config, available_cpus)?;
    require_build_isolation(env_var, &limits.build_config)?;
    let max_body_bytes = limits.max_body_bytes;
    let security = HttpSecurity::new(
        &bearer,
        RequestQuota::per_minute(limits.requests_per_minute),
        max_body_bytes,
    );
    let build_config = limits.build_config;
    let sessions = session_manager(build_config.timeout);

    let ct = tokio_util::sync::CancellationToken::new();
    let service = StreamableHttpService::new(
        http_session_factory(
            registry_trust,
            rpc_policy,
            rpc_sources,
            build_config,
            limits.tool_limits,
        )?,
        sessions.into(),
        rmcp::transport::streamable_http_server::StreamableHttpServerConfig::default()
            .with_allowed_hosts(hosts)
            // Native MCP clients send no Origin; any browser origin is refused (403), as the
            // proxy does, also where an ingress stands in for it.
            .with_allowed_origins([REFUSE_EVERY_ORIGIN])
            // rmcp refuses a body over its own bound, 4 MiB unless set, so it must be the
            // operator's: otherwise a body the guard admitted is refused after it was read.
            .with_max_request_body_bytes(max_body_bytes),
    );
    let router = guard(
        axum::Router::new().nest_service(MCP_PATH, service),
        security,
    );
    let listener = tokio::net::TcpListener::bind(socket).await?;
    // The bound address, not the requested one, so port 0 reports the port it was given.
    eprintln!(
        "ozpb MCP streamable-HTTP endpoint on http://{}{MCP_PATH}",
        listener.local_addr()?
    );
    let ct2 = ct.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        ct2.cancel();
    });
    accept_connections(listener, router, HEADER_READ_TIMEOUT, ct).await;
    Ok(())
}

/// How long a client has to send a complete request head: the request line and every header.
/// It runs from the moment the connection is ready for a request, at accept and again after each
/// response, so a connection that opens and sends nothing, or stops part way through its head,
/// holds its socket and task for this long and no longer. hyper's own default, which it applies
/// only when it has a timer.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Accept and serve HTTP/1.1 connections until `shutdown`, then stop accepting and let each open
/// connection finish its current request.
///
/// This is what `axum::serve` does, except that each connection gets hyper's timer, so the
/// request-head deadline is enforced: `axum::serve` sets no timer, and hyper drops a deadline it
/// has no timer to enforce. The bearer check, the quotas and the body bound apply to each request
/// as before, in the router.
async fn accept_connections(
    listener: tokio::net::TcpListener,
    router: axum::Router,
    header_read_timeout: Duration,
    shutdown: tokio_util::sync::CancellationToken,
) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    connections.spawn(serve_connection(
                        stream,
                        router.clone(),
                        header_read_timeout,
                        shutdown.clone(),
                    ));
                }
                Err(error) => accept_failed(error).await,
            },
            // Reap finished connections as they end, so the set holds only open ones.
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    drop(listener);
    while connections.join_next().await.is_some() {}
}

async fn serve_connection(
    stream: tokio::net::TcpStream,
    router: axum::Router,
    header_read_timeout: Duration,
    shutdown: tokio_util::sync::CancellationToken,
) {
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(header_read_timeout);
    let connection = builder.serve_connection(
        hyper_util::rt::TokioIo::new(stream),
        hyper_util::service::TowerToHyperService::new(router),
    );
    tokio::pin!(connection);
    tokio::select! {
        // A connection ends with an error when its client misbehaves, the deadline included;
        // that ends this connection only.
        _ = connection.as_mut() => return,
        () = shutdown.cancelled() => connection.as_mut().graceful_shutdown(),
    }
    let _ = connection.await;
}

/// An accept error about one connection is that connection's; anything else, such as running out
/// of file descriptors, pauses accepting for a second rather than spinning, as `axum::serve` does.
async fn accept_failed(error: std::io::Error) {
    use std::io::ErrorKind;
    if !matches!(
        error.kind(),
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset
    ) {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// An origin no browser sends: listing only it makes rmcp refuse every request that carries an
/// `Origin` header, while native clients, which send none, pass.
const REFUSE_EVERY_ORIGIN: &str = "https://browser-origins-are-refused.invalid";

/// The `Host` names every loopback listener answers: rmcp's own defaults.
pub(crate) const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

/// Parse the bind address and the `Host` names the endpoint answers. Public exposure goes
/// through a TLS-terminating proxy or ingress. By default the server binds only loopback
/// (the proxy beside it, as in the Compose package and its Kubernetes Pod) and answers only
/// loopback names. An ingress that reaches the server over the network names the public
/// hosts it forwards in `allowed_hosts` (`OZPB_HTTP_ALLOWED_HOSTS`, a comma-separated
/// `host[:port]` list): only then is a routable address accepted, and only those hosts and
/// loopback are answered. The bearer token, quota and body limit apply either way.
/// Extracted so the policy is unit-testable without starting a listener.
pub(crate) fn listen_policy(
    addr: &str,
    allowed_hosts: Option<&str>,
) -> anyhow::Result<(std::net::SocketAddr, Vec<String>)> {
    let socket: std::net::SocketAddr = addr
        .parse()
        .map_err(|error| anyhow::anyhow!("invalid HTTP listen address '{addr}': {error}"))?;
    let mut named = Vec::new();
    // An empty setting is no setting.
    for entry in allowed_hosts
        .filter(|list| !list.trim().is_empty())
        .map(|list| list.split(',').map(str::trim).collect::<Vec<_>>())
        .unwrap_or_default()
    {
        if !plain_authority(entry) {
            anyhow::bail!(
                "OZPB_HTTP_ALLOWED_HOSTS must be a comma-separated list of host[:port] names, \
                 without wildcards, schemes or paths"
            );
        }
        named.push(entry.to_string());
    }
    if socket.ip().is_loopback() {
        let mut hosts: Vec<String> = LOOPBACK_HOSTS.iter().map(|host| host.to_string()).collect();
        hosts.extend(named);
        return Ok((socket, hosts));
    }
    // A routable bind answers only the public names the ingress forwards, never loopback ones.
    let loopback_name = |entry: &String| {
        let host = entry
            .rsplit_once(':')
            .map_or(entry.as_str(), |(host, _)| host);
        LOOPBACK_HOSTS.contains(&host.to_ascii_lowercase().as_str())
    };
    if named.is_empty() || named.iter().all(loopback_name) {
        anyhow::bail!(
            "HTTP listener must bind to loopback unless OZPB_HTTP_ALLOWED_HOSTS names the public \
             hosts an authenticated, TLS-terminating ingress forwards"
        );
    }
    named.retain(|entry| !loopback_name(entry));
    Ok((socket, named))
}

/// `host` or `host:port`: letters, digits, dots and hyphens, and a port from 1 to 65535.
fn plain_authority(entry: &str) -> bool {
    let (host, port) = match entry.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (entry, None),
    };
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && port.is_none_or(|port| port.parse::<u16>().is_ok_and(|port| port > 0))
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut difference = left.len() ^ right.len();
    let max = left.len().max(right.len());
    for index in 0..max {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        difference |= usize::from(a ^ b);
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;

    /// A test-only bearer value, long enough for the startup check.
    const TOKEN: &str = "test-bearer-0123456789abcdef0123456789";

    /// The guard in front of a stand-in service that answers 200 with the length of the body it
    /// received.
    fn guarded(limit: u32, max_body_bytes: usize) -> axum::Router {
        guard(
            axum::Router::new().nest_service(
                MCP_PATH,
                axum::routing::any(|body: Bytes| async move { body.len().to_string() }),
            ),
            HttpSecurity::new(TOKEN, RequestQuota::per_minute(limit), max_body_bytes),
        )
    }

    /// The status, and the body length the stand-in reports.
    async fn post_reading(
        router: &axum::Router,
        bearer: Option<&str>,
        body: Vec<u8>,
    ) -> (StatusCode, String) {
        let mut request = Request::post(MCP_PATH);
        if let Some(token) = bearer {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let response = router
            .clone()
            .oneshot(request.body(Body::from(body)).expect("request"))
            .await
            .expect("infallible router");
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("response body");
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    async fn post(router: &axum::Router, bearer: Option<&str>, body: Vec<u8>) -> StatusCode {
        let mut request = Request::post(MCP_PATH);
        if let Some(token) = bearer {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        router
            .clone()
            .oneshot(request.body(Body::from(body)).expect("request"))
            .await
            .expect("infallible router")
            .status()
    }

    /// The request-head deadline, measured on a listener: a client that never sends its request
    /// head, or stops part way through it, keeps its connection until the deadline and is
    /// disconnected once it passes, and one that sends a complete request in time is answered.
    #[tokio::test]
    async fn a_connection_whose_request_head_never_arrives_is_closed_at_the_deadline() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let shutdown = tokio_util::sync::CancellationToken::new();
        let server = tokio::spawn(accept_connections(
            listener,
            guarded(10, 1024),
            Duration::from_secs(1),
            shutdown.clone(),
        ));

        let silent = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        let mut partial = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        partial
            .write_all(format!("POST {MCP_PATH} HTTP/1.1\r\nhost: localhost\r\n").as_bytes())
            .await
            .expect("write");
        let mut stalled = [("silent", silent), ("partial", partial)];
        for (name, stream) in &mut stalled {
            let mut byte = [0u8; 1];
            let early =
                tokio::time::timeout(Duration::from_millis(100), stream.read(&mut byte)).await;
            assert!(
                early.is_err(),
                "{name}: the connection stays open until the deadline"
            );
        }
        for (name, stream) in &mut stalled {
            let mut rest = Vec::new();
            let closed =
                tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
            assert!(
                closed.is_ok(),
                "{name}: the connection must be closed once the head deadline passes"
            );
        }

        let mut prompt = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        prompt
            .write_all(
                format!(
                    "POST {MCP_PATH} HTTP/1.1\r\nhost: localhost\r\n\
                     authorization: Bearer {TOKEN}\r\ncontent-length: 0\r\n\
                     connection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .expect("write");
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), prompt.read_to_end(&mut response))
            .await
            .expect("a complete head in time is answered")
            .expect("read");
        assert!(
            response.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&response)
        );

        shutdown.cancel();
        server.await.expect("the listener stops at shutdown");
    }

    #[tokio::test]
    async fn intake_timeout_and_capacity_are_released_for_subsequent_requests() {
        let mut security = HttpSecurity::new(TOKEN, RequestQuota::per_minute(10), 1024);
        security.body_timeout = Duration::from_millis(10);
        let readers = Arc::new(tokio::sync::Semaphore::new(1));
        security.body_readers = readers.clone();
        let router = guard(
            axum::Router::new().route(MCP_PATH, axum::routing::post(|| async { "ok" })),
            security,
        );
        let reservation = readers.acquire().await.expect("slot");
        assert_eq!(
            post(&router, Some(TOKEN), vec![]).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        drop(reservation);

        let (_writer, reader) = tokio::io::duplex(16);
        let body = Body::from_stream(tokio_util::io::ReaderStream::new(reader));
        let req = Request::post(MCP_PATH)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .body(body)
            .expect("request");
        let response = router
            .clone()
            .oneshot(req)
            .await
            .expect("infallible router");
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(post(&router, Some(TOKEN), vec![]).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn requests_over_the_quota_are_refused_with_429() {
        let router = guarded(2, 1024);
        assert_eq!(post(&router, Some(TOKEN), vec![]).await, StatusCode::OK);
        assert_eq!(post(&router, Some(TOKEN), vec![]).await, StatusCode::OK);
        assert_eq!(
            post(&router, Some(TOKEN), vec![]).await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test]
    async fn unauthenticated_requests_are_refused_without_spending_the_quota() {
        let router = guarded(1, 1024);
        assert_eq!(post(&router, None, vec![]).await, StatusCode::UNAUTHORIZED);
        assert_eq!(
            post(&router, Some("not-the-token"), vec![]).await,
            StatusCode::UNAUTHORIZED
        );
        // The one admitted request is still available after two refusals.
        assert_eq!(post(&router, Some(TOKEN), vec![]).await, StatusCode::OK);
        assert_eq!(
            post(&router, Some(TOKEN), vec![]).await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test]
    async fn a_body_over_the_bound_is_refused_and_one_within_it_arrives_whole() {
        let router = guarded(10, 16);
        assert_eq!(
            post_reading(&router, Some(TOKEN), vec![b'x'; 16]).await,
            (StatusCode::OK, "16".to_string()),
            "a body at the bound must reach the service intact"
        );
        assert_eq!(
            post(&router, Some(TOKEN), vec![b'x'; 17]).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        // The bound applies after authentication: an unauthenticated oversized body is a 401.
        assert_eq!(
            post(&router, None, vec![b'x'; 17]).await,
            StatusCode::UNAUTHORIZED
        );
    }

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> anyhow::Result<Option<String>> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        move |name| {
            Ok(pairs
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone()))
        }
    }

    fn one_job() -> ozpb_toolkit::BuildConfig {
        ozpb_toolkit::BuildConfig {
            jobs: 1,
            ..ozpb_toolkit::BuildConfig::default()
        }
    }

    #[test]
    fn hosted_limits_default_to_one_build_slot_and_the_documented_bounds() {
        let limits = hosted_limits(env(&[]), one_job(), 4).expect("defaults fit");
        assert_eq!(limits.requests_per_minute, 60);
        assert_eq!(limits.max_body_bytes, 1_048_576);
        // Its clients share it: a failed build's compiler output stays on the host, and each
        // build leaves the shared cache as it found it.
        assert!(limits.build_config.shared_server);
        let slots = limits
            .build_config
            .slots
            .expect("a hosted server bounds its builds");
        assert_eq!(slots.available(), 1);
    }

    /// Without a disposable-worker launcher a hosted server would compile every client's spec
    /// in its own trust domain, so it starts that way only when the operator says so.
    #[test]
    fn a_hosted_server_compiles_in_process_only_when_the_operator_accepts_it() {
        let launcher = ozpb_toolkit::BuildConfig {
            worker_launcher: Some("/usr/local/libexec/ozpb-worker-launcher".into()),
            ..one_job()
        };
        let refused = require_build_isolation(env(&[]), &one_job()).unwrap_err();
        assert!(
            refused.to_string().contains("OZPB_BUILD_WORKER_LAUNCHER")
                && refused.to_string().contains(UNISOLATED_BUILDS),
            "{refused}"
        );
        assert!(require_build_isolation(env(&[]), &launcher).is_ok());
        assert!(require_build_isolation(env(&[(UNISOLATED_BUILDS, "accept")]), &one_job()).is_ok());
        for value in ["", "1", "true", "ACCEPT"] {
            for config in [&one_job(), &launcher] {
                assert!(
                    require_build_isolation(env(&[(UNISOLATED_BUILDS, value)]), config).is_err(),
                    "{value:?}"
                );
            }
        }
    }

    #[test]
    fn an_empty_tool_override_means_none_and_a_bad_one_stops_startup() {
        // The compose file passes an unset override through as "".
        for empty in ["", "  "] {
            let limits = hosted_limits(
                env(&[
                    ("OZPB_HTTP_TOOL_LIMITS_JSON", empty),
                    ("OZPB_HTTP_TOOL_REQUESTS_PER_MINUTE", "9"),
                ]),
                one_job(),
                4,
            )
            .expect("an empty override is no override");
            assert_eq!(limits.tool_limits.default_per_minute, 9);
        }
        assert!(hosted_limits(
            env(&[("OZPB_HTTP_TOOL_LIMITS_JSON", "{\"generate_code\":0}")]),
            one_job(),
            4
        )
        .is_err());
    }

    #[test]
    fn the_build_slots_are_the_configured_concurrency() {
        let limits = hosted_limits(
            env(&[
                ("OZPB_HTTP_MAX_CONCURRENCY", "3"),
                ("OZPB_HTTP_REQUESTS_PER_MINUTE", "7"),
                ("OZPB_HTTP_MAX_BODY_BYTES", "2048"),
            ]),
            one_job(),
            4,
        )
        .expect("three one-job builds fit four CPUs");
        assert_eq!(limits.requests_per_minute, 7);
        assert_eq!(limits.max_body_bytes, 2048);
        assert_eq!(
            limits.build_config.slots.map(|slots| slots.available()),
            Some(3)
        );
    }

    #[test]
    fn hosted_limits_that_do_not_fit_the_machine_stop_startup() {
        let two_jobs = ozpb_toolkit::BuildConfig {
            jobs: 2,
            ..ozpb_toolkit::BuildConfig::default()
        };
        let error = hosted_limits(env(&[("OZPB_HTTP_MAX_CONCURRENCY", "3")]), two_jobs, 4)
            .err()
            .expect("3 builds × 2 jobs exceed 4 CPUs");
        assert!(
            error.to_string().contains("exceeds available parallelism"),
            "{error}"
        );
        let error = hosted_limits(
            env(&[("OZPB_HTTP_MAX_BODY_BYTES", "25165825")]),
            one_job(),
            4,
        )
        .err()
        .expect("a body bound over 24 MiB");
        assert!(error.to_string().contains("must not exceed"), "{error}");
        let error = hosted_limits(env(&[("OZPB_HTTP_MAX_CONCURRENCY", "0")]), one_job(), 4)
            .err()
            .expect("zero build slots");
        assert!(error.to_string().contains("must be positive"), "{error}");
    }

    /// rmcp closes a session that exchanges no message for its keep-alive, and a tool call that
    /// builds sends nothing until it answers; closing the session cancels the build. The
    /// keep-alive therefore outlasts the longest build the operator allows, by a fixed margin
    /// for the rest of the call.
    #[test]
    fn a_session_stays_open_through_a_build_of_the_configured_timeout() {
        for seconds in [600, 1, 3_600] {
            let build_timeout = Duration::from_secs(seconds);
            assert_eq!(
                session_manager(build_timeout).session_config.keep_alive,
                Some(build_timeout + Duration::from_secs(300)),
                "a build timeout of {seconds} s"
            );
        }
    }

    #[test]
    fn the_quota_admits_again_once_its_window_has_passed() {
        let start = Instant::now();
        let quota = RequestQuota::starting_at(2, start);
        assert!(quota.admit_at(start));
        assert!(quota.admit_at(start + Duration::from_secs(1)));
        assert!(!quota.admit_at(start + Duration::from_secs(59)));
        // A new window starts the count again, and is itself bounded.
        assert!(quota.admit_at(start + Duration::from_secs(60)));
        assert!(quota.admit_at(start + Duration::from_secs(61)));
        assert!(!quota.admit_at(start + Duration::from_secs(62)));
    }

    #[test]
    fn a_zero_or_malformed_limit_stops_startup() {
        assert_eq!(parse_positive("LIMIT", None, 60).unwrap(), 60);
        assert_eq!(parse_positive("LIMIT", Some("5"), 60).unwrap(), 5);
        for bad in ["0", "-1", "ten", ""] {
            let error = parse_positive("LIMIT", Some(bad), 60).expect_err(bad);
            assert!(error.to_string().contains("LIMIT"), "{bad}: {error}");
        }
    }

    #[test]
    fn loopback_bind_is_required_unless_the_ingress_hosts_are_named() {
        // Loopback binds (v4 and v6) are accepted, answering loopback names only.
        for addr in ["127.0.0.1:8080", "[::1]:8080"] {
            let (_, hosts) = listen_policy(addr, None).expect(addr);
            assert_eq!(hosts, LOOPBACK_HOSTS);
        }
        // Routable interfaces are refused without named hosts — no accidental public exposure.
        for addr in ["0.0.0.0:8080", "192.168.1.10:8080", "203.0.113.5:8080"] {
            let error = listen_policy(addr, None).expect_err(addr);
            assert!(
                error.to_string().contains("OZPB_HTTP_ALLOWED_HOSTS"),
                "{addr}: {error}"
            );
        }
        // Garbage is a parse error, not a bind.
        assert!(listen_policy("not-an-addr", None).is_err());
    }

    #[test]
    fn named_ingress_hosts_allow_a_routable_bind_and_only_those_hosts() {
        let (socket, hosts) = listen_policy(
            "0.0.0.0:8080",
            Some("policy-builder-mcp.dev.eu-north-3.gateway.fm, mcp.example.test:443"),
        )
        .expect("named hosts");
        assert_eq!(socket.port(), 8080);
        // On a routable bind only the named hosts: a caller that reaches the Pod directly
        // cannot name a loopback host to look like the proxy beside it.
        assert_eq!(
            hosts,
            [
                "policy-builder-mcp.dev.eu-north-3.gateway.fm",
                "mcp.example.test:443"
            ]
        );
        // A loopback bind may name them too, for a proxy that keeps the client's Host.
        let (_, hosts) =
            listen_policy("127.0.0.1:8080", Some("mcp.example.test")).expect("loopback");
        assert_eq!(hosts, ["localhost", "127.0.0.1", "::1", "mcp.example.test"]);
        // An empty setting is no setting; a routable bind then still needs real names.
        assert_eq!(
            listen_policy("127.0.0.1:8080", Some("")).expect("empty").1,
            LOOPBACK_HOSTS
        );
        for loopback_only in ["", "localhost", "127.0.0.1, ::1"] {
            let error =
                listen_policy("0.0.0.0:8080", Some(loopback_only)).expect_err(loopback_only);
            assert!(
                error.to_string().contains("OZPB_HTTP_ALLOWED_HOSTS"),
                "{loopback_only:?}: {error}"
            );
        }
        // Anything that is not a plain host[:port] list is refused: no wildcard, scheme, path,
        // empty entry or space, since rmcp would otherwise read an empty list as "any host".
        for bad in [
            "*",
            "*.example.test",
            "https://mcp.example.test",
            "mcp.example.test/v1/mcp",
            "mcp.example.test,,other.test",
            "mcp example.test",
            "mcp.example.test:99999",
            "mcp.example.test:",
        ] {
            let error = listen_policy("0.0.0.0:8080", Some(bad)).expect_err(bad);
            assert!(
                error.to_string().contains("OZPB_HTTP_ALLOWED_HOSTS"),
                "{bad:?}: {error}"
            );
        }
    }

    #[test]
    fn constant_time_eq_matches_only_equal_slices() {
        assert!(constant_time_eq(
            b"Bearer secret-token",
            b"Bearer secret-token"
        ));
        // Same length, differing content.
        assert!(!constant_time_eq(
            b"Bearer secret-token",
            b"Bearer wrong-token!"
        ));
        // Different length.
        assert!(!constant_time_eq(b"short", b"a-much-longer-value"));
        assert!(!constant_time_eq(b"", b"x"));
        assert!(constant_time_eq(b"", b""));
    }
}

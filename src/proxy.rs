//! HTTP/1.1 reverse proxy.
//!
//! GPU-backed calls wait for a scheduler slot. Cheap non-GPU reads, tokenization
//! endpoints, and owner Web-UI/SSE streams go through a dedicated non-GPU pool
//! (always after identity, guest-route, and browser origin/host checks) so they
//! cannot take a GPU slot or jump ahead of GPU scheduling. Response bytes are
//! forwarded as they arrive.
//!
//! Loopback clients also get `GET /gateway/status`, `GET`/`POST /gateway/mode`,
//! and `GET`/`POST /gateway/parallelism` to inspect or adjust the scheduler
//! while running.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::header::{
    AUTHORIZATION, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST, ORIGIN,
    RETRY_AFTER, TRANSFER_ENCODING,
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body::Frame;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use pin_project_lite::pin_project;
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{debug, info, warn};

use crate::config::Config;
use crate::http_util::{
    authority_name, cap_output_tokens_checked, content_length, guest_may_use, has_body,
    is_bypassed, is_generation_route, is_non_gpu_route, is_safe_origin_form, origin_name,
    peer_forwarded_for, set_content_length, strip_request_headers, strip_response_headers,
    CapError,
};
use crate::identity::Identity;
use crate::limits::ConnLimits;
use crate::net::{self, ConnWatch};
use crate::schedule::{AdmitError, Mode, Permit, Role, Scheduler};

const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(20);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_HEADER_BUF: usize = 128 * 1024;
const BYPASS_LIMIT: usize = 16;
const BYPASS_LOCAL_LIMIT: usize = 32;
/// How long a non-GPU read/metadata call may wait for the upstream's headers.
/// They answer at once; a stalled one must not hold a non-GPU permit for the
/// generation timeout.
const BYPASS_HEADERS_TIMEOUT: Duration = Duration::from_secs(15);
/// Body/total timeout for short non-GPU metadata, diagnostics, and tokenization
/// routes (UI SSE streams keep the full upstream idle/total timeouts).
const BYPASS_BODY_TIMEOUT: Duration = Duration::from_secs(30);
/// Guest generation bodies larger than this are capped on Tokio's blocking pool
/// so worker threads serving concurrent SSE streams never stall.
const CAP_OFFLOAD_THRESHOLD: usize = 256 * 1024;
const RETRY_AFTER_SECS: &str = "60";
const MODE_BODY_LIMIT: usize = 1024;

struct PeerLogBucket {
    window_start_ms: u64,
    used: u64,
    suppressed: u64,
}

impl PeerLogBucket {
    fn new(now_ms: u64) -> Self {
        Self {
            window_start_ms: now_ms,
            used: 0,
            suppressed: 0,
        }
    }

    fn check(&mut self, now_ms: u64) -> Option<u64> {
        if now_ms.saturating_sub(self.window_start_ms) >= LOG_WINDOW_MS {
            self.window_start_ms = now_ms;
            self.used = 0;
        }
        if self.used < LOG_BURST {
            self.used += 1;
            Some(std::mem::replace(&mut self.suppressed, 0))
        } else {
            self.suppressed += 1;
            None
        }
    }
}

struct LogLimiter {
    peers: HashMap<IpAddr, PeerLogBucket>,
    overflow: PeerLogBucket,
}

impl LogLimiter {
    fn new() -> Self {
        Self {
            peers: HashMap::new(),
            overflow: PeerLogBucket::new(0),
        }
    }
}

pub struct Stats {
    admitted_owner: AtomicU64,
    admitted_guest: AtomicU64,
    rejected_full: AtomicU64,
    upstream_errors: AtomicU64,
    refused_guest_route: AtomicU64,
    refused_guest_token: AtomicU64,
    refused_web_page: AtomicU64,
    guest_output_capped: AtomicU64,
    client_stalls: AtomicU64,
    bypass_busy: AtomicU64,
    /// Milliseconds after `started` of the last "bypass busy" warning.
    bypass_busy_warned_ms: AtomicU64,
    started: Instant,
    log_limiter: std::sync::Mutex<LogLimiter>,
    /// Non-GPU reads by remote peers, per (peer, path bucket): which upstream
    /// diagnostics/metadata routes remote peers use (these reads are not logged).
    /// Bounded by `REMOTE_READS_MAX`.
    remote_reads: std::sync::Mutex<BTreeMap<(IpAddr, &'static str), u64>>,
}

/// Peer-triggered refusal lines: at most LOG_BURST per LOG_WINDOW_MS per peer
/// (bounded to LOG_PEERS_MAX distinct peers). A noisy peer cannot flood the
/// journal or suppress another peer's refusal logs for `guest-watch`.
const LOG_BURST: u64 = 20;
const LOG_PEERS_MAX: usize = 256;
/// Peer and path pairs counted in `remote_diagnostics_reads`; more are not added.
const REMOTE_READS_MAX: usize = 256;
const LOG_WINDOW_MS: u64 = 10_000;

impl Stats {
    /// Whether a refusal line for `peer` may be written now; if so, how many
    /// were suppressed for this peer since the last one written.
    fn log_ok(&self, peer: IpAddr) -> Option<u64> {
        let peer = crate::identity::normalize(peer);
        let now = self.started.elapsed().as_millis() as u64;
        let mut limiter = self
            .log_limiter
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if let Some(bucket) = limiter.peers.get_mut(&peer) {
            return bucket.check(now);
        }
        if limiter.peers.len() >= LOG_PEERS_MAX {
            limiter
                .peers
                .retain(|_, bucket| now.saturating_sub(bucket.window_start_ms) < LOG_WINDOW_MS);
        }
        if limiter.peers.len() < LOG_PEERS_MAX {
            let bucket = limiter
                .peers
                .entry(peer)
                .or_insert_with(|| PeerLogBucket::new(now));
            bucket.check(now)
        } else {
            limiter.overflow.check(now)
        }
    }
}

impl Stats {
    fn new() -> Self {
        Self {
            admitted_owner: AtomicU64::new(0),
            admitted_guest: AtomicU64::new(0),
            rejected_full: AtomicU64::new(0),
            upstream_errors: AtomicU64::new(0),
            refused_guest_route: AtomicU64::new(0),
            refused_guest_token: AtomicU64::new(0),
            refused_web_page: AtomicU64::new(0),
            guest_output_capped: AtomicU64::new(0),
            client_stalls: AtomicU64::new(0),
            bypass_busy: AtomicU64::new(0),
            bypass_busy_warned_ms: AtomicU64::new(0),
            started: Instant::now(),
            log_limiter: std::sync::Mutex::new(LogLimiter::new()),
            remote_reads: std::sync::Mutex::new(BTreeMap::new()),
        }
    }
}

pub struct Shared {
    pub config: Config,
    pub scheduler: Scheduler,
    pub identity: Identity,
    pub conns: ConnLimits,
    /// Extra names this machine answers to in `Host`: its system host name.
    host_names: Vec<String>,
    /// Explicit non-unspecified listen IPs bound by this gateway, recognized
    /// as our own `Host` even while `tailscaled` status is temporarily absent.
    listen_ips: Vec<IpAddr>,
    /// Non-GPU permits: one pool for this machine (owner UI/SSE/local tools)
    /// and one for remote peers, so a guest cannot exhaust the local pool.
    bypass: Arc<Semaphore>,
    bypass_local: Arc<Semaphore>,
    stats: Stats,
    /// Needed to update mode/parallelism (see `control`); None disables writes.
    control_token: Option<String>,
}

impl Shared {
    pub fn new(config: Config) -> Self {
        let identity = Identity::tailscale(
            config.tailscale_socket.clone(),
            config.owner_logins.clone(),
            config.owner_node_names.clone(),
            config.guest_node_names.clone(),
        );
        let mut shared = Self::with_identity(config, identity);
        shared.control_token = match crate::control::create() {
            Ok((token, path)) => {
                info!(path = %path.display(), "control token written");
                Some(token)
            }
            Err(err) => {
                warn!(error = %err, "no control token: live mode/parallelism updates over HTTP are disabled");
                None
            }
        };
        shared
    }

    fn with_identity(config: Config, identity: Identity) -> Self {
        let scheduler = Scheduler::new(
            config.owner_queue_limit,
            config.guest_queue_limit,
            config.idle_hold,
            config.lend_after,
            config.parallelism,
            config.mode,
        )
        .with_min_owner_reserve(config.min_owner_reserve);
        let conns = ConnLimits::new(config.max_connections, config.max_connections_per_peer);
        let host_names = std::fs::read_to_string("/proc/sys/kernel/hostname")
            .ok()
            .and_then(|name| authority_name(name.trim()))
            .into_iter()
            .collect();
        let listen_ips = config
            .listen
            .iter()
            .map(|addr| crate::identity::normalize(addr.ip()))
            .filter(|ip| !ip.is_unspecified())
            .collect();
        Self {
            config,
            scheduler,
            identity,
            conns,
            host_names,
            listen_ips,
            bypass: Arc::new(Semaphore::new(BYPASS_LIMIT)),
            bypass_local: Arc::new(Semaphore::new(BYPASS_LOCAL_LIMIT)),
            stats: Stats::new(),
            control_token: cfg!(test).then(|| "test-token".to_string()),
        }
    }

    pub fn spawn_identity_refresh(&self) {
        self.identity.clone().spawn_refresh();
    }
}

/// Serve one client connection. When `shutdown` turns true the connection is
/// closed gracefully: a request in progress (queued, uploading or streaming)
/// finishes, and the connection closes instead of waiting for another.
pub async fn serve_socket(
    stream: TcpStream,
    peer: SocketAddr,
    shared: Arc<Shared>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (stream, monitor) = net::prepare_accepted(stream)?;
    let watch = ConnWatch::new();
    let peer_watch = net::arm_and_watch(&watch, monitor)?;
    let peer_ip = crate::identity::normalize(peer.ip());
    let service = {
        let shared = Arc::clone(&shared);
        let watch = Arc::clone(&watch);
        service_fn(move |request| {
            let shared = Arc::clone(&shared);
            let watch = Arc::clone(&watch);
            async move {
                Ok::<_, std::convert::Infallible>(handle(request, peer_ip, shared, watch).await)
            }
        })
    };
    let io = TokioIo::new(stream);
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .max_buf_size(MAX_HEADER_BUF)
        .keep_alive(true)
        .serve_connection(io, service);
    tokio::pin!(connection);
    let mut draining = false;
    let result = loop {
        if !draining && *shutdown.borrow_and_update() {
            draining = true;
            connection.as_mut().graceful_shutdown();
        }
        tokio::select! {
            result = connection.as_mut() => break result,
            changed = shutdown.changed(), if !draining => {
                if changed.is_err() {
                    draining = true;
                    connection.as_mut().graceful_shutdown();
                }
            }
        }
    };
    watch.close();
    drop(peer_watch);
    result.map_err(Into::into)
}

async fn handle(
    request: Request<Incoming>,
    peer: IpAddr,
    shared: Arc<Shared>,
    watch: Arc<ConnWatch>,
) -> Response<GwBody> {
    let method = request.method().clone();
    let uri = request.uri().clone();
    if method == Method::CONNECT || method == Method::TRACE {
        return error_for_path(
            uri.path(),
            StatusCode::METHOD_NOT_ALLOWED,
            "method not allowed",
            true,
        );
    }
    if !is_safe_origin_form(&uri) {
        return json_error(StatusCode::BAD_REQUEST, "bad request target", true);
    }
    let path = uri.path();
    if path == "/gateway/queue" || path == "/gateway/queue.html" {
        if method != Method::GET {
            return json_error(StatusCode::METHOD_NOT_ALLOWED, "use GET", true);
        }
        if path == "/gateway/queue.html" {
            // Static page only; it sends the guest token itself to
            // /gateway/queue and reveals nothing without one.
            let bytes = Bytes::from_static(include_bytes!("queue.html"));
            let mut response = Response::new(GwBody {
                kind: GwKind::Full {
                    inner: Full::new(bytes),
                },
            });
            *response.status_mut() = StatusCode::OK;
            response
                .headers_mut()
                .insert("content-type", HeaderValue::from_static("text/html; charset=utf-8"));
            response.headers_mut().insert(
                "cache-control",
                HeaderValue::from_static("no-store"),
            );
            return response;
        }
        // Loopback and the owner's own devices classify as owner and need
        // no token; guests must present one when guest_tokens is
        // configured (same rule as the proxied routes). Read-only counts
        // only, so no Origin/Host check.
        let role = shared.identity.classify(peer).await;
        if role == Role::Guest && !guest_token_ok(&shared.config, request.headers()) {
            shared
                .stats
                .refused_guest_token
                .fetch_add(1, Ordering::Relaxed);
            return error_for_path(path, StatusCode::UNAUTHORIZED, "guest token required", true);
        }
        return queue_response(&shared);
    }
    if path == "/gateway/status" {
        if method == Method::GET && peer_is_local(peer) && host_is_local(request.headers()) {
            if request.headers().contains_key(ORIGIN) {
                return json_error(StatusCode::FORBIDDEN, "browser requests are refused", true);
            }
            return status_response(&shared);
        }
        return json_error(StatusCode::NOT_FOUND, "not found", true);
    }
    if path == "/gateway/mode" {
        if !peer_is_local(peer) || !host_is_local(request.headers()) {
            return json_error(StatusCode::NOT_FOUND, "not found", true);
        }
        if request.headers().contains_key(ORIGIN) {
            return json_error(StatusCode::FORBIDDEN, "browser requests are refused", true);
        }
        return mode_request(request, peer, &shared, &watch).await;
    }
    if path == "/gateway/parallelism" {
        if !peer_is_local(peer) || !host_is_local(request.headers()) {
            return json_error(StatusCode::NOT_FOUND, "not found", true);
        }
        if request.headers().contains_key(ORIGIN) {
            return json_error(StatusCode::FORBIDDEN, "browser requests are refused", true);
        }
        return parallelism_request(request, peer, &shared, &watch).await;
    }

    // Authorize peer role, guest route allowlist, and browser Origin/Host
    // BEFORE non-GPU/bypass dispatch so guests cannot reach `/slots` or
    // `/metrics` and browsers cannot bypass CSRF checks on remote or bypassed
    // routes.
    let role = shared.identity.classify(peer).await;
    if role == Role::Guest && !guest_token_ok(&shared.config, request.headers()) {
        shared
            .stats
            .refused_guest_token
            .fetch_add(1, Ordering::Relaxed);
        if let Some(suppressed) = shared.stats.log_ok(peer) {
            info!(suppressed, %peer, role = role.as_str(), method = %method, path = %log_path(path), "refused: missing or invalid guest token");
        }
        return error_for_path(path, StatusCode::UNAUTHORIZED, "guest token required", true);
    }
    if role == Role::Guest && !guest_may_use(&method, path) {
        shared
            .stats
            .refused_guest_route
            .fetch_add(1, Ordering::Relaxed);
        if let Some(suppressed) = shared.stats.log_ok(peer) {
            info!(suppressed, %peer, role = role.as_str(), method = %method, path = %log_path(path), "refused: route not open to guests");
        }
        return error_for_path(path, StatusCode::NOT_FOUND, "not found", true);
    }
    if let Some(response) = refuse_web_page(&request, peer, &shared) {
        return response;
    }

    if is_bypassed(&method, path) || is_non_gpu_route(&method, path) {
        if matches!(method, Method::GET | Method::HEAD) && has_body(request.headers()) {
            return error_for_path(
                path,
                StatusCode::BAD_REQUEST,
                "this request takes no body",
                true,
            );
        }
        return proxy_now(request, peer, &shared, &watch).await;
    }

    if let Some(response) = reject_declared_length(path, request.headers(), shared.config.body_limit)
    {
        if let Some(suppressed) = shared.stats.log_ok(peer) {
            info!(suppressed, %peer, path = %log_path(path), status = response.status().as_u16(), "rejected: declared body length");
        }
        return response;
    }

    let cap = shared.config.guest_max_output_tokens;
    let must_cap =
        role == Role::Guest && method == Method::POST && cap > 0 && is_generation_route(path);
    if must_cap && request.headers().contains_key(CONTENT_ENCODING) {
        if let Some(suppressed) = shared.stats.log_ok(peer) {
            info!(suppressed, %peer, role = role.as_str(), path = %log_path(path), "rejected: content-encoding on guest generation request");
        }
        return error_for_path(
            path,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "content-encoding is not supported on guest generation requests",
            true,
        );
    }

    let reservation = match shared.scheduler.try_reserve(role) {
        Ok(reservation) => reservation,
        Err(_) => {
            shared.stats.rejected_full.fetch_add(1, Ordering::Relaxed);
            if let Some(suppressed) = shared.stats.log_ok(peer) {
                warn!(suppressed, %peer, role = role.as_str(), path = %log_path(path), "queue full");
            }
            return error_for_path(
                path,
                StatusCode::TOO_MANY_REQUESTS,
                "gateway queue full",
                true,
            );
        }
    };

    let (parts, incoming) = request.into_parts();
    let body = match read_body_chunks(incoming, shared.config.body_limit, BODY_READ_TIMEOUT, &watch)
        .await
    {
        Ok(body) => body,
        Err(err) => {
            if let Some(suppressed) = shared.stats.log_ok(peer) {
                info!(suppressed, %peer, role = role.as_str(), path = %log_path(parts.uri.path()), reason = ?err, "rejected: request body");
            }
            return body_error(parts.uri.path(), err);
        }
    };

    let body = if must_cap {
        let raw = body.into_bytes();
        let cap_result = if raw.len() > CAP_OFFLOAD_THRESHOLD {
            let path_owned = parts.uri.path().to_string();
            let raw_for_cap = raw.clone();
            tokio::task::spawn_blocking(move || {
                cap_output_tokens_checked(&path_owned, &raw_for_cap, cap)
            })
            .await
            .map_err(|_| CapError::InvalidJson)
            .and_then(|res| res)
        } else {
            cap_output_tokens_checked(parts.uri.path(), &raw, cap)
        };
        match cap_result {
            Ok(Some(capped)) => {
                shared
                    .stats
                    .guest_output_capped
                    .fetch_add(1, Ordering::Relaxed);
                debug!(%peer, path = %log_path(parts.uri.path()), cap, "guest output limit set");
                BufferedBody::from_bytes(Bytes::from(capped))
            }
            Ok(None) => BufferedBody::from_bytes(raw),
            Err(err) => {
                if let Some(suppressed) = shared.stats.log_ok(peer) {
                    info!(suppressed, %peer, role = role.as_str(), path = %log_path(parts.uri.path()), reason = ?err, "rejected: invalid guest generation body");
                }
                return error_for_path(
                    parts.uri.path(),
                    StatusCode::BAD_REQUEST,
                    &err.to_string(),
                    true,
                );
            }
        }
    } else {
        body
    };

    let queued_at = Instant::now();
    let permit = match reservation.admit(&watch).await {
        Ok(permit) => permit,
        Err(AdmitError::ClientClosed | AdmitError::Cancelled) => {
            let waited_ms = queued_at.elapsed().as_millis() as u64;
            if let Some(suppressed) = shared.stats.log_ok(peer) {
                info!(suppressed, %peer, role = role.as_str(), waited_ms, "client left the queue");
            }
            return error_for_path(parts.uri.path(), StatusCode::BAD_REQUEST, "client closed", true);
        }
    };
    if watch.is_closed() {
        if let Some(suppressed) = shared.stats.log_ok(peer) {
            info!(suppressed, %peer, role = role.as_str(), "client left as its slot came free");
        }
        permit.give_back_unused();
        return error_for_path(parts.uri.path(), StatusCode::BAD_REQUEST, "client closed", true);
    }

    match role {
        Role::Owner => shared.stats.admitted_owner.fetch_add(1, Ordering::Relaxed),
        Role::Guest => shared.stats.admitted_guest.fetch_add(1, Ordering::Relaxed),
    };
    let waited_ms = queued_at.elapsed().as_millis() as u64;
    info!(%peer, role = role.as_str(), path = %log_path(parts.uri.path()), waited_ms, "admitted");

    proxy_buffered(
        &shared,
        peer,
        parts.method,
        &parts.uri,
        parts.headers,
        body,
        &watch,
        Some(permit),
        false,
    )
    .await
}

fn is_ui_stream_route(path: &str) -> bool {
    let trimmed = path
        .strip_suffix('/')
        .filter(|trimmed| !trimmed.is_empty())
        .unwrap_or(path);
    matches!(trimmed, "/api/logs/stream" | "/api/state/stream")
}

fn remote_read_bucket(path: &str) -> &'static str {
    let trimmed = path
        .strip_suffix('/')
        .filter(|trimmed| !trimmed.is_empty())
        .unwrap_or(path);
    match trimmed {
        "/health" => "/health",
        "/healthz" => "/healthz",
        "/metrics" => "/metrics",
        "/slots" => "/slots",
        "/status" => "/status",
        "/v1/status" => "/v1/status",
        "/props" => "/props",
        "/v1/props" => "/v1/props",
        "/models" => "/models",
        "/v1/models" => "/v1/models",
        "/api/v1/models" => "/api/v1/models",
        "/api/tags" => "/api/tags",
        "/api/version" => "/api/version",
        "/api/extra/version" => "/api/extra/version",
        "/version" => "/version",
        "/api/show" => "/api/show",
        "/v1/messages/count_tokens" => "/v1/messages/count_tokens",
        "/tokenize" => "/tokenize",
        "/detokenize" => "/detokenize",
        "/apply-template" => "/apply-template",
        "/api/extra/tokencount" => "/api/extra/tokencount",
        "/api/logs" => "/api/logs",
        "/api/logs/stream" => "/api/logs/stream",
        "/api/state/stream" => "/api/state/stream",
        "/api/monitor" => "/api/monitor",
        "/v1/vram" => "/v1/vram",
        "/v1/trace" => "/v1/trace",
        "/api/pricing" => "/api/pricing",
        "/" => "/",
        _ if trimmed.starts_with("/v1/models/") => "/v1/models/*",
        _ if trimmed.starts_with("/models/") => "/models/*",
        _ if trimmed == "/web" || trimmed.starts_with("/web/") => "/web/*",
        _ => "other",
    }
}

async fn proxy_now(
    request: Request<Incoming>,
    peer: IpAddr,
    shared: &Arc<Shared>,
    watch: &Arc<ConnWatch>,
) -> Response<GwBody> {
    let path = request.uri().path();
    if let Some(response) = reject_declared_length(path, request.headers(), shared.config.body_limit)
    {
        return response;
    }
    let this_machine = shared.identity.is_this_machine(peer);
    if !this_machine {
        let bucket = remote_read_bucket(path);
        let mut reads = shared
            .stats
            .remote_reads
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if let Some(count) = reads.get_mut(&(peer, bucket)) {
            *count += 1;
        } else if reads.len() < REMOTE_READS_MAX {
            reads.insert((peer, bucket), 1);
        }
    }
    let pool = if this_machine {
        &shared.bypass_local
    } else {
        &shared.bypass
    };
    let bypass = match pool.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            let stats = &shared.stats;
            let busy = stats.bypass_busy.fetch_add(1, Ordering::Relaxed) + 1;
            // At most one line every 10 s: a peer that keeps trying must not
            // flood the journal (and journald's rate limit with it).
            let now_ms = stats.started.elapsed().as_millis() as u64;
            let last = stats.bypass_busy_warned_ms.load(Ordering::Relaxed);
            if (last == 0 || now_ms.saturating_sub(last) >= 10_000)
                && stats
                    .bypass_busy_warned_ms
                    .compare_exchange(last, now_ms.max(1), Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                warn!(%peer, path = %log_path(path), busy_total = busy, "bypass busy: non-GPU permits all taken");
            }
            return error_for_path(path, StatusCode::SERVICE_UNAVAILABLE, "gateway is busy", true);
        }
    };
    let long_non_gpu = is_ui_stream_route(path);
    let (parts, incoming) = request.into_parts();
    let body_timeout = BODY_READ_TIMEOUT.min(BYPASS_BODY_TIMEOUT);
    let body = match read_body_chunks(incoming, shared.config.body_limit, body_timeout, watch).await
    {
        Ok(body) => body,
        Err(err) => return body_error(parts.uri.path(), err),
    };
    proxy_buffered(
        shared,
        peer,
        parts.method,
        &parts.uri,
        parts.headers,
        body,
        watch,
        None,
        long_non_gpu,
    )
    .await
    .hold_bypass(bypass)
}

/// RAII drop guard for an upstream socket and its hyper connection driver task.
/// Held as soon as `dial_upstream` succeeds so cancellation or panic during
/// `handshake` or `headers_wait` always shuts down the upstream socket and
/// aborts the driver task before the scheduler `Permit` drops.
struct UpstreamGuard {
    killer: Option<std::net::TcpStream>,
    connection: Option<tokio::task::JoinHandle<()>>,
    armed: bool,
}

impl UpstreamGuard {
    fn new(killer: std::net::TcpStream) -> Self {
        Self {
            killer: Some(killer),
            connection: None,
            armed: true,
        }
    }

    fn set_connection(&mut self, connection: tokio::task::JoinHandle<()>) {
        self.connection = Some(connection);
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn abort_now(&mut self) {
        self.armed = false;
        if let Some(killer) = self.killer.take() {
            let _ = killer.shutdown(std::net::Shutdown::Both);
        }
        if let Some(connection) = self.connection.take() {
            connection.abort();
        }
    }
}

impl Drop for UpstreamGuard {
    fn drop(&mut self) {
        if self.armed {
            self.abort_now();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn proxy_buffered(
    shared: &Arc<Shared>,
    peer: IpAddr,
    method: Method,
    uri: &Uri,
    headers: http::HeaderMap,
    body: BufferedBody,
    watch: &Arc<ConnWatch>,
    permit: Option<Permit>,
    long_non_gpu: bool,
) -> Response<GwBody> {
    let role = permit.as_ref().map(Permit::role);
    let path = uri.path().to_string();
    let upstream = build_upstream_request(shared, peer, method, uri, headers, body);
    let upstream = match upstream {
        Ok(upstream) => upstream,
        Err(_) => {
            shared.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            return error_for_path(&path, StatusCode::BAD_REQUEST, "bad request", true);
        }
    };

    let dial = dial_upstream(
        shared.config.upstream_addr,
        shared.config.upstream_connect_timeout,
    )
    .await;
    let (stream, killer) = match dial {
        Ok(pair) => pair,
        Err(err) => {
            shared.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            warn!(%peer, error = %err, "upstream connect failed");
            return error_for_path(&path, StatusCode::BAD_GATEWAY, "upstream unavailable", false);
        }
    };
    // Declared after `permit` (a parameter), so on any early return, panic, or
    // cancellation during `handshake` or `headers_wait`, `upstream_guard` drops
    // and shuts down the upstream socket BEFORE `permit` frees the GPU slot.
    let mut upstream_guard = UpstreamGuard::new(killer);

    let io = TokioIo::new(stream);
    let handshake = hyper::client::conn::http1::handshake::<_, BufferedBody>(io).await;
    let (mut sender, connection) = match handshake {
        Ok(pair) => pair,
        Err(err) => {
            shared.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            warn!(%peer, error = %err, "upstream handshake failed");
            return error_for_path(&path, StatusCode::BAD_GATEWAY, "upstream unavailable", false);
        }
    };
    let connection_task = tokio::spawn(async move {
        if let Err(err) = connection.await {
            debug!(error = %err, "upstream connection ended");
        }
    });
    upstream_guard.set_connection(connection_task);

    let headers_timeout = match permit {
        Some(_) => shared.config.upstream_headers_timeout,
        None => shared
            .config
            .upstream_headers_timeout
            .min(BYPASS_HEADERS_TIMEOUT),
    };
    let idle_timeout = if permit.is_some() || long_non_gpu {
        shared.config.upstream_idle_timeout
    } else {
        shared
            .config
            .upstream_idle_timeout
            .min(BYPASS_BODY_TIMEOUT)
    };
    let total_timeout = if permit.is_some() || long_non_gpu {
        shared.config.upstream_total_timeout
    } else {
        shared
            .config
            .upstream_total_timeout
            .min(BYPASS_BODY_TIMEOUT)
    };

    // Start wall-time accounting when the upstream request is sent so
    // `duration_ms` and `total_deadline` cover both prefill and decode.
    let started = Instant::now();
    let total_deadline = started + total_timeout;
    let headers_wait = tokio::time::timeout(headers_timeout, sender.send_request(upstream));
    let response = tokio::select! {
        biased;
        _ = watch.until_closed() => {
            debug!(%peer, "client closed while waiting for upstream headers");
            return error_for_path(&path, StatusCode::BAD_REQUEST, "client closed", true);
        }
        response = headers_wait => response,
    };
    let response = match response {
        Ok(Ok(response)) => response,
        Ok(Err(err)) => {
            shared.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            warn!(%peer, error = %err, "upstream request failed");
            return error_for_path(&path, StatusCode::BAD_GATEWAY, "upstream unavailable", false);
        }
        Err(_) => {
            shared.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            warn!(%peer, "upstream headers timed out");
            return error_for_path(&path, StatusCode::GATEWAY_TIMEOUT, "upstream timeout", true);
        }
    };

    let status = response.status().as_u16();
    let (mut parts, incoming) = response.into_parts();
    strip_response_headers(&mut parts.headers);
    let clean = incoming.is_end_stream();
    let progress = Progress::with_started(started);
    let need_watchdog = !clean && (permit.is_some() || long_non_gpu);
    let watchdog = need_watchdog.then(|| {
        tokio::spawn(response_watchdog(
            Arc::clone(shared),
            Arc::clone(watch),
            Arc::clone(&progress),
            shared.config.client_stall,
            total_timeout,
            peer,
            role,
            path.clone(),
        ))
    });
    let now = Instant::now();
    let first_wake = (now + idle_timeout).min(total_deadline);
    let body = DeadlineBody {
        inner: incoming,
        guard: StreamGuard {
            watchdog,
            upstream: upstream_guard,
            permit,
            bypass: None,
            watch: Arc::clone(watch),
            peer,
            role,
            path,
            status,
            started,
            clean,
            stop: None,
            logged: false,
        },
        watch: Arc::clone(watch),
        idle: idle_timeout,
        last_frame: now,
        idle_sleep: Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(
            first_wake,
        ))),
        total_deadline,
        progress,
    };
    let mut response = Response::new(GwBody {
        kind: GwKind::Stream { inner: body },
    });
    *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    *response.headers_mut() = parts.headers;
    let _ = sender;
    response
}

/// The credential a guest presented: `Authorization: Bearer <token>`, or
/// `x-api-key: <token>` for Anthropic-style clients.
fn presented_guest_token(headers: &HeaderMap) -> Option<String> {
    if let Some(value) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(token) = value.strip_prefix("Bearer ") {
            let token = token.trim();
            if !token.is_empty() {
                return Some(token.to_string());
            }
        }
    }
    headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_string)
}

/// True when no guest tokens are configured (identity alone classifies
/// guests, as before) or the presented token matches a configured one.
/// Every configured token is compared, so timing does not reveal which
/// entry, if any, matched.
fn guest_token_ok(config: &Config, headers: &HeaderMap) -> bool {
    if config.guest_tokens.is_empty() {
        return true;
    }
    let Some(presented) = presented_guest_token(headers) else {
        return false;
    };
    let mut matched = false;
    for (_, expected) in &config.guest_tokens {
        let mut diff = presented.len() ^ expected.len();
        for (a, b) in presented.bytes().zip(expected.bytes()) {
            diff |= (a ^ b) as usize;
        }
        diff |= presented.len().saturating_sub(expected.len());
        matched |= diff == 0;
    }
    matched
}

fn build_upstream_request(
    shared: &Shared,
    peer: IpAddr,
    method: Method,
    uri: &Uri,
    mut headers: http::HeaderMap,
    body: BufferedBody,
) -> Result<Request<BufferedBody>, ()> {
    strip_request_headers(&mut headers);
    // When the server has an API key, present the configured one instead
    // of the client's credential. With no configured key, forward the
    // client's credential unchanged (the pre-token behaviour).
    if let Some(key) = &shared.config.upstream_api_key {
        headers.remove(AUTHORIZATION);
        headers.remove("x-api-key");
        if let Ok(value) = HeaderValue::from_str(&format!("Bearer {key}")) {
            headers.insert(AUTHORIZATION, value);
        }
    }
    headers.insert(HOST, shared.config.upstream_authority.clone());
    headers.insert("x-forwarded-for", peer_forwarded_for(peer));
    headers.insert(CONNECTION, HeaderValue::from_static("close"));
    if body.len() > 0 || matches!(method, Method::POST | Method::PUT | Method::PATCH) {
        set_content_length(&mut headers, body.len());
    } else {
        headers.remove(TRANSFER_ENCODING);
        headers.remove(CONTENT_LENGTH);
    }
    let path = uri
        .path_and_query()
        .map(|path| path.as_str())
        .unwrap_or("/");
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .body(body)
        .map_err(|_| ())?;
    *request.headers_mut() = headers;
    Ok(request)
}

async fn dial_upstream(
    addr: SocketAddr,
    timeout: Duration,
) -> Result<(TcpStream, std::net::TcpStream), String> {
    let stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| format!("timed out connecting to {addr}"))?
        .map_err(|err| format!("connect {addr}: {err}"))?;
    stream.set_nodelay(true).map_err(|err| err.to_string())?;
    if !addr.ip().is_loopback() {
        net::set_keepalive(stream.as_raw_fd()).map_err(|err| err.to_string())?;
    }
    let killer = net::dup_stream(&stream).map_err(|err| err.to_string())?;
    Ok((stream, killer))
}

/// Chunk-list request body with exact byte length. Avoids a multi-MB contiguous
/// copy (`to_bytes()`) on the owner forwarding path while still allowing guests
/// and control endpoints to coalesce when inspecting JSON.
struct BufferedBody {
    chunks: VecDeque<Bytes>,
    remaining: usize,
}

impl BufferedBody {
    fn from_chunks(chunks: VecDeque<Bytes>, len: usize) -> Self {
        Self {
            chunks,
            remaining: len,
        }
    }

    fn from_bytes(bytes: Bytes) -> Self {
        let len = bytes.len();
        let mut chunks = VecDeque::new();
        if !bytes.is_empty() {
            chunks.push_back(bytes);
        }
        Self {
            chunks,
            remaining: len,
        }
    }

    fn len(&self) -> usize {
        self.remaining
    }

    fn into_bytes(mut self) -> Bytes {
        if self.chunks.is_empty() {
            Bytes::new()
        } else if self.chunks.len() == 1 {
            self.chunks.pop_front().unwrap_or_default()
        } else {
            let mut out = BytesMut::with_capacity(self.remaining);
            while let Some(chunk) = self.chunks.pop_front() {
                out.extend_from_slice(&chunk);
            }
            out.freeze()
        }
    }
}

impl Body for BufferedBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::convert::Infallible>>> {
        match self.chunks.pop_front() {
            Some(chunk) => {
                self.remaining = self.remaining.saturating_sub(chunk.len());
                Poll::Ready(Some(Ok(Frame::data(chunk))))
            }
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.chunks.is_empty()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(self.remaining as u64)
    }
}

#[derive(Debug)]
enum BodyRead {
    TooLarge,
    Timeout,
    Closed,
    Bad,
}

fn body_error(path: &str, err: BodyRead) -> Response<GwBody> {
    match err {
        BodyRead::TooLarge => error_for_path(
            path,
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds gateway limit",
            true,
        ),
        BodyRead::Timeout => error_for_path(
            path,
            StatusCode::REQUEST_TIMEOUT,
            "request body timed out",
            true,
        ),
        BodyRead::Closed | BodyRead::Bad => {
            error_for_path(path, StatusCode::BAD_REQUEST, "bad request body", true)
        }
    }
}

async fn read_body_chunks(
    mut body: Incoming,
    limit: usize,
    timeout: Duration,
    watch: &ConnWatch,
) -> Result<BufferedBody, BodyRead> {
    let read_all = async {
        let mut chunks = VecDeque::new();
        let mut total: usize = 0;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|err| classify_body_error(&err))?;
            if let Ok(data) = frame.into_data() {
                if data.is_empty() {
                    continue;
                }
                total = total
                    .checked_add(data.len())
                    .filter(|&n| n <= limit)
                    .ok_or(BodyRead::TooLarge)?;
                chunks.push_back(data);
            }
        }
        Ok(BufferedBody::from_chunks(chunks, total))
    };
    let result = tokio::select! {
        biased;
        _ = watch.until_closed() => return Err(BodyRead::Closed),
        result = tokio::time::timeout(timeout, read_all) => result,
    };
    match result {
        Err(_) => Err(BodyRead::Timeout),
        Ok(res) => res,
    }
}

fn classify_body_error(err: &impl std::fmt::Display) -> BodyRead {
    let text = err.to_string().to_ascii_lowercase();
    if text.contains("length limit") || text.contains("too large") {
        BodyRead::TooLarge
    } else if text.contains("incomplete") || text.contains("closed") || text.contains("reset") {
        BodyRead::Closed
    } else {
        BodyRead::Bad
    }
}

fn reject_declared_length(
    path: &str,
    headers: &http::HeaderMap,
    limit: usize,
) -> Option<Response<GwBody>> {
    match content_length(headers) {
        Err(()) => Some(error_for_path(
            path,
            StatusCode::BAD_REQUEST,
            "bad content-length",
            true,
        )),
        Ok(Some(length)) if length > limit as u64 => Some(error_for_path(
            path,
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds gateway limit",
            true,
        )),
        Ok(_) => None,
    }
}

/// The control endpoints answer only requests addressed to a single valid
/// loopback `Host`, so a web page that rebinds its own hostname to 127.0.0.1
/// cannot read them.
fn host_is_local(headers: &HeaderMap) -> bool {
    let mut hosts = headers.get_all(HOST).iter();
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return false;
    };
    let Some(name) = host.to_str().ok().and_then(authority_name) else {
        return false;
    };
    name == "localhost" || name.parse::<IpAddr>().is_ok_and(peer_is_local)
}

/// Refuse what looks like a web page calling the gateway from a foreign
/// `Origin`, or a request whose `Host` does not name this machine (a page whose
/// DNS name was rebound to this machine still sends its own name). CLI and API
/// programs send no browser `Origin` and a `Host` naming this machine.
fn refuse_web_page(
    request: &Request<Incoming>,
    peer: IpAddr,
    shared: &Shared,
) -> Option<Response<GwBody>> {
    let names_us = |name: &str| {
        shared.identity.names_this_machine(name)
            || shared.host_names.iter().any(|ours| ours == name)
            || name
                .parse::<IpAddr>()
                .ok()
                .is_some_and(|ip| shared.listen_ips.contains(&crate::identity::normalize(ip)))
    };
    let headers = request.headers();
    let mut hosts = headers.get_all(HOST).iter();
    let host_ok = match (hosts.next(), hosts.next()) {
        (None, _) => true,
        (Some(host), None) => host
            .to_str()
            .ok()
            .and_then(authority_name)
            .is_some_and(|name| names_us(&name)),
        (Some(_), Some(_)) => false,
    };
    let origin_ok = headers.get_all(ORIGIN).iter().all(|origin| {
        match origin.to_str().map_err(|_| ()).and_then(origin_name) {
            Ok(None) => true,
            Ok(Some(name)) => names_us(&name),
            Err(()) => false,
        }
    });
    if host_ok && origin_ok {
        return None;
    }
    shared
        .stats
        .refused_web_page
        .fetch_add(1, Ordering::Relaxed);
    let check = if host_ok { "origin" } else { "host" };
    if let Some(suppressed) = shared.stats.log_ok(peer) {
        warn!(suppressed, %peer, path = %log_path(request.uri().path()), check, "refused: request from a web page or a foreign Host");
    }
    Some(error_for_path(
        request.uri().path(),
        StatusCode::FORBIDDEN,
        "requests from web pages or through other host names are refused",
        true,
    ))
}

fn peer_is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback(),
        IpAddr::V6(ip) => {
            ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|ip| ip.is_loopback())
        }
    }
}

fn log_path(path: &str) -> &str {
    if path.len() <= 128 {
        return path;
    }
    let mut end = 128;
    while end > 0 && !path.is_char_boundary(end) {
        end -= 1;
    }
    &path[..end]
}

fn check_control_post(
    headers: &HeaderMap,
    peer: IpAddr,
    shared: &Shared,
    action: &str,
    hint: &str,
) -> Option<Response<GwBody>> {
    let token_ok = shared.control_token.as_deref().is_some_and(|expected| {
        headers
            .get(crate::control::HEADER)
            .is_some_and(|given| crate::control::matches(expected, given.as_bytes()))
    });
    if !token_ok {
        warn!(%peer, action, "refused a control update without the control token");
        return Some(json_error(StatusCode::FORBIDDEN, hint, true));
    }
    let is_json = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"));
    if !is_json {
        return Some(json_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "content-type must be application/json",
            true,
        ));
    }
    reject_declared_length("", headers, MODE_BODY_LIMIT)
}

/// Read or switch the scheduling mode. Browser requests are refused via `Origin`
/// and `Host` checks, and POST also requires `X-Gateway-Token` and JSON.
async fn mode_request(
    request: Request<Incoming>,
    peer: IpAddr,
    shared: &Shared,
    watch: &ConnWatch,
) -> Response<GwBody> {
    let method = request.method().clone();
    if method == Method::GET {
        return mode_response(shared, None);
    }
    if method != Method::POST {
        return json_error(StatusCode::METHOD_NOT_ALLOWED, "use GET or POST", true);
    }
    if let Some(response) = check_control_post(
        request.headers(),
        peer,
        shared,
        "mode",
        "switching the mode needs the control token (scripts/gateway-mode sends it)",
    ) {
        return response;
    }
    let body = match read_body_chunks(
        request.into_body(),
        MODE_BODY_LIMIT,
        BODY_READ_TIMEOUT.min(BYPASS_BODY_TIMEOUT),
        watch,
    )
    .await
    {
        Ok(body) => body.into_bytes(),
        Err(err) => return body_error("", err),
    };
    let wanted = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|value| value.get("mode")?.as_str().and_then(Mode::parse));
    let Some(mode) = wanted else {
        return json_error(
            StatusCode::BAD_REQUEST,
            r#"expected {"mode": "priority"} or {"mode": "fair"}"#,
            true,
        );
    };
    match shared.scheduler.set_mode(mode) {
        Ok(previous) => {
            if previous != mode {
                info!(%peer, from = previous.as_str(), to = mode.as_str(), "scheduling mode changed");
            }
            mode_response(shared, Some(previous))
        }
        Err(_) => json_error(
            StatusCode::CONFLICT,
            "fair mode needs parallelism of at least 2",
            true,
        ),
    }
}

fn mode_response(shared: &Shared, previous: Option<Mode>) -> Response<GwBody> {
    let mut body = serde_json::json!({
        "mode": shared.scheduler.mode().as_str(),
        "parallelism": shared.scheduler.parallelism(),
        "lend_after_secs": shared.config.lend_after.as_secs(),
    });
    if let Some(previous) = previous {
        body["previous"] = previous.as_str().into();
    }
    json_body(StatusCode::OK, body, false)
}

/// Read or update the live scheduler parallelism (`N >= 1`) without restarting.
async fn parallelism_request(
    request: Request<Incoming>,
    peer: IpAddr,
    shared: &Shared,
    watch: &ConnWatch,
) -> Response<GwBody> {
    let method = request.method().clone();
    if method == Method::GET {
        return parallelism_response(shared, None);
    }
    if method != Method::POST {
        return json_error(StatusCode::METHOD_NOT_ALLOWED, "use GET or POST", true);
    }
    if let Some(response) = check_control_post(
        request.headers(),
        peer,
        shared,
        "parallelism",
        "updating parallelism needs the control token (scripts/gateway-parallelism sends it)",
    ) {
        return response;
    }
    let body = match read_body_chunks(
        request.into_body(),
        MODE_BODY_LIMIT,
        BODY_READ_TIMEOUT.min(BYPASS_BODY_TIMEOUT),
        watch,
    )
    .await
    {
        Ok(body) => body.into_bytes(),
        Err(err) => return body_error("", err),
    };
    let wanted = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|value| value.get("parallelism")?.as_u64())
        .filter(|&n| n >= 1)
        .and_then(|n| usize::try_from(n).ok());
    let Some(parallelism) = wanted else {
        return json_error(
            StatusCode::BAD_REQUEST,
            r#"expected {"parallelism": <integer >= 1>}"#,
            true,
        );
    };
    let previous = shared.scheduler.set_parallelism(parallelism);
    if previous != parallelism {
        info!(
            %peer,
            from = previous,
            to = parallelism,
            mode = shared.scheduler.mode().as_str(),
            "parallelism changed"
        );
    }
    parallelism_response(shared, Some(previous))
}

fn parallelism_response(shared: &Shared, previous: Option<usize>) -> Response<GwBody> {
    let mut body = serde_json::json!({
        "parallelism": shared.scheduler.parallelism(),
        "mode": shared.scheduler.mode().as_str(),
    });
    if let Some(previous) = previous {
        body["previous"] = previous.into();
    }
    json_body(StatusCode::OK, body, false)
}

/// Guest-facing queue snapshot: only what a guest needs to know whether
/// to send a request now. No owner identity, prompts, or per-peer data.
/// (Contrast `/gateway/status`, which is loopback-only and full.)
fn queue_response(shared: &Shared) -> Response<GwBody> {
    let snapshot = shared.scheduler.snapshot();
    let busy = snapshot.inflight_owner + snapshot.inflight_guest >= snapshot.parallelism;
    let body = serde_json::json!({
        "mode": snapshot.mode.as_str(),
        "parallelism": snapshot.parallelism,
        "inflight_guest": snapshot.inflight_guest,
        "inflight_owner": snapshot.inflight_owner,
        "guest_waiting": snapshot.guest_waiting,
        "guest_queue_limit": snapshot.guest_queue_limit,
        "busy": busy,
        "owner_idle_secs": snapshot.owner_idle.map(|idle| idle.as_secs_f64()),
        "idle_hold_secs": shared.config.idle_hold.as_secs_f64(),
        "guest_max_output_tokens": shared.config.guest_max_output_tokens,
        "upstream_ok": shared.identity.ready(),
    });
    json_body(StatusCode::OK, body, false)
}

fn status_response(shared: &Shared) -> Response<GwBody> {
    let snapshot = shared.scheduler.snapshot();
    let body = serde_json::json!({
        "mode": snapshot.mode.as_str(),
        "parallelism": snapshot.parallelism,
        "owner_queue_limit": snapshot.owner_queue_limit,
        "guest_queue_limit": snapshot.guest_queue_limit,
        "min_owner_reserve": shared.scheduler.min_owner_reserve(),
        "inflight_owner": snapshot.inflight_owner,
        "inflight_guest": snapshot.inflight_guest,
        "owner_waiting": snapshot.owner_waiting,
        "guest_waiting": snapshot.guest_waiting,
        "owner_idle_secs": snapshot.owner_idle.map(|idle| idle.as_secs_f64()),
        "inflight_ages": snapshot.inflight_ages.iter().map(|(role, age)| serde_json::json!({
            "role": role.as_str(),
            "secs": age.as_secs(),
        })).collect::<Vec<_>>(),
        "idle_hold_secs": shared.config.idle_hold.as_secs(),
        "lend_after_secs": shared.config.lend_after.as_secs(),
        "admitted_owner": shared.stats.admitted_owner.load(Ordering::Relaxed),
        "admitted_guest": shared.stats.admitted_guest.load(Ordering::Relaxed),
        "rejected_full": shared.stats.rejected_full.load(Ordering::Relaxed),
        "upstream_errors": shared.stats.upstream_errors.load(Ordering::Relaxed),
        "refused_guest_route": shared.stats.refused_guest_route.load(Ordering::Relaxed),
        "refused_guest_token": shared.stats.refused_guest_token.load(Ordering::Relaxed),
        "refused_web_page": shared.stats.refused_web_page.load(Ordering::Relaxed),
        "guest_output_capped": shared.stats.guest_output_capped.load(Ordering::Relaxed),
        "client_stalls": shared.stats.client_stalls.load(Ordering::Relaxed),
        "guest_max_output_tokens": shared.config.guest_max_output_tokens,
        "bypass_busy": shared.stats.bypass_busy.load(Ordering::Relaxed),
        "remote_diagnostics_reads": shared
            .stats
            .remote_reads
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .iter()
            .map(|((peer, path), count)| (format!("{peer} {path}"), serde_json::Value::from(*count)))
            .collect::<serde_json::Map<String, serde_json::Value>>(),
        "open_connections": shared.conns.open(),
        "identity": if shared.identity.ready() { "ok" } else { "degraded" },
        "upstream": shared.config.upstream_addr.to_string(),
    });
    json_body(StatusCode::OK, body, false)
}

fn is_anthropic_route(path: &str) -> bool {
    path == "/v1/messages" || path.starts_with("/v1/messages/")
}

fn error_for_path(path: &str, status: StatusCode, message: &str, close: bool) -> Response<GwBody> {
    let payload = if is_anthropic_route(path) {
        serde_json::json!({
            "type": "error",
            "error": {
                "type": "gateway_error",
                "message": message,
            }
        })
    } else {
        serde_json::json!({
            "error": {
                "message": message,
                "type": "gateway_error",
            }
        })
    };
    let mut response = json_body(status, payload, close);
    if status == StatusCode::TOO_MANY_REQUESTS {
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static(RETRY_AFTER_SECS));
    }
    response
}

fn json_error(status: StatusCode, message: &str, close: bool) -> Response<GwBody> {
    error_for_path("", status, message, close)
}

fn json_body(status: StatusCode, body: serde_json::Value, close: bool) -> Response<GwBody> {
    let bytes = Bytes::from(serde_json::to_vec(&body).unwrap_or_else(|_| {
        br#"{"error":{"message":"gateway error","type":"gateway_error"}}"#.to_vec()
    }));
    let mut response = Response::new(GwBody {
        kind: GwKind::Full {
            inner: Full::new(bytes.clone()),
        },
    });
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response.headers_mut().insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(&bytes.len().to_string()).expect("length is decimal"),
    );
    if close {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

trait HoldBypass {
    fn hold_bypass(self, permit: OwnedSemaphorePermit) -> Self;
}

impl HoldBypass for Response<GwBody> {
    fn hold_bypass(mut self, permit: OwnedSemaphorePermit) -> Self {
        if let GwKind::Stream { inner } = &mut self.body_mut().kind {
            inner.guard.bypass = Some(permit);
        }
        self
    }
}

pin_project! {
    struct GwBody {
        #[pin]
        kind: GwKind,
    }
}

pin_project! {
    #[project = GwKindProj]
    enum GwKind {
        Full { #[pin] inner: Full<Bytes> },
        Stream { #[pin] inner: DeadlineBody },
    }
}

pin_project! {
    struct DeadlineBody {
        #[pin]
        inner: Incoming,
        guard: StreamGuard,
        watch: Arc<ConnWatch>,
        idle: Duration,
        last_frame: Instant,
        idle_sleep: Pin<Box<tokio::time::Sleep>>,
        total_deadline: Instant,
        progress: Arc<Progress>,
    }
}

/// Whether hyper has a frame from us that it has not finished writing. Set when
/// poll_frame hands a frame over, cleared when hyper polls for the next one.
/// hyper only polls again once it can buffer more, so a frame stays outstanding
/// while the client is not taking data (or is taking it slowly: the kernel
/// reports the socket writable only after much of its buffer drains, so the
/// watchdog also requires the client to have acknowledged nothing new).
struct Progress {
    started: Instant,
    handed_at_ms: AtomicU64,
}

impl Progress {
    const NONE: u64 = u64::MAX;

    fn with_started(started: Instant) -> Arc<Self> {
        Arc::new(Self {
            started,
            handed_at_ms: AtomicU64::new(Self::NONE),
        })
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn polled(&self) {
        self.handed_at_ms.store(Self::NONE, Ordering::Relaxed);
    }

    fn handed_at(&self, now: Instant) {
        self.handed_at_ms.store(
            now.saturating_duration_since(self.started).as_millis() as u64,
            Ordering::Relaxed,
        );
    }

    /// How long the current frame has been waiting on the client, if any.
    fn stalled_for(&self) -> Option<Duration> {
        let handed = self.handed_at_ms.load(Ordering::Relaxed);
        (handed != Self::NONE).then(|| Duration::from_millis(self.now_ms().saturating_sub(handed)))
    }
}

/// Enforce the stall and total limits without relying on hyper polling the
/// body: when the client stops reading, hyper stops polling, so the checks in
/// `DeadlineBody::poll_frame` never run. Cutting the client socket makes the
/// blocked write fail, hyper drops the body, and the slot is released.
#[allow(clippy::too_many_arguments)]
async fn response_watchdog(
    shared: Arc<Shared>,
    watch: Arc<ConnWatch>,
    progress: Arc<Progress>,
    stall: Duration,
    total: Duration,
    peer: IpAddr,
    role: Option<Role>,
    path: String,
) {
    let tick = Duration::from_millis(500).min(stall);
    let mut tracked_acked: Option<(Option<u64>, Instant)> = None;
    loop {
        tokio::time::sleep(tick).await;
        let role = role.map(Role::as_str).unwrap_or("bypass");
        if let Some(stalled) = progress.stalled_for() {
            let now_acked = watch.bytes_acked();
            let now = Instant::now();
            let acked_changed = match tracked_acked {
                Some((prev_acked, since)) if prev_acked == now_acked => since,
                _ => {
                    tracked_acked = Some((now_acked, now));
                    now
                }
            };
            if stalled >= stall && now.saturating_duration_since(acked_changed) >= stall {
                shared.stats.client_stalls.fetch_add(1, Ordering::Relaxed);
                warn!(%peer, role, path = %log_path(&path), stalled_secs = stalled.as_secs(), "client stopped reading the response; connection cut, slot released");
                watch.cut();
                return;
            }
        } else {
            tracked_acked = None;
        }
        if progress.started.elapsed() >= total + Duration::from_secs(1) {
            warn!(%peer, role, path = %log_path(&path), "response passed the total time limit while the client was not reading; connection cut");
            watch.cut();
            return;
        }
    }
}

struct StreamGuard {
    watchdog: Option<tokio::task::JoinHandle<()>>,
    upstream: UpstreamGuard,
    permit: Option<Permit>,
    bypass: Option<OwnedSemaphorePermit>,
    watch: Arc<ConnWatch>,
    peer: IpAddr,
    role: Option<Role>,
    path: String,
    status: u16,
    started: Instant,
    clean: bool,
    stop: Option<Stop>,
    logged: bool,
}

#[derive(Clone, Copy)]
enum Stop {
    Client,
    Idle,
    Total,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        if let Some(watchdog) = self.watchdog.take() {
            watchdog.abort();
        }
        // If `watch` closed (e.g. `response_watchdog` cut a stalled client on
        // the final frame), do not treat completion as clean.
        let clean = self.clean && !self.watch.is_closed();
        if !self.logged {
            self.logged = true;
            let duration_ms = self.started.elapsed().as_millis() as u64;
            let role = self.role.map(Role::as_str).unwrap_or("bypass");
            let peer = self.peer;
            let status = self.status;
            let stop = self.stop;
            let scheduled = self.permit.is_some();
            let path = log_path(&self.path);
            if scheduled {
                if matches!(stop, Some(Stop::Idle | Stop::Total)) {
                    warn!(%peer, role, path = %path, status, duration_ms, "upstream stream timed out");
                } else if clean {
                    info!(%peer, role, path = %path, status, duration_ms, "finished");
                } else {
                    debug!(%peer, role, path = %path, status, duration_ms, "finished");
                }
            } else if matches!(stop, Some(Stop::Idle | Stop::Total)) {
                warn!(%peer, role, path = %path, status, duration_ms, "upstream stream timed out");
            }
        }
        if clean {
            self.upstream.disarm();
        } else {
            self.upstream.abort_now();
        }
        // Release the GPU/bypass slot only after the upstream socket is shut down.
        self.permit.take();
        self.bypass.take();
    }
}

#[derive(Debug)]
enum BodyError {
    Hyper(hyper::Error),
    Idle,
    Total,
    Client,
}

impl std::fmt::Display for BodyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BodyError::Hyper(err) => write!(formatter, "{err}"),
            BodyError::Idle => write!(formatter, "upstream idle timeout"),
            BodyError::Total => write!(formatter, "upstream total timeout"),
            BodyError::Client => write!(formatter, "client closed"),
        }
    }
}

impl std::error::Error for BodyError {}

impl Body for GwBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        match self.project().kind.project() {
            GwKindProj::Full { inner } => match inner.poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(never))) => match never {},
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
            GwKindProj::Stream { inner } => inner.poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.kind {
            GwKind::Full { inner } => inner.is_end_stream(),
            GwKind::Stream { inner } => inner.is_end_stream(),
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match &self.kind {
            GwKind::Full { inner } => inner.size_hint(),
            GwKind::Stream { inner } => inner.size_hint(),
        }
    }
}

impl Body for DeadlineBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let mut this = self.project();
        this.progress.polled();
        if this.watch.is_closed() {
            this.guard.clean = false;
            this.guard.stop = Some(Stop::Client);
            return Poll::Ready(Some(Err(BodyError::Client)));
        }
        let now = Instant::now();
        if now >= *this.total_deadline {
            this.guard.clean = false;
            this.guard.stop = Some(Stop::Total);
            return Poll::Ready(Some(Err(BodyError::Total)));
        }
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                *this.last_frame = now;
                this.progress.handed_at(now);
                if this.inner.is_end_stream() {
                    this.guard.clean = true;
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                this.guard.clean = true;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(err))) => {
                this.guard.clean = false;
                Poll::Ready(Some(Err(BodyError::Hyper(err))))
            }
            Poll::Pending => {
                if this.watch.poll_closed(cx).is_ready() {
                    this.guard.clean = false;
                    this.guard.stop = Some(Stop::Client);
                    return Poll::Ready(Some(Err(BodyError::Client)));
                }
                let idle_deadline = *this.last_frame + *this.idle;
                if now >= idle_deadline {
                    this.guard.clean = false;
                    this.guard.stop = Some(Stop::Idle);
                    return Poll::Ready(Some(Err(BodyError::Idle)));
                }
                if this.idle_sleep.as_mut().poll(cx).is_ready() {
                    let wake_at = idle_deadline.min(*this.total_deadline);
                    this.idle_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::from_std(wake_at));
                    if this.idle_sleep.as_mut().poll(cx).is_ready() {
                        let now = Instant::now();
                        if now >= *this.total_deadline {
                            this.guard.clean = false;
                            this.guard.stop = Some(Stop::Total);
                            return Poll::Ready(Some(Err(BodyError::Total)));
                        }
                        this.guard.clean = false;
                        this.guard.stop = Some(Stop::Idle);
                        return Poll::Ready(Some(Err(BodyError::Idle)));
                    }
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
struct ChanBody {
    rx: tokio::sync::mpsc::Receiver<Bytes>,
}

#[cfg(test)]
impl Body for ChanBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::convert::Infallible>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(bytes)) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_lines_are_rate_limited() {
        let mut stats = Stats::new();
        stats.started = Instant::now() - Duration::from_secs(20);
        let peer_a: IpAddr = "100.98.0.2".parse().unwrap();
        let peer_b: IpAddr = "100.98.0.3".parse().unwrap();
        for _ in 0..LOG_BURST {
            assert_eq!(stats.log_ok(peer_a), Some(0));
        }
        for _ in 0..5 {
            assert_eq!(stats.log_ok(peer_a), None);
        }
        // A noisy peer must not suppress another peer's refusal logs.
        assert_eq!(stats.log_ok(peer_b), Some(0));

        // A new window writes again and reports what it skipped for peer_a.
        {
            let mut limiter = stats.log_limiter.lock().unwrap();
            limiter.peers.get_mut(&peer_a).unwrap().window_start_ms = 0;
        }
        assert_eq!(stats.log_ok(peer_a), Some(5));
        assert_eq!(stats.log_ok(peer_a), Some(0));

        // Distinct peer map stays bounded at LOG_PEERS_MAX.
        for i in 0..(LOG_PEERS_MAX + 50) {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                100,
                64,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ));
            let _ = stats.log_ok(ip);
        }
        assert!(stats.log_limiter.lock().unwrap().peers.len() <= LOG_PEERS_MAX);
    }
    use crate::schedule::Snapshot;
    use http_body_util::combinators::BoxBody;
    use http_body_util::BodyExt;
    use std::sync::atomic::AtomicU64;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn test_config(
        upstream: SocketAddr,
        idle_secs: u64,
        guest_limit: usize,
        body_limit: usize,
        parallelism: usize,
    ) -> Config {
        Config {
            listen: vec!["127.0.0.1:1".parse().unwrap()],
            upstream_addr: upstream,
            upstream_authority: HeaderValue::from_str(&upstream.to_string()).unwrap(),
            idle_hold: Duration::from_secs(idle_secs),
            lend_after: Duration::from_secs(5),
            guest_queue_limit: guest_limit,
            owner_queue_limit: 8,
            parallelism,
            min_owner_reserve: crate::schedule::default_min_owner_reserve(parallelism),
            mode: Mode::Priority,
            max_connections: 64,
            max_connections_per_peer: 32,
            tailnet_only: true,
            body_limit,
            upstream_connect_timeout: Duration::from_secs(2),
            upstream_headers_timeout: Duration::from_secs(5),
            upstream_idle_timeout: Duration::from_secs(5),
            upstream_total_timeout: Duration::from_secs(10),
            drain: Duration::from_secs(5),
            client_stall: Duration::from_secs(1),
            guest_max_output_tokens: 65_536,
            warnings: Vec::new(),
            owner_logins: vec![],
            owner_node_names: vec![],
            guest_node_names: vec![],
            tailscale_socket: "/no/such/socket".into(),
            upstream_api_key: None,
            guest_tokens: vec![],
        }
    }

    fn test_role(ip: IpAddr) -> Role {
        if ip == IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2)) {
            Role::Guest
        } else {
            Role::Owner
        }
    }

    fn test_shared(
        upstream: SocketAddr,
        idle_secs: u64,
        guest_limit: usize,
        body_limit: usize,
        parallelism: usize,
    ) -> Arc<Shared> {
        let shared = Arc::new(Shared::with_identity(
            test_config(upstream, idle_secs, guest_limit, body_limit, parallelism),
            Identity::from_fn(test_role),
        ));
        shared.scheduler.spawn_pump();
        shared
    }

    async fn spawn_proxy(shared: Arc<Shared>) -> SocketAddr {
        let (addr, shutdown_tx) = spawn_proxy_with_shutdown(shared).await;
        // Keep the sender alive for the whole test: dropping it means shutdown.
        std::mem::forget(shutdown_tx);
        addr
    }

    async fn spawn_proxy_with_shutdown(
        shared: Arc<Shared>,
    ) -> (SocketAddr, tokio::sync::watch::Sender<bool>) {
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (socket, peer) = listener.accept().await.unwrap();
                let shared = Arc::clone(&shared);
                let shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    let _ = serve_socket(socket, peer, shared, shutdown).await;
                });
            }
        });
        (addr, shutdown_tx)
    }

    type MockBody = BoxBody<Bytes, hyper::Error>;

    fn full_response(status: StatusCode, body: &'static [u8]) -> Response<MockBody> {
        let bytes = Bytes::from_static(body);
        let mut response = Response::new(
            Full::new(bytes.clone())
                .map_err(|never| match never {})
                .boxed(),
        );
        *response.status_mut() = status;
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        response.headers_mut().insert(
            CONTENT_LENGTH,
            HeaderValue::from_str(&bytes.len().to_string()).unwrap(),
        );
        response
    }

    async fn bind_mock<F, Fut>(handler: Arc<F>) -> SocketAddr
    where
        F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Response<MockBody>> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let io = TokioIo::new(socket);
                    let service = service_fn(move |request| {
                        let handler = Arc::clone(&handler);
                        async move { Ok::<_, std::convert::Infallible>(handler(request).await) }
                    });
                    let _ = http1::Builder::new().serve_connection(io, service).await;
                });
            }
        });
        addr
    }

    async fn connect_from(local: SocketAddr, remote: SocketAddr) -> TcpStream {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(local).unwrap();
        socket.connect(remote).await.unwrap()
    }

    async fn exchange(remote: SocketAddr, local: Option<&str>, request: &str) -> String {
        let mut stream = match local {
            Some(local) => connect_from(local.parse().unwrap(), remote).await,
            None => TcpStream::connect(remote).await.unwrap(),
        };
        stream.set_nodelay(true).unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        loop {
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            let mut tmp = [0u8; 1024];
            let read = tokio::time::timeout_at(deadline, stream.read(&mut tmp)).await;
            let n = match read {
                Ok(Ok(n)) => n,
                _ => break,
            };
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(done) = complete_http(&buf) {
                return done;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn complete_http(buf: &[u8]) -> Option<String> {
        let end = buf.windows(4).position(|window| window == b"\r\n\r\n")?;
        let headers = std::str::from_utf8(buf.get(..end)?).ok()?;
        let length = headers.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })?;
        let start = end + 4;
        if buf.len() < start + length {
            return None;
        }
        Some(String::from_utf8_lossy(&buf[..start + length]).into_owned())
    }

    fn forwarded_for(request: &Request<Incoming>) -> String {
        request
            .headers()
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_string()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn streams_the_first_chunk_before_the_rest_exists() {
        let release = Arc::new(tokio::sync::Notify::new());
        let release_upstream = Arc::clone(&release);
        let upstream = bind_mock(Arc::new(move |_request: Request<Incoming>| {
            let release_upstream = Arc::clone(&release_upstream);
            async move {
                let (body_tx, body_rx) = tokio::sync::mpsc::channel(1);
                tokio::spawn(async move {
                    let _ = body_tx.send(Bytes::from("data: one\n\n")).await;
                    release_upstream.notified().await;
                    let _ = body_tx.send(Bytes::from("data: two\n\n")).await;
                });
                Response::new(
                    super::ChanBody { rx: body_rx }
                        .map_err(|never| match never {})
                        .boxed(),
                )
            }
        }))
        .await;
        let proxy = spawn_proxy(test_shared(upstream, 0, 4, 32 * 1024, 1)).await;
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.set_nodelay(true).unwrap();
        stream
            .write_all(
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
            )
            .await
            .unwrap();
        let mut buf = Vec::new();
        let saw_first = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let mut tmp = [0u8; 256];
                let n = stream.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break false;
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(9).any(|window| window == b"data: one") {
                    break true;
                }
            }
        })
        .await
        .expect("timed out waiting for the first chunk");
        assert!(saw_first);
        assert!(
            !buf.windows(9).any(|window| window == b"data: two"),
            "the proxy buffered the stream: {buf:?}"
        );
        release.notify_one();
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let mut tmp = [0u8; 256];
                let n = stream.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(9).any(|window| window == b"data: two") {
                    break;
                }
            }
        })
        .await;
        assert!(buf.windows(9).any(|window| window == b"data: two"));
    }

    async fn wait_for(shared: &Shared, what: &str, done: impl Fn(&Snapshot) -> bool) {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if done(&shared.scheduler.snapshot()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for: {what}"));
    }

    async fn read_to_close(stream: &mut TcpStream, within: Duration) -> Option<String> {
        let mut buf = Vec::new();
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let mut tmp = [0u8; 1024];
            match tokio::time::timeout_at(deadline, stream.read(&mut tmp)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return Some(String::from_utf8_lossy(&buf).into_owned()),
                Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
                Err(_) => return None,
            }
        }
    }

    /// Upstream mock: `/stream` answers with `total` bytes in 16 KiB chunks (or
    /// endlessly when `total` is 0); anything else gets a short 200.
    async fn bind_streaming_mock(total: usize) -> SocketAddr {
        bind_mock(Arc::new(move |request: Request<Incoming>| async move {
            if request.uri().path() != "/v1/completions" {
                return full_response(StatusCode::OK, b"ok");
            }
            let (body_tx, body_rx) = tokio::sync::mpsc::channel(4);
            tokio::spawn(async move {
                let chunk = Bytes::from(vec![b'x'; 16 * 1024]);
                let mut sent = 0;
                while total == 0 || sent < total {
                    if body_tx.send(chunk.clone()).await.is_err() {
                        break;
                    }
                    sent += chunk.len();
                }
            });
            Response::new(
                super::ChanBody { rx: body_rx }
                    .map_err(|never| match never {})
                    .boxed(),
            )
        }))
        .await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_client_that_stops_reading_loses_its_slot() {
        let upstream = bind_streaming_mock(0).await;
        let shared = test_shared(upstream, 0, 4, 32 * 1024, 1);
        let proxy = spawn_proxy(Arc::clone(&shared)).await;

        // A guest takes the only slot, then never reads its endless response.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        let mut stalled = socket.connect(proxy).await.unwrap();
        stalled
            .write_all(
                b"POST /v1/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
            )
            .await
            .unwrap();
        wait_for(&shared, "guest in flight", |s| s.inflight_guest == 1).await;

        // The owner queues behind it and is served once the stalled client is cut
        // (stall limit 1 s in the test config), without the guest closing.
        let started = tokio::time::Instant::now();
        let owner = exchange(
            proxy,
            None,
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await;
        assert!(owner.starts_with("HTTP/1.1 200"), "{owner}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(shared.scheduler.snapshot().inflight_guest, 0);
        drop(stalled);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_client_that_keeps_reading_is_not_cut() {
        const TOTAL: usize = 1024 * 1024;
        let upstream = bind_streaming_mock(TOTAL).await;
        let shared = test_shared(upstream, 0, 4, 32 * 1024, 1);
        let proxy = spawn_proxy(Arc::clone(&shared)).await;
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let mut slow = socket.connect(proxy).await.unwrap();
        slow.write_all(b"POST /v1/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            .await
            .unwrap();
        // Read 16 KiB every 50 ms (about 320 KiB/s): slow, but never stalled for a
        // whole second.
        let mut got = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(9);
        loop {
            let mut tmp = vec![0u8; 16 * 1024];
            let n = tokio::time::timeout_at(deadline, slow.read(&mut tmp))
                .await
                .expect("read timed out")
                .unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&tmp[..n]);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let text = String::from_utf8_lossy(&got);
        assert!(
            text.starts_with("HTTP/1.1 200"),
            "{}",
            &text[..text.len().min(200)]
        );
        assert!(
            text.ends_with("0\r\n\r\n"),
            "the stream was cut short ({} bytes)",
            got.len()
        );
        let body_bytes = got.iter().filter(|b| **b == b'x').count();
        assert_eq!(body_bytes, TOTAL);
    }

    #[test]
    fn control_endpoints_need_a_loopback_host() {
        let host = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(http::header::HOST, HeaderValue::from_str(value).unwrap());
            host_is_local(&headers)
        };
        assert!(host("127.0.0.1:8081"));
        assert!(host("[::1]:8081"));
        assert!(host("localhost:8081"));
        assert!(host("LOCALHOST"));
        assert!(host("localhost."));
        assert!(host("127.0.0.1"));
        assert!(!host("rebind.example:8081"));
        assert!(!host("100.98.0.1:8081"));
        assert!(!host("[::1"));
        assert!(!host("[::1]evil.com"));
        assert!(!host("[::1]:abc"));
        assert!(!host("localhost:abc"));
        assert!(!host("localhost:"));
        assert!(!host_is_local(&HeaderMap::new()));

        let mut dup = HeaderMap::new();
        dup.append(http::header::HOST, HeaderValue::from_static("localhost"));
        dup.append(http::header::HOST, HeaderValue::from_static("evil.example"));
        assert!(!host_is_local(&dup));

        let mut dup_same = HeaderMap::new();
        dup_same.append(http::header::HOST, HeaderValue::from_static("localhost"));
        dup_same.append(http::header::HOST, HeaderValue::from_static("localhost"));
        assert!(!host_is_local(&dup_same));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_lets_a_running_request_finish_and_then_closes() {
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));
        let upstream = bind_mock(Arc::new(move |request: Request<Incoming>| {
            let release_rx = Arc::clone(&release_rx);
            // Only the generation is held: the /health below can reach the
            // upstream first, and must not take the hold meant for it.
            let generation = request.uri().path() == "/v1/chat/completions";
            async move {
                let held = if generation {
                    release_rx.lock().await.take()
                } else {
                    None
                };
                if let Some(rx) = held {
                    let _ = rx.await;
                }
                full_response(StatusCode::OK, b"finished")
            }
        }))
        .await;
        let shared = test_shared(upstream, 0, 4, 32 * 1024, 1);
        let (proxy, shutdown_tx) = spawn_proxy_with_shutdown(Arc::clone(&shared)).await;

        // A keep-alive client: without the shutdown it would stay open.
        let mut running = TcpStream::connect(proxy).await.unwrap();
        running
            .write_all(b"POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}")
            .await
            .unwrap();
        wait_for(&shared, "request in flight", |s| s.inflight_owner == 1).await;
        // An idle keep-alive connection closes at once.
        let mut idle = TcpStream::connect(proxy).await.unwrap();
        idle.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut first = [0u8; 12];
        idle.read_exact(&mut first).await.unwrap();

        shutdown_tx.send(true).unwrap();
        let idle_rest = read_to_close(&mut idle, Duration::from_secs(2)).await;
        assert!(
            idle_rest.is_some(),
            "an idle connection should close on shutdown"
        );
        let early = read_to_close(&mut running, Duration::from_millis(200)).await;
        assert!(
            early.is_none(),
            "the running request must not be cut: {early:?}"
        );

        release_tx.send(()).unwrap();
        let response = read_to_close(&mut running, Duration::from_secs(2))
            .await
            .expect("the connection closes once the response is done");
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("finished"), "{response}");
        assert!(
            response.to_ascii_lowercase().contains("connection: close"),
            "{response}"
        );
        wait_for(&shared, "slot released", |s| s.inflight_owner == 0).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn owner_runs_before_a_guest_who_was_already_waiting() {
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
        let hold_rx = Arc::new(tokio::sync::Mutex::new(Some(hold_rx)));
        let order_mock = Arc::clone(&order);
        let upstream = bind_mock(Arc::new(move |request: Request<Incoming>| {
            let order_mock = Arc::clone(&order_mock);
            let hold_rx = Arc::clone(&hold_rx);
            async move {
                let who = forwarded_for(&request);
                order_mock.lock().unwrap().push(who);
                if order_mock.lock().unwrap().len() == 1 {
                    if let Some(rx) = hold_rx.lock().await.take() {
                        let _ = rx.await;
                    }
                }
                full_response(StatusCode::OK, b"ok")
            }
        }))
        .await;
        let shared = test_shared(upstream, 0, 4, 32 * 1024, 1);
        let proxy = spawn_proxy(Arc::clone(&shared)).await;

        let guest = tokio::spawn(exchange(
            proxy,
            Some("127.0.0.2:0"),
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if shared.scheduler.snapshot().inflight_guest == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("guest never became in flight");

        let owner = tokio::spawn(exchange(proxy, None, "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"));
        let guest_again = tokio::spawn(exchange(
            proxy,
            Some("127.0.0.2:0"),
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let snapshot = shared.scheduler.snapshot();
                if snapshot.owner_waiting >= 1 && snapshot.guest_waiting >= 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("owner and second guest were not both queued");

        hold_tx.send(()).unwrap();
        let guest_body = guest.await.unwrap();
        let owner_body = owner.await.unwrap();
        let guest_again_body = guest_again.await.unwrap();
        assert!(guest_body.contains("200"));
        assert!(owner_body.contains("200"));
        assert!(guest_again_body.contains("200"));
        let order = order.lock().unwrap().clone();
        assert_eq!(
            order,
            vec![
                "127.0.0.2".to_string(),
                "127.0.0.1".to_string(),
                "127.0.0.2".to_string()
            ],
            "{order:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_requests_are_forwarded_before_either_completes() {
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let barrier_mock = Arc::clone(&barrier);
        let upstream = bind_mock(Arc::new(move |_request: Request<Incoming>| {
            let barrier_mock = Arc::clone(&barrier_mock);
            async move {
                barrier_mock.wait().await;
                full_response(StatusCode::OK, b"ok")
            }
        }))
        .await;
        let shared = test_shared(upstream, 0, 4, 32 * 1024, 2);
        shared.scheduler.set_mode(Mode::Fair).unwrap();
        let proxy = spawn_proxy(shared).await;
        let first = tokio::spawn(exchange(
            proxy,
            None,
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        ));
        let second = tokio::spawn(exchange(
            proxy,
            Some("127.0.0.2:0"),
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        ));
        let first_body = first.await.unwrap();
        let second_body = second.await.unwrap();
        assert!(first_body.contains("200"), "{first_body}");
        assert!(second_body.contains("200"), "{second_body}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_bypasses_a_held_generation() {
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
        let hold_rx = Arc::new(tokio::sync::Mutex::new(Some(hold_rx)));
        let upstream = bind_mock(Arc::new(move |request: Request<Incoming>| {
            let hold_rx = Arc::clone(&hold_rx);
            async move {
                if request.uri().path() == "/health" {
                    return full_response(StatusCode::OK, b"ok");
                }
                if let Some(rx) = hold_rx.lock().await.take() {
                    let _ = rx.await;
                }
                full_response(StatusCode::OK, b"done")
            }
        }))
        .await;
        let proxy = spawn_proxy(test_shared(upstream, 0, 4, 32 * 1024, 1)).await;
        let held = tokio::spawn(exchange(proxy, None, "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let health = tokio::time::timeout(
            Duration::from_secs(1),
            exchange(
                proxy,
                None,
                "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            ),
        )
        .await
        .expect("health waited behind the generation");
        assert!(health.contains("200"));
        assert!(health.contains("ok"));
        hold_tx.send(()).unwrap();
        assert!(held.await.unwrap().contains("done"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn guest_queue_limit_returns_retry_after() {
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
        let hold_rx = Arc::new(tokio::sync::Mutex::new(Some(hold_rx)));
        let upstream = bind_mock(Arc::new(move |_request: Request<Incoming>| {
            let hold_rx = Arc::clone(&hold_rx);
            async move {
                if let Some(rx) = hold_rx.lock().await.take() {
                    let _ = rx.await;
                }
                full_response(StatusCode::OK, b"ok")
            }
        }))
        .await;
        let shared = test_shared(upstream, 0, 1, 32 * 1024, 1);
        let proxy = spawn_proxy(Arc::clone(&shared)).await;
        let first = tokio::spawn(exchange(
            proxy,
            Some("127.0.0.2:0"),
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if shared.scheduler.snapshot().inflight_guest == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let second = tokio::spawn(exchange(
            proxy,
            Some("127.0.0.2:0"),
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if shared.scheduler.snapshot().guest_waiting >= 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let third = exchange(
            proxy,
            Some("127.0.0.2:0"),
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await;
        assert!(third.contains("429"), "{third}");
        assert!(third.to_ascii_lowercase().contains("retry-after: 60"));
        hold_tx.send(()).unwrap();
        let _ = first.await;
        let _ = second.await;
    }

    fn recording_mock(
        seen: Arc<std::sync::Mutex<Vec<String>>>,
    ) -> impl Fn(
        Request<Incoming>,
    )
        -> std::pin::Pin<Box<dyn std::future::Future<Output = Response<MockBody>> + Send>>
           + Send
           + Sync
           + 'static {
        move |request: Request<Incoming>| {
            seen.lock().unwrap().push(format!(
                "{} {} {}",
                forwarded_for(&request),
                request.method(),
                request.uri().path()
            ));
            Box::pin(async move { full_response(StatusCode::OK, b"ok") })
        }
    }

    fn status_of(response: &str) -> u16 {
        response
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or(0)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn guests_reach_only_the_inference_routes() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let upstream = bind_mock(Arc::new(recording_mock(Arc::clone(&seen)))).await;
        let shared = test_shared(upstream, 0, 4, 2048, 1);
        let proxy = spawn_proxy(Arc::clone(&shared)).await;
        let guest = Some("127.0.0.2:0");
        let ask = |method: &'static str, path: &'static str, from: Option<&'static str>| async move {
            let body = if method == "POST" {
                "Content-Length: 2\r\n\r\n{}"
            } else {
                "\r\n"
            };
            status_of(
                &exchange(
                    proxy,
                    from,
                    &format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{body}"
            ),
                )
                .await,
            )
        };
        for (method, path) in [
            ("GET", "/api/monitor"),
            ("GET", "/api/logs/stream"),
            ("GET", "/slots"),
            ("GET", "/metrics"),
            ("POST", "/unload"),
            ("POST", "/sleep"),
            ("POST", "/models/load"),
            ("POST", "/v1/vram"),
            ("POST", "/api/totals-reset"),
            ("GET", "/"),
            ("DELETE", "/v1/chat/completions"),
        ] {
            assert_eq!(ask(method, path, guest).await, 404, "guest {method} {path}");
        }
        for (method, path) in [
            ("POST", "/v1/chat/completions"),
            ("POST", "/v1/chat/completions/"),
            ("POST", "/api/show"),
            ("GET", "/models"),
            ("GET", "/models/qwen4-35b-a3b"),
        ] {
            assert_eq!(ask(method, path, guest).await, 200, "guest {method} {path}");
        }
        // The owner keeps every route.
        assert_eq!(ask("GET", "/api/monitor", None).await, 200);
        assert_eq!(ask("POST", "/unload", None).await, 200);

        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            seen,
            vec![
                "127.0.0.2 POST /v1/chat/completions",
                "127.0.0.2 POST /v1/chat/completions/",
                "127.0.0.2 POST /api/show",
                "127.0.0.2 GET /models",
                "127.0.0.2 GET /models/qwen4-35b-a3b",
                "127.0.0.1 GET /api/monitor",
                "127.0.0.1 POST /unload",
            ]
        );
        assert_eq!(shared.stats.refused_guest_route.load(Ordering::Relaxed), 11);
        // Only the two GPU generation POSTs consume GPU scheduler slots;
        // `/api/show`, `/models`, and `/models/*` use the dedicated non-GPU pool.
        assert_eq!(shared.stats.admitted_guest.load(Ordering::Relaxed), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn guest_tokens_gate_guests_and_upstream_key_replaces_credentials() {
        let seen_auth: Arc<std::sync::Mutex<Vec<Option<String>>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&seen_auth);
        let upstream = bind_mock(Arc::new(move |request: Request<Incoming>| {
            let seen = Arc::clone(&seen);
            async move {
                seen.lock().unwrap().push(
                    request
                        .headers()
                        .get(AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string),
                );
                full_response(StatusCode::OK, b"{}")
            }
        }))
        .await;
        let mut shared = Shared::with_identity(
            test_config(upstream, 0, 4, 2048, 1),
            Identity::from_fn(test_role),
        );
        shared.config.upstream_api_key = Some("upstream-secret".into());
        shared.config.guest_tokens = vec![("guest-one".into(), "guest-one-token-1234".into())];
        let shared = Arc::new(shared);
        shared.scheduler.spawn_pump();
        let proxy = spawn_proxy(Arc::clone(&shared)).await;
        let guest = Some("127.0.0.2:0");
        let ask = |extra: &'static str, from: Option<&'static str>| async move {
            status_of(
                &exchange(
                    proxy,
                    from,
                    &format!(
                        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\n{extra}Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                    ),
                )
                .await,
            )
        };
        // No token or a wrong token: 401.
        assert_eq!(ask("", guest).await, 401);
        assert_eq!(
            ask("Authorization: Bearer guest-one-token-9999\r\n", guest).await,
            401
        );
        // Valid token (Bearer and x-api-key forms) reaches the upstream,
        // which only ever sees the configured upstream key.
        assert_eq!(
            ask("Authorization: Bearer guest-one-token-1234\r\n", guest).await,
            200
        );
        assert_eq!(
            ask("x-api-key: guest-one-token-1234\r\n", guest).await,
            200
        );
        // The owner needs no guest token.
        assert_eq!(ask("", None).await, 200);
        assert_eq!(
            shared.stats.refused_guest_token.load(Ordering::Relaxed),
            2
        );
        assert_eq!(
            *seen_auth.lock().unwrap(),
            vec![
                Some("Bearer upstream-secret".to_string()),
                Some("Bearer upstream-secret".to_string()),
                Some("Bearer upstream-secret".to_string()),
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn guest_queue_endpoint_is_token_checked_and_page_served() {
        let upstream = bind_mock(Arc::new(recording_mock(Arc::new(std::sync::Mutex::new(
            Vec::new(),
        ))))).await;
        let mut shared = Shared::with_identity(
            test_config(upstream, 0, 4, 2048, 1),
            Identity::from_fn(test_role),
        );
        shared.config.guest_tokens = vec![("guest-one".into(), "guest-one-token-1234".into())];
        let shared = Arc::new(shared);
        shared.scheduler.spawn_pump();
        let proxy = spawn_proxy(Arc::clone(&shared)).await;
        let guest = Some("127.0.0.2:0");
        let ask = |extra: &'static str, from: Option<&'static str>| async move {
            exchange(
                proxy,
                from,
                &format!(
                    "GET /gateway/queue HTTP/1.1\r\nHost: localhost\r\n{extra}Connection: close\r\n\r\n"
                ),
            )
            .await
        };
        // Guest without / with a wrong token: 401, and no queue data leaks.
        assert_eq!(status_of(&ask("", guest).await), 401);
        assert_eq!(
            status_of(&ask("Authorization: Bearer wrong-token-value\r\n", guest).await),
            401
        );
        // Valid guest token: 200 with guest-relevant fields only.
        let ok = ask("Authorization: Bearer guest-one-token-1234\r\n", guest).await;
        assert_eq!(status_of(&ok), 200, "{ok}");
        assert!(ok.contains("\"guest_waiting\":0"), "{ok}");
        assert!(ok.contains("\"parallelism\":1"), "{ok}");
        assert!(!ok.contains("\"admitted_owner\""), "{ok}");
        // Loopback needs no token.
        assert_eq!(status_of(&ask("", None).await), 200);
        // The status page is served to anyone; it holds no data itself.
        let page = exchange(
            proxy,
            guest,
            "GET /gateway/queue.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status_of(&page), 200);
        assert!(page.contains("/gateway/queue"), "{page}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn web_pages_cannot_act_as_the_owner() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let upstream = bind_mock(Arc::new(recording_mock(Arc::clone(&seen)))).await;
        let shared = test_shared(upstream, 0, 4, 2048, 1);
        let proxy = spawn_proxy(Arc::clone(&shared)).await;
        let ask = |method: &'static str, path: &'static str, extra: &'static str| async move {
            let body = if method == "POST" {
                "Content-Length: 2\r\n\r\n{}"
            } else {
                "\r\n"
            };
            status_of(
                &exchange(
                    proxy,
                    None,
                    &format!("{method} {path} HTTP/1.1\r\n{extra}Connection: close\r\n{body}"),
                )
                .await,
            )
        };
        for (method, path, extra) in [
            (
                "POST",
                "/v1/chat/completions",
                "Host: localhost:8081\r\nOrigin: https://attacker.example\r\n",
            ),
            (
                "POST",
                "/v1/chat/completions",
                "Host: localhost:8081\r\nOrigin: null\r\n",
            ),
            (
                "POST",
                "/v1/chat/completions",
                "Host: attacker.example:8081\r\n",
            ),
            ("GET", "/api/monitor", "Host: attacker.example:8081\r\n"),
            ("GET", "/slots", "Host: rebind.attacker.example\r\n"),
            (
                "GET",
                "/v1/models",
                "Host: localhost\r\nOrigin: http://attacker.example:8081\r\n",
            ),
            (
                "POST",
                "/v1/chat/completions",
                "Host: localhost\r\nHost: attacker.example\r\n",
            ),
            (
                "POST",
                "/v1/chat/completions",
                "Host: 127.0.0.1:8081\r\nOrigin: http://127.0.0.1.attacker.example\r\n",
            ),
        ] {
            assert_eq!(
                ask(method, path, extra).await,
                403,
                "{method} {path} {extra:?}"
            );
        }
        for (method, path, extra) in [
            ("POST", "/v1/chat/completions", "Host: 127.0.0.1:8081\r\n"),
            ("POST", "/v1/chat/completions", "Host: [::1]:8081\r\n"),
            (
                "POST",
                "/v1/chat/completions",
                "Host: localhost\r\nOrigin: http://localhost:3000\r\n",
            ),
            (
                "POST",
                "/v1/chat/completions",
                "Host: localhost\r\nOrigin: http://127.0.0.1:5173/\r\n",
            ),
            (
                "POST",
                "/v1/chat/completions",
                "Host: localhost\r\nOrigin: app://obsidian.md\r\n",
            ),
            ("GET", "/slots", "Host: localhost.\r\n"),
        ] {
            assert_eq!(
                ask(method, path, extra).await,
                200,
                "{method} {path} {extra:?}"
            );
        }
        // A diagnostics GET takes no body.
        assert_eq!(
            ask(
                "GET",
                "/health",
                "Host: localhost\r\nContent-Length: 2\r\n\r\n{}"
            )
            .await,
            400
        );
        assert_eq!(seen.lock().unwrap().len(), 6);
        assert_eq!(shared.stats.refused_web_page.load(Ordering::Relaxed), 8);
        assert_eq!(shared.stats.admitted_owner.load(Ordering::Relaxed), 5);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn replaces_spoofed_forwarding_headers_and_rejects_absolute_urls() {
        let seen = Arc::new(std::sync::Mutex::new(String::new()));
        let seen_mock = Arc::clone(&seen);
        let upstream = bind_mock(Arc::new(move |request: Request<Incoming>| {
            let seen_mock = Arc::clone(&seen_mock);
            async move {
                *seen_mock.lock().unwrap() = forwarded_for(&request);
                assert!(request.headers().get("accept-encoding").is_none());
                full_response(StatusCode::OK, b"ok")
            }
        }))
        .await;
        let proxy = spawn_proxy(test_shared(upstream, 0, 4, 2048, 1)).await;
        let response = exchange(
            proxy,
            None,
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nAccept-Encoding: gzip\r\nX-Forwarded-For: 1.2.3.4\r\nConnection: close\r\n\r\n{}",
        )
        .await;
        assert!(response.contains("200"), "{response}");
        assert_eq!(seen.lock().unwrap().as_str(), "127.0.0.1");

        let rejected = exchange(
            proxy,
            None,
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(rejected.contains("400"), "{rejected}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oversized_body_is_rejected_and_the_next_request_still_works() {
        let upstream = bind_mock(Arc::new(|request: Request<Incoming>| async move {
            if request.uri().path() == "/health" {
                full_response(StatusCode::OK, b"ok")
            } else {
                full_response(StatusCode::OK, b"nope")
            }
        }))
        .await;
        let proxy = spawn_proxy(test_shared(upstream, 0, 4, 1024, 1)).await;
        let mut big = String::from("POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2048\r\nConnection: close\r\n\r\n");
        big.push_str(&"x".repeat(2048));
        let rejected = exchange(proxy, None, &big).await;
        assert!(rejected.contains("413"), "{rejected}");
        let health = exchange(
            proxy,
            None,
            "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(health.contains("ok"), "{health}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn disconnect_while_queued_frees_the_slot() {
        let hits = Arc::new(AtomicU64::new(0));
        let hits_mock = Arc::clone(&hits);
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
        let hold_rx = Arc::new(tokio::sync::Mutex::new(Some(hold_rx)));
        let upstream = bind_mock(Arc::new(move |_request: Request<Incoming>| {
            let hits_mock = Arc::clone(&hits_mock);
            let hold_rx = Arc::clone(&hold_rx);
            async move {
                hits_mock.fetch_add(1, Ordering::SeqCst);
                if let Some(rx) = hold_rx.lock().await.take() {
                    let _ = rx.await;
                }
                full_response(StatusCode::OK, b"ok")
            }
        }))
        .await;
        let shared = test_shared(upstream, 0, 4, 32 * 1024, 1);
        let proxy = spawn_proxy(Arc::clone(&shared)).await;
        let owner = tokio::spawn(exchange(proxy, None, "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if shared.scheduler.snapshot().inflight_owner == 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let mut guest = connect_from("127.0.0.2:0".parse().unwrap(), proxy).await;
        guest
            .write_all(
                b"POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if shared.scheduler.snapshot().guest_waiting >= 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        drop(guest);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if shared.scheduler.snapshot().guest_waiting == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("queued guest was not dropped after disconnect");
        hold_tx.send(()).unwrap();
        let _ = owner.await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mode_switches_live_and_refuses_browsers_and_bad_input() {
        let upstream = bind_mock(Arc::new(|_request: Request<Incoming>| async move {
            full_response(StatusCode::OK, b"ok")
        }))
        .await;
        let shared = test_shared(upstream, 0, 4, 32 * 1024, 2);
        let proxy = spawn_proxy(Arc::clone(&shared)).await;

        let read = exchange(
            proxy,
            None,
            "GET /gateway/mode HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            read.contains("200") && read.contains(r#""mode":"priority""#),
            "{read}"
        );

        let browser = exchange(proxy, None, "POST /gateway/mode HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nOrigin: http://evil.example\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"mode\":\"fair\"}").await;
        assert!(browser.contains("403"), "{browser}");
        let no_token = exchange(proxy, None, "POST /gateway/mode HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"mode\":\"fair\"}").await;
        assert!(no_token.contains("403"), "{no_token}");
        let wrong_token = exchange(proxy, None, "POST /gateway/mode HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nX-Gateway-Token: test-tokem\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"mode\":\"fair\"}").await;
        assert!(wrong_token.contains("403"), "{wrong_token}");
        let plain = exchange(proxy, None, "POST /gateway/mode HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nX-Gateway-Token: test-token\r\nContent-Type: text/plain\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"mode\":\"fair\"}").await;
        assert!(plain.contains("415"), "{plain}");
        let unknown = exchange(proxy, None, "POST /gateway/mode HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nX-Gateway-Token: test-token\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"mode\":\"fast\"}").await;
        assert!(unknown.contains("400"), "{unknown}");
        assert_eq!(shared.scheduler.snapshot().mode, Mode::Priority);

        let set = exchange(proxy, None, "POST /gateway/mode HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nX-Gateway-Token: test-token\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"mode\":\"fair\"}").await;
        assert!(set.contains("200"), "{set}");
        assert!(
            set.contains(r#""mode":"fair""#) && set.contains(r#""previous":"priority""#),
            "{set}"
        );
        assert_eq!(shared.scheduler.snapshot().mode, Mode::Fair);

        let status = exchange(
            proxy,
            None,
            "GET /gateway/status HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(status.contains(r#""mode":"fair""#), "{status}");
    }

    #[derive(Default)]
    struct Gates {
        open: bool,
        held: Vec<tokio::sync::oneshot::Sender<()>>,
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fair_mode_lends_the_idle_slot_and_hands_it_back_to_the_guest() {
        let gates = Arc::new(std::sync::Mutex::new(Gates::default()));
        let gates_mock = Arc::clone(&gates);
        let upstream = bind_mock(Arc::new(move |_request: Request<Incoming>| {
            let gates_mock = Arc::clone(&gates_mock);
            async move {
                let wait = {
                    let mut gates = gates_mock.lock().unwrap();
                    if gates.open {
                        None
                    } else {
                        let (tx, rx) = tokio::sync::oneshot::channel();
                        gates.held.push(tx);
                        Some(rx)
                    }
                };
                if let Some(rx) = wait {
                    let _ = rx.await;
                }
                full_response(StatusCode::OK, b"ok")
            }
        }))
        .await;
        let shared = test_shared(upstream, 3600, 4, 32 * 1024, 2);
        shared.scheduler.set_mode(Mode::Fair).unwrap();
        let proxy = spawn_proxy(Arc::clone(&shared)).await;
        let request = "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        let wait_for = |check: fn(&crate::schedule::Snapshot) -> bool, what: &'static str| {
            let shared = Arc::clone(&shared);
            async move {
                tokio::time::timeout(Duration::from_secs(2), async {
                    while !check(&shared.scheduler.snapshot()) {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect(what);
            }
        };

        let mut tasks = vec![
            tokio::spawn(exchange(proxy, None, request)),
            tokio::spawn(exchange(proxy, None, request)),
        ];
        wait_for(
            |s| s.inflight_owner == 2,
            "the idle guest slot was not lent to the owner",
        )
        .await;

        tasks.push(tokio::spawn(exchange(proxy, Some("127.0.0.2:0"), request)));
        wait_for(|s| s.guest_waiting == 1, "guest never queued").await;
        tasks.push(tokio::spawn(exchange(proxy, None, request)));
        wait_for(|s| s.owner_waiting == 1, "third owner request never queued").await;

        // Admission comes before the upstream sees the request: wait until
        // both owner requests are held there.
        tokio::time::timeout(Duration::from_secs(2), async {
            while gates.lock().unwrap().held.len() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the upstream never held both owner requests");
        let first = gates.lock().unwrap().held.remove(0);
        first.send(()).unwrap();
        wait_for(
            |s| s.inflight_owner == 1 && s.inflight_guest == 1 && s.owner_waiting == 1,
            "the freed slot did not go back to the guest",
        )
        .await;

        {
            let mut gates = gates.lock().unwrap();
            gates.open = true;
            for tx in gates.held.drain(..) {
                let _ = tx.send(());
            }
        }
        for task in tasks {
            assert!(task.await.unwrap().contains("200"));
        }
    }

    #[test]
    fn status_is_local_only() {
        assert!(peer_is_local("127.0.0.1".parse().unwrap()));
        assert!(peer_is_local("::1".parse().unwrap()));
        assert!(peer_is_local("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!peer_is_local("100.98.0.2".parse().unwrap()));
    }

    #[derive(Clone, Default)]
    struct CaptureWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureWriter {
        type Writer = CaptureWriter;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn capture_logs(f: impl FnOnce()) -> String {
        let writer = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let bytes = writer.0.lock().unwrap().clone();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    struct AbortFlag(Arc<std::sync::atomic::AtomicBool>);

    impl Drop for AbortFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    async fn setup_deadline_body(
        raw_response: &'static [u8],
    ) -> (
        DeadlineBody,
        hyper::client::conn::http1::SendRequest<Full<Bytes>>,
        Arc<Shared>,
        Arc<std::sync::atomic::AtomicBool>,
        tokio::sync::oneshot::Receiver<bool>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (peer_eof_tx, peer_eof_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 512];
            let _ = socket.read(&mut req_buf).await;
            let _ = socket.write_all(raw_response).await;
            let mut eof_buf = [0u8; 1];
            let saw_eof = tokio::select! {
                res = socket.read(&mut eof_buf) => matches!(res, Ok(0) | Err(_)),
                _ = release_rx => false,
            };
            let _ = peer_eof_tx.send(saw_eof);
        });

        let (stream, killer) = dial_upstream(addr, Duration::from_secs(2)).await.unwrap();
        let io = TokioIo::new(stream);
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake::<_, Full<Bytes>>(io)
                .await
                .unwrap();
        let _drive_conn = tokio::spawn(async move {
            let _ = connection.await;
        });

        let request = Request::builder()
            .method(Method::POST)
            .uri("/v1/chat/completions")
            .header(HOST, addr.to_string())
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = sender.send_request(request).await.unwrap();
        let status = response.status().as_u16();
        let incoming = response.into_body();

        let shared = test_shared(addr, 0, 4, 32 * 1024, 1);
        let watch = ConnWatch::new();
        let reservation = shared.scheduler.try_reserve(Role::Owner).unwrap();
        let permit = reservation.admit(&watch).await.unwrap();

        let conn_aborted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let abort_guard = AbortFlag(Arc::clone(&conn_aborted));
        let sentinel_conn = tokio::spawn(async move {
            let _guard = abort_guard;
            std::future::pending::<()>().await;
        });

        let clean = incoming.is_end_stream();
        let now = Instant::now();
        let mut upstream_guard = UpstreamGuard::new(killer);
        upstream_guard.set_connection(sentinel_conn);
        let body = DeadlineBody {
            inner: incoming,
            guard: StreamGuard {
                watchdog: None,
                upstream: upstream_guard,
                permit: Some(permit),
                bypass: None,
                watch: Arc::clone(&watch),
                peer: "127.0.0.1".parse().unwrap(),
                role: Some(Role::Owner),
                path: "/v1/chat/completions".to_string(),
                status,
                started: now,
                clean,
                stop: None,
                logged: false,
            },
            watch,
            idle: Duration::from_secs(5),
            last_frame: now,
            idle_sleep: Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(
                now + Duration::from_secs(5),
            ))),
            total_deadline: now + Duration::from_secs(10),
            progress: Progress::with_started(now),
        };

        (body, sender, shared, conn_aborted, peer_eof_rx, release_tx)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fixed_length_completion_marks_guard_clean_without_aborting_upstream() {
        let (mut body, _sender, shared, conn_aborted, peer_eof_rx, release_tx) =
            setup_deadline_body(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;

        assert!(!body.is_end_stream());
        assert!(!body.guard.clean);

        let frame = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
            .await
            .expect("expected data frame")
            .expect("expected ok frame");
        assert_eq!(frame.into_data().unwrap().as_ref(), b"hello");
        assert!(body.is_end_stream());
        assert!(body.guard.clean);

        // Drop without polling again, matching hyper's h1 dispatch when
        // body.is_end_stream() turns true after the final Content-Length frame.
        let logs = capture_logs(|| drop(body));
        tokio::time::sleep(Duration::from_millis(20)).await;

        assert!(
            logs.contains("INFO") && logs.contains("finished"),
            "expected INFO finished log, got: {logs}"
        );
        assert!(
            !conn_aborted.load(Ordering::SeqCst),
            "clean completion must not abort upstream connection task"
        );
        assert_eq!(shared.scheduler.snapshot().inflight_owner, 0);

        let _ = release_tx.send(());
        let saw_eof_before_release = peer_eof_rx.await.unwrap();
        assert!(
            !saw_eof_before_release,
            "clean completion must not tear down upstream socket via killer"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn empty_fixed_length_response_marks_guard_clean_without_polling() {
        let (body, _sender, shared, conn_aborted, peer_eof_rx, release_tx) =
            setup_deadline_body(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;

        assert!(body.is_end_stream());
        assert!(body.guard.clean);

        // Drop without ever polling poll_frame, matching hyper's h1 dispatch for
        // zero-length bodies.
        let logs = capture_logs(|| drop(body));
        tokio::time::sleep(Duration::from_millis(20)).await;

        assert!(
            logs.contains("INFO") && logs.contains("finished"),
            "expected INFO finished log, got: {logs}"
        );
        assert!(
            !conn_aborted.load(Ordering::SeqCst),
            "empty clean response must not abort upstream connection task"
        );
        assert_eq!(shared.scheduler.snapshot().inflight_owner, 0);

        let _ = release_tx.send(());
        let saw_eof_before_release = peer_eof_rx.await.unwrap();
        assert!(
            !saw_eof_before_release,
            "empty clean response must not tear down upstream socket via killer"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fixed_length_mid_stream_drop_aborts_upstream_and_releases_permit() {
        let (mut body, _sender, shared, conn_aborted, peer_eof_rx, _release_tx) =
            setup_deadline_body(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello").await;

        let frame = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
            .await
            .expect("expected partial data frame")
            .expect("expected ok frame");
        assert_eq!(frame.into_data().unwrap().as_ref(), b"hello");
        assert!(!body.is_end_stream());
        assert!(!body.guard.clean);

        let logs = capture_logs(|| drop(body));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !conn_aborted.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("mid-stream drop must abort upstream connection task");

        assert!(
            logs.contains("DEBUG") && logs.contains("finished") && !logs.contains("INFO"),
            "expected DEBUG finished log (not INFO), got: {logs}"
        );
        assert_eq!(shared.scheduler.snapshot().inflight_owner, 0);

        let saw_eof = tokio::time::timeout(Duration::from_secs(2), peer_eof_rx)
            .await
            .expect("upstream should observe socket shutdown")
            .unwrap();
        assert!(
            saw_eof,
            "mid-stream drop must shut down upstream socket via killer"
        );
    }

    fn json_of(response: &str) -> serde_json::Value {
        let (_, body) = response
            .split_once("\r\n\r\n")
            .expect("http response has header/body separator");
        serde_json::from_str(body).unwrap_or_else(|err| panic!("invalid json ({err}): {body}"))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn parallelism_endpoint_updates_live_and_status_exposes_new_fields() {
        let upstream = bind_mock(Arc::new(|_request: Request<Incoming>| async move {
            full_response(StatusCode::OK, b"ok")
        }))
        .await;
        let mut cfg = test_config(upstream, 0, 4, 32 * 1024, 4);
        cfg.min_owner_reserve = 2;
        cfg.mode = Mode::Fair;
        let shared = Arc::new(Shared::with_identity(cfg, Identity::from_fn(test_role)));
        shared.scheduler.spawn_pump();
        let proxy = spawn_proxy(Arc::clone(&shared)).await;

        // Status exposes parallelism, queue limits, min_owner_reserve, and client_stalls.
        let status = exchange(
            proxy,
            None,
            "GET /gateway/status HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status_of(&status), 200, "{status}");
        let status_json = json_of(&status);
        assert_eq!(status_json["parallelism"], 4);
        assert_eq!(status_json["owner_queue_limit"], 8);
        assert_eq!(status_json["guest_queue_limit"], 4);
        assert_eq!(status_json["min_owner_reserve"], 2);
        assert_eq!(status_json["client_stalls"], 0);
        assert_eq!(status_json["mode"], "fair");

        // Origin is rejected on GET /gateway/status, GET /gateway/mode, and GET/POST /gateway/parallelism.
        for req in [
            "GET /gateway/status HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nOrigin: http://evil.example\r\nConnection: close\r\n\r\n",
            "GET /gateway/mode HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nOrigin: http://evil.example\r\nConnection: close\r\n\r\n",
            "GET /gateway/parallelism HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nOrigin: http://evil.example\r\nConnection: close\r\n\r\n",
            "POST /gateway/parallelism HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nOrigin: http://evil.example\r\nX-Gateway-Token: test-token\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"parallelism\":2}",
        ] {
            let res = exchange(proxy, None, req).await;
            assert_eq!(status_of(&res), 403, "{req} -> {res}");
        }

        // Non-local Host or duplicate Host is rejected with 404.
        for req in [
            "GET /gateway/parallelism HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
            "GET /gateway/parallelism HTTP/1.1\r\nHost: localhost\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
            "GET /gateway/parallelism HTTP/1.1\r\nHost: [::1]evil.example\r\nConnection: close\r\n\r\n",
        ] {
            let res = exchange(proxy, None, req).await;
            assert_eq!(status_of(&res), 404, "{req} -> {res}");
        }

        // GET /gateway/parallelism returns current parallelism and mode.
        let get = exchange(
            proxy,
            None,
            "GET /gateway/parallelism HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status_of(&get), 200, "{get}");
        let get_json = json_of(&get);
        assert_eq!(get_json["parallelism"], 4);
        assert_eq!(get_json["mode"], "fair");

        // Auth, content-type, and validation failures on POST /gateway/parallelism.
        let no_token = exchange(
            proxy,
            None,
            "POST /gateway/parallelism HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"parallelism\":8}",
        )
        .await;
        assert_eq!(status_of(&no_token), 403, "{no_token}");

        let plain = exchange(
            proxy,
            None,
            "POST /gateway/parallelism HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nX-Gateway-Token: test-token\r\nContent-Type: text/plain\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"parallelism\":8}",
        )
        .await;
        assert_eq!(status_of(&plain), 415, "{plain}");

        for bad_body in [
            r#"{"parallelism":0}"#,
            r#"{"parallelism":-1}"#,
            r#"{"parallelism":1.5}"#,
            r#"{"parallelism":"8"}"#,
            r#"{}"#,
        ] {
            let req = format!(
                "POST /gateway/parallelism HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nX-Gateway-Token: test-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_body}",
                bad_body.len()
            );
            let res = exchange(proxy, None, &req).await;
            assert_eq!(status_of(&res), 400, "{bad_body} -> {res}");
        }

        // Valid live update 4 -> 8.
        let up = exchange(
            proxy,
            None,
            "POST /gateway/parallelism HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nX-Gateway-Token: test-token\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"parallelism\":8}",
        )
        .await;
        assert_eq!(status_of(&up), 200, "{up}");
        let up_json = json_of(&up);
        assert_eq!(up_json["parallelism"], 8);
        assert_eq!(up_json["previous"], 4);
        assert_eq!(up_json["mode"], "fair");

        // `/gateway/mode` reflects live parallelism too.
        let mode_get = exchange(
            proxy,
            None,
            "GET /gateway/mode HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(json_of(&mode_get)["parallelism"], 8);

        // Shrinking to 1 falls back from fair -> priority.
        let down = exchange(
            proxy,
            None,
            "POST /gateway/parallelism HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nX-Gateway-Token: test-token\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"parallelism\":1}",
        )
        .await;
        assert_eq!(status_of(&down), 200, "{down}");
        let down_json = json_of(&down);
        assert_eq!(down_json["parallelism"], 1);
        assert_eq!(down_json["previous"], 8);
        assert_eq!(down_json["mode"], "priority");
        assert_eq!(shared.scheduler.parallelism(), 1);
        assert_eq!(shared.scheduler.mode(), Mode::Priority);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn non_gpu_routes_skip_gpu_slots_and_guests_cannot_bypass_origin_or_route_checks() {
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
        let hold_rx = Arc::new(tokio::sync::Mutex::new(Some(hold_rx)));
        let upstream = bind_mock(Arc::new(move |request: Request<Incoming>| {
            let hold_rx = Arc::clone(&hold_rx);
            async move {
                if request.uri().path() == "/v1/chat/completions"
                    && *request.method() == Method::POST
                {
                    if let Some(rx) = hold_rx.lock().await.take() {
                        let _ = rx.await;
                    }
                    return full_response(StatusCode::OK, b"generated");
                }
                full_response(StatusCode::OK, b"non-gpu-ok")
            }
        }))
        .await;
        let shared = test_shared(upstream, 0, 4, 32 * 1024, 1);
        let proxy = spawn_proxy(Arc::clone(&shared)).await;

        // Hold the sole GPU slot with an owner generation.
        let held = tokio::spawn(exchange(
            proxy,
            None,
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        ));
        wait_for(&shared, "owner generation in flight", |s| {
            s.inflight_owner == 1
        })
        .await;

        // Owner UI/SSE/metadata/tokenization/OPTIONS routes bypass GPU slots.
        for req in [
            "GET /api/logs/stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            "GET /api/state/stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            "GET /api/monitor HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            "GET /web/app.js HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            "POST /v1/messages/count_tokens HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            "POST /tokenize HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            "OPTIONS /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        ] {
            let res = tokio::time::timeout(Duration::from_secs(1), exchange(proxy, None, req))
                .await
                .unwrap_or_else(|_| panic!("owner non-GPU route waited on GPU slot: {req}"));
            assert_eq!(status_of(&res), 200, "{req} -> {res}");
            assert!(res.contains("non-gpu-ok"), "{res}");
        }

        // Guest allowed non-GPU routes also bypass GPU slots.
        for req in [
            "POST /v1/messages/count_tokens HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            "POST /tokenize HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            "GET /models HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            "OPTIONS /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        ] {
            let res = tokio::time::timeout(
                Duration::from_secs(1),
                exchange(proxy, Some("127.0.0.2:0"), req),
            )
            .await
            .unwrap_or_else(|_| panic!("guest non-GPU route waited on GPU slot: {req}"));
            assert_eq!(status_of(&res), 200, "{req} -> {res}");
        }

        // Guest browser cross-origin request is refused with 403 even on bypassed/inference routes.
        for req in [
            "GET /health HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n",
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        ] {
            let res = exchange(proxy, Some("127.0.0.2:0"), req).await;
            assert_eq!(status_of(&res), 403, "{req} -> {res}");
        }

        // Guest cannot reach /slots or /metrics even though they are bypassed for owner.
        for path in ["/slots", "/metrics"] {
            let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let res = exchange(proxy, Some("127.0.0.2:0"), &req).await;
            assert_eq!(status_of(&res), 404, "{path} -> {res}");
        }

        hold_tx.send(()).unwrap();
        assert!(held.await.unwrap().contains("generated"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn guest_generation_hardening_rejects_encoding_and_bad_json_and_offloads_large_bodies() {
        let received = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let received_mock = Arc::clone(&received);
        let upstream = bind_mock(Arc::new(move |request: Request<Incoming>| {
            let received_mock = Arc::clone(&received_mock);
            async move {
                let bytes = request.into_body().collect().await.unwrap().to_bytes();
                received_mock.lock().unwrap().push(bytes.to_vec());
                full_response(StatusCode::OK, b"ok")
            }
        }))
        .await;
        let shared = test_shared(upstream, 0, 4, 2 * 1024 * 1024, 1);
        let proxy = spawn_proxy(Arc::clone(&shared)).await;

        // Content-Encoding on guest generation POST -> 415.
        let gzip = exchange(
            proxy,
            Some("127.0.0.2:0"),
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await;
        assert_eq!(status_of(&gzip), 415, "{gzip}");

        // Invalid JSON, BOM, and non-object JSON on guest generation POST -> 400.
        for bad in [b"{not-json".as_slice(), b"\xEF\xBB\xBF{}", b"[1,2,3]"] {
            let mut stream = connect_from("127.0.0.2:0".parse().unwrap(), proxy).await;
            let head = format!(
                "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bad.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(bad).await.unwrap();
            let resp = read_to_close(&mut stream, Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(status_of(&resp), 400, "{resp}");
        }
        assert!(
            received.lock().unwrap().is_empty(),
            "rejected guest bodies must never reach upstream"
        );

        // Large (> 256 KiB) guest generation body triggers spawn_blocking offload and caps max_tokens.
        let pad = "a".repeat(CAP_OFFLOAD_THRESHOLD + 4096);
        let large_body = format!(r#"{{"messages":[{{"role":"user","content":"{pad}"}}]}}"#);
        let mut stream = connect_from("127.0.0.2:0".parse().unwrap(), proxy).await;
        let head = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            large_body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(large_body.as_bytes()).await.unwrap();
        let resp = read_to_close(&mut stream, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(status_of(&resp), 200, "{resp}");
        let forwarded = received.lock().unwrap().pop().unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&forwarded).unwrap();
        assert_eq!(parsed["max_tokens"], 65_536);
        assert_eq!(shared.stats.guest_output_capped.load(Ordering::Relaxed), 1);

        // Owner large body is forwarded verbatim without capping.
        let mut owner = TcpStream::connect(proxy).await.unwrap();
        owner.write_all(head.as_bytes()).await.unwrap();
        owner.write_all(large_body.as_bytes()).await.unwrap();
        let owner_resp = read_to_close(&mut owner, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(status_of(&owner_resp), 200, "{owner_resp}");
        let owner_forwarded = received.lock().unwrap().pop().unwrap();
        assert_eq!(owner_forwarded, large_body.as_bytes());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn anthropic_routes_format_gateway_errors_with_top_level_type_error() {
        let upstream = bind_mock(Arc::new(|_request: Request<Incoming>| async move {
            full_response(StatusCode::OK, b"ok")
        }))
        .await;
        let shared = test_shared(upstream, 0, 4, 32 * 1024, 1);
        let proxy = spawn_proxy(Arc::clone(&shared)).await;

        // 415 Content-Encoding on /v1/messages
        let res_415 = exchange(
            proxy,
            Some("127.0.0.2:0"),
            "POST /v1/messages HTTP/1.1\r\nHost: localhost\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await;
        assert_eq!(status_of(&res_415), 415, "{res_415}");
        let j_415 = json_of(&res_415);
        assert_eq!(j_415["type"], "error");
        assert_eq!(j_415["error"]["type"], "gateway_error");
        assert!(j_415["error"]["message"].is_string());

        // 400 Invalid JSON on /v1/messages
        let res_400 = exchange(
            proxy,
            Some("127.0.0.2:0"),
            "POST /v1/messages HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nConnection: close\r\n\r\n[1]",
        )
        .await;
        assert_eq!(status_of(&res_400), 400, "{res_400}");
        assert_eq!(json_of(&res_400)["type"], "error");

        // 403 Foreign Origin on /v1/messages/count_tokens
        let res_403 = exchange(
            proxy,
            None,
            "POST /v1/messages/count_tokens HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await;
        assert_eq!(status_of(&res_403), 403, "{res_403}");
        assert_eq!(json_of(&res_403)["type"], "error");

        // OpenAI route keeps existing shape without top-level "type".
        let res_openai = exchange(
            proxy,
            None,
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await;
        assert_eq!(status_of(&res_openai), 403, "{res_openai}");
        assert!(json_of(&res_openai).get("type").is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn content_length_is_omitted_on_empty_get_head_options_delete_and_sent_on_post() {
        let seen_headers = Arc::new(std::sync::Mutex::new(Vec::<(String, bool)>::new()));
        let seen_mock = Arc::clone(&seen_headers);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let seen_mock = Arc::clone(&seen_mock);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    loop {
                        let n = socket.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let text = String::from_utf8_lossy(&buf);
                    let first_line = text.lines().next().unwrap_or("").to_string();
                    let has_cl = text
                        .lines()
                        .skip(1)
                        .any(|l| l.to_ascii_lowercase().starts_with("content-length:"));
                    seen_mock.lock().unwrap().push((first_line, has_cl));
                    let _ = socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                        .await;
                });
            }
        });
        let proxy = spawn_proxy(test_shared(upstream, 0, 4, 32 * 1024, 1)).await;

        for req in [
            "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            "HEAD /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            "OPTIONS /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            "DELETE /v1/cache HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        ] {
            let res = exchange(proxy, None, req).await;
            assert_eq!(status_of(&res), 200, "{req} -> {res}");
        }

        let got = seen_headers.lock().unwrap().clone();
        assert_eq!(got.len(), 6, "{got:?}");
        assert!(!got[0].1, "GET must not send Content-Length: {:?}", got[0]);
        assert!(!got[1].1, "HEAD must not send Content-Length: {:?}", got[1]);
        assert!(
            !got[2].1,
            "OPTIONS must not send Content-Length: {:?}",
            got[2]
        );
        assert!(
            !got[3].1,
            "DELETE must not send Content-Length: {:?}",
            got[3]
        );
        assert!(got[4].1, "POST 0 must send Content-Length: {:?}", got[4]);
        assert!(got[5].1, "POST 2 must send Content-Length: {:?}", got[5]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelling_proxy_buffered_during_headers_wait_shuts_down_upstream_and_frees_permit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (req_seen_tx, req_seen_rx) = tokio::sync::oneshot::channel();
        let (eof_tx, eof_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = socket.read(&mut buf).await;
            let _ = req_seen_tx.send(());
            // Hold headers forever until proxy tears down the upstream socket.
            let mut drain = [0u8; 16];
            loop {
                match socket.read(&mut drain).await {
                    Ok(0) | Err(_) => {
                        let _ = eof_tx.send(true);
                        break;
                    }
                    Ok(_) => {}
                }
            }
        });

        let shared = test_shared(addr, 0, 4, 32 * 1024, 1);
        let watch = ConnWatch::new();
        let reservation = shared.scheduler.try_reserve(Role::Owner).unwrap();
        let permit = reservation.admit(&watch).await.unwrap();
        assert_eq!(shared.scheduler.snapshot().inflight_owner, 1);

        let shared_task = Arc::clone(&shared);
        let watch_task = Arc::clone(&watch);
        let task = tokio::spawn(async move {
            let uri: Uri = "/v1/chat/completions".parse().unwrap();
            let _ = proxy_buffered(
                &shared_task,
                "127.0.0.1".parse().unwrap(),
                Method::POST,
                &uri,
                HeaderMap::new(),
                BufferedBody::from_bytes(Bytes::from_static(b"{}")),
                &watch_task,
                Some(permit),
                false,
            )
            .await;
        });

        tokio::time::timeout(Duration::from_secs(2), req_seen_rx)
            .await
            .expect("upstream did not receive request")
            .unwrap();

        // Cancel the future mid-headers_wait; UpstreamGuard must close the socket
        // and release the scheduler permit immediately.
        task.abort();
        let _ = task.await;

        let saw_eof = tokio::time::timeout(Duration::from_secs(2), eof_rx)
            .await
            .expect("UpstreamGuard did not shut down upstream socket on cancel")
            .unwrap();
        assert!(saw_eof);
        assert_eq!(shared.scheduler.snapshot().inflight_owner, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn watch_closed_after_final_frame_suppresses_clean_info_finished() {
        let (mut body, _sender, shared, conn_aborted, peer_eof_rx, _release_tx) =
            setup_deadline_body(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;

        let frame = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
            .await
            .expect("expected data frame")
            .expect("expected ok frame");
        assert_eq!(frame.into_data().unwrap().as_ref(), b"hello");
        assert!(body.guard.clean);

        // Simulate response_watchdog cutting a stalled client after the final frame was handed.
        body.watch.close();

        let logs = capture_logs(|| drop(body));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !conn_aborted.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("closed watch drop must abort upstream connection task");

        assert!(
            logs.contains("DEBUG") && logs.contains("finished") && !logs.contains("INFO"),
            "expected DEBUG finished (not INFO) when watch closed, got: {logs}"
        );
        assert_eq!(shared.scheduler.snapshot().inflight_owner, 0);
        let saw_eof = tokio::time::timeout(Duration::from_secs(2), peer_eof_rx)
            .await
            .expect("upstream should observe socket shutdown")
            .unwrap();
        assert!(saw_eof);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn started_duration_and_total_deadline_include_headers_wait() {
        let upstream = bind_mock(Arc::new(|_request: Request<Incoming>| async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            full_response(StatusCode::OK, b"ok")
        }))
        .await;
        let shared = test_shared(upstream, 0, 4, 32 * 1024, 1);
        let watch = ConnWatch::new();
        let reservation = shared.scheduler.try_reserve(Role::Owner).unwrap();
        let permit = reservation.admit(&watch).await.unwrap();
        let uri: Uri = "/v1/chat/completions".parse().unwrap();
        let response = proxy_buffered(
            &shared,
            "127.0.0.1".parse().unwrap(),
            Method::POST,
            &uri,
            HeaderMap::new(),
            BufferedBody::from_bytes(Bytes::from_static(b"{}")),
            &watch,
            Some(permit),
            false,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let collected = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(collected.as_ref(), b"ok");
        // If `started` began at send_request, elapsed >= 120ms; verify via DeadlineBody directly.
        let reservation2 = shared.scheduler.try_reserve(Role::Owner).unwrap();
        let permit2 = reservation2.admit(&watch).await.unwrap();
        let response2 = proxy_buffered(
            &shared,
            "127.0.0.1".parse().unwrap(),
            Method::POST,
            &uri,
            HeaderMap::new(),
            BufferedBody::from_bytes(Bytes::from_static(b"{}")),
            &watch,
            Some(permit2),
            false,
        )
        .await;
        if let GwKind::Stream { inner } = &response2.body().kind {
            assert!(
                inner.guard.started.elapsed() >= Duration::from_millis(100),
                "started must include headers_wait (prefill) time: {:?}",
                inner.guard.started.elapsed()
            );
            assert!(
                inner.total_deadline <= inner.guard.started + shared.config.upstream_total_timeout
            );
        } else {
            panic!("expected streamed response body");
        }
        let _ = response2.into_body().collect().await.unwrap();
    }

    #[test]
    fn buffered_body_forwards_multiple_chunks_without_copying() {
        let mut chunks = VecDeque::new();
        chunks.push_back(Bytes::from_static(b"hello "));
        chunks.push_back(Bytes::from_static(b"world"));
        let mut body = BufferedBody::from_chunks(chunks, 11);
        assert_eq!(body.len(), 11);
        assert_eq!(body.size_hint().exact(), Some(11));
        assert!(!body.is_end_stream());

        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let first = match Pin::new(&mut body).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => frame.into_data().unwrap(),
            _ => panic!("expected first chunk"),
        };
        assert_eq!(first.as_ref(), b"hello ");
        assert_eq!(body.size_hint().exact(), Some(5));

        let second = match Pin::new(&mut body).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => frame.into_data().unwrap(),
            _ => panic!("expected second chunk"),
        };
        assert_eq!(second.as_ref(), b"world");
        assert!(body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(0));
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(None)
        ));

        // Coalescing path (`into_bytes`) produces exact bytes.
        let mut chunks = VecDeque::new();
        chunks.push_back(Bytes::from_static(b"abc"));
        chunks.push_back(Bytes::from_static(b"def"));
        assert_eq!(
            BufferedBody::from_chunks(chunks, 6).into_bytes().as_ref(),
            b"abcdef"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn client_stall_increments_client_stalls_stat() {
        let upstream = bind_streaming_mock(0).await;
        let shared = test_shared(upstream, 0, 4, 32 * 1024, 1);
        let proxy = spawn_proxy(Arc::clone(&shared)).await;

        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        let mut stalled = socket.connect(proxy).await.unwrap();
        stalled
            .write_all(
                b"POST /v1/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
            )
            .await
            .unwrap();
        wait_for(&shared, "guest in flight", |s| s.inflight_guest == 1).await;
        wait_for(&shared, "stalled guest cut", |s| s.inflight_guest == 0).await;

        assert_eq!(shared.stats.client_stalls.load(Ordering::Relaxed), 1);
        let status = exchange(
            proxy,
            None,
            "GET /gateway/status HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(json_of(&status)["client_stalls"], 1);
        drop(stalled);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deadline_body_enforces_idle_timeout_after_streaming_frames() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (peer_eof_tx, peer_eof_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 512];
            let _ = socket.read(&mut req_buf).await;
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
                .await;
            // Pause without finishing the chunked stream until proxy cuts it on idle timeout.
            let mut buf = [0u8; 16];
            loop {
                match socket.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let _ = peer_eof_tx.send(true);
                        break;
                    }
                    Ok(_) => {}
                }
            }
        });

        let mut cfg = test_config(addr, 0, 4, 32 * 1024, 1);
        cfg.upstream_idle_timeout = Duration::from_millis(120);
        cfg.upstream_total_timeout = Duration::from_secs(5);
        let shared = Arc::new(Shared::with_identity(cfg, Identity::from_fn(test_role)));
        shared.scheduler.spawn_pump();

        let watch = ConnWatch::new();
        let reservation = shared.scheduler.try_reserve(Role::Owner).unwrap();
        let permit = reservation.admit(&watch).await.unwrap();
        let uri: Uri = "/v1/chat/completions".parse().unwrap();
        let mut response = proxy_buffered(
            &shared,
            "127.0.0.1".parse().unwrap(),
            Method::POST,
            &uri,
            HeaderMap::new(),
            BufferedBody::from_bytes(Bytes::from_static(b"{}")),
            &watch,
            Some(permit),
            false,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        // First chunk arrives promptly.
        let first = response
            .body_mut()
            .frame()
            .await
            .expect("first frame")
            .expect("ok frame")
            .into_data()
            .unwrap();
        assert_eq!(first.as_ref(), b"hello");

        // Second frame times out on idle deadline.
        let second = tokio::time::timeout(Duration::from_secs(2), response.body_mut().frame())
            .await
            .expect("idle timeout did not fire")
            .expect("expected error frame");
        assert!(matches!(second, Err(BodyError::Idle)), "{second:?}");

        let logs = capture_logs(|| drop(response));
        assert!(
            logs.contains("WARN") && logs.contains("upstream stream timed out"),
            "expected WARN upstream stream timed out, got: {logs}"
        );
        assert_eq!(shared.scheduler.snapshot().inflight_owner, 0);
        let saw_eof = tokio::time::timeout(Duration::from_secs(2), peer_eof_rx)
            .await
            .expect("upstream should observe socket shutdown on idle timeout")
            .unwrap();
        assert!(saw_eof);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn non_gpu_timeouts_and_watchdog_differentiate_short_metadata_and_ui_sse() {
        assert!(is_ui_stream_route("/api/logs/stream"));
        assert!(is_ui_stream_route("/api/state/stream/"));
        assert!(!is_ui_stream_route("/health"));
        assert!(!is_ui_stream_route("/tokenize"));

        let upstream = bind_mock(Arc::new(|_request: Request<Incoming>| async move {
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            tokio::spawn(async move {
                let _ = tx.send(Bytes::from_static(b"data: ping\n\n")).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            });
            Response::new(
                super::ChanBody { rx }
                    .map_err(|never| match never {})
                    .boxed(),
            )
        }))
        .await;
        let mut cfg = test_config(upstream, 0, 4, 32 * 1024, 1);
        cfg.upstream_idle_timeout = Duration::from_secs(600);
        cfg.upstream_total_timeout = Duration::from_secs(3600);
        let shared = Arc::new(Shared::with_identity(cfg, Identity::from_fn(test_role)));
        shared.scheduler.spawn_pump();
        let watch = ConnWatch::new();

        // Short metadata bypass: capped to BYPASS_BODY_TIMEOUT (30s), no watchdog spawned.
        let meta_uri: Uri = "/health".parse().unwrap();
        let meta_res = proxy_buffered(
            &shared,
            "127.0.0.1".parse().unwrap(),
            Method::GET,
            &meta_uri,
            HeaderMap::new(),
            BufferedBody::from_bytes(Bytes::new()),
            &watch,
            None,
            false,
        )
        .await;
        if let GwKind::Stream { inner } = &meta_res.body().kind {
            assert_eq!(inner.idle, BYPASS_BODY_TIMEOUT);
            assert!(inner.guard.watchdog.is_none());
        } else {
            panic!("expected stream body");
        }
        drop(meta_res);

        // Long UI SSE stream: keeps full upstream_idle_timeout and spawns watchdog.
        let sse_uri: Uri = "/api/logs/stream".parse().unwrap();
        let sse_res = proxy_buffered(
            &shared,
            "127.0.0.1".parse().unwrap(),
            Method::GET,
            &sse_uri,
            HeaderMap::new(),
            BufferedBody::from_bytes(Bytes::new()),
            &watch,
            None,
            true,
        )
        .await;
        if let GwKind::Stream { inner } = &sse_res.body().kind {
            assert_eq!(inner.idle, Duration::from_secs(600));
            assert!(inner.guard.watchdog.is_some());
        } else {
            panic!("expected stream body");
        }
        drop(sse_res);
    }
}

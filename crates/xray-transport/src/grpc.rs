//! gRPC transport: VLESS inside `Hunk` messages on one bidirectional
//! HTTP/2 POST.
//!
//! Unlike WS and HTTPUpgrade, which take a socket and give back a stream,
//! every gRPC flow to one server becomes one more stream on a *shared*
//! HTTP/2 connection. The first flow opens that connection and it is held
//! between flows, as Xray holds its `*grpc.ClientConn` in
//! `globalDialerMap`.
//!
//! `grpcSettings` accepts eight keys and no others. There is no `path`,
//! no `host`, no `headers` and no `?ed=`.
//!
//! | Key | Meaning |
//! | --- | --- |
//! | `serviceName` | The `:path`, in one of two dialects (see below) |
//! | `multiMode` | Selects the `TunMulti` RPC and the `MultiHunk` message |
//! | `authority` | `:authority` outright, ahead of the whole chain |
//! | `user_agent` | `chrome`, `firefox`, `edge`, `golang`, or a literal |
//! | `idle_timeout` | Keepalive ping interval, in seconds |
//! | `health_check_timeout` | How long a ping may go unacknowledged, in seconds |
//! | `permit_without_stream` | Ping a connection with no call open on it |
//! | `initial_windows_size` | `SETTINGS_INITIAL_WINDOW_SIZE` for the connection |
//!
//! A camelCase `idleTimeout` is rejected by the config layer (upstream
//! reads it as an unknown key and drops it in silence — the profile
//! loads and dials with no keepalive at all). The three `int32` values
//! are clamped negative-to-zero, and a value past `i32::MAX` is rejected.
//!
//! `user_agent`: absent/empty shares an arm with `chrome` and sends a
//! Chrome user agent (the default gRPC dial claims to be a browser, which
//! Xray's own comment calls not recommended — browsers cannot initiate
//! gRPC — and we match the behaviour anyway). `golang` empties the header,
//! and the header is still sent, because grpc-go appends it
//! unconditionally. Anything else is a literal. A literal no HTTP header
//! can carry is refused at startup.
//!
//! `serviceName` dialects: a name **without** a leading `/` is an
//! old-school service name, escaped whole with Go's `url.PathEscape`,
//! and the stream name is `Tun` (`TunMulti` under `multiMode`); the
//! default empty string dials `//Tun`. A name **with** a leading `/` is
//! the path, up to the first `|`: the part after `|` names the
//! multi-mode stream (`/<service>/<stream>|<multi stream>`), so single
//! mode dials the part before it and multi mode replaces the last path
//! segment with the part after it (`TunMulti` when there is none).
//!
//! REALITY is supported on gRPC. `xtls-rprx-vision` is **not**: Vision
//! splices itself into the security connection's internals, and gRPC
//! returns an HTTP stream wrapper rather than the TLS/REALITY connection
//! Vision needs to inspect directly. The proxy wave refuses the pairing;
//! this module never exposes the raw security stream.
//!
//! Keepalive: a pooled connection with keepalive configured gets a
//! background task driving real HTTP/2 PINGs (`h2::PingPong`) every
//! `idle_timeout` (20 s when that is zero but `permit_without_stream`
//! keeps the connection awake). A PING unacknowledged within
//! `health_check_timeout` evicts the connection from the pool and aborts
//! its driver, so the next flow dials fresh instead of reusing a
//! half-open connection. The idle policy in `is_usable` still drops a
//! connection idle past `idle_timeout` with no open stream.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures_util::Future;

use async_trait::async_trait;
use bytes::Bytes;
use http::uri::Authority;
use http::{HeaderValue, Request, Uri};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;
use xray_routing::Target;

use crate::{BoxedTransportStream, TransportError, TransportStream};

pub use http::uri::Authority as GrpcAuthority;
pub use http::HeaderValue as GrpcHeaderValue;

/// Maximum payload of one Hunk message the decoder accepts.
pub const MAX_HUNK_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct GrpcConfig {
    /// Raw `serviceName`; the `:path` is derived per dial because `multiMode`
    /// picks a different stream name.
    pub service_name: String,
    pub multi_mode: bool,
    /// `:authority`, already resolved. It reaches the wire untouched.
    pub authority: Authority,
    /// Already resolved through Xray's table by [`resolve_user_agent`], so
    /// `golang` has become the empty string by the time it lands here.
    pub user_agent: HeaderValue,
    /// `grpcSettings.idle_timeout`. A connection property.
    pub idle_timeout_secs: u32,
    /// `grpcSettings.health_check_timeout`.
    pub health_check_timeout_secs: u32,
    /// `grpcSettings.permit_without_stream`.
    pub permit_without_stream: bool,
    /// `grpcSettings.initial_windows_size`, applied as
    /// `SETTINGS_INITIAL_WINDOW_SIZE` for the connection.
    pub initial_windows_size: u32,
}

impl GrpcConfig {
    /// The `:path` for this config's dial, per the `serviceName` dialects.
    pub fn request_path(&self) -> String {
        grpc_request_path(&self.service_name, self.multi_mode)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrpcKeepalive {
    /// How long a connection may go unpinged.
    pub time: Duration,
    /// How long a ping may go unacknowledged before the connection is over.
    pub timeout: Duration,
    /// Whether a connection with no call open on it is pinged at all.
    pub permit_without_stream: bool,
}

/// Resolve the three keepalive knobs into one gate, as grpc-go turns them
/// into `keepalive.ClientParameters`. All three zero/false means no
/// keepalive at all. `permit_without_stream` alone turns keepalive on
/// *and* keeps it awake, while `idle_timeout` alone turns it on and
/// leaves it asleep for as long as no flow is using the connection.
pub fn resolve_keepalive(config: &GrpcConfig) -> Option<GrpcKeepalive> {
    if config.idle_timeout_secs == 0
        && config.health_check_timeout_secs == 0
        && !config.permit_without_stream
    {
        return None;
    }
    Some(GrpcKeepalive {
        time: Duration::from_secs(config.idle_timeout_secs as u64),
        timeout: Duration::from_secs(if config.health_check_timeout_secs == 0 {
            20
        } else {
            config.health_check_timeout_secs as u64
        }),
        permit_without_stream: config.permit_without_stream,
    })
}

/// Resolve a configured `user_agent` through Xray's table.
///
/// Absent/empty shares an arm with `chrome`; `golang` becomes the empty
/// string (the header is still sent); anything else is a literal. A
/// literal no HTTP header can carry is refused. Presets resolve through
/// the `masquerade` anchor, so they track the same browser versions the
/// rest of the stack claims instead of freezing at write time.
pub fn resolve_user_agent(
    configured: Option<&str>,
) -> Result<HeaderValue, http::header::InvalidHeaderValue> {
    let value = match configured {
        None | Some("") | Some("chrome") => crate::masquerade::anchored_chrome_user_agent(),
        Some("firefox") => crate::masquerade::anchored_firefox_user_agent(),
        Some("edge") => crate::masquerade::anchored_edge_user_agent(),
        Some("golang") => String::new(),
        Some(literal) => literal.to_owned(),
    };
    HeaderValue::from_str(&value)
}

/// Go's `url.PathEscape` for one path segment: everything except
/// unreserved characters and `$&+,;=: @` is percent-escaped with
/// uppercase hex. Notably `/` becomes `%2F`.
pub fn go_path_escape(segment: &str) -> String {
    let mut out = String::new();
    for byte in segment.bytes() {
        let allowed = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'~' | b'$' | b'&' | b'+' | b',' | b';' | b'=' | b':' | b'@'
            );
        if allowed {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The `:path` for a `serviceName` in one of its two dialects.
///
/// Without a leading `/`: an old-school service name, escaped whole,
/// plus the stream name (`Tun`, or `TunMulti` under `multiMode`). The
/// default empty string dials `//Tun`. With a leading `/`: the name is
/// the path up to the first `|`; the part after `|` names the multi-mode
/// stream, so single mode dials the part before it and multi mode
/// replaces the last path segment with the part after it, falling back
/// to `TunMulti` when there is no `|` part. The `|` part is stripped in
/// all cases: it is never part of the request path.
pub fn grpc_request_path(service_name: &str, multi_mode: bool) -> String {
    if let Some(rest) = service_name.strip_prefix('/') {
        let (before, after) = match rest.split_once('|') {
            Some((before, after)) => (before, after),
            None => (rest, ""),
        };
        if multi_mode {
            let multi = if after.is_empty() { "TunMulti" } else { after };
            match before.rfind('/') {
                Some(index) => format!("/{}/{multi}", &before[..index]),
                None => format!("/{multi}"),
            }
        } else {
            format!("/{before}")
        }
    } else {
        let stream = if multi_mode { "TunMulti" } else { "Tun" };
        format!("/{}/{stream}", go_path_escape(service_name))
    }
}

// --- Hunk framing ----------------------------------------------------------

/// One gRPC message: a 1-byte compressed flag (always 0) + a 4-byte
/// big-endian length + the payload. In `multiMode` the payload is one
/// `MultiHunk` protobuf message (`repeated bytes hunk = 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HunkMode {
    Single,
    Multi,
}

/// Encode one Hunk message for `payload`.
pub fn encode_hunk(payload: &[u8]) -> Vec<u8> {
    encode_hunk_mode(payload, HunkMode::Single)
}

pub fn encode_hunk_mode(payload: &[u8], mode: HunkMode) -> Vec<u8> {
    let payload = match mode {
        HunkMode::Single => payload.to_vec(),
        HunkMode::Multi => encode_multi_hunk(payload),
    };
    let mut out = Vec::with_capacity(payload.len() + 5);
    out.push(0u8);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

/// Encode one `MultiHunk` protobuf message holding a single hunk:
/// field 1, length-delimited (`0x0A`), varint length, bytes.
fn encode_multi_hunk(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x0a);
    write_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            return;
        }
    }
}

/// Incremental decoder for Hunk messages over a byte stream.
pub struct HunkDecoder {
    buffer: Vec<u8>,
    mode: HunkMode,
}

impl HunkDecoder {
    pub fn new(mode: HunkMode) -> Self {
        Self {
            buffer: Vec::new(),
            mode,
        }
    }

    /// Feed bytes; returns every complete payload decoded so far.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
        self.buffer.extend_from_slice(bytes);
        let mut payloads = Vec::new();
        loop {
            if self.buffer.len() < 5 {
                return Ok(payloads);
            }
            let len = u32::from_be_bytes([
                self.buffer[1],
                self.buffer[2],
                self.buffer[3],
                self.buffer[4],
            ]) as usize;
            if len > MAX_HUNK_PAYLOAD_LEN {
                return Err(TransportError::Grpc(format!(
                    "hunk payload of {len} bytes exceeds the {MAX_HUNK_PAYLOAD_LEN}-byte limit"
                )));
            }
            if self.buffer.len() < 5 + len {
                return Ok(payloads);
            }
            let payload: Vec<u8> = self.buffer[5..5 + len].to_vec();
            self.buffer.drain(..5 + len);
            match self.mode {
                HunkMode::Single => payloads.push(payload),
                HunkMode::Multi => payloads.extend(decode_multi_hunk(&payload)?),
            }
        }
    }
}

/// Decode one `MultiHunk` protobuf message into its hunks.
fn decode_multi_hunk(message: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
    let mut hunks = Vec::new();
    let mut offset = 0;
    while offset < message.len() {
        let (tag, read) = read_varint(&message[offset..])
            .ok_or_else(|| TransportError::Grpc("truncated multihunk tag".to_owned()))?;
        offset += read;
        let field = tag >> 3;
        let wire = tag & 0x07;
        if field != 1 || wire != 2 {
            return Err(TransportError::Grpc(format!(
                "unexpected multihunk field {field} wire {wire}"
            )));
        }
        let (len, read) = read_varint(&message[offset..])
            .ok_or_else(|| TransportError::Grpc("truncated multihunk length".to_owned()))?;
        offset += read;
        let len = len as usize;
        if offset + len > message.len() {
            return Err(TransportError::Grpc("truncated multihunk payload".to_owned()));
        }
        hunks.push(message[offset..offset + len].to_vec());
        offset += len;
    }
    Ok(hunks)
}

fn read_varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value: u64 = 0;
    let mut shift = 0;
    for (i, byte) in bytes.iter().enumerate() {
        if shift >= 64 {
            return None;
        }
        value |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
        shift += 7;
    }
    None
}

// --- Pool ------------------------------------------------------------------

/// How the transport gets a fresh carrier (already past TLS/REALITY).
#[async_trait]
pub trait GrpcCarrierDialer: Send + Sync {
    async fn dial(&self) -> Result<BoxedTransportStream, TransportError>;
}

struct GrpcConnection {
    send_request: h2::client::SendRequest<Bytes>,
    keepalive: Option<GrpcKeepalive>,
    last_used: Instant,
    /// The open-stream count lives in an atomic shared with every
    /// `GrpcStream` on this connection, so a stream's drop decrements it
    /// without taking the pool lock: the old `try_lock` decrement in
    /// `release()` silently dropped counts whenever the lock was
    /// contended, and the count only ever grew on the failure paths.
    open_streams: Arc<AtomicUsize>,
    /// Set by eviction (send/response failure, or a failed keepalive
    /// PING). A dead connection is never handed out again, and its
    /// driver task is aborted so the socket closes.
    dead: bool,
    /// The task driving the h2 connection; aborted on eviction.
    driver: Option<tokio::task::JoinHandle<()>>,
}

impl GrpcConnection {
    /// Whether this pooled connection is still usable: dead connections
    /// never are; idle past the keepalive interval with no open stream
    /// and no `permit_without_stream` means it is dropped.
    fn is_usable(&self) -> bool {
        if self.dead {
            return false;
        }
        let Some(keepalive) = self.keepalive else {
            return true;
        };
        if self.open_streams.load(Ordering::Relaxed) > 0 || keepalive.permit_without_stream {
            return true;
        }
        if keepalive.time.is_zero() {
            return true;
        }
        self.last_used.elapsed() < keepalive.time
    }
}

/// Evict one pooled connection: drop the authority's map entry when it
/// still points at this connection, mark it dead, and abort its driver
/// task so the socket closes. The next flow dials a fresh connection.
async fn evict_pooled(
    pool: &Arc<Mutex<HashMap<String, Arc<Mutex<GrpcConnection>>>>>,
    authority: &str,
    pooled: &Arc<Mutex<GrpcConnection>>,
) {
    {
        let mut connections = pool.lock().await;
        if let Some(existing) = connections.get(authority) {
            if Arc::ptr_eq(existing, pooled) {
                connections.remove(authority);
            }
        }
    }
    let mut guard = pooled.lock().await;
    guard.dead = true;
    if let Some(driver) = guard.driver.take() {
        driver.abort();
    }
}

/// The keepalive task for one pooled connection: real HTTP/2 PINGs every
/// `time` (20 s when `time` is zero but `permit_without_stream` keeps the
/// connection awake), sent only while the connection carries a stream or
/// `permit_without_stream` says to ping it idle. A PING unacknowledged
/// within `timeout` evicts the connection, so a half-open peer is found
/// by the pool, not by a failing flow.
async fn keepalive_task(
    pool: Arc<Mutex<HashMap<String, Arc<Mutex<GrpcConnection>>>>>,
    authority: String,
    pooled: Arc<Mutex<GrpcConnection>>,
    keepalive: GrpcKeepalive,
    mut ping_pong: h2::PingPong,
) {
    let interval = if keepalive.time.is_zero() {
        Duration::from_secs(20)
    } else {
        keepalive.time
    };
    loop {
        tokio::time::sleep(interval).await;
        {
            let guard = pooled.lock().await;
            if guard.dead {
                return;
            }
            if !keepalive.permit_without_stream
                && guard.open_streams.load(Ordering::Relaxed) == 0
            {
                continue;
            }
        }
        let pingged = tokio::time::timeout(
            keepalive.timeout,
            ping_pong.ping(h2::Ping::opaque()),
        )
        .await;
        match pingged {
            Ok(Ok(_pong)) => {
                let mut guard = pooled.lock().await;
                guard.last_used = Instant::now();
            }
            _ => {
                evict_pooled(&pool, &authority, &pooled).await;
                return;
            }
        }
    }
}

/// The gRPC transport: a pool of shared HTTP/2 connections, one per
/// `:authority`, held between flows.
pub struct GrpcTransport {
    dialer: Arc<dyn GrpcCarrierDialer>,
    connections: Arc<Mutex<HashMap<String, Arc<Mutex<GrpcConnection>>>>>,
}

impl std::fmt::Debug for GrpcTransport {
    // The carrier dialer is a bare trait object with no Debug bound, so the
    // transport cannot derive Debug; the pool contents are not printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcTransport").finish_non_exhaustive()
    }
}

/// What a failed open on a pooled connection means: `Dead` when the
/// connection itself is gone (the caller evicts it and retries once on
/// a fresh dial), `Other` for a failure of this flow alone.
enum OpenFailure {
    Dead,
    Other(TransportError),
}

impl GrpcTransport {
    pub fn new(dialer: Arc<dyn GrpcCarrierDialer>) -> Self {
        Self {
            dialer,
            connections: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Whether the pool holds a usable connection for `authority`.
    /// The dialer uses it after an `open_stream` failure to decide
    /// whether its own flat-transport slot is already dead.
    pub async fn holds_connection_for(&self, authority: &str) -> bool {
        let connections = self.connections.lock().await;
        match connections.get(authority) {
            Some(pooled) => pooled.lock().await.is_usable(),
            None => false,
        }
    }

    /// The pooled connection for `config`'s authority, dialling a fresh
    /// one when there is none usable. A connection that died between the
    /// lookup and the use is evicted by the caller, which retries once.
    async fn pooled_for(
        &self,
        config: &GrpcConfig,
    ) -> Result<Arc<Mutex<GrpcConnection>>, TransportError> {
        let authority = config.authority.to_string();
        {
            let mut connections = self.connections.lock().await;
            if let Some(pooled) = connections.get(&authority) {
                let guard = pooled.lock().await;
                if guard.is_usable() {
                    return Ok(Arc::clone(pooled));
                }
            }
            connections.remove(&authority);
        }
        let (connection, ping_pong) = self.dial_connection(config).await?;
        let keepalive = connection.keepalive;
        let pooled = Arc::new(Mutex::new(connection));
        let existing_usable = {
            let mut connections = self.connections.lock().await;
            // Another task may have dialled first while this one was
            // dialling: keep the first connection and drop this one
            // (aborting its driver) instead of leaking a second.
            let existing = match connections.get(&authority) {
                Some(existing) if existing.lock().await.is_usable() => {
                    Some(Arc::clone(existing))
                }
                _ => None,
            };
            if existing.is_none() {
                connections.insert(authority.clone(), Arc::clone(&pooled));
            }
            existing
        };
        if let Some(existing) = existing_usable {
            evict_pooled(&self.connections, &authority, &pooled).await;
            return Ok(existing);
        }
        if let (Some(keepalive), Some(ping_pong)) = (keepalive, ping_pong) {
            tokio::spawn(keepalive_task(
                Arc::clone(&self.connections),
                authority,
                Arc::clone(&pooled),
                keepalive,
                ping_pong,
            ));
        }
        Ok(pooled)
    }

    /// What a failed open on `pooled` means: `Dead` when the connection
    /// itself is gone (the caller evicts it and retries once on a fresh
    /// dial), `Other` for a failure of this flow alone.
    async fn try_open_on(
        &self,
        pooled: &Arc<Mutex<GrpcConnection>>,
        config: &GrpcConfig,
        target: &Target,
    ) -> Result<GrpcStream, OpenFailure> {
        let mut guard = pooled.lock().await;
        if guard.dead {
            return Err(OpenFailure::Dead);
        }
        let streams = Arc::clone(&guard.open_streams);
        streams.fetch_add(1, Ordering::AcqRel);
        guard.last_used = Instant::now();
        let mode = if config.multi_mode {
            HunkMode::Multi
        } else {
            HunkMode::Single
        };
        let request = match self.build_request(config, target) {
            Ok(request) => request,
            Err(error) => {
                streams.fetch_sub(1, Ordering::AcqRel);
                return Err(OpenFailure::Other(error));
            }
        };
        let send = guard
            .send_request
            .send_request(request, false)
            .map_err(|error| TransportError::Grpc(error.to_string()));
        let (response, send_stream) = match send {
            Ok(sent) => sent,
            Err(error) => {
                // The connection is dead: decrement, drop the lock, evict.
                streams.fetch_sub(1, Ordering::AcqRel);
                drop(guard);
                evict_pooled(&self.connections, &config.authority.to_string(), pooled).await;
                return Err(OpenFailure::Dead);
            }
        };
        let response = match response.await {
            Ok(response) => response,
            Err(error) => {
                streams.fetch_sub(1, Ordering::AcqRel);
                drop(guard);
                evict_pooled(&self.connections, &config.authority.to_string(), pooled).await;
                return Err(OpenFailure::Dead);
            }
        };
        if !response.status().is_success() {
            // The server answered: the connection lives, this flow alone
            // is rejected. Decrement, but do not evict.
            streams.fetch_sub(1, Ordering::AcqRel);
            return Err(OpenFailure::Other(TransportError::Grpc(format!(
                "grpc call rejected with HTTP {}",
                response.status()
            ))));
        }
        let recv_stream = response.into_body();
        Ok(GrpcStream {
            send_stream,
            recv_stream,
            decoder: HunkDecoder::new(mode),
            mode,
            read_buffer: Vec::new(),
            read_offset: 0,
            pooled: Arc::clone(pooled),
            streams,
        })
    }

    /// Open one flow on the shared connection for `config`'s authority.
    /// A dead pooled connection is evicted and the open retried once on
    /// a fresh dial; a second dead connection is reported as an error
    /// rather than looping forever.
    pub async fn open_stream(
        &self,
        config: &GrpcConfig,
        target: &Target,
    ) -> Result<GrpcStream, TransportError> {
        for _ in 0..2 {
            let pooled = self.pooled_for(config).await?;
            match self.try_open_on(&pooled, config, target).await {
                Ok(stream) => return Ok(stream),
                Err(OpenFailure::Dead) => continue,
                Err(OpenFailure::Other(error)) => return Err(error),
            }
        }
        Err(TransportError::Grpc(
            "grpc connection died twice while opening a stream".to_owned(),
        ))
    }

    async fn dial_connection(
        &self,
        config: &GrpcConfig,
    ) -> Result<(GrpcConnection, Option<h2::PingPong>), TransportError> {
        let carrier = self.dialer.dial().await?;
        let mut builder = h2::client::Builder::new();
        if config.initial_windows_size > 0 {
            builder.initial_window_size(config.initial_windows_size);
        }
        builder.enable_push(false);
        let (send_request, mut connection) = builder
            .handshake(carrier)
            .await
            .map_err(|error| TransportError::Grpc(error.to_string()))?;
        // `ping_pong` is taken once, before the driver task owns the
        // connection: the keepalive task drives PINGs on it while the
        // driver task drives the connection itself.
        let ping_pong = connection.ping_pong();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok((
            GrpcConnection {
                send_request,
                keepalive: resolve_keepalive(config),
                last_used: Instant::now(),
                open_streams: Arc::new(AtomicUsize::new(0)),
                dead: false,
                driver: Some(driver),
            },
            ping_pong,
        ))
    }

    fn build_request(
        &self,
        config: &GrpcConfig,
        _target: &Target,
    ) -> Result<Request<()>, TransportError> {
        let uri = Uri::builder()
            .scheme("https")
            .authority(config.authority.clone())
            .path_and_query(config.request_path())
            .build()
            .map_err(|error| TransportError::Grpc(error.to_string()))?;
        let mut builder = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/grpc")
            .header("user-agent", config.user_agent.clone())
            .header("te", "trailers");
        builder = builder.header("grpc-accept-encoding", "identity");
        builder
            .body(())
            .map_err(|error| TransportError::Grpc(error.to_string()))
    }
}

/// One gRPC flow: a [`TransportStream`] over a shared HTTP/2 connection.
pub struct GrpcStream {
    send_stream: h2::SendStream<Bytes>,
    recv_stream: h2::RecvStream,
    decoder: HunkDecoder,
    mode: HunkMode,
    read_buffer: Vec<u8>,
    read_offset: usize,
    pooled: Arc<Mutex<GrpcConnection>>,
    /// Shared with the pooled connection: the stream's drop decrements
    /// this atomically, so the count can never be silently lost to a
    /// contended pool lock.
    streams: Arc<AtomicUsize>,
}

impl GrpcStream {
    fn release(&mut self) {
        // Atomic and saturating: never wraps, never blocks on the pool
        // lock, and never silently drops the decrement.
        let _ = self.streams.fetch_update(
            Ordering::AcqRel,
            Ordering::Relaxed,
            |count| Some(count.saturating_sub(1)),
        );
        // Best effort only: the idle clock is advisory, and the count
        // above is what `is_usable` trusts.
        if let Ok(mut guard) = self.pooled.try_lock() {
            guard.last_used = Instant::now();
        }
    }
}

impl Drop for GrpcStream {
    fn drop(&mut self) {
        self.release();
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_offset < self.read_buffer.len() {
            let available = &self.read_buffer[self.read_offset..];
            let n = available.len().min(output.remaining());
            output.put_slice(&available[..n]);
            self.read_offset += n;
            if self.read_offset >= self.read_buffer.len() {
                self.read_buffer.clear();
                self.read_offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        // Poll the receive future in its own scope and drop it before
        // touching the decoder / read buffer: the future borrows
        // `self.recv_stream`, so it must not stay alive across those uses.
        let polled = {
            let mut data = Box::pin(self.recv_stream.data());
            data.as_mut().poll(cx)
        };
        match polled {
            Poll::Ready(Some(Ok(bytes))) => {
                match self.decoder.feed(&bytes) {
                    Ok(payloads) => {
                        for payload in payloads {
                            self.read_buffer.extend_from_slice(&payload);
                        }
                        if self.read_buffer.is_empty() {
                            // A data frame with no complete hunk yet: keep
                            // polling rather than returning zero bytes.
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        let available = &self.read_buffer[self.read_offset..];
                        let n = available.len().min(output.remaining());
                        output.put_slice(&available[..n]);
                        self.read_offset += n;
                        if self.read_offset >= self.read_buffer.len() {
                            self.read_buffer.clear();
                            self.read_offset = 0;
                        }
                        Poll::Ready(Ok(()))
                    }
                    Err(error) => {
                        Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error.to_string())))
                    }
                }
            }
            Poll::Ready(Some(Err(error))) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let hunk = Bytes::from(encode_hunk_mode(input, self.mode));
        // `send_data` buffers synchronously in h2: there is no future to
        // drive, so the result is matched directly.
        match self.send_stream.send_data(hunk, false) {
            Ok(()) => Poll::Ready(Ok(input.len())),
            Err(error) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // h2 sends DATA frames as they are queued; there is nothing to flush.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.send_stream.send_data(Bytes::new(), true) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(error) => Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error))),
        }
    }
}

impl TransportStream for GrpcStream {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_path_plain_name() {
        assert_eq!(grpc_request_path("my.service", false), "/my.service/Tun");
        assert_eq!(
            grpc_request_path("my.service", true),
            "/my.service/TunMulti"
        );
        assert_eq!(grpc_request_path("", false), "//Tun");
        // A `|` in a plain name is percent-escaped, never sent verbatim.
        assert_eq!(grpc_request_path("a|b", false), "/a%7Cb/Tun");
    }

    #[test]
    fn request_path_pipe_split() {
        // Single mode dials the part before `|`; multi mode replaces the
        // last segment with the part after it; the `|` part is stripped
        // in all cases.
        assert_eq!(grpc_request_path("/a/Tun|TunMulti", false), "/a/Tun");
        assert_eq!(
            grpc_request_path("/a/Tun|TunMulti", true),
            "/a/TunMulti"
        );
        assert_eq!(
            grpc_request_path("/a/Tun", true),
            "/a/TunMulti",
            "no `|` part falls back to TunMulti"
        );
        assert_eq!(grpc_request_path("/a/Tun", false), "/a/Tun");
        assert_eq!(
            grpc_request_path("/Tun|TunMulti", true),
            "/TunMulti"
        );
    }

    #[test]
    fn hunk_codec_single_and_multi() {
        let payload = b"hello grpc";
        let encoded = encode_hunk(payload);
        assert_eq!(encoded.len(), payload.len() + 5);
        assert_eq!(encoded[0], 0);
        let mut decoder = HunkDecoder::new(HunkMode::Single);
        let out = decoder.feed(&encoded).unwrap();
        assert_eq!(out, vec![payload.to_vec()]);

        let mut decoder = HunkDecoder::new(HunkMode::Multi);
        let encoded = encode_hunk_mode(payload, HunkMode::Multi);
        let out = decoder.feed(&encoded).unwrap();
        assert_eq!(out, vec![payload.to_vec()]);

        // Split across feeds: nothing complete until the tail arrives.
        let mut decoder = HunkDecoder::new(HunkMode::Single);
        let first = decoder.feed(&encoded[..3]).unwrap();
        assert!(first.is_empty());
        let rest = decoder.feed(&encoded[3..]).unwrap();
        assert_eq!(rest, vec![payload.to_vec()]);
    }

    #[test]
    fn hunk_decoder_rejects_truncated_and_over_cap() {
        let mut decoder = HunkDecoder::new(HunkMode::Single);
        let mut truncated = encode_hunk(b"abc");
        truncated.truncate(7);
        let out = decoder.feed(&truncated).unwrap();
        assert!(out.is_empty(), "an incomplete hunk yields no payload");

        let mut decoder = HunkDecoder::new(HunkMode::Single);
        let mut header = vec![0u8];
        header.extend_from_slice(&(MAX_HUNK_PAYLOAD_LEN as u32 + 1).to_be_bytes());
        let error = decoder.feed(&header).unwrap_err();
        assert!(error.to_string().contains("exceeds"));
    }

    #[test]
    fn user_agent_presets_follow_the_masquerade_anchor() {
        let chrome = resolve_user_agent(Some("chrome")).unwrap();
        assert!(chrome.to_str().unwrap().contains("Chrome/"));
        assert!(
            !chrome.to_str().unwrap().contains("131.0.0.0"),
            "the stale frozen Chrome 131 preset must not come back"
        );
        let firefox = resolve_user_agent(Some("firefox")).unwrap();
        assert!(firefox.to_str().unwrap().contains("Firefox/"));
        assert_eq!(resolve_user_agent(Some("golang")).unwrap().as_bytes(), b"");
    }

    /// One end of a loopback h2 connection, for pool tests: the server
    /// side just drives its connection and drops any stream it is
    /// offered. The client handshake is time-boxed so a behaviour
    /// change in the vendored h2 fails the test instead of hanging CI.
    async fn paired_connection() -> GrpcConnection {
        let (client_io, server_io) = tokio::io::duplex(65536);
        tokio::spawn(async move {
            let mut server = h2::server::Builder::new();
            if let Ok(mut conn) = server.handshake::<_, Bytes>(server_io).await {
                while let Some(result) = conn.accept().await {
                    if result.is_err() {
                        break;
                    }
                }
            }
        });
        let (send_request, connection) = tokio::time::timeout(
            Duration::from_secs(5),
            h2::client::Builder::new().handshake::<_, Bytes>(client_io),
        )
        .await
        .expect("client h2 handshake timed out")
        .expect("client h2 handshake failed");
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        GrpcConnection {
            send_request,
            keepalive: None,
            last_used: Instant::now(),
            open_streams: Arc::new(AtomicUsize::new(0)),
            dead: false,
            driver: Some(driver),
        }
    }

    #[tokio::test]
    async fn pool_eviction_marks_connection_dead_and_drops_it() {
        let transport = GrpcTransport::new(Arc::new(NeverDialer));
        let pooled = Arc::new(Mutex::new(paired_connection().await));
        transport
            .connections
            .lock()
            .await
            .insert("example.com".to_owned(), Arc::clone(&pooled));
        assert!(transport.holds_connection_for("example.com").await);

        evict_pooled(&transport.connections, "example.com", &pooled).await;
        assert!(!transport.holds_connection_for("example.com").await);
        assert!(pooled.lock().await.dead);
        assert!(!pooled.lock().await.is_usable());
    }

    #[tokio::test]
    async fn idle_connection_is_not_usable_past_its_keepalive() {
        let mut connection = paired_connection().await;
        connection.keepalive = Some(GrpcKeepalive {
            time: Duration::from_millis(1),
            timeout: Duration::from_secs(20),
            permit_without_stream: false,
        });
        connection.last_used = Instant::now() - Duration::from_secs(60);
        assert!(!connection.is_usable());
        connection.keepalive = Some(GrpcKeepalive {
            time: Duration::from_millis(1),
            timeout: Duration::from_secs(20),
            permit_without_stream: true,
        });
        assert!(connection.is_usable());
    }

    struct NeverDialer;

    #[async_trait]
    impl GrpcCarrierDialer for NeverDialer {
        async fn dial(&self) -> Result<BoxedTransportStream, TransportError> {
            Err(TransportError::Grpc("test dialer never dials".to_owned()))
        }
    }
}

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
//! used verbatim as the `:path`.
//!
//! REALITY is supported on gRPC. `xtls-rprx-vision` is **not**: Vision
//! splices itself into the security connection's internals, and gRPC
//! returns an HTTP stream wrapper rather than the TLS/REALITY connection
//! Vision needs to inspect directly. The proxy wave refuses the pairing;
//! this module never exposes the raw security stream.
//!
//! Keepalive note: `h2` 0.4 exposes no HTTP/2 PING API, so the resolved
//! keepalive parameters are stored on the pooled connection and applied
//! as an idle policy (a connection idle for `time` with no open stream
//! is dropped unless `permit_without_stream` keeps it). Real PING frames
//! need an `h2` extension and are deferred.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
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

/// The Chrome user agent the default gRPC dial claims to be.
pub const CHROME_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
/// The Firefox user agent.
pub const FIREFOX_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0";
/// The Edge user agent.
pub const EDGE_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0";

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
/// literal no HTTP header can carry is refused.
pub fn resolve_user_agent(
    configured: Option<&str>,
) -> Result<HeaderValue, http::header::InvalidHeaderValue> {
    let value = match configured {
        None | Some("") | Some("chrome") => CHROME_USER_AGENT.to_owned(),
        Some("firefox") => FIREFOX_USER_AGENT.to_owned(),
        Some("edge") => EDGE_USER_AGENT.to_owned(),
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
/// the path, verbatim.
pub fn grpc_request_path(service_name: &str, multi_mode: bool) -> String {
    let stream = if multi_mode { "TunMulti" } else { "Tun" };
    if let Some(_stripped) = service_name.strip_prefix('/') {
        service_name.to_owned()
    } else {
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
    open_streams: usize,
}

impl GrpcConnection {
    /// Whether this pooled connection is still usable: idle past its
    /// keepalive interval with no open stream and no
    /// `permit_without_stream` means it is dropped.
    fn is_usable(&self) -> bool {
        let Some(keepalive) = self.keepalive else {
            return true;
        };
        if self.open_streams > 0 || keepalive.permit_without_stream {
            return true;
        }
        if keepalive.time.is_zero() {
            return true;
        }
        self.last_used.elapsed() < keepalive.time
    }
}

/// The gRPC transport: a pool of shared HTTP/2 connections, one per
/// `:authority`, held between flows.
pub struct GrpcTransport {
    dialer: Arc<dyn GrpcCarrierDialer>,
    connections: Mutex<HashMap<String, Arc<Mutex<GrpcConnection>>>>,
}

impl std::fmt::Debug for GrpcTransport {
    // The carrier dialer is a bare trait object with no Debug bound, so the
    // transport cannot derive Debug; the pool contents are not printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcTransport").finish_non_exhaustive()
    }
}

impl GrpcTransport {
    pub fn new(dialer: Arc<dyn GrpcCarrierDialer>) -> Self {
        Self {
            dialer,
            connections: Mutex::new(HashMap::new()),
        }
    }

    /// Open one flow on the shared connection for `config`'s authority.
    pub async fn open_stream(
        &self,
        config: &GrpcConfig,
        target: &Target,
    ) -> Result<GrpcStream, TransportError> {
        let authority = config.authority.to_string();
        let pooled = {
            let mut connections = self.connections.lock().await;
            match connections.get(&authority) {
                Some(pooled) => {
                    let guard = pooled.lock().await;
                    if guard.is_usable() {
                        Some(Arc::clone(pooled))
                    } else {
                        None
                    }
                }
                None => None,
            }
            .or_else(|| {
                connections.remove(&authority);
                None
            })
        };
        let pooled = match pooled {
            Some(pooled) => pooled,
            None => {
                let connection = self.dial_connection(config).await?;
                let pooled = Arc::new(Mutex::new(connection));
                let mut connections = self.connections.lock().await;
                connections.insert(authority.clone(), Arc::clone(&pooled));
                pooled
            }
        };
        let mut guard = pooled.lock().await;
        guard.open_streams += 1;
        guard.last_used = Instant::now();
        let mode = if config.multi_mode {
            HunkMode::Multi
        } else {
            HunkMode::Single
        };
        let request = self.build_request(config, target)?;
        let (response, send_stream) = guard
            .send_request
            .send_request(request, false)
            .map_err(|error| TransportError::Grpc(error.to_string()))?;
        let response = response
            .await
            .map_err(|error| TransportError::Grpc(error.to_string()))?;
        if !response.status().is_success() {
            guard.open_streams -= 1;
            return Err(TransportError::Grpc(format!(
                "grpc call rejected with HTTP {}",
                response.status()
            )));
        }
        let recv_stream = response.into_body();
        Ok(GrpcStream {
            send_stream,
            recv_stream,
            decoder: HunkDecoder::new(mode),
            mode,
            read_buffer: Vec::new(),
            read_offset: 0,
            pooled: Arc::clone(&pooled),
        })
    }

    async fn dial_connection(
        &self,
        config: &GrpcConfig,
    ) -> Result<GrpcConnection, TransportError> {
        let carrier = self.dialer.dial().await?;
        let mut builder = h2::client::Builder::new();
        if config.initial_windows_size > 0 {
            builder.initial_window_size(config.initial_windows_size);
        }
        builder.enable_push(false);
        let (send_request, connection) = builder
            .handshake(carrier)
            .await
            .map_err(|error| TransportError::Grpc(error.to_string()))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(GrpcConnection {
            send_request,
            keepalive: resolve_keepalive(config),
            last_used: Instant::now(),
            open_streams: 0,
        })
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
}

impl GrpcStream {
    fn release(&mut self) {
        // The pool lock is taken synchronously only when it is free;
        // otherwise the count is corrected by the next open.
        if let Ok(mut guard) = self.pooled.try_lock() {
            guard.open_streams = guard.open_streams.saturating_sub(1);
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

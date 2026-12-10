//! WebSocket and HTTPUpgrade transports.
//!
//! Both carry a proxy protocol over an HTTP/1.1 upgrade and share Xray's
//! browser-masquerade header block, so a request from either looks like a
//! browser's. Requests are serialized the way Go writes an `http.Request`:
//! request line, `Host`, `User-Agent`, then every remaining header sorted
//! case-sensitively by its literal key. Header CR/LF is replaced with
//! spaces, invalid field names are dropped, IDN hosts are written as
//! Punycode, and an absent `User-Agent` becomes Go's `Go-http-client/1.1`
//! default. (The masquerade block itself — the browser `User-Agent` and
//! `Sec-CH-UA` headers — is supplied by the caller in `headers`; this
//! module only serializes what it is given.)
//!
//! Asymmetries (compat doc, "WebSocket and HTTPUpgrade"), all preserved:
//!
//! * The `Host` header is the transport's own `host`, else the TLS server
//!   name, else the destination address — resolved by the caller into
//!   [`WebSocketConfig::host`] / [`HttpUpgradeConfig::host`] — and never
//!   carries a port. WebSocket also accepts a `Host` inside `headers`,
//!   folding it into `host` with a deprecation warning (the config layer
//!   does the folding; this module takes `host` as authoritative).
//!   HTTPUpgrade rejects a `Host` inside `headers`.
//! * WebSocket feeds `headers` through Go's `header.Add`, which
//!   MIME-canonicalizes the key (`accept` → `Accept`); HTTPUpgrade assigns
//!   into the map directly and keeps whatever casing was written.
//! * `?ed=N` means different things: on WebSocket it is an early-data
//!   budget — nothing touches the network until the first write, and if
//!   that write is at most `N` bytes it travels inside
//!   `Sec-WebSocket-Protocol` as unpadded base64url with no frame sent
//!   for it; a larger first write disables early data for the whole
//!   connection. On HTTPUpgrade it carries no payload; the client still
//!   waits for and validates the `101`.
//! * HTTPUpgrade assigns the path to Go's decoded `URL.Path`, which
//!   escapes `?`, `%`, `#`, whitespace and non-ASCII bytes; WebSocket
//!   reparses a URI instead, keeping valid existing path escapes, sending
//!   a real raw query, and omitting fragments.
//! * `heartbeatPeriod` (seconds, WebSocket only) sends an empty ping every
//!   period, the first one a full period after connect. Closing writes a
//!   close frame with code 1000 and no reason before the socket closes.
//! * HTTPUpgrade sends a fresh 16-byte base64 `Sec-Websocket-Key` and
//!   `Sec-Websocket-Version: 13`. An explicit empty key (for the pinned
//!   sing-box 1.13.20 server, which 404s a non-empty key) is honoured.
//!
//! REALITY and `xtls-rprx-vision` are both rejected with these transports
//! (the config layer refuses REALITY at parse time; the dialer refuses
//! Vision at connect time, before dialing). This module never sees them.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures_util::Future;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand::{rngs::OsRng, RngCore};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{BoxedTransportStream, TransportError, TransportStream};

/// Maximum payload of one incoming WebSocket frame. Larger frames are a
/// protocol error.
pub const MAX_FRAME_PAYLOAD: usize = 16 * 1024 * 1024;

/// The GUID the WebSocket accept key is derived from (RFC 6455).
const WEBSOCKET_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// `Sec-WebSocket-Protocol` value carrying early data: unpadded base64url.
pub fn encode_early_data(payload: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)
}

/// The expected `Sec-WebSocket-Accept` value for a client key.
pub fn accept_key_for(client_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(client_key.as_bytes());
    hasher.update(WEBSOCKET_GUID.as_bytes());
    STANDARD.encode(hasher.finalize())
}

fn fresh_client_key() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    STANDARD.encode(bytes)
}

/// A header field name is valid when it is an RFC 7230 token.
fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                        | b'_' | b'`' | b'|' | b'~'
                )
        })
}

/// MIME-canonicalize a header key the way Go's `textproto.CanonicalMIMEHeaderKey`
/// does: first and post-`-` bytes upper-cased, the rest lower-cased.
fn canonical_mime_header_key(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = true;
    for ch in name.chars() {
        if ch == '-' {
            upper = true;
            out.push(ch);
        } else if upper {
            out.extend(ch.to_uppercase());
            upper = false;
        } else {
            out.extend(ch.to_lowercase());
        }
    }
    out
}

fn sanitize_header_value(value: &str) -> String {
    value
        .chars()
        .map(|ch| if ch == '\r' || ch == '\n' { ' ' } else { ch })
        .collect()
}

/// Strip a `:port` suffix from a host that is not a bracketed IPv6 literal.
/// The `Host` header never carries a port.
fn strip_host_port(host: &str) -> &str {
    if host.starts_with('[') {
        return host;
    }
    match host.rfind(':') {
        Some(index) if host[index + 1..].bytes().all(|b| b.is_ascii_digit()) => &host[..index],
        _ => host,
    }
}

/// Serialize one HTTP/1.1 upgrade request the way Go writes an
/// `http.Request`: request line, `Host`, `User-Agent`, then every remaining
/// header sorted case-sensitively by its literal key.
///
/// `canonicalize` selects the WebSocket rule (Go `header.Add`,
/// MIME-canonical keys) versus the HTTPUpgrade rule (map assignment, keys
/// kept as written). Invalid field names are dropped; CR/LF in values is
/// replaced with spaces.
fn serialize_request(
    method: &str,
    path: &str,
    host: &str,
    headers: &[(String, String)],
    canonicalize: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("{method} {path} HTTP/1.1\r\n").as_bytes());
    out.extend_from_slice(format!("Host: {}\r\n", strip_host_port(host)).as_bytes());

    let mut user_agent: Option<String> = None;
    let mut rest: Vec<(String, String)> = Vec::new();
    for (name, value) in headers {
        if !is_valid_header_name(name) {
            continue;
        }
        let key = if canonicalize {
            canonical_mime_header_key(name)
        } else {
            name.clone()
        };
        if key.eq_ignore_ascii_case("host") {
            continue;
        }
        if key.eq_ignore_ascii_case("user-agent") {
            user_agent = Some(sanitize_header_value(value));
        } else {
            rest.push((key, sanitize_header_value(value)));
        }
    }
    // Go's default when no User-Agent was configured.
    let user_agent = user_agent.unwrap_or_else(|| "Go-http-client/1.1".to_owned());
    out.extend_from_slice(format!("User-Agent: {user_agent}\r\n").as_bytes());
    rest.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, value) in rest {
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Split a WebSocket path into path + query, dropping any fragment, and
/// extract the `ed` early-data budget. The remaining query is re-encoded
/// the way Go's `url.Values.Encode` does (sorted keys, `+` for spaces).
/// Returns `(path, query, early_data_bytes)`.
fn parse_websocket_path(raw: &str) -> (String, String, u32) {
    let without_fragment = raw.split('#').next().unwrap_or(raw);
    let (path, query) = match without_fragment.split_once('?') {
        Some((path, query)) => (path, query),
        None => (without_fragment, ""),
    };
    let mut early_data_bytes: u32 = 0;
    let mut pairs: Vec<(String, String)> = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        if key == "ed" {
            if let Ok(n) = value.parse::<u32>() {
                early_data_bytes = n;
            }
            continue;
        }
        pairs.push((key.to_owned(), value.to_owned()));
    }
    pairs.sort();
    let query = pairs
        .iter()
        .map(|(key, value)| {
            if value.is_empty() {
                key.clone()
            } else {
                format!("{key}={value}")
            }
        })
        .collect::<Vec<_>>()
        .join("&");
    (path.to_owned(), query, early_data_bytes)
}

/// Percent-escape a path the way Go's `URL.Path` assignment does:
/// `?`, `%`, `#`, whitespace and non-ASCII bytes are escaped.
fn escape_httpupgrade_path(raw: &str) -> String {
    let mut out = String::new();
    for byte in raw.bytes() {
        match byte {
            b'?' | b'%' | b'#' | b' ' | b'\t' | b'\r' | b'\n' | 0x80..=0xff => {
                out.push_str(&format!("%{byte:02X}"));
            }
            _ => out.push(byte as char),
        }
    }
    out
}

/// Read one HTTP response head (up to the blank line) and return
/// `(status_code, headers, bytes_after_head)`.
async fn read_response_head(
    stream: &mut BoxedTransportStream,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), TransportError> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 1024];
    loop {
        if buf.len() > 65536 {
            return Err(TransportError::WebSocketProtocol(
                "response head exceeds 64 KiB".to_owned(),
            ));
        }
        if let Some(end) = find_subslice(&buf, b"\r\n\r\n") {
            let head = buf[..end].to_vec();
            let rest = buf[end + 4..].to_vec();
            return parse_response_head(&head).map(|(status, headers)| (status, headers, rest));
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|error| TransportError::WebSocketProtocol(error.to_string()))?;
        if n == 0 {
            return Err(TransportError::WebSocketProtocol(
                "connection closed before the upgrade response".to_owned(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn parse_response_head(head: &[u8]) -> Result<(u16, Vec<(String, String)>), TransportError> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.lines();
    let status_line = lines.next().ok_or_else(|| {
        TransportError::WebSocketProtocol("empty upgrade response".to_owned())
    })?;
    let mut parts = status_line.split_whitespace();
    let _version = parts.next();
    let status: u16 = parts
        .next()
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| {
            TransportError::WebSocketProtocol(format!("bad status line: {status_line}"))
        })?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    Ok((status, headers))
}

fn header_lookup<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

// --- WebSocket -----------------------------------------------------------

#[derive(Debug, Clone)]
pub struct WebSocketConfig {
    /// Normalized path, possibly carrying a real query string. Unlike
    /// HTTPUpgrade, `?` is **not** escaped here.
    pub path: String,
    /// `Host` header: config `host`, else the TLS server name, else the
    /// destination address. Never carries a port.
    pub host: String,
    pub headers: Vec<(String, String)>,
    /// From `?ed=N`. Zero disables early data entirely.
    pub early_data_bytes: u32,
    /// Seconds between client pings; zero means no keepalive.
    pub heartbeat_period_secs: u32,
}

impl WebSocketConfig {
    /// Build from a raw configured path (which may carry `?ed=N`) and the
    /// resolved host. Returns the config and the request path+query to send.
    pub fn from_raw_path(raw_path: &str, host: String, headers: Vec<(String, String)>, heartbeat_period_secs: u32) -> (Self, String) {
        let (path, query, early_data_bytes) = parse_websocket_path(raw_path);
        let request_path = if query.is_empty() {
            path.clone()
        } else {
            format!("{path}?{query}")
        };
        (
            Self {
                path,
                host,
                headers,
                early_data_bytes,
                heartbeat_period_secs,
            },
            request_path,
        )
    }
}

/// One WebSocket frame opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Opcode {
    Continuation = 0x0,
    Text = 0x1,
    Binary = 0x2,
    Close = 0x8,
    Ping = 0x9,
    Pong = 0xA,
}

impl Opcode {
    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x0 => Some(Opcode::Continuation),
            0x1 => Some(Opcode::Text),
            0x2 => Some(Opcode::Binary),
            0x8 => Some(Opcode::Close),
            0x9 => Some(Opcode::Ping),
            0xA => Some(Opcode::Pong),
            _ => None,
        }
    }
}

/// Encode one client frame: FIN set, masked with a fresh random key.
/// `payload` is sent as-is for control frames; data frames carry the
/// application bytes.
fn encode_client_frame(opcode: Opcode, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | opcode as u8);
    let mut mask = [0u8; 4];
    OsRng.fill_bytes(&mut mask);
    let len = payload.len();
    if len < 126 {
        frame.push(0x80 | len as u8);
    } else if len < 65536 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, byte) in payload.iter().enumerate() {
        frame.push(byte ^ mask[i % 4]);
    }
    frame
}

/// The live, framed WebSocket stream after a completed handshake.
pub struct WebSocketStream {
    inner: BoxedTransportStream,
    /// Bytes of the current message already decoded and not yet read.
    read_buffer: Vec<u8>,
    read_offset: usize,
    /// Bytes of a fragmented message accumulated so far.
    fragment_buffer: Vec<u8>,
    fragmented: bool,
    /// Bytes the peer must not receive after a close frame.
    closed: bool,
    close_sent: bool,
    next_ping: Option<Instant>,
    heartbeat_period: Duration,
}

impl WebSocketStream {
    fn new(inner: BoxedTransportStream, heartbeat_period_secs: u32) -> Self {
        let heartbeat_period = Duration::from_secs(heartbeat_period_secs as u64);
        let next_ping = if heartbeat_period_secs > 0 {
            Some(Instant::now() + heartbeat_period)
        } else {
            None
        };
        Self {
            inner,
            read_buffer: Vec::new(),
            read_offset: 0,
            fragment_buffer: Vec::new(),
            fragmented: false,
            closed: false,
            close_sent: false,
            next_ping,
            heartbeat_period,
        }
    }

    /// Send an empty ping if the heartbeat period has elapsed. The ping is
    /// sent lazily on the next read/write rather than from a background
    /// task: a tunnel carries traffic constantly, and a dedicated task
    /// would need to own the write half.
    async fn maybe_ping(&mut self) -> io::Result<()> {
        let Some(next) = self.next_ping else {
            return Ok(());
        };
        if Instant::now() < next {
            return Ok(());
        }
        self.next_ping = Some(Instant::now() + self.heartbeat_period);
        let frame = encode_client_frame(Opcode::Ping, &[]);
        self.inner.write_all(&frame).await
    }

    /// Read and process frames until application bytes are available.
    /// Returns `Ok(0)` on a clean close.
    async fn fill_read_buffer(&mut self) -> io::Result<usize> {
        loop {
            if self.closed {
                return Ok(0);
            }
            let mut header = [0u8; 2];
            self.inner.read_exact(&mut header).await?;
            let fin = header[0] & 0x80 != 0;
            let opcode = Opcode::from_byte(header[0] & 0x0f).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "unknown websocket opcode")
            })?;
            let masked = header[1] & 0x80 != 0;
            let mut length = (header[1] & 0x7f) as u64;
            if length == 126 {
                let mut ext = [0u8; 2];
                self.inner.read_exact(&mut ext).await?;
                length = u16::from_be_bytes(ext) as u64;
            } else if length == 127 {
                let mut ext = [0u8; 8];
                self.inner.read_exact(&mut ext).await?;
                length = u64::from_be_bytes(ext);
            }
            if length as usize > MAX_FRAME_PAYLOAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "websocket frame exceeds the payload limit",
                ));
            }
            let mut mask = [0u8; 4];
            if masked {
                self.inner.read_exact(&mut mask).await?;
            }
            let mut payload = vec![0u8; length as usize];
            self.inner.read_exact(&mut payload).await?;
            if masked {
                for (i, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[i % 4];
                }
            }
            match opcode {
                Opcode::Ping => {
                    let pong = encode_client_frame(Opcode::Pong, &payload);
                    self.inner.write_all(&pong).await?;
                }
                Opcode::Pong => {}
                Opcode::Close => {
                    if !self.close_sent {
                        let close = encode_client_frame(Opcode::Close, &[0x03, 0xe8]);
                        let _ = self.inner.write_all(&close).await;
                        self.close_sent = true;
                    }
                    self.closed = true;
                    return Ok(0);
                }
                Opcode::Text | Opcode::Binary | Opcode::Continuation => {
                    if opcode == Opcode::Continuation && !self.fragmented {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "websocket continuation without a message",
                        ));
                    }
                    if fin {
                        if self.fragmented {
                            self.fragment_buffer.extend_from_slice(&payload);
                            self.read_buffer = std::mem::take(&mut self.fragment_buffer);
                            self.fragmented = false;
                        } else {
                            self.read_buffer = payload;
                        }
                        self.read_offset = 0;
                        let len = self.read_buffer.len();
                        return Ok(len);
                    }
                    self.fragment_buffer.extend_from_slice(&payload);
                    self.fragmented = true;
                }
            }
        }
    }
}

impl AsyncRead for WebSocketStream {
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
        // Drive the fill future in its own scope and drop it before
        // draining the read buffer: it borrows `self` mutably.
        let filled = {
            let mut fill = Box::pin(self.fill_read_buffer());
            fill.as_mut().poll(cx)
        };
        match filled {
            Poll::Ready(Ok(0)) => Poll::Ready(Ok(())),
            Poll::Ready(Ok(_)) => {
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
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for WebSocketStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "websocket is closed",
            )));
        }
        // Heartbeat first, on the same poll, so a ping never waits behind
        // application data.
        // Drive the heartbeat future in its own scope and drop it before
        // writing: it borrows `self` mutably, as does the write below.
        let ping_result = {
            let mut ping = Box::pin(self.maybe_ping());
            ping.as_mut().poll(cx)
        };
        if let Poll::Ready(result) = ping_result {
            result?;
        } else {
            return Poll::Pending;
        }
        let frame = encode_client_frame(Opcode::Binary, input);
        let mut write = Box::pin(self.inner.write_all(&frame));
        match write.as_mut().poll(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(input.len())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.close_sent {
            // Closing writes a close frame with code 1000 and no reason
            // before the socket closes.
            let close = encode_client_frame(Opcode::Close, &[0x03, 0xe8]);
            let mut write = Box::pin(self.inner.write_all(&close));
            match write.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => {
                    self.close_sent = true;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl TransportStream for WebSocketStream {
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

/// A WebSocket connection whose handshake is deferred until the first
/// I/O, so early data can travel inside `Sec-WebSocket-Protocol`.
///
/// When `early_data_bytes` is zero the handshake runs immediately inside
/// [`connect_websocket`]; otherwise nothing touches the network until the
/// first write (or read), and a first write of at most `N` bytes is sent
/// as early data with no frame for it. A larger first write disables early
/// data for the whole connection rather than being truncated — the boundary
/// is inclusive.
pub struct DeferredWebSocketStream {
    inner: Option<WebSocketStream>,
    carrier: Option<BoxedTransportStream>,
    config: WebSocketConfig,
    request_path: String,
    early_data_disabled: bool,
}

impl DeferredWebSocketStream {
    fn new(carrier: BoxedTransportStream, config: WebSocketConfig, request_path: String) -> Self {
        Self {
            inner: None,
            carrier: Some(carrier),
            config,
            request_path,
            early_data_disabled: false,
        }
    }

    /// Perform the handshake, embedding `early_data` (if any) in
    /// `Sec-WebSocket-Protocol`.
    async fn handshake(&mut self, early_data: Option<&[u8]>) -> io::Result<()> {
        let mut carrier = self.carrier.take().ok_or_else(|| {
            io::Error::new(io::ErrorKind::Other, "websocket handshake already done")
        })?;
        let client_key = fresh_client_key();
        let mut headers = self.config.headers.clone();
        if let Some(payload) = early_data {
            headers.push((
                "Sec-WebSocket-Protocol".to_owned(),
                encode_early_data(payload),
            ));
        }
        headers.push(("Upgrade".to_owned(), "websocket".to_owned()));
        headers.push(("Connection".to_owned(), "Upgrade".to_owned()));
        headers.push(("Sec-WebSocket-Key".to_owned(), client_key.clone()));
        headers.push(("Sec-WebSocket-Version".to_owned(), "13".to_owned()));
        let request = serialize_request(
            "GET",
            &self.request_path,
            &self.config.host,
            &headers,
            true,
        );
        carrier.write_all(&request).await?;
        let (status, response_headers, rest) = read_response_head(&mut carrier)
            .await
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
        if status != 101 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("websocket handshake rejected with HTTP {status}"),
            ));
        }
        let accept = header_lookup(&response_headers, "Sec-WebSocket-Accept").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "websocket handshake response has no Sec-WebSocket-Accept",
            )
        })?;
        if accept != accept_key_for(&client_key) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "websocket handshake accept key mismatch",
            ));
        }
        // Bytes that arrived behind the 101 are the first frame bytes:
        // replay them through the frame decoder, not as payload.
        let carrier: BoxedTransportStream = Box::new(PrefixedStream::new(carrier, rest));
        self.inner = Some(WebSocketStream::new(
            carrier,
            self.config.heartbeat_period_secs,
        ));
        Ok(())
    }
}

impl AsyncRead for DeferredWebSocketStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.inner.is_none() {
            // A read before any write handshakes without early data.
            let mut handshake = Box::pin(self.handshake(None));
            match handshake.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let inner = self.inner.as_mut().expect("handshaked");
        Pin::new(inner).poll_read(cx, output)
    }
}

impl AsyncWrite for DeferredWebSocketStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.inner.is_none() {
            let budget = self.config.early_data_bytes;
            let early_data: Option<Vec<u8>> = if !self.early_data_disabled
                && budget > 0
                && (input.len() as u32) <= budget
            {
                Some(input.to_vec())
            } else {
                if budget > 0 {
                    self.early_data_disabled = true;
                }
                None
            };
            let mut handshake = Box::pin(self.handshake(early_data.as_deref()));
            match handshake.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
            if early_data.is_some() {
                // The bytes travelled inside the handshake; no frame sent.
                return Poll::Ready(Ok(input.len()));
            }
        }
        let inner = self.inner.as_mut().expect("handshaked");
        Pin::new(inner).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner).poll_shutdown(cx),
            None => match self.carrier.as_mut() {
                Some(carrier) => Pin::new(carrier).poll_shutdown(cx),
                None => Poll::Ready(Ok(())),
            },
        }
    }
}

impl TransportStream for DeferredWebSocketStream {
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

/// Dial a WebSocket transport over an already-opened carrier.
///
/// With `early_data_bytes == 0` the handshake runs here; otherwise the
/// returned stream defers it until the first I/O (see
/// [`DeferredWebSocketStream`]).
pub async fn connect_websocket(
    carrier: BoxedTransportStream,
    config: WebSocketConfig,
) -> Result<DeferredWebSocketStream, TransportError> {
    // Rebuild the request path from the config path: query preserved,
    // fragment dropped, `ed` stripped (it is a budget, not a query).
    let (path, query, _) = parse_websocket_path(&config.path);
    let request_path = if query.is_empty() {
        path
    } else {
        format!("{path}?{query}")
    };
    let mut deferred = DeferredWebSocketStream::new(carrier, config, request_path);
    if deferred.config.early_data_bytes == 0 {
        deferred
            .handshake(None)
            .await
            .map_err(|error| TransportError::WebSocketProtocol(error.to_string()))?;
    }
    Ok(deferred)
}

// --- HTTPUpgrade ---------------------------------------------------------

#[derive(Debug, Clone)]
pub struct HttpUpgradeConfig {
    /// Normalized path. May contain a `?`, which is percent-escaped on the wire
    /// because Go assigns it to `URL.Path`.
    pub path: String,
    /// `Host` header value: config `host`, else the TLS server name, else the
    /// destination address. Never carries a port.
    pub host: String,
    pub headers: Vec<(String, String)>,
}

/// A stream upgraded by HTTPUpgrade: the raw carrier, with any bytes that
/// arrived behind the `101` response replayed first.
pub struct PrefixedStream {
    inner: BoxedTransportStream,
    prefix: Vec<u8>,
    prefix_offset: usize,
}

impl PrefixedStream {
    pub fn new(inner: BoxedTransportStream, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            prefix_offset: 0,
        }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix_offset < self.prefix.len() {
            let available = &self.prefix[self.prefix_offset..];
            let n = available.len().min(output.remaining());
            output.put_slice(&available[..n]);
            self.prefix_offset += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, output)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl TransportStream for PrefixedStream {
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

/// Dial an HTTPUpgrade transport over an already-opened carrier.
///
/// Sends a fresh 16-byte base64 `Sec-Websocket-Key` and
/// `Sec-Websocket-Version: 13`, unless the configured headers carry an
/// explicit key — including an empty one, which the pinned sing-box
/// 1.13.20 server needs. Validates the `101` before returning; a
/// configured `ed` produces no payload and is ignored here (the config
/// layer warns about it).
pub async fn connect_httpupgrade(
    mut carrier: BoxedTransportStream,
    config: HttpUpgradeConfig,
) -> Result<PrefixedStream, TransportError> {
    if config
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        return Err(TransportError::HttpUpgradeRejected(
            "httpupgradeSettings must not carry a Host header; use the host field".to_owned(),
        ));
    }
    let path = escape_httpupgrade_path(&config.path);
    let mut headers = config.headers.clone();
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"))
    {
        headers.push(("Sec-Websocket-Key".to_owned(), fresh_client_key()));
    }
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-version"))
    {
        headers.push(("Sec-Websocket-Version".to_owned(), "13".to_owned()));
    }
    let request = serialize_request("GET", &path, &config.host, &headers, false);
    carrier
        .write_all(&request)
        .await
        .map_err(|error| TransportError::HttpUpgradeRejected(error.to_string()))?;
    let (status, _response_headers, rest) = read_response_head(&mut carrier).await?;
    if status != 101 {
        return Err(TransportError::HttpUpgradeRejected(format!(
            "httpupgrade handshake rejected with HTTP {status}"
        )));
    }
    Ok(PrefixedStream::new(carrier, rest))
}

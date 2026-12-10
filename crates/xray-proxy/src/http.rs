//! HTTP/1.1 CONNECT client (RFC 9110 section 9.3.6) with optional Basic
//! authentication (RFC 7617).
//!
//! The request follows the HTTP/1.1 path of Xray-core v26.7.28
//! `proxy/http/client.go`: Go's `Request.Write` puts `Host` and `User-Agent`
//! first and every other header after them, sorted by its literal name, and
//! the tunnel opens only on status 200, not on any 2xx.
//!
//! Two details deliberately differ from Xray. The response head is bounded to
//! [`MAX_HTTP_CONNECT_RESPONSE_HEAD`] bytes, where Go reads it without a
//! limit. And bytes that arrive in the same read as the head are returned to
//! the caller: Xray reads the head through a `bufio.Reader` it then drops, so
//! a proxy or target that speaks first loses its first bytes there.
//!
//! This module does not dial or time out, so a proxy that accepts the
//! connection and then stays silent stalls it forever: callers must bound the
//! whole handshake.
//!
//! TCP only, no mux: an enabled mux fails parsing, as in Xray. Unlike VLESS
//! and Trojan, a plaintext HTTP proxy server is accepted.

use std::fmt;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::Engine as _;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use xray_routing::{Target, TargetAddr};
use zeroize::Zeroizing;

use crate::{validate_server_address, BoxedStream, Outbound, OutboundError};
use std::future::Future;

/// The largest response head, plus any tunnel bytes read with it, that the
/// client buffers before giving up.
pub const MAX_HTTP_CONNECT_RESPONSE_HEAD: usize = 16 * 1024;

/// The largest `user` or `pass`, in bytes. Xray has no limit; this one keeps
/// the request bounded while leaving room for long proxy tokens.
pub const MAX_HTTP_CREDENTIAL_LENGTH: usize = 1024;

const MAX_DOMAIN_LENGTH: usize = u8::MAX as usize;
const READ_CHUNK: usize = 2048;
/// Go's `Request.Write` default when the header map has no `User-Agent`.
const DEFAULT_USER_AGENT: &str = "Go-http-client/1.1";

/// A failed HTTP CONNECT handshake. No variant carries a credential or text
/// from the proxy's response.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum HttpClientError {
    #[error("HTTP CONNECT target port must be nonzero")]
    InvalidTargetPort,
    #[error("HTTP CONNECT target domain must contain 1..=255 URI host characters")]
    InvalidTargetDomain,
    #[error("HTTP CONNECT header name or value is not valid")]
    InvalidHeader,
    #[error("HTTP proxy io error: {0}")]
    Io(io::ErrorKind),
    #[error("HTTP proxy closed the connection before the end of its response head")]
    ConnectionClosed,
    #[error("HTTP proxy response head exceeds {MAX_HTTP_CONNECT_RESPONSE_HEAD} bytes")]
    ResponseTooLarge,
    #[error("malformed HTTP proxy response")]
    MalformedResponse,
    #[error("HTTP proxy requires authentication (status 407)")]
    ProxyAuthenticationRequired,
    #[error("HTTP proxy answered CONNECT with status {0}, not 200")]
    Rejected(u16),
    #[error("HTTP proxy negotiated an application protocol other than http/1.1 or h2")]
    UnsupportedApplicationProtocol,
}

impl From<io::Error> for HttpClientError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// One Basic authentication pair for an HTTP proxy.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpAccount {
    user: Zeroizing<String>,
    pass: Zeroizing<String>,
}

impl HttpAccount {
    /// Returns `None` unless `user` has 1..=1024 bytes without `:`, `pass` has
    /// at most 1024 bytes, and neither contains a control character, which
    /// RFC 7617 excludes from both.
    pub fn new(user: &str, pass: &str) -> Option<Self> {
        let printable = |value: &str| !value.chars().any(char::is_control);
        let valid = (1..=MAX_HTTP_CREDENTIAL_LENGTH).contains(&user.len())
            && pass.len() <= MAX_HTTP_CREDENTIAL_LENGTH
            && !user.contains(':')
            && printable(user)
            && printable(pass);
        valid.then(|| Self {
            user: Zeroizing::new(user.to_owned()),
            pass: Zeroizing::new(pass.to_owned()),
        })
    }

    /// `Basic base64(user ":" pass)`, built without reallocating so that no
    /// unzeroed copy is left behind.
    fn proxy_authorization(&self) -> Zeroizing<String> {
        let mut plain = Zeroizing::new(Vec::with_capacity(self.user.len() + 1 + self.pass.len()));
        plain.extend_from_slice(self.user.as_bytes());
        plain.push(b':');
        plain.extend_from_slice(self.pass.as_bytes());
        let mut value = Zeroizing::new(String::with_capacity(6 + plain.len().div_ceil(3) * 4));
        value.push_str("Basic ");
        base64::engine::general_purpose::STANDARD.encode_string(plain.as_slice(), &mut value);
        value
    }
}

impl fmt::Debug for HttpAccount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpAccount")
            .field("user", &"<redacted>")
            .field("pass", &"<redacted>")
            .finish()
    }
}

/// Builds the CONNECT request for `target`, as Xray-core's HTTP outbound
/// writes it with Go's `Request.Write`.
///
/// `headers` are the request's other fields: the configured custom headers
/// and Xray's browser masquerade block. A `User-Agent` among them replaces
/// Go's default, and a `Proxy-Authorization` replaces the account's, since
/// Xray-core sets the custom headers after it. `Host` comes from the target
/// and `Proxy-Connection` is always `Keep-Alive`, so theirs are skipped, as
/// are the `Content-Length`, `Transfer-Encoding` and `Trailer` that Go
/// writes from the request itself. The target is validated before anything
/// is built, so callers can fail before resolving or dialing the proxy.
pub fn encode_connect_request(
    target: &Target,
    account: Option<&HttpAccount>,
    headers: &[(&str, &str)],
) -> Result<Zeroizing<Vec<u8>>, HttpClientError> {
    let authority = connect_authority(target)?;
    let custom_authorization = headers
        .iter()
        .any(|(name, _)| *name == "Proxy-Authorization");
    let authorization = account
        .filter(|_| !custom_authorization)
        .map(HttpAccount::proxy_authorization);
    let mut fields: Vec<(&str, &str)> = headers
        .iter()
        .copied()
        .filter(|(name, _)| {
            !matches!(
                *name,
                "Host"
                    | "User-Agent"
                    | "Proxy-Connection"
                    | "Content-Length"
                    | "Transfer-Encoding"
                    | "Trailer"
            )
        })
        .chain(
            authorization
                .as_deref()
                .map(|value| ("Proxy-Authorization", value.as_str())),
        )
        .chain([("Proxy-Connection", "Keep-Alive")])
        .collect();
    let user_agent = headers
        .iter()
        .find_map(|&(name, value)| (name == "User-Agent").then_some(value))
        .unwrap_or(DEFAULT_USER_AGENT);
    if fields
        .iter()
        .copied()
        .chain([("User-Agent", user_agent)])
        .any(|(name, value)| !valid_header_name(name) || !valid_header_value(value))
    {
        return Err(HttpClientError::InvalidHeader);
    }
    fields.sort_by(|(left, _), (right, _)| left.as_bytes().cmp(right.as_bytes()));

    // Go omits `User-Agent` when it is set to the empty string.
    let lines: Vec<(&str, &str)> = [("Host", authority.as_str()), ("User-Agent", user_agent)]
        .into_iter()
        .filter(|(_, value)| !value.is_empty())
        .chain(fields)
        .collect();
    let capacity = "CONNECT  HTTP/1.1\r\n\r\n".len()
        + authority.len()
        + lines
            .iter()
            .map(|(name, value)| name.len() + value.len() + 4)
            .sum::<usize>();
    // Sized up front so the buffer holding the credentials never reallocates.
    let mut request = Zeroizing::new(Vec::with_capacity(capacity));
    for part in ["CONNECT ", &authority, " HTTP/1.1\r\n"] {
        request.extend_from_slice(part.as_bytes());
    }
    for (name, value) in &lines {
        for part in [name, ": ", value, "\r\n"] {
            request.extend_from_slice(part.as_bytes());
        }
    }
    request.extend_from_slice(b"\r\n");
    debug_assert_eq!(request.len(), capacity);
    Ok(request)
}

/// Go's HTTP/2 client default when the request has no `User-Agent`.
const DEFAULT_HTTP2_USER_AGENT: &str = "Go-http-client/2.0";

/// The `:authority` and fields of an HTTP/2 CONNECT. Field names are
/// lowercase, as HTTP/2 sends them.
pub struct Http2ConnectRequest {
    authority: String,
    fields: Vec<(String, Zeroizing<String>)>,
}

impl Http2ConnectRequest {
    /// `host:port`, as for HTTP/1.1.
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// The fields in the order they are sent.
    pub fn fields(&self) -> Vec<(&str, &str)> {
        self.fields
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect()
    }
}

impl fmt::Debug for Http2ConnectRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.fields.iter().map(|(name, _)| name.as_str()).collect();
        formatter
            .debug_struct("Http2ConnectRequest")
            .field("authority", &self.authority)
            .field("fields", &names)
            .finish()
    }
}

/// Builds the HTTP/2 CONNECT for `target`, as Go's HTTP/2 client encodes
/// the request Xray-core's HTTP outbound builds when the proxy negotiated
/// `h2`.
///
/// `headers` are the request's other fields with their raw values, the
/// configured custom headers and Xray's browser masquerade block; a
/// `Proxy-Authorization` among them replaces the account's. Then, as Go:
///
/// - `Host`, `Content-Length` and the connection-specific `Connection`,
///   `Proxy-Connection`, `Keep-Alive`, `Transfer-Encoding` and `Upgrade` are
///   not sent, and an `Upgrade`, `Transfer-Encoding` or `Connection` value
///   other than empty, `chunked`, `close` or `keep-alive` as Go allows each
///   fails the request;
/// - a value with a line break or another control byte except a tab fails,
///   where HTTP/1.1 sends line breaks as spaces;
/// - `Cookie` is split at each `;`;
/// - an empty `User-Agent` is not sent, and a missing one is
///   `Go-http-client/2.0`;
/// - `accept-encoding: gzip` follows unless an `Accept-Encoding` or `Range`
///   is set.
///
/// A `TE` other than `trailers` fails too. Go sends it, though HTTP/2
/// forbids it and a conforming proxy refuses the request.
pub fn encode_http2_connect_request(
    target: &Target,
    account: Option<&HttpAccount>,
    headers: &[(&str, &str)],
) -> Result<Http2ConnectRequest, HttpClientError> {
    let authority = connect_authority(target)?;
    let custom_authorization = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("Proxy-Authorization"));
    let authorization = account
        .filter(|_| !custom_authorization)
        .map(HttpAccount::proxy_authorization);
    let all: Vec<(&str, &str)> = authorization
        .as_deref()
        .map(|value| ("Proxy-Authorization", value.as_str()))
        .into_iter()
        .chain(headers.iter().copied())
        .collect();

    // Go checks every field before it encodes any.
    for &(name, value) in &all {
        let allowed = valid_header_name(name)
            && valid_header_value(value)
            && match name.to_ascii_lowercase().as_str() {
                "upgrade" | "transfer-encoding" => matches!(value, "" | "chunked"),
                "connection" => {
                    value.is_empty()
                        || value.eq_ignore_ascii_case("close")
                        || value.eq_ignore_ascii_case("keep-alive")
                }
                "te" => value == "trailers",
                _ => true,
            };
        if !allowed {
            return Err(HttpClientError::InvalidHeader);
        }
    }

    let mut fields: Vec<(String, Zeroizing<String>)> = Vec::with_capacity(all.len() + 2);
    let mut push = |name: &str, value: &str| {
        fields.push((name.to_owned(), Zeroizing::new(value.to_owned())));
    };
    let mut user_agent = false;
    for &(name, value) in &all {
        let name = name.to_ascii_lowercase();
        match name.as_str() {
            "host" | "content-length" | "connection" | "proxy-connection" | "transfer-encoding"
            | "upgrade" | "keep-alive" => {}
            "user-agent" => {
                user_agent = true;
                if !value.is_empty() {
                    push("user-agent", value);
                }
            }
            "cookie" => {
                // Go's split: each `;` ends a field, the spaces after it go.
                let mut rest = value;
                while let Some(end) = rest.find(';') {
                    push("cookie", &rest[..end]);
                    rest = rest[end + 1..].trim_start_matches(' ');
                }
                if !rest.is_empty() {
                    push("cookie", rest);
                }
            }
            _ => push(&name, value),
        }
    }
    let present = |wanted: &str| {
        all.iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(wanted))
    };
    if !present("Accept-Encoding") && !present("Range") {
        push("accept-encoding", "gzip");
    }
    if !user_agent {
        push("user-agent", DEFAULT_HTTP2_USER_AGENT);
    }
    Ok(Http2ConnectRequest { authority, fields })
}

/// Sends `request` over an established `stream` and reads the response head.
///
/// On status 200 the stream is positioned after the head, and the returned
/// bytes are tunnel bytes that arrived with it; the caller must deliver them
/// before reading the stream again. `Content-Length` and `Transfer-Encoding`
/// in the 200 response are ignored, as RFC 9110 section 9.3.6 requires.
pub async fn http_connect<S>(stream: &mut S, request: &[u8]) -> Result<Vec<u8>, HttpClientError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(request).await?;
    stream.flush().await?;
    read_connect_response(stream).await
}

/// `host:port` for the request line and `Host`, as Go's `net.JoinHostPort`
/// writes it. An IPv4-mapped IPv6 target is sent as IPv4, as Xray does.
fn connect_authority(target: &Target) -> Result<String, HttpClientError> {
    if target.port == 0 {
        return Err(HttpClientError::InvalidTargetPort);
    }
    Ok(match &target.addr {
        TargetAddr::Ip(ip) => match ip.to_canonical() {
            IpAddr::V4(ip) => format!("{ip}:{}", target.port),
            IpAddr::V6(ip) => format!("[{ip}]:{}", target.port),
        },
        TargetAddr::Domain(domain) if valid_domain(domain) => format!("{domain}:{}", target.port),
        TargetAddr::Domain(_) => return Err(HttpClientError::InvalidTargetDomain),
    })
}

/// An RFC 3986 `reg-name` (unreserved, percent and sub-delimiter characters),
/// so the authority can neither break the request line nor smuggle a port,
/// user info or path. Non-ASCII names are refused rather than converted.
fn valid_domain(domain: &str) -> bool {
    (1..=MAX_DOMAIN_LENGTH).contains(&domain.len())
        && domain
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~%!$&'()*+,;=".contains(&byte))
}

/// RFC 9110 `token`.
fn valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_token_byte)
}

/// No line break or other control byte except horizontal tab.
fn valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte == b'\t' || !byte.is_ascii_control())
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Reads up to the empty line that ends the head and returns what follows it.
async fn read_connect_response<S>(stream: &mut S) -> Result<Vec<u8>, HttpClientError>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = Vec::with_capacity(READ_CHUNK);
    let mut scanned = 0;
    loop {
        if let Some((head_len, end)) = find_head_end(&buffer, scanned) {
            validate_response_head(&buffer[..head_len])?;
            return Ok(buffer.split_off(end));
        }
        // A terminator can straddle reads, so rescan the last two bytes.
        scanned = buffer.len().saturating_sub(2);
        let room = MAX_HTTP_CONNECT_RESPONSE_HEAD - buffer.len();
        if room == 0 {
            return Err(HttpClientError::ResponseTooLarge);
        }
        let start = buffer.len();
        buffer.resize(start + room.min(READ_CHUNK), 0);
        let read = stream.read(&mut buffer[start..]).await?;
        buffer.truncate(start + read);
        if read == 0 {
            return Err(HttpClientError::ConnectionClosed);
        }
    }
}

/// Finds the empty line, accepting bare `LF` line ends as Go does. Returns the
/// head length up to and including the last header line's `LF`, and the
/// offset of the first byte after the empty line.
fn find_head_end(buffer: &[u8], from: usize) -> Option<(usize, usize)> {
    (from..buffer.len())
        .filter(|&index| buffer[index] == b'\n')
        .find_map(|index| match &buffer[index + 1..] {
            [b'\n', ..] => Some((index + 1, index + 2)),
            [b'\r', b'\n', ..] => Some((index + 1, index + 3)),
            _ => None,
        })
}

/// Checks the status line and the header syntax, then requires status 200.
///
/// As in Go's `ReadResponse`, a malformed header fails even when the status
/// would be refused anyway. Header values are not interpreted.
fn validate_response_head(head: &[u8]) -> Result<(), HttpClientError> {
    let mut lines = head
        .split(|&byte| byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    let status = parse_status_line(lines.next().unwrap_or_default())?;
    let mut previous_field = false;
    for line in lines.filter(|line| !line.is_empty()) {
        let valid = match line {
            // obs-fold continues the previous field (RFC 9112 section 5.2).
            [b' ' | b'\t', ..] => previous_field && valid_field_bytes(line),
            _ => line
                .iter()
                .position(|&byte| byte == b':')
                .is_some_and(|colon| {
                    colon > 0
                        && line[..colon].iter().copied().all(is_token_byte)
                        && valid_field_bytes(&line[colon + 1..])
                }),
        };
        if !valid {
            return Err(HttpClientError::MalformedResponse);
        }
        previous_field = true;
    }
    match status {
        200 => Ok(()),
        407 => Err(HttpClientError::ProxyAuthenticationRequired),
        status => Err(HttpClientError::Rejected(status)),
    }
}

/// `HTTP/1.x SP 3DIGIT [SP reason]`. Like Go, the code must be exactly three
/// digits followed by a space or the end of the line.
fn parse_status_line(line: &[u8]) -> Result<u16, HttpClientError> {
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))
        .ok_or(HttpClientError::MalformedResponse)?;
    let (code, reason) = rest
        .split_at_checked(3)
        .ok_or(HttpClientError::MalformedResponse)?;
    if !code.iter().all(u8::is_ascii_digit)
        || !matches!(reason, [] | [b' ', ..])
        || !valid_field_bytes(reason)
    {
        return Err(HttpClientError::MalformedResponse);
    }
    Ok(code
        .iter()
        .fold(0, |status, digit| status * 10 + u16::from(digit - b'0')))
}

/// Field values and reason phrases: no control byte except horizontal tab.
fn valid_field_bytes(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&byte| byte == b'\t' || !byte.is_ascii_control())
}

// ---------------------------------------------------------------------------
// Header templates (Go text/template subset)
// ---------------------------------------------------------------------------

pub use http_template::HttpHeaderTemplate;

mod http_template {
    //! Custom header values of the HTTP outbound, read and filled in as
    //! Xray-core v26.10.31 does with Go's `text/template`: each value may name
    //! the connection's `Source` and `Target` destinations.
    //!
    //! Only text, comments and these field actions are read:
    //! `{{.Source}}`, `{{.Target}}` and their `.Address`, `.Port`, `.Network` and
    //! `.NetAddr`, each with Go's `{{-` and `-}}` trim markers. Any other action
    //! is refused when the configuration is read, where Xray-core would fail
    //! each connection when it fills the value in.

    use std::fmt;
    use std::net::{IpAddr, SocketAddr};

    use xray_routing::{Target, TargetAddr};

    /// A header value as Xray-core's HTTP outbound fills it in. Its `Debug`
    /// shows nothing of it, since a value can carry a token.
    #[derive(Clone, PartialEq, Eq)]
    pub struct HttpHeaderTemplate {
        parts: Vec<Part>,
    }

    impl fmt::Debug for HttpHeaderTemplate {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("HttpHeaderTemplate(<redacted>)")
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Part {
        Text(String),
        Field(Endpoint, Field),
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Endpoint {
        Source,
        Target,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Field {
        /// The destination itself, as Xray-core's `Destination.String` writes
        /// it: `tcp:` and its `NetAddr`.
        Destination,
        Address,
        Port,
        Network,
        NetAddr,
    }

    impl HttpHeaderTemplate {
        /// Reads `text` as Go's `text/template` would, refusing actions other
        /// than the fields this module fills in.
        pub fn parse(text: &str) -> Result<Self, String> {
            let mut parts = Vec::new();
            let mut rest = text;
            // Set by `-}}`: Go trims the white space that starts the next text.
            let mut trim_next = false;
            while let Some(open) = rest.find("{{") {
                let mut before = &rest[..open];
                if trim_next {
                    before = before.trim_start_matches(is_go_space);
                }
                let mut action = &rest[open + 2..];
                // `{{- ` trims the text before; the dash needs space after it.
                if let Some(trimmed) = action.strip_prefix('-') {
                    if trimmed.starts_with(is_go_space) {
                        before = before.trim_end_matches(is_go_space);
                        action = trimmed;
                    }
                }
                push_text(&mut parts, before);
                let (body, after, trims) = split_action(action)?;
                trim_next = trims;
                if let Some(part) = parse_action(body)? {
                    parts.push(part);
                }
                rest = after;
            }
            let tail = if trim_next {
                rest.trim_start_matches(is_go_space)
            } else {
                rest
            };
            push_text(&mut parts, tail);
            Ok(Self { parts })
        }

        /// Whether the value names the connection's source, which then has to
        /// reach the outbound.
        pub fn uses_source(&self) -> bool {
            self.parts
                .iter()
                .any(|part| matches!(part, Part::Field(Endpoint::Source, _)))
        }

        /// The value for a connection from `source` to `target`, with line
        /// breaks turned into spaces and surrounding white space trimmed, as
        /// Go's `Header.Write` writes it over HTTP/1.1.
        pub fn render(&self, source: Option<SocketAddr>, target: &Target) -> String {
            http1_header_value(&self.render_raw(source, target))
        }

        /// The value for a connection from `source` to `target` as Go's
        /// `text/template` fills it in, before any encoding: Go's HTTP/2 client
        /// sends it as it is. Without a source, as for a connection no inbound
        /// made, Xray-core names `tcp:0.0.0.0:0`.
        pub fn render_raw(&self, source: Option<SocketAddr>, target: &Target) -> String {
            let mut value = String::new();
            for part in &self.parts {
                match part {
                    Part::Text(text) => value.push_str(text),
                    Part::Field(endpoint, field) => {
                        let (address, port) = match endpoint {
                            Endpoint::Source => source.map_or_else(
                                || ("0.0.0.0".to_owned(), 0),
                                |source| (ip_text(source.ip()), source.port()),
                            ),
                            Endpoint::Target => (target_address(target), target.port),
                        };
                        match field {
                            Field::Destination => {
                                value.push_str("tcp:");
                                value.push_str(&address);
                                value.push(':');
                                value.push_str(&port.to_string());
                            }
                            Field::Address => value.push_str(&address),
                            Field::Port => value.push_str(&port.to_string()),
                            Field::Network => value.push_str("TCP"),
                            Field::NetAddr => {
                                value.push_str(&address);
                                value.push(':');
                                value.push_str(&port.to_string());
                            }
                        }
                    }
                }
            }
            value
        }
    }

    /// `value` as Go's `Header.Write` sends it over HTTP/1.1: line breaks turned
    /// into spaces and surrounding spaces and tabs trimmed.
    fn http1_header_value(value: &str) -> String {
        value
            .replace(['\r', '\n'], " ")
            .trim_matches(|c| matches!(c, ' ' | '\t'))
            .to_owned()
    }

    fn push_text(parts: &mut Vec<Part>, text: &str) {
        if !text.is_empty() {
            parts.push(Part::Text(text.to_owned()));
        }
    }

    /// Go's `text/template` reads these as white space around trim markers.
    fn is_go_space(c: char) -> bool {
        matches!(c, ' ' | '\t' | '\r' | '\n')
    }

    /// Splits an action after its `{{` (and any `{{-`) into its body, the text
    /// after its `}}`, and whether it ends with the `-}}` trim marker.
    fn split_action(action: &str) -> Result<(&str, &str, bool), String> {
        // A comment may hold `}}` before its `*/`.
        let search_from = if action.trim_start_matches(is_go_space).starts_with("/*") {
            action.find("*/").ok_or("an unclosed template comment")?
        } else {
            0
        };
        let close = action[search_from..]
            .find("}}")
            .map(|close| close + search_from)
            .ok_or("an unclosed template action")?;
        let body = &action[..close];
        let after = &action[close + 2..];
        if let Some(trimmed) = body.strip_suffix('-') {
            if trimmed.ends_with(is_go_space) {
                return Ok((trimmed, after, true));
            }
        }
        Ok((body, after, false))
    }

    /// One action's body: a comment, which fills in nothing, or a field.
    fn parse_action(body: &str) -> Result<Option<Part>, String> {
        let body = body.trim_matches(is_go_space);
        if let Some(comment) = body.strip_prefix("/*") {
            return if comment.ends_with("*/") {
                Ok(None)
            } else {
                Err("a template comment must end its action".to_owned())
            };
        }
        let mut names = body.strip_prefix('.').map(|chain| chain.split('.'));
        let endpoint = match names.as_mut().and_then(Iterator::next) {
            Some("Source") => Endpoint::Source,
            Some("Target") => Endpoint::Target,
            _ => return Err(format!("unsupported template action `{{{{{body}}}}}`")),
        };
        let field = match names.as_mut().and_then(Iterator::next) {
            None => Field::Destination,
            Some("Address") => Field::Address,
            Some("Port") => Field::Port,
            Some("Network") => Field::Network,
            Some("NetAddr") => Field::NetAddr,
            Some(_) => return Err(format!("unsupported template action `{{{{{body}}}}}`")),
        };
        if names.and_then(|mut rest| rest.next()).is_some() {
            return Err(format!("unsupported template action `{{{{{body}}}}}`"));
        }
        Ok(Some(Part::Field(endpoint, field)))
    }

    /// An address as Xray-core's `Address.String` writes it: IPv6 in brackets,
    /// an IPv4-mapped one as IPv4.
    fn ip_text(ip: IpAddr) -> String {
        match ip.to_canonical() {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => format!("[{ip}]"),
        }
    }

    fn target_address(target: &Target) -> String {
        match &target.addr {
            TargetAddr::Ip(ip) => ip_text(*ip),
            TargetAddr::Domain(domain) => domain.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// Prefix stream: tunnel bytes read with the response head
// ---------------------------------------------------------------------------

/// A carrier that first yields `prefix` bytes (tunnel bytes that arrived
/// with the CONNECT response head), then the carrier itself. Writes go
/// straight to the carrier.
struct PrefixStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxedStream,
}

impl AsyncRead for PrefixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = out.remaining().min(self.prefix.len() - self.pos);
            out.put_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, out)
    }
}

impl AsyncWrite for PrefixStream {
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

// ---------------------------------------------------------------------------
// Outbound
// ---------------------------------------------------------------------------

/// A configured HTTP outbound: one proxy server, optional credentials, custom
/// headers.
///
/// TCP only, no mux (an enabled mux fails parsing, as in Xray). The HTTP/2
/// CONNECT path ([`encode_http2_connect_request`]) is available to the core
/// when the carrier negotiated `h2`; [`Outbound::wrap`] always does the
/// HTTP/1.1 CONNECT.
pub struct HttpOutbound {
    tag: String,
    server: TargetAddr,
    port: u16,
    account: Option<HttpAccount>,
    headers: Vec<(String, HttpHeaderTemplate)>,
    level: u32,
}

impl HttpOutbound {
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        port: u16,
        account: Option<HttpAccount>,
        headers: Vec<(String, HttpHeaderTemplate)>,
        level: u32,
    ) -> Result<Self, OutboundError> {
        validate_server_address("http", &server)?;
        if port == 0 {
            return Err(OutboundError::InvalidServer {
                protocol: "http",
                detail: "port must be nonzero".to_owned(),
            });
        }
        Ok(Self {
            tag: tag.into(),
            server,
            port,
            account,
            headers,
            level,
        })
    }

    pub fn server(&self) -> &TargetAddr {
        &self.server
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn account(&self) -> Option<&HttpAccount> {
        self.account.as_ref()
    }

    pub fn level(&self) -> u32 {
        self.level
    }
}

impl Outbound for HttpOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &'static str {
        "http"
    }

    fn supports_mux(&self) -> bool {
        false
    }

    fn supports_udp(&self) -> bool {
        false
    }

    fn wrap<'a>(
        &'a self,
        mut carrier: BoxedStream,
        target: &'a Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send + 'a>> {
        Box::pin(async move {
            let target = target.clone();
            // Templates render against the connection's source, which the
            // core does not hand to this wave; without one Xray names
            // `tcp:0.0.0.0:0` for `{{.Source}}`.
            let rendered: Vec<(String, String)> = self
                .headers
                .iter()
                .map(|(name, template)| (name.clone(), template.render(None, &target)))
                .collect();
            let header_refs: Vec<(&str, &str)> = rendered
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            let request = encode_connect_request(&target, self.account.as_ref(), &header_refs)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let prefix = http_connect(&mut carrier, &request)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let stream = PrefixStream {
                prefix,
                pos: 0,
                inner: carrier,
            };
            Ok(Box::pin(stream) as BoxedStream)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use xray_routing::Network;

    fn target() -> Target {
        Target::new(TargetAddr::Domain("example.test".into()), 443, Network::Tcp)
    }

    #[test]
    fn connect_request_orders_host_and_user_agent_first() {
        let request = encode_connect_request(
            &target(),
            None,
            &[("X-Custom", "1"), ("User-Agent", "Test/1.0")],
        )
        .unwrap();
        let text = std::str::from_utf8(&request).unwrap();
        assert!(text.starts_with("CONNECT example.test:443 HTTP/1.1\r\n"));
        assert!(text.contains("Host: example.test:443\r\n"));
        assert!(text.contains("User-Agent: Test/1.0\r\n"));
        assert!(text.contains("Proxy-Connection: Keep-Alive\r\n"));
        assert!(text.contains("X-Custom: 1\r\n"));
    }

    #[test]
    fn account_validation_rejects_colons_and_controls() {
        assert!(HttpAccount::new("user", "pass").is_some());
        assert!(HttpAccount::new("us:er", "pass").is_none());
        assert!(HttpAccount::new("", "pass").is_none());
        assert!(HttpAccount::new("user", "pa\nss").is_none());
    }

    #[test]
    fn template_renders_target_fields() {
        let template = HttpHeaderTemplate::parse("id={{.Target.Address}}:{{.Target.Port}}").unwrap();
        assert_eq!(
            template.render(None, &target()),
            "id=example.test:443"
        );
        assert!(HttpHeaderTemplate::parse("{{.Unknown}}").is_err());
        assert!(HttpHeaderTemplate::parse("{{.Target.Foo}}").is_err());
    }

    #[tokio::test]
    async fn http_connect_returns_tunnel_bytes_with_the_head() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let request = encode_connect_request(&target(), None, &[]).unwrap();
        let run = tokio::spawn(async move { http_connect(&mut client, &request).await.unwrap() });
        let mut buf = [0; 128];
        let n = server.read(&mut buf).await.unwrap();
        assert!(std::str::from_utf8(&buf[..n])
            .unwrap()
            .starts_with("CONNECT example.test:443 HTTP/1.1\r\n"));
        server
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nTUNNEL")
            .await
            .unwrap();
        assert_eq!(run.await.unwrap(), b"TUNNEL");
    }

    #[tokio::test]
    async fn http_connect_rejects_407_and_non_200() {
        for status in ["HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
            "HTTP/1.1 403 Forbidden\r\n\r\n"]
        {
            let (mut client, mut server) = tokio::io::duplex(4096);
            let request = encode_connect_request(&target(), None, &[]).unwrap();
            let run = tokio::spawn(async move { http_connect(&mut client, &request).await });
            let mut buf = [0; 128];
            server.read(&mut buf).await.unwrap();
            server.write_all(status.as_bytes()).await.unwrap();
            assert!(run.await.unwrap().is_err());
        }
    }
}

//! XHTTP (SplitHTTP) transport: HTTP/1.1, HTTP/2 and HTTP/3.
//!
//! `network: "xhttp"` (and the legacy `"splithttp"` spelling) select this
//! client. The settings blocks are `xhttpSettings` and
//! `splithttpSettings`; when both are present `xhttpSettings` wins
//! unconditionally. A missing selected block is the ordinary zero-valued
//! Xray config, not an error.
//!
//! Engine selection (compat doc, "XHTTP") — by configured security and
//! ALPN, not a fallback ladder:
//!
//! | Stream security and configured ALPN | Engine |
//! | --- | --- |
//! | `none` | HTTP/1.1 |
//! | TLS with exactly `["http/1.1"]` | HTTP/1.1 |
//! | TLS with exactly `["h3"]` | HTTP/3 over QUIC v1 |
//! | TLS with any other list, including empty or multi-valued | HTTP/2 |
//! | REALITY | HTTP/2 |
//!
//! The H3 branch requires TLS, advertises exactly `h3`, and never retries
//! over H2/H1. REALITY is supported on H2. Without VLESS encryption,
//! Vision is refused: XHTTP returns an HTTP stream wrapper rather than
//! the TLS/REALITY connection Vision needs to inspect directly.
//!
//! Modes (all active on H1/H2/H3):
//!
//! * `packet-up` opens one session downlink and sends numbered, bounded
//!   uplink requests. HTTP/1.1 waits for and drains each response before
//!   safely reusing that upload socket; H2/H3 may monitor bounded
//!   responses concurrently after the corresponding request body has
//!   uploaded.
//! * `stream-up` opens a separate session downlink and streaming uplink.
//!   H1 uses chunked transfer encoding; H2/H3 use streaming DATA.
//! * `stream-one` uses one full-duplex request with no session or sequence.
//!
//! `mode: "auto"` becomes `packet-up` without REALITY and `stream-one`
//! with REALITY. The two split modes generate one fresh logical-session
//! ID per flow and reuse it across that flow's downlink and uplink
//! requests; `stream-one` has no session ID.
//!
//! `host` resolves the HTTP authority ahead of `tlsSettings.serverName`
//! or `realitySettings.serverName`, then the VLESS server address. A
//! `Host` entry inside `headers` is rejected. Other valid header names
//! are MIME-canonicalized as Xray's `http.Header.Add` does.
//!
//! Padding: `xPaddingBytes` contributes to the peer's request-size
//! budget; omitting it selects the client default `100-1000`. An XHTTP
//! share link must therefore carry server-specific settings through
//! `extra`; importers preserve `extra` exactly.
//!
//! `h2StreamReceiveWindow` is a DMcore extension (65,535..=16,777,216
//! bytes, default 4,194,304): the receive window of each HTTP/2 stream.
//! It does not change upload credit, H1, H3, gRPC or the fixed 16 MiB
//! connection receive window.
//!
//! The xmux scheduler is implemented rather than merely parsed: enabling
//! positive `maxConnections` together with positive `maxConcurrency` is
//! rejected, as Xray rejects it.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures_util::Future;

use bytes::{Buf, Bytes};
use http::{Request, Uri};
use rand::{rngs::OsRng, Rng, RngCore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex;

use crate::{BoxedTransportStream, TransportError, TransportStream};

/// Default `xPaddingBytes` when the config omits it.
pub const DEFAULT_XPADDING_BYTES: (u32, u32) = (100, 1000);
/// Default H2 stream receive window (4 MiB, the issue #28 policy).
pub const DEFAULT_H2_STREAM_RECEIVE_WINDOW: u32 = 4 * 1024 * 1024;
/// Fixed H2 connection receive window (16 MiB).
pub const H2_CONNECTION_RECEIVE_WINDOW: u32 = 16 * 1024 * 1024;
pub const MIN_H2_STREAM_RECEIVE_WINDOW: u32 = 65_535;
pub const MAX_H2_STREAM_RECEIVE_WINDOW: u32 = 16_777_216;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XhttpScheme {
    Http,
    Https,
}

impl XhttpScheme {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XhttpEndpoint {
    pub scheme: XhttpScheme,
    pub authority: String,
}

impl XhttpEndpoint {
    pub fn new(
        scheme: XhttpScheme,
        authority: impl Into<String>,
    ) -> Result<Self, XhttpConfigError> {
        let authority = authority.into();
        if authority.is_empty() {
            return Err(XhttpConfigError::EmptyAuthority);
        }
        Ok(Self { scheme, authority })
    }
}

/// A range field: a JSON integer or Xray's string form such as
/// `"100-1000"`. Null retains Go's zero-value semantics (handled by the
/// config layer before it reaches here).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XhttpRange {
    pub from: u32,
    pub to: u32,
}

impl XhttpRange {
    pub const fn exact(value: u32) -> Self {
        Self {
            from: value,
            to: value,
        }
    }

    pub fn normalize(&self) -> NormalizedRange {
        NormalizedRange {
            from: self.from.min(self.to),
            to: self.from.max(self.to),
        }
    }
}

/// A normalized range. Equal bounds are exact; unequal bounds are drawn
/// from Xray's half-open `[from, to)` range after ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NormalizedRange {
    pub from: u32,
    pub to: u32,
}

impl NormalizedRange {
    pub const fn exact(value: u32) -> Self {
        Self {
            from: value,
            to: value,
        }
    }

    /// Draw one value: exact when the bounds are equal, else uniform from
    /// the half-open `[from, to)` range.
    pub fn draw<R: RngCore + ?Sized>(&self, rng: &mut R) -> u32 {
        if self.from == self.to {
            self.from
        } else {
            rng.gen_range(self.from..self.to)
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum XhttpModeSelection {
    #[default]
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XhttpMode {
    PacketUp,
    StreamUp,
    StreamOne,
}

impl XhttpMode {
    /// Resolve `auto`: `packet-up` without REALITY, `stream-one` with it.
    pub fn resolve(selection: XhttpModeSelection, is_reality: bool) -> Self {
        match selection {
            XhttpModeSelection::Auto => {
                if is_reality {
                    XhttpMode::StreamOne
                } else {
                    XhttpMode::PacketUp
                }
            }
            XhttpModeSelection::PacketUp => XhttpMode::PacketUp,
            XhttpModeSelection::StreamUp => XhttpMode::StreamUp,
            XhttpModeSelection::StreamOne => XhttpMode::StreamOne,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum XhttpPaddingPlacement {
    Cookie,
    Header,
    Query,
    #[default]
    QueryInHeader,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum XhttpPaddingMethod {
    #[default]
    RepeatX,
    Tokenish,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum XhttpMetadataPlacement {
    #[default]
    Path,
    Cookie,
    Header,
    Query,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum XhttpUplinkDataPlacement {
    #[default]
    Auto,
    Body,
    Cookie,
    Header,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XhttpMetadataConfig {
    pub placement: XhttpMetadataPlacement,
    pub key: String,
}

impl Default for XhttpMetadataConfig {
    fn default() -> Self {
        Self {
            placement: XhttpMetadataPlacement::Path,
            key: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XhttpPaddingConfig {
    pub range: NormalizedRange,
    pub obfs_mode: bool,
    pub key: String,
    pub header: String,
    pub placement: XhttpPaddingPlacement,
    pub method: XhttpPaddingMethod,
}

impl Default for XhttpPaddingConfig {
    fn default() -> Self {
        Self {
            range: NormalizedRange {
                from: DEFAULT_XPADDING_BYTES.0,
                to: DEFAULT_XPADDING_BYTES.1,
            },
            obfs_mode: false,
            key: String::new(),
            header: String::new(),
            placement: XhttpPaddingPlacement::QueryInHeader,
            method: XhttpPaddingMethod::RepeatX,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XhttpSessionIdConfig {
    pub table: String,
    pub length: NormalizedRange,
}

impl Default for XhttpSessionIdConfig {
    fn default() -> Self {
        Self {
            table: String::new(),
            length: NormalizedRange::exact(0),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XhttpUplinkDataConfig {
    pub placement: XhttpUplinkDataPlacement,
    pub key: String,
    pub chunk_size: NormalizedRange,
}

impl Default for XhttpUplinkDataConfig {
    fn default() -> Self {
        Self {
            placement: XhttpUplinkDataPlacement::Auto,
            key: String::new(),
            chunk_size: NormalizedRange::exact(0),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XhttpXmuxConfig {
    pub max_concurrency: i64,
    pub max_connections: i64,
    pub max_reuse_times: i64,
    pub max_request_times: i64,
    pub max_reusable_secs: i64,
    pub keep_alive_period_secs: i64,
}

impl Default for XhttpXmuxConfig {
    fn default() -> Self {
        Self {
            max_concurrency: 0,
            max_connections: 0,
            max_reuse_times: 0,
            max_request_times: 0,
            max_reusable_secs: 0,
            keep_alive_period_secs: 0,
        }
    }
}

/// Raw (pre-normalization) XHTTP settings, as the config layer decodes
/// them. `normalize` applies Xray's defaults and cross-field rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XhttpConfigInput {
    pub mode: XhttpModeSelection,
    pub is_reality: bool,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub x_padding_bytes: XhttpRange,
    pub x_padding_obfs_mode: bool,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub x_padding_placement: XhttpPaddingPlacement,
    pub x_padding_method: XhttpPaddingMethod,
    pub uplink_http_method: String,
    pub session_placement: XhttpMetadataPlacement,
    pub session_key: String,
    pub session_id_table: String,
    pub session_id_length: XhttpRange,
    pub seq_placement: XhttpMetadataPlacement,
    pub seq_key: String,
    pub uplink_data_placement: XhttpUplinkDataPlacement,
    pub uplink_data_key: String,
    pub uplink_chunk_size: XhttpRange,
    pub no_grpc_header: bool,
    pub sc_max_each_post_bytes: XhttpRange,
    pub sc_min_posts_interval_ms: XhttpRange,
    pub sc_max_buffered_posts: i64,
    pub sc_stream_up_server_secs: XhttpRange,
    pub h2_stream_receive_window: Option<u32>,
    pub xmux: XhttpXmuxConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XhttpConfig {
    pub mode: XhttpMode,
    pub path: String,
    pub raw_query: String,
    pub fragment: String,
    pub headers: Vec<(String, String)>,
    pub padding: XhttpPaddingConfig,
    pub uplink_http_method: String,
    pub session: XhttpMetadataConfig,
    pub session_id: XhttpSessionIdConfig,
    pub sequence: XhttpMetadataConfig,
    pub uplink_data: XhttpUplinkDataConfig,
    pub no_grpc_header: bool,
    pub max_each_post_bytes: NormalizedRange,
    pub min_posts_interval_ms: NormalizedRange,
    pub max_buffered_posts: u64,
    pub stream_up_server_secs: NormalizedRange,
    pub h2_stream_receive_window: u32,
    pub xmux: XhttpXmuxConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum XhttpConfigError {
    #[error("xhttp authority is empty")]
    EmptyAuthority,
    #[error("xhttp mode {0} requires an uplink HTTP method that is an HTTP token")]
    BadUplinkMethod(String),
    #[error("xmux maxConnections and maxConcurrency must not both be positive")]
    XmuxBothPositive,
    #[error("h2StreamReceiveWindow {0} is outside 65535..=16777216")]
    BadH2Window(u32),
    #[error("xhttp headers carry a Host entry; use the host field")]
    HostInHeaders,
    #[error("GET uplink is only allowed in packet-up mode")]
    GetUplinkOutsidePacketUp,
    #[error("cookie/header uplink data placement is only allowed in packet-up mode")]
    UplinkDataPlacementOutsidePacketUp,
}

impl XhttpConfig {
    /// Normalize raw settings the way Xray's `SplitHTTPConfig.Build` does:
    /// resolve `auto`, split path/query/fragment, apply defaults, and
    /// enforce the cross-field rules. A `Host` entry inside `headers` is
    /// rejected here, before any dial.
    pub fn normalize(input: XhttpConfigInput) -> Result<Self, XhttpConfigError> {
        if input
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("host"))
        {
            return Err(XhttpConfigError::HostInHeaders);
        }
        if input.xmux.max_connections > 0 && input.xmux.max_concurrency > 0 {
            return Err(XhttpConfigError::XmuxBothPositive);
        }
        let h2_stream_receive_window = match input.h2_stream_receive_window {
            None => DEFAULT_H2_STREAM_RECEIVE_WINDOW,
            Some(window)
                if (MIN_H2_STREAM_RECEIVE_WINDOW..=MAX_H2_STREAM_RECEIVE_WINDOW)
                    .contains(&window) =>
            {
                window
            }
            Some(window) => return Err(XhttpConfigError::BadH2Window(window)),
        };
        let mode = XhttpMode::resolve(input.mode, input.is_reality);
        let uplink_http_method = if input.uplink_http_method.is_empty() {
            "POST".to_owned()
        } else {
            input.uplink_http_method.clone()
        };
        if !is_http_token(&uplink_http_method) {
            return Err(XhttpConfigError::BadUplinkMethod(
                uplink_http_method.clone(),
            ));
        }
        if uplink_http_method.eq_ignore_ascii_case("GET") && mode != XhttpMode::PacketUp {
            return Err(XhttpConfigError::GetUplinkOutsidePacketUp);
        }
        if matches!(
            input.uplink_data_placement,
            XhttpUplinkDataPlacement::Cookie | XhttpUplinkDataPlacement::Header
        ) && mode != XhttpMode::PacketUp
        {
            return Err(XhttpConfigError::UplinkDataPlacementOutsidePacketUp);
        }
        let (path, raw_query, fragment) = split_path_query_fragment(&input.path);
        Ok(Self {
            mode,
            path,
            raw_query,
            fragment,
            headers: input.headers,
            padding: XhttpPaddingConfig {
                range: input.x_padding_bytes.normalize(),
                obfs_mode: input.x_padding_obfs_mode,
                key: input.x_padding_key,
                header: input.x_padding_header,
                placement: input.x_padding_placement,
                method: input.x_padding_method,
            },
            uplink_http_method,
            session: XhttpMetadataConfig {
                placement: input.session_placement,
                key: input.session_key,
            },
            session_id: XhttpSessionIdConfig {
                table: input.session_id_table,
                length: input.session_id_length.normalize(),
            },
            sequence: XhttpMetadataConfig {
                placement: input.seq_placement,
                key: input.seq_key,
            },
            uplink_data: XhttpUplinkDataConfig {
                placement: input.uplink_data_placement,
                key: input.uplink_data_key,
                chunk_size: input.uplink_chunk_size.normalize(),
            },
            no_grpc_header: input.no_grpc_header,
            max_each_post_bytes: input.sc_max_each_post_bytes.normalize(),
            min_posts_interval_ms: input.sc_min_posts_interval_ms.normalize(),
            max_buffered_posts: input.sc_max_buffered_posts.max(0) as u64,
            stream_up_server_secs: input.sc_stream_up_server_secs.normalize(),
            h2_stream_receive_window,
            xmux: input.xmux,
        })
    }
}

fn is_http_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                        | b'_' | b'`' | b'|' | b'~'
                )
        })
}

fn split_path_query_fragment(raw: &str) -> (String, String, String) {
    let (before_fragment, fragment) = match raw.split_once('#') {
        Some((before, fragment)) => (before, fragment.to_owned()),
        None => (raw, String::new()),
    };
    let (path, query) = match before_fragment.split_once('?') {
        Some((path, query)) => (path.to_owned(), query.to_owned()),
        None => (before_fragment.to_owned(), String::new()),
    };
    (path, query, fragment)
}

/// Which wire engine a stream security + configured ALPN list selects.
/// This follows Xray's configured-list decision; it is not an ALPN
/// fallback ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XhttpHttpVersion {
    H1,
    H2,
    H3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XhttpSecurity {
    None,
    Tls,
    Reality,
}

pub fn select_http_version(security: XhttpSecurity, alpn: &[String]) -> XhttpHttpVersion {
    match security {
        XhttpSecurity::None => XhttpHttpVersion::H1,
        XhttpSecurity::Tls => {
            if alpn.len() == 1 && alpn[0] == "http/1.1" {
                XhttpHttpVersion::H1
            } else if alpn.len() == 1 && alpn[0] == "h3" {
                XhttpHttpVersion::H3
            } else {
                XhttpHttpVersion::H2
            }
        }
        XhttpSecurity::Reality => XhttpHttpVersion::H2,
    }
}

// --- Padding -------------------------------------------------------------

/// Draw a padding length from a range (half-open `[from, to)` when the
/// bounds differ, exact when equal).
pub fn draw_range<R: RngCore + ?Sized>(
    range: &NormalizedRange,
    rng: &mut R,
) -> Result<u32, PaddingError> {
    if range.from > range.to {
        return Err(PaddingError::InvalidRange);
    }
    Ok(range.draw(rng))
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PaddingError {
    #[error("padding range is inverted")]
    InvalidRange,
}

/// Generate one padding value of a drawn length.
///
/// * `RepeatX` repeats `x` (the classic XHTTP padding byte).
/// * `Tokenish` draws random URL-safe token characters.
/// * `obfs_mode` draws random bytes instead, for the obfuscated form.
pub fn generate_padding<R: RngCore + ?Sized>(
    range: &NormalizedRange,
    method: XhttpPaddingMethod,
    obfs_mode: bool,
    rng: &mut R,
) -> Result<Vec<u8>, PaddingError> {
    let len = draw_range(range, rng)? as usize;
    if obfs_mode {
        let mut bytes = vec![0u8; len];
        rng.fill_bytes(&mut bytes);
        return Ok(bytes);
    }
    match method {
        XhttpPaddingMethod::RepeatX => Ok(vec![b'x'; len]),
        XhttpPaddingMethod::Tokenish => {
            const TOKEN: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            Ok((0..len)
                .map(|_| TOKEN[(rng.next_u32() as usize) % TOKEN.len()])
                .collect())
        }
    }
}

// --- Session ids ---------------------------------------------------------

/// The nine upstream session-id table aliases and their alphabets, plus
/// any other ASCII string used literally (including duplicate bytes).
pub fn expand_session_id_table(table: &str) -> Vec<u8> {
    match table {
        "ALPHABET" => b"ABCDEFGHIJKLMNOPQRSTUVWXYZ".to_vec(),
        "Alphabet" => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz".to_vec(),
        "BASE36" => b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ".to_vec(),
        "Base62" => {
            b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz".to_vec()
        }
        "HEX" => b"0123456789ABCDEF".to_vec(),
        "alphabet" => b"abcdefghijklmnopqrstuvwxyz".to_vec(),
        "base36" => b"0123456789abcdefghijklmnopqrstuvwxyz".to_vec(),
        "hex" => b"0123456789abcdef".to_vec(),
        "number" => b"0123456789".to_vec(),
        other => other.as_bytes().to_vec(),
    }
}

/// Draw one logical-session id. An empty table selects Xray's lowercase
/// UUID v4 fallback; a non-empty table draws uniformly from its alphabet
/// with the configured length range.
pub fn generate_session_id<R: RngCore + ?Sized>(
    config: &XhttpSessionIdConfig,
    rng: &mut R,
) -> String {
    if config.table.is_empty() {
        // Lowercase UUID v4, drawn from the caller's RNG (no uuid crate
        // dependency in this crate): version 4, RFC 4122 variant.
        let mut bytes = [0u8; 16];
        rng.fill_bytes(&mut bytes);
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        return format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
        );
    }
    let alphabet = expand_session_id_table(&config.table);
    if alphabet.is_empty() {
        return String::new();
    }
    let len = config.length.draw(rng) as usize;
    (0..len)
        .map(|_| alphabet[(rng.next_u32() as usize) % alphabet.len()] as char)
        .collect()
}

// --- Request composer ----------------------------------------------------

/// One composed XHTTP request: method, path (with query), and headers.
/// The composer is shared by H1/H2/H3 and by the packet/stream modes:
/// path, cookie, header and query placements, mandatory padding,
/// sequence numbers and the session id are all applied here.
#[derive(Debug, Clone)]
pub struct XhttpRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
}

pub struct XhttpComposer<'a> {
    pub config: &'a XhttpConfig,
    pub host: &'a str,
    pub session_id: Option<&'a str>,
    pub sequence: Option<u64>,
}

impl<'a> XhttpComposer<'a> {
    /// Compose an uplink request (POST by default) with the session id,
    /// sequence number and mandatory padding applied per the configured
    /// placements. `body_len` is the uplink payload length, used only for
    /// the `Content-Length` the packet uploader needs.
    pub fn compose_uplink<R: RngCore + ?Sized>(
        &self,
        rng: &mut R,
        body_len: Option<usize>,
    ) -> XhttpRequest {
        let mut path = self.config.path.clone();
        let mut query_parts: Vec<String> = Vec::new();
        if !self.config.raw_query.is_empty() {
            query_parts.push(self.config.raw_query.clone());
        }
        let mut headers: Vec<(String, String)> = self.config.headers.clone();
        headers.push(("Host".to_owned(), self.host.to_owned()));

        if let Some(session_id) = self.session_id {
            self.apply_metadata(&mut path, &mut query_parts, &mut headers, &self.config.session, session_id);
        }
        if let Some(sequence) = self.sequence {
            self.apply_metadata(
                &mut path,
                &mut query_parts,
                &mut headers,
                &self.config.sequence,
                &sequence.to_string(),
            );
        }
        // Mandatory padding, per its placement.
        let padding = generate_padding(
            &self.config.padding.range,
            self.config.padding.method,
            self.config.padding.obfs_mode,
            rng,
        )
        .unwrap_or_default();
        let padding_text = String::from_utf8_lossy(&padding).into_owned();
        match self.config.padding.placement {
            XhttpPaddingPlacement::Cookie => {
                let key = if self.config.padding.key.is_empty() {
                    "padding"
                } else {
                    self.config.padding.key.as_str()
                };
                headers.push(("Cookie".to_owned(), format!("{key}={padding_text}")));
            }
            XhttpPaddingPlacement::Header => {
                let name = if self.config.padding.header.is_empty() {
                    "X-Padding"
                } else {
                    self.config.padding.header.as_str()
                };
                headers.push((name.to_owned(), padding_text));
            }
            XhttpPaddingPlacement::Query | XhttpPaddingPlacement::QueryInHeader => {
                let key = if self.config.padding.key.is_empty() {
                    "padding"
                } else {
                    self.config.padding.key.as_str()
                };
                query_parts.push(format!("{key}={padding_text}"));
            }
        }
        if let Some(len) = body_len {
            headers.push(("Content-Length".to_owned(), len.to_string()));
        }
        if !query_parts.is_empty() {
            path = format!("{}?{}", path, query_parts.join("&"));
        }
        if !self.config.fragment.is_empty() {
            path = format!("{}#{}", path, self.config.fragment);
        }
        XhttpRequest {
            method: self.config.uplink_http_method.clone(),
            path,
            headers,
        }
    }

    /// Compose the session downlink request (a GET on the session path).
    pub fn compose_downlink<R: RngCore + ?Sized>(&self, rng: &mut R) -> XhttpRequest {
        let mut request = self.compose_uplink(rng, None);
        request.method = "GET".to_owned();
        request.headers.retain(|(name, _)| {
            !name.eq_ignore_ascii_case("content-length")
                && !name.eq_ignore_ascii_case("content-type")
        });
        request
    }

    fn apply_metadata(
        &self,
        path: &mut String,
        query_parts: &mut Vec<String>,
        headers: &mut Vec<(String, String)>,
        metadata: &XhttpMetadataConfig,
        value: &str,
    ) {
        let key = if metadata.key.is_empty() {
            "session"
        } else {
            metadata.key.as_str()
        };
        match metadata.placement {
            XhttpMetadataPlacement::Path => {
                if !path.ends_with('/') {
                    path.push('/');
                }
                path.push_str(value);
            }
            XhttpMetadataPlacement::Cookie => {
                headers.push(("Cookie".to_owned(), format!("{key}={value}")));
            }
            XhttpMetadataPlacement::Header => {
                headers.push((key.to_owned(), value.to_owned()));
            }
            XhttpMetadataPlacement::Query => {
                query_parts.push(format!("{key}={value}"));
            }
        }
    }
}

/// The XHTTP download leg (`downloadSettings`): an independent XHTTP stack
/// with its own address, TLS/REALITY identity, HTTP version, XHTTP
/// settings, QUIC policy and XMUX pool. The download request uses the
/// upload's session ID. `stream-one`, nested downloads,
/// protected-upload/plaintext-download combinations and transport-layer
/// chaining with downloads are refused at build time, as in Xray-core.
#[derive(Debug, Clone)]
pub struct XhttpDownloadSettings {
    pub address: String,
    pub port: u16,
    pub network: String,
    pub config: XhttpConfig,
    pub is_reality: bool,
    pub alpn: Vec<String>,
}

// --- Wire sessions ---------------------------------------------------------

/// How the transport gets a fresh carrier. H1 needs more than one (a
/// downlink socket and an uplink socket in the split modes); H2/H3
/// multiplex everything over one.
#[async_trait::async_trait]
pub trait XhttpCarrierDialer: Send + Sync {
    async fn dial(&self) -> Result<BoxedTransportStream, TransportError>;
}

/// One HTTP/1.1 connection: request writing plus a body reader that
/// understands chunked, content-length and close-delimited bodies.
struct H1Connection {
    stream: BoxedTransportStream,
    read_buf: Vec<u8>,
    read_offset: usize,
}

enum H1BodyKind {
    Chunked { remaining_in_chunk: usize, finished: bool },
    ContentLength { remaining: usize },
    CloseDelimited,
}

struct H1BodyReader {
    kind: H1BodyKind,
}

impl H1Connection {
    fn new(stream: BoxedTransportStream) -> Self {
        Self {
            stream,
            read_buf: Vec::new(),
            read_offset: 0,
        }
    }

    async fn read_exact_buf(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let mut filled = 0;
        while filled < buf.len() {
            if self.read_offset < self.read_buf.len() {
                let n = (self.read_buf.len() - self.read_offset).min(buf.len() - filled);
                buf[filled..filled + n]
                    .copy_from_slice(&self.read_buf[self.read_offset..self.read_offset + n]);
                self.read_offset += n;
                filled += n;
                if self.read_offset >= self.read_buf.len() {
                    self.read_buf.clear();
                    self.read_offset = 0;
                }
                continue;
            }
            let mut chunk = [0u8; 8192];
            let n = self.stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "http/1.1 connection closed mid-body",
                ));
            }
            self.read_buf.extend_from_slice(&chunk[..n]);
        }
        Ok(())
    }

    async fn read_line_buf(&mut self) -> io::Result<Vec<u8>> {
        let mut line = Vec::new();
        loop {
            if self.read_offset < self.read_buf.len() {
                let byte = self.read_buf[self.read_offset];
                self.read_offset += 1;
                if self.read_offset >= self.read_buf.len() {
                    self.read_buf.clear();
                    self.read_offset = 0;
                }
                line.push(byte);
                if line.ends_with(b"\n") {
                    return Ok(line);
                }
                continue;
            }
            let mut chunk = [0u8; 4096];
            let n = self.stream.read(&mut chunk).await?;
            if n == 0 {
                if line.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "http/1.1 connection closed",
                    ));
                }
                return Ok(line);
            }
            self.read_buf.extend_from_slice(&chunk[..n]);
        }
    }

    async fn write_request_head(&mut self, request: &XhttpRequest) -> io::Result<()> {
        let mut head = format!("{} {} HTTP/1.1\r\n", request.method, request.path);
        for (name, value) in &request.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        self.stream.write_all(head.as_bytes()).await
    }

    /// Read a response head; returns `(status, headers, body_kind)`.
    async fn read_response_head(&mut self) -> io::Result<(u16, Vec<(String, String)>, H1BodyKind)> {
        let mut head = Vec::new();
        loop {
            let line = self.read_line_buf().await?;
            if line == b"\r\n" {
                break;
            }
            head.extend_from_slice(&line);
            if head.len() > 65536 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "http/1.1 response head exceeds 64 KiB",
                ));
            }
        }
        let text = String::from_utf8_lossy(&head);
        let mut lines = text.lines();
        let status_line = lines
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty http response"))?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("bad status line: {status_line}"),
                )
            })?;
        let mut headers = Vec::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.push((name.trim().to_owned(), value.trim().to_owned()));
            }
        }
        let kind = if headers
            .iter()
            .any(|(name, value)| {
                name.eq_ignore_ascii_case("transfer-encoding")
                    && value.to_ascii_lowercase().contains("chunked")
            })
        {
            H1BodyKind::Chunked {
                remaining_in_chunk: 0,
                finished: false,
            }
        } else if let Some((_, value)) = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        {
            let len: usize = value.trim().parse().unwrap_or(0);
            H1BodyKind::ContentLength { remaining: len }
        } else {
            H1BodyKind::CloseDelimited
        };
        Ok((status, headers, kind))
    }

    /// Read up to `output.len()` body bytes. Returns 0 at body EOF.
    async fn read_body(&mut self, reader: &mut H1BodyReader, output: &mut [u8]) -> io::Result<usize> {
        match &mut reader.kind {
            H1BodyKind::ContentLength { remaining } => {
                if *remaining == 0 {
                    return Ok(0);
                }
                let n = (*remaining).min(output.len());
                let mut buf = vec![0u8; n];
                self.read_exact_buf(&mut buf).await?;
                output[..n].copy_from_slice(&buf);
                *remaining -= n;
                Ok(n)
            }
            H1BodyKind::CloseDelimited => {
                // Read what the socket gives, without waiting for more.
                if self.read_offset < self.read_buf.len() {
                    let n = (self.read_buf.len() - self.read_offset).min(output.len());
                    output[..n].copy_from_slice(&self.read_buf[self.read_offset..self.read_offset + n]);
                    self.read_offset += n;
                    if self.read_offset >= self.read_buf.len() {
                        self.read_buf.clear();
                        self.read_offset = 0;
                    }
                    return Ok(n);
                }
                let n = self.stream.read(output).await?;
                Ok(n)
            }
            H1BodyKind::Chunked {
                remaining_in_chunk,
                finished,
            } => {
                if *finished {
                    return Ok(0);
                }
                if *remaining_in_chunk == 0 {
                    let line = self.read_line_buf().await?;
                    let size_text = String::from_utf8_lossy(&line);
                    let size_text = size_text.trim().split(';').next().unwrap_or("");
                    let size = usize::from_str_radix(size_text, 16).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "bad chunk size")
                    })?;
                    if size == 0 {
                        // Trailer part: consume lines until the blank line.
                        loop {
                            let trailer = self.read_line_buf().await?;
                            if trailer == b"\r\n" || trailer == b"\n" {
                                break;
                            }
                        }
                        *finished = true;
                        return Ok(0);
                    }
                    *remaining_in_chunk = size;
                }
                let n = (*remaining_in_chunk).min(output.len());
                let mut buf = vec![0u8; n];
                self.read_exact_buf(&mut buf).await?;
                output[..n].copy_from_slice(&buf);
                *remaining_in_chunk -= n;
                if *remaining_in_chunk == 0 {
                    // Consume the trailing CRLF after the chunk.
                    let mut crlf = [0u8; 2];
                    self.read_exact_buf(&mut crlf).await?;
                }
                Ok(n)
            }
        }
    }

    /// Drain a response body fully (packet-up H1 reuses the socket only
    /// after the response was consumed).
    async fn drain_body(&mut self, reader: &mut H1BodyReader) -> io::Result<()> {
        let mut buf = [0u8; 8192];
        loop {
            let n = self.read_body(reader, &mut buf).await?;
            if n == 0 {
                return Ok(());
            }
        }
    }
}

/// The live session behind [`XhttpTransport`]: one variant per engine.
enum XhttpSession {
    /// H1 stream-one / stream-up: one request, chunked upload, body download.
    H1Stream {
        conn: H1Connection,
        body: H1BodyReader,
    },
    /// H1 packet-up / stream-up split: a downlink GET plus per-write POSTs.
    H1Split {
        downlink: H1Connection,
        down_body: H1BodyReader,
        dialer: Arc<dyn XhttpCarrierDialer>,
        config: XhttpConfig,
        host: String,
        session_id: Option<String>,
        sequence: u64,
        last_post: Option<std::time::Instant>,
    },
    /// H2: one multiplexed connection; one request per direction.
    H2 {
        send_request: h2::client::SendRequest<Bytes>,
        downlink: Option<h2::RecvStream>,
        uplink: Option<h2::SendStream<Bytes>>,
        dialer: Arc<dyn XhttpCarrierDialer>,
        config: XhttpConfig,
        host: String,
        session_id: Option<String>,
        sequence: u64,
        last_post: Option<std::time::Instant>,
    },
    /// H3: like H2, over a QUIC connection. `duplex` holds the single
    /// bidirectional stream of `stream-one`; the split modes use
    /// `downlink` + `uplink` instead.
    H3 {
        send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        downlink: Option<h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>>,
        uplink: Option<h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>>,
        duplex: Option<h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>>,
        config: XhttpConfig,
        host: String,
        session_id: Option<String>,
        sequence: u64,
        last_post: Option<std::time::Instant>,
    },
}

/// The XHTTP transport: a [`TransportStream`] over one logical session.
///
/// Constructed by [`XhttpTransport::connect`] (H1/H2, via a carrier
/// dialer) or [`XhttpTransport::connect_h3`] (H3, over an established
/// QUIC connection from [`crate::quic`]). The dialer supplies the
/// security layer (TLS/REALITY) and the resolved carrier; this module
/// only speaks HTTP above it.
pub struct XhttpTransport {
    session: XhttpSession,
    read_buffer: Vec<u8>,
    read_offset: usize,
    config: XhttpConfig,
    /// The reusable connection this session opened, when it is H2/H3:
    /// the first session on a connection carries it, and the dialer
    /// releases it into the xmux pool so later flows open new streams
    /// on the same connection instead of dialling fresh. `None` for H1
    /// (one request per connection) and for streams opened off a pooled
    /// connection (the pool already holds the connection).
    shared: Option<Arc<XhttpSharedConnection>>,
}

impl XhttpTransport {
    /// Connect an H1/H2 XHTTP session. `dialer` opens fresh carriers
    /// (already past TLS/REALITY); `tls` selects the request scheme.
    /// The session id for a fresh logical stream: `StreamOne` carries
    /// none; any other mode draws one, or takes `forced` when a split
    /// download must share its upload leg's id.
    fn fresh_session_id(config: &XhttpConfig, forced: Option<&str>) -> Option<String> {
        match config.mode {
            XhttpMode::StreamOne => None,
            _ => Some(match forced {
                Some(id) => id.to_owned(),
                None => generate_session_id(&config.session_id, &mut OsRng),
            }),
        }
    }

    /// The reusable connection this session opened, if it is H2/H3.
    /// The dialer releases it into the xmux pool right after a fresh
    /// dial, so later flows open new streams on it.
    pub(crate) fn shared_connection(&self) -> Option<Arc<XhttpSharedConnection>> {
        self.shared.as_ref().map(Arc::clone)
    }

    pub async fn connect(
        config: XhttpConfig,
        host: String,
        version: XhttpHttpVersion,
        tls: bool,
        dialer: Arc<dyn XhttpCarrierDialer>,
    ) -> Result<Self, TransportError> {
        let session_id = Self::fresh_session_id(&config, None);
        match version {
            XhttpHttpVersion::H1 => Self::connect_h1(config, host, dialer, session_id).await,
            XhttpHttpVersion::H2 => Self::connect_h2(config, host, tls, dialer, session_id).await,
            XhttpHttpVersion::H3 => Err(TransportError::Xhttp(
                "HTTP/3 needs an established QUIC connection; use connect_h3".to_owned(),
            )),
        }
    }

    /// [`connect`] with a caller-chosen session id, so an XHTTP split
    /// download shares its upload leg's id and the server pairs the legs.
    pub async fn connect_with_session_id(
        config: XhttpConfig,
        host: String,
        version: XhttpHttpVersion,
        tls: bool,
        dialer: Arc<dyn XhttpCarrierDialer>,
        session_id: &str,
    ) -> Result<Self, TransportError> {
        let session_id = Self::fresh_session_id(&config, Some(session_id));
        match version {
            XhttpHttpVersion::H1 => Self::connect_h1(config, host, dialer, session_id).await,
            XhttpHttpVersion::H2 => Self::connect_h2(config, host, tls, dialer, session_id).await,
            XhttpHttpVersion::H3 => Err(TransportError::Xhttp(
                "HTTP/3 needs an established QUIC connection; use connect_h3_with_session_id"
                    .to_owned(),
            )),
        }
    }

    async fn connect_h1(
        config: XhttpConfig,
        host: String,
        dialer: Arc<dyn XhttpCarrierDialer>,
        session_id: Option<String>,
    ) -> Result<Self, TransportError> {
        let mut rng = OsRng;
        match config.mode {
            XhttpMode::StreamOne => {
                let carrier = dialer.dial().await?;
                let mut conn = H1Connection::new(carrier);
                let composer = XhttpComposer {
                    config: &config,
                    host: &host,
                    session_id: None,
                    sequence: None,
                };
                let request = composer.compose_uplink(&mut rng, None);
                let mut request = request;
                request
                    .headers
                    .push(("Transfer-Encoding".to_owned(), "chunked".to_owned()));
                conn.write_request_head(&request).await.map_err(|error| TransportError::Xhttp(error.to_string()))?;
                let (status, _headers, kind) = conn
                    .read_response_head()
                    .await
                    .map_err(|error| TransportError::Xhttp(error.to_string()))?;
                if !(200..300).contains(&status) {
                    return Err(TransportError::Xhttp(format!(
                        "xhttp stream-one rejected with HTTP {status}"
                    )));
                }
                Ok(Self {
                    session: XhttpSession::H1Stream {
                        conn,
                        body: H1BodyReader { kind },
                    },
                    read_buffer: Vec::new(),
                    read_offset: 0,
                    config,
                    // H1 is one request per connection: nothing reusable.
                    shared: None,
                })
            }
            XhttpMode::PacketUp | XhttpMode::StreamUp => {
                // The downlink is its own GET on its own carrier; the
                // uplink (chunked POST for stream-up, per-write POSTs for
                // packet-up) is opened lazily by the session.
                let carrier = dialer.dial().await?;
                let mut downlink = H1Connection::new(carrier);
                let composer = XhttpComposer {
                    config: &config,
                    host: &host,
                    session_id: session_id.as_deref(),
                    sequence: None,
                };
                let request = composer.compose_downlink(&mut rng);
                downlink
                    .write_request_head(&request)
                    .await
                    .map_err(|error| TransportError::Xhttp(error.to_string()))?;
                let (status, _headers, kind) = downlink
                    .read_response_head()
                    .await
                    .map_err(|error| TransportError::Xhttp(error.to_string()))?;
                if !(200..300).contains(&status) {
                    return Err(TransportError::Xhttp(format!(
                        "xhttp downlink rejected with HTTP {status}"
                    )));
                }
                Ok(Self {
                    session: XhttpSession::H1Split {
                        downlink,
                        down_body: H1BodyReader { kind },
                        dialer,
                        config: config.clone(),
                        host,
                        session_id,
                        sequence: 0,
                        last_post: None,
                    },
                    read_buffer: Vec::new(),
                    read_offset: 0,
                    config,
                    // H1 is one request per connection: nothing reusable.
                    shared: None,
                })
            }
        }
    }

    async fn connect_h2(
        config: XhttpConfig,
        host: String,
        tls: bool,
        dialer: Arc<dyn XhttpCarrierDialer>,
        session_id: Option<String>,
    ) -> Result<Self, TransportError> {
        let carrier = dialer.dial().await?;
        let mut builder = h2::client::Builder::new();
        builder
            .initial_window_size(config.h2_stream_receive_window)
            .initial_connection_window_size(H2_CONNECTION_RECEIVE_WINDOW)
            .enable_push(false);
        let (mut send_request, connection) = builder
            .handshake(carrier)
            .await
            .map_err(|error| TransportError::Xhttp(error.to_string()))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        // The connection outlives this first stream: keep a clone of the
        // request sender (plus the scheme and carrier dialer the session
        // needs) so the xmux pool can open further streams on it.
        let shared = Arc::new(XhttpSharedConnection {
            kind: XhttpSharedKind::H2 {
                send_request: send_request.clone(),
                tls,
            },
            dialer: Some(Arc::clone(&dialer)),
            config: config.clone(),
            host: host.clone(),
            created_at: Instant::now(),
            uses: AtomicUsize::new(1),
        });
        let (downlink, uplink) =
            open_h2_streams(&mut send_request, &config, &host, tls, session_id.clone()).await?;
        Ok(Self {
            session: XhttpSession::H2 {
                send_request,
                downlink,
                uplink,
                dialer,
                config: config.clone(),
                host,
                session_id,
                sequence: 0,
                last_post: None,
            },
            read_buffer: Vec::new(),
            read_offset: 0,
            config,
            shared: Some(shared),
        })
    }

    /// Connect an H3 XHTTP session over an established QUIC connection.
    pub async fn connect_h3(
        config: XhttpConfig,
        host: String,
        quinn_conn: quinn::Connection,
    ) -> Result<Self, TransportError> {
        let session_id = Self::fresh_session_id(&config, None);
        Self::connect_h3_with_session(config, host, quinn_conn, session_id).await
    }

    /// [`connect_h3`] with a caller-chosen session id, for split downloads.
    pub async fn connect_h3_with_session_id(
        config: XhttpConfig,
        host: String,
        quinn_conn: quinn::Connection,
        session_id: &str,
    ) -> Result<Self, TransportError> {
        let session_id = Self::fresh_session_id(&config, Some(session_id));
        Self::connect_h3_with_session(config, host, quinn_conn, session_id).await
    }

    async fn connect_h3_with_session(
        config: XhttpConfig,
        host: String,
        quinn_conn: quinn::Connection,
        session_id: Option<String>,
    ) -> Result<Self, TransportError> {
        let h3_conn = h3_quinn::Connection::new(quinn_conn);
        let (mut driver, mut send_request) = h3::client::builder()
            .build(h3_conn)
            .await
            .map_err(|error| TransportError::Xhttp(error.to_string()))?;
        tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });
        // The connection outlives this first stream: keep a clone of the
        // request sender so the xmux pool can open further streams on it.
        // H3 opens its packet-up POSTs on the connection itself, so no
        // carrier dialer is kept here.
        let shared = Arc::new(XhttpSharedConnection {
            kind: XhttpSharedKind::H3 {
                send_request: send_request.clone(),
            },
            dialer: None,
            config: config.clone(),
            host: host.clone(),
            created_at: Instant::now(),
            uses: AtomicUsize::new(1),
        });
        let (downlink, uplink, duplex) =
            open_h3_streams(&mut send_request, &config, &host, session_id.clone()).await?;
        Ok(Self {
            session: XhttpSession::H3 {
                send_request,
                downlink,
                uplink,
                duplex,
                config: config.clone(),
                host,
                session_id,
                sequence: 0,
                last_post: None,
            },
            read_buffer: Vec::new(),
            read_offset: 0,
            config,
            shared: Some(shared),
        })
    }

    /// The pacing delay before the next packet-up POST, if any.
    fn packet_pace_delay(&self) -> Option<Duration> {
        let min_interval = self.config.min_posts_interval_ms;
        if min_interval.from == 0 && min_interval.to == 0 {
            return None;
        }
        let last = match &self.session {
            XhttpSession::H1Split { last_post, .. }
            | XhttpSession::H2 { last_post, .. }
            | XhttpSession::H3 { last_post, .. } => *last_post,
            _ => None,
        }?;
        let interval = Duration::from_millis(min_interval.draw(&mut OsRng) as u64);
        let elapsed = last.elapsed();
        if elapsed < interval {
            Some(interval - elapsed)
        } else {
            None
        }
    }

    fn note_post(&mut self) {
        let now = std::time::Instant::now();
        match &mut self.session {
            XhttpSession::H1Split { last_post, .. }
            | XhttpSession::H2 { last_post, .. }
            | XhttpSession::H3 { last_post, .. } => *last_post = Some(now),
            _ => {}
        }
    }
}

fn check_status(status: http::StatusCode) -> Result<(), TransportError> {
    if status.is_success() {
        Ok(())
    } else {
        Err(TransportError::Xhttp(format!(
            "xhttp request rejected with HTTP {status}"
        )))
    }
}

fn h2_request_tls(
    request: &XhttpRequest,
    host: &str,
    tls: bool,
) -> Result<Request<()>, TransportError> {
    let scheme = if tls { "https" } else { "http" };
    let uri = Uri::builder()
        .scheme(scheme)
        .authority(host)
        .path_and_query(request.path.clone())
        .build()
        .map_err(|error| TransportError::Xhttp(error.to_string()))?;
    let mut builder = Request::builder().method(request.method.as_str()).uri(uri);
    for (name, value) in &request.headers {
        if name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder
        .body(())
        .map_err(|error| TransportError::Xhttp(error.to_string()))
}

/// Open the downlink/uplink requests of one H2 logical stream on an
/// already-handshaken connection. Shared by the first stream
/// (`connect_h2`) and by streams opened off a pooled connection
/// (`XhttpSharedConnection::open_new_stream`): each stream gets its own
/// session id and its own request pair, on the same `send_request`.
async fn open_h2_streams(
    send_request: &mut h2::client::SendRequest<Bytes>,
    config: &XhttpConfig,
    host: &str,
    tls: bool,
    session_id: Option<String>,
) -> Result<
    (
        Option<h2::RecvStream>,
        Option<h2::SendStream<Bytes>>,
    ),
    TransportError,
> {
    let mut rng = OsRng;
    match config.mode {
        XhttpMode::StreamOne => {
            let composer = XhttpComposer {
                config,
                host,
                session_id: None,
                sequence: None,
            };
            let request = composer.compose_uplink(&mut rng, None);
            let http_request = h2_request_tls(&request, host, tls)?;
            let (response, send_stream) = send_request
                .send_request(http_request, false)
                .map_err(|error| TransportError::Xhttp(error.to_string()))?;
            let response = response
                .await
                .map_err(|error| TransportError::Xhttp(error.to_string()))?;
            check_status(response.status())?;
            Ok((Some(response.into_body()), Some(send_stream)))
        }
        XhttpMode::StreamUp | XhttpMode::PacketUp => {
            let composer = XhttpComposer {
                config,
                host,
                session_id: session_id.as_deref(),
                sequence: None,
            };
            let downlink_request = composer.compose_downlink(&mut rng);
            let http_request = h2_request_tls(&downlink_request, host, tls)?;
            let (response, _) = send_request
                .send_request(http_request, true)
                .map_err(|error| TransportError::Xhttp(error.to_string()))?;
            let response = response
                .await
                .map_err(|error| TransportError::Xhttp(error.to_string()))?;
            check_status(response.status())?;
            let downlink = Some(response.into_body());
            let uplink = if config.mode == XhttpMode::StreamUp {
                let composer = XhttpComposer {
                    config,
                    host,
                    session_id: session_id.as_deref(),
                    sequence: None,
                };
                let uplink_request = composer.compose_uplink(&mut rng, None);
                let http_request = h2_request_tls(&uplink_request, host, tls)?;
                let (response, send_stream) = send_request
                    .send_request(http_request, false)
                    .map_err(|error| TransportError::Xhttp(error.to_string()))?;
                // The upload response is drained in the background.
                tokio::spawn(async move {
                    if let Ok(response) = response.await {
                        let mut body = response.into_body();
                        while let Some(result) = body.data().await {
                            if result.is_err() {
                                break;
                            }
                        }
                    }
                });
                Some(send_stream)
            } else {
                None
            };
            Ok((downlink, uplink))
        }
    }
}

/// Open the requests of one H3 logical stream on an already-handshaken
/// QUIC connection: the H3 twin of [`open_h2_streams`].
async fn open_h3_streams(
    send_request: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    config: &XhttpConfig,
    host: &str,
    session_id: Option<String>,
) -> Result<
    (
        Option<h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>>,
        Option<h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>>,
        Option<h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>>,
    ),
    TransportError,
> {
    let mut rng = OsRng;
    match config.mode {
        XhttpMode::StreamOne => {
            // One full-duplex request: headers now, body as writes
            // arrive, finished on shutdown. It must not be finished
            // here, or no uplink could follow.
            let composer = XhttpComposer {
                config,
                host,
                session_id: None,
                sequence: None,
            };
            let request = composer.compose_uplink(&mut rng, None);
            let http_request = h2_request_tls(&request, host, true)?;
            let stream = send_request
                .send_request(http_request)
                .await
                .map_err(|error| TransportError::Xhttp(error.to_string()))?;
            Ok((None, None, Some(stream)))
        }
        XhttpMode::StreamUp | XhttpMode::PacketUp => {
            let composer = XhttpComposer {
                config,
                host,
                session_id: session_id.as_deref(),
                sequence: None,
            };
            let downlink_request = composer.compose_downlink(&mut rng);
            let http_request = h2_request_tls(&downlink_request, host, true)?;
            let mut downlink = send_request
                .send_request(http_request)
                .await
                .map_err(|error| TransportError::Xhttp(error.to_string()))?;
            downlink
                .finish()
                .await
                .map_err(|error| TransportError::Xhttp(error.to_string()))?;
            let uplink = if config.mode == XhttpMode::StreamUp {
                let composer = XhttpComposer {
                    config,
                    host,
                    session_id: session_id.as_deref(),
                    sequence: None,
                };
                let uplink_request = composer.compose_uplink(&mut rng, None);
                let http_request = h2_request_tls(&uplink_request, host, true)?;
                let stream = send_request
                    .send_request(http_request)
                    .await
                    .map_err(|error| TransportError::Xhttp(error.to_string()))?;
                Some(stream)
            } else {
                None
            };
            Ok((Some(downlink), uplink, None))
        }
    }
}

/// The reusable half of an H2/H3 XHTTP session: the multiplexed
/// connection itself, without any one logical stream on it. A pooled
/// connection is what `XmuxPool` holds; opening a new stream on it
/// clones the request sender (both h2 and h3 senders are cheap clones
/// over the shared connection) and opens a fresh request pair, so
/// concurrent flows multiplex instead of each dialling fresh.
pub(crate) struct XhttpSharedConnection {
    kind: XhttpSharedKind,
    /// The carrier dialer, for H2 sessions (their packet-up path keeps
    /// it on the session). H3 opens everything on the connection, so
    /// its shared connection carries none.
    dialer: Option<Arc<dyn XhttpCarrierDialer>>,
    config: XhttpConfig,
    host: String,
    created_at: Instant,
    /// Streams opened on this connection, including the first: the
    /// `max_request_times` bound counts them all.
    uses: AtomicUsize,
}

enum XhttpSharedKind {
    H2 {
        send_request: h2::client::SendRequest<Bytes>,
        tls: bool,
    },
    H3 {
        send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    },
}

impl XhttpSharedConnection {
    /// Whether another stream may still be opened on this connection
    /// under the xmux counters: `max_request_times` (0 = unlimited)
    /// bounds the streams opened, `max_reusable_secs` (0 = unlimited)
    /// bounds the connection's age. A connection that fails either is
    /// dropped, never handed out again.
    fn is_reusable(&self) -> bool {
        let max_requests = self.config.xmux.max_request_times;
        if max_requests > 0
            && self.uses.load(Ordering::Relaxed) as i64 >= max_requests
        {
            return false;
        }
        let max_secs = self.config.xmux.max_reusable_secs;
        if max_secs > 0
            && self.created_at.elapsed() > Duration::from_secs(max_secs as u64)
        {
            return false;
        }
        true
    }

    /// Open one fresh logical stream on this connection. The stream is
    /// a leaf: it carries no shared connection of its own, because the
    /// pool already holds this one. A failure here means the connection
    /// is dead, so the caller drops it from the pool and dials fresh.
    pub(crate) async fn open_new_stream(&self) -> Result<XhttpTransport, TransportError> {
        if !self.is_reusable() {
            return Err(TransportError::Xhttp(
                "pooled xhttp connection is past its xmux reuse limit".to_owned(),
            ));
        }
        self.uses.fetch_add(1, Ordering::AcqRel);
        let session_id = XhttpTransport::fresh_session_id(&self.config, None);
        match &self.kind {
            XhttpSharedKind::H2 { send_request, tls } => {
                let mut send_request = send_request.clone();
                let (downlink, uplink) = open_h2_streams(
                    &mut send_request,
                    &self.config,
                    &self.host,
                    *tls,
                    session_id.clone(),
                )
                .await?;
                Ok(XhttpTransport {
                    session: XhttpSession::H2 {
                        send_request,
                        downlink,
                        uplink,
                        dialer: self
                            .dialer
                            .clone()
                            .expect("an H2 shared connection always keeps its dialer"),
                        config: self.config.clone(),
                        host: self.host.clone(),
                        session_id,
                        sequence: 0,
                        last_post: None,
                    },
                    read_buffer: Vec::new(),
                    read_offset: 0,
                    config: self.config.clone(),
                    shared: None,
                })
            }
            XhttpSharedKind::H3 { send_request } => {
                let mut send_request = send_request.clone();
                let (downlink, uplink, duplex) = open_h3_streams(
                    &mut send_request,
                    &self.config,
                    &self.host,
                    session_id.clone(),
                )
                .await?;
                Ok(XhttpTransport {
                    session: XhttpSession::H3 {
                        send_request,
                        downlink,
                        uplink,
                        duplex,
                        config: self.config.clone(),
                        host: self.host.clone(),
                        session_id,
                        sequence: 0,
                        last_post: None,
                    },
                    read_buffer: Vec::new(),
                    read_offset: 0,
                    config: self.config.clone(),
                    shared: None,
                })
            }
        }
    }
}

/// A bounded pool of XHTTP connections shared by every cached selection
/// of one outbound (the xmux scheduler). `maxConnections` and
/// `maxConcurrency` are mutually exclusive (enforced at config time);
/// an explicit default settings block uses a three-client-slot pool.
///
/// The pool holds *connections*, not streams: `acquire` hands out a
/// clone of a reusable connection and the caller opens a fresh stream
/// on it, so several flows multiplex on one H2/H3 connection at once.
/// A connection that fails its reuse counters is dropped on acquire;
/// one whose new stream fails is dropped by the caller.
pub struct XmuxPool {
    max_connections: i64,
    max_concurrency: i64,
    connections: Mutex<Vec<Arc<XhttpSharedConnection>>>,
}

impl XmuxPool {
    pub fn new(config: &XhttpXmuxConfig) -> Self {
        Self {
            max_connections: config.max_connections,
            max_concurrency: config.max_concurrency,
            connections: Mutex::new(Vec::new()),
        }
    }

    pub async fn acquire(&self) -> Option<Arc<XhttpSharedConnection>> {
        let mut connections = self.connections.lock().await;
        connections.retain(|connection| connection.is_reusable());
        connections.first().map(Arc::clone)
    }

    pub async fn release(&self, connection: Arc<XhttpSharedConnection>) {
        let capacity = if self.max_connections > 0 {
            self.max_connections as usize
        } else if self.max_concurrency > 0 {
            self.max_concurrency as usize
        } else {
            3
        };
        let mut connections = self.connections.lock().await;
        if connections.iter().any(|held| Arc::ptr_eq(held, &connection)) {
            return;
        }
        if connections.len() < capacity {
            connections.push(connection);
        }
    }

    /// Drop one connection from the pool, e.g. after a new stream on it
    /// failed: the connection is dead and must not be handed out again.
    pub async fn drop_connection(&self, connection: &Arc<XhttpSharedConnection>) {
        let mut connections = self.connections.lock().await;
        connections.retain(|held| !Arc::ptr_eq(held, connection));
    }
}

impl AsyncRead for XhttpTransport {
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
        match &mut self.session {
            XhttpSession::H1Stream { conn, body } => {
                let mut chunk = [0u8; 8192];
                // Poll in its own scope and drop before copying out of
                // `chunk`: the future borrows `chunk` mutably.
                let read = {
                    let mut read = Box::pin(conn.read_body(body, &mut chunk));
                    read.as_mut().poll(cx)
                };
                match read {
                    Poll::Ready(Ok(0)) => Poll::Ready(Ok(())),
                    Poll::Ready(Ok(n)) => {
                        output.put_slice(&chunk[..n]);
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                    Poll::Pending => Poll::Pending,
                }
            }
            XhttpSession::H1Split {
                downlink,
                down_body,
                ..
            } => {
                let mut chunk = [0u8; 8192];
                // Poll in its own scope and drop before copying out of
                // `chunk`: the future borrows `chunk` mutably.
                let read = {
                    let mut read = Box::pin(downlink.read_body(down_body, &mut chunk));
                    read.as_mut().poll(cx)
                };
                match read {
                    Poll::Ready(Ok(0)) => Poll::Ready(Ok(())),
                    Poll::Ready(Ok(n)) => {
                        output.put_slice(&chunk[..n]);
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                    Poll::Pending => Poll::Pending,
                }
            }
            XhttpSession::H2 { downlink, .. } => {
                let Some(stream) = downlink.as_mut() else {
                    return Poll::Ready(Ok(()));
                };
                let mut data = Box::pin(stream.data());
                match data.as_mut().poll(cx) {
                    Poll::Ready(Some(Ok(bytes))) => {
                        output.put_slice(&bytes);
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Some(Err(error))) => {
                        Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)))
                    }
                    Poll::Ready(None) => Poll::Ready(Ok(())),
                    Poll::Pending => Poll::Pending,
                }
            }
            XhttpSession::H3 {
                downlink, duplex, ..
            } => {
                let stream = match duplex.as_mut().or_else(|| downlink.as_mut()) {
                    Some(stream) => stream,
                    None => return Poll::Ready(Ok(())),
                };
                let mut data = Box::pin(stream.recv_data());
                match data.as_mut().poll(cx) {
                    Poll::Ready(Ok(Some(bytes))) => {
                        // `recv_data` yields an opaque `impl Buf`, not
                        // `Bytes`: `chunk()` is the byte slice it holds.
                        output.put_slice(bytes.chunk());
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Ok(None)) => Poll::Ready(Ok(())),
                    Poll::Ready(Err(error)) => {
                        Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)))
                    }
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }
}

impl AsyncWrite for XhttpTransport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Packet pacing: a packet-up POST waits out scMinPostsIntervalMs.
        if matches!(
            self.session,
            XhttpSession::H1Split { .. } | XhttpSession::H2 { .. } | XhttpSession::H3 { .. }
        ) && self.config.mode == XhttpMode::PacketUp
        {
            if let Some(delay) = self.packet_pace_delay() {
                let mut sleep = Box::pin(tokio::time::sleep(delay));
                match sleep.as_mut().poll(cx) {
                    Poll::Ready(()) => {}
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
        // Read the mode before borrowing the session: the arms below
        // hold `&mut self.session` while branching on the mode.
        let mode = self.config.mode;
        match &mut self.session {
            XhttpSession::H1Stream { conn, .. } => {
                // Chunked upload: one chunk per write.
                let header = format!("{:x}\r\n", input.len());
                let mut write = Box::pin(async {
                    conn.stream.write_all(header.as_bytes()).await?;
                    conn.stream.write_all(input).await?;
                    conn.stream.write_all(b"\r\n").await
                });
                match write.as_mut().poll(cx) {
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(input.len())),
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                    Poll::Pending => Poll::Pending,
                }
            }
            XhttpSession::H1Split { .. } => {
                // Packet-up over H1: one POST per write, on a fresh carrier.
                // The async work is done in `write_packet_h1`; here we
                // drive it through a boxed future.
                let (dialer, config, host, session_id, sequence) = match &mut self.session {
                    XhttpSession::H1Split {
                        dialer,
                        config,
                        host,
                        session_id,
                        sequence,
                        ..
                    } => (
                        Arc::clone(dialer),
                        config.clone(),
                        host.clone(),
                        session_id.clone(),
                        *sequence,
                    ),
                    _ => unreachable!(),
                };
                let payload = input.to_vec();
                let mut write = Box::pin(async move {
                    write_packet_h1(&dialer, &config, &host, session_id.as_deref(), sequence, &payload).await
                });
                match write.as_mut().poll(cx) {
                    Poll::Ready(Ok(())) => {
                        if let XhttpSession::H1Split { sequence, .. } = &mut self.session {
                            *sequence += 1;
                        }
                        self.note_post();
                        Poll::Ready(Ok(input.len()))
                    }
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                    Poll::Pending => Poll::Pending,
                }
            }
            XhttpSession::H2 { uplink, .. } => {
                if mode == XhttpMode::StreamUp {
                    let Some(stream) = uplink.as_mut() else {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "xhttp h2 uplink is closed",
                        )));
                    };
                    let data = Bytes::copy_from_slice(input);
                    // `send_data` buffers synchronously in h2: there is no
                    // future to drive, so the result is matched directly.
                    match stream.send_data(data, false) {
                        Ok(()) => Poll::Ready(Ok(input.len())),
                        Err(error) => {
                            Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)))
                        }
                    }
                } else {
                    // Packet-up: one POST per write; the response is
                    // drained in the background.
                    let (send_request, config, host, session_id, sequence) = match &mut self.session {
                        XhttpSession::H2 {
                            send_request,
                            config,
                            host,
                            session_id,
                            sequence,
                            ..
                        } => (
                            send_request.clone(),
                            config.clone(),
                            host.clone(),
                            session_id.clone(),
                            *sequence,
                        ),
                        _ => unreachable!(),
                    };
                    let payload = Bytes::copy_from_slice(input);
                    let mut write = Box::pin(write_packet_h2(
                        send_request, &config, &host, session_id.as_deref(), sequence, payload,
                    ));
                    match write.as_mut().poll(cx) {
                        Poll::Ready(Ok(())) => {
                            if let XhttpSession::H2 { sequence, .. } = &mut self.session {
                                *sequence += 1;
                            }
                            self.note_post();
                            Poll::Ready(Ok(input.len()))
                        }
                        Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                        Poll::Pending => Poll::Pending,
                    }
                }
            }
            XhttpSession::H3 {
                uplink, duplex, ..
            } => {
                if mode == XhttpMode::StreamOne {
                    let Some(stream) = duplex.as_mut() else {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "xhttp h3 stream is closed",
                        )));
                    };
                    let data = Bytes::copy_from_slice(input);
                    let mut send = Box::pin(stream.send_data(data));
                    match send.as_mut().poll(cx) {
                        Poll::Ready(Ok(())) => Poll::Ready(Ok(input.len())),
                        Poll::Ready(Err(error)) => {
                            Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)))
                        }
                        Poll::Pending => Poll::Pending,
                    }
                } else if mode == XhttpMode::StreamUp {
                    let Some(stream) = uplink.as_mut() else {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "xhttp h3 uplink is closed",
                        )));
                    };
                    let data = Bytes::copy_from_slice(input);
                    let mut send = Box::pin(stream.send_data(data));
                    match send.as_mut().poll(cx) {
                        Poll::Ready(Ok(())) => Poll::Ready(Ok(input.len())),
                        Poll::Ready(Err(error)) => {
                            Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)))
                        }
                        Poll::Pending => Poll::Pending,
                    }
                } else {
                    let (send_request, config, host, session_id, sequence) = match &mut self.session {
                        XhttpSession::H3 {
                            send_request,
                            config,
                            host,
                            session_id,
                            sequence,
                            ..
                        } => (
                            send_request.clone(),
                            config.clone(),
                            host.clone(),
                            session_id.clone(),
                            *sequence,
                        ),
                        _ => unreachable!(),
                    };
                    let payload = Bytes::copy_from_slice(input);
                    let mut write = Box::pin(write_packet_h3(
                        send_request, &config, &host, session_id.as_deref(), sequence, payload,
                    ));
                    match write.as_mut().poll(cx) {
                        Poll::Ready(Ok(())) => {
                            if let XhttpSession::H3 { sequence, .. } = &mut self.session {
                                *sequence += 1;
                            }
                            self.note_post();
                            Poll::Ready(Ok(input.len()))
                        }
                        Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                        Poll::Pending => Poll::Pending,
                    }
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.session {
            XhttpSession::H1Stream { conn, .. } | XhttpSession::H1Split { downlink: conn, .. } => {
                Pin::new(&mut conn.stream).poll_flush(cx)
            }
            _ => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.session {
            XhttpSession::H1Stream { conn, .. } => {
                // Half-close: the terminating chunk.
                let mut write = Box::pin(conn.stream.write_all(b"0\r\n\r\n"));
                match write.as_mut().poll(cx) {
                    Poll::Ready(Ok(())) => Pin::new(&mut conn.stream).poll_shutdown(cx),
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                    Poll::Pending => Poll::Pending,
                }
            }
            XhttpSession::H1Split { .. } => Poll::Ready(Ok(())),
            XhttpSession::H2 { uplink, .. } => {
                if let Some(stream) = uplink.as_mut() {
                    match stream.send_data(Bytes::new(), true) {
                        Ok(()) => Poll::Ready(Ok(())),
                        Err(error) => {
                            Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)))
                        }
                    }
                } else {
                    Poll::Ready(Ok(()))
                }
            }
            XhttpSession::H3 {
                uplink, duplex, ..
            } => {
                let stream = uplink.as_mut().or_else(|| duplex.as_mut());
                if let Some(stream) = stream {
                    let mut finish = Box::pin(stream.finish());
                    match finish.as_mut().poll(cx) {
                        Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
                        Poll::Ready(Err(error)) => {
                            Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)))
                        }
                        Poll::Pending => Poll::Pending,
                    }
                } else {
                    Poll::Ready(Ok(()))
                }
            }
        }
    }
}

impl TransportStream for XhttpTransport {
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

/// One packet-up POST over H1: a fresh carrier, `Content-Length` body,
/// response drained before the socket is dropped.
async fn write_packet_h1(
    dialer: &Arc<dyn XhttpCarrierDialer>,
    config: &XhttpConfig,
    host: &str,
    session_id: Option<&str>,
    sequence: u64,
    payload: &[u8],
) -> io::Result<()> {
    let mut rng = OsRng;
    let composer = XhttpComposer {
        config,
        host,
        session_id,
        sequence: Some(sequence),
    };
    let request = composer.compose_uplink(&mut rng, Some(payload.len()));
    let carrier = dialer
        .dial()
        .await
        .map_err(|error| io::Error::new(io::ErrorKind::Other, error.to_string()))?;
    let mut conn = H1Connection::new(carrier);
    conn.write_request_head(&request)
        .await
        .map_err(|error| io::Error::new(io::ErrorKind::Other, error.to_string()))?;
    conn.stream.write_all(payload).await?;
    let (status, _headers, kind) = conn.read_response_head().await?;
    if !(200..300).contains(&status) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("xhttp packet-up rejected with HTTP {status}"),
        ));
    }
    let mut reader = H1BodyReader { kind };
    conn.drain_body(&mut reader).await
}

/// One packet-up POST over H2; the response is drained in the background
/// after the request body has uploaded.
async fn write_packet_h2(
    mut send_request: h2::client::SendRequest<Bytes>,
    config: &XhttpConfig,
    host: &str,
    session_id: Option<&str>,
    sequence: u64,
    payload: Bytes,
) -> io::Result<()> {
    let mut rng = OsRng;
    let composer = XhttpComposer {
        config,
        host,
        session_id,
        sequence: Some(sequence),
    };
    let request = composer.compose_uplink(&mut rng, Some(payload.len()));
    let http_request = h2_request_tls(&request, host, true)
        .map_err(|error| io::Error::new(io::ErrorKind::Other, error.to_string()))?;
    let (response, mut send_stream) = send_request
        .send_request(http_request, false)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    send_stream
        .send_data(payload, true)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    tokio::spawn(async move {
        if let Ok(response) = response.await {
            let mut body = response.into_body();
            while let Some(result) = body.data().await {
                if result.is_err() {
                    break;
                }
            }
        }
    });
    Ok(())
}

/// One packet-up POST over H3; the response is drained in the background.
async fn write_packet_h3(
    mut send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    config: &XhttpConfig,
    host: &str,
    session_id: Option<&str>,
    sequence: u64,
    payload: Bytes,
) -> io::Result<()> {
    let mut rng = OsRng;
    let composer = XhttpComposer {
        config,
        host,
        session_id,
        sequence: Some(sequence),
    };
    let request = composer.compose_uplink(&mut rng, Some(payload.len()));
    let http_request = h2_request_tls(&request, host, true)
        .map_err(|error| io::Error::new(io::ErrorKind::Other, error.to_string()))?;
    let mut stream = send_request
        .send_request(http_request)
        .await
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    stream
        .send_data(payload)
        .await
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    stream
        .finish()
        .await
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    tokio::spawn(async move {
        while let Ok(Some(_)) = stream.recv_data().await {}
    });
    Ok(())
}

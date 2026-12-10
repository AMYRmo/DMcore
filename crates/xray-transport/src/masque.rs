//! MASQUE CONNECT-IP client tunnels (RFC 9484), as Xray-core v26.10.31's
//! `transport/internet/masque` dials them: over HTTP/3 by default, with IP
//! packets in HTTP datagrams, or over HTTP/2 with the packets in capsules.
//! Its `proxy/masque` client runs a userspace TCP/IP stack over each tunnel,
//! which `xray-core-rs` supplies.
//!
//! Behaviour (compat doc, "MASQUE"): `masque` outbound, CONNECT-IP tunnel,
//! `network: "masque"`, `security: "tls"`, no chaining. `settings.address`
//! nonempty with a nonzero port. `remoteDNS` up to 8 IPs, default
//! Cloudflare's. `masqueSettings.host` is the request authority (empty takes
//! the TLS server name, with port unless 443); `path` defaults to
//! `/.well-known/masque/ip/*/*/`; `{target}`/`{ipproto}` become `*`, other
//! braces fail. `user`/`pass` become `Authorization: Basic`; headers at most
//! 64, values at most 8 KiB, no `Host`/`Capsule-Protocol`, no `Authorization`
//! beside user/pass. User-Agent defaults to Chrome's; presets
//! chrome/firefox/safari/edge/curl, `golang` leaves the library default,
//! empty sends none.
//!
//! HTTP/3 unless `tlsSettings.alpn` names `h2` and not `h3` (then HTTP/2).
//! H3: TLS ALPN `h3` alone, fingerprint not used, QUIC starts 1350-byte
//! packets, refuses incoming streams, 30 s idle timeout, 10 s keepalive,
//! `xmux.hKeepAlivePeriod` overrides; congestion `brutal` runs Xray's BBR
//! with `bbrProfile`, `force-brutal` runs Brutal (installed post-handshake
//! through a controller switch). H2: TCP+TLS as raw transport,
//! server must negotiate `h2`, SETTINGS 65536 header table, no push, 6 MiB
//! stream window, 256 KiB header list, connection window 15 MiB, stream
//! window reopened in 1 MiB steps; request after the server's first SETTINGS
//! enabling extended CONNECT, header block byte-for-byte, no HPACK dynamic
//! table; PING after 45 s silence (or `hKeepAlivePeriod`), close if nothing
//! within 15 s.
//!
//! Tunnel: one QUIC/TCP connection, one extended CONNECT `:protocol
//! connect-ip`, HTTP datagrams; asks one address of each family, waits up to
//! 10 s; closes when the proxy withdraws an address; packets in QUIC
//! DATAGRAM frames context ID 0 or H2 DATAGRAM capsules, up to 65535 bytes,
//! TTL/hop limit lowered by one, too-big gives ICMP Packet Too Big, must
//! carry at least 1280-byte packets; H2: packet waits while 32 KiB capsules
//! queued, stream not read while 128 packets wait. Userspace TCP/IP stack
//! MTU 1280, 16 TCP + 512 UDP flows; name resolves through the tunnel via
//! `remoteDNS`; TCP flow tries up to 8 addresses, 3 s each, 10 s last; UDP
//! first.
//!
//! `warp` (Cloudflare WARP): `privateKey` device ECDSA P-256 key
//! PKCS#8/SEC1 PEM/base64, `publicKey` endpoint SPKI, `address` at most one
//! prefix/address per family; no user/pass with it; host defaults
//! `cloudflareaccess.com`, path `/`; per-dial cert for device key, endpoint
//! checked by key alone unless pinned/verify/allowInsecure decide; H3:
//! 20-byte connection IDs, draft-00 datagram setting, `cf-connect-ip`
//! without extended CONNECT; H2: plain CONNECT to authority:443,
//! `Cf-Connect-Proto` + `Pq-Enabled: false`, bare DATAGRAM capsules; takes
//! configured addresses without asking; WARP TLS session never resumed.
//!
//! This build: the H3 dial goes through the flat QUIC module. What the flat
//! dial cannot carry yet fails closed with a clear `Dial` error instead of
//! silently dropping: `quicParams.udpHop`, and the UDP masks on H3 (`noise`,
//! `header-custom`, `sudoku`, `xdns`, `xicmp`, `salamander`) — the shared
//! masked-QUIC carrier for H3 belongs to the dialer wave. `realm` on H3 is
//! implemented (the introduced socket is handed to Quinn). A network change
//! closes the tunnel instead of rebinding it (the old `move_udp_carrier`
//! rebind); the dialer wave owns the rebind. The 4-byte (MASQUE) and
//! 20-byte (WARP) connection-ID lengths are applied to the endpoint
//! through `QuicConfig` when the config does not name one. User-Agent
//! presets resolve through the `masquerade` anchor, so they track the
//! same browser versions the rest of the stack claims.

use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{Method, Request};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::quic::H3QuicConfig;
use crate::{SocketProtector, TlsClientConfig, TlsConnector, TransportError, WarpTls};

/// Xray's `MinPacketSize`: the packets a tunnel must carry, and the MTU of
/// the stack over it.
pub const MIN_PACKET_SIZE: usize = 1280;
/// Xray's `initialPacketSize` for the QUIC connection.
pub const INITIAL_PACKET_SIZE: u16 = 1350;
/// Xray's `establishTimeout` for a tunnel.
pub const ESTABLISH_TIMEOUT: Duration = Duration::from_secs(10);
/// quic-go's `QuicgoH3KeepAlivePeriod`, MASQUE's default keepalive.
pub const QUIC_KEEP_ALIVE: Duration = Duration::from_secs(10);
/// MASQUE's default QUIC idle timeout.
pub const QUIC_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// quic-go's default connection ID length, which Xray's dial keeps.
/// Quinn issues its own IDs; see the module docs.
pub const QUIC_CONNECTION_ID_LEN: u8 = 4;

// ---- Request ---------------------------------------------------------------

/// Xray's `masque.DefaultPath`.
pub const DEFAULT_PATH: &str = "/.well-known/masque/ip/*/*/";
/// quic-go's `http3.defaultUserAgent`, which Xray's `golang` preset leaves.
const QUIC_GO_USER_AGENT: &str = "quic-go HTTP/3";
/// Xray's `http2DefaultUserAgent`, its HTTP/2 client's `golang` default.
const GO_HTTP2_USER_AGENT: &str = "Go-http-client/2.0";

/// What `masqueSettings` asks of the request. Its `Debug` leaves the header
/// values out, Authorization among them.
#[derive(Clone, PartialEq, Eq)]
pub struct MasqueRequest {
    /// `masqueSettings.host`; empty takes the TLS server name.
    pub host: String,
    /// The path, its template variables already replaced.
    pub path: String,
    /// Header fields with canonical names, Authorization included; the
    /// values are wiped when dropped.
    pub headers: Vec<(String, Zeroizing<String>)>,
}

impl std::fmt::Debug for MasqueRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasqueRequest")
            .field("host", &self.host)
            .field("path", &self.path)
            .field(
                "headers",
                &self
                    .headers
                    .iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl Default for MasqueRequest {
    fn default() -> Self {
        Self {
            host: String::new(),
            path: DEFAULT_PATH.to_owned(),
            headers: Vec::new(),
        }
    }
}

/// Xray's `authority`: `masqueSettings.host`, else the TLS server name
/// without brackets, with the port unless it is 443.
pub fn authority(host: &str, server_name: &str, port: u16) -> String {
    if !host.is_empty() {
        return host.to_owned();
    }
    let name = server_name.strip_prefix('[').unwrap_or(server_name);
    let name = name.strip_suffix(']').unwrap_or(name);
    if port == 443 {
        if name.parse::<Ipv6Addr>().is_ok() {
            return format!("[{name}]");
        }
        return name.to_owned();
    }
    // Go's net.JoinHostPort brackets any host with a colon.
    if name.contains(':') {
        format!("[{name}]:{port}")
    } else {
        format!("{name}:{port}")
    }
}

/// The User-Agent a request carries after Xray's `setUserAgent`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum UserAgent {
    /// The HTTP library's own default: `golang`.
    LibraryDefault,
    /// No User-Agent at all: an empty value.
    Omitted,
    Value(String),
}

/// Xray's `setUserAgent`: absent means `chrome`; `chrome`, `firefox`,
/// `safari`, `edge` and `curl` are presets; `golang` leaves the library's
/// default and empty sends none. Presets resolve through the
/// `masquerade` anchor, so they track the same browser versions the rest
/// of the stack claims instead of freezing at write time.
fn user_agent(headers: &[(String, Zeroizing<String>)]) -> UserAgent {
    let configured = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
        .map(|(_, value)| value.as_str());
    match configured.unwrap_or("chrome") {
        "" => UserAgent::Omitted,
        "chrome" => UserAgent::Value(crate::masquerade::anchored_chrome_user_agent()),
        "firefox" => UserAgent::Value(crate::masquerade::anchored_firefox_user_agent()),
        "safari" => UserAgent::Value(crate::masquerade::anchored_safari_user_agent()),
        "edge" => UserAgent::Value(crate::masquerade::anchored_edge_user_agent()),
        "curl" => UserAgent::Value(crate::masquerade::anchored_curl_user_agent()),
        "golang" => UserAgent::LibraryDefault,
        other => UserAgent::Value(other.to_owned()),
    }
}

/// Whether a configured field goes out: quic-go and Xray's HTTP/2 client
/// both leave out the authority's and the connection's own fields.
fn is_sent(name: &str) -> bool {
    !matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "connection"
            | "proxy-connection"
            | "keep-alive"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// The request's header fields, lowercased and sorted by name, without
/// pseudo-fields: the configured ones, Capsule-Protocol unless WARP over
/// HTTP/2 replaces it, and the User-Agent with `library_default` standing in
/// for the library's own. quic-go sends them in map order, which no order
/// reproduces.
fn request_fields(
    request: &MasqueRequest,
    capsule_protocol: bool,
    library_default: Option<&str>,
) -> Vec<(String, String)> {
    let mut fields: Vec<(String, String)> = request
        .headers
        .iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case("user-agent") && is_sent(name))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.to_string()))
        .collect();
    if capsule_protocol {
        fields.push(("capsule-protocol".to_owned(), "?1".to_owned()));
    }
    match user_agent(&request.headers) {
        UserAgent::Value(value) => fields.push(("user-agent".to_owned(), value)),
        UserAgent::LibraryDefault => {
            if let Some(value) = library_default {
                fields.push(("user-agent".to_owned(), value.to_owned()));
            }
        }
        UserAgent::Omitted => {}
    }
    fields.sort_by(|a, b| a.0.cmp(&b.0));
    fields
}

/// The request's header fields as Xray's HTTP/2 client writes them: its
/// default User-Agent first when the `golang` preset leaves none, then
/// every field of the request's `http.Header` in the order of its canonical
/// names, lowercased. `extra` holds fields the dial adds, canonical names
/// first: Capsule-Protocol, or WARP's own.
fn h2_request_fields(
    request: &MasqueRequest,
    extra: &[(&str, &str)],
) -> Vec<(String, String)> {
    let mut header: Vec<(String, String)> = request
        .headers
        .iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case("user-agent"))
        .map(|(name, value)| (name.clone(), value.to_string()))
        .chain(
            extra
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        )
        .collect();
    let mut fields = Vec::with_capacity(header.len() + 1);
    match user_agent(&request.headers) {
        UserAgent::LibraryDefault => {
            fields.push(("user-agent".to_owned(), GO_HTTP2_USER_AGENT.to_owned()))
        }
        UserAgent::Value(value) => header.push(("User-Agent".to_owned(), value)),
        UserAgent::Omitted => {}
    }
    header.sort_by(|a, b| a.0.cmp(&b.0));
    fields.extend(
        header
            .into_iter()
            .filter(|(name, _)| is_sent(name))
            .map(|(name, value)| (name.to_ascii_lowercase(), value)),
    );
    fields
}

/// The authority as quic-go's `PunycodeHostPort` sends it: a non-ASCII host
/// in its ASCII form.
fn ascii_authority(authority: &str) -> Option<String> {
    if authority.is_ascii() {
        return Some(authority.to_owned());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(']') && port.bytes().all(|b| b.is_ascii_digit()) => {
            (host, Some(port))
        }
        _ => (authority, None),
    };
    let host = idna::domain_to_ascii(host).ok()?;
    Some(match port {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

// ---- Capsules --------------------------------------------------------------
//
// CONNECT-IP capsules (RFC 9484) in the HTTP capsule protocol (RFC 9297),
// as Xray-core v26.10.31's `connectip/capsule.go` writes and reads them.

const CAPSULE_DATAGRAM: u64 = 0;
const CAPSULE_ADDRESS_ASSIGN: u64 = 1;
const CAPSULE_ADDRESS_REQUEST: u64 = 2;
const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 3;

/// Xray's `maxAddressesPerCapsule` and `maxRoutesPerCapsule`.
const MAX_ENTRIES_PER_CAPSULE: usize = 8192;
/// The longest valid address list or route capsule: 8192 IPv6 routes of
/// 34 bytes. A longer one of those types has too many entries.
const MAX_BUFFERED_CAPSULE: usize = MAX_ENTRIES_PER_CAPSULE * 34;
/// Xray's `maxCapsulePacketSize`, after the context ID.
const MAX_CAPSULE_PACKET: usize = (1 << 16) - 1;
/// The longest DATAGRAM capsule worth buffering: the tunnel reads packets of
/// at most [`MAX_TUNNEL_PACKET`] bytes after a context ID of up to eight.
/// Xray buffers one up to its `maxCapsulePacketSize` and drops it on read;
/// queued whole, 128 of those hold eight times what the tunnel can deliver.
const MAX_BUFFERED_DATAGRAM: usize = 8 + MAX_TUNNEL_PACKET;

/// A capsule failure: `limit` ends the stream as Xray's `errCapsuleLimit`
/// does, with H3_EXCESSIVE_LOAD; anything else with H3_MESSAGE_ERROR.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CapsuleError {
    limit: bool,
    message: String,
}

impl CapsuleError {
    fn malformed(message: impl Into<String>) -> Self {
        Self {
            limit: false,
            message: message.into(),
        }
    }
    fn limit(message: impl Into<String>) -> Self {
        Self {
            limit: true,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for CapsuleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// An IP prefix as CONNECT-IP carries it: the address and its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpPrefix {
    pub addr: IpAddr,
    pub len: u8,
}

impl IpPrefix {
    pub fn new(addr: IpAddr, len: u8) -> Self {
        Self { addr, len }
    }

    fn bits(&self) -> u8 {
        if self.addr.is_ipv4() {
            32
        } else {
            128
        }
    }

    /// Whether `ip` is inside the prefix; another family never is.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.len)).unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.len))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }

    /// Go's `netip.Prefix.Masked`: the host bits cleared.
    pub fn masked(&self) -> Self {
        let addr = match self.addr {
            IpAddr::V4(addr) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.len)).unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from(u32::from(addr) & mask))
            }
            IpAddr::V6(addr) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.len))
                    .unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from(u128::from(addr) & mask))
            }
        };
        Self {
            addr,
            len: self.len,
        }
    }

    /// `0.0.0.0/32` or `::/128`, which an ADDRESS_ASSIGN uses to refuse a
    /// request.
    pub fn is_rejection(&self) -> bool {
        self.addr.is_unspecified() && self.len == self.bits()
    }

    fn rejection(ipv4: bool) -> Self {
        if ipv4 {
            Self::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 32)
        } else {
            Self::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 128)
        }
    }
}

impl std::fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// One entry of an ADDRESS_ASSIGN or ADDRESS_REQUEST capsule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssignedAddress {
    pub request_id: u64,
    pub prefix: IpPrefix,
}

/// One range of a ROUTE_ADVERTISEMENT capsule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpRoute {
    pub start: IpAddr,
    pub end: IpAddr,
    pub protocol: u8,
}

/// A capsule the reader understood.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Capsule {
    AddressAssign(Vec<AssignedAddress>),
    AddressRequest(Vec<AssignedAddress>),
    RouteAdvertisement(Vec<IpRoute>),
    /// A DATAGRAM capsule's value: the context ID and the packet.
    Datagram(Bytes),
}

// ---- QUIC variable-length integers ----------------------------------------

fn varint_len(value: u64) -> usize {
    match value {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=1_073_741_823 => 4,
        _ => 8,
    }
}

fn put_varint(buf: &mut impl BufMut, value: u64) {
    match varint_len(value) {
        1 => buf.put_u8(value as u8),
        2 => buf.put_u16(0x4000 | value as u16),
        4 => buf.put_u32(0x8000_0000 | value as u32),
        _ => buf.put_u64(0xc000_0000_0000_0000 | value),
    }
}

/// Reads a varint from the front of `bytes`: the value and its length, or
/// `None` while it is incomplete.
fn parse_varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    let len = 1usize << (first >> 6);
    if bytes.len() < len {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &bytes[1..len] {
        value = value << 8 | u64::from(*byte);
    }
    Some((value, len))
}

// ---- Writing --------------------------------------------------------------

fn put_capsule_header(buf: &mut BytesMut, kind: u64, len: usize) {
    put_varint(buf, kind);
    put_varint(buf, len as u64);
}

fn address_len(entry: &AssignedAddress) -> usize {
    varint_len(entry.request_id) + 1 + usize::from(entry.prefix.bits() / 8) + 1
}

fn put_address(buf: &mut BytesMut, entry: &AssignedAddress) {
    put_varint(buf, entry.request_id);
    match entry.prefix.addr {
        IpAddr::V4(addr) => {
            buf.put_u8(4);
            buf.put_slice(&addr.octets());
        }
        IpAddr::V6(addr) => {
            buf.put_u8(6);
            buf.put_slice(&addr.octets());
        }
    }
    buf.put_u8(entry.prefix.len);
}

/// An ADDRESS_REQUEST capsule, Xray's `addressRequestCapsule.append`.
fn address_request(entries: &[AssignedAddress]) -> Bytes {
    let len = entries.iter().map(address_len).sum();
    let mut buf = BytesMut::with_capacity(16 + len);
    put_capsule_header(&mut buf, CAPSULE_ADDRESS_REQUEST, len);
    for entry in entries {
        put_address(&mut buf, entry);
    }
    buf.freeze()
}

/// An ADDRESS_ASSIGN capsule, Xray's `addressAssignCapsule.append`.
fn address_assign(entries: &[AssignedAddress]) -> Bytes {
    let len = entries.iter().map(address_len).sum();
    let mut buf = BytesMut::with_capacity(16 + len);
    put_capsule_header(&mut buf, CAPSULE_ADDRESS_ASSIGN, len);
    for entry in entries {
        put_address(&mut buf, entry);
    }
    buf.freeze()
}

// ---- Reading --------------------------------------------------------------

/// Splits a byte stream into capsules: DATAGRAM, the three CONNECT-IP types,
/// and any other type, which is skipped without being buffered.
#[derive(Debug, Default)]
struct CapsuleParser {
    buf: BytesMut,
    /// Bytes of an unknown or oversized capsule still to skip.
    skip: u64,
}

/// What [`CapsuleParser::next`] found.
#[derive(Debug, PartialEq, Eq)]
enum Parsed {
    Capsule(Capsule),
    /// A DATAGRAM capsule longer than the tunnel reads, skipped: its length.
    OversizedDatagram(u64),
}

impl CapsuleParser {
    fn push(&mut self, mut data: impl Buf) {
        while data.has_remaining() {
            let chunk = data.chunk();
            if self.skip > 0 {
                let n = usize::try_from(self.skip)
                    .unwrap_or(usize::MAX)
                    .min(chunk.len());
                self.skip -= n as u64;
                data.advance(n);
                continue;
            }
            let n = chunk.len();
            self.buf.extend_from_slice(chunk);
            data.advance(n);
        }
    }

    /// Whether a capsule is partly read; the stream must not end then.
    fn is_mid_capsule(&self) -> bool {
        self.skip > 0 || !self.buf.is_empty()
    }

    /// The next complete capsule, if any.
    fn next(&mut self) -> Result<Option<Parsed>, CapsuleError> {
        loop {
            if self.skip > 0 {
                return Ok(None);
            }
            let Some((kind, kind_len)) = parse_varint(&self.buf) else {
                return Ok(None);
            };
            let Some((len, len_len)) = parse_varint(&self.buf[kind_len..]) else {
                return Ok(None);
            };
            let header = kind_len + len_len;
            let known = matches!(
                kind,
                CAPSULE_ADDRESS_ASSIGN | CAPSULE_ADDRESS_REQUEST | CAPSULE_ROUTE_ADVERTISEMENT
            );
            let oversized_datagram = kind == CAPSULE_DATAGRAM && len > MAX_BUFFERED_DATAGRAM as u64;
            if !known && kind != CAPSULE_DATAGRAM || oversized_datagram {
                // Skip what is buffered, then the rest as it arrives.
                let buffered = (self.buf.len() - header) as u64;
                let skipped = buffered.min(len);
                self.buf.advance(header + skipped as usize);
                self.skip = len - skipped;
                if oversized_datagram {
                    return Ok(Some(Parsed::OversizedDatagram(len)));
                }
                continue;
            }
            if known && len > MAX_BUFFERED_CAPSULE as u64 {
                return Err(CapsuleError::limit(format!(
                    "a {}-byte capsule holds more than {MAX_ENTRIES_PER_CAPSULE} entries",
                    len
                )));
            }
            let len = len as usize;
            if self.buf.len() < header + len {
                return Ok(None);
            }
            self.buf.advance(header);
            let value = self.buf.split_to(len).freeze();
            let capsule = match kind {
                CAPSULE_DATAGRAM => Capsule::Datagram(value),
                CAPSULE_ADDRESS_ASSIGN => Capsule::AddressAssign(parse_addresses(&value, false)?),
                CAPSULE_ADDRESS_REQUEST => Capsule::AddressRequest(parse_addresses(&value, true)?),
                _ => Capsule::RouteAdvertisement(parse_routes(&value)?),
            };
            return Ok(Some(Parsed::Capsule(capsule)));
        }
    }
}

/// Xray's `parseAddressAssignCapsule` and `parseAddressRequestCapsule`.
fn parse_addresses(
    mut value: &[u8],
    request: bool,
) -> Result<Vec<AssignedAddress>, CapsuleError> {
    let name = if request {
        "ADDRESS_REQUEST"
    } else {
        "ADDRESS_ASSIGN"
    };
    if request && value.is_empty() {
        return Err(CapsuleError::malformed(
            "ADDRESS_REQUEST capsule contains no addresses",
        ));
    }
    let mut entries = Vec::new();
    while !value.is_empty() {
        if entries.len() >= MAX_ENTRIES_PER_CAPSULE {
            return Err(CapsuleError::limit(format!(
                "{name} capsule contains too many addresses (maximum {MAX_ENTRIES_PER_CAPSULE})"
            )));
        }
        let (request_id, n) =
            parse_varint(value).ok_or_else(|| CapsuleError::malformed("unexpected EOF"))?;
        value = &value[n..];
        let (&version, rest) = value
            .split_first()
            .ok_or_else(|| CapsuleError::malformed("unexpected EOF"))?;
        value = rest;
        let addr = match version {
            4 => {
                let octets: [u8; 4] = take(&mut value)?;
                IpAddr::V4(Ipv4Addr::from(octets))
            }
            6 => {
                let octets: [u8; 16] = take(&mut value)?;
                IpAddr::V6(Ipv6Addr::from(octets))
            }
            other => {
                return Err(CapsuleError::malformed(format!(
                    "invalid IP version: {other}"
                )))
            }
        };
        let (&len, rest) = value
            .split_first()
            .ok_or_else(|| CapsuleError::malformed("unexpected EOF"))?;
        value = rest;
        let prefix = IpPrefix::new(addr, len);
        if len > prefix.bits() {
            return Err(CapsuleError::malformed(format!(
                "prefix length {len} exceeds IP address length ({})",
                prefix.bits()
            )));
        }
        if prefix.masked() != prefix {
            return Err(CapsuleError::malformed(
                "lower bits not covered by prefix length are not all zero",
            ));
        }
        if request && request_id == 0 {
            return Err(CapsuleError::malformed(
                "ADDRESS_REQUEST capsule contains a zero request ID",
            ));
        }
        entries.push(AssignedAddress { request_id, prefix });
    }
    Ok(entries)
}

fn take<const N: usize>(value: &mut &[u8]) -> Result<[u8; N], CapsuleError> {
    if value.len() < N {
        return Err(CapsuleError::malformed("unexpected EOF"));
    }
    let (head, rest) = value.split_at(N);
    *value = rest;
    Ok(head.try_into().expect("length checked"))
}

/// Xray's `parseRouteAdvertisementCapsule`, with its ordering check.
fn parse_routes(mut value: &[u8]) -> Result<Vec<IpRoute>, CapsuleError> {
    let mut routes: Vec<IpRoute> = Vec::new();
    while !value.is_empty() {
        if routes.len() >= MAX_ENTRIES_PER_CAPSULE {
            return Err(CapsuleError::limit(format!(
                "ROUTE_ADVERTISEMENT capsule contains too many routes (maximum {MAX_ENTRIES_PER_CAPSULE})"
            )));
        }
        let (&version, rest) = value
            .split_first()
            .ok_or_else(|| CapsuleError::malformed("unexpected EOF"))?;
        value = rest;
        let (start, end) = match version {
            4 => {
                let start: [u8; 4] = take(&mut value)?;
                let end: [u8; 4] = take(&mut value)?;
                (IpAddr::from(start), IpAddr::from(end))
            }
            6 => {
                let start: [u8; 16] = take(&mut value)?;
                let end: [u8; 16] = take(&mut value)?;
                (IpAddr::from(start), IpAddr::from(end))
            }
            other => {
                return Err(CapsuleError::malformed(format!(
                    "invalid IP version: {other}"
                )))
            }
        };
        if start > end {
            return Err(CapsuleError::malformed("start IP is greater than end IP"));
        }
        let (&protocol, rest) = value
            .split_first()
            .ok_or_else(|| CapsuleError::malformed("unexpected EOF"))?;
        value = rest;
        let route = IpRoute {
            start,
            end,
            protocol,
        };
        if let Some(previous) = routes.last() {
            check_route_order(previous, &route)?;
        }
        routes.push(route);
    }
    Ok(routes)
}

/// Xray's `checkRouteOrder`: by IP version, then protocol, then ascending
/// ranges that do not overlap.
fn check_route_order(a: &IpRoute, b: &IpRoute) -> Result<(), CapsuleError> {
    let bits = |ip: &IpAddr| if ip.is_ipv4() { 32 } else { 128 };
    match (bits(&a.start), a.protocol).cmp(&(bits(&b.start), b.protocol)) {
        std::cmp::Ordering::Greater => Err(CapsuleError::malformed(format!(
            "routes are not ordered by IP version and IP protocol: {}-{} (protocol {}) precedes {}-{} (protocol {})",
            a.start, a.end, a.protocol, b.start, b.end, b.protocol
        ))),
        std::cmp::Ordering::Equal if a.end >= b.start => Err(CapsuleError::malformed(format!(
            "IP address ranges {}-{} and {}-{} (protocol {}) overlap or are not in ascending order",
            a.start, a.end, b.start, b.end, b.protocol
        ))),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod capsule_tests {
    use super::*;

    fn prefix(text: &str) -> IpPrefix {
        let (addr, len) = text.split_once('/').unwrap();
        IpPrefix::new(addr.parse().unwrap(), len.parse().unwrap())
    }

    #[test]
    fn varints_round_trip_at_each_length() {
        for value in [
            0,
            63,
            64,
            16_383,
            16_384,
            1_073_741_823,
            1_073_741_824,
            (1 << 62) - 1,
        ] {
            let mut buf = BytesMut::new();
            put_varint(&mut buf, value);
            assert_eq!(buf.len(), varint_len(value));
            assert_eq!(parse_varint(&buf), Some((value, buf.len())));
            assert_eq!(parse_varint(&buf[..buf.len() - 1]), None);
        }
    }

    #[test]
    fn the_client_address_request_is_xrays() {
        let request = address_request(&[
            AssignedAddress {
                request_id: 1,
                prefix: prefix("0.0.0.0/32"),
            },
            AssignedAddress {
                request_id: 2,
                prefix: prefix("::/128"),
            },
        ]);
        let mut expected = vec![0x02, 26, 1, 4, 0, 0, 0, 0, 32, 2, 6];
        expected.extend([0; 16]);
        expected.push(128);
        assert_eq!(&request[..], &expected[..]);
    }

    #[test]
    fn capsules_split_across_pushes_and_skip_unknown_types() {
        let mut parser = CapsuleParser::default();
        let assign = address_assign(&[AssignedAddress {
            request_id: 0,
            prefix: prefix("10.0.0.2/32"),
        }]);
        let mut stream = BytesMut::new();
        // An unknown capsule type 0x41 with 70 bytes, then the assignment.
        put_varint(&mut stream, 0x41);
        put_varint(&mut stream, 70);
        stream.extend_from_slice(&[7; 70]);
        stream.extend_from_slice(&assign);
        for chunk in stream.chunks(5) {
            parser.push(chunk);
        }
        assert_eq!(
            parser.next().unwrap(),
            Some(Parsed::Capsule(Capsule::AddressAssign(vec![
                AssignedAddress {
                    request_id: 0,
                    prefix: prefix("10.0.0.2/32"),
                }
            ])))
        );
        assert_eq!(parser.next().unwrap(), None);
        assert!(!parser.is_mid_capsule());
    }

    #[test]
    fn addresses_with_host_bits_or_long_prefixes_are_malformed() {
        let mut value = vec![1, 4, 10, 0, 0, 1, 24];
        assert!(parse_addresses(&value, false).is_err());
        value[6] = 33;
        assert!(parse_addresses(&value, false).is_err());
        value[6] = 32;
        assert!(parse_addresses(&value, false).is_ok());
        // A request needs a nonzero ID and at least one entry.
        assert!(parse_addresses(&[0, 4, 0, 0, 0, 0, 32], true).is_err());
        assert!(parse_addresses(&[], true).is_err());
        assert_eq!(parse_addresses(&[], false), Ok(Vec::new()));
        assert!(parse_addresses(&[1, 5, 0], false).is_err());
    }

    #[test]
    fn routes_must_be_ordered_and_disjoint() {
        let v4 = |a: [u8; 4], b: [u8; 4], p: u8| {
            let mut out = vec![4];
            out.extend(a);
            out.extend(b);
            out.push(p);
            out
        };
        let ordered = [
            v4([0, 0, 0, 0], [9, 255, 255, 255], 0),
            v4([11, 0, 0, 0], [255, 255, 255, 255], 0),
        ]
        .concat();
        assert_eq!(parse_routes(&ordered).unwrap().len(), 2);
        let overlapping = [
            v4([0, 0, 0, 0], [10, 0, 0, 0], 0),
            v4([10, 0, 0, 0], [11, 0, 0, 0], 0),
        ]
        .concat();
        assert!(parse_routes(&overlapping).is_err());
        let by_protocol = [
            v4([0, 0, 0, 0], [1, 0, 0, 0], 17),
            v4([0, 0, 0, 0], [1, 0, 0, 0], 6),
        ]
        .concat();
        assert!(parse_routes(&by_protocol).is_err());
        assert!(parse_routes(&v4([2, 0, 0, 0], [1, 0, 0, 0], 0)).is_err());
    }

    #[test]
    fn oversized_datagram_capsules_are_skipped_not_buffered() {
        let mut parser = CapsuleParser::default();
        let mut head = BytesMut::new();
        put_varint(&mut head, CAPSULE_DATAGRAM);
        put_varint(&mut head, 70_000);
        parser.push(&head[..]);
        assert_eq!(
            parser.next().unwrap(),
            Some(Parsed::OversizedDatagram(70_000))
        );
        parser.push(&vec![0u8; 70_000][..]);
        assert!(!parser.is_mid_capsule());
        assert_eq!(parser.next().unwrap(), None);
    }

    /// A DATAGRAM the tunnel would drop on read is skipped as well, though
    /// it is within what a capsule may carry.
    #[test]
    fn a_datagram_capsule_longer_than_the_tunnel_reads_is_skipped() {
        let mut parser = CapsuleParser::default();
        let longest = MAX_BUFFERED_DATAGRAM as u64;
        let mut head = BytesMut::new();
        put_varint(&mut head, CAPSULE_DATAGRAM);
        put_varint(&mut head, longest + 1);
        parser.push(&head[..]);
        assert_eq!(
            parser.next().unwrap(),
            Some(Parsed::OversizedDatagram(longest + 1))
        );
        parser.push(&vec![0u8; longest as usize + 1][..]);

        let mut whole = BytesMut::new();
        put_varint(&mut whole, CAPSULE_DATAGRAM);
        put_varint(&mut whole, longest);
        whole.extend_from_slice(&vec![0u8; longest as usize]);
        parser.push(&whole[..]);
        assert!(matches!(
            parser.next().unwrap(),
            Some(Parsed::Capsule(Capsule::Datagram(datagram))) if datagram.len() == longest as usize
        ));
    }

    #[test]
    fn a_too_long_address_capsule_is_over_the_limit() {
        let mut parser = CapsuleParser::default();
        let mut head = BytesMut::new();
        put_varint(&mut head, CAPSULE_ADDRESS_ASSIGN);
        put_varint(&mut head, (MAX_BUFFERED_CAPSULE + 1) as u64);
        parser.push(&head[..]);
        assert!(parser.next().unwrap_err().limit);
    }

    #[test]
    fn rejections_and_containment() {
        assert!(prefix("0.0.0.0/32").is_rejection());
        assert!(prefix("::/128").is_rejection());
        assert!(!prefix("0.0.0.0/0").is_rejection());
        assert!(prefix("10.0.0.0/8").contains("10.1.2.3".parse().unwrap()));
        assert!(!prefix("10.0.0.0/8").contains("11.0.0.1".parse().unwrap()));
        assert!(prefix("0.0.0.0/0").contains("1.2.3.4".parse().unwrap()));
        assert!(!prefix("0.0.0.0/0").contains("::1".parse().unwrap()));
        assert_eq!(prefix("2001:db8::7/64").masked(), prefix("2001:db8::/64"));
    }
}

// ---- Packets ---------------------------------------------------------------
//
// IP packets in CONNECT-IP datagrams, as Xray-core v26.10.31's
// `connectip/conn.go` and `connectip/icmp.go` treat them.

const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const PROTO_ICMP: u8 = 1;
const PROTO_ICMPV6: u8 = 58;
/// The smallest link MTU of each family; a tunnel below it is unusable.
const IPV4_MIN_MTU: usize = 68;
const IPV6_MIN_MTU: usize = 1280;

/// Why a packet cannot be sent: Xray drops it and logs at debug.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Unsendable(String);

/// Readies an outgoing packet for the tunnel, as Xray's `composeDatagram`
/// does before adding the context ID: the TTL or hop limit goes down by one
/// and an IPv4 header checksum is recomputed.
fn prepare_outgoing(packet: &mut [u8]) -> Result<(), Unsendable> {
    let Some(&first) = packet.first() else {
        return Err(Unsendable("connect-ip: empty packet".into()));
    };
    match first >> 4 {
        4 => {
            if packet.len() < IPV4_HEADER {
                return Err(Unsendable("connect-ip: IPv4 packet too short".into()));
            }
            let header = usize::from(first & 0x0f) << 2;
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if header < IPV4_HEADER || header > total || total > packet.len() {
                return Err(Unsendable(format!(
                    "connect-ip: malformed IPv4 header: header length {header}, total length {total}, packet length {}",
                    packet.len()
                )));
            }
            let ttl = packet[8];
            if ttl <= 1 {
                return Err(Unsendable(format!(
                    "connect-ip: datagram TTL too small: {ttl}"
                )));
            }
            packet[8] -= 1;
            let checksum = ipv4_header_checksum(&packet[..header]);
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        }
        6 => {
            if packet.len() < IPV6_HEADER {
                return Err(Unsendable("connect-ip: IPv6 packet too short".into()));
            }
            let hop_limit = packet[7];
            if hop_limit <= 1 {
                return Err(Unsendable(format!(
                    "connect-ip: datagram Hop Limit too small: {hop_limit}"
                )));
            }
            packet[7] -= 1;
        }
        version => {
            return Err(Unsendable(format!(
                "connect-ip: unknown IP versions: {version}"
            )))
        }
    }
    Ok(())
}

/// Xray's `calculateIPv4Checksum`: the header's 16-bit words but the
/// checksum's own, folded and complemented.
fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for (index, word) in header.chunks(2).enumerate() {
        if index == 5 {
            continue;
        }
        let high = u32::from(word[0]);
        let low = u32::from(word.get(1).copied().unwrap_or(0));
        sum += high << 8 | low;
    }
    while sum >> 16 > 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Where an incoming packet may go: the prefixes the proxy assigned, or a
/// route this endpoint advertised, which a client never does.
#[derive(Debug, Clone, Default)]
struct Destinations {
    assigned: Vec<IpPrefix>,
    local_routes: Vec<IpRoute>,
    /// The addresses the peer may send from, once this endpoint assigned
    /// any; a client never does.
    peer: Option<Vec<IpPrefix>>,
}

/// Xray's `handleIncomingProxiedPacket`: whether a packet from the proxy may
/// be delivered.
fn check_incoming(packet: &[u8], allowed: &Destinations) -> Result<(), Unsendable> {
    let Some(&first) = packet.first() else {
        return Err(Unsendable("connect-ip: empty packet".into()));
    };
    let version = first >> 4;
    let (src, dst, protocol) = match version {
        4 => {
            if packet.len() < IPV4_HEADER {
                return Err(Unsendable(
                    "connect-ip: malformed datagram: too short".into(),
                ));
            }
            let src: [u8; 4] = packet[12..16].try_into().expect("length checked");
            let dst: [u8; 4] = packet[16..20].try_into().expect("length checked");
            (
                IpAddr::V4(Ipv4Addr::from(src)),
                IpAddr::V4(Ipv4Addr::from(dst)),
                packet[9],
            )
        }
        6 => {
            if packet.len() < IPV6_HEADER {
                return Err(Unsendable(
                    "connect-ip: malformed datagram: too short".into(),
                ));
            }
            let src: [u8; 16] = packet[8..24].try_into().expect("length checked");
            let dst: [u8; 16] = packet[24..40].try_into().expect("length checked");
            (
                IpAddr::V6(Ipv6Addr::from(src)),
                IpAddr::V6(Ipv6Addr::from(dst)),
                packet[6],
            )
        }
        version => {
            return Err(Unsendable(format!(
                "connect-ip: unknown IP version: {version}"
            )))
        }
    };
    if let Some(peer) = &allowed.peer {
        if !peer.iter().any(|prefix| prefix.contains(src)) {
            return Err(Unsendable(format!(
                "connect-ip: datagram source address not allowed: {src}"
            )));
        }
    }
    let icmp = version == 4 && protocol == PROTO_ICMP || version == 6 && protocol == PROTO_ICMPV6;
    let allowed_dst = allowed.assigned.iter().any(|prefix| prefix.contains(dst))
        || allowed.local_routes.iter().any(|route| {
            route.start.is_ipv4() == dst.is_ipv4()
                && route.start <= dst
                && dst <= route.end
                && (icmp || route.protocol == 0 || route.protocol == protocol)
        });
    if !allowed_dst {
        return Err(Unsendable(format!(
            "connect-ip: datagram destination address / protocol not allowed: {dst} (protocol: {protocol})"
        )));
    }
    Ok(())
}

/// The tunnel cannot carry the smallest packet a link of the family must.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MtuTooSmall(usize);

/// Xray's `composeICMPTooLargePacket`: an ICMP Fragmentation Needed or
/// ICMPv6 Packet Too Big, from the packet's destination back to its source,
/// announcing `mtu`.
fn icmp_too_large(packet: &[u8], mtu: usize) -> Result<Vec<u8>, IcmpError> {
    let Some(&first) = packet.first() else {
        return Err(IcmpError::Malformed("connect-ip: empty packet".into()));
    };
    match first >> 4 {
        4 => {
            if packet.len() < IPV4_HEADER {
                return Err(IcmpError::Malformed(
                    "connect-ip: IPv4 packet too short".into(),
                ));
            }
            if mtu < IPV4_MIN_MTU {
                return Err(IcmpError::MtuTooSmall(MtuTooSmall(mtu)));
            }
            let quoted = &packet[..packet
                .len()
                .min(IPV4_HEADER.max(usize::from(first & 0x0f) << 2) + 8)];
            // Type 3 (destination unreachable), code 4, then the MTU as Go's
            // icmp.PacketTooBig writes it: a 32-bit big-endian word.
            let mut icmp = vec![3, 4, 0, 0];
            icmp.extend_from_slice(&(mtu as u32).to_be_bytes());
            icmp.extend_from_slice(quoted);
            let checksum = internet_checksum(&[&icmp]);
            icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
            let mut header = [0u8; IPV4_HEADER];
            header[0] = 0x45;
            header[2..4].copy_from_slice(&((IPV4_HEADER + icmp.len()) as u16).to_be_bytes());
            header[8] = 64;
            header[9] = PROTO_ICMP;
            header[12..16].copy_from_slice(&packet[16..20]);
            header[16..20].copy_from_slice(&packet[12..16]);
            let checksum = ipv4_header_checksum(&header);
            header[10..12].copy_from_slice(&checksum.to_be_bytes());
            let mut out = header.to_vec();
            out.extend_from_slice(&icmp);
            Ok(out)
        }
        6 => {
            if packet.len() < IPV6_HEADER {
                return Err(IcmpError::Malformed(
                    "connect-ip: IPv6 packet too short".into(),
                ));
            }
            if mtu < IPV6_MIN_MTU {
                return Err(IcmpError::MtuTooSmall(MtuTooSmall(mtu)));
            }
            let quoted = &packet[..packet.len().min(1232)];
            let mut icmp = vec![2, 0, 0, 0];
            icmp.extend_from_slice(&(mtu as u32).to_be_bytes());
            icmp.extend_from_slice(quoted);
            // The pseudo header: the new source (the packet's destination),
            // the new destination, the upper-layer length and next header.
            let mut pseudo = Vec::with_capacity(40);
            pseudo.extend_from_slice(&packet[24..40]);
            pseudo.extend_from_slice(&packet[8..24]);
            pseudo.extend_from_slice(&(icmp.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, PROTO_ICMPV6]);
            let checksum = internet_checksum(&[&pseudo, &icmp]);
            icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
            let mut header = [0u8; IPV6_HEADER];
            header[0] = 6 << 4;
            header[4..6].copy_from_slice(&(icmp.len() as u16).to_be_bytes());
            header[6] = PROTO_ICMPV6;
            header[7] = 64;
            header[8..24].copy_from_slice(&packet[24..40]);
            header[24..40].copy_from_slice(&packet[8..24]);
            let mut out = header.to_vec();
            out.extend_from_slice(&icmp);
            Ok(out)
        }
        version => Err(IcmpError::Malformed(format!(
            "connect-ip: unknown IP version: {version}"
        ))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IcmpError {
    MtuTooSmall(MtuTooSmall),
    Malformed(String),
}

/// The Internet checksum over the concatenated parts, each part's length
/// but the last's even.
fn internet_checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    for part in parts {
        let mut words = part.chunks_exact(2);
        for word in &mut words {
            sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
        }
        if let [last] = words.remainder() {
            sum += u32::from(*last) << 8;
        }
    }
    while sum >> 16 > 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod packet_tests {
    use super::*;

    fn ipv4_udp(src: [u8; 4], dst: [u8; 4], ttl: u8, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 20 + payload.len()];
        b[0] = 0x45;
        b[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        b[8] = ttl;
        b[9] = 17;
        b[12..16].copy_from_slice(&src);
        b[16..20].copy_from_slice(&dst);
        b[20..].copy_from_slice(payload);
        let checksum = ipv4_header_checksum(&b[..20]);
        b[10..12].copy_from_slice(&checksum.to_be_bytes());
        b
    }

    #[test]
    fn outgoing_packets_lose_one_ttl_and_keep_a_valid_checksum() {
        let mut packet = ipv4_udp([10, 0, 0, 2], [192, 0, 2, 1], 64, b"ping");
        prepare_outgoing(&mut packet).unwrap();
        assert_eq!(packet[8], 63);
        // A valid header sums to 0xffff with its checksum included.
        let mut sum = 0u32;
        for word in packet[..20].chunks(2) {
            sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
        }
        while sum >> 16 > 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        assert_eq!(sum, 0xffff);
        let mut expiring = ipv4_udp([10, 0, 0, 2], [192, 0, 2, 1], 1, b"");
        assert!(prepare_outgoing(&mut expiring).is_err());
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        v6[7] = 2;
        prepare_outgoing(&mut v6).unwrap();
        assert_eq!(v6[7], 1);
        assert!(prepare_outgoing(&mut v6).is_err());
        assert!(prepare_outgoing(&mut []).is_err());
        let mut truncated = ipv4_udp([10, 0, 0, 2], [192, 0, 2, 1], 64, b"ping");
        truncated[3] = 200;
        assert!(prepare_outgoing(&mut truncated).is_err());
    }

    #[test]
    fn incoming_packets_must_go_to_an_assigned_address() {
        let allowed = Destinations {
            assigned: vec![IpPrefix::new("10.0.0.2".parse().unwrap(), 32)],
            ..Default::default()
        };
        assert!(check_incoming(&ipv4_udp([1, 1, 1, 1], [10, 0, 0, 2], 64, b""), &allowed).is_ok());
        assert!(check_incoming(&ipv4_udp([1, 1, 1, 1], [10, 0, 0, 3], 64, b""), &allowed).is_err());
        assert!(check_incoming(&[0x45, 0, 0], &allowed).is_err());
        assert!(check_incoming(&[0x50; 40], &allowed).is_err());
    }

    #[test]
    fn local_routes_admit_icmp_and_their_protocol() {
        let allowed = Destinations {
            local_routes: vec![IpRoute {
                start: "192.0.2.0".parse().unwrap(),
                end: "192.0.2.255".parse().unwrap(),
                protocol: 6,
            }],
            ..Default::default()
        };
        let mut udp = ipv4_udp([1, 1, 1, 1], [192, 0, 2, 9], 64, b"");
        assert!(check_incoming(&udp, &allowed).is_err());
        udp[9] = 6;
        assert!(check_incoming(&udp, &allowed).is_ok());
        udp[9] = PROTO_ICMP;
        assert!(check_incoming(&udp, &allowed).is_ok());
    }

    #[test]
    fn icmp_too_large_quotes_the_packet_and_swaps_the_addresses() {
        let packet = ipv4_udp([10, 0, 0, 2], [192, 0, 2, 1], 64, &[9; 100]);
        let icmp = icmp_too_large(&packet, 1200).unwrap();
        assert_eq!(icmp.len(), 20 + 8 + 28);
        assert_eq!(&icmp[12..16], &[192, 0, 2, 1]);
        assert_eq!(&icmp[16..20], &[10, 0, 0, 2]);
        assert_eq!(&icmp[20..22], &[3, 4]);
        assert_eq!(&icmp[24..28], &1200u32.to_be_bytes());
        assert_eq!(internet_checksum(&[&icmp[20..]]), 0);
        assert_eq!(
            icmp_too_large(&packet, 67),
            Err(IcmpError::MtuTooSmall(MtuTooSmall(67)))
        );
        let mut v6 = vec![0u8; 1300];
        v6[0] = 0x60;
        v6[8] = 0xfd;
        v6[24] = 0x20;
        let icmp = icmp_too_large(&v6, 1280).unwrap();
        assert_eq!(icmp.len(), 40 + 8 + 1232);
        assert_eq!(icmp[8], 0x20);
        assert_eq!(icmp[24], 0xfd);
        assert!(matches!(
            icmp_too_large(&v6, 1279),
            Err(IcmpError::MtuTooSmall(_))
        ));
    }
}

// ---- WARP -----------------------------------------------------------------
//
// Cloudflare WARP's MASQUE flavour, as Xray-core v26.10.31's `warp.go`
// sets it up: the device authenticates with a certificate made for its
// key at each dial, and the endpoint is known by its key.

/// What `masqueSettings.warp` gives a dial.
#[derive(Clone)]
pub struct MasqueWarp {
    /// The device key's P-256 private scalar.
    pub private_key: Zeroizing<Vec<u8>>,
    /// The endpoint's SubjectPublicKeyInfo.
    pub public_key: Vec<u8>,
    /// The tunnel's addresses, which the proxy assigns no others.
    pub addresses: Vec<IpPrefix>,
}

impl std::fmt::Debug for MasqueWarp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasqueWarp")
            .field("addresses", &self.addresses)
            .finish_non_exhaustive()
    }
}

impl MasqueWarp {
    /// Xray's `useWarp` for one dial: a fresh certificate for the device
    /// key, and the endpoint's key to check.
    pub fn tls(&self) -> Result<WarpTls, TransportError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs() as i64);
        let (certificate, key) = warp_certificate(&self.private_key, now)?;
        Ok(WarpTls::new(
            Arc::new(rustls::sign::CertifiedKey::new(vec![certificate], key)),
            self.public_key.clone(),
        ))
    }
}

fn key_error(error: impl std::fmt::Display) -> TransportError {
    TransportError::TlsConfig(format!("invalid WARP private key: {error}"))
}

/// Xray's `warpCertificate`: a self-signed certificate for the key, as
/// Go's `x509.CreateCertificate` writes it for a template with only a
/// random 128-bit serial and a validity from an hour before `now` to a day
/// after: version 3, empty names, no extensions, ECDSA with SHA-256.
fn warp_certificate(
    scalar: &[u8],
    now: i64,
) -> Result<
    (
        rustls::pki_types::CertificateDer<'static>,
        Arc<dyn rustls::sign::SigningKey>,
    ),
    TransportError,
> {
    // SEC 1 without the public key, which the provider derives.
    let mut sec1 = der(0x02, &[1]);
    sec1.extend(der(0x04, scalar));
    sec1.extend(der(0xa0, &der(0x06, OID_P256)));
    let sec1 = Zeroizing::new(der(0x30, &sec1));
    let key = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(
        &rustls::pki_types::PrivateKeyDer::Sec1(
            rustls::pki_types::PrivateSec1KeyDer::from(sec1.to_vec()),
        ),
    )
    .map_err(key_error)?;
    let spki = key
        .public_key()
        .ok_or_else(|| key_error("no public key"))?
        .to_vec();
    let mut serial = [0u8; 16];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut serial)
        .map_err(|_| key_error("no randomness for a serial"))?;
    let tbs = tbs_certificate(&serial, now, &spki);
    let signature = key
        .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
        .ok_or_else(|| key_error("not a P-256 key"))?
        .sign(&tbs)
        .map_err(key_error)?;
    let mut certificate = tbs;
    certificate.extend(ecdsa_with_sha256());
    certificate.extend(bit_string(&signature));
    Ok((
        rustls::pki_types::CertificateDer::from(der(0x30, &certificate)),
        key,
    ))
}

const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

fn tbs_certificate(serial: &[u8; 16], now: i64, spki: &[u8]) -> Vec<u8> {
    let mut tbs = der(0xa0, &der(0x02, &[2]));
    tbs.extend(der(0x02, &positive_integer(serial)));
    tbs.extend(ecdsa_with_sha256());
    tbs.extend(der(0x30, &[]));
    let mut validity = utc_time(now - 3600);
    validity.extend(utc_time(now + 24 * 3600));
    tbs.extend(der(0x30, &validity));
    tbs.extend(der(0x30, &[]));
    tbs.extend_from_slice(spki);
    der(0x30, &tbs)
}

fn ecdsa_with_sha256() -> Vec<u8> {
    der(0x30, &der(0x06, OID_ECDSA_SHA256))
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = vec![0];
    content.extend_from_slice(bytes);
    der(0x03, &content)
}

/// A non-negative big-endian number as a DER INTEGER's content.
fn positive_integer(bytes: &[u8]) -> Vec<u8> {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let mut content = bytes[start..].to_vec();
    if content.first().is_none_or(|&b| b & 0x80 != 0) {
        content.insert(0, 0);
    }
    content
}

/// Go's UTCTime: `YYMMDDHHMMSSZ`, for the years 1950 to 2049.
fn utc_time(unix: i64) -> Vec<u8> {
    let days = unix.div_euclid(86_400);
    let seconds = unix.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let text = format!(
        "{:02}{month:02}{day:02}{:02}{:02}{:02}Z",
        year.rem_euclid(100),
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    );
    der(0x17, text.as_bytes())
}

/// The proleptic Gregorian date of a day count since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// One DER element.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut element = vec![tag];
    let len = content.len();
    if len < 0x80 {
        element.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let start = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        element.push(0x80 | (bytes.len() - start) as u8);
        element.extend_from_slice(&bytes[start..]);
    }
    element.extend_from_slice(content);
    element
}

#[cfg(test)]
mod warp_tests {
    use super::*;
    use x509_parser::prelude::{FromDer, X509Certificate};

    #[test]
    fn the_certificate_is_gos_for_the_key() {
        let scalar = [0x11u8; 32];
        // 2026-11-08T12:00:00Z
        let now = 1_794_225_600;
        let (cert, key) = warp_certificate(&scalar, now).unwrap();
        let (rest, parsed) = X509Certificate::from_der(cert.as_ref()).unwrap();
        assert!(rest.is_empty());
        assert_eq!(parsed.version().0, 2);
        assert!(parsed.subject().as_raw().len() == 2 && parsed.issuer().as_raw().len() == 2);
        assert!(parsed.extensions().is_empty());
        assert_eq!(parsed.validity().not_before.timestamp(), now - 3600);
        assert_eq!(parsed.validity().not_after.timestamp(), now + 86_400);
        assert_eq!(
            parsed.signature_algorithm.algorithm.to_id_string(),
            "1.2.840.10045.4.3.2"
        );
        assert_eq!(parsed.public_key().raw, key.public_key().unwrap().as_ref());
        // Signed by the key itself, over the to-be-signed part.
        let verifier = rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .mapping
            .iter()
            .find(|(scheme, _)| *scheme == rustls::SignatureScheme::ECDSA_NISTP256_SHA256)
            .unwrap()
            .1[0];
        let point = &parsed.public_key().subject_public_key.data;
        let message = parsed.tbs_certificate.as_ref();
        assert!(verifier
            .verify_signature(point, message, &parsed.signature_value.data)
            .is_ok());
        // Each dial draws another serial.
        let (again, _) = warp_certificate(&scalar, now).unwrap();
        assert_ne!(cert, again);
    }

    #[test]
    fn utc_times_and_serials_are_minimal_der() {
        assert_eq!(utc_time(0), der(0x17, b"700101000000Z"));
        assert_eq!(utc_time(951_782_400), der(0x17, b"000229000000Z"));
        assert_eq!(positive_integer(&[0, 0, 0x7f]), [0x7f]);
        assert_eq!(positive_integer(&[0x80]), [0, 0x80]);
        assert_eq!(positive_integer(&[0, 0]), [0]);
        assert_eq!(der(0x04, &[0; 200])[..3], [0x04, 0x81, 200]);
    }
}

// ---- Tunnel ---------------------------------------------------------------
//
// One CONNECT-IP tunnel after its request was accepted, as Xray-core
// v26.10.31's `connectip.Conn` and `masque.Conn` run it on a client: the
// capsule stream, address assignment and the packets in datagrams.

/// Xray's `maxQueuedCapsules`: control capsules waiting to be written, and
/// address updates waiting to be read.
const MAX_QUEUED_CAPSULES: usize = 128;
/// The bytes those control capsules may hold. Xray bounds only their number,
/// and the answer to an ADDRESS_REQUEST is as large as the request: a proxy
/// that grants the request stream no credit and keeps asking would have the
/// client hold a full queue of answers of about 200 KiB each.
const MAX_QUEUED_CAPSULE_BYTES: usize = 256 * 1024;
/// Xray's `maxQueuedDatagrams`: DATAGRAM capsules read and not yet taken.
const MAX_QUEUED_DATAGRAMS: usize = 128;
/// Xray's `maxStreamBuffer`: DATAGRAM capsule bytes an HTTP/2 tunnel holds
/// for the request body; a packet waits while that much is queued.
const MAX_STREAM_BUFFER: usize = 32 << 10;
/// Xray's client reads into a `buf.Size` buffer and skips longer packets.
pub const MAX_TUNNEL_PACKET: usize = 8192;
/// HTTP/3 error codes the tunnel closes with.
const H3_NO_ERROR: u32 = 0x100;
const H3_EXCESSIVE_LOAD: u32 = 0x107;
const H3_MESSAGE_ERROR: u32 = 0x10e;

/// A tunnel failure. Messages carry no header value or credential.
#[derive(Debug, Clone, thiserror::Error)]
pub enum MasqueError {
    #[error("MASQUE dial failed: {0}")]
    Dial(String),
    #[error("MASQUE socket protection failed: {0}")]
    SocketProtection(String),
    #[error("connect-ip: server didn't enable Extended CONNECT")]
    NoExtendedConnect,
    #[error("connect-ip: server didn't enable datagrams")]
    NoDatagrams,
    #[error("connect-ip: server responded with {0}")]
    Status(u16),
    #[error("CONNECT-IP request failed: {0}")]
    Request(String),
    #[error("the tunnel can only carry {0}-byte packets, less than {MIN_PACKET_SIZE}")]
    PacketSize(usize),
    #[error("no address assigned: {0}")]
    NoAddress(String),
    #[error("MASQUE tunnel establishment timed out")]
    Timeout,
    #[error("MASQUE: closing the tunnel as it cannot carry {MIN_PACKET_SIZE}-byte packets")]
    MtuTooSmall,
    #[error("MASQUE tunnel closed: {0}")]
    Closed(String),
}

/// What became of a packet handed to [`MasqueTunnel::write_packet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteOutcome {
    Sent,
    /// Dropped as Xray drops it: malformed, or its TTL ran out.
    Dropped,
    /// Too big for the path: the ICMP Packet Too Big for the sender.
    TooBig(Vec<u8>),
}

/// The request stream's sending half.
enum RequestSend {
    H3(Box<h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>>),
    H2(h2::SendStream<Bytes>),
}

impl RequestSend {
    async fn send(&mut self, data: Bytes) -> Result<(), String> {
        match self {
            Self::H3(stream) => stream.send_data(data).await.map_err(|e| e.to_string()),
            Self::H2(stream) => send_h2(stream, data).await,
        }
    }

    async fn finish(&mut self) {
        match self {
            Self::H3(stream) => {
                let _ = stream.finish().await;
            }
            Self::H2(stream) => {
                let _ = stream.send_data(Bytes::new(), true);
            }
        }
    }
}

/// Hands `data` to HTTP/2 within the server's flow-control windows, so a
/// spent window holds the writer back, as Xray's `awaitSendWindow` does.
async fn send_h2(stream: &mut h2::SendStream<Bytes>, mut data: Bytes) -> Result<(), String> {
    while !data.is_empty() {
        stream.reserve_capacity(data.len());
        let capacity = match poll_fn(|cx| stream.poll_capacity(cx)).await {
            Some(Ok(capacity)) => capacity,
            Some(Err(error)) => return Err(error.to_string()),
            None => return Err("the request stream is closed".to_owned()),
        };
        if capacity == 0 {
            continue;
        }
        let chunk = data.split_to(capacity.min(data.len()));
        stream
            .send_data(chunk, false)
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// The request stream's receiving half.
enum RequestRecv {
    H3(h3::client::RequestStream<h3_quinn::RecvStream, Bytes>),
    H2(h2::RecvStream),
}

impl RequestRecv {
    async fn recv(&mut self) -> Result<Option<Bytes>, String> {
        match self {
            Self::H3(stream) => match stream.recv_data().await {
                Ok(Some(mut data)) => Ok(Some(data.copy_to_bytes(data.remaining()))),
                Ok(None) => Ok(None),
                Err(error) => Err(error.to_string()),
            },
            // The window opens as the reader takes the data, as Xray's
            // response body does.
            Self::H2(stream) => match stream.data().await {
                Some(Ok(data)) => {
                    let _ = stream.flow_control().release_capacity(data.len());
                    Ok(Some(data))
                }
                Some(Err(error)) => Err(error.to_string()),
                None => Ok(None),
            },
        }
    }
}

/// How the tunnel's packets travel, as [`start`] is told.
enum Datagrams {
    /// QUIC DATAGRAM frames after the request stream's quarter ID.
    Quic {
        connection: quinn::Connection,
        quarter_stream_id: u64,
    },
    /// DATAGRAM capsules on the request stream, as over HTTP/2. `bare`
    /// leaves the context ID out, as Cloudflare's HTTP/2 tunnel does.
    Capsules { bare: bool },
}

/// How packets travel once the tunnel runs.
enum DatagramPath {
    Quic {
        connection: quinn::Connection,
        quarter_stream_id: u64,
    },
    Capsules {
        outgoing: mpsc::UnboundedSender<Bytes>,
        /// Room left of [`MAX_STREAM_BUFFER`] for outgoing capsules.
        room: Arc<Semaphore>,
        incoming: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
        bare: bool,
    },
}

/// What keeps the HTTP connection up, closed with the tunnel.
enum HttpConnection {
    Quic {
        endpoint: quinn::Endpoint,
        connection: quinn::Connection,
        /// h3 closes the connection once its last request handle is gone.
        _send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        tasks: Vec<JoinHandle<()>>,
    },
    /// One HTTP/2 connection for the tunnel alone; its tasks drive it, and
    /// stopping them closes it.
    Http2 {
        _send_request: h2::client::SendRequest<Bytes>,
        tasks: Vec<JoinHandle<()>>,
    },
}

impl HttpConnection {
    fn close(&self, code: u32) {
        match self {
            Self::Quic {
                endpoint,
                connection,
                tasks,
                ..
            } => {
                connection.close(quinn::VarInt::from_u32(code), b"");
                for task in tasks {
                    task.abort();
                }
                let _ = endpoint;
            }
            Self::Http2 { tasks, .. } => {
                for task in tasks {
                    task.abort();
                }
            }
        }
    }
}

struct Shared {
    local: OnceLock<Vec<IpAddr>>,
    destinations: Mutex<Destinations>,
    path: DatagramPath,
    control: mpsc::Sender<Bytes>,
    control_bytes: Arc<AtomicUsize>,
    http: HttpConnection,
    closed: watch::Sender<Option<String>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl Shared {
    /// Closes the tunnel once, keeping the first reason.
    fn close(&self, reason: impl Into<String>, code: u32) {
        let reason = reason.into();
        let first = self.closed.send_if_modified(|closed| {
            if closed.is_none() {
                *closed = Some(reason);
                true
            } else {
                false
            }
        });
        if first {
            if let DatagramPath::Capsules { room, .. } = &self.path {
                room.close();
            }
            self.http.close(code);
            for task in self
                .tasks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain(..)
            {
                task.abort();
            }
        }
    }

    fn closed_error(&self) -> MasqueError {
        MasqueError::Closed(
            self.closed
                .borrow()
                .clone()
                .unwrap_or_else(|| "closed".to_owned()),
        )
    }

    /// Queues a control capsule; a full queue closes the tunnel, as Xray's
    /// `queueWrite` does.
    fn queue(&self, capsule: Bytes) -> Result<(), MasqueError> {
        match queue_control(&self.control, &self.control_bytes, capsule) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.close("connect-ip: capsule queue full", H3_EXCESSIVE_LOAD);
                Err(self.closed_error())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(self.closed_error()),
        }
    }
}

/// Puts `capsule` in the control queue unless it holds [`MAX_QUEUED_CAPSULES`]
/// capsules or [`MAX_QUEUED_CAPSULE_BYTES`] already; the writer takes the
/// bytes off `queued` as it takes each capsule.
fn queue_control(
    control: &mpsc::Sender<Bytes>,
    queued: &AtomicUsize,
    capsule: Bytes,
) -> Result<(), mpsc::error::TrySendError<Bytes>> {
    let len = capsule.len();
    if queued.load(Ordering::Relaxed) > MAX_QUEUED_CAPSULE_BYTES {
        return Err(mpsc::error::TrySendError::Full(capsule));
    }
    queued.fetch_add(len, Ordering::Relaxed);
    control.try_send(capsule).inspect_err(|_| {
        queued.fetch_sub(len, Ordering::Relaxed);
    })
}

/// A CONNECT-IP tunnel: IP packets in and out, from the local addresses the
/// proxy assigned. Dropping it closes the tunnel.
pub struct MasqueTunnel {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for MasqueTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasqueTunnel")
            .field("local", &self.shared.local.get())
            .field("closed", &self.shared.closed.borrow().is_some())
            .finish()
    }
}

impl Drop for MasqueTunnel {
    fn drop(&mut self) {
        self.shared.close("tunnel dropped", H3_NO_ERROR);
    }
}

/// How the tunnel gets its addresses.
enum Addressing {
    /// Ask for one address of each family, as Xray's client does.
    Request,
    /// WARP's addresses, which the proxy assigns without being asked:
    /// Xray's `SetAssignedAddresses`.
    Fixed(Vec<IpPrefix>),
}

/// The writer's share of the DATAGRAM capsules, over HTTP/2.
struct OutgoingCapsules {
    capsules: mpsc::UnboundedReceiver<Bytes>,
    room: Arc<Semaphore>,
}

/// Runs the tunnel on an accepted request and waits for its addresses.
async fn start(
    send: RequestSend,
    recv: RequestRecv,
    datagrams: Datagrams,
    http: HttpConnection,
    addressing: Addressing,
) -> Result<MasqueTunnel, MasqueError> {
    let (control, control_rx) = mpsc::channel(MAX_QUEUED_CAPSULES);
    let control_bytes = Arc::new(AtomicUsize::new(0));
    let (assignments, mut assignments_rx) = mpsc::channel(MAX_QUEUED_CAPSULES);
    let (path, outgoing, incoming) = match datagrams {
        Datagrams::Quic {
            connection,
            quarter_stream_id,
        } => (
            DatagramPath::Quic {
                connection,
                quarter_stream_id,
            },
            None,
            None,
        ),
        Datagrams::Capsules { bare } => {
            let (outgoing, capsules) = mpsc::unbounded_channel();
            let (incoming_tx, incoming) = mpsc::channel(MAX_QUEUED_DATAGRAMS);
            let room = Arc::new(Semaphore::new(MAX_STREAM_BUFFER));
            (
                DatagramPath::Capsules {
                    outgoing,
                    room: Arc::clone(&room),
                    incoming: tokio::sync::Mutex::new(incoming),
                    bare,
                },
                Some(OutgoingCapsules { capsules, room }),
                Some(incoming_tx),
            )
        }
    };
    let shared = Arc::new(Shared {
        local: OnceLock::new(),
        destinations: Mutex::new(Destinations::default()),
        path,
        control,
        control_bytes,
        http,
        closed: watch::channel(None).0,
        tasks: Mutex::new(Vec::new()),
    });
    let tunnel = MasqueTunnel {
        shared: Arc::clone(&shared),
    };
    {
        let writer = tokio::spawn(write_capsules(
            send,
            control_rx,
            Arc::clone(&shared.control_bytes),
            outgoing,
            Arc::downgrade(&shared),
        ));
        let reader = tokio::spawn(read_capsules(
            recv,
            assignments,
            incoming,
            Arc::downgrade(&shared),
        ));
        shared
            .tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend([writer, reader]);
    }
    let local = match addressing {
        Addressing::Request => {
            shared.queue(address_request(&[
                AssignedAddress {
                    request_id: 1,
                    prefix: IpPrefix::rejection(true),
                },
                AssignedAddress {
                    request_id: 2,
                    prefix: IpPrefix::rejection(false),
                },
            ]))?;
            let mut closed = shared.closed.subscribe();
            loop {
                let assigned = tokio::select! {
                    assigned = assignments_rx.recv() => assigned,
                    _ = closed.wait_for(Option::is_some) => None,
                };
                let Some(assigned) = assigned else {
                    return Err(MasqueError::NoAddress(match shared.closed_error() {
                        MasqueError::Closed(reason) => reason,
                        other => other.to_string(),
                    }));
                };
                let local = local_addrs(&assigned);
                if !local.is_empty() {
                    break local;
                }
            }
        }
        // The addresses as written, not their prefixes' first hosts.
        Addressing::Fixed(prefixes) => {
            shared
                .destinations
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .assigned = prefixes.clone();
            prefixes.iter().map(|prefix| prefix.addr).collect()
        }
    };
    let _ = shared.local.set(local.clone());
    let watcher = tokio::spawn(serve_assignments(
        assignments_rx,
        local,
        Arc::downgrade(&shared),
    ));
    shared
        .tasks
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(watcher);
    if shared.closed.borrow().is_some() {
        return Err(shared.closed_error());
    }
    Ok(tunnel)
}

/// Xray's `localAddrs`: the first usable address of each family; a whole
/// prefix contributes its first host address.
fn local_addrs(assigned: &[AssignedAddress]) -> Vec<IpAddr> {
    let mut local = Vec::new();
    let (mut has4, mut has6) = (false, false);
    for entry in assigned {
        if entry.prefix.is_rejection() {
            continue;
        }
        let mut addr = entry.prefix.addr;
        if entry.prefix.len != entry.prefix.bits() {
            addr = next_addr(entry.prefix.masked().addr);
        }
        if addr.is_ipv4() && !has4 {
            has4 = true;
            local.push(addr);
        } else if addr.is_ipv6() && !has6 {
            has6 = true;
            local.push(addr);
        }
    }
    local
}

/// Go's `netip.Addr.Next`; the last address stays itself, which a masked
/// prefix shorter than the address never is.
fn next_addr(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => IpAddr::V4(u32::from(v4).saturating_add(1).into()),
        IpAddr::V6(v6) => IpAddr::V6(u128::from(v6).saturating_add(1).into()),
    }
}

/// The permits an outgoing capsule takes of [`MAX_STREAM_BUFFER`].
fn room_for(len: usize) -> u32 {
    len.min(MAX_STREAM_BUFFER) as u32
}

/// Writes control capsules and, over HTTP/2, DATAGRAM capsules, each whole,
/// as Xray's `writeMu` keeps them.
async fn write_capsules(
    mut send: RequestSend,
    mut control: mpsc::Receiver<Bytes>,
    control_bytes: Arc<AtomicUsize>,
    mut datagrams: Option<OutgoingCapsules>,
    shared: std::sync::Weak<Shared>,
) {
    loop {
        let (capsule, counted) = match &mut datagrams {
            Some(datagrams) => tokio::select! { biased;
                capsule = control.recv() => (capsule, false),
                capsule = datagrams.capsules.recv() => (capsule, true),
            },
            None => (control.recv().await, false),
        };
        let Some(capsule) = capsule else {
            break;
        };
        let len = capsule.len();
        if !counted {
            control_bytes.fetch_sub(len, Ordering::Relaxed);
        }
        if let Err(error) = send.send(capsule).await {
            if let Some(shared) = shared.upgrade() {
                shared.close(
                    format!("writing capsules failed: {error}"),
                    H3_EXCESSIVE_LOAD,
                );
            }
            return;
        }
        if counted {
            if let Some(datagrams) = &datagrams {
                datagrams.room.add_permits(room_for(len) as usize);
            }
        }
    }
    send.finish().await;
}

async fn read_capsules(
    mut recv: RequestRecv,
    assignments: mpsc::Sender<Vec<AssignedAddress>>,
    datagrams: Option<mpsc::Sender<Bytes>>,
    shared: std::sync::Weak<Shared>,
) {
    let mut parser = CapsuleParser::default();
    let failure = loop {
        let data = match recv.recv().await {
            Ok(Some(data)) => data,
            Ok(None) if parser.is_mid_capsule() => {
                break Some(("reading capsules failed: unexpected EOF".to_owned(), false));
            }
            Ok(None) => break None,
            Err(error) => break Some((format!("reading capsules failed: {error}"), false)),
        };
        parser.push(data);
        let mut failed = None;
        loop {
            match parser.next() {
                // Over HTTP/2 a packet waits for the reader, holding the
                // stream back, as Xray's `queueDatagram` does. Over HTTP/3
                // packets ride QUIC DATAGRAM frames only; Xray drops those
                // sent in capsules.
                Ok(Some(Parsed::Capsule(Capsule::Datagram(value)))) => {
                    if let Some(datagrams) = &datagrams {
                        if datagrams.send(value).await.is_err() {
                            return;
                        }
                    }
                }
                Ok(Some(Parsed::Capsule(capsule))) => {
                    let Some(shared) = shared.upgrade() else {
                        return;
                    };
                    if let Err(error) = handle_capsule(&shared, capsule, &assignments) {
                        failed = Some(error);
                        break;
                    }
                }
                Ok(Some(Parsed::OversizedDatagram(_))) => {}
                Ok(None) => break,
                Err(error) => {
                    failed = Some((format!("reading capsules failed: {error}"), error.limit));
                    break;
                }
            }
        }
        if failed.is_some() {
            break failed;
        }
    };
    if let Some(shared) = shared.upgrade() {
        match failure {
            Some((reason, limit)) => shared.close(
                reason,
                if limit {
                    H3_EXCESSIVE_LOAD
                } else {
                    H3_MESSAGE_ERROR
                },
            ),
            None => shared.close("the proxy closed the tunnel", H3_NO_ERROR),
        }
    }
}

/// One control capsule from the proxy; an error is the reason and whether
/// it was a limit.
fn handle_capsule(
    shared: &Shared,
    capsule: Capsule,
    assignments: &mpsc::Sender<Vec<AssignedAddress>>,
) -> Result<(), (String, bool)> {
    match capsule {
        Capsule::AddressAssign(entries) => {
            shared
                .destinations
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .assigned = entries
                .iter()
                .filter(|entry| !entry.prefix.is_rejection())
                .map(|entry| entry.prefix)
                .collect();
            if assignments.try_send(entries).is_err() {
                return Err((
                    "connect-ip: capsule limit exceeded: address assignment queue full".to_owned(),
                    true,
                ));
            }
        }
        // The client assigns nothing: every request is refused, as Xray's
        // `serveAddressRequests` refuses it.
        Capsule::AddressRequest(entries) => {
            let refusals: Vec<AssignedAddress> = entries
                .iter()
                .map(|entry| AssignedAddress {
                    request_id: entry.request_id,
                    prefix: IpPrefix::rejection(entry.prefix.addr.is_ipv4()),
                })
                .collect();
            shared
                .queue(address_assign(&refusals))
                .map_err(|error| (error.to_string(), true))?;
        }
        // Routes only restrict a proxy's own sending; a client keeps none.
        Capsule::RouteAdvertisement(_) => {}
        // The reader takes DATAGRAM capsules before they get here.
        Capsule::Datagram(_) => {}
    }
    Ok(())
}

/// Xray's `serveAddressAssignments`: the tunnel closes once the proxy
/// withdraws a local address.
async fn serve_assignments(
    mut assignments: mpsc::Receiver<Vec<AssignedAddress>>,
    local: Vec<IpAddr>,
    shared: std::sync::Weak<Shared>,
) {
    while let Some(assigned) = assignments.recv().await {
        for addr in &local {
            if !assigned
                .iter()
                .any(|entry| !entry.prefix.is_rejection() && entry.prefix.contains(*addr))
            {
                if let Some(shared) = shared.upgrade() {
                    shared.close(
                        format!("MASQUE: closing the tunnel as the proxy withdrew {addr}"),
                        H3_NO_ERROR,
                    );
                }
                return;
            }
        }
    }
}

impl MasqueTunnel {
    /// The addresses the tunnel's packets come from: at most one per family.
    pub fn local_addrs(&self) -> &[IpAddr] {
        self.shared.local.get().map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn is_closed(&self) -> bool {
        self.shared.closed.borrow().is_some()
    }

    /// Why the tunnel closed, once it has.
    pub fn close_reason(&self) -> Option<String> {
        self.shared.closed.borrow().clone()
    }

    /// Resolves once the tunnel is closed.
    pub async fn closed(&self) {
        let mut closed = self.shared.closed.subscribe();
        let _ = closed.wait_for(Option::is_some).await;
    }

    pub fn close(&self) {
        self.shared.close("closed locally", H3_NO_ERROR);
    }

    /// The largest packet the tunnel carries now, as Xray's `MaxPacketSize`.
    pub fn max_packet_size(&self) -> usize {
        if self.is_closed() {
            return 0;
        }
        match &self.shared.path {
            DatagramPath::Quic {
                connection,
                quarter_stream_id,
            } => quic_max_packet(connection, *quarter_stream_id),
            DatagramPath::Capsules { .. } => MAX_CAPSULE_PACKET,
        }
    }

    /// The next packet from the proxy for a local address, at most
    /// [`MAX_TUNNEL_PACKET`] bytes; others are dropped as Xray drops them.
    pub async fn read_packet(&self) -> Result<Bytes, MasqueError> {
        let mut closed = self.shared.closed.subscribe();
        loop {
            if closed.borrow().is_some() {
                return Err(self.shared.closed_error());
            }
            let (datagram, bare) = match &self.shared.path {
                DatagramPath::Quic {
                    connection,
                    quarter_stream_id,
                } => {
                    let datagram = tokio::select! {
                        datagram = connection.read_datagram() => datagram,
                        _ = closed.wait_for(Option::is_some) => return Err(self.shared.closed_error()),
                    };
                    let datagram = match datagram {
                        Ok(datagram) => datagram,
                        Err(error) => {
                            self.shared
                                .close(format!("MASQUE tunnel closed: {error}"), H3_NO_ERROR);
                            return Err(self.shared.closed_error());
                        }
                    };
                    match parse_varint(&datagram) {
                        Some((quarter, n)) if quarter == *quarter_stream_id => {
                            (datagram.slice(n..), false)
                        }
                        _ => continue,
                    }
                }
                DatagramPath::Capsules { incoming, bare, .. } => {
                    let mut incoming = incoming.lock().await;
                    let value = tokio::select! {
                        value = incoming.recv() => value,
                        _ = closed.wait_for(Option::is_some) => return Err(self.shared.closed_error()),
                    };
                    match value {
                        Some(value) => (value, *bare),
                        None => return Err(self.shared.closed_error()),
                    }
                }
            };
            let Some(packet) = datagram_packet(datagram, bare) else {
                continue;
            };
            let allowed = check_incoming(
                &packet,
                &self
                    .shared
                    .destinations
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()),
            );
            if allowed.is_err() || packet.len() > MAX_TUNNEL_PACKET {
                continue;
            }
            return Ok(packet);
        }
    }

    /// Sends a packet from the local stack to the proxy, as Xray's
    /// `masque.Conn.Write` does: a failure closes the tunnel, a packet too
    /// big for the path comes back as an ICMP message for the sender.
    pub async fn write_packet(&self, packet: &[u8]) -> Result<WriteOutcome, MasqueError> {
        if self.is_closed() {
            return Err(self.shared.closed_error());
        }
        match &self.shared.path {
            DatagramPath::Quic {
                connection,
                quarter_stream_id,
            } => {
                let prefix = varint_len(*quarter_stream_id) + 1;
                let mut datagram = BytesMut::with_capacity(prefix + packet.len());
                put_varint(&mut datagram, *quarter_stream_id);
                put_varint(&mut datagram, 0);
                datagram.extend_from_slice(packet);
                if prepare_outgoing(&mut datagram[prefix..]).is_err() {
                    return Ok(WriteOutcome::Dropped);
                }
                let datagram = datagram.freeze();
                match connection.send_datagram_wait(datagram.clone()).await {
                    Ok(()) => Ok(WriteOutcome::Sent),
                    Err(quinn::SendDatagramError::TooLarge) => {
                        let mtu = quic_max_packet(connection, *quarter_stream_id);
                        match icmp_too_large(&datagram[prefix..], mtu) {
                            Ok(icmp) => Ok(WriteOutcome::TooBig(icmp)),
                            Err(IcmpError::MtuTooSmall(_)) => {
                                self.shared
                                    .close(MasqueError::MtuTooSmall.to_string(), H3_NO_ERROR);
                                Err(MasqueError::MtuTooSmall)
                            }
                            Err(IcmpError::Malformed(_)) => Ok(WriteOutcome::Dropped),
                        }
                    }
                    Err(error) => {
                        self.shared.close(
                            format!("MASQUE: closing the tunnel as sending failed: {error}"),
                            H3_NO_ERROR,
                        );
                        Err(self.shared.closed_error())
                    }
                }
            }
            DatagramPath::Capsules {
                outgoing,
                room,
                bare,
                ..
            } => {
                let Some(capsule) = datagram_capsule(packet, *bare) else {
                    return Ok(WriteOutcome::Dropped);
                };
                let mut closed = self.shared.closed.subscribe();
                let permit = tokio::select! {
                    permit = room.acquire_many(room_for(capsule.len())) => permit,
                    _ = closed.wait_for(Option::is_some) => return Err(self.shared.closed_error()),
                };
                match permit {
                    Ok(permit) => permit.forget(),
                    Err(_) => return Err(self.shared.closed_error()),
                }
                if outgoing.send(capsule).is_err() {
                    return Err(self.shared.closed_error());
                }
                Ok(WriteOutcome::Sent)
            }
        }
    }
}

/// The packet in a datagram after its quarter stream ID, as Xray's
/// `ReadPacket` takes it: after context ID 0, or the datagram itself when
/// `bare` and it does not start with a zero byte, which reads as context
/// ID 0. `None` for another context or a malformed one.
fn datagram_packet(datagram: Bytes, bare: bool) -> Option<Bytes> {
    if bare && datagram.first().is_some_and(|&first| first != 0) {
        return Some(datagram);
    }
    match parse_varint(&datagram) {
        Some((0, n)) => Some(datagram.slice(n..)),
        _ => None,
    }
}

/// Xray's `composeDatagram` for a capsule stream: the DATAGRAM capsule of
/// `packet` after its TTL step, or `None` for a packet Xray drops.
fn datagram_capsule(packet: &[u8], bare: bool) -> Option<Bytes> {
    let size = usize::from(!bare) + packet.len();
    let mut capsule =
        BytesMut::with_capacity(varint_len(CAPSULE_DATAGRAM) + varint_len(size as u64) + size);
    put_varint(&mut capsule, CAPSULE_DATAGRAM);
    put_varint(&mut capsule, size as u64);
    if !bare {
        put_varint(&mut capsule, 0);
    }
    let start = capsule.len();
    capsule.extend_from_slice(packet);
    prepare_outgoing(&mut capsule[start..]).ok()?;
    Some(capsule.freeze())
}

/// The largest packet a QUIC DATAGRAM frame carries after the quarter stream
/// ID and the context ID.
fn quic_max_packet(connection: &quinn::Connection, quarter_stream_id: u64) -> usize {
    connection
        .max_datagram_size()
        .unwrap_or(0)
        .saturating_sub(varint_len(quarter_stream_id) + 1)
}

#[cfg(test)]
mod session_tests {
    use super::*;

    fn assigned(prefixes: &[&str]) -> Vec<AssignedAddress> {
        prefixes
            .iter()
            .map(|text| {
                let (addr, len) = text.split_once('/').unwrap();
                AssignedAddress {
                    request_id: 0,
                    prefix: IpPrefix::new(addr.parse().unwrap(), len.parse().unwrap()),
                }
            })
            .collect()
    }

    fn addrs(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    #[test]
    fn local_addresses_are_xrays() {
        assert_eq!(
            local_addrs(&assigned(&["192.0.2.2/32", "2001:db8::2/128"])),
            addrs(&["192.0.2.2", "2001:db8::2"])
        );
        assert_eq!(
            local_addrs(&assigned(&[
                "2001:db8::/64",
                "192.0.2.0/24",
                "198.51.100.7/32"
            ])),
            addrs(&["2001:db8::1", "192.0.2.1"])
        );
        assert_eq!(
            local_addrs(&assigned(&["0.0.0.0/32", "2001:db8::2/128"])),
            addrs(&["2001:db8::2"])
        );
        assert!(local_addrs(&assigned(&["0.0.0.0/32", "::/128"])).is_empty());
    }

    #[test]
    fn control_capsules_are_bounded_in_bytes_as_well_as_in_number() {
        let (control, mut taken) = mpsc::channel(MAX_QUEUED_CAPSULES);
        let queued = AtomicUsize::new(0);
        let large = Bytes::from(vec![0u8; 200 * 1024]);
        assert!(queue_control(&control, &queued, large.clone()).is_ok());
        assert!(queue_control(&control, &queued, large.clone()).is_ok());
        assert!(matches!(
            queue_control(&control, &queued, large.clone()),
            Err(mpsc::error::TrySendError::Full(_))
        ));
        assert_eq!(queued.load(Ordering::Relaxed), 2 * large.len());
        // The writer took one: there is room again.
        queued.fetch_sub(taken.try_recv().unwrap().len(), Ordering::Relaxed);
        assert!(queue_control(&control, &queued, large.clone()).is_ok());

        // Small capsules still stop at their number, and one the queue
        // refused does not count.
        let (control, _taken) = mpsc::channel(MAX_QUEUED_CAPSULES);
        let queued = AtomicUsize::new(0);
        for _ in 0..MAX_QUEUED_CAPSULES {
            assert!(queue_control(&control, &queued, Bytes::from_static(b"x")).is_ok());
        }
        assert!(queue_control(&control, &queued, Bytes::from_static(b"x")).is_err());
        assert_eq!(queued.load(Ordering::Relaxed), MAX_QUEUED_CAPSULES);
    }

    #[test]
    fn outgoing_capsules_wait_for_room_as_xrays_stream_buffer() {
        assert_eq!(room_for(1300), 1300);
        assert_eq!(room_for(MAX_STREAM_BUFFER + 1), MAX_STREAM_BUFFER as u32);
    }
}

// ---- HTTP/2 dial -----------------------------------------------------------
//
// CONNECT-IP over HTTP/2, as Xray-core v26.10.31's `dialHTTP2` opens it
// with its own HTTP/2 client: one connection per tunnel, that client's
// SETTINGS and windows, extended CONNECT (RFC 8441) and the packets in
// DATAGRAM capsules on the request stream.

/// Xray's HTTP/2 client SETTINGS and windows: `http2HeaderTableSize`,
/// `http2StreamWindow`, `http2MaxHeaderListSize`, `http2ConnectionWindow`.
const HEADER_TABLE_SIZE: u32 = 64 << 10;
const STREAM_WINDOW: u32 = 6 << 20;
const MAX_HEADER_LIST_SIZE: u32 = 256 << 10;
const CONNECTION_WINDOW: u32 = 15 << 20;
/// Xray's `http2WindowUpdateSize`: the stream's window opens again in
/// steps of this many bytes read.
const WINDOW_UPDATE_SIZE: u32 = 1 << 20;
/// Xray's `http2PingTimeout`: an unanswered PING closes the connection
/// after this long without a frame.
const PING_TIMEOUT: Duration = Duration::from_secs(15);
/// Go's `ChromeH2KeepAlivePeriod`, MASQUE's HTTP/2 keepalive unless
/// `xmux.hKeepAlivePeriod` sets one.
pub const H2_KEEP_ALIVE: Duration = Duration::from_secs(45);
/// Xray's `requestProtocol`.
const CONNECT_IP: &str = "connect-ip";

/// One CONNECT-IP dial over an HTTP/2 connection the caller opened.
#[derive(Debug, Clone)]
pub struct MasqueH2Config {
    /// The request authority, from [`authority`].
    pub authority: String,
    pub request: MasqueRequest,
    /// How long the connection may stay silent before a PING; `None` sends
    /// none, as a negative `hKeepAlivePeriod` asks.
    pub keep_alive: Option<Duration>,
    /// Cloudflare WARP's addresses: its plain CONNECT and bare capsules
    /// instead of extended CONNECT. The caller authenticated the TLS.
    pub warp: Option<Vec<IpPrefix>>,
}

/// Opens a tunnel over `io`, a TLS stream that negotiated `h2`. The caller
/// bounds the whole establishment with Xray's ten-second deadline; dropping
/// the future closes the connection.
pub async fn dial_h2<S>(io: S, config: MasqueH2Config) -> Result<MasqueTunnel, MasqueError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let last_frame = Arc::new(LastFrame::new());
    let io = Watched {
        io,
        last_frame: Arc::clone(&last_frame),
    };
    let (send_request, mut connection) = h2::client::Builder::new()
        .header_table_size(HEADER_TABLE_SIZE)
        .enable_push(false)
        .initial_window_size(STREAM_WINDOW)
        .max_header_list_size(MAX_HEADER_LIST_SIZE)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .stream_window_update_threshold(WINDOW_UPDATE_SIZE)
        // Xray's header block: no dynamic table, `:authority` second, and
        // Go's choice of each field's representation.
        .send_header_table_size_limit(0)
        .authority_after_method(true)
        .go_hpack_choices(true)
        .handshake::<_, Bytes>(io)
        .await
        .map_err(|error| MasqueError::Dial(error.to_string()))?;
    let ping_pong = connection.ping_pong();
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let connection = driver.abort_handle();
    // Until the tunnel owns them, a dropped dial aborts the tasks too.
    let mut tasks = Tasks(vec![driver]);
    if let (Some(period), Some(ping_pong)) = (config.keep_alive, ping_pong) {
        tasks.0.push(tokio::spawn(keep_alive(
            ping_pong, last_frame, period, connection,
        )));
    }
    let (send, recv) = open_h2(send_request.clone(), &config).await?;
    start(
        RequestSend::H2(send),
        RequestRecv::H2(recv),
        Datagrams::Capsules {
            bare: config.warp.is_some(),
        },
        HttpConnection::Http2 {
            _send_request: send_request,
            tasks: std::mem::take(&mut tasks.0),
        },
        match &config.warp {
            Some(addresses) => Addressing::Fixed(addresses.clone()),
            None => Addressing::Request,
        },
    )
    .await
}

/// The connection's tasks while the dial runs: aborted when it fails or is
/// dropped, as a Happy Eyeballs loser or a cancelled flow drops it.
struct Tasks(Vec<JoinHandle<()>>);

impl Drop for Tasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// Xray's `HTTP2ClientConn.Dial` on its client: after the server's first
/// SETTINGS, which must enable extended CONNECT, the request and a 2xx
/// response.
async fn open_h2(
    mut send_request: h2::client::SendRequest<Bytes>,
    config: &MasqueH2Config,
) -> Result<(h2::SendStream<Bytes>, h2::RecvStream), MasqueError> {
    let failed = |error: &dyn std::fmt::Display| {
        MasqueError::Request(format!("connect-ip: failed to send request: {error}"))
    };
    poll_fn(|cx| send_request.poll_remote_settings(cx))
        .await
        .map_err(|error| failed(&error))?;
    let warp = config.warp.is_some();
    if !warp && !send_request.is_extended_connect_protocol_enabled() {
        return Err(failed(&"http2: the server did not enable extended CONNECT"));
    }
    // A non-ASCII host goes out in punycode, as over HTTP/3.
    let authority = ascii_authority(&config.authority)
        .ok_or_else(|| MasqueError::Request("connect-ip: invalid request authority".to_owned()))?;
    let mut builder = Request::builder().method(Method::CONNECT);
    // Cloudflare's tunnel is a plain CONNECT to the authority with a port,
    // named by its header instead of `:protocol`, without Capsule-Protocol.
    let fields = if warp {
        builder = builder.uri(warp_authority(&authority));
        h2_request_fields(
            &config.request,
            &[
                ("Cf-Connect-Proto", "cf-connect-ip"),
                ("Pq-Enabled", "false"),
            ],
        )
    } else {
        builder = builder
            .uri(format!("https://{authority}{}", config.request.path))
            .extension(h2::ext::Protocol::from_static(CONNECT_IP));
        h2_request_fields(&config.request, &[("Capsule-Protocol", "?1")])
    };
    for (name, value) in fields {
        builder = builder.header(name, value);
    }
    let request = builder.body(()).map_err(|error| {
        MasqueError::Request(format!("connect-ip: failed to create request: {error}"))
    })?;
    let (response, send) = send_request
        .send_request(request, false)
        .map_err(|error| failed(&error))?;
    let response = response.await.map_err(|error| failed(&error))?;
    let status = response.status().as_u16();
    if !(200..=299).contains(&status) {
        return Err(MasqueError::Status(status));
    }
    Ok((send, response.into_body()))
}

/// Xray's Cloudflare `Host`: the authority, with port 443 when Go's
/// `net.SplitHostPort` finds none.
fn warp_authority(authority: &str) -> String {
    let has_port = match authority.strip_prefix('[') {
        Some(rest) => rest
            .split_once(']')
            .is_some_and(|(_, after)| after.starts_with(':')),
        None => authority.matches(':').count() == 1,
    };
    if has_port {
        return authority.to_owned();
    }
    let host = authority.trim_matches(|c| c == '[' || c == ']');
    if host.contains(':') {
        format!("[{host}]:443")
    } else {
        format!("{host}:443")
    }
}

/// Xray's `keepAlive`: a PING once the connection has been silent for
/// `period`, and the connection closed when nothing arrives within
/// [`PING_TIMEOUT`] of it.
async fn keep_alive(
    mut ping_pong: h2::PingPong,
    last_frame: Arc<LastFrame>,
    period: Duration,
    connection: AbortHandle,
) {
    let tick = (period.min(PING_TIMEOUT) / 3).max(Duration::from_secs(1));
    let mut ticker = tokio::time::interval_at(Instant::now() + tick, tick);
    let mut ping_at = None;
    let mut awaiting_pong = false;
    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            pong = poll_fn(|cx| ping_pong.poll_pong(cx)), if awaiting_pong => {
                awaiting_pong = false;
                if pong.is_err() {
                    return;
                }
                continue;
            }
        }
        if let Some(at) = ping_at {
            if last_frame.at() < at {
                // Xray's `errHTTP2IdleTimeout`: stopping the driver closes
                // the connection, and the tunnel with the reader's error.
                if last_frame.since(at) >= PING_TIMEOUT {
                    connection.abort();
                    return;
                }
                continue;
            }
            ping_at = None;
        }
        if last_frame.elapsed() >= period {
            ping_at = Some(last_frame.now());
            // h2 keeps one PING outstanding; frames since the last one keep
            // the connection alive meanwhile.
            if !awaiting_pong {
                if ping_pong.send_ping(h2::Ping::opaque()).is_err() {
                    return;
                }
                awaiting_pong = true;
            }
        }
    }
}

/// When the connection last received anything, in nanoseconds since it
/// opened, as Xray's `lastFrame`.
#[derive(Debug)]
struct LastFrame {
    epoch: Instant,
    nanos: AtomicU64,
}

impl LastFrame {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            nanos: AtomicU64::new(0),
        }
    }

    fn now(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn touch(&self) {
        self.nanos.fetch_max(self.now(), Ordering::AcqRel);
    }

    fn at(&self) -> u64 {
        self.nanos.load(Ordering::Acquire)
    }

    /// How long ago `at` was.
    fn since(&self, at: u64) -> Duration {
        Duration::from_nanos(self.now().saturating_sub(at))
    }

    fn elapsed(&self) -> Duration {
        self.since(self.at())
    }
}

/// The connection's stream, noting each read as a frame received.
struct Watched<S> {
    io: S,
    last_frame: Arc<LastFrame>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.io).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.last_frame.touch();
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

// ---- HTTP/3 dial -----------------------------------------------------------
//
// CONNECT-IP over HTTP/3, as Xray-core v26.10.31's `masque.Dial` opens it:
// one QUIC connection per tunnel, extended CONNECT and RFC 9297 datagrams.
// The QUIC dial goes through the flat QUIC module; see the module docs
// for what that cannot carry yet.

/// quic-go's `http3` client limit on response headers, which it announces.
const QUIC_GO_MAX_FIELD_SECTION_SIZE: u64 = 10 << 20;
/// quic-go's `wire.MaxDatagramSize`, the frame size it advertises.
const DATAGRAM_FRAME_SIZE: u16 = 16383;
/// Datagram bytes Quinn holds each way; quic-go queues 128 incoming and 32
/// outgoing datagrams.
const DATAGRAM_RECEIVE_BUFFER: usize = 256 * 1024;
const DATAGRAM_SEND_BUFFER: usize = 64 * 1024;

/// One CONNECT-IP dial over HTTP/3.
#[derive(Clone)]
pub struct MasqueH3Config {
    pub remote_addr: SocketAddr,
    /// Server name and verification; the ALPN is always `h3`.
    pub tls: TlsClientConfig,
    pub socket_protector: Option<Arc<dyn SocketProtector>>,
    pub quic: H3QuicConfig,
    /// The request authority, from [`authority`].
    pub authority: String,
    pub request: MasqueRequest,
    /// Cloudflare WARP instead of a CONNECT-IP proxy.
    pub warp: Option<MasqueWarp>,
    /// What a `realm` mask in `quic` takes from the dial, as XHTTP H3's.
    pub realm: Option<crate::realm::RealmEnv>,
    /// The tunnel takes a fresh socket whenever these report that the OS
    /// network changed. This build closes the tunnel on a change instead
    /// of rebinding it; see the module docs.
    pub network_changes: Option<crate::NetworkChanges>,
}

impl std::fmt::Debug for MasqueH3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasqueH3Config")
            .field("remote_addr", &self.remote_addr)
            .field("server_name", &self.tls.server_name)
            .field("authority", &self.authority)
            .field("path", &self.request.path)
            .field("quic", &self.quic)
            .field("realm", &self.realm.is_some())
            .finish_non_exhaustive()
    }
}

/// Opens a tunnel. The caller bounds the whole establishment with Xray's
/// ten-second deadline; dropping the future closes what it opened.
pub async fn dial_h3(
    mut config: MasqueH3Config,
    tls: &TlsConnector,
) -> Result<MasqueTunnel, MasqueError> {
    // The hop carrier and the UDP masks on H3 live in the dialer wave's
    // masked-QUIC carrier; failing closed beats silently dialling plain.
    if config.quic.udp_hop.is_active() {
        return Err(MasqueError::Dial(
            "MASQUE over HTTP/3 does not support quicParams.udpHop in this build".to_owned(),
        ));
    }
    if config.quic.udp_noise.is_some()
        || config.quic.udp_header_custom.is_some()
        || config.quic.udp_sudoku.is_some()
        || config.quic.udp_xdns.is_some()
        || config.quic.udp_xicmp.is_some()
        || config.quic.udp_salamander.is_some()
    {
        return Err(MasqueError::Dial(
            "MASQUE over HTTP/3 does not support UDP masks in this build".to_owned(),
        ));
    }
    // The connection-ID length MASQUE/WARP expect when the config does
    // not name one: 4 bytes for MASQUE, 20 for WARP. It reaches the
    // endpoint through `QuicConfig` instead of being recorded and
    // dropped, as it was before.
    if config.quic.connection_id_len.is_none() {
        config.quic.connection_id_len = Some(if config.warp.is_some() {
            20
        } else {
            QUIC_CONNECTION_ID_LEN
        });
    }
    let warp = config.warp.as_ref();
    let rustls_config = match warp {
        Some(warp) => warp
            .tls()
            .and_then(|warp| tls.warp_quic_client_config(&config.tls, b"h3", &warp)),
        None => tls.quic_client_config_for(&config.tls, b"h3"),
    }
    .map_err(|error| MasqueError::Dial(error.to_string()))?;
    let quic = config
        .quic
        .to_quic_config(&config.tls.server_name, b"h3")
        .map_err(|error| MasqueError::Dial(error.to_string()))?;
    let (client_config, switch) = crate::quic::quinn_client_config_with_datagrams_switched(
        rustls_config,
        &quic,
        (
            DATAGRAM_RECEIVE_BUFFER,
            DATAGRAM_SEND_BUFFER,
            DATAGRAM_FRAME_SIZE,
        ),
    )
    .map_err(|error| MasqueError::Dial(error.to_string()))?;
    // With `realm` the QUIC connection runs on the introduced socket, so
    // the server sees the address the introduction gave it.
    let (endpoint, connection) = if let (Some(realm), Some(env)) =
        (&config.quic.udp_realm, &config.realm)
    {
        let udp = crate::realm::RealmUdp::open(realm.family, config.socket_protector.as_deref())
            .map_err(|error| dial_error(error))?;
        let peer = Box::pin(crate::realm::establish(&udp, realm, env))
            .await
            .map_err(|error| MasqueError::Dial(error.to_string()))?;
        let socket = udp
            .into_std()
            .map_err(|error| MasqueError::Dial(error.to_string()))?;
        let mut endpoint = quinn::Endpoint::new(
            crate::quic::endpoint_config_for(&quic),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|error| MasqueError::Dial(error.to_string()))?;
        endpoint.set_default_client_config(client_config);
        let connection = endpoint
            .connect(peer, &config.tls.server_name)
            .map_err(|error| MasqueError::Dial(error.to_string()))?
            .await
            .map_err(|error| MasqueError::Dial(error.to_string()))?;
        (endpoint, connection)
    } else {
        let quic_conn = crate::quic::connect_quic(
            config.remote_addr,
            &config.tls.server_name,
            client_config,
            config.socket_protector.as_deref(),
            &quic,
        )
        .await
        .map_err(dial_error)?;
        (
            quic_conn.endpoint().clone(),
            quic_conn.inner().clone(),
        )
    };
    // The handshake is complete: install the congestion controller the
    // flat config could not express up front (Brutal at its fixed rate,
    // or Xray's BBR profile for `brutal`/profiled BBR), instead of
    // silently running quinn BBR. No switch means the built-in
    // controller already is the configured one.
    if let (Some(switch), Some(installed)) =
        (&switch, config.quic.installed_controller(None))
    {
        switch.install(installed);
    }
    let close = |connection: &quinn::Connection| {
        connection.close(quinn::VarInt::from_u32(0x100), b"");
    };
    let mut tasks = Vec::new();
    let (mut driver, mut send_request) = match h3::client::builder()
        .max_field_section_size(QUIC_GO_MAX_FIELD_SECTION_SIZE)
        .send_grease(false)
        .enable_datagram(true)
        // Xray's WARP dial announces the draft-00 datagram setting too.
        .enable_datagram_draft00(warp.is_some())
        .build::<_, _, Bytes>(h3_quinn::Connection::new(connection.clone()))
        .await
    {
        Ok(client) => client,
        Err(error) => {
            close(&connection);
            return Err(MasqueError::Request(error.to_string()));
        }
    };
    tasks.push(tokio::spawn(async move {
        let _ = poll_fn(|cx| driver.poll_close(cx)).await;
    }));
    let fail = |tasks: &[JoinHandle<()>], error: MasqueError| {
        close(&connection);
        for task in tasks {
            task.abort();
        }
        Err(error)
    };

    // Xray's `ClientConn.Dial`: the server's SETTINGS must allow extended
    // CONNECT and datagrams before the request goes out.
    let Some(settings) = send_request.peer_settings().await else {
        return fail(
            &tasks,
            MasqueError::Request("the connection closed before the server's SETTINGS".into()),
        );
    };
    // Cloudflare needs neither extended CONNECT nor RFC 9297 datagrams:
    // its draft-00 datagrams carry the same frames.
    if !settings.enable_extended_connect() && warp.is_none() {
        return fail(&tasks, MasqueError::NoExtendedConnect);
    }
    let draft = warp.is_some() && settings.enable_datagram_draft00();
    if !settings.enable_datagram() && !draft {
        return fail(&tasks, MasqueError::NoDatagrams);
    }

    let Some(authority) = ascii_authority(&config.authority) else {
        return fail(
            &tasks,
            MasqueError::Request("connect-ip: invalid request authority".into()),
        );
    };
    let mut builder = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("https://{authority}{}", config.request.path))
        .extension(match warp {
            Some(_) => h3::ext::Protocol::CF_CONNECT_IP,
            None => h3::ext::Protocol::CONNECT_IP,
        });
    for (name, value) in request_fields(&config.request, true, Some(QUIC_GO_USER_AGENT)) {
        builder = builder.header(name, value);
    }
    let request = match builder.body(()) {
        Ok(request) => request,
        Err(error) => {
            return fail(
                &tasks,
                MasqueError::Request(format!("connect-ip: failed to create request: {error}")),
            )
        }
    };
    let mut stream = match send_request.send_request(request).await {
        Ok(stream) => stream,
        Err(error) => {
            return fail(
                &tasks,
                MasqueError::Request(format!("connect-ip: failed to send request: {error}")),
            )
        }
    };
    let response = match stream.recv_response().await {
        Ok(response) => response,
        Err(error) => {
            return fail(
                &tasks,
                MasqueError::Request(format!("connect-ip: failed to read response: {error}")),
            )
        }
    };
    let status = response.status().as_u16();
    if !(200..=299).contains(&status) {
        return fail(&tasks, MasqueError::Status(status));
    }
    let quarter_stream_id = stream.id().index();
    let max = quic_max_packet(&connection, quarter_stream_id);
    if max < MIN_PACKET_SIZE {
        return fail(&tasks, MasqueError::PacketSize(max));
    }
    let (send, recv) = stream.split();
    let tunnel = start(
        RequestSend::H3(Box::new(send)),
        RequestRecv::H3(recv),
        Datagrams::Quic {
            connection: connection.clone(),
            quarter_stream_id,
        },
        HttpConnection::Quic {
            endpoint,
            connection,
            _send_request: send_request,
            tasks,
        },
        match warp {
            Some(warp) => Addressing::Fixed(warp.addresses.clone()),
            None => Addressing::Request,
        },
    )
    .await?;
    if let Some(changes) = config.network_changes {
        tunnel.watch_network_changes(changes);
    }
    Ok(tunnel)
}

impl MasqueTunnel {
    /// Closes the tunnel when the OS network changes. The old dial rebound
    /// the QUIC socket onto the new network instead; that rebind lives in
    /// the dialer wave's masked-QUIC carrier.
    fn watch_network_changes(&self, changes: crate::NetworkChanges) {
        let shared = Arc::clone(&self.shared);
        tokio::spawn(async move {
            let mut changes = changes.follow();
            if changes.changed().await.is_ok() {
                shared.close("network changed", H3_NO_ERROR);
            }
        });
    }
}

fn dial_error(error: TransportError) -> MasqueError {
    match error {
        TransportError::SocketProtection(error) => {
            MasqueError::SocketProtection(error.to_string())
        }
        error => MasqueError::Dial(error.to_string()),
    }
}

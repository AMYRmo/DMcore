//! Transport layer for DMcore 0.11.0 (clean-room rewrite).
//!
//! This crate is the dialing half of the core: it opens the raw carrier,
//! applies the security layer (plain TLS with uTLS shaping, REALITY) and
//! the stream transport (WebSocket, HTTPUpgrade, gRPC, XHTTP, QUIC), and
//! hands the resulting byte stream to the proxy outbounds.
//!
//! # Layout
//!
//! The public API the proxy and core waves program against lives here and
//! in the flat modules:
//!
//! * [`TransportStream`] — a byte stream over `tokio::io::{AsyncRead,
//!   AsyncWrite}` with the direct-I/O hooks the relay and Vision need.
//! * [`TransportConnector`] / [`TcpConnector`] — dial one target.
//! * [`TransportDialer`] (`dialer`) — the full dialer: security +
//!   transport selection, candidate racing, chaining. It also owns
//!   [`TransportLayer`] and the pooled gRPC/XHTTP handles, which used to
//!   live in the deleted `stream/*` tree.
//! * [`TlsConnector`] (`tls`) — TLS via the vendored shaped-rustls.
//! * [`RealityTlsEngine`] / [`RealityTlsSessionProvider`]
//!   (`reality_connector`, `reality_rustls`) — REALITY.
//! * [`websocket`], [`xhttp`], [`grpc`], [`quic`], [`kcp`], [`masque`],
//!   [`xdrive`] — the stream transports, as flat modules.
//! * [`mask`] — the unified FinalMask API (TCP fragment, UDP noise,
//!   ClientHello fragmentation) over the `fragment` / `udp_noise`
//!   primitives.
//!
//! The behaviour spec is `docs/config-compatibility.md` on the branch.
//! Unknown config fields are rejected by the config crate, never here;
//! this crate only ever sees validated settings.

use async_trait::async_trait;
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::{fmt, io, sync::Arc};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use xray_routing::{Target, TargetAddr};
use zeroize::Zeroize;

#[cfg(unix)]
use std::os::fd::AsRawFd;

#[cfg(windows)]
use std::os::windows::io::AsRawSocket;

mod chrome_parrot;
#[cfg(target_os = "macos")]
mod connected_quic;

mod dialer;
mod fragment;
pub use fragment::{FragmentPackets, TcpFragmentConfig};
mod dns;
pub mod grpc;
pub mod h1;
mod happy_eyeballs;
pub mod header_custom;
pub mod http_headers;
pub mod hysteria;
pub mod kcp;
pub mod mask;
pub mod masquerade;
pub mod masque;
mod memory_class;
mod network_change;
mod penetrating_tls;
pub mod quic;
mod quic_carrier;
mod quic_congestion;
mod quic_receive_batch;
pub mod reality;
pub mod reality_connector;
pub mod reality_runtime;
mod reality_rustls;
mod reality_spider;
mod route_probe;
mod socket_options;
mod system_records;
pub mod tcp;
mod tls;
mod utls_profiles;
mod utls_shaping;
mod utls_tls;
pub mod udp_noise;
mod udp_mask;
pub use udp_mask::MaskedUdpSocket;
pub mod websocket;
pub mod xhttp;
pub mod realm;
pub mod sudoku;
pub mod xdns;
pub mod xdrive;
pub mod xicmp;
pub mod xmc;

/// Validate a TLS DNS/IP verification name without performing network I/O.
pub fn validate_tls_server_name(server_name: &str) -> Result<(), TransportError> {
    tls::parse_tls_server_name(server_name).map(|_| ())
}

pub use dialer::{
    GrpcTransport, TransportDialer, TransportLayer, XhttpConnectTarget, XhttpHttpVersion,
    XhttpTransport, XhttpXmuxPolicy,
};
pub use dns::{
    dns_response_matches_query, exchange_dns_https_h2, exchange_dns_quic_candidates,
    select_name_server_indices, CachingDnsResolver, CompiledNameServerPolicies,
    ConfiguredDnsResolver, DnsLookup, DnsQueryDispatch, DnsQueryMetadata, DnsQueryStrategy,
    DnsQueryTransport, DnsQueryTransportKind, DnsResolver, NameServer, NameServerPolicy,
    NameServerTransport, SystemDnsResolver, SystemRouteDnsResolver,
};
pub use grpc::{GrpcConfig, GrpcStream};
pub use happy_eyeballs::{connect_tcp_dual_stack, connect_tcp_happy_eyeballs, HappyEyeballsConfig};
pub use kcp::{KcpConfig, KcpHeader, KcpMask, KcpStream};
pub use mask::{FinalMask, TcpMask, UdpMask};
pub use memory_class::{memory_class, set_memory_class, MemoryClass};
pub use network_change::NetworkChanges;
pub(crate) use penetrating_tls::{CapturedStream, Carrier, PenetratingTlsStream, ServerReadLog};
pub use quic::{
    H3BbrProfile, H3Congestion, H3Diagnostics, H3QuicConfig, H3QuicVersion, H3UdpHopConfig,
    QuicConfig, QuicConnection, QuicStream,
};
pub use reality_connector::{RealityTlsSession, RealityTlsSessionProvider};
pub use reality_runtime::{
    RealityHandshakeContextProvider, RealityRuntimeEngine, SystemRealityHandshakeContextProvider,
};
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use reality_rustls::extract_server_hello_for_fuzzing;
pub use reality_rustls::RustlsRealityTlsSessionProvider;
pub use route_probe::{RouteFamilies, RouteProbe, SystemRouteProbe};
pub use socket_options::{
    CustomSocketOption, SocketOptions, SocketOptionsProtector, SocketOptionsReport,
    DEFAULT_TCP_KEEPALIVE_SECS,
};
pub use system_records::{is_domain_name, RecordResolver, SrvRecord, SystemRecordResolver};
pub use tcp::{connect_tcp_stream, connect_tcp_target};
pub(crate) use tcp::canonicalize_socket_addr;
pub use tls::{plain_tls_client_hello_bytes, TlsConnector, WarpTls};
pub use utls_profiles::draw_modern_fingerprint;
pub use websocket::{
    connect_httpupgrade, connect_websocket, encode_early_data, HttpUpgradeConfig, PrefixedStream,
    WebSocketConfig,
};
pub use xhttp::{
    XhttpConfig, XhttpConfigInput, XhttpEndpoint, XhttpMetadataPlacement, XhttpMode,
    XhttpModeSelection, XhttpPaddingMethod, XhttpPaddingPlacement, XhttpRange, XhttpScheme,
    XhttpUplinkDataPlacement,
};
pub use xdrive::{
    keep_alive_for, XdriveConfig, XdriveHttpConfig, XdriveS3, XdriveStorageConfig,
    XdriveTemplate, XdriveTransport, XdriveTuning,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectorConfig {
    Tcp,
    Tls(TlsClientConfig),
    Reality(RealityClientConfig),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientConfig {
    pub server_name: String,
    pub allow_insecure: bool,
    /// SHA-256 hashes of complete DER-encoded peer certificates. A matching
    /// leaf is accepted directly; a matching presented CA becomes the sole
    /// trust anchor and still verifies the leaf chain, time, and server name.
    pub pinned_peer_cert_sha256: Vec<[u8; 32]>,
    /// Alternative certificate verification names. Verification succeeds
    /// when any DNS or IP SAN matches; the handshake still sends
    /// `server_name` as SNI independently.
    pub verify_peer_cert_by_name: Vec<String>,
    /// `tlsSettings.alpn`. The TLS dial combines this list with the stream
    /// transport's handshake policy: RAW follows Xray's exact-list gate,
    /// WebSocket/HTTPUpgrade force HTTP/1.1 except for Xray's h2/http1
    /// compatibility pair, and gRPC forces h2. An unshaped `unsafe` hello uses
    /// the same transport policy through stock rustls ALPN configuration.
    pub alpn: Vec<String>,
    /// Normalized `tlsSettings.fingerprint`. `None` and `Some("unsafe")` both
    /// mean no shaping; `None` is the value used by call sites that predate
    /// fingerprint support.
    pub fingerprint: Option<String>,
    /// `tlsSettings.echConfigList`, verbatim: a pinned base64 ECHConfigList,
    /// or a DNS URL for slice 2. `None` means no ECH.
    ///
    /// Real ECH lives on the `amyr/ech` branch and is deliberately not
    /// implemented on main; this field is accepted and ignored here. The
    /// ECH GREASE decoy extension some profiles carry is part of the
    /// fingerprint shape itself and is unaffected.
    pub ech_config_list: Option<String>,
    /// `tlsSettings.enableSessionResumption`. `None` (unset) keeps the
    /// historical behaviour: resumed on the unshaped path, never on a
    /// fingerprinted (shaped) one. `Some(false)` disables resumption on
    /// the unshaped path too. `Some(true)` is honoured on the unshaped
    /// path and ignored on the shaped path — a resumed ClientHello
    /// would carry `pre_shared_key` outside the fingerprint's shape —
    /// so a fingerprinted member never resumes, whatever this says.
    pub enable_session_resumption: Option<bool>,
    /// `tlsSettings.cipherSuites`: Go/Xray suite names. Honoured on the
    /// unshaped path only, and like Go's crypto/tls (which Xray uses) it
    /// restricts the TLS 1.2 suites; TLS 1.3 suites are not configurable
    /// there and stay enabled. A fingerprinted (shaped) hello keeps the
    /// profile's suites, as Xray does with uTLS. Empty = stack default.
    pub cipher_suites: Vec<String>,
    /// `tlsSettings.curvePreferences`: Go/Xray curve names, in preference
    /// order (X25519, CurveP256, CurveP384, X25519MLKEM768). Unshaped path
    /// only, same as `cipher_suites`. Empty = stack default.
    pub curve_preferences: Vec<String>,
    /// `tlsSettings.echSockopt.dialerProxy`: the tag of the outbound the
    /// ECH config fetch is sent through when `ech_config_list` is a DNS
    /// URL. `None` means the fetch goes direct. It never reaches rustls:
    /// it only selects the dialer the fetch uses.
    pub ech_dialer_proxy: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RealityClientConfig {
    pub server_name: String,
    pub fingerprint: String,
    pub public_key: [u8; 32],
    pub short_id: Vec<u8>,
    pub spider_x: String,
    pub mldsa65_verify: Option<Vec<u8>>,
}

impl fmt::Debug for RealityClientConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealityClientConfig")
            .field("server_name", &self.server_name)
            .field("fingerprint", &self.fingerprint)
            .field("public_key", &self.public_key)
            .field("short_id", &"<redacted>")
            .field("spider_x", &self.spider_x)
            .field(
                "mldsa65_verify_len",
                &self.mldsa65_verify.as_ref().map(Vec::len),
            )
            .finish()
    }
}

impl Drop for RealityClientConfig {
    fn drop(&mut self) {
        self.short_id.zeroize();
    }
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("domain resolution is required for {0}")]
    NeedsDns(String),
    #[error("dns lookup failed for {domain}:{port}: {source}")]
    Dns {
        domain: String,
        port: u16,
        source: std::io::Error,
    },
    #[error("dns server reports that {0}:{1} does not exist")]
    DnsNameError(String, u16),
    #[error("dns server returned no A or AAAA records for {0}:{1}")]
    DnsNoData(String, u16),
    /// A DNS answer with an RCODE other than NOERROR or NXDOMAIN, such as a
    /// `dns.hosts` `"#N"` target.
    #[error("dns answered {0}:{1} with rcode {2}")]
    DnsRcode(String, u16, u8),
    #[error("dns lookup returned no addresses for {0}:{1}")]
    NoResolvedAddress(String, u16),
    #[error("tcp connect failed: {0}")]
    Tcp(std::io::Error),
    #[error("socket protection failed: {0}")]
    SocketProtection(std::io::Error),
    #[error("tls connect failed: {0}")]
    Tls(std::io::Error),
    #[error("tls configuration failed: {0}")]
    TlsConfig(String),
    #[error("invalid tls server name `{0}`")]
    InvalidTlsServerName(String),
    #[error("{0} connector config is not supported by TcpConnector")]
    UnsupportedConnectorConfig(&'static str),
    #[error("HTTP/3 requires stock TLS and cannot use the {0} security connector")]
    UnsupportedHttp3Security(&'static str),
    #[error("{0} cannot use a chained TCP carrier")]
    UnsupportedChainedTransport(&'static str),
    #[error("chained outbound failed: {0}")]
    ChainedOutbound(String),
    #[error("unsupported REALITY fingerprint {0}")]
    UnsupportedRealityFingerprint(String),
    #[error("unsupported TLS fingerprint {0}")]
    UnsupportedTlsFingerprint(String),
    /// A fingerprint this client knows but cannot use: every cipher suite its
    /// ClientHello advertises is one rustls does not implement, so whichever
    /// the server picks is one we cannot speak. Distinct from
    /// `UnsupportedTlsFingerprint`, which means the name itself is unknown.
    #[error("TLS fingerprint {0} advertises no cipher suite this client implements")]
    UnnegotiableTlsFingerprint(String),
    #[error("httpupgrade handshake rejected: {0}")]
    HttpUpgradeRejected(String),
    #[error("websocket protocol error: {0}")]
    WebSocketProtocol(String),
    #[error("grpc transport error: {0}")]
    Grpc(String),
    #[error("xhttp transport error: {0}")]
    Xhttp(String),
    #[error("xdrive transport error: {0}")]
    Xdrive(String),
    #[error("mKCP dial failed: {0}")]
    Kcp(std::io::Error),
    #[error("realm socket failed: {0}")]
    RealmSocket(std::io::Error),
    #[error("reality handshake failed: {0}")]
    Reality(#[from] reality::RealityError),
    #[error("REALITY live TLS completion is not implemented")]
    RealityTlsCompletionUnsupported,
}

#[cfg(target_os = "linux")]
pub use xray_proxy::vless::RawRead;

pub type ParallelRead = Box<dyn AsyncRead + Send + Unpin>;
pub type ParallelWrite = Box<dyn AsyncWrite + Send + Unpin>;

pub trait TransportStream: AsyncRead + AsyncWrite + Send + Unpin {
    /// Consume the underlying carrier without a codec-wide lock. Raw TCP
    /// overrides the generic split with Tokio's independent owned halves.
    fn into_io_halves(self: Box<Self>) -> (ParallelRead, ParallelWrite)
    where
        Self: 'static,
    {
        let (read, write) = tokio::io::split(self);
        (Box::new(read), Box::new(write))
    }

    /// Notify the transport that no consumer will ever switch this stream
    /// into Vision direct mode, so any record-boundary read alignment kept
    /// for a lossless direct-mode unwrap can be dropped. Default: no-op.
    fn release_record_alignment(&mut self) {}

    /// The application protocol that this stream's own TLS handshake
    /// negotiated (ALPN). Only the raw transport's TLS reports one, the
    /// session Xray-core's HTTP outbound reads it from; any other stream,
    /// including TLS under an HTTP-based transport, reports `None`.
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        None
    }

    /// Consuming capability for independently owned protocol directions.
    fn take_parallel_halves(&mut self) -> Option<(ParallelRead, ParallelWrite)> {
        None
    }

    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>>;

    /// Whether what `poll_read` has yet to return is a TCP socket's bytes
    /// unchanged, so that a relay may move them in the kernel instead. Only
    /// a stream that reads a bare socket, or one that has become such a
    /// stream for good, answers anything but [`RawRead::Never`].
    #[cfg(target_os = "linux")]
    fn raw_read(&mut self) -> RawRead<'_> {
        RawRead::Never
    }

    /// [`raw_read`](Self::raw_read) for what `poll_read_direct` returns.
    /// Asking commits the stream to direct reads, as the first
    /// `poll_read_direct` does.
    #[cfg(target_os = "linux")]
    fn raw_read_direct(&mut self) -> RawRead<'_> {
        RawRead::Never
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>>;

    fn poll_flush_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(self, cx)
    }

    fn poll_shutdown_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(self, cx)
    }
}

impl TransportStream for TcpStream {
    fn into_io_halves(self: Box<Self>) -> (ParallelRead, ParallelWrite) {
        let (read, write) = (*self).into_split();
        (Box::new(read), Box::new(write))
    }

    #[cfg(target_os = "linux")]
    fn raw_read(&mut self) -> RawRead<'_> {
        RawRead::Socket(self)
    }

    #[cfg(target_os = "linux")]
    fn raw_read_direct(&mut self) -> RawRead<'_> {
        RawRead::Socket(self)
    }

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

impl TransportStream for tokio::io::DuplexStream {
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

impl TransportStream for tokio_rustls::client::TlsStream<TcpStream> {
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

pub type BoxedTransportStream = Box<dyn TransportStream>;

/// Opens the raw TCP carrier used by [`TransportDialer`].
///
/// The default dialer opens and protects a platform socket. A core may replace
/// that one operation with a validated outbound chain; TLS and stream
/// transports are still applied by `TransportDialer` above the returned
/// carrier, so they cannot bypass the chain accidentally. `candidates` may be
/// empty when the replacement is expected to forward `original_target` as a
/// domain without local resolution.
#[async_trait]
pub trait ResolvedTcpConnector: Send + Sync {
    async fn connect_resolved(
        &self,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, TransportError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketHandle {
    raw: i64,
}

impl SocketHandle {
    pub fn raw(self) -> i64 {
        self.raw
    }

    #[cfg(unix)]
    fn from_tcp_socket(socket: &tokio::net::TcpSocket) -> Self {
        Self {
            raw: socket.as_raw_fd() as i64,
        }
    }

    #[cfg(unix)]
    fn from_udp_socket(socket: &UdpSocket) -> Self {
        Self {
            raw: socket.as_raw_fd() as i64,
        }
    }

    #[cfg(unix)]
    fn from_std_udp_socket(socket: &StdUdpSocket) -> Self {
        Self {
            raw: socket.as_raw_fd() as i64,
        }
    }

    #[cfg(windows)]
    fn from_tcp_socket(socket: &tokio::net::TcpSocket) -> Self {
        Self {
            raw: socket.as_raw_socket() as i64,
        }
    }

    #[cfg(windows)]
    fn from_udp_socket(socket: &UdpSocket) -> Self {
        Self {
            raw: socket.as_raw_socket() as i64,
        }
    }

    #[cfg(windows)]
    fn from_std_udp_socket(socket: &StdUdpSocket) -> Self {
        Self {
            raw: socket.as_raw_socket() as i64,
        }
    }
}

pub trait SocketProtector: Send + Sync {
    fn protect(&self, socket: SocketHandle) -> io::Result<()>;

    /// Whether TCP sockets ask for Multipath TCP, as Go's
    /// `Dialer.SetMultipathTCP(true)` does for `sockopt.tcpMptcp`.
    fn multipath_tcp(&self) -> bool {
        false
    }
}

#[async_trait]
pub trait PreparedRealityTlsConnection: Send {
    /// Completes the one-shot REALITY handshake over an already connected TCP stream.
    async fn complete(
        self: Box<Self>,
        tcp_stream: TcpStream,
    ) -> Result<BoxedTransportStream, TransportError>;

    /// Optional one-shot record transform. Legacy engines fail explicitly.
    async fn complete_fragmented(
        self: Box<Self>,
        _tcp_stream: TcpStream,
        _fragment: Arc<TcpFragmentConfig>,
    ) -> Result<BoxedTransportStream, TransportError> {
        Err(TransportError::UnsupportedConnectorConfig(
            "REALITY tlshello fragmentation",
        ))
    }

    /// Completes the handshake over a carrier that TCP masks already wrap,
    /// such as `sudoku`. Legacy engines fail explicitly.
    async fn complete_over_stream(
        self: Box<Self>,
        _stream: BoxedTransportStream,
    ) -> Result<BoxedTransportStream, TransportError> {
        Err(TransportError::UnsupportedConnectorConfig(
            "REALITY over a masked carrier",
        ))
    }
}

#[async_trait]
pub trait RealityTlsEngine: Send + Sync {
    async fn connect(
        &self,
        config: &RealityClientConfig,
        target: &Target,
    ) -> Result<BoxedTransportStream, TransportError>;

    /// Connects one already resolved socket candidate.
    ///
    /// Engines that need IPv6 scope or flow metadata can override this method.
    /// The compatibility default maps the address into the legacy [`Target`]
    /// representation, which cannot carry those two IPv6 fields.
    async fn connect_socket_addr(
        &self,
        config: &RealityClientConfig,
        original_target: &Target,
        candidate: SocketAddr,
    ) -> Result<BoxedTransportStream, TransportError> {
        self.connect(
            config,
            &Target::new(
                TargetAddr::Ip(candidate.ip()),
                candidate.port(),
                original_target.network,
            ),
        )
        .await
    }

    /// Prepares a one-shot REALITY handshake for a caller-managed TCP connection.
    ///
    /// The default keeps existing third-party engines source-compatible. Returning
    /// `None` means that the engine cannot accept a preconnected stream, so callers
    /// must use [`RealityTlsEngine::connect`] with a single target.
    fn prepare_preconnected(
        &self,
        _config: &RealityClientConfig,
        _target: &Target,
    ) -> Result<Option<Box<dyn PreparedRealityTlsConnection>>, TransportError> {
        Ok(None)
    }
}

#[async_trait]
pub trait TransportConnector: Send + Sync {
    async fn connect(&self, target: &Target) -> Result<BoxedTransportStream, TransportError>;

    fn describe_target(&self, target: &Target) -> String {
        match &target.addr {
            TargetAddr::Ip(ip) => format!("{ip}:{}", target.port),
            TargetAddr::Domain(domain) => format!("{domain}:{}", target.port),
        }
    }
}

pub struct TcpConnector {
    config: ConnectorConfig,
    socket_protector: Option<Arc<dyn SocketProtector>>,
}

impl fmt::Debug for TcpConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TcpConnector")
            .field("config", &self.config)
            .field("socket_protector", &self.socket_protector.is_some())
            .finish()
    }
}

impl Clone for TcpConnector {
    fn clone(&self) -> Self {
        Self {
            config: self.config.clone(),
            socket_protector: self.socket_protector.clone(),
        }
    }
}

impl TcpConnector {
    pub fn new(config: ConnectorConfig) -> Self {
        Self {
            config,
            socket_protector: None,
        }
    }

    pub fn with_socket_protector(mut self, protector: Arc<dyn SocketProtector>) -> Self {
        self.socket_protector = Some(protector);
        self
    }
}

#[async_trait]
impl TransportConnector for TcpConnector {
    async fn connect(&self, target: &Target) -> Result<BoxedTransportStream, TransportError> {
        match &self.config {
            ConnectorConfig::Tcp => {}
            ConnectorConfig::Tls(_) => {
                return Err(TransportError::UnsupportedConnectorConfig("tls"));
            }
            ConnectorConfig::Reality(_) => {
                return Err(TransportError::UnsupportedConnectorConfig("reality"));
            }
        }

        let stream = connect_tcp_target(target, self.socket_protector.as_deref()).await?;
        Ok(Box::new(stream))
    }
}

/// Protect a bound UDP socket before async registration or any network I/O.
pub fn protect_std_udp_socket(
    socket: &StdUdpSocket,
    socket_protector: Option<&dyn SocketProtector>,
) -> Result<(), TransportError> {
    if let Some(protector) = socket_protector {
        protector
            .protect(SocketHandle::from_std_udp_socket(socket))
            .map_err(TransportError::SocketProtection)?;
    }
    Ok(())
}

pub fn protect_udp_socket(
    socket: &UdpSocket,
    socket_protector: Option<&dyn SocketProtector>,
) -> Result<(), TransportError> {
    if let Some(protector) = socket_protector {
        protector
            .protect(SocketHandle::from_udp_socket(socket))
            .map_err(TransportError::SocketProtection)?;
    }

    Ok(())
}

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

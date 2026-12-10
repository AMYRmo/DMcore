//! Carrier dialing: from a parsed outbound's stream settings to a connected
//! byte stream.
//!
//! DMcore 0.11.0 clean-room rewrite. The core owns dialing: it resolves the
//! server, opens the security layer (plain TCP, TLS/uTLS, REALITY) through
//! [`TransportDialer`], then applies the stream transport (WebSocket,
//! HTTPUpgrade, gRPC, XHTTP) from the transport crate's **flat** modules,
//! and hands the resulting carrier to the proxy outbound's `wrap`.
//!
//! mKCP, MASQUE and XDRIVE transports are not dialled by this file yet:
//! they need their own carrier stacks (UDP socket per stream / QUIC /
//! storage session) and are reported as unsupported rather than silently
//! mis-dialled. See [`DialError::UnsupportedTransport`].

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use xray_config::{
    GrpcSettings, HttpUpgradeSettings, RealitySettings, StreamSecurity, StreamSettings,
    StreamTransport, TlsSettings, WebSocketSettings, XhttpMode, XhttpSettings,
};
use xray_proxy::BoxedStream;
use xray_routing::{Target, TargetAddr};
use xray_transport::grpc::GrpcTransport;
use xray_transport::xhttp::{XhttpHttpVersion, XhttpTransport};
use xray_transport::{
    connect_httpupgrade, connect_websocket, grpc, xhttp, BoxedTransportStream, ConnectorConfig,
    DnsResolver, GrpcConfig, HappyEyeballsConfig, HttpUpgradeConfig, RealityClientConfig,
    TlsClientConfig, TransportDialer, TransportError, WebSocketConfig, XhttpConfig,
    XhttpConfigInput,
};

use crate::CoreError;

/// What the dialer needs: the transport dialer (socket protection lives
/// inside it) and the destination DNS resolver for server names.
#[derive(Clone)]
pub struct DialEnv {
    pub dialer: Arc<TransportDialer>,
    pub resolver: Arc<dyn DnsResolver>,
    pub bootstrap_resolver: Arc<dyn DnsResolver>,
}

impl std::fmt::Debug for DialEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `dyn DnsResolver` has no Debug impl; presence is all Debug shows.
        f.debug_struct("DialEnv").finish_non_exhaustive()
    }
}

impl DialEnv {
    pub fn new(
        dialer: Arc<TransportDialer>,
        resolver: Arc<dyn DnsResolver>,
        bootstrap_resolver: Arc<dyn DnsResolver>,
    ) -> Self {
        Self {
            dialer,
            resolver,
            bootstrap_resolver,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DialError {
    #[error("unsupported transport {0}")]
    UnsupportedTransport(&'static str),
    #[error("invalid stream configuration: {0}")]
    InvalidConfig(String),
}

fn transport_error(err: TransportError) -> CoreError {
    CoreError::Transport(err)
}

/// Builds the security-layer config for one outbound from its parsed
/// `StreamSecurity`. `server_hint` is the server domain (or IP string)
/// used as the TLS server name / REALITY SNI fallback when the settings
/// carry no explicit `serverName`.
pub fn connector_config(
    security: &StreamSecurity,
    server_hint: &str,
) -> Result<ConnectorConfig, CoreError> {
    match security {
        StreamSecurity::None => Ok(ConnectorConfig::Tcp),
        StreamSecurity::Tls(tls) => Ok(ConnectorConfig::Tls(tls_client_config(tls, server_hint))),
        StreamSecurity::Reality(reality) => Ok(ConnectorConfig::Reality(reality_client_config(
            reality,
            server_hint,
        ))),
    }
}

pub fn tls_client_config(tls: &TlsSettings, server_hint: &str) -> TlsClientConfig {
    TlsClientConfig {
        server_name: tls
            .server_name
            .clone()
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| server_hint.to_owned()),
        allow_insecure: tls.allow_insecure,
        pinned_peer_cert_sha256: tls.pinned_peer_cert_sha256.clone(),
        verify_peer_cert_by_name: tls.verify_peer_cert_by_name.clone(),
        alpn: tls.alpn.clone(),
        fingerprint: tls.fingerprint.clone(),
        ech_config_list: tls.ech_config_list.clone(),
        ech_dialer_proxy: tls.ech_dialer_proxy.clone(),
        enable_session_resumption: tls.enable_session_resumption,
    }
}

pub fn reality_client_config(reality: &RealitySettings, server_hint: &str) -> RealityClientConfig {
    let server_name = if reality.server_name.is_empty() {
        server_hint.to_owned()
    } else {
        reality.server_name.clone()
    };
    let short_id = reality.short_id.bytes[..reality.short_id.len as usize].to_vec();
    RealityClientConfig {
        server_name,
        fingerprint: reality.fingerprint.clone(),
        public_key: reality.public_key,
        short_id,
        spider_x: reality.spider_x.clone(),
        mldsa65_verify: reality.mldsa65_verify.clone(),
    }
}

/// Resolves a server address to dial candidates. IP literals need no DNS.
/// Domain servers resolve through the destination resolver; a failure is a
/// dial failure, not a core error.
pub async fn resolve_server(
    resolver: &Arc<dyn DnsResolver>,
    addr: &TargetAddr,
    port: u16,
) -> Result<Vec<SocketAddr>, CoreError> {
    match addr {
        TargetAddr::Ip(ip) => Ok(vec![SocketAddr::new(*ip, port)]),
        TargetAddr::Domain(domain) => {
            let lookup = resolver
                .resolve_all(domain, port)
                .await
                .map_err(transport_error)?;
            Ok(lookup.socket_addrs().to_vec())
        }
    }
}

fn happy_eyeballs(stream: &StreamSettings) -> Option<HappyEyeballsConfig> {
    let settings = stream.socket_options.as_ref()?.happy_eyeballs.as_ref()?;
    Some(HappyEyeballsConfig {
        prioritize_ipv6: settings.prioritize_ipv6,
        interleave: settings.interleave as usize,
        try_delay: Duration::from_millis(settings.try_delay_ms),
        max_concurrent: NonZeroUsize::new(settings.max_concurrent_try as usize)
            .unwrap_or(NonZeroUsize::new(4).unwrap_or(NonZeroUsize::MIN)),
    })
}

fn server_hint(addr: &TargetAddr) -> String {
    match addr {
        TargetAddr::Ip(ip) => ip.to_string(),
        TargetAddr::Domain(domain) => domain.clone(),
    }
}

/// Opens the security layer for `server` (the outbound's server target),
/// returning the carrier before any stream transport is applied.
pub async fn dial_security(
    env: &DialEnv,
    stream: &StreamSettings,
    server: &Target,
) -> Result<BoxedTransportStream, CoreError> {
    let candidates = resolve_server(&env.resolver, &server.addr, server.port).await?;
    dial_security_with_candidates(env, stream, server, &candidates).await
}

/// Like [`dial_security`], but the socket addresses come from the
/// caller instead of a fresh resolve: the async routing selection
/// already resolved the flow domain, and the dial must not repeat
/// the lookup (audit-1029 C4). `server` is still passed through
/// for SNI/Host — only the addresses are pre-resolved.
async fn dial_security_with_candidates(
    env: &DialEnv,
    stream: &StreamSettings,
    server: &Target,
    candidates: &[SocketAddr],
) -> Result<BoxedTransportStream, CoreError> {
    let hint = server_hint(&server.addr);
    let connector = connector_config(&stream.security, &hint)?;
    let happy = happy_eyeballs(stream);
    env.dialer
        .connect_resolved(&connector, server, candidates, happy.as_ref())
        .await
        .map_err(transport_error)
}

/// Dials a full carrier for an outbound server: security layer + stream
/// transport. The returned stream is ready for the proxy outbound's `wrap`.
pub async fn dial_carrier(
    env: &DialEnv,
    stream: &StreamSettings,
    server: &Target,
) -> Result<BoxedStream, CoreError> {
    let carrier = dial_security(env, stream, server).await?;
    apply_transport(env, stream, server, carrier).await
}

/// Like [`dial_carrier`], but the socket addresses come from the
/// caller (see [`dial_security_with_candidates`]).
pub async fn dial_carrier_with_candidates(
    env: &DialEnv,
    stream: &StreamSettings,
    server: &Target,
    candidates: &[SocketAddr],
) -> Result<BoxedStream, CoreError> {
    let carrier = dial_security_with_candidates(env, stream, server, candidates).await?;
    apply_transport(env, stream, server, carrier).await
}

/// Applies the stream transport over an already-secured carrier.
pub async fn apply_transport(
    env: &DialEnv,
    stream: &StreamSettings,
    server: &Target,
    carrier: BoxedTransportStream,
) -> Result<BoxedStream, CoreError> {
    let hint = server_hint(&server.addr);
    match &stream.transport {
        StreamTransport::Raw => Ok(into_boxed(carrier)),
        StreamTransport::WebSocket(settings) => {
            let host = ws_host(settings, &stream.security, &hint);
            let (config, _) = WebSocketConfig::from_raw_path(
                &settings.path,
                host,
                settings.headers.clone(),
                settings.heartbeat_period_secs,
            );
            let stream = connect_websocket(carrier, config)
                .await
                .map_err(transport_error)?;
            Ok(into_boxed(Box::new(stream)))
        }
        StreamTransport::HttpUpgrade(settings) => {
            let host = ws_host_settings(settings, &stream.security, &hint);
            let config = HttpUpgradeConfig {
                path: settings.path.clone(),
                host,
                headers: settings.headers.clone(),
            };
            let stream = connect_httpupgrade(carrier, config)
                .await
                .map_err(transport_error)?;
            Ok(into_boxed(Box::new(stream)))
        }
        StreamTransport::Grpc(settings) => {
            let dialer = Arc::new(SecurityCarrierDialer {
                env: env.clone(),
                stream: stream.clone(),
                server: server.clone(),
            });
            let transport = GrpcTransport::new(dialer);
            let config = grpc_config(settings, &stream.security, &hint)?;
            let stream = transport
                .open_stream(&config, server)
                .await
                .map_err(transport_error)?;
            Ok(into_boxed(Box::new(stream)))
        }
        StreamTransport::Xhttp(settings) => {
            let dialer = Arc::new(SecurityCarrierDialer {
                env: env.clone(),
                stream: stream.clone(),
                server: server.clone(),
            });
            let tls = !matches!(stream.security, StreamSecurity::None);
            let version = if tls {
                XhttpHttpVersion::H2
            } else {
                XhttpHttpVersion::H1
            };
            let host = xhttp_host(settings, &stream.security, &hint);
            let config = xhttp_config(settings, &stream.security)?;
            let transport = XhttpTransport::connect(config, host, version, tls, dialer)
                .await
                .map_err(transport_error)?;
            Ok(into_boxed(Box::new(transport)))
        }
        StreamTransport::Hysteria(_) => Err(CoreError::UnsupportedOutboundNetwork),
        StreamTransport::Kcp(_) => Err(CoreError::UnsupportedOutboundNetwork),
        StreamTransport::Masque(_) => Err(CoreError::UnsupportedOutboundNetwork),
        StreamTransport::Xdrive(_) => Err(CoreError::UnsupportedOutboundNetwork),
    }
}

/// The `Host` header for a WebSocket transport: the config `host`, else the
/// TLS server name, else the destination address. Never carries a port.
pub fn ws_host(
    settings: &WebSocketSettings,
    security: &StreamSecurity,
    server_hint: &str,
) -> String {
    if let Some(host) = settings.host.as_ref().filter(|h| !h.is_empty()) {
        return host.clone();
    }
    tls_server_name(security).unwrap_or_else(|| server_hint.to_owned())
}

fn ws_host_settings(
    settings: &HttpUpgradeSettings,
    security: &StreamSecurity,
    server_hint: &str,
) -> String {
    if let Some(host) = settings.host.as_ref().filter(|h| !h.is_empty()) {
        return host.clone();
    }
    tls_server_name(security).unwrap_or_else(|| server_hint.to_owned())
}

fn xhttp_host(
    settings: &XhttpSettings,
    security: &StreamSecurity,
    server_hint: &str,
) -> String {
    if let Some(host) = settings.host.as_ref().filter(|h| !h.is_empty()) {
        return host.clone();
    }
    tls_server_name(security).unwrap_or_else(|| server_hint.to_owned())
}

fn tls_server_name(security: &StreamSecurity) -> Option<String> {
    match security {
        StreamSecurity::Tls(tls) => tls.server_name.clone().filter(|n| !n.is_empty()),
        StreamSecurity::Reality(reality) => {
            if reality.server_name.is_empty() {
                None
            } else {
                Some(reality.server_name.clone())
            }
        }
        StreamSecurity::None => None,
    }
}

fn grpc_config(
    settings: &GrpcSettings,
    security: &StreamSecurity,
    server_hint: &str,
) -> Result<GrpcConfig, CoreError> {
    let authority = settings
        .authority
        .clone()
        .filter(|a| !a.is_empty())
        .or_else(|| tls_server_name(security))
        .unwrap_or_else(|| server_hint.to_owned());
    let authority = grpc::GrpcAuthority::from_str(&authority).map_err(|_| {
        CoreError::InvalidGrpcAuthority(authority.clone())
    })?;
    let user_agent = grpc::resolve_user_agent(settings.user_agent.as_deref()).map_err(|_| {
        CoreError::InvalidGrpcUserAgent(
            settings.user_agent.clone().unwrap_or_default(),
        )
    })?;
    Ok(GrpcConfig {
        service_name: settings.service_name.clone(),
        multi_mode: settings.multi_mode,
        authority,
        user_agent,
        idle_timeout_secs: settings.idle_timeout_secs,
        health_check_timeout_secs: settings.health_check_timeout_secs,
        permit_without_stream: settings.permit_without_stream,
        initial_windows_size: settings.initial_windows_size,
    })
}

fn xhttp_config(
    settings: &XhttpSettings,
    security: &StreamSecurity,
) -> Result<XhttpConfig, CoreError> {
    let mode = match settings.mode {
        XhttpMode::Auto => xhttp::XhttpModeSelection::Auto,
        XhttpMode::PacketUp => xhttp::XhttpModeSelection::PacketUp,
        XhttpMode::StreamUp => xhttp::XhttpModeSelection::StreamUp,
        XhttpMode::StreamOne => xhttp::XhttpModeSelection::StreamOne,
    };
    let input = XhttpConfigInput {
        mode,
        is_reality: matches!(security, StreamSecurity::Reality(_)),
        path: settings.path.clone(),
        headers: settings.headers.clone(),
        x_padding_bytes: xhttp::XhttpRange {
            from: settings.x_padding_bytes.from as u32,
            to: settings.x_padding_bytes.to as u32,
        },
        x_padding_obfs_mode: settings.x_padding_obfs_mode,
        x_padding_key: settings.x_padding_key.clone(),
        x_padding_header: settings.x_padding_header.clone(),
        x_padding_placement: match settings.x_padding_placement {
            xray_config::XhttpPaddingPlacement::Cookie => {
                xhttp::XhttpPaddingPlacement::Cookie
            }
            xray_config::XhttpPaddingPlacement::Header => {
                xhttp::XhttpPaddingPlacement::Header
            }
            xray_config::XhttpPaddingPlacement::Query => xhttp::XhttpPaddingPlacement::Query,
            xray_config::XhttpPaddingPlacement::QueryInHeader => {
                xhttp::XhttpPaddingPlacement::QueryInHeader
            }
        },
        x_padding_method: match settings.x_padding_method {
            xray_config::XhttpPaddingMethod::RepeatX => xhttp::XhttpPaddingMethod::RepeatX,
            xray_config::XhttpPaddingMethod::Tokenish => {
                xhttp::XhttpPaddingMethod::Tokenish
            }
        },
        uplink_http_method: settings.uplink_http_method.clone(),
        session_placement: placement(settings.session_placement),
        session_key: settings.session_key.clone(),
        session_id_table: settings.session_id_table.clone(),
        session_id_length: xhttp::XhttpRange {
            from: settings.session_id_length.from as u32,
            to: settings.session_id_length.to as u32,
        },
        seq_placement: placement(settings.seq_placement),
        seq_key: settings.seq_key.clone(),
        uplink_data_placement: match settings.uplink_data_placement {
            xray_config::XhttpUplinkDataPlacement::Auto => {
                xhttp::XhttpUplinkDataPlacement::Auto
            }
            xray_config::XhttpUplinkDataPlacement::Body => {
                xhttp::XhttpUplinkDataPlacement::Body
            }
            xray_config::XhttpUplinkDataPlacement::Cookie => {
                xhttp::XhttpUplinkDataPlacement::Cookie
            }
            xray_config::XhttpUplinkDataPlacement::Header => {
                xhttp::XhttpUplinkDataPlacement::Header
            }
        },
        uplink_data_key: settings.uplink_data_key.clone(),
        uplink_chunk_size: xhttp::XhttpRange {
            from: settings.uplink_chunk_size.from as u32,
            to: settings.uplink_chunk_size.to as u32,
        },
        no_grpc_header: settings.no_grpc_header,
        sc_max_each_post_bytes: xhttp::XhttpRange {
            from: settings.sc_max_each_post_bytes.from as u32,
            to: settings.sc_max_each_post_bytes.to as u32,
        },
        sc_min_posts_interval_ms: xhttp::XhttpRange {
            from: settings.sc_min_posts_interval_ms.from as u32,
            to: settings.sc_min_posts_interval_ms.to as u32,
        },
        sc_max_buffered_posts: settings.sc_max_buffered_posts,
        sc_stream_up_server_secs: xhttp::XhttpRange {
            from: settings.sc_stream_up_server_secs.from as u32,
            to: settings.sc_stream_up_server_secs.to as u32,
        },
        h2_stream_receive_window: settings.h2_stream_receive_window,
        xmux: xhttp::XhttpXmuxConfig {
            max_concurrency: settings.xmux.max_concurrency.from as i64,
            max_connections: settings.xmux.max_connections.from as i64,
            max_reuse_times: settings.xmux.c_max_reuse_times.from as i64,
            max_request_times: settings.xmux.h_max_request_times.from as i64,
            max_reusable_secs: settings.xmux.h_max_reusable_secs.from as i64,
            keep_alive_period_secs: settings.xmux.h_keep_alive_period_secs,
        },
    };
    XhttpConfig::normalize(input).map_err(|err| {
        CoreError::InvalidXhttpConfiguration(err.to_string())
    })
}

fn placement(p: xray_config::XhttpPlacement) -> xhttp::XhttpMetadataPlacement {
    match p {
        xray_config::XhttpPlacement::Path => xhttp::XhttpMetadataPlacement::Path,
        xray_config::XhttpPlacement::Cookie => xhttp::XhttpMetadataPlacement::Cookie,
        xray_config::XhttpPlacement::Header => xhttp::XhttpMetadataPlacement::Header,
        xray_config::XhttpPlacement::Query => xhttp::XhttpMetadataPlacement::Query,
    }
}

/// A carrier dialer for the pooled transports (gRPC, XHTTP): every fresh
/// connection they need is one security-layer dial of the outbound server.
#[derive(Debug)]
struct SecurityCarrierDialer {
    env: DialEnv,
    stream: StreamSettings,
    server: Target,
}

#[async_trait]
impl grpc::GrpcCarrierDialer for SecurityCarrierDialer {
    async fn dial(&self) -> Result<BoxedTransportStream, TransportError> {
        dial_security(&self.env, &self.stream, &self.server)
            .await
            .map_err(|err| match err {
                CoreError::Transport(transport) => transport,
                other => TransportError::Grpc(other.to_string()),
            })
    }
}

#[async_trait]
impl xhttp::XhttpCarrierDialer for SecurityCarrierDialer {
    async fn dial(&self) -> Result<BoxedTransportStream, TransportError> {
        dial_security(&self.env, &self.stream, &self.server)
            .await
            .map_err(|err| match err {
                CoreError::Transport(transport) => transport,
                other => TransportError::Xhttp(other.to_string()),
            })
    }
}

/// Converts a transport stream into the proxy crate's boxed stream type.
pub fn into_boxed(stream: BoxedTransportStream) -> BoxedStream {
    Box::pin(stream)
}

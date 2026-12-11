//! Carrier dialing: from a parsed outbound's stream settings to a connected
//! byte stream.
//!
//! DMcore 0.11.0 clean-room rewrite. The core owns dialing: it resolves the
//! server, opens the security layer (plain TCP, TLS/uTLS, REALITY) through
//! [`TransportDialer`], then applies the stream transport (WebSocket,
//! HTTPUpgrade, gRPC, XHTTP) from the transport crate's **flat** modules,
//! and hands the resulting carrier to the proxy outbound's `wrap`.
//!
//! mKCP and XDRIVE are dialled by [`dial_carrier`]: they own their
//! socket/session, so they are routed before the security layer — a
//! secured TCP carrier applied to them would be wrong (TLS-over-KCP
//! needs its own UDP socket; XDRIVE has no carrier at all, only a
//! storage session). MASQUE is still not dialled here: there is no
//! userspace TCP/IP stack over a [`masque`](xray_transport::masque)
//! tunnel in core-rs, so its arm in [`apply_transport`] fails closed
//! rather than silently mis-dialling. See [`DialError::UnsupportedTransport`].

use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use xray_config::{
    FragmentRange, GrpcSettings, HeaderCustomArg as ConfigHeaderCustomArg,
    HeaderCustomExpr as ConfigHeaderCustomExpr, HeaderCustomItem as ConfigHeaderCustomItem,
    HeaderCustomTcp as ConfigHeaderCustomTcp, HeaderCustomUdp as ConfigHeaderCustomUdp,
    HttpUpgradeSettings, KcpHeader as ConfigKcpHeader, KcpMask as ConfigKcpMask, KcpSettings,
    NoiseSegment as ConfigNoiseSegment, QuicBbrProfile, QuicCongestion, RealmIpMode,
    RealmMask, RealmScheme, RealitySettings, SalamanderMask, StreamSecurity, StreamSettings,
    StreamTransport, SudokuMask, TcpFragmentSettings, TlsSettings, UdpNoiseSettings,
    UdpSudoku, WebSocketSettings, XdnsMask, XdnsProtocol, XdriveService, XdriveSettings,
    XhttpMode, XhttpSettings, XhttpXmuxSettings, XicmpMask, XmcMask,
};
use xray_proxy::BoxedStream;
use xray_routing::{Target, TargetAddr};
use xray_transport::grpc::GrpcTransport;
use xray_transport::header_custom::{
    CustomArg, CustomExpr, CustomItem, HeaderCustomTcpConfig, HeaderCustomUdpConfig,
};
use xray_transport::hysteria::{
    GeckoPacketSize, HeaderCustomCarrier, SalamanderCarrier, SudokuCarrier,
};
use xray_transport::realm::{RealmConfig, RealmFamily, RealmScheme as TransportRealmScheme, RealmStunServer};
use xray_transport::sudoku::SudokuConfig;
use xray_transport::udp_noise::{NoiseRange, NoiseSegment, UdpNoiseConfig, UdpNoiseItem};
use xray_transport::xhttp::{XhttpHttpVersion, XhttpTransport};
use xray_transport::xmc::{XmcConfig, XmcProfile};
use xray_transport::xdns::{XdnsConfig, XdnsDomain, XdnsResolver};
use xray_transport::xicmp::XicmpConfig;
use xray_transport::{
    connect_httpupgrade, connect_websocket, grpc, xhttp, BoxedTransportStream, ConnectorConfig,
    DnsResolver, FragmentPackets, GrpcConfig, H3BbrProfile, H3Congestion, H3QuicConfig,
    HappyEyeballsConfig, KcpConfig, TcpFragmentConfig,
    HttpUpgradeConfig, RealityClientConfig, TlsClientConfig, TransportDialer, TransportError,
    TransportLayer, WebSocketConfig, XdriveConfig, XdriveHttpConfig, XdriveS3,
    XdriveStorageConfig, XdriveTemplate, XdriveTransport, XdriveTuning, XhttpConfig,
    XhttpConfigInput, XhttpEndpoint, XhttpScheme,
    XhttpTransport as PooledXhttpTransport, XhttpHttpVersion as PooledXhttpVersion,
    XhttpXmuxPolicy, keep_alive_for,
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

    /// A per-outbound clone of the shared transport dialer, with the
    /// stream's TCP masks applied: fragmentation, the `header-custom`
    /// handshake, `sudoku` and `xmc`. The shared dialer is `Clone`, so
    /// each outbound gets its own mask set without disturbing the others.
    /// Used by [`dial_security`]/[`dial_carrier`] — and through them by
    /// the pooled transports' [`SecurityCarrierDialer`].
    pub fn dialer_for(&self, stream: &StreamSettings) -> Result<Arc<TransportDialer>, CoreError> {
        let mut dialer = (*self.dialer).clone();
        if let Some(fragment) = &stream.tcp_fragment {
            let config = tcp_fragment_config(fragment).map_err(CoreError::Io)?;
            dialer = dialer.with_tcp_fragment(Arc::new(config));
        }
        if let Some(header_custom) = &stream.tcp_header_custom {
            dialer = dialer.with_tcp_header_custom(Arc::new(header_custom_tcp_config(
                header_custom,
            )));
        }
        if let Some(sudoku) = &stream.tcp_sudoku {
            dialer = dialer.with_tcp_sudoku(sudoku_config(sudoku));
        }
        if let Some(xmc) = &stream.tcp_xmc {
            let config = xmc_config(xmc).map_err(CoreError::Io)?;
            dialer = dialer.with_tcp_xmc(config);
        }
        Ok(Arc::new(dialer))
    }
}

/// Whether this stream's TLS selects HTTP/3: the ALPN list is exactly
/// `["h3"]` (the compat doc's selection rule — it is not an ALPN fallback
/// ladder). REALITY can never be H3: `h3_dial_material` rejects it.
fn is_h3(stream: &StreamSettings) -> bool {
    match &stream.security {
        StreamSecurity::Tls(tls) => tls.alpn.len() == 1 && tls.alpn[0] == "h3",
        _ => false,
    }
}

fn fragment_range(range: &FragmentRange) -> std::ops::RangeInclusive<u32> {
    range.from..=range.to
}

/// `tcpFragment` settings → the transport's fragment config. `packets`
/// defaults to `TlsHello` (what `TcpFragmentConfig::new` builds); only
/// `AllWrites` needs the extra call.
pub(crate) fn tcp_fragment_config(
    settings: &TcpFragmentSettings,
) -> io::Result<TcpFragmentConfig> {
    let lengths: Vec<_> = settings.lengths.iter().map(fragment_range).collect();
    let delays: Vec<_> = settings.delays_ms.iter().map(fragment_range).collect();
    let mut config = TcpFragmentConfig::new(lengths, delays, fragment_range(&settings.max_split))?;
    if matches!(
        settings.packets,
        xray_config::FragmentPackets::AllWrites
    ) {
        config = config.with_packets(FragmentPackets::AllWrites)?;
    }
    Ok(config)
}

fn clamp_u8(value: i32) -> u8 {
    value.clamp(0, u8::MAX as i32) as u8
}

/// `header-custom` (TCP) settings → the transport's handshake config.
/// The config's `errors` sequences have no transport field: the client
/// never answers an error sequence, it only checks the server's.
pub(crate) fn header_custom_tcp_config(
    settings: &ConfigHeaderCustomTcp,
) -> HeaderCustomTcpConfig {
    let map = |sequences: &[Vec<ConfigHeaderCustomItem>]| {
        sequences
            .iter()
            .map(|sequence| sequence.iter().map(custom_item).collect())
            .collect()
    };
    HeaderCustomTcpConfig {
        clients: map(&settings.clients),
        servers: map(&settings.servers),
    }
}

pub(crate) fn custom_item(item: &ConfigHeaderCustomItem) -> CustomItem {
    CustomItem {
        delay: item.delay,
        rand: item.rand,
        rand_range: (
            clamp_u8(item.rand_range.0),
            clamp_u8(item.rand_range.1),
        ),
        packet: item.packet.clone(),
        capture: item.capture.clone(),
        reuse: item.reuse.clone(),
        transform: item.transform.as_ref().map(custom_expr),
    }
}

pub(crate) fn custom_expr(expr: &ConfigHeaderCustomExpr) -> CustomExpr {
    CustomExpr {
        op: expr.op.clone(),
        args: expr.args.iter().map(custom_arg).collect(),
    }
}

pub(crate) fn custom_arg(arg: &ConfigHeaderCustomArg) -> CustomArg {
    match arg {
        ConfigHeaderCustomArg::Bytes(bytes) => CustomArg::Bytes(bytes.clone()),
        ConfigHeaderCustomArg::U64(value) => CustomArg::U64(*value),
        ConfigHeaderCustomArg::Reuse(name) => CustomArg::Reuse(name.clone()),
        ConfigHeaderCustomArg::Metadata(name) => CustomArg::Metadata(name.clone()),
        ConfigHeaderCustomArg::Transform(expr) => CustomArg::Transform(custom_expr(expr)),
    }
}

/// `sudoku` mask settings → the transport's table config.
pub(crate) fn sudoku_config(mask: &SudokuMask) -> Arc<SudokuConfig> {
    Arc::new(SudokuConfig {
        password: (*mask.password).clone(),
        ascii: mask.ascii.clone(),
        custom_table: mask.custom_table.clone(),
        custom_tables: mask.custom_tables.clone(),
        padding_min: mask.padding_min,
        padding_max: mask.padding_max,
    })
}

/// `xmc` mask settings → the transport's config. An empty `hostname`
/// keeps the mask's meaning: the handshake then sends the server's
/// address (see the `XmcMask` docs).
pub(crate) fn xmc_config(mask: &XmcMask) -> io::Result<Arc<XmcConfig>> {
    let profiles = mask
        .profiles
        .iter()
        .map(|profile| XmcProfile {
            username: profile.username.clone(),
            uuid: profile.uuid,
            textures_value: profile.textures_value.clone(),
            textures_signature: profile.textures_signature.clone(),
        })
        .collect();
    XmcConfig::new(mask.hostname.clone(), profiles, mask.password.as_str()).map(Arc::new)
}

/// `udpNoise` settings → the transport's noise config.
pub(crate) fn udp_noise_config(settings: &UdpNoiseSettings) -> UdpNoiseConfig {
    let range = |range: &FragmentRange| NoiseRange {
        from: range.from,
        to: range.to,
    };
    UdpNoiseConfig {
        items: settings
            .items
            .iter()
            .map(|item| UdpNoiseItem {
                packet: item.packet.clone(),
                random_length: range(&item.random_length),
                random_bytes: range(&item.random_bytes),
                delay_ms: range(&item.delay_ms),
                segments: item.segments.iter().map(noise_segment).collect(),
            })
            .collect(),
        reset_secs: range(&settings.reset_secs),
        before_salamander: settings.before_salamander,
    }
}

pub(crate) fn noise_segment(segment: &ConfigNoiseSegment) -> NoiseSegment {
    let range = |range: &FragmentRange| NoiseRange {
        from: range.from,
        to: range.to,
    };
    match segment {
        ConfigNoiseSegment::Bytes(bytes) => NoiseSegment::Bytes(bytes.clone()),
        ConfigNoiseSegment::Random(size) => NoiseSegment::Random(range(size)),
        ConfigNoiseSegment::RandomLetters(size) => NoiseSegment::RandomLetters(range(size)),
        ConfigNoiseSegment::RandomDigits(size) => NoiseSegment::RandomDigits(range(size)),
        ConfigNoiseSegment::Timestamp => NoiseSegment::Timestamp,
        ConfigNoiseSegment::Counter => NoiseSegment::Counter,
        ConfigNoiseSegment::Nonce => NoiseSegment::Nonce,
    }
}

/// `header-custom` (UDP) settings → the transport's prefix config.
pub(crate) fn header_custom_udp_config(
    settings: &ConfigHeaderCustomUdp,
) -> HeaderCustomUdpConfig {
    HeaderCustomUdpConfig {
        standalone: settings.standalone,
        client: settings.client.iter().map(custom_item).collect(),
        server: settings.server.iter().map(custom_item).collect(),
    }
}

/// `header-custom` (UDP) settings → the carrier, with its place among
/// the other UDP masks.
pub(crate) fn header_custom_udp_carrier(
    settings: &ConfigHeaderCustomUdp,
) -> HeaderCustomCarrier {
    HeaderCustomCarrier {
        config: Arc::new(header_custom_udp_config(settings)),
        before_salamander: settings.before_salamander,
        before_noise: settings.before_noise,
    }
}

/// `sudoku` (UDP) settings → the carrier, with its place among the
/// other UDP masks.
pub(crate) fn sudoku_carrier(settings: &UdpSudoku) -> SudokuCarrier {
    SudokuCarrier {
        config: sudoku_config(&settings.mask),
        before_salamander: settings.before_salamander,
        before_noise: settings.before_noise,
        before_header_custom: settings.before_header_custom,
    }
}

/// `xdns` mask settings → the transport's config.
pub(crate) fn xdns_config(mask: &XdnsMask) -> Arc<XdnsConfig> {
    Arc::new(XdnsConfig {
        domains: mask
            .domains
            .iter()
            .map(|domain| XdnsDomain {
                name: domain.name.clone(),
                len_limit: domain.len_limit,
                label_limit: domain.label_limit,
                types: domain.types.clone(),
                edns0: domain.edns0,
            })
            .collect(),
        resolvers: mask
            .resolvers
            .iter()
            .map(|resolver| match resolver.protocol {
                XdnsProtocol::Udp => XdnsResolver::Udp(vec![resolver.address]),
                XdnsProtocol::Tcp => XdnsResolver::Tcp(vec![resolver.address]),
            })
            .collect(),
        extra_poll: mask.extra_poll,
    })
}

/// `realm` mask settings → the transport's config. The rendezvous TLS
/// takes the rendezvous host as its server hint.
pub(crate) fn realm_config(mask: &RealmMask) -> Arc<RealmConfig> {
    Arc::new(RealmConfig {
        scheme: match mask.scheme {
            RealmScheme::Https => TransportRealmScheme::Https,
            RealmScheme::Http => TransportRealmScheme::Http,
        },
        host: mask.host.clone(),
        port_text: mask.port_text.clone(),
        port: mask.port,
        token: Arc::new(mask.token.clone()),
        id: mask.id.clone(),
        stun_servers: mask
            .stun_servers
            .iter()
            .map(|server| RealmStunServer {
                host: server.host.clone(),
                port_text: server.port_text.clone(),
                port: server.port,
            })
            .collect(),
        tls: mask.tls.as_ref().map(|tls| tls_client_config(tls, &mask.host)),
        family: match mask.ip_mode {
            RealmIpMode::Dual => RealmFamily::Dual,
            RealmIpMode::V4 => RealmFamily::V4,
            RealmIpMode::V6 => RealmFamily::V6,
        },
    })
}

/// `xicmp` mask settings → the transport's config.
pub(crate) fn xicmp_config(mask: &XicmpMask) -> Arc<XicmpConfig> {
    Arc::new(XicmpConfig {
        dgram: mask.dgram,
        ips: mask.ips.clone(),
    })
}

/// `salamander` mask settings → the carrier (password + Gecko sizes).
pub(crate) fn salamander_carrier(mask: &SalamanderMask) -> SalamanderCarrier {
    SalamanderCarrier {
        password: Arc::new(mask.password.clone()),
        gecko: mask
            .gecko_packet_size
            .as_ref()
            .and_then(|range| GeckoPacketSize::new(range.from as u16, range.to as u16)),
    }
}

/// `quicParams` (plus the stream's UDP masks and hop policy) → the
/// transport's H3 QUIC config. Starts from the transport default and
/// overrides only what the config names: a zero window/timeout keeps
/// the default, a zero max window means unbounded. `connection_id_len`
/// is the caller's: `Some(0)` for XDRIVE H3 (zero-length CIDs), `None`
/// elsewhere (the carrier's default).
pub(crate) fn h3_quic_config(
    stream: &StreamSettings,
    connection_id_len: Option<u8>,
) -> H3QuicConfig {
    let mut config = H3QuicConfig::default();
    if let Some(params) = &stream.quic_params {
        let bbr_profile = match params.bbr_profile {
            QuicBbrProfile::Conservative => H3BbrProfile::Conservative,
            QuicBbrProfile::Standard => H3BbrProfile::Standard,
            QuicBbrProfile::Aggressive => H3BbrProfile::Aggressive,
        };
        config.congestion = match params.congestion {
            QuicCongestion::Default => H3Congestion::from_bbr_profile(bbr_profile),
            QuicCongestion::Bbr => H3Congestion::from_bbr_profile(bbr_profile),
            QuicCongestion::Reno => H3Congestion::Reno,
            QuicCongestion::Brutal => H3Congestion::Brutal {
                up_bytes_per_second: params.brutal_up_bytes_per_sec,
                bbr_profile,
            },
            QuicCongestion::ForceBrutal => H3Congestion::ForceBrutal {
                bytes_per_second: params.brutal_up_bytes_per_sec,
            },
        };
        if params.init_stream_receive_window != 0 {
            config.initial_stream_receive_window = params.init_stream_receive_window;
        }
        if params.max_stream_receive_window != 0 {
            config.max_stream_receive_window = Some(params.max_stream_receive_window);
        }
        if params.init_connection_receive_window != 0 {
            config.initial_connection_receive_window = params.init_connection_receive_window;
        }
        if params.max_connection_receive_window != 0 {
            config.max_connection_receive_window = Some(params.max_connection_receive_window);
        }
        if params.max_idle_timeout_secs != 0 {
            config.max_idle_timeout =
                Duration::from_secs(params.max_idle_timeout_secs.max(0) as u64);
        }
        if params.keep_alive_period_secs > 0 {
            config.keep_alive_interval =
                Some(Duration::from_secs(params.keep_alive_period_secs as u64));
        }
        if params.max_incoming_streams > 0 {
            config.max_incoming_bidirectional_streams = params.max_incoming_streams as u64;
        }
        config.disable_path_mtu_discovery = params.disable_path_mtu_discovery;
        config.disable_gso = params.disable_gso;
        config.brutal_disable_loss_compensation = params.brutal_disable_loss_compensation;
        config.debug = params.debug;
        config.chrome_parrot = !params.disable_chrome_parrot;
        // `disable_stateless_reset` has no H3QuicConfig field (quinn's
        // reset behaviour stands), and `brutal_down_bytes_per_sec` is
        // announced by a Hysteria server, not configured.
        config.udp_hop = super::hysteria_udp_hop_config(stream);
    }
    config.udp_noise = stream.udp_noise.as_ref().map(udp_noise_config);
    config.udp_header_custom = stream
        .udp_header_custom
        .as_ref()
        .map(header_custom_udp_carrier);
    config.udp_sudoku = stream.udp_sudoku.as_ref().map(sudoku_carrier);
    config.udp_xdns = stream.udp_xdns.as_ref().map(xdns_config);
    config.udp_realm = stream.udp_realm.as_ref().map(realm_config);
    config.udp_xicmp = stream.udp_xicmp.as_ref().map(xicmp_config);
    config.udp_salamander = stream.udp_salamander.as_ref().map(salamander_carrier);
    config.connection_id_len = connection_id_len;
    config
}

/// `xmux` settings → the dialer's (pooled-transport) xmux policy. The
/// config ranges are signed; the transport's are not — a negative bound
/// clamps to zero (disabled), matching the dialer's "zero or less
/// disables that bound".
pub(crate) fn xhttp_xmux_policy(settings: &XhttpXmuxSettings) -> XhttpXmuxPolicy {
    let range = |range: &xray_config::XhttpRange| xhttp::XhttpRange {
        from: u32::try_from(range.from).unwrap_or(0),
        to: u32::try_from(range.to).unwrap_or(0),
    };
    XhttpXmuxPolicy {
        max_concurrency: range(&settings.max_concurrency),
        max_connections: range(&settings.max_connections),
        c_max_reuse_times: range(&settings.c_max_reuse_times),
        h_max_request_times: range(&settings.h_max_request_times),
        h_max_reusable_secs: range(&settings.h_max_reusable_secs),
        h_keep_alive_period_secs: settings.h_keep_alive_period_secs,
    }
}

fn invalid_input(message: impl Into<String>) -> CoreError {
    CoreError::Io(io::Error::new(io::ErrorKind::InvalidInput, message.into()))
}

/// `kcpSettings` + the stream's UDP masks → the transport's mKCP
/// config. A mask that names settings the stream does not carry (a
/// `header-custom`/`sudoku`/`salamander` entry with no matching
/// `finalmask.udp` settings) is a config error, not a silent default.
pub(crate) fn kcp_config(
    settings: &KcpSettings,
    stream: &StreamSettings,
) -> Result<Arc<KcpConfig>, CoreError> {
    let mut masks = Vec::with_capacity(settings.masks.len());
    for mask in &settings.masks {
        masks.push(match mask {
            ConfigKcpMask::Original => xray_transport::KcpMask::Original,
            ConfigKcpMask::Aes128Gcm(password) => {
                xray_transport::KcpMask::Aes128Gcm(password.clone())
            }
            ConfigKcpMask::Header(header) => {
                xray_transport::KcpMask::Header(match header {
                    ConfigKcpHeader::Dns(domain) => {
                        xray_transport::KcpHeader::Dns(domain.clone())
                    }
                    ConfigKcpHeader::Dtls => xray_transport::KcpHeader::Dtls,
                    ConfigKcpHeader::Srtp => xray_transport::KcpHeader::Srtp,
                    ConfigKcpHeader::Utp => xray_transport::KcpHeader::Utp,
                    ConfigKcpHeader::Wechat => xray_transport::KcpHeader::Wechat,
                    ConfigKcpHeader::Wireguard => xray_transport::KcpHeader::Wireguard,
                })
            }
            ConfigKcpMask::Noise => xray_transport::KcpMask::Noise,
            ConfigKcpMask::HeaderCustom => {
                let Some(header_custom) = &stream.udp_header_custom else {
                    return Err(invalid_input(
                        "kcp mask header-custom needs udpHeaderCustom settings",
                    ));
                };
                xray_transport::KcpMask::HeaderCustom(Arc::new(header_custom_udp_config(
                    header_custom,
                )))
            }
            ConfigKcpMask::Sudoku => {
                let Some(sudoku) = &stream.udp_sudoku else {
                    return Err(invalid_input(
                        "kcp mask sudoku needs udpSudoku settings",
                    ));
                };
                xray_transport::KcpMask::Sudoku(sudoku_config(&sudoku.mask))
            }
            ConfigKcpMask::Salamander => {
                let Some(salamander) = &stream.udp_salamander else {
                    return Err(invalid_input(
                        "kcp mask salamander needs udpSalamander settings",
                    ));
                };
                xray_transport::KcpMask::Salamander(salamander.password.clone())
            }
        });
    }
    Ok(Arc::new(KcpConfig {
        mtu: settings.mtu,
        tti: settings.tti,
        uplink_capacity: settings.uplink_capacity,
        downlink_capacity: settings.downlink_capacity,
        cwnd_multiplier: settings.cwnd_multiplier,
        max_sending_window: settings.max_sending_window,
        masks,
        noise: stream.udp_noise.as_ref().map(udp_noise_config),
        xdns: stream.udp_xdns.as_ref().map(xdns_config),
        realm: stream.udp_realm.as_ref().map(realm_config),
        xicmp: stream.udp_xicmp.as_ref().map(xicmp_config),
    }))
}

/// The storage HTTP config for an XDRIVE outbound: the stream's TLS —
/// or Xray-core's default (a Chrome hello offering `h2` and
/// `http/1.1`) when the stream carries none — plus fronting, xmux,
/// keepalive and, for ALPN exactly `["h3"]`, the masked-QUIC config
/// with zero-length connection IDs.
fn xdrive_http_config(
    settings: &XdriveSettings,
    stream: &StreamSettings,
) -> Result<XdriveHttpConfig, CoreError> {
    let tls = match &stream.security {
        StreamSecurity::Tls(tls) => tls_client_config(tls, ""),
        StreamSecurity::None => TlsClientConfig {
            server_name: String::new(),
            allow_insecure: false,
            pinned_peer_cert_sha256: Vec::new(),
            verify_peer_cert_by_name: Vec::new(),
            alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
            fingerprint: None,
            ech_config_list: None,
            ech_dialer_proxy: None,
            enable_session_resumption: None,
            cipher_suites: Vec::new(),
            curve_preferences: Vec::new(),
        },
        StreamSecurity::Reality(_) => {
            return Err(CoreError::InvalidXdriveConfiguration(
                "xdrive storage cannot ride on REALITY".to_owned(),
            ));
        }
    };
    let h3 = if is_h3(stream) {
        Some(h3_quic_config(stream, Some(0)))
    } else {
        None
    };
    Ok(XdriveHttpConfig {
        tls,
        fronting: settings.fronting.clone(),
        xmux: xhttp_xmux_policy(&settings.xmux),
        keep_alive: keep_alive_for(settings.xmux.h_keep_alive_period_secs),
        h3,
    })
}

/// `xdriveSettings` → the transport's storage config. Secrets arrive in
/// the compat doc's order: S3 `[AccessKeyID, SecretAccessKey, optional
/// SessionToken]`, Google Drive exactly
/// `[ClientID, ClientSecret, RefreshToken]`.
pub(crate) fn xdrive_config(
    settings: &XdriveSettings,
    stream: &StreamSettings,
) -> Result<XdriveConfig, CoreError> {
    let http = xdrive_http_config(settings, stream)?;
    let storage = match settings.service {
        XdriveService::Local => XdriveStorageConfig::Local {
            folder: settings.remote_folder.clone(),
        },
        XdriveService::S3 => {
            let Some(s3) = &settings.s3 else {
                return Err(CoreError::InvalidXdriveConfiguration(
                    "xdrive s3 service needs s3 settings".to_owned(),
                ));
            };
            if settings.secrets.len() < 2 {
                return Err(CoreError::InvalidXdriveConfiguration(
                    "xdrive s3 service needs at least access key and secret key".to_owned(),
                ));
            }
            XdriveStorageConfig::S3 {
                s3: XdriveS3 {
                    endpoint: s3.endpoint.clone(),
                    region: s3.region.clone(),
                    bucket: s3.bucket.clone(),
                    path_style: s3.path_style,
                    remote_folder: settings.remote_folder.clone(),
                    access_key: settings.secrets[0].clone(),
                    secret_key: settings.secrets[1].clone(),
                    session_token: settings.secrets.get(2).cloned(),
                },
                http,
            }
        }
        XdriveService::Template => {
            let Some(template) = &settings.template else {
                return Err(CoreError::InvalidXdriveConfiguration(
                    "xdrive template service needs a template".to_owned(),
                ));
            };
            XdriveStorageConfig::Template {
                template: XdriveTemplate {
                    template: template.clone(),
                    folder: settings.remote_folder.clone(),
                    secrets: settings.secrets.clone(),
                },
                http,
            }
        }
        XdriveService::GoogleDrive => {
            if settings.secrets.len() != 3 {
                return Err(CoreError::InvalidXdriveConfiguration(
                    "xdrive google-drive service needs exactly client id, client secret and refresh token"
                        .to_owned(),
                ));
            }
            XdriveStorageConfig::GoogleDrive {
                folder: settings.remote_folder.clone(),
                secrets: settings.secrets.clone(),
                http,
            }
        }
        XdriveService::Unset => {
            return Err(CoreError::InvalidXdriveConfiguration(
                "xdrive service is not set".to_owned(),
            ));
        }
    };
    Ok(XdriveConfig {
        storage,
        tuning: XdriveTuning {
            segment_bytes: settings.segment_bytes,
            flush_interval_ms: settings.flush_interval_ms,
            poll_interval_ms: settings.poll_interval_ms,
            max_poll_interval_ms: settings.max_poll_interval_ms,
            session_ttl_seconds: settings.session_ttl_seconds,
            concurrency: settings.concurrency,
            eager_window_ms: settings.eager_window_ms,
            hole_timeout_ms: settings.hole_timeout_ms,
        },
    })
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
        cipher_suites: tls.cipher_suites.clone(),
        curve_preferences: tls.curve_preferences.clone(),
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
    let dialer = env.dialer_for(stream)?;
    dialer
        .connect_resolved(&connector, server, candidates, happy.as_ref())
        .await
        .map_err(transport_error)
}

/// Dials a full carrier for an outbound server: security layer + stream
/// transport. The returned stream is ready for the proxy outbound's `wrap`.
/// mKCP and XDRIVE are routed before the security layer: they own their
/// socket/session, so an already-secured TCP carrier would be wrong for
/// them (TLS-over-KCP needs its own UDP socket; XDRIVE has no carrier at
/// all, only a storage session).
pub async fn dial_carrier(
    env: &DialEnv,
    stream: &StreamSettings,
    server: &Target,
) -> Result<BoxedStream, CoreError> {
    if let StreamTransport::Kcp(settings) = &stream.transport {
        return dial_kcp(env, stream, server, settings, None).await;
    }
    if let StreamTransport::Xdrive(settings) = &stream.transport {
        return dial_xdrive(env, stream, settings).await;
    }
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
    if let StreamTransport::Kcp(settings) = &stream.transport {
        return dial_kcp(env, stream, server, settings, Some(candidates)).await;
    }
    if let StreamTransport::Xdrive(settings) = &stream.transport {
        return dial_xdrive(env, stream, settings).await;
    }
    let carrier = dial_security_with_candidates(env, stream, server, candidates).await?;
    apply_transport(env, stream, server, carrier).await
}

/// An mKCP stream: its own UDP socket, with TLS on it as Xray-core's
/// `DialKCP` puts it. REALITY never rides on mKCP, and a chain cannot
/// carry its UDP — both are refused inside `connect_kcp`.
async fn dial_kcp(
    env: &DialEnv,
    stream: &StreamSettings,
    server: &Target,
    settings: &KcpSettings,
    candidates: Option<&[SocketAddr]>,
) -> Result<BoxedStream, CoreError> {
    let config = kcp_config(settings, stream)?;
    let hint = server_hint(&server.addr);
    let connector = connector_config(&stream.security, &hint)?;
    let resolved;
    let candidates = match candidates {
        Some(candidates) => candidates,
        None => {
            resolved = resolve_server(&env.resolver, &server.addr, server.port).await?;
            &resolved
        }
    };
    let happy = happy_eyeballs(stream);
    let dialer = env.dialer_for(stream)?;
    dialer
        .connect_stream(
            &connector,
            &TransportLayer::Kcp(config),
            server,
            candidates,
            happy.as_ref(),
        )
        .await
        .map_err(transport_error)
        .map(into_boxed)
}

/// An XDRIVE stream: a session in a storage. The outbound's server
/// address plays no part — the storage is where both ends meet.
async fn dial_xdrive(
    env: &DialEnv,
    stream: &StreamSettings,
    settings: &XdriveSettings,
) -> Result<BoxedStream, CoreError> {
    let transport = XdriveTransport::new(xdrive_config(settings, stream)?);
    let dialer = env.dialer_for(stream)?;
    transport
        .open_stream(&dialer)
        .await
        .map_err(transport_error)
        .map(into_boxed)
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
            let tls = !matches!(stream.security, StreamSecurity::None);
            // H3 when the TLS ALPN is exactly ["h3"]: the flat engine
            // errors on H3, so the pooled transport dials it — its
            // `open_stream` opens the QUIC session itself, through the
            // same masked-QUIC carrier the H2/H1 path never needs.
            if tls && is_h3(stream) {
                let connector = connector_config(&stream.security, &hint)?;
                let candidates = resolve_server(&env.resolver, &server.addr, server.port).await?;
                let happy = happy_eyeballs(stream);
                let host = xhttp_host(settings, &stream.security, &hint);
                let config = xhttp_config(settings, &stream.security)?;
                let endpoint = XhttpEndpoint::new(XhttpScheme::Https, host)
                    .map_err(|err| CoreError::InvalidXhttpConfiguration(err.to_string()))?;
                let quic = h3_quic_config(stream, None);
                let transport = PooledXhttpTransport::new_with_h3_quic(
                    config,
                    endpoint,
                    PooledXhttpVersion::Http3,
                    xhttp_xmux_policy(&settings.xmux),
                    quic,
                )
                .map_err(transport_error)?;
                let dialer = env.dialer_for(stream)?;
                let stream = dialer
                    .connect_stream(
                        &connector,
                        &TransportLayer::Xhttp(transport),
                        server,
                        &candidates,
                        happy.as_ref(),
                    )
                    .await
                    .map_err(transport_error)?;
                return Ok(into_boxed(stream));
            }
            let dialer = Arc::new(SecurityCarrierDialer {
                env: env.clone(),
                stream: stream.clone(),
                server: server.clone(),
            });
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
        // A proxy chain already produced a secured TCP carrier: mKCP
        // needs its own UDP socket and XDRIVE needs a storage session,
        // so neither can be applied on top of one. Both are dialled in
        // `dial_carrier` instead.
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

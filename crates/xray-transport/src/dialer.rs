use std::{fmt, io, net::SocketAddr, sync::Arc};

use tokio::io::AsyncWriteExt;

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use rand::rngs::OsRng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;

use crate::grpc::{
    GrpcCarrierDialer as FlatGrpcCarrierDialer, GrpcConfig, GrpcTransport as FlatGrpcTransport,
};
use crate::happy_eyeballs::{
    connect_tcp_dual_stack_with_peer, connect_tcp_happy_eyeballs_with_peer,
};
use crate::kcp::KcpConfig;
use crate::quic::{H3Congestion, H3QuicConfig};
use crate::quic_carrier::{
    connect_quic_transport_candidates, move_udp_carrier, CarrierSocket, H3ConnectConfig,
};
use crate::utls_tls::TlsAlpnPolicy;
use crate::websocket::{connect_httpupgrade, connect_websocket, HttpUpgradeConfig, WebSocketConfig};
use crate::xdrive::{keep_alive_for, XdriveTransport};
use crate::xhttp::{
    generate_session_id, XhttpCarrierDialer as FlatXhttpCarrierDialer, XhttpConfig,
    XhttpEndpoint, XhttpHttpVersion as FlatXhttpHttpVersion, XhttpMode, XhttpRange,
    XhttpTransport as FlatXhttpTransport, XhttpXmuxConfig, XmuxPool as FlatXmuxPool,
};
use crate::{
    canonicalize_socket_addr, connect_tcp_stream, connect_tcp_target, BoxedTransportStream,
    ConnectorConfig, HappyEyeballsConfig, RealityRuntimeEngine, RealityTlsEngine, RecordResolver,
    ResolvedTcpConnector, RouteProbe, RustlsRealityTlsSessionProvider, SocketOptions,
    SocketOptionsProtector, SocketOptionsReport, SocketProtector, SystemRecordResolver,
    SystemRouteProbe, TlsClientConfig, TlsConnector, TransportError, TransportStream,
};
use xray_routing::{Target, TargetAddr};

#[derive(Clone)]
pub struct TransportDialer {
    tls: TlsConnector,
    reality: Option<Arc<dyn RealityTlsEngine>>,
    /// The protector every socket this dialer opens goes through: the
    /// platform's, wrapped with `socket_options` when there are some.
    socket_protector: Option<Arc<dyn SocketProtector>>,
    /// The platform's own protector, which socket options wrap.
    platform_protector: Option<Arc<dyn SocketProtector>>,
    socket_options: Option<Arc<SocketOptions>>,
    socket_options_report: Option<SocketOptionsReport>,
    resolved_tcp_connector: Option<Arc<dyn ResolvedTcpConnector>>,
    tcp_fragment: Option<Arc<crate::TcpFragmentConfig>>,
    /// What most dialers leave unset, behind one pointer: every open future
    /// holds dialers.
    replaced: Option<Arc<Replaced>>,
    network_changes: crate::NetworkChanges,
}

/// What [`TransportDialer::with_route_probe`],
/// [`TransportDialer::with_record_resolver`],
/// [`TransportDialer::with_tcp_header_custom`],
/// [`TransportDialer::with_tcp_sudoku`] and [`TransportDialer::with_tcp_xmc`]
/// set.
#[derive(Clone, Default)]
struct Replaced {
    route_probe: Option<Arc<dyn RouteProbe>>,
    record_resolver: Option<Arc<dyn RecordResolver>>,
    tcp_header_custom: Option<Arc<crate::header_custom::HeaderCustomTcpConfig>>,
    tcp_sudoku: Option<Arc<crate::sudoku::SudokuConfig>>,
    tcp_xmc: Option<Arc<crate::xmc::XmcConfig>>,
    realm_resolver: Option<Arc<dyn crate::DnsResolver>>,
}

#[derive(Clone)]
pub(crate) struct H3DialMaterial {
    pub(crate) server_name: String,
    pub(crate) tls_config: Arc<rustls::ClientConfig>,
    pub(crate) socket_protector: Option<Arc<dyn SocketProtector>>,
    pub(crate) network_changes: crate::NetworkChanges,
}

impl fmt::Debug for TransportDialer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TransportDialer")
            .field("tls", &self.tls)
            .field("reality_engine", &self.reality.is_some())
            .field("socket_protector", &self.socket_protector.is_some())
            .field("socket_options", &self.socket_options)
            .field(
                "resolved_tcp_connector",
                &self.resolved_tcp_connector.is_some(),
            )
            .field(
                "route_probe",
                &self
                    .replaced
                    .as_ref()
                    .and_then(|replaced| replaced.route_probe.as_ref()),
            )
            .field(
                "record_resolver",
                &self
                    .replaced
                    .as_ref()
                    .is_some_and(|replaced| replaced.record_resolver.is_some()),
            )
            .finish()
    }
}

impl TransportDialer {
    pub fn system() -> Result<Self, TransportError> {
        Self::system_with_socket_protector(None)
    }

    pub fn system_with_socket_protector(
        socket_protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<Self, TransportError> {
        let tls = match socket_protector.clone() {
            Some(protector) => TlsConnector::system()?.with_socket_protector(protector),
            None => TlsConnector::system()?,
        };
        let mut reality =
            RealityRuntimeEngine::new(Arc::new(RustlsRealityTlsSessionProvider::new()));
        if let Some(protector) = socket_protector.clone() {
            reality = reality.with_socket_protector(protector);
        }

        Ok(Self {
            tls,
            reality: Some(Arc::new(reality)),
            socket_protector: socket_protector.clone(),
            platform_protector: socket_protector,
            socket_options: None,
            socket_options_report: None,
            resolved_tcp_connector: None,
            tcp_fragment: None,
            replaced: None,
            network_changes: crate::NetworkChanges::default(),
        })
    }

    pub fn with_tls_connector(tls: TlsConnector) -> Self {
        let socket_protector = tls.socket_protector_arc();
        Self {
            tls,
            reality: None,
            socket_protector: socket_protector.clone(),
            platform_protector: socket_protector,
            socket_options: None,
            socket_options_report: None,
            resolved_tcp_connector: None,
            tcp_fragment: None,
            replaced: None,
            network_changes: crate::NetworkChanges::default(),
        }
    }

    /// Answers the SRV and TXT lookups of `addressPortStrategy` in place of
    /// Go's resolver.
    pub fn with_record_resolver(mut self, resolver: Arc<dyn RecordResolver>) -> Self {
        Arc::make_mut(self.replaced.get_or_insert_with(Default::default)).record_resolver =
            Some(resolver);
        self
    }

    /// The resolver for `addressPortStrategy` lookups: the one set with
    /// [`Self::with_record_resolver`], else Go's behind this dialer's
    /// protector, the outbound's `sockopt` included: a `mark` or an
    /// `interface` that keeps the outbound out of a tunnel keeps its lookup
    /// out of it too.
    pub fn record_resolver(&self) -> Arc<dyn RecordResolver> {
        match self
            .replaced
            .as_ref()
            .and_then(|replaced| replaced.record_resolver.as_ref())
        {
            Some(resolver) => Arc::clone(resolver),
            None => Arc::new(SystemRecordResolver::new(self.socket_protector.clone())),
        }
    }

    /// Resolves the STUN servers' and rendezvous's names of a `realm`
    /// mask, as the outbound's server name is resolved.
    pub fn with_realm_resolver(mut self, resolver: Arc<dyn crate::DnsResolver>) -> Self {
        Arc::make_mut(self.replaced.get_or_insert_with(Default::default)).realm_resolver =
            Some(resolver);
        self
    }

    /// What a `realm` mask's introduction takes from this dialer: the
    /// resolver set with [`Self::with_realm_resolver`], else the platform's,
    /// and this dialer's socket protection, the outbound's `sockopt`
    /// included, which its connection to the rendezvous goes through as the
    /// punched socket does.
    pub fn realm_env(&self) -> crate::realm::RealmEnv {
        crate::realm::RealmEnv {
            resolver: self
                .replaced
                .as_ref()
                .and_then(|replaced| replaced.realm_resolver.clone())
                .unwrap_or_else(|| Arc::new(crate::SystemDnsResolver)),
            tls: self.tls.clone(),
            protector: self.socket_protector.clone(),
        }
    }

    /// The signal this dialer's QUIC connections follow to a fresh socket
    /// when the OS network changes. Every dialer made from this one shares
    /// it, so one [`crate::NetworkChanges::notify`] reaches them all.
    pub fn network_changes(&self) -> &crate::NetworkChanges {
        &self.network_changes
    }

    pub fn with_reality_engine(mut self, reality: Arc<dyn RealityTlsEngine>) -> Self {
        self.reality = Some(reality);
        self
    }

    pub fn with_socket_protector(mut self, protector: Arc<dyn SocketProtector>) -> Self {
        self.platform_protector = Some(protector);
        self.rewrap_socket_protector()
    }

    /// Applies `options` to every socket this dialer opens, after the
    /// platform's protection and in place of any options set before.
    pub fn with_socket_options(mut self, options: Arc<SocketOptions>) -> Self {
        self.socket_options = Some(options);
        self.rewrap_socket_protector()
    }

    /// Receives each socket option that failed without failing its dial.
    pub fn with_socket_options_report(mut self, report: SocketOptionsReport) -> Self {
        self.socket_options_report = Some(report);
        self.rewrap_socket_protector()
    }

    /// The options set with [`Self::with_socket_options`].
    pub fn socket_options(&self) -> Option<&Arc<SocketOptions>> {
        self.socket_options.as_ref()
    }

    fn rewrap_socket_protector(mut self) -> Self {
        let protector = match &self.socket_options {
            Some(options) => Some(Arc::new(SocketOptionsProtector::new(
                self.platform_protector.clone(),
                Arc::clone(options),
                self.socket_options_report.clone(),
            )) as Arc<dyn SocketProtector>),
            None => self.platform_protector.clone(),
        };
        if let Some(protector) = &protector {
            self.tls = self.tls.with_socket_protector(Arc::clone(protector));
        }
        self.socket_protector = protector;
        self
    }

    pub fn with_resolved_tcp_connector(mut self, connector: Arc<dyn ResolvedTcpConnector>) -> Self {
        self.resolved_tcp_connector = Some(connector);
        self
    }

    pub fn with_tcp_fragment(mut self, config: Arc<crate::TcpFragmentConfig>) -> Self {
        self.tcp_fragment = Some(config);
        self
    }

    /// Runs this `header-custom` handshake on every TCP carrier as soon as it
    /// connects, before the fragment mask, TLS or REALITY.
    pub fn with_tcp_header_custom(
        mut self,
        config: Arc<crate::header_custom::HeaderCustomTcpConfig>,
    ) -> Self {
        Arc::make_mut(self.replaced.get_or_insert_with(Default::default)).tcp_header_custom =
            Some(config);
        self
    }

    fn tcp_header_custom(&self) -> Option<&crate::header_custom::HeaderCustomTcpConfig> {
        self.replaced
            .as_ref()
            .and_then(|replaced| replaced.tcp_header_custom.as_deref())
    }

    /// Wraps every TCP carrier in the `sudoku` mask as soon as it connects,
    /// outside the `header-custom` handshake, the fragment mask, TLS and
    /// REALITY.
    pub fn with_tcp_sudoku(mut self, config: Arc<crate::sudoku::SudokuConfig>) -> Self {
        Arc::make_mut(self.replaced.get_or_insert_with(Default::default)).tcp_sudoku = Some(config);
        self
    }

    fn tcp_sudoku(&self) -> Option<&crate::sudoku::SudokuConfig> {
        self.replaced
            .as_ref()
            .and_then(|replaced| replaced.tcp_sudoku.as_deref())
    }

    /// Logs every TCP carrier in through the `xmc` mask as soon as it
    /// connects, outside the `header-custom` handshake, the fragment mask,
    /// TLS and REALITY.
    pub fn with_tcp_xmc(mut self, config: Arc<crate::xmc::XmcConfig>) -> Self {
        Arc::make_mut(self.replaced.get_or_insert_with(Default::default)).tcp_xmc = Some(config);
        self
    }

    fn tcp_xmc(&self) -> Option<&crate::xmc::XmcConfig> {
        self.replaced
            .as_ref()
            .and_then(|replaced| replaced.tcp_xmc.as_deref())
    }

    /// Whether a mask that transforms every byte, `sudoku` or `xmc`, sits
    /// outermost on the wire.
    fn has_wire_mask(&self) -> bool {
        self.tcp_sudoku().is_some() || self.tcp_xmc().is_some()
    }

    /// A connected carrier, whose remote end is `remote`, in the mask the
    /// TCP mask list puts outside the `header-custom` handshake: `sudoku` or
    /// `xmc`, when one is set.
    async fn wire_carrier(
        &self,
        stream: BoxedTransportStream,
        remote: SocketAddr,
    ) -> Result<BoxedTransportStream, TransportError> {
        if let Some(config) = self.tcp_sudoku() {
            return Ok(Box::new(
                crate::sudoku::SudokuStream::new(stream, config).map_err(TransportError::Tcp)?,
            ));
        }
        if let Some(config) = self.tcp_xmc() {
            return Ok(Box::new(
                crate::xmc::connect(stream, config, remote)
                    .await
                    .map_err(TransportError::Tcp)?,
            ));
        }
        Ok(stream)
    }

    /// This dialer with its own sockets instead of the outbound that
    /// [`Self::with_resolved_tcp_connector`] carried TCP through.
    pub fn without_resolved_tcp_connector(mut self) -> Self {
        self.resolved_tcp_connector = None;
        self
    }

    pub fn socket_protector(&self) -> Option<&dyn SocketProtector> {
        self.socket_protector.as_deref()
    }

    /// Replaces the system's route probe, as a test or a platform that knows
    /// its routes better may.
    pub fn with_route_probe(mut self, probe: Arc<dyn RouteProbe>) -> Self {
        Arc::make_mut(self.replaced.get_or_insert_with(Default::default)).route_probe = Some(probe);
        self
    }

    /// The probe that reports which address families the system has a route
    /// for: the one set with [`Self::with_route_probe`], or a new
    /// [`SystemRouteProbe`] whose sockets this dialer protects. Keep the
    /// returned probe; its result is cached.
    pub fn route_probe(&self) -> Arc<dyn RouteProbe> {
        self.replaced
            .as_ref()
            .and_then(|replaced| replaced.route_probe.clone())
            .unwrap_or_else(|| {
                Arc::new(SystemRouteProbe::new(self.socket_protector.clone()))
                    as Arc<dyn RouteProbe>
            })
    }

    /// Whether TCP carriers go through another outbound (`dialerProxy`)
    /// instead of a direct socket.
    pub fn carries_tcp_through_outbound(&self) -> bool {
        self.resolved_tcp_connector.is_some()
    }

    /// The same trust policy and socket protector used by this dialer.
    pub fn tls_connector(&self) -> &TlsConnector {
        &self.tls
    }

    pub fn socket_protector_arc(&self) -> Option<Arc<dyn SocketProtector>> {
        self.socket_protector.clone()
    }

    /// The TLS material of an HTTP/3 dial, with Xray's ChromeParrot
    /// ClientHello when `chrome_parrot` is set.
    pub(crate) fn h3_dial_material(
        &self,
        config: &ConnectorConfig,
        chrome_parrot: bool,
    ) -> Result<H3DialMaterial, TransportError> {
        if self.tcp_fragment.is_some() {
            return Err(TransportError::UnsupportedConnectorConfig(
                "TCP fragmentation over QUIC",
            ));
        }
        if self.resolved_tcp_connector.is_some() {
            return Err(TransportError::UnsupportedChainedTransport("XHTTP HTTP/3"));
        }
        match config {
            ConnectorConfig::Tls(tls) => Ok(H3DialMaterial {
                server_name: tls.server_name.clone(),
                tls_config: self.tls.h3_client_config_for(tls, b"h3", chrome_parrot)?,
                socket_protector: self.socket_protector.clone(),
                network_changes: self.network_changes.clone(),
            }),
            ConnectorConfig::Tcp => Err(TransportError::UnsupportedHttp3Security("TCP")),
            ConnectorConfig::Reality(_) => Err(TransportError::UnsupportedHttp3Security("REALITY")),
        }
    }

    pub async fn connect(
        &self,
        config: &ConnectorConfig,
        target: &Target,
    ) -> Result<BoxedTransportStream, TransportError> {
        if self.tcp_fragment.is_some() {
            let address = match &target.addr {
                TargetAddr::Ip(ip) => SocketAddr::new(*ip, target.port),
                TargetAddr::Domain(domain) => return Err(TransportError::NeedsDns(domain.clone())),
            };
            return self
                .connect_resolved(config, target, &[address], None)
                .await;
        }
        match config {
            ConnectorConfig::Tcp => Ok(Box::new(
                connect_tcp_target(target, self.socket_protector.as_deref()).await?,
            )),
            ConnectorConfig::Tls(tls_config) => self.tls.connect(target, tls_config).await,
            ConnectorConfig::Reality(reality_config) => match &self.reality {
                Some(reality) => reality.connect(reality_config, target).await,
                None => Err(TransportError::UnsupportedConnectorConfig("reality")),
            },
        }
    }

    /// Dials through the security layer, then applies the stream transport.
    ///
    /// The candidate race and the REALITY preconnect stay entirely inside
    /// [`connect_resolved`](Self::connect_resolved), which is why every arm
    /// below reaches it rather than opening a socket of its own — a socket
    /// opened anywhere else misses Android's `VpnService.protect(fd)`.
    ///
    /// gRPC and XHTTP are the arms that do not dial *first*. Their flows may
    /// share an HTTP connection, so whether this call needs a socket at all is
    /// a question only their pools can answer. Both receive this dialer and
    /// ask through `connect_resolved_with_alpn_policy` when they need one.
    pub async fn connect_stream(
        &self,
        config: &ConnectorConfig,
        transport: &TransportLayer,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, TransportError> {
        match transport {
            TransportLayer::Raw => {
                self.connect_resolved_with_alpn_policy(
                    config,
                    original_target,
                    candidates,
                    happy_eyeballs,
                    TlsAlpnPolicy::Raw,
                )
                .await
            }
            TransportLayer::WebSocket(websocket) => {
                let stream = connect_websocket(
                    self.connect_resolved_with_alpn_policy(
                        config,
                        original_target,
                        candidates,
                        happy_eyeballs,
                        TlsAlpnPolicy::Http1Upgrade,
                    )
                    .await?,
                    websocket.clone(),
                )
                .await?;
                Ok(Box::new(stream) as BoxedTransportStream)
            }
            TransportLayer::HttpUpgrade(upgrade) => {
                let stream = connect_httpupgrade(
                    self.connect_resolved_with_alpn_policy(
                        config,
                        original_target,
                        candidates,
                        happy_eyeballs,
                        TlsAlpnPolicy::Http1Upgrade,
                    )
                    .await?,
                    upgrade.clone(),
                )
                .await?;
                Ok(Box::new(stream) as BoxedTransportStream)
            }
            TransportLayer::Grpc(grpc) => {
                grpc.open_stream(self, config, original_target, candidates, happy_eyeballs)
                    .await
            }
            TransportLayer::Xhttp(xhttp) => {
                xhttp
                    .open_stream(self, config, original_target, candidates, happy_eyeballs)
                    .await
            }
            TransportLayer::Kcp(kcp) => {
                self.connect_kcp(config, kcp, original_target, candidates)
                    .await
            }
            TransportLayer::Xdrive(xdrive) => xdrive.open_stream(self).await,
        }
    }

    /// An mKCP stream to the first candidate, with TLS on it as Xray-core's
    /// `DialKCP` puts it: the TLS of the raw transport. REALITY never rides
    /// on mKCP, and a chain cannot carry its UDP.
    async fn connect_kcp(
        &self,
        config: &ConnectorConfig,
        kcp: &crate::kcp::KcpConfig,
        original_target: &Target,
        candidates: &[SocketAddr],
    ) -> Result<BoxedTransportStream, TransportError> {
        if self.resolved_tcp_connector.is_some() {
            return Err(TransportError::UnsupportedChainedTransport("mKCP"));
        }
        let prepared = match config {
            ConnectorConfig::Tcp => None,
            ConnectorConfig::Tls(tls) => Some(self.tls.prepare_stream(tls, TlsAlpnPolicy::Raw)?),
            ConnectorConfig::Reality(_) => {
                return Err(TransportError::UnsupportedConnectorConfig(
                    "reality over mKCP",
                ))
            }
        };
        if candidates.is_empty() {
            return Err(no_resolved_candidates_error(original_target));
        }
        let realm = kcp.realm.as_ref().map(|_| self.realm_env());
        let stream: BoxedTransportStream = Box::new(
            crate::kcp::connect(
                candidates,
                self.socket_protector.clone(),
                kcp,
                realm.as_ref(),
                Some(&self.network_changes),
            )
            .await?,
        );
        match prepared {
            None => Ok(stream),
            Some(prepared) => {
                self.tls
                    .connect_prepared_penetrating_stream(stream, prepared)
                    .await
            }
        }
    }

    /// Connects a transport to an already resolved list of TCP candidates.
    ///
    /// Happy Eyeballs is enabled only when the policy has a non-zero delay and
    /// at least two candidates, matching Xray's feature-off sentinels. Without
    /// it, the first candidate preserves the legacy deterministic behavior.
    pub async fn connect_resolved(
        &self,
        config: &ConnectorConfig,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, TransportError> {
        self.connect_resolved_with_alpn_policy(
            config,
            original_target,
            candidates,
            happy_eyeballs,
            TlsAlpnPolicy::Raw,
        )
        .await
    }

    /// Opens a direct raw TCP/TLS carrier and returns the actual TCP peer.
    ///
    /// Protocols such as SOCKS UDP need the winner of the candidate race when
    /// the server advertises an unspecified relay IP. A chained stream cannot
    /// supply that direct-peer guarantee and is rejected before dialing.
    pub async fn connect_raw_stream_with_peer(
        &self,
        config: &ConnectorConfig,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<(BoxedTransportStream, SocketAddr), TransportError> {
        if self.resolved_tcp_connector.is_some() {
            return Err(TransportError::UnsupportedChainedTransport(
                "UDP association",
            ));
        }
        // Validate TLS before opening the protected socket, as connect_stream does.
        let prepared = match config {
            ConnectorConfig::Tcp => None,
            ConnectorConfig::Tls(tls) => Some(self.tls.prepare_stream(tls, TlsAlpnPolicy::Raw)?),
            ConnectorConfig::Reality(_) => {
                return Err(TransportError::UnsupportedConnectorConfig(
                    "UDP association REALITY",
                ));
            }
        };
        let (tcp, peer) = self
            .connect_direct_tcp(original_target, candidates, happy_eyeballs)
            .await?;
        let stream = self.masked_direct_carrier(tcp, peer).await?;
        let stream = self.mask_tcp_carrier(stream);
        let stream = match prepared {
            Some(prepared) => {
                self.tls
                    .connect_prepared_penetrating_stream(stream, prepared)
                    .await?
            }
            None => stream,
        };
        Ok((stream, peer))
    }

    /// Opens a raw TCP carrier as [`Self::connect_resolved`] does with
    /// [`ConnectorConfig::Tcp`], first writing `preamble(peer)` on the bare
    /// carrier, beneath any fragment mask.
    ///
    /// `peer` is the direct TCP peer, or `None` when a resolved connector
    /// carries the stream through another outbound.
    pub async fn connect_tcp_with_preamble(
        &self,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
        preamble: impl FnOnce(Option<SocketAddr>) -> Vec<u8> + Send,
    ) -> Result<BoxedTransportStream, TransportError> {
        let (mut stream, peer): (BoxedTransportStream, _) = match &self.resolved_tcp_connector {
            Some(connector) => (
                connector
                    .connect_resolved(original_target, candidates, happy_eyeballs)
                    .await?,
                None,
            ),
            None => {
                let (tcp, peer) = self
                    .connect_direct_tcp(original_target, candidates, happy_eyeballs)
                    .await?;
                (Box::new(tcp), Some(peer))
            }
        };
        let preamble = preamble(peer);
        stream
            .write_all(&preamble)
            .await
            .map_err(TransportError::Tcp)?;
        stream.flush().await.map_err(TransportError::Tcp)?;
        Ok(self.mask_tcp_carrier(stream))
    }

    pub(crate) async fn connect_resolved_with_alpn_policy(
        &self,
        config: &ConnectorConfig,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
        alpn_policy: TlsAlpnPolicy,
    ) -> Result<BoxedTransportStream, TransportError> {
        match config {
            ConnectorConfig::Tcp => {
                self.connect_tcp_carrier(original_target, candidates, happy_eyeballs)
                    .await
            }
            ConnectorConfig::Tls(tls_config) => {
                // Validate the complete TLS shape before the proxy or the
                // platform socket performs any I/O.
                let prepared = self.tls.prepare_stream(tls_config, alpn_policy)?;
                // The handshake runs per candidate, not once on a single
                // TCP winner: a first address that accepts TCP but fails
                // TLS (wrong SNI/cert, DPI RST after ClientHello) must not
                // kill a dial whose second address would have worked.
                // Socket-protection failures stay fatal, as in the QUIC
                // candidate race: retrying unprotected would leak the
                // handshake outside the caller's routing boundary. A
                // chained dialer resolves names at its far end, so its
                // candidates are one dial, not a loop.
                if self.resolved_tcp_connector.is_some() || candidates.len() < 2 {
                    let stream = self
                        .connect_tcp_carrier(original_target, candidates, happy_eyeballs)
                        .await?;
                    return self
                        .tls
                        .connect_prepared_with_policy(stream, &prepared, alpn_policy)
                        .await;
                }
                let mut last_error = None;
                for candidate in candidates {
                    let single = std::slice::from_ref(candidate);
                    let stream = match self
                        .connect_tcp_carrier(original_target, single, None)
                        .await
                    {
                        Ok(stream) => stream,
                        Err(error) if is_socket_protection_error(&error) => {
                            return Err(error);
                        }
                        Err(error) => {
                            last_error = Some(error);
                            continue;
                        }
                    };
                    match self
                        .tls
                        .connect_prepared_with_policy(stream, &prepared, alpn_policy)
                        .await
                    {
                        Ok(secured) => return Ok(secured),
                        Err(error) if is_socket_protection_error(&error) => {
                            return Err(error);
                        }
                        Err(error) => {
                            // The socket is dropped with the failed
                            // handshake; the next candidate gets a fresh
                            // one.
                            last_error = Some(error);
                        }
                    }
                }
                Err(last_error.unwrap_or_else(|| {
                    no_resolved_candidates_error(original_target)
                }))
            }
            ConnectorConfig::Reality(reality_config) => {
                if self.resolved_tcp_connector.is_some() {
                    return Err(TransportError::UnsupportedChainedTransport("REALITY"));
                }
                let Some(reality) = &self.reality else {
                    return Err(TransportError::UnsupportedConnectorConfig("reality"));
                };

                let first = candidates
                    .first()
                    .copied()
                    .ok_or_else(|| no_resolved_candidates_error(original_target))?;
                let race_config = happy_eyeballs
                    .filter(|config| !config.try_delay.is_zero() && candidates.len() >= 2);

                if let Some(fragment) = &self.tcp_fragment {
                    let prepared = reality
                        .prepare_preconnected(reality_config, original_target)?
                        .ok_or(TransportError::UnsupportedConnectorConfig(
                            "REALITY tlshello fragmentation",
                        ))?;
                    let (stream, peer) = self
                        .connect_candidates(candidates, first, race_config)
                        .await?;
                    if self.has_wire_mask() {
                        let stream = self.masked_direct_carrier(stream, peer).await?;
                        let stream = crate::fragment::FragmentStream::new(stream, fragment.clone());
                        return prepared.complete_over_stream(Box::new(stream)).await;
                    }
                    let mut stream = stream;
                    self.direct_header_custom_handshake(&mut stream, peer)
                        .await?;
                    return prepared.complete_fragmented(stream, fragment.clone()).await;
                }

                // The socket is this dialer's, so it carries this dialer's
                // protection and socket options.
                let Some(prepared) =
                    reality.prepare_preconnected(reality_config, original_target)?
                else {
                    // A legacy engine dials its own socket, which this
                    // dialer cannot run the handshake on or mask.
                    if self.tcp_header_custom().is_some() {
                        return Err(TransportError::UnsupportedConnectorConfig(
                            "REALITY header-custom",
                        ));
                    }
                    if self.tcp_sudoku().is_some() {
                        return Err(TransportError::UnsupportedConnectorConfig("REALITY sudoku"));
                    }
                    if self.tcp_xmc().is_some() {
                        return Err(TransportError::UnsupportedConnectorConfig("REALITY xmc"));
                    }
                    // Legacy engines remain usable. They may override
                    // `connect_socket_addr` to preserve scoped IPv6 metadata.
                    return reality
                        .connect_socket_addr(reality_config, original_target, first)
                        .await;
                };
                let (stream, peer) = self
                    .connect_candidates(candidates, first, race_config)
                    .await?;
                if self.has_wire_mask() {
                    let stream = self.masked_direct_carrier(stream, peer).await?;
                    return prepared.complete_over_stream(stream).await;
                }
                let mut stream = stream;
                self.direct_header_custom_handshake(&mut stream, peer)
                    .await?;

                prepared.complete(stream).await
            }
        }
    }

    /// A connection to an HTTP service, such as an XDRIVE storage: TCP to
    /// `candidates`, through this dialer's masks, chain and protection, then
    /// with `tls` a session offering the HTTP client's ALPN, as Xray-core's
    /// service client dials one. Returns the protocol the server picked.
    pub(crate) async fn connect_http_service(
        &self,
        tls: Option<&TlsClientConfig>,
        original_target: &Target,
        candidates: &[SocketAddr],
    ) -> Result<(BoxedTransportStream, Option<Vec<u8>>), TransportError> {
        let Some(tls) = tls else {
            let stream = self
                .connect_tcp_carrier(original_target, candidates, None)
                .await?;
            return Ok((stream, None));
        };
        let prepared = self.tls.prepare_stream(tls, TlsAlpnPolicy::HttpClient)?;
        let stream = self
            .connect_tcp_carrier(original_target, candidates, None)
            .await?;
        self.tls
            .connect_prepared_stream_with_alpn(stream, prepared)
            .await
    }

    /// Whether this dialer reaches its servers through another outbound,
    /// which resolves their names at its far end.
    pub(crate) fn is_chained(&self) -> bool {
        self.resolved_tcp_connector.is_some()
    }

    /// The resolver names a dial needs beyond the outbound's server go
    /// through: the core's, as a `realm` rendezvous uses, else the
    /// platform's.
    pub(crate) fn service_resolver(&self) -> Arc<dyn crate::DnsResolver> {
        self.realm_env().resolver
    }

    async fn connect_tcp_carrier(
        &self,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, TransportError> {
        let stream = self
            .connect_tcp_carrier_unmasked(original_target, candidates, happy_eyeballs)
            .await?;
        Ok(self.mask_tcp_carrier(stream))
    }

    fn mask_tcp_carrier(&self, stream: BoxedTransportStream) -> BoxedTransportStream {
        match &self.tcp_fragment {
            Some(config) => Box::new(crate::fragment::FragmentStream::new(stream, config.clone())),
            None => stream,
        }
    }

    async fn connect_tcp_carrier_unmasked(
        &self,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, TransportError> {
        if let Some(connector) = &self.resolved_tcp_connector {
            let stream = connector
                .connect_resolved(original_target, candidates, happy_eyeballs)
                .await?;
            // Xray's chained connection says 0.0.0.0:0 for both of its ends.
            let unspecified = SocketAddr::from(([0, 0, 0, 0], 0));
            let mut stream = self.wire_carrier(stream, unspecified).await?;
            self.header_custom_handshake(&mut stream, unspecified, unspecified)
                .await?;
            return Ok(stream);
        }

        let (stream, peer) = self
            .connect_direct_tcp(original_target, candidates, happy_eyeballs)
            .await?;
        self.masked_direct_carrier(stream, peer).await
    }

    /// A direct carrier in `sudoku` or `xmc`, then past the `header-custom`
    /// handshake, which reads the socket's own addresses.
    async fn masked_direct_carrier(
        &self,
        mut stream: tokio::net::TcpStream,
        peer: SocketAddr,
    ) -> Result<BoxedTransportStream, TransportError> {
        if !self.has_wire_mask() {
            self.direct_header_custom_handshake(&mut stream, peer)
                .await?;
            return Ok(Box::new(stream));
        }
        let local = stream.local_addr().map_err(TransportError::Tcp)?;
        let mut stream = self.wire_carrier(Box::new(stream), peer).await?;
        self.header_custom_handshake(&mut stream, local, peer)
            .await?;
        Ok(stream)
    }

    /// The `header-custom` handshake over a direct socket connected to `peer`.
    async fn direct_header_custom_handshake(
        &self,
        stream: &mut tokio::net::TcpStream,
        peer: SocketAddr,
    ) -> Result<(), TransportError> {
        if self.tcp_header_custom().is_none() {
            return Ok(());
        }
        let local = stream.local_addr().map_err(TransportError::Tcp)?;
        self.header_custom_handshake(stream, local, peer).await
    }

    async fn header_custom_handshake<S>(
        &self,
        stream: &mut S,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<(), TransportError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
    {
        let Some(config) = self.tcp_header_custom() else {
            return Ok(());
        };
        crate::header_custom::client_handshake(stream, config, Some(local), Some(remote))
            .await
            .map_err(TransportError::Tcp)
    }

    /// Connects a direct TCP socket and returns it with the address it
    /// connected to.
    async fn connect_direct_tcp(
        &self,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<(tokio::net::TcpStream, SocketAddr), TransportError> {
        let first = candidates
            .first()
            .copied()
            .ok_or_else(|| no_resolved_candidates_error(original_target))?;
        let race_config =
            happy_eyeballs.filter(|config| !config.try_delay.is_zero() && candidates.len() >= 2);
        self.connect_candidates(candidates, first, race_config)
            .await
    }

    /// Races configured `happyEyeballs`; otherwise dials like Go's
    /// `net.Dialer`, which Xray-core uses, so a dual-stack host whose first
    /// address is unreachable still connects through another.
    ///
    /// Returns the address the socket connected to, which Go's
    /// `Conn.RemoteAddr` reports even when Linux TCP Fast Open has deferred
    /// the handshake and the kernel has no peer to report yet.
    async fn connect_candidates(
        &self,
        candidates: &[SocketAddr],
        first: SocketAddr,
        race_config: Option<&HappyEyeballsConfig>,
    ) -> Result<(tokio::net::TcpStream, SocketAddr), TransportError> {
        let protector = self.socket_protector.as_deref();
        match race_config {
            Some(race) => connect_tcp_happy_eyeballs_with_peer(candidates, protector, race).await,
            None if candidates.len() >= 2 => {
                connect_tcp_dual_stack_with_peer(candidates, protector).await
            }
            None => {
                let peer = canonicalize_socket_addr(first);
                Ok((connect_tcp_stream(peer, protector).await?, peer))
            }
        }
    }
}

fn no_resolved_candidates_error(target: &Target) -> TransportError {
    match &target.addr {
        TargetAddr::Domain(domain) => {
            TransportError::NoResolvedAddress(domain.clone(), target.port)
        }
        TargetAddr::Ip(ip) => TransportError::Tcp(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no resolved TCP candidates for {ip}:{}", target.port),
        )),
    }
}

/// Whether an error is a socket-protection failure: such a failure is
/// fatal to a candidate loop, because retrying unprotected would leak
/// the handshake outside the caller's VPN routing boundary.
fn is_socket_protection_error(error: &TransportError) -> bool {
    matches!(error, TransportError::SocketProtection(_))
}

// --- Transport layer -------------------------------------------------------
// Moved from the deleted `stream/` tree. The variants now hold the flat
// transports, and the pooled gRPC/XHTTP handles live here beside the
// dialer that fills them.

/// The transport layered over the security layer. `Raw` is a no-op.
///
/// Deliberately **not** named `StreamTransport`: `xray_config::StreamTransport`
/// is the parsed config shape, this is the dial-ready one with the host
/// precedence already resolved.
///
/// The upgrade transports wrap one socket. [`Grpc`](Self::Grpc) and
/// [`Xhttp`](Self::Xhttp) instead retain connection pools, so their next
/// logical flow may need no new socket at all. There is therefore no method
/// here that blindly applies a layer to one stream — the variants are
/// dispatched by
/// [`TransportDialer::connect_stream`](TransportDialer::connect_stream),
/// which is where "does this call need a socket" can be answered per variant.
#[derive(Debug, Clone)]
pub enum TransportLayer {
    Raw,
    WebSocket(WebSocketConfig),
    HttpUpgrade(HttpUpgradeConfig),
    Grpc(GrpcTransport),
    Xhttp(XhttpTransport),
    /// mKCP: its own UDP socket per stream, with TLS on top when configured.
    Kcp(Arc<KcpConfig>),
    /// XDRIVE: each stream a session in a storage; neither the security
    /// layer nor the server address applies to the stream itself.
    Xdrive(XdriveTransport),
}

/// Which wire engine a stream security + configured ALPN list selects.
/// This follows Xray's configured-list decision; it is not an ALPN
/// fallback ladder. The variant names are the old `stream::xhttp` ones
/// (`Http1`/`Http2`/`Http3`), not the flat engine's (`H1`/`H2`/`H3`):
/// the core wave matches on them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XhttpHttpVersion {
    Http1,
    Http2,
    Http3,
}

impl XhttpHttpVersion {
    fn to_flat(self) -> FlatXhttpHttpVersion {
        match self {
            Self::Http1 => FlatXhttpHttpVersion::H1,
            Self::Http2 => FlatXhttpHttpVersion::H2,
            Self::Http3 => FlatXhttpHttpVersion::H3,
        }
    }
}

/// Xray's signed, config-build-normalized xmux policy.
///
/// The ranges deliberately remain signed: a value selected as zero or less
/// disables that bound upstream. An entirely omitted/all-zero JSON object is
/// converted by the config parser to [`Self::default`], matching Xray's
/// `SplitHTTPConfig.Build`; explicit non-default negative values must not be
/// silently reinterpreted as defaults here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XhttpXmuxPolicy {
    pub max_concurrency: XhttpRange,
    pub max_connections: XhttpRange,
    pub c_max_reuse_times: XhttpRange,
    pub h_max_request_times: XhttpRange,
    pub h_max_reusable_secs: XhttpRange,
    pub h_keep_alive_period_secs: i64,
}

impl Default for XhttpXmuxPolicy {
    fn default() -> Self {
        Self {
            max_concurrency: XhttpRange { from: 0, to: 0 },
            max_connections: XhttpRange::exact(3),
            c_max_reuse_times: XhttpRange { from: 0, to: 0 },
            h_max_request_times: XhttpRange { from: 600, to: 900 },
            h_max_reusable_secs: XhttpRange {
                from: 1_800,
                to: 3_000,
            },
            h_keep_alive_period_secs: 0,
        }
    }
}

impl XhttpXmuxPolicy {
    /// Draw the flat pool config once, the way the old XmuxManager drew
    /// its ranges at construction.
    fn to_flat_config(&self) -> XhttpXmuxConfig {
        let mut rng = OsRng;
        XhttpXmuxConfig {
            max_concurrency: self.max_concurrency.normalize().draw(&mut rng) as i64,
            max_connections: self.max_connections.normalize().draw(&mut rng) as i64,
            max_reuse_times: self.c_max_reuse_times.normalize().draw(&mut rng) as i64,
            max_request_times: self.h_max_request_times.normalize().draw(&mut rng) as i64,
            max_reusable_secs: self.h_max_reusable_secs.normalize().draw(&mut rng) as i64,
            keep_alive_period_secs: self.h_keep_alive_period_secs,
        }
    }
}

/// Independently resolved endpoint used when opening a split XHTTP flow.
pub struct XhttpConnectTarget<'a> {
    pub connector: &'a ConnectorConfig,
    pub target: &'a Target,
    pub candidates: &'a [SocketAddr],
    pub happy_eyeballs: Option<&'a HappyEyeballsConfig>,
}

/// The dial-ready gRPC transport: its settings, and the flat pooled
/// transport its flows share. One [`GrpcTransport`] belongs to one
/// outbound, which has one destination and one set of stream settings,
/// so the outbound *is* the key and the pool collapses to a single slot.
///
/// **The pool is behind an `Arc` and that is load-bearing.**
/// [`TransportLayer`] is `Clone`, and the cached router clones an
/// outbound out of its `OnceLock` for every session it routes, so a pool
/// that deep-copied would hand each flow a private one — every flow
/// dialling, which is the opposite of a pool.
#[derive(Debug, Clone)]
pub struct GrpcTransport {
    config: GrpcConfig,
    pool: Arc<Mutex<Option<Arc<FlatGrpcTransport>>>>,
}

impl GrpcTransport {
    pub fn new(config: GrpcConfig) -> Self {
        Self {
            config,
            pool: Arc::new(Mutex::new(None)),
        }
    }

    /// The settings this transport dials with.
    ///
    /// **`pub` because the test that needs it is in another crate**, and no
    /// narrower visibility crosses that: `xray-core-rs`'s own `#[cfg(test)]`
    /// module resolves a `grpcSettings` block into one of these and reads back
    /// what it resolved.
    #[doc(hidden)]
    pub fn config(&self) -> &GrpcConfig {
        &self.config
    }

    /// Whether two handles would dial into the same pooled connection.
    ///
    /// Two `GrpcTransport`s resolved from identical config are *not* one
    /// pool. `Arc::ptr_eq` answers it, and this wrapper is what lets it be
    /// asked from outside the crate without making the pool type public.
    #[doc(hidden)]
    pub fn shares_pool_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.pool, &other.pool)
    }

    /// Whether the pool is holding a flat transport it would hand the next
    /// flow. A point-in-time answer, and only useful as one: nothing may
    /// act on it, because the connection can die between the question and
    /// the use.
    pub async fn holds_a_live_connection(&self) -> bool {
        self.pool.lock().await.is_some()
    }

    pub(crate) async fn open_stream(
        &self,
        dialer: &TransportDialer,
        connector: &ConnectorConfig,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, TransportError> {
        let flat = {
            let mut pool = self.pool.lock().await;
            match &*pool {
                Some(flat) => Arc::clone(flat),
                None => {
                    let flat = Arc::new(FlatGrpcTransport::new(Arc::new(GrpcCarrierDialer {
                        dialer: dialer.clone(),
                        connector: connector.clone(),
                        target: original_target.clone(),
                        candidates: candidates.to_vec(),
                        happy_eyeballs: happy_eyeballs.copied(),
                    })));
                    *pool = Some(Arc::clone(&flat));
                    flat
                }
            }
        };
        let stream = match flat.open_stream(&self.config, original_target).await {
            Ok(stream) => stream,
            Err(error) => {
                // The flat pool evicts a dead connection itself; when it
                // did, this slot's flat transport is spent too, so drop
                // it and let the next flow build a fresh one. A live
                // connection (e.g. a rejected call) keeps its slot.
                if !flat
                    .holds_connection_for(&self.config.authority.to_string())
                    .await
                {
                    let mut pool = self.pool.lock().await;
                    if let Some(held) = &*pool {
                        if Arc::ptr_eq(held, &flat) {
                            *pool = None;
                        }
                    }
                }
                return Err(error);
            }
        };
        Ok(Box::new(stream))
    }
}

/// How the flat gRPC transport gets a fresh carrier (already past
/// TLS/REALITY), through this dialer's protected, happy-eyeballs path.
/// Xray supplies grpc-go's five-second `MinConnectTimeout` for one shared
/// attempt, so a blackholed security or h2 handshake does not pin every
/// flow behind the operating system's TCP timeout.
struct GrpcCarrierDialer {
    dialer: TransportDialer,
    connector: ConnectorConfig,
    target: Target,
    candidates: Vec<SocketAddr>,
    happy_eyeballs: Option<HappyEyeballsConfig>,
}

#[async_trait]
impl FlatGrpcCarrierDialer for GrpcCarrierDialer {
    async fn dial(&self) -> Result<BoxedTransportStream, TransportError> {
        tokio::time::timeout(
            Duration::from_secs(5),
            self.dialer.connect_resolved_with_alpn_policy(
                &self.connector,
                &self.target,
                &self.candidates,
                self.happy_eyeballs.as_ref(),
                TlsAlpnPolicy::Http2,
            ),
        )
        .await
        .map_err(|_| TransportError::Grpc("gRPC cold dial timed out after 5s".to_owned()))?
    }
}

/// A dial-ready XHTTP transport shared by every logical stream of one
/// outbound.
///
/// The xmux pool below is consulted on every open: it holds the H2/H3
/// connections fresh sessions released into it, and a pooled connection
/// opens a new stream per flow (see [`Self::open_stream`]).
#[derive(Clone)]
pub struct XhttpTransport {
    config: XhttpConfig,
    endpoint: XhttpEndpoint,
    http_version: XhttpHttpVersion,
    /// Shared: every H3 dial takes its own copy.
    h3_quic: Arc<H3QuicConfig>,
    xmux: Arc<FlatXmuxPool>,
    h2_keep_alive: Option<Duration>,
}

impl fmt::Debug for XhttpTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpTransport")
            .field("config", &self.config)
            .field("endpoint", &self.endpoint)
            .field("http_version", &self.http_version)
            .field("h3_quic", &self.h3_quic)
            .finish_non_exhaustive()
    }
}

impl XhttpTransport {
    pub fn new(
        config: XhttpConfig,
        endpoint: XhttpEndpoint,
        http_version: XhttpHttpVersion,
        xmux_policy: XhttpXmuxPolicy,
    ) -> Result<Self, TransportError> {
        Self::new_with_h3_quic(
            config,
            endpoint,
            http_version,
            xmux_policy,
            H3QuicConfig::default(),
        )
    }

    pub fn new_with_h3_quic(
        config: XhttpConfig,
        endpoint: XhttpEndpoint,
        http_version: XhttpHttpVersion,
        xmux_policy: XhttpXmuxPolicy,
        mut h3_quic: H3QuicConfig,
    ) -> Result<Self, TransportError> {
        if http_version == XhttpHttpVersion::Http3
            && h3_quic.keep_alive_interval.is_none()
            && xmux_policy.h_keep_alive_period_secs == 0
        {
            h3_quic.keep_alive_interval = Some(Duration::from_secs(10));
        }
        if http_version == XhttpHttpVersion::Http3
            && matches!(h3_quic.congestion, H3Congestion::Brutal { .. })
        {
            // Xray's XHTTP dialer has no case for it and panics on dial.
            return Err(TransportError::Xhttp(
                "brutal congestion needs a Hysteria endpoint".to_owned(),
            ));
        }
        Ok(Self {
            config,
            endpoint,
            http_version,
            h3_quic: Arc::new(h3_quic),
            xmux: Arc::new(FlatXmuxPool::new(&xmux_policy.to_flat_config())),
            h2_keep_alive: keep_alive_for(xmux_policy.h_keep_alive_period_secs),
        })
    }

    /// The settings this transport dials with.
    #[doc(hidden)]
    pub fn config(&self) -> &XhttpConfig {
        &self.config
    }

    /// Read-only seam for parser-to-runtime compatibility tests. The HTTP
    /// engine is selected while the outbound is compiled, before any socket
    /// exists, so exposing that decision avoids inferring it from network I/O.
    #[doc(hidden)]
    pub fn http_version(&self) -> XhttpHttpVersion {
        self.http_version
    }

    /// Read-only seam for verifying the effective scheme and authority after
    /// XHTTP host, TLS/REALITY SNI, and destination fallbacks are resolved.
    #[doc(hidden)]
    pub fn endpoint(&self) -> &XhttpEndpoint {
        &self.endpoint
    }

    /// Effective HTTP/2 read-idle/PING cadence retained for the H2 lifecycle
    /// layer. `None` is the explicit negative-value disable sentinel; zero in
    /// config becomes Xray's Chrome-like 45-second default.
    #[doc(hidden)]
    pub fn h2_keep_alive_period(&self) -> Option<Duration> {
        self.h2_keep_alive
    }

    #[doc(hidden)]
    pub fn h3_quic_config(&self) -> &H3QuicConfig {
        &self.h3_quic
    }

    /// Opens a logical flow through the existing protected/resolved dial path.
    ///
    /// Arguments are cloned only when a client slot actually needs a new
    /// socket. Keeping them out of [`Self::new`] lets the outbound retain this
    /// transport (and its xmux state) before DNS candidates and a per-attempt
    /// connector are available.
    ///
    /// The xmux pool is consulted first: a pooled H2/H3 connection opens
    /// a fresh stream on itself, so a flow reuses the connection instead
    /// of dialling fresh. A pooled connection whose new stream fails is
    /// dead, so it is dropped from the pool and the open falls through
    /// to a fresh session. A fresh session releases its connection into
    /// the pool right after dialling (H1 has none to release), under the
    /// xmux counters (`max_request_times`, `max_reusable_secs`, and the
    /// pool capacity from `max_connections`/`max_concurrency`).
    pub(crate) async fn open_stream(
        &self,
        dialer: &TransportDialer,
        connector: &ConnectorConfig,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, TransportError> {
        if let Some(pooled) = self.xmux.acquire().await {
            match pooled.open_new_stream().await {
                Ok(transport) => return Ok(Box::new(transport)),
                Err(_) => {
                    self.xmux.drop_connection(&pooled).await;
                }
            }
        }
        let transport = self
            .open_session(
                dialer,
                connector,
                original_target,
                candidates,
                happy_eyeballs,
                None,
            )
            .await?;
        if let Some(shared) = transport.shared_connection() {
            self.xmux.release(shared).await;
        }
        Ok(Box::new(transport))
    }

    /// Opens a logical flow whose GET uses an independently configured pool
    /// and carrier. Both resolved targets retain the same host dialer.
    /// Opens the upload leg through `dialer` and the download leg, with its
    /// own transport, through `down_dialer`.
    pub async fn open_split_stream(
        &self,
        dialer: &TransportDialer,
        upload: XhttpConnectTarget<'_>,
        download: &Self,
        down_dialer: &TransportDialer,
        down: XhttpConnectTarget<'_>,
    ) -> Result<BoxedTransportStream, TransportError> {
        if self.config.mode == XhttpMode::StreamOne {
            return Err(TransportError::Xhttp(
                "XHTTP stream-one cannot use an independent download transport".to_owned(),
            ));
        }
        // One id for both legs: the server pairs an upload with its
        // download by it.
        let session_id = generate_session_id(&self.config.session_id, &mut OsRng);
        let up = self
            .open_session(
                dialer,
                upload.connector,
                upload.target,
                upload.candidates,
                upload.happy_eyeballs,
                Some(&session_id),
            )
            .await?;
        let down_session = download
            .open_session(
                down_dialer,
                down.connector,
                down.target,
                down.candidates,
                down.happy_eyeballs,
                Some(&session_id),
            )
            .await?;
        Ok(Box::new(SplitXhttpStream {
            read: down_session,
            write: up,
        }))
    }

    /// One flat session, on this transport's own config and endpoint.
    /// `session_id` forces the id (split downloads); `None` draws one.
    async fn open_session(
        &self,
        dialer: &TransportDialer,
        connector: &ConnectorConfig,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
        session_id: Option<&str>,
    ) -> Result<FlatXhttpTransport, TransportError> {
        if self.http_version == XhttpHttpVersion::Http3 {
            return self
                .open_h3_session(dialer, connector, candidates, happy_eyeballs, session_id)
                .await;
        }
        let alpn_policy = match self.http_version {
            XhttpHttpVersion::Http1 => TlsAlpnPolicy::Http1Upgrade,
            XhttpHttpVersion::Http2 => TlsAlpnPolicy::HttpClient,
            XhttpHttpVersion::Http3 => unreachable!("H3 dials above"),
        };
        let carrier = Arc::new(XhttpCarrierDialer {
            dialer: dialer.clone(),
            connector: connector.clone(),
            target: original_target.clone(),
            candidates: candidates.to_vec(),
            happy_eyeballs: happy_eyeballs.copied(),
            alpn_policy,
        });
        let tls = matches!(
            connector,
            ConnectorConfig::Tls(_) | ConnectorConfig::Reality(_)
        );
        let host = self.endpoint.authority.clone();
        match session_id {
            Some(id) => {
                FlatXhttpTransport::connect_with_session_id(
                    self.config.clone(),
                    host,
                    self.http_version.to_flat(),
                    tls,
                    carrier,
                    id,
                )
                .await
            }
            None => {
                FlatXhttpTransport::connect(
                    self.config.clone(),
                    host,
                    self.http_version.to_flat(),
                    tls,
                    carrier,
                )
                .await
            }
        }
    }

    /// One flat H3 session over a QUIC connection to the first candidate
    /// that answers, dialed through the masked-QUIC carrier: UDP masks,
    /// port-hopping and `realm` are applied at dial time, and the
    /// connection's congestion controller is installed once the handshake
    /// completes. The in-flight hop task is started here too: at every
    /// `udphop` interval and on every network change the carrier moves
    /// to a fresh socket, and the task is aborted when the session ends.
    async fn open_h3_session(
        &self,
        dialer: &TransportDialer,
        connector: &ConnectorConfig,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
        session_id: Option<&str>,
    ) -> Result<FlatXhttpTransport, TransportError> {
        if candidates.is_empty() {
            return Err(TransportError::Xhttp(
                "no resolved candidates for XHTTP H3".to_owned(),
            ));
        }
        let quic = &self.h3_quic;
        let material = dialer.h3_dial_material(connector, quic.chrome_parrot)?;
        let protector = material.socket_protector.clone();
        let connect_config = H3ConnectConfig {
            // The race overwrites this per candidate; the first is the
            // placeholder for the single-candidate path.
            remote_addr: candidates[0],
            server_name: material.server_name,
            tls_config: material.tls_config,
            socket_protector: protector.clone(),
            quic: quic.as_ref().clone(),
            realm: quic.udp_realm.as_ref().map(|_| dialer.realm_env()),
            network_changes: Some(dialer.network_changes().clone()),
        };
        let (endpoint, connection, _, wire_peer) = connect_quic_transport_candidates(
            connect_config,
            b"h3",
            candidates,
            happy_eyeballs,
        )
        .await
        .map_err(|error| TransportError::Xhttp(error.to_string()))?;
        // `None` when the connection neither hops on an interval nor
        // follows network changes (including a `realm`/`xdns`/`xicmp`
        // carrier, whose next socket needs a new introduction).
        let hop = move_udp_carrier(
            &endpoint,
            &connection,
            quic.hop_carrier(),
            protector,
            wire_peer,
            CarrierSocket::Streams,
            Some(dialer.network_changes()),
        );
        keep_quic_endpoint_alive(endpoint, &connection, hop);
        self.connect_h3_session(
            self.config.clone(),
            self.endpoint.authority.clone(),
            connection,
            session_id,
        )
        .await
    }

    async fn connect_h3_session(
        &self,
        config: XhttpConfig,
        host: String,
        connection: quinn::Connection,
        session_id: Option<&str>,
    ) -> Result<FlatXhttpTransport, TransportError> {
        match session_id {
            Some(id) => {
                FlatXhttpTransport::connect_h3_with_session_id(config, host, connection, id).await
            }
            None => FlatXhttpTransport::connect_h3(config, host, connection).await,
        }
    }
}

/// How the flat XHTTP engine gets a fresh carrier (already past
/// TLS/REALITY), through this dialer's protected, happy-eyeballs path.
struct XhttpCarrierDialer {
    dialer: TransportDialer,
    connector: ConnectorConfig,
    target: Target,
    candidates: Vec<SocketAddr>,
    happy_eyeballs: Option<HappyEyeballsConfig>,
    alpn_policy: TlsAlpnPolicy,
}

#[async_trait]
impl FlatXhttpCarrierDialer for XhttpCarrierDialer {
    async fn dial(&self) -> Result<BoxedTransportStream, TransportError> {
        self.dialer
            .connect_resolved_with_alpn_policy(
                &self.connector,
                &self.target,
                &self.candidates,
                self.happy_eyeballs.as_ref(),
                self.alpn_policy,
            )
            .await
    }
}

/// A quinn connection dies with its endpoint's socket, and the flat H3
/// session keeps only the connection. Hold the endpoint in a task until
/// the connection closes, so the session outlives the dial; abort the
/// in-flight hop task with it, so no task outlives the session it moves.
fn keep_quic_endpoint_alive(
    endpoint: quinn::Endpoint,
    connection: &quinn::Connection,
    hop: Option<tokio::task::JoinHandle<()>>,
) {
    let watch = connection.clone();
    tokio::spawn(async move {
        let _endpoint = endpoint;
        watch.closed().await;
        if let Some(hop) = hop {
            hop.abort();
        }
    });
}

/// One logical XHTTP stream whose legs dial independently: reads come
/// from the download leg, writes go to the upload leg. The legs share
/// one session id (see [`XhttpTransport::open_split_stream`]); each
/// leg's other direction stays idle.
struct SplitXhttpStream {
    read: FlatXhttpTransport,
    write: FlatXhttpTransport,
}

impl AsyncRead for SplitXhttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, output)
    }
}

impl AsyncWrite for SplitXhttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

impl TransportStream for SplitXhttpStream {
    fn poll_read_direct(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read_direct(cx, output)
    }

    fn poll_write_direct(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write_direct(cx, input)
    }

    fn poll_flush_direct(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_flush_direct(cx)
    }

    fn poll_shutdown_direct(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown_direct(cx)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// The socket of a `realm` mask's rendezvous takes the outbound's
    /// `sockopt`, as the socket it dials over does: here an interface that
    /// cannot be bound fails it. The record lookups take the same protector.
    #[test]
    fn a_realm_rendezvous_takes_the_outbounds_socket_options() {
        let plain = TransportDialer::system().unwrap();
        assert!(plain.realm_env().protector.is_none());

        let options = SocketOptions {
            interface: "xray-missing0".to_owned(),
            ..SocketOptions::default()
        };
        let dialer = plain.with_socket_options(Arc::new(options));
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let protector = dialer.realm_env().protector;
        let error = crate::protect_std_udp_socket(&socket, protector.as_deref()).unwrap_err();
        assert!(
            error.to_string().contains("failed to bind to interface"),
            "{error}"
        );
    }
}

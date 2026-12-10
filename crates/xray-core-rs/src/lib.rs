//! DMcore core runtime (0.11.0 clean-room rewrite): `xray-core-rs`.
//!
//! The core owns dialing, transports, routing, observability and the
//! inbounds, and hands already-connected carriers to the proxy
//! outbounds' `wrap`. The public API names are the ones `xray-ffi`
//! (ABI 1.19) and `xray-cli` call — see [`Core`].
//!
//! TUN types moved to the `xray-tun` crate in this version and are
//! re-exported here so the CLI/FFI keep importing them from
//! `xray-core-rs` (`TunMtu`, `TunRuntimeProfile`, `TunFdConfig`,
//! `TunFdRuntime`, `TunAdmissionPolicy`, `TunFlow`, `TunFlowAdmission`,
//! `DnsBootstrapMode`). [`TunRuntimeOptions`] stays in this crate: it
//! also carries the Hysteria stream limits and the DNS bootstrap mode.
//! Flow-bridging (dial-out, routing, DNS anchor, fake IP,
//! backpressure) stays here too — see [`tun`].

pub mod connection;
pub mod debug_log;
pub mod dns;
pub mod dns_outbound;
pub mod dns_outbound_runtime;
pub mod fake_dns;
pub mod health;
pub mod http;
pub mod http_forward;
pub mod outbound;
pub mod policy;
pub mod reverse;
pub mod runtime_log;
pub mod runtime_stats_log;
pub mod sniffing;
pub mod socks;
pub mod startup_probe;
pub mod tun;
pub mod tun_admission;
pub mod tun_dns;
pub mod tun_download;
pub mod tun_fd;
pub mod udp_ingress;

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use sniffing::sniff_quic_initial_sni_for_fuzzing;

pub use connection::{
    ConnectionCloseError, ConnectionId, ConnectionInfo, ConnectionRegistry, ConnectionSnapshot,
    ConnectionState, OutboundAccounting, OutboundAccountingSnapshot,
};
pub use dns_outbound::{
    build_dns_empty_response, build_dns_error_response, build_dns_response, parse_dns_query,
    DnsAnswer, DnsQuery, DnsWireError,
};
pub use outbound::{
    open_tcp_stream_with_resolver_and_dialer, open_vless_tcp_stream,
    open_vless_tcp_stream_with_resolver, open_vless_tcp_stream_with_resolver_and_dialer,
    open_vless_udp_stream_with_resolver_and_dialer, DnsOutbound, OutboundFactory, OutboundGraph,
    OutboundHealthFailure, OutboundHealthSnapshot, OutboundHealthState,
    OutboundHealthStatusSnapshot, OutboundNode, OutboundNodeId, OutboundNodeKind,
    OutboundProxyGraphError, OutboundRouter, OutboundSelectionOverlay, OutboundSelectionSnapshot,
    OutboundSelectorGroup, OutboundSelectorGroupSnapshot, RoutingPolicySnapshot, SessionInfo,
    TcpOutbound, UdpOutbound, VlessTcpOutbound, VlessUdpFraming,
};
pub use runtime_log::{RuntimeLogConfig, RuntimeLogger};
pub use startup_probe::{
    OutboundProbeError, OutboundProbeOutcome, StartupProbeError, StartupProbeOptions,
    MAX_OUTBOUND_PROBE_TIMEOUT,
};
pub use tun::{TunRuntimeOptions, TUN_INBOUND_TAG};
pub use tun_admission::{TunAdmissionPolicy, TunFlow, TunFlowAdmission};
pub use tun_fd::{TunFdClosePolicy, TunFdConfig, TunFdPacketFormat, TunFdRuntime};

/// TUN types, re-exported from `xray-tun` (they moved there in 0.11;
/// the CLI and FFI still import them from this crate).
pub use xray_tun::{
    DnsBootstrapMode, TunConfig, TunEndpoint, TunError, TunMtu, TunMtuError, TunRuntimeProfile,
    TunStats, TunTcpBufferState, TunTcpFlowSummaryEvent, TunTcpOpenErrorEvent,
    TunTcpRemoteWriteSlowEvent, TunTcpSlowFlowEvent, TunTcpSlowFlowKind, TunUdpQuicBlockedEvent,
    TunUdpResponseGapEvent, TunUdpSlowFlowEvent, TUN_MTU_DEFAULT, TUN_MTU_MAX, TUN_MTU_MIN,
};
/// Hysteria2 stream limits (the proxy type, re-exported for the FFI
/// `xray_core_set_hysteria_stream_limits` path).
pub use xray_proxy::hysteria::HysteriaStreamLimits;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use xray_config::{CoreConfig, InboundConfig, InboundProtocol, RoutingConfig};
use xray_runtime::Shutdown;
use xray_transport::{DnsResolver, TransportDialer, TransportError};

use crate::dns::CoreDnsResolver;
use crate::fake_dns::FakeDns;
use crate::health::{run_observatory, ObservatoryRuntime};
use crate::policy::PolicyStore;
use crate::startup_probe::ProbeRunner;
use crate::tun::{TunDriver, TunRuntimeOptions as TunOptions};
use crate::udp_ingress::UdpRelayTable;

/// The core's lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreState {
    Created,
    Running,
    Stopped,
}

/// Every error the core can return.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("core is already running")]
    AlreadyRunning,
    #[error("core is already stopped")]
    AlreadyStopped,
    #[error("no supported inbound is configured")]
    NoSupportedInbound,
    #[error("listening on a non-loopback address requires allowUnauthenticatedLan")]
    UnauthenticatedLanExposure,
    #[error("traffic was sent to the blackhole outbound")]
    BlackholeOutbound,
    #[error("traffic was sent to a loopback outbound")]
    LoopbackOutbound,
    #[error("loopback chain too long ({0} hops)")]
    LoopbackChainTooLong(usize),
    #[error("routing DNS lookup returned more than {limit} addresses")]
    RoutingDnsAddressLimitExceeded { limit: usize },
    #[error("no supported outbound is configured")]
    NoSupportedOutbound,
    #[error("outbound selector group not found: {0}")]
    OutboundSelectorGroupNotFound(String),
    #[error("outbound selector candidate not found: group={group} outbound={outbound}")]
    OutboundSelectorCandidateNotFound { group: String, outbound: String },
    #[error("routing policy references an unknown outbound: {0}")]
    RoutingPolicyOutboundNotFound(String),
    #[error("routing policy references an unknown balancer: {0}")]
    RoutingPolicyBalancerNotFound(String),
    #[error("routing policy balancer topology changed")]
    RoutingPolicyBalancerTopologyChanged,
    #[error("routing policy revision exhausted")]
    RoutingPolicyRevisionExhausted,
    #[error("unsupported outbound network")]
    UnsupportedOutboundNetwork,
    #[error("unsupported outbound proxy network: {0}")]
    UnsupportedOutboundProxyNetwork(&'static str),
    #[error("unsupported outbound security")]
    UnsupportedOutboundSecurity,
    #[error("unsupported outbound flow")]
    UnsupportedOutboundFlow,
    #[error("unsupported outbound server address")]
    UnsupportedOutboundServerAddress,
    #[error("invalid grpc authority: {0}")]
    InvalidGrpcAuthority(String),
    #[error("unrepresentable grpc authority: {key}={value}")]
    UnrepresentableGrpcAuthority { key: String, value: String },
    #[error("invalid grpc user agent: {0}")]
    InvalidGrpcUserAgent(String),
    #[error("invalid xhttp configuration: {0}")]
    InvalidXhttpConfiguration(String),
    #[error("invalid xdrive configuration: {0}")]
    InvalidXdriveConfiguration(String),
    #[error("invalid hysteria configuration: {0}")]
    InvalidHysteriaConfig(String),
    #[error("XTLS rejected UDP/443 traffic")]
    VisionUdp443Rejected,
    #[error("invalid probe url: {0}")]
    InvalidProbeUrl(String),
    #[error("outbound probe timed out after {timeout_ms} ms: {url}")]
    OutboundProbeTimeout { url: String, timeout_ms: u64 },
    #[error("outbound probe failed: {0}")]
    OutboundProbeFailed(String),
    #[error("tproxy is only supported on Linux")]
    UnsupportedTproxyPlatform,
    #[error("tls error: {0}")]
    Tls(TransportError),
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("vless header error: {0}")]
    VlessHeader(#[from] xray_proxy::vless::WireError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("startup probe failed: {0}")]
    StartupProbe(#[from] StartupProbeError),
    #[error("outbound error: {0}")]
    Outbound(#[from] xray_proxy::OutboundError),
    #[error("outbound graph error: {0}")]
    OutboundProxyGraph(#[from] crate::outbound::OutboundProxyGraphError),
    #[error("hysteria error: {0}")]
    Hysteria(#[from] xray_transport::hysteria::HysteriaError),
    #[error("wireguard error: {0}")]
    Wireguard(#[from] xray_wireguard::Error),
    #[error("socks error: {0}")]
    Socks(#[from] xray_proxy::inbound::SocksParseError),
    #[error("http error: {0}")]
    Http(#[from] xray_proxy::inbound::HttpParseError),
    #[error("trojan error: {0}")]
    Trojan(#[from] xray_proxy::trojan::WireError),
}

/// The crate version.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

// ---------------------------------------------------------------------------
// Core
// ---------------------------------------------------------------------------

/// The core: one parsed config, its outbound router, its inbounds, and
/// the background tasks (observatory, autoselect monitors, TUN driver).
pub struct Core {
    config: Arc<CoreConfig>,
    state: CoreState,
    shutdown: Shutdown,
    probe_runner: Arc<ProbeRunner>,
    tun: Arc<TunEndpoint>,
    tun_driver: Option<TunDriver>,
    runtime_handles: Vec<tokio::task::JoinHandle<()>>,
    dns_resolver: Arc<dyn DnsResolver>,
    dns_bootstrap_resolver: Arc<dyn DnsResolver>,
    dns_rules: Arc<crate::dns::DnsRules>,
    fake_dns: Arc<FakeDns>,
    transport_dialer: Arc<TransportDialer>,
    outbound_router: Arc<OutboundRouter>,
    connection_registry: Arc<ConnectionRegistry>,
    tun_runtime_options: TunOptions,
    tun_admission: Option<xray_tun::TunAdmissionPolicy>,
    startup_probe: Option<StartupProbeOptions>,
    runtime_logger: RuntimeLogger,
    policy: Arc<PolicyStore>,
    udp_table: Arc<UdpRelayTable>,
    bound_inbounds: Vec<(String, SocketAddr)>,
}

struct CoreDnsDependencies {
    destination: Arc<dyn DnsResolver>,
    bootstrap: Arc<dyn DnsResolver>,
    rules: Arc<crate::dns::DnsRules>,
}

impl Core {
    pub fn new(config: CoreConfig) -> Result<Self, CoreError> {
        Self::with_managed_dns_dependencies(
            config,
            Arc::new(xray_transport::SystemDnsResolver),
            Arc::new(TransportDialer::system()?),
            TunOptions::default(),
        )
    }

    /// Creates a core with an injected DNS resolver. The injected
    /// resolver is used as-is; `config.dns` hosts/servers are applied
    /// by the default constructors instead.
    pub fn with_dns_resolver(
        mut config: CoreConfig,
        dns_resolver: Arc<dyn DnsResolver>,
    ) -> Result<Self, CoreError> {
        let hosts = config.dns.hosts.clone();
        Self::build(
            config,
            CoreDnsDependencies {
                destination: Arc::clone(&dns_resolver),
                bootstrap: dns_resolver,
                rules: Arc::new(crate::dns::DnsRules::new(hosts)),
            },
            Arc::new(TransportDialer::system()?),
            TunOptions::default(),
        )
    }

    pub fn with_tun_runtime_options(
        config: CoreConfig,
        tun_runtime_options: TunOptions,
    ) -> Result<Self, CoreError> {
        Self::with_managed_dns_dependencies(
            config,
            Arc::new(xray_transport::SystemDnsResolver),
            Arc::new(TransportDialer::system()?),
            tun_runtime_options,
        )
    }

    /// Creates a managed-DNS core with an embedding-provided platform
    /// resolver. In `DnsBootstrapMode::System` the resolver is used
    /// after `dns.hosts` for destination fallback; in `StaticOnly` it
    /// is ignored and lookups fail closed outside `dns.hosts`.
    pub fn with_platform_dns_resolver(
        config: CoreConfig,
        platform_dns_resolver: Arc<dyn DnsResolver>,
    ) -> Result<Self, CoreError> {
        Self::with_platform_dns_resolver_and_tun_options(
            config,
            platform_dns_resolver,
            TunOptions::default(),
        )
    }

    pub fn with_platform_dns_resolver_and_tun_options(
        config: CoreConfig,
        platform_dns_resolver: Arc<dyn DnsResolver>,
        tun_runtime_options: TunOptions,
    ) -> Result<Self, CoreError> {
        Self::with_managed_dns_dependencies(
            config,
            platform_dns_resolver,
            Arc::new(TransportDialer::system()?),
            tun_runtime_options,
        )
    }

    /// Creates a core whose direct DNS sockets share the dialer's
    /// socket-protection policy.
    pub fn with_transport_dialer_and_tun_options(
        config: CoreConfig,
        transport_dialer: Arc<TransportDialer>,
        tun_runtime_options: TunOptions,
    ) -> Result<Self, CoreError> {
        Self::with_managed_dns_dependencies(
            config,
            Arc::new(xray_transport::SystemDnsResolver),
            transport_dialer,
            tun_runtime_options,
        )
    }

    fn with_managed_dns_dependencies(
        config: CoreConfig,
        platform_dns_resolver: Arc<dyn DnsResolver>,
        transport_dialer: Arc<TransportDialer>,
        tun_runtime_options: TunOptions,
    ) -> Result<Self, CoreError> {
        let rules = Arc::new(crate::dns::DnsRules::new(config.dns.hosts.clone()));
        // The destination resolver's fallback is the platform resolver in
        // System mode (hosts + configured servers first, platform last),
        // and a fail-closed resolver in StaticOnly mode (hosts +
        // configured servers only; the platform resolver is deliberately
        // not a fallback there, it is not silently dropped). In both
        // modes the dialer's socket protector, when one exists, is
        // threaded into the configured-server queries so destination DNS
        // bypasses the tunnel exactly like transport sockets do.
        let protector = transport_dialer.socket_protector_arc();
        let destination: Arc<dyn DnsResolver> = match tun_runtime_options.dns_bootstrap {
            xray_tun::DnsBootstrapMode::System => {
                CoreDnsResolver::from_config_with(
                    Some(&config.dns),
                    Arc::clone(&platform_dns_resolver),
                    protector,
                )
                .as_resolver()
            }
            xray_tun::DnsBootstrapMode::StaticOnly => {
                CoreDnsResolver::from_config_with(
                    Some(&config.dns),
                    Arc::new(crate::dns::FailClosedResolver),
                    protector,
                )
                .as_resolver()
            }
        };
        let bootstrap: Arc<dyn DnsResolver> = match tun_runtime_options.dns_bootstrap {
            xray_tun::DnsBootstrapMode::System => {
                Arc::new(xray_transport::SystemDnsResolver)
            }
            xray_tun::DnsBootstrapMode::StaticOnly => {
                Arc::new(crate::dns::FailClosedResolver)
            }
        };
        Self::build(
            config,
            CoreDnsDependencies {
                destination,
                bootstrap,
                rules,
            },
            transport_dialer,
            tun_runtime_options,
        )
    }

    pub fn with_runtime_dependencies(
        mut config: CoreConfig,
        dns_resolver: Arc<dyn DnsResolver>,
        transport_dialer: Arc<TransportDialer>,
    ) -> Result<Self, CoreError> {
        let hosts = config.dns.hosts.clone();
        Self::build(
            config,
            CoreDnsDependencies {
                destination: Arc::clone(&dns_resolver),
                bootstrap: dns_resolver,
                rules: Arc::new(crate::dns::DnsRules::new(hosts)),
            },
            transport_dialer,
            TunOptions::default(),
        )
    }

    pub fn with_runtime_dependencies_and_tun_options(
        mut config: CoreConfig,
        dns_resolver: Arc<dyn DnsResolver>,
        transport_dialer: Arc<TransportDialer>,
        tun_runtime_options: TunOptions,
    ) -> Result<Self, CoreError> {
        let hosts = config.dns.hosts.clone();
        Self::build(
            config,
            CoreDnsDependencies {
                destination: Arc::clone(&dns_resolver),
                bootstrap: dns_resolver,
                rules: Arc::new(crate::dns::DnsRules::new(hosts)),
            },
            transport_dialer,
            tun_runtime_options,
        )
    }

    fn build(
        config: CoreConfig,
        dns: CoreDnsDependencies,
        transport_dialer: Arc<TransportDialer>,
        tun_runtime_options: TunOptions,
    ) -> Result<Self, CoreError> {
        let config = Arc::new(config);
        let registry = Arc::new(ConnectionRegistry::new());
        let dial_env = crate::outbound::dial::DialEnv::new(
            Arc::clone(&transport_dialer),
            Arc::clone(&dns.destination),
            Arc::clone(&dns.bootstrap),
        );
        let router = OutboundRouter::new(
            Arc::clone(&config),
            dial_env,
            Arc::clone(&registry),
        )?;
        let fake_dns = Arc::new(match &config.dns.fake_ip {
            Some(fake_ip) if fake_ip.enabled => FakeDns::new(fake_ip),
            _ => FakeDns::disabled(),
        });
        let policy = Arc::new(PolicyStore::from_config(&config));
        let udp_table = Arc::new(UdpRelayTable::new(Arc::clone(&router)));
        let queue = tun_runtime_options
            .profile
            .tun_queue_options(tun_runtime_options.mtu);
        let tun = Arc::new(TunEndpoint::new_with_queue_depths(
            xray_tun::TunConfig {
                mtu: tun_runtime_options.mtu.get(),
                queue_depth: queue.inbound_queue_depth,
            },
            queue.inbound_queue_depth,
            queue.outbound_queue_depth,
        ));
        let tun_driver = TunDriver::new(
            &config,
            tun_runtime_options.clone(),
            Arc::clone(&router),
            Arc::clone(&fake_dns),
        );
        // The TUN driver's own endpoint is the same one the core
        // exposes: when a driver exists, use its endpoint so the FFI's
        // `tun()` sees the driver's queues.
        let tun = match &tun_driver {
            Some(driver) => driver.endpoint_handle(),
            None => tun,
        };
        Ok(Self {
            config,
            state: CoreState::Created,
            shutdown: Shutdown::new(),
            probe_runner: Arc::new(ProbeRunner::new()),
            tun,
            tun_driver,
            runtime_handles: Vec::new(),
            dns_resolver: dns.destination,
            dns_bootstrap_resolver: dns.bootstrap,
            dns_rules: dns.rules,
            fake_dns,
            transport_dialer,
            outbound_router: router,
            connection_registry: registry,
            tun_runtime_options,
            tun_admission: None,
            startup_probe: None,
            runtime_logger: RuntimeLogger::disabled(),
            policy,
            udp_table,
            bound_inbounds: Vec::new(),
        })
    }

    pub fn state(&self) -> CoreState {
        self.state
    }

    pub fn config(&self) -> &Arc<CoreConfig> {
        &self.config
    }

    pub fn tun_runtime_options(&self) -> &TunOptions {
        &self.tun_runtime_options
    }

    /// Builder-style startup probe (kept for the old call sites).
    pub fn with_startup_probe(mut self, options: StartupProbeOptions) -> Self {
        self.startup_probe = Some(options);
        self
    }

    /// Sets the host admission policy. Fails while the core is running
    /// (the stack takes the policy at start).
    pub fn set_tun_admission(
        &mut self,
        tun_admission: Option<xray_tun::TunAdmissionPolicy>,
    ) -> Result<(), CoreError> {
        if self.state == CoreState::Running {
            return Err(CoreError::AlreadyRunning);
        }
        self.tun_admission = tun_admission;
        Ok(())
    }

    pub fn set_startup_probe(&mut self, options: Option<StartupProbeOptions>) {
        self.startup_probe = options;
    }

    pub fn set_runtime_logger(&mut self, runtime_logger: RuntimeLogger) {
        self.runtime_logger = runtime_logger;
    }

    pub fn runtime_logger(&self) -> &RuntimeLogger {
        &self.runtime_logger
    }

    pub fn outbound_graph(&self) -> &OutboundGraph {
        self.outbound_router.graph()
    }

    pub fn outbound_factory(&self) -> &OutboundFactory {
        self.outbound_router.factory()
    }

    pub fn outbound_selection(&self) -> &crate::outbound::OutboundSelectionOverlay {
        self.outbound_router.selection()
    }

    pub fn router(&self) -> &Arc<OutboundRouter> {
        &self.outbound_router
    }

    pub fn set_outbound_selector_override(
        &self,
        group_tag: &str,
        outbound_tag: &str,
    ) -> Result<u64, CoreError> {
        self.outbound_router
            .selection()
            .set_override(group_tag, outbound_tag)
    }

    pub fn clear_outbound_selector_override(&self, group_tag: &str) -> Result<u64, CoreError> {
        self.outbound_router.selection().clear_override(group_tag)
    }

    pub fn outbound_selection_snapshot(&self) -> crate::outbound::OutboundSelectionSnapshot {
        self.outbound_router.selection().snapshot()
    }

    pub fn outbound_health_snapshot(&self) -> crate::outbound::OutboundHealthSnapshot {
        self.outbound_router.selection().health_snapshot()
    }

    pub fn replace_routing_policy(&self, routing: RoutingConfig) -> Result<u64, CoreError> {
        self.outbound_router.replace_routing_policy(routing)
    }

    pub fn routing_policy_snapshot(&self) -> crate::outbound::RoutingPolicySnapshot {
        self.outbound_router.routing_policy_snapshot()
    }

    pub fn connection_snapshot(&self) -> crate::connection::ConnectionSnapshot {
        self.connection_registry.snapshot()
    }

    pub fn outbound_accounting_snapshot(&self) -> crate::connection::OutboundAccountingSnapshot {
        self.connection_registry.accounting_snapshot()
    }

    pub fn autoselect_status_json(&self) -> String {
        self.outbound_router.autoselect_status_json()
    }

    pub fn autoselect_pin(&self, group_tag: &str, member_tag: &str) -> bool {
        self.outbound_router.autoselect_pin(group_tag, member_tag)
    }

    pub fn autoselect_network_changed(&self) {
        self.outbound_router.autoselect_network_changed();
        self.rebind_wireguard();
        self.rebind_hysteria();
    }

    pub fn close_connection(
        &self,
        id: crate::connection::ConnectionId,
    ) -> Result<u64, crate::connection::ConnectionCloseError> {
        self.connection_registry.close(id)
    }

    pub fn rebind_hysteria(&self) -> u64 {
        self.outbound_router.factory().rebind_hysteria()
    }

    /// Rebinds the live QUIC sessions after a network change.
    ///
    /// Returns 1 as a boolean-ish acknowledgement that the network-change
    /// notification was fanned out — not a rebound-session count: the
    /// transport dialer owns the QUIC sessions and exposes no count of
    /// rebound sessions, so there is no real number to return here.
    pub fn rebind_quic(&self) -> u64 {
        // QUIC sessions are owned by the transport dialer; a network
        // change is fanned out through its network-change notifier.
        self.transport_dialer.network_changes().notify();
        1
    }

    pub fn rebind_wireguard(&self) -> u64 {
        self.outbound_router.factory().rebind_wireguard()
    }

    pub fn cancel_outbound_probes(&self) {
        self.probe_runner.cancel_probes();
    }

    pub fn cancel_inflight_outbound_probes(&self) {
        self.probe_runner.cancel_inflight_probes();
    }

    /// Runs the configured startup probe once (preflight). No-op when
    /// no probe is configured.
    pub async fn preflight_startup_probe(&self) -> Result<(), CoreError> {
        let Some(options) = &self.startup_probe else {
            return Ok(());
        };
        self.probe_runner
            .probe_outbound_url(&self.outbound_router, options)
            .await
            .map(|_| ())
            .map_err(|err| match err {
                crate::startup_probe::OutboundProbeError::Core(err) => err,
                other => CoreError::OutboundProbeFailed(other.to_string()),
            })
    }

    /// Probes a URL through an outbound (on-demand probe).
    pub async fn probe_outbound_url(
        &self,
        options: StartupProbeOptions,
    ) -> Result<OutboundProbeOutcome, crate::startup_probe::OutboundProbeError> {
        self.probe_runner
            .probe_outbound_url(&self.outbound_router, &options)
            .await
            .map(|delay| OutboundProbeOutcome::Reachable { delay })
    }

    /// The listen address of a bound inbound, by tag.
    pub fn inbound_addr(&self, tag: Option<&str>) -> Option<SocketAddr> {
        self.bound_inbounds
            .iter()
            .find(|(inbound_tag, _)| tag.is_none_or(|wanted| inbound_tag == wanted))
            .map(|(_, addr)| *addr)
    }

    /// Starts the core: binds the inbounds, runs the startup probe,
    /// and spawns the observatory, one autoselect monitor per group,
    /// the TUN driver and the reverse bridges.
    pub async fn start(&mut self) -> Result<(), CoreError> {
        if self.state == CoreState::Running {
            return Err(CoreError::AlreadyRunning);
        }
        if self.state == CoreState::Stopped {
            return Err(CoreError::AlreadyStopped);
        }
        let mut bound: Vec<(String, SocketAddr)> = Vec::new();
        let mut any_inbound = false;
        for inbound in &self.config.inbounds {
            match &inbound.protocol {
                InboundProtocol::Socks(settings) => {
                    let listener = bind_inbound_listener(inbound)?;
                    bound.push((inbound_tag_of(inbound), listener.local_addr().map_err(CoreError::Io)?));
                    let settings = settings.clone();
                    let tag = inbound_tag_of(inbound);
                    let router = Arc::clone(&self.outbound_router);
                    let udp_table = Arc::clone(&self.udp_table);
                    let registry = Arc::clone(&self.connection_registry);
                    let sniffing = inbound.sniffing.clone();
                    let policy = Arc::clone(&self.policy);
                    let shutdown = self.shutdown.subscribe();
                    self.runtime_handles.push(tokio::spawn(async move {
                        crate::socks::serve_socks_listener(
                            listener, settings, tag, router, udp_table, registry, sniffing,
                            policy, shutdown,
                        )
                        .await;
                    }));
                    any_inbound = true;
                }
                InboundProtocol::Http(settings) => {
                    let listener = bind_inbound_listener(inbound)?;
                    bound.push((inbound_tag_of(inbound), listener.local_addr().map_err(CoreError::Io)?));
                    let settings = settings.clone();
                    let tag = inbound_tag_of(inbound);
                    let router = Arc::clone(&self.outbound_router);
                    let registry = Arc::clone(&self.connection_registry);
                    let policy = Arc::clone(&self.policy);
                    let shutdown = self.shutdown.subscribe();
                    self.runtime_handles.push(tokio::spawn(async move {
                        crate::http::serve_http_listener(
                            listener, settings, tag, router, registry, policy, shutdown,
                        )
                        .await;
                    }));
                    any_inbound = true;
                }
                InboundProtocol::Tproxy(settings) => {
                    let listen = parse_listen(inbound)?;
                    let listener = crate::socks::tproxy::bind_tproxy_listener(settings, listen)
                        .await?;
                    bound.push((inbound_tag_of(inbound), listener.local_addr().map_err(CoreError::Io)?));
                    // TPROXY flows are served like SOCKS CONNECTs with
                    // the original destination: the listener task below
                    // reads SO_ORIGINAL_DST per connection.
                    let tag = inbound_tag_of(inbound);
                    let router = Arc::clone(&self.outbound_router);
                    let registry = Arc::clone(&self.connection_registry);
                    let policy = Arc::clone(&self.policy);
                    let udp_table = Arc::clone(&self.udp_table);
                    let sniffing = inbound.sniffing.clone();
                    let shutdown = self.shutdown.subscribe();
                    self.runtime_handles.push(tokio::spawn(async move {
                        serve_tproxy_listener(
                            listener, tag, router, udp_table, registry, sniffing, policy,
                            shutdown,
                        )
                        .await;
                    }));
                    any_inbound = true;
                }
                InboundProtocol::Tun => {
                    any_inbound = true;
                }
            }
        }
        if !any_inbound {
            return Err(CoreError::NoSupportedInbound);
        }
        self.bound_inbounds = bound;
        // Startup probe runs before the core reports Running.
        self.preflight_startup_probe().await?;
        // TUN driver (owns the stack; bridge tasks talk to it through
        // channels).
        if let Some(driver) = self.tun_driver.take() {
            let mut driver = driver;
            if let Some(policy) = self.tun_admission.take() {
                driver.set_admission(policy, self.shutdown.subscribe());
            }
            self.runtime_handles
                .push(driver.spawn(self.shutdown.subscribe()));
        }
        // Observatory.
        if let Some(observatory) =
            ObservatoryRuntime::new(&self.config, Arc::clone(&self.outbound_router))
        {
            let shutdown = self.shutdown.subscribe();
            self.runtime_handles
                .push(tokio::spawn(async move {
                    run_observatory(observatory, shutdown).await;
                }));
        }
        // One monitor per autoselect group.
        for group in self.outbound_router.factory().autoselect_groups() {
            let group = Arc::clone(group);
            let router = Arc::clone(&self.outbound_router);
            let shutdown = self.shutdown.subscribe();
            self.runtime_handles.push(tokio::spawn(async move {
                run_autoselect_monitor(group, router, shutdown).await;
            }));
        }
        // Reverse bridges are unsupported: `crate::reverse` documents
        // that no control connection is dialled (audit-1029 m17), so
        // nothing is spawned here.
        // Periodic runtime stats log.
        {
            let registry = Arc::clone(&self.connection_registry);
            let tun = Some(self.tun_handle());
            let logger = self.runtime_logger.clone();
            let shutdown = self.shutdown.subscribe();
            self.runtime_handles.push(tokio::spawn(async move {
                crate::runtime_stats_log::run_runtime_stats_log(
                    registry, tun, logger, shutdown,
                )
                .await;
            }));
        }
        self.state = CoreState::Running;
        self.runtime_logger
            .debug(|| "core started".to_owned());
        Ok(())
    }

    /// Stops the core: signals shutdown, waits for the background
    /// tasks, and closes the TUN endpoint.
    pub async fn stop(&mut self) -> Result<(), CoreError> {
        if self.state != CoreState::Running {
            return Err(CoreError::AlreadyStopped);
        }
        self.shutdown.signal();
        let handles = std::mem::take(&mut self.runtime_handles);
        for handle in handles {
            let _ = handle.await;
        }
        self.tun.close();
        self.state = CoreState::Stopped;
        Ok(())
    }

    pub fn tun(&self) -> &TunEndpoint {
        &self.tun
    }

    pub fn tun_handle(&self) -> Arc<TunEndpoint> {
        Arc::clone(&self.tun)
    }

    /// The DNS resolver for outbound server names.
    pub fn dns_resolver(&self) -> &Arc<dyn DnsResolver> {
        &self.dns_resolver
    }

    /// The bootstrap resolver (hosts-only in StaticOnly mode).
    pub fn dns_bootstrap_resolver(&self) -> &Arc<dyn DnsResolver> {
        &self.dns_bootstrap_resolver
    }

    pub fn dns_rules(&self) -> &Arc<crate::dns::DnsRules> {
        &self.dns_rules
    }

    pub fn fake_dns(&self) -> &Arc<FakeDns> {
        &self.fake_dns
    }
}

/// The tag of an inbound (config tag, or `inbound-<port>` fallback).
fn inbound_tag_of(inbound: &InboundConfig) -> String {
    inbound
        .tag
        .clone()
        .unwrap_or_else(|| format!("inbound-{}", inbound.port))
}

/// Parses an inbound's listen address.
fn parse_listen(inbound: &InboundConfig) -> Result<SocketAddr, CoreError> {
    let host = if inbound.listen.is_empty() {
        "127.0.0.1"
    } else {
        inbound.listen.as_str()
    };
    format!("{host}:{}", inbound.port)
        .parse()
        .map_err(|_| CoreError::UnsupportedOutboundServerAddress)
}

/// Binds a TCP listener for a SOCKS/HTTP inbound, enforcing the
/// loopback rule: a non-loopback listen needs
/// `allowUnauthenticatedLan`, or start fails.
fn bind_inbound_listener(
    inbound: &InboundConfig,
) -> Result<tokio::net::TcpListener, CoreError> {
    let addr = parse_listen(inbound)?;
    if !addr.ip().is_loopback() && !inbound.allow_unauthenticated_lan {
        return Err(CoreError::UnauthenticatedLanExposure);
    }
    let std_listener =
        std::net::TcpListener::bind(addr).map_err(CoreError::Io)?;
    std_listener
        .set_nonblocking(true)
        .map_err(CoreError::Io)?;
    tokio::net::TcpListener::from_std(std_listener).map_err(CoreError::Io)
}

/// Serves a TPROXY listener: each accepted connection's original
/// destination is read with `SO_ORIGINAL_DST` and served as a CONNECT
/// to that destination.
async fn serve_tproxy_listener(
    listener: tokio::net::TcpListener,
    inbound_tag: String,
    router: Arc<OutboundRouter>,
    udp_table: Arc<UdpRelayTable>,
    registry: Arc<ConnectionRegistry>,
    sniffing: Option<xray_config::InboundSniffingConfig>,
    policy: Arc<PolicyStore>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else {
                    continue;
                };
                let destination = match crate::socks::tproxy::original_destination(&stream) {
                    Ok(destination) => destination,
                    Err(_) => continue,
                };
                let tag = inbound_tag.clone();
                let router = Arc::clone(&router);
                let registry = Arc::clone(&registry);
                let policy = Arc::clone(&policy);
                let _ = udp_table;
                let _ = sniffing;
                let _ = policy;
                let shutdown = shutdown.clone();
                tokio::spawn(async move {
                    let _ = serve_tproxy_connection(
                        stream, destination, tag, router, registry, shutdown,
                    )
                    .await;
                });
            }
        }
    }
}

async fn serve_tproxy_connection(
    mut stream: tokio::net::TcpStream,
    destination: SocketAddr,
    inbound_tag: String,
    router: Arc<OutboundRouter>,
    registry: Arc<ConnectionRegistry>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), CoreError> {
    use xray_routing::{Network, Target, TargetAddr};
    let target = Target::new(
        TargetAddr::Ip(destination.ip()),
        destination.port(),
        Network::Tcp,
    );
    let session = SessionInfo {
        inbound_tag: Some(inbound_tag.clone()),
        source: stream.peer_addr().ok(),
        local: stream.local_addr().ok(),
        ..SessionInfo::default()
    };
    let (mut outbound, tag) = tokio::select! {
        result = router.dial_tcp_for_session(&session, &target) => result?,
        _ = shutdown.changed() => return Err(CoreError::AlreadyStopped),
    };
    let (connection_id, _traffic) = registry.register(
        Some(inbound_tag),
        Some(tag),
        Network::Tcp,
        target,
    );
    registry.mark_active(connection_id);
    let result = crate::socks::relay_streams(&mut stream, &mut outbound).await;
    registry.finish(connection_id);
    result.map_err(CoreError::Io)?;
    Ok(())
}

/// One autoselect monitor: probes due members and records the results.
/// A monitor never dials flows — it only measures.
///
/// The first round runs immediately (the old code slept the full active
/// interval first, so nothing was measured for 30 s after start). Between
/// rounds the monitor ticks every [`MONITOR_TICK`] and wakes early on the
/// group's notification (traffic, selection change) or shutdown; whether
/// a member is actually due is the group's own `due_probes` decision
/// (next-probe time, idle state). Due members are probed concurrently,
/// up to `settings.concurrency` at once, and a failed primary probe is
/// retried once against `settings.fallback_probe_url` before the failure
/// is recorded.
async fn run_autoselect_monitor(
    group: Arc<crate::outbound::AutoselectGroup>,
    router: Arc<OutboundRouter>,
    mut shutdown: watch::Receiver<bool>,
) {
    // The group is live from core start.
    group
        .started
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let mut first_round = true;
    loop {
        if !first_round {
            tokio::select! {
                _ = tokio::time::sleep(crate::outbound::autoselect::MONITOR_TICK) => {}
                _ = group.notified() => {}
                changed = shutdown.changed() => {
                    let _ = changed;
                    if *shutdown.borrow() {
                        return;
                    }
                }
            }
        }
        first_round = false;
        if *shutdown.borrow() {
            return;
        }
        let due = group.due_probes();
        if due.is_empty() {
            continue;
        }
        let concurrency = group.settings.concurrency.max(1) as usize;
        for batch in due.chunks(concurrency) {
            let mut handles = Vec::with_capacity(batch.len());
            for &index in batch {
                let Some(tag) = group.member_tags().get(index).cloned() else {
                    // Marked probing by `due_probes` but gone: unmark it
                    // so a later tick can launch it again.
                    group.release_probe(index);
                    continue;
                };
                let group = Arc::clone(&group);
                let router = Arc::clone(&router);
                let probe_url = group.settings.probe_url.clone();
                let fallback_url = group.settings.fallback_probe_url.clone();
                let timeout = group.settings.probe_timeout;
                handles.push(tokio::spawn(async move {
                    let result = router
                        .probe_outbound(&tag, &probe_url, timeout)
                        .await
                        .map_err(|err| err.to_string());
                    let result = match result {
                        Ok(delay) => Ok(delay),
                        Err(_) => {
                            router
                                .probe_outbound(&tag, &fallback_url, timeout)
                                .await
                                .map_err(|err| err.to_string())
                        }
                    };
                    // `record_probe` clears the probing mark, so there
                    // is no `release_probe` afterwards.
                    group.record_probe(index, result);
                }));
            }
            for handle in handles {
                let _ = handle.await;
            }
            if *shutdown.borrow() {
                return;
            }
        }
    }
}

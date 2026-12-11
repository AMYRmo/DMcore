//! The Xray JSON configuration model (DMcore 0.11.0 rewrite).
//!
//! Plain data types only: no I/O, no JSON parsing (see `parser`), no
//! dialing. Field names and defaults follow Xray-core as read by the
//! compatibility document (`docs/config-compatibility.md`); anything the
//! core refuses at parse time is a [`ConfigModelError`] here instead of a
//! silently wrong value.
//!
//! Secrets (`Zeroizing<String>`, key material) are redacted in `Debug`
//! output wherever they appear.

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use std::fmt;

use uuid::Uuid;
use xray_routing::{
    Cidr, DomainMatcherSetBuilder, DomainMatcherSetError, DomainRegexError,
};
pub use xray_routing::{
    DnsHostTarget, DnsIpFilter, DomainHostIndex, DomainMatcher, DomainMatcherSet, DomainNameMode,
    IpMatcherSet, Network, RegexMatcher, TargetAddr,
};
// Canonical homes for the shared types (round 11): the routing crate
// owns `Network`/`TargetAddr` and the proxy crate owns the freedom /
// blackhole types, so the whole workspace agrees on one identity for
// each instead of three near-identical copies.
pub use xray_proxy::blackhole::BlackholeResponse;
pub use xray_proxy::freedom::{FreedomRedirect, ProxyProtocolVersion};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigModelError {
    #[error("reality short id cannot exceed 8 bytes")]
    RealityShortIdTooLong,
    #[error("CIDR prefix length {prefix} exceeds max {max}")]
    InvalidCidrPrefix { prefix: u8, max: u8 },
    #[error("invalid domain regex `{pattern}`: {message}")]
    InvalidDomainRegex { pattern: String, message: String },
    #[error("invalid domain matcher set: {message}")]
    InvalidDomainMatcherSet { message: String },
    #[error("DNS qtype range start {start} exceeds end {end}")]
    InvalidDnsQTypeRange { start: u16, end: u16 },
    #[error("routing port range start {start} exceeds end {end}")]
    InvalidRoutingPortRange { start: u16, end: u16 },
}

impl From<DomainRegexError> for ConfigModelError {
    fn from(error: DomainRegexError) -> Self {
        Self::InvalidDomainRegex {
            pattern: error.pattern,
            message: error.message,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreConfig {
    pub inbounds: Vec<InboundConfig>,
    pub outbounds: Vec<OutboundConfig>,
    pub default_outbound_tag: Option<String>,
    pub routing: RoutingConfig,
    pub observatory: Option<ObservatoryConfig>,
    pub dns: DnsConfig,
    pub policy: PolicyConfig,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            inbounds: Vec::new(),
            outbounds: Vec::new(),
            default_outbound_tag: None,
            routing: RoutingConfig::default(),
            observatory: None,
            dns: DnsConfig::default(),
            policy: PolicyConfig::default(),
        }
    }
}

pub const DEFAULT_OBSERVATORY_PROBE_URL: &str = "https://www.google.com/generate_204";
pub const DEFAULT_OBSERVATORY_PROBE_INTERVAL: Duration = Duration::from_secs(10);
pub const OBSERVATORY_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Xray-compatible periodic URL probe configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservatoryConfig {
    pub subject_selectors: Vec<String>,
    pub probe_url: String,
    pub probe_interval: Duration,
    pub enable_concurrency: bool,
}

impl Default for ObservatoryConfig {
    fn default() -> Self {
        Self {
            subject_selectors: Vec::new(),
            probe_url: DEFAULT_OBSERVATORY_PROBE_URL.to_owned(),
            probe_interval: DEFAULT_OBSERVATORY_PROBE_INTERVAL,
            enable_concurrency: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutingConfig {
    pub rules: Vec<RoutingRule>,
    pub balancers: Vec<RoutingBalancer>,
    pub domain_strategy: RoutingDomainStrategy,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RoutingDomainStrategy {
    #[default]
    AsIs,
    IpIfNonMatch,
    IpOnDemand,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutingBalancer {
    pub tag: String,
    pub selectors: Vec<String>,
    pub strategy: RoutingBalancerStrategy,
    pub fallback_tag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutingBalancerStrategy {
    Random,
    RoundRobin,
    LeastPing,
    LeastLoad(RoutingLeastLoadSettings),
}

impl Default for RoutingBalancerStrategy {
    fn default() -> Self {
        Self::Random
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutingLeastLoadSettings {
    pub expected: u8,
    pub max_rtt: Option<Duration>,
    pub tolerance_millionths: u32,
    pub baselines: Vec<Duration>,
    pub costs: Vec<RoutingLeastLoadCost>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutingLeastLoadCost {
    pub tag_substring: String,
    pub value_millionths: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsConfig {
    pub fake_ip: Option<DnsFakeIpConfig>,
    pub servers: Vec<DnsServerConfig>,
    pub hosts: DomainHostIndex<DnsHostTarget>,
    pub tag: String,
    pub query_strategy: DnsQueryStrategy,
    pub check_system_routes: bool,
    pub disable_cache: bool,
    pub serve_stale: bool,
    pub serve_expired_ttl: u32,
    pub disable_fallback: bool,
    pub disable_fallback_if_match: bool,
    pub client_ip: Option<IpAddr>,
    pub enable_parallel_query: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DnsQueryStrategy {
    #[default]
    UseIp,
    UseIpv4,
    UseIpv6,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum DnsServerTransport {
    #[default]
    Classic,
    TcpRouted,
    TcpLocal,
    TlsRouted,
    HttpsRouted,
    HttpsLocal,
    QuicLocal,
}

pub const DEFAULT_DNS_SERVER_TIMEOUT_MS: u64 = 4_000;
pub const DEFAULT_DNS_POLICY_KEY: &str = "default";
pub const MAX_DNS_SERVE_EXPIRED_TTL_SECONDS: u32 = 24 * 60 * 60;
pub const MAX_DNS_SERVER_TIMEOUT_MS: u64 = i64::MAX as u64 / 2 / 1_000_000;

/// One DNS server: either a bare address, or a policy object naming one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsServerConfig {
    Ip(SocketAddr),
    Domain { domain: String, port: u16 },
    Policy(Box<DnsNameServerConfig>),
}

impl DnsServerConfig {
    pub fn endpoint(&self) -> DnsServerEndpoint {
        match self {
            Self::Ip(addr) => DnsServerEndpoint::Ip(*addr),
            Self::Domain { domain, port } => DnsServerEndpoint::Domain {
                domain: domain.clone(),
                port: *port,
            },
            Self::Policy(policy) => policy.endpoint.clone(),
        }
    }
}

impl Default for DnsServerConfig {
    fn default() -> Self {
        Self::Ip(SocketAddr::from(([1, 1, 1, 1], 53)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsNameServerConfig {
    pub endpoint: DnsServerEndpoint,
    pub transport: DnsServerTransport,
    pub https_path: Option<String>,
    pub domains: DomainMatcherSet,
    pub expected_ips: DnsIpFilter,
    pub unexpected_ips: DnsIpFilter,
    pub tag: String,
    pub timeout_ms: u64,
    pub skip_fallback: bool,
    pub query_strategy: DnsQueryStrategy,
    pub check_system_routes: bool,
    pub final_query: bool,
    pub client_ip: Option<IpAddr>,
    pub policy_key: String,
}

impl Default for DnsNameServerConfig {
    fn default() -> Self {
        Self {
            endpoint: DnsServerEndpoint::Ip(SocketAddr::from(([1, 1, 1, 1], 53))),
            transport: DnsServerTransport::Classic,
            https_path: None,
            domains: empty_domain_matcher_set(),
            expected_ips: DnsIpFilter::builder().build(),
            unexpected_ips: DnsIpFilter::builder().build(),
            tag: String::new(),
            timeout_ms: DEFAULT_DNS_SERVER_TIMEOUT_MS,
            skip_fallback: false,
            query_strategy: DnsQueryStrategy::UseIp,
            check_system_routes: false,
            final_query: false,
            client_ip: None,
            policy_key: DEFAULT_DNS_POLICY_KEY.to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsServerEndpoint {
    Ip(SocketAddr),
    Domain { domain: String, port: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsFakeIpConfig {
    pub enabled: bool,
    pub ipv4_pool: IpCidr,
    pub pool_size: u32,
    pub ttl: u32,
}

impl Default for DnsFakeIpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ipv4_pool: IpCidr::full(IpAddr::from([198, 18, 0, 0])),
            pool_size: 32_768,
            ttl: 60,
        }
    }
}

/// An empty compiled domain matcher set. An empty list always compiles.
fn empty_domain_matcher_set() -> DomainMatcherSet {
    DomainMatcherSet::compile(&[], DomainNameMode::Routing)
        .expect("an empty domain matcher set always compiles")
}

/// One routing rule: conditions on the connection, and where it goes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutingRule {
    pub inbound_tags: Vec<String>,
    pub networks: Option<Vec<Network>>,
    pub port_ranges: Option<Vec<RoutingPortRange>>,
    pub domain_matchers: Option<DomainMatcherSet>,
    pub ip_matchers: Option<IpMatcherSet>,
    pub local_os: Vec<String>,
    pub origin: RoutingOrigin,
    pub protocols: Option<Vec<String>>,
    pub attributes: Option<RoutingAttributes>,
    pub target: RoutingRuleTarget,
}

/// The connection a routing rule is tested against. Borrowed so the
/// hot path allocates nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouteContext<'a> {
    pub inbound_tag: Option<&'a str>,
    pub source: Option<SocketAddr>,
    pub local: Option<SocketAddr>,
    pub user: Option<&'a str>,
    pub protocol: Option<&'a str>,
    pub attributes: Option<&'a ContentAttributes>,
}

impl RoutingRule {
    /// Whether the rule has at least one effective condition. A rule with
    /// none matches everything and is refused at parse time.
    pub fn has_condition(&self) -> bool {
        !self.local_os.is_empty()
            || !self.inbound_tags.is_empty()
            || self.networks.is_some()
            || self.port_ranges.is_some()
            || self.domain_matchers.is_some()
            || self.ip_matchers.is_some()
            || !self.origin.is_empty()
            || self.protocols.is_some()
            || self.attributes.is_some()
    }

    /// Tests this rule against a connection. Domain/IP matchers are the
    /// compiled sets; a rule with no matchers in a category matches every
    /// value in that category.
    pub fn matches(&self, ctx: &RouteContext<'_>) -> bool {
        if !self.inbound_tags.is_empty() {
            match ctx.inbound_tag {
                Some(tag) if self.inbound_tags.iter().any(|t| t == tag) => {}
                _ => return false,
            }
        }
        // Network, port, domain and IP conditions live on the target, not
        // the context; see `matches_target`.
        if let Some(domain_matchers) = &self.domain_matchers {
            let _ = domain_matchers;
        }
        if let Some(ip_matchers) = &self.ip_matchers {
            let _ = ip_matchers;
        }
        if !self.local_os.is_empty() && !self.local_os.iter().any(|os| os == LOCAL_OS) {
            return false;
        }
        if let Some(protocols) = &self.protocols {
            match ctx.protocol {
                Some(protocol)
                    if protocols.iter().any(|p| p.eq_ignore_ascii_case(protocol)) => {}
                _ => return false,
            }
        }
        if !self.origin.matches(ctx) {
            return false;
        }
        if let Some(attributes) = &self.attributes {
            if !attributes.matches(ctx.attributes) {
                return false;
            }
        }
        true
    }

    /// Tests the rule's network/port/domain/IP conditions against a
    /// concrete target. The core calls this after `matches` passes the
    /// context checks.
    pub fn matches_target(
        &self,
        network: Network,
        port: u16,
        domain: Option<&str>,
        ip: Option<IpAddr>,
    ) -> bool {
        if let Some(networks) = &self.networks {
            if !networks.contains(&network) {
                return false;
            }
        }
        if let Some(port_ranges) = &self.port_ranges {
            if !port_ranges.iter().any(|range| range.contains(port)) {
                return false;
            }
        }
        if let Some(domain_matchers) = &self.domain_matchers {
            match domain {
                Some(domain) if domain_matchers.matches(domain) => {}
                _ => return false,
            }
        }
        if let Some(ip_matchers) = &self.ip_matchers {
            match ip {
                Some(ip) if ip_matchers.matches(ip) => {}
                _ => return false,
            }
        }
        true
    }
}

/// Sniffed content attributes (`attrs` in a routing rule).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ContentAttributes {
    pub entries: Vec<(String, String)>,
}

impl fmt::Debug for ContentAttributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContentAttributes")
            .field("entries", &self.entries)
            .finish()
    }
}

impl ContentAttributes {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }
}

/// A routing rule's `attrs`: regexes matched against content attributes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutingAttributes {
    pub patterns: Vec<(String, RegexMatcher)>,
}

impl RoutingAttributes {
    /// Inserts a pattern, replacing any earlier pattern for the same
    /// (Go-lowercased) attribute name.
    pub fn insert(&mut self, name: &str, pattern: RegexMatcher) {
        let name = go_lowercase(name);
        match self.patterns.iter_mut().find(|(known, _)| *known == name) {
            Some((_, known)) => *known = pattern,
            None => self.patterns.push((name.into_owned(), pattern)),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub fn matches(&self, attributes: Option<&ContentAttributes>) -> bool {
        let Some(attributes) = attributes else {
            return self.patterns.is_empty();
        };
        self.patterns.iter().all(|(key, matcher)| {
            attributes
                .get(key)
                .is_some_and(|value| matcher.is_match(value))
        })
    }
}

/// Lowercases ASCII text the way Go's `strings.ToLower` does for the
/// ASCII range, and Unicode-lowercases the rest. Only `İ` lowercases to
/// more than one character in Rust.
pub fn go_lowercase(text: &str) -> std::borrow::Cow<'_, str> {
    if text.is_ascii() {
        return if text.bytes().any(|byte| byte.is_ascii_uppercase()) {
            text.to_ascii_lowercase().into()
        } else {
            text.into()
        };
    }
    text.chars()
        .flat_map(|character| {
            let mut lower = character.to_lowercase();
            let first = lower.next().unwrap_or(character);
            let rest = (character != 'İ').then_some(lower).into_iter().flatten();
            std::iter::once(first).chain(rest)
        })
        .collect::<String>()
        .into()
}

/// A routing rule's conditions on where a connection comes from: `sourceIP`,
/// `sourcePort`, `localIP`, `localPort` and `user`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutingOrigin {
    pub source_ips: Option<IpMatcherSet>,
    pub source_ports: Option<Vec<RoutingPortRange>>,
    pub local_ips: Option<IpMatcherSet>,
    pub local_ports: Option<Vec<RoutingPortRange>>,
    pub users: Option<RoutingUsers>,
}

impl RoutingOrigin {
    pub fn is_empty(&self) -> bool {
        self.source_ips.is_none()
            && self.source_ports.is_none()
            && self.local_ips.is_none()
            && self.local_ports.is_none()
            && self.users.is_none()
    }

    pub fn matches(&self, ctx: &RouteContext<'_>) -> bool {
        if let Some(source_ips) = &self.source_ips {
            match ctx.source {
                Some(source) if source_ips.matches(source.ip()) => {}
                _ => return false,
            }
        }
        if let Some(source_ports) = &self.source_ports {
            match ctx.source {
                Some(source)
                    if source_ports
                        .iter()
                        .any(|range| range.contains(source.port())) => {}
                _ => return false,
            }
        }
        if let Some(local_ips) = &self.local_ips {
            match ctx.local {
                Some(local) if local_ips.matches(local.ip()) => {}
                _ => return false,
            }
        }
        if let Some(local_ports) = &self.local_ports {
            match ctx.local {
                Some(local)
                    if local_ports
                        .iter()
                        .any(|range| range.contains(local.port())) => {}
                _ => return false,
            }
        }
        if let Some(users) = &self.users {
            match ctx.user {
                Some(user) if users.matches(user) => {}
                _ => return false,
            }
        }
        true
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutingUsers {
    pub names: Vec<String>,
    pub patterns: Vec<RegexMatcher>,
}

impl RoutingUsers {
    pub fn matches(&self, user: &str) -> bool {
        self.names.iter().any(|name| name == user)
            || self.patterns.iter().any(|pattern| pattern.is_match(user))
    }
}

pub const LOCAL_OS: &str = if cfg!(target_os = "macos") {
    "macos"
} else if cfg!(target_os = "windows") {
    "windows"
} else if cfg!(target_os = "ios") {
    "ios"
} else if cfg!(target_os = "android") {
    "android"
} else {
    "linux"
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutingRuleTarget {
    Outbound(String),
    Balancer(String),
}

impl Default for RoutingRuleTarget {
    fn default() -> Self {
        Self::Outbound(String::new())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutingPortRange {
    pub start: u16,
    pub end: u16,
}

impl RoutingPortRange {
    pub const fn single(port: u16) -> Self {
        Self { start: port, end: port }
    }

    pub fn new(start: u16, end: u16) -> Result<Self, ConfigModelError> {
        if start > end {
            return Err(ConfigModelError::InvalidRoutingPortRange { start, end });
        }
        Ok(Self { start, end })
    }

    pub fn contains(&self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }
}

impl Default for RoutingPortRange {
    fn default() -> Self {
        Self { start: 0, end: 0 }
    }
}

/// Compiles routing matchers ([`DomainNameMode::Routing`]).
pub fn compile_domain_matchers(
    matchers: &[DomainMatcher],
) -> Result<DomainMatcherSet, ConfigModelError> {
    DomainMatcherSet::compile(matchers, DomainNameMode::Routing).map_err(domain_matcher_set_error)
}

/// Compiles DNS matchers ([`DomainNameMode::Dns`]).
pub fn compile_dns_domain_matchers(
    matchers: &[DomainMatcher],
) -> Result<DomainMatcherSet, ConfigModelError> {
    DomainMatcherSet::compile(matchers, DomainNameMode::Dns).map_err(domain_matcher_set_error)
}

pub(crate) fn build_domain_matcher_set(
    builder: DomainMatcherSetBuilder,
) -> Result<DomainMatcherSet, ConfigModelError> {
    builder.build().map_err(domain_matcher_set_error)
}

fn domain_matcher_set_error(error: DomainMatcherSetError) -> ConfigModelError {
    ConfigModelError::InvalidDomainMatcherSet {
        message: error.to_string(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr(Cidr);

impl IpCidr {
    pub fn new(network: IpAddr, prefix: u8) -> Result<Self, ConfigModelError> {
        Cidr::new(network, prefix)
            .map(Self)
            .map_err(|error| ConfigModelError::InvalidCidrPrefix {
                prefix,
                max: error.max_prefix,
            })
    }

    pub const fn full(ip: IpAddr) -> Self {
        Self(Cidr::host(ip))
    }

    pub const fn cidr(self) -> Cidr {
        self.0
    }

    pub fn network(&self) -> IpAddr {
        self.0.network()
    }

    pub fn prefix(&self) -> u8 {
        self.0.prefix_len()
    }

    pub fn matches(&self, ip: &IpAddr) -> bool {
        self.0.contains(*ip)
    }
}

impl Default for IpCidr {
    fn default() -> Self {
        Self::full(IpAddr::from([0, 0, 0, 0]))
    }
}

/// One inbound: a listener plus its protocol settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InboundConfig {
    pub tag: Option<String>,
    pub protocol: InboundProtocol,
    pub listen: String,
    pub port: u16,
    pub allow_unauthenticated_lan: bool,
    pub sniffing: Option<InboundSniffingConfig>,
    pub user_level: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InboundSniffingConfig {
    pub enabled: bool,
    pub dest_override: Vec<SniffingDestination>,
    pub metadata_only: bool,
    pub route_only: bool,
    pub domains_excluded: DomainMatcherSet,
    pub ips_excluded: IpMatcherSet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffingDestination {
    Http,
    Tls,
    Quic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundProtocol {
    Tproxy(TproxySettings),
    Socks(SocksInboundSettings),
    Http(HttpInboundSettings),
    Tun,
}

impl Default for InboundProtocol {
    fn default() -> Self {
        Self::Socks(SocksInboundSettings::default())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpInboundSettings {
    pub accounts: xray_proxy::inbound::HttpInboundAccounts,
}

impl Default for HttpInboundSettings {
    fn default() -> Self {
        Self {
            accounts: xray_proxy::inbound::HttpInboundAccounts::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocksInboundSettings {
    pub auth: xray_proxy::inbound::SocksInboundAuth,
    pub udp: bool,
    pub udp_address: Option<std::net::IpAddr>,
}

impl Default for SocksInboundSettings {
    fn default() -> Self {
        Self {
            auth: xray_proxy::inbound::SocksInboundAuth::default(),
            udp: false,
            udp_address: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TproxySettings {
    pub tcp: bool,
    pub udp: bool,
    pub mark: u32,
}

/// One outbound: its protocol settings plus the stream it dials on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundConfig {
    pub tag: Option<String>,
    pub mux: Option<MuxSettings>,
    pub proxy_settings: Option<OutboundProxySettings>,
    pub stream: StreamSettings,
    pub settings: OutboundSettings,
}

impl Default for OutboundConfig {
    fn default() -> Self {
        Self {
            tag: None,
            mux: None,
            proxy_settings: None,
            stream: StreamSettings::default(),
            settings: OutboundSettings::Freedom(FreedomOutboundSettings::default()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxSettings {
    pub concurrency: i16,
    pub xudp_concurrency: i16,
    pub udp443: MuxUdp443,
}

impl Default for MuxSettings {
    fn default() -> Self {
        Self {
            concurrency: 8,
            xudp_concurrency: 8,
            udp443: MuxUdp443::Reject,
        }
    }
}

/// A mux concurrency in 0..=128 means "use the default" (128); anything
/// else is taken as given.
pub fn mux_tcp_concurrency(concurrency: i16) -> i16 {
    if (0..=128).contains(&concurrency) {
        128
    } else {
        concurrency
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MuxUdp443 {
    Reject,
    Allow,
    Skip,
}

impl Default for MuxUdp443 {
    fn default() -> Self {
        Self::Reject
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FreedomOutboundSettings {
    pub redirect: FreedomRedirect,
    pub user_level: u32,
    pub proxy_protocol: Option<ProxyProtocolVersion>,
    pub final_rules: Vec<FreedomFinalRule>,
    pub noises: Vec<FreedomNoise>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreedomNoise {
    pub packet: FreedomNoisePacket,
    pub delay_ms: (u32, u32),
    pub apply_to: FreedomNoiseFamily,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FreedomNoisePacket {
    Bytes(Vec<u8>),
    Random(u32, u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreedomNoiseFamily {
    Ip,
    Ipv4,
    Ipv6,
}

impl Default for FreedomNoiseFamily {
    fn default() -> Self {
        Self::Ip
    }
}


/// One freedom `finalRules` entry: allow or block a destination, with an
/// optional delay before the block lands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreedomFinalRule {
    pub action: FreedomRuleAction,
    pub networks: Option<Vec<Network>>,
    pub port_ranges: Option<Vec<RoutingPortRange>>,
    pub ip_matchers: Option<IpMatcherSet>,
    pub block_delay: Option<FreedomBlockDelay>,
    pub log_level: FreedomRuleLogLevel,
}

impl Default for FreedomFinalRule {
    fn default() -> Self {
        Self {
            action: FreedomRuleAction::Allow,
            networks: None,
            port_ranges: None,
            ip_matchers: None,
            block_delay: None,
            log_level: FreedomRuleLogLevel::Info,
        }
    }
}

impl FreedomFinalRule {
    pub fn applies(&self, network: Network, ip: IpAddr, port: u16) -> bool {
        if let Some(networks) = &self.networks {
            if !networks.contains(&network) {
                return false;
            }
        }
        if let Some(port_ranges) = &self.port_ranges {
            if !port_ranges.iter().any(|range| range.contains(port)) {
                return false;
            }
        }
        if let Some(ip_matchers) = &self.ip_matchers {
            if !ip_matchers.matches(ip) {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreedomRuleAction {
    Allow,
    Block,
}

impl Default for FreedomRuleAction {
    fn default() -> Self {
        Self::Allow
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreedomRuleLogLevel {
    None,
    Debug,
    Info,
    Warning,
    Error,
}

impl Default for FreedomRuleLogLevel {
    fn default() -> Self {
        Self::Info
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreedomBlockDelay {
    pub min_secs: u32,
    pub max_secs: u32,
}

impl Default for FreedomBlockDelay {
    fn default() -> Self {
        Self {
            min_secs: 30,
            max_secs: 90,
        }
    }
}

/// The first final rule that decides a destination, in order.
pub fn deciding_final_rule(
    rules: &[FreedomFinalRule],
    network: Network,
    ip: IpAddr,
    port: u16,
) -> Option<&FreedomFinalRule> {
    rules.iter().find(|rule| rule.applies(network, ip, port))
}


/// `proxySettings`: dial this outbound through another outbound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundProxySettings {
    pub tag: String,
    pub transport_layer: bool,
}

impl Default for OutboundProxySettings {
    fn default() -> Self {
        Self {
            tag: String::new(),
            transport_layer: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundProtocol {
    Freedom,
    Dns,
    Vless,
    Trojan,
    Vmess,
    Shadowsocks2022,
    Hysteria,
    Wireguard,
    Blackhole,
    Loopback,
    Socks,
    Http,
    Masque,
    Autoselect,
}

/// In-core autoselect group settings.
///
/// Zero or absent values mean the built-in defaults (see the autoselect
/// engine); `switch_ratio_permille` is the `switchRatio` JSON float in
/// [0, 1) converted to permille, 0 meaning "default" (300‰).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutoselectOutboundSettings {
    pub outbounds: Vec<String>,
    pub selector: Vec<String>,
    pub probe_url: String,
    pub fallback_probe_url: String,
    pub probe_timeout: std::time::Duration,
    pub active_interval: std::time::Duration,
    pub standby_interval: std::time::Duration,
    pub standby_count: i32,
    pub sweep_interval: std::time::Duration,
    pub idle_after: std::time::Duration,
    pub switch_ratio_permille: u32,
    pub switch_min_gain: std::time::Duration,
    pub min_dwell: std::time::Duration,
    pub retry: Option<bool>,
    pub max_attempts: i32,
    pub max_replay_bytes: i32,
    pub attempt_budget: std::time::Duration,
    pub initial: String,
    pub interrupt_stalled: Option<bool>,
    pub concurrency: i32,
}

impl AutoselectOutboundSettings {
    /// `switchRatio` as the 0..1 float the JSON carries (0 = default).
    pub fn switch_ratio(&self) -> f64 {
        self.switch_ratio_permille as f64 / 1000.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundSettings {
    Freedom(FreedomOutboundSettings),
    Dns(DnsOutboundSettings),
    Vless(VlessOutboundSettings),
    Trojan(TrojanOutboundSettings),
    Vmess(VmessOutboundSettings),
    Shadowsocks2022(Shadowsocks2022OutboundSettings),
    Hysteria(HysteriaOutboundSettings),
    Wireguard(WireguardOutboundSettings),
    Blackhole(BlackholeOutboundSettings),
    Loopback(LoopbackOutboundSettings),
    Socks(SocksOutboundSettings),
    Http(HttpOutboundSettings),
    Masque(MasqueOutboundSettings),
    Autoselect(AutoselectOutboundSettings),
}

impl Default for OutboundSettings {
    fn default() -> Self {
        Self::Freedom(FreedomOutboundSettings::default())
    }
}

impl OutboundSettings {
    pub fn protocol(&self) -> OutboundProtocol {
        match self {
            Self::Freedom(_) => OutboundProtocol::Freedom,
            Self::Dns(_) => OutboundProtocol::Dns,
            Self::Vless(_) => OutboundProtocol::Vless,
            Self::Trojan(_) => OutboundProtocol::Trojan,
            Self::Vmess(_) => OutboundProtocol::Vmess,
            Self::Shadowsocks2022(_) => OutboundProtocol::Shadowsocks2022,
            Self::Hysteria(_) => OutboundProtocol::Hysteria,
            Self::Wireguard(_) => OutboundProtocol::Wireguard,
            Self::Blackhole(_) => OutboundProtocol::Blackhole,
            Self::Loopback(_) => OutboundProtocol::Loopback,
            Self::Socks(_) => OutboundProtocol::Socks,
            Self::Http(_) => OutboundProtocol::Http,
            Self::Masque(_) => OutboundProtocol::Masque,
            Self::Autoselect(_) => OutboundProtocol::Autoselect,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MasqueOutboundSettings {
    pub server: TargetAddr,
    pub port: u16,
    pub remote_dns: Vec<std::net::IpAddr>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MasqueSettings {
    pub host: String,
    pub path: String,
    pub headers: Vec<(String, zeroize::Zeroizing<String>)>,
    pub warp: Option<MasqueWarpSettings>,
    pub xmux: XhttpXmuxSettings,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasqueWarpSettings {
    pub private_key: zeroize::Zeroizing<Vec<u8>>,
    pub public_key: Vec<u8>,
    pub addresses: Vec<(std::net::IpAddr, u8)>,
}

impl Default for MasqueWarpSettings {
    fn default() -> Self {
        Self {
            private_key: zeroize::Zeroizing::new(Vec::new()),
            public_key: Vec::new(),
            addresses: Vec::new(),
        }
    }
}

pub const MASQUE_DEFAULT_XMUX: XhttpXmuxSettings = XhttpXmuxSettings {
    max_concurrency: XhttpRange { from: 0, to: 0 },
    max_connections: XhttpRange { from: 0, to: 0 },
    c_max_reuse_times: XhttpRange { from: 0, to: 0 },
    h_max_request_times: XhttpRange { from: 0, to: 0 },
    h_max_reusable_secs: XhttpRange { from: 0, to: 0 },
    h_keep_alive_period_secs: 0,
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XdriveSettings {
    pub service: XdriveService,
    pub remote_folder: String,
    pub secrets: Vec<zeroize::Zeroizing<String>>,
    pub segment_bytes: u32,
    pub flush_interval_ms: u32,
    pub poll_interval_ms: u32,
    pub max_poll_interval_ms: u32,
    pub session_ttl_seconds: u32,
    pub concurrency: u32,
    pub eager_window_ms: u32,
    pub hole_timeout_ms: u32,
    pub template: Option<zeroize::Zeroizing<String>>,
    pub s3: Option<XdriveS3Settings>,
    pub xmux: XhttpXmuxSettings,
    pub fronting: Option<(TargetAddr, u16)>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum XdriveService {
    #[default]
    Unset,
    Local,
    GoogleDrive,
    Template,
    S3,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XdriveS3Settings {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub path_style: bool,
}

pub const fn xdrive_default_xmux(connections: i32) -> XhttpXmuxSettings {
    XhttpXmuxSettings {
        max_concurrency: XhttpRange { from: 0, to: 0 },
        max_connections: XhttpRange {
            from: connections,
            to: connections,
        },
        c_max_reuse_times: XhttpRange { from: 0, to: 0 },
        h_max_request_times: XhttpRange { from: 0, to: 0 },
        h_max_reusable_secs: XhttpRange { from: 0, to: 0 },
        h_keep_alive_period_secs: 0,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoopbackOutboundSettings {
    pub inbound_tag: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlackholeOutboundSettings {
    pub response: BlackholeResponse,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireguardOutboundSettings {
    pub secret_key: xray_proxy::wireguard::KeyMaterial,
    pub peers: Vec<WireguardPeerSettings>,
    pub addresses: Vec<std::net::IpAddr>,
    pub mtu: u16,
    pub remote_dns: Vec<std::net::IpAddr>,
    /// `settings.awg`: AmneziaWG 3.1 framing, `None` for plain
    /// WireGuard. See [`WireguardAmneziaSettings`].
    pub amnezia: Option<WireguardAmneziaSettings>,
}

impl Default for WireguardOutboundSettings {
    fn default() -> Self {
        Self {
            secret_key: zero_key(),
            peers: Vec::new(),
            addresses: Vec::new(),
            mtu: 0,
            remote_dns: Vec::new(),
            amnezia: None,
        }
    }
}

/// One AmneziaWG magic header (`H1`–`H4`): an inclusive `u32` range.
///
/// A single value is `start == end`. `(0, 0)` means "unset". The
/// sender picks a uniform random value from the range for every
/// packet; the receiver accepts any value in the range.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireguardMagicHeader {
    pub start: u32,
    pub end: u32,
}

impl WireguardMagicHeader {
    /// A fixed single-value header.
    pub const fn single(value: u32) -> Self {
        Self {
            start: value,
            end: value,
        }
    }

    /// Whether this header is disabled for its message type: unset,
    /// or exactly the standard WireGuard type value (`1`–`4`).
    pub fn is_disabled(&self, standard: u32) -> bool {
        (self.start == 0 && self.end == 0) || (self.start == standard && self.end == standard)
    }

    /// Whether `value` is accepted for this header: any value in the
    /// range when active, exactly the standard type when disabled.
    pub fn accepts(&self, value: u32, standard: u32) -> bool {
        if self.is_disabled(standard) {
            value == standard
        } else {
            value >= self.start && value <= self.end
        }
    }
}

/// AmneziaWG 3.1 framing for a WireGuard outbound (`settings.awg`),
/// app-emitted key names in parentheses.
///
/// Wire format (amnezia-vpn/amneziawg-go + docs.amnezia.org): `S1`–
/// `S4` are random-byte **prefixes** (`len(init) = 148 + S1`, ...);
/// `H1`–`H4` **replace** the 4-byte little-endian message-type field;
/// `Jc` junk packets (random sizes `Jmin..=Jmax`) go out before every
/// handshake initiation. `H3`/`S3` cover the cookie reply (sing-box
/// calls them the "underload" header/junk size); `H4`/`S4` cover
/// transport data packets. Both sides configure the same values.
///
/// Not represented here (no engine support): `I1`–`I5` signature
/// packets, `HeaderProtectionKey`, content padding, custom timings,
/// random trailers, `DisableCookies` — the parser warns about them
/// and rejects `HeaderProtectionKey` outright.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireguardAmneziaSettings {
    /// `Jc`: junk packets sent before every handshake initiation.
    pub junk_packet_count: u8,
    /// `Jmin`: smallest junk packet, in bytes.
    pub junk_packet_min_size: u16,
    /// `Jmax`: largest junk packet, in bytes.
    pub junk_packet_max_size: u16,
    /// `S1`: random-byte prefix on handshake initiation packets.
    pub init_packet_junk_size: u16,
    /// `S2`: random-byte prefix on handshake response packets.
    pub response_packet_junk_size: u16,
    /// `S3`: random-byte prefix on cookie reply packets.
    pub cookie_packet_junk_size: u16,
    /// `S4`: random-byte prefix on transport data packets.
    pub transport_packet_junk_size: u16,
    /// `H1`: magic header range for handshake initiation packets.
    pub init_packet_magic_header: WireguardMagicHeader,
    /// `H2`: magic header range for handshake response packets.
    pub response_packet_magic_header: WireguardMagicHeader,
    /// `H3`: magic header range for cookie reply packets.
    pub cookie_packet_magic_header: WireguardMagicHeader,
    /// `H4`: magic header range for transport data packets.
    pub transport_packet_magic_header: WireguardMagicHeader,
}

impl WireguardAmneziaSettings {
    /// Whether any framing is configured at all. When false, the
    /// tunnel is plain WireGuard.
    pub fn is_active(&self) -> bool {
        (self.junk_packet_count > 0 && self.junk_packet_max_size > 0)
            || self.init_packet_junk_size > 0
            || self.response_packet_junk_size > 0
            || self.cookie_packet_junk_size > 0
            || self.transport_packet_junk_size > 0
            || !self.init_packet_magic_header.is_disabled(1)
            || !self.response_packet_magic_header.is_disabled(2)
            || !self.cookie_packet_magic_header.is_disabled(3)
            || !self.transport_packet_magic_header.is_disabled(4)
    }

    /// Range sanity for the framing values. `Err` names the first
    /// problem (`field: detail`); the parser reports it, and the
    /// engine-side config validates the same rules again.
    pub fn validate(&self) -> Result<(), String> {
        if self.junk_packet_count > 32 {
            return Err("junk_packet_count: must be 0..=32".to_owned());
        }
        if self.junk_packet_min_size > self.junk_packet_max_size {
            return Err("junk_packet_min_size: must not exceed junk_packet_max_size".to_owned());
        }
        if self.junk_packet_max_size > 1280 {
            return Err("junk_packet_max_size: must be 0..=1280".to_owned());
        }
        if self.junk_packet_count > 0 && self.junk_packet_max_size == 0 {
            return Err("junk_packet_count: needs junk_packet_max_size > 0".to_owned());
        }
        for (field, size) in [
            ("init_packet_junk_size", self.init_packet_junk_size),
            ("response_packet_junk_size", self.response_packet_junk_size),
            ("cookie_packet_junk_size", self.cookie_packet_junk_size),
            (
                "transport_packet_junk_size",
                self.transport_packet_junk_size,
            ),
        ] {
            if size > 1280 {
                return Err(format!("{field}: must be 0..=1280"));
            }
        }
        // Active magic-header ranges must be pairwise disjoint and
        // must not contain another message type's standard value, or
        // the receiver could not tell the packet types apart.
        let headers = [
            (
                "init_packet_magic_header",
                self.init_packet_magic_header,
                1u32,
            ),
            (
                "response_packet_magic_header",
                self.response_packet_magic_header,
                2u32,
            ),
            (
                "cookie_packet_magic_header",
                self.cookie_packet_magic_header,
                3u32,
            ),
            (
                "transport_packet_magic_header",
                self.transport_packet_magic_header,
                4u32,
            ),
        ];
        for &(field, header, standard) in headers.iter() {
            if header.start > header.end {
                return Err(format!("{field}: range start must not exceed end"));
            }
            if header.is_disabled(standard) {
                continue;
            }
            for other in [1u32, 2, 3, 4] {
                if other != standard && header.accepts(other, standard) {
                    return Err(format!(
                        "{field}: range must not contain the standard type value {other}"
                    ));
                }
            }
        }
        for (i, (field_a, header_a, standard_a)) in headers.iter().enumerate() {
            if header_a.is_disabled(*standard_a) {
                continue;
            }
            for (field_b, header_b, standard_b) in headers.iter().skip(i + 1) {
                if header_b.is_disabled(*standard_b) {
                    continue;
                }
                if header_a.start <= header_b.end && header_b.start <= header_a.end {
                    return Err(format!(
                        "{field_a}: range overlaps {field_b}; magic-header ranges must not overlap"
                    ));
                }
            }
        }
        Ok(())
    }
}

/// The all-zero WireGuard key, for `Default` impls only: a real key always
/// comes from the config.
fn zero_key() -> xray_proxy::wireguard::KeyMaterial {
    xray_proxy::wireguard::KeyMaterial::parse("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .expect("the all-zero key spelling is valid")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireguardPeerSettings {
    pub public_key: xray_proxy::wireguard::KeyMaterial,
    pub preshared_key: Option<xray_proxy::wireguard::KeyMaterial>,
    pub endpoint: TargetAddr,
    pub port: u16,
    pub allowed_ips: Vec<xray_proxy::wireguard::AllowedIp>,
    pub keepalive: u16,
}

impl Default for WireguardPeerSettings {
    fn default() -> Self {
        Self {
            public_key: zero_key(),
            preshared_key: None,
            endpoint: TargetAddr::Domain(String::new()),
            port: 0,
            allowed_ips: Vec::new(),
            keepalive: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HysteriaOutboundSettings {
    pub server: TargetAddr,
    pub port: u16,
}

#[derive(Clone, PartialEq, Eq)]
pub struct HysteriaSettings {
    pub auth: zeroize::Zeroizing<String>,
    /// `pinSHA256`: a single SHA-256 hex digest of the peer's leaf
    /// certificate, pinned alongside the TLS-settings pins (F-T6).
    pub pin_sha256: Option<[u8; 32]>,
    /// The single supported `finalmask.udp` mask, consumed by this carrier.
    pub salamander_password: Option<zeroize::Zeroizing<String>>,
    /// Salamander's `packetSize` when its upper bound is positive, which
    /// selects Gecko in Xray: `1 <= from <= to <= 2048`.
    pub gecko_packet_size: Option<FragmentRange>,
}

impl fmt::Debug for HysteriaSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HysteriaSettings")
            .field("auth", &"<redacted>")
            .field("pin_sha256", &self.pin_sha256.is_some())
            .field("salamander", &self.salamander_password.is_some())
            .field("gecko_packet_size", &self.gecko_packet_size)
            .finish()
    }
}

impl Default for HysteriaSettings {
    fn default() -> Self {
        Self {
            auth: zeroize::Zeroizing::new(String::new()),
            pin_sha256: None,
            salamander_password: None,
            gecko_packet_size: None,
        }
    }
}

/// `kcpSettings`, read as Xray-core v26.10.31's `KCPConfig.Build` reads it,
/// with the stream's `finalmask.udp` masks that mKCP applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KcpSettings {
    pub mtu: u32,
    pub tti: u32,
    pub uplink_capacity: u32,
    pub downlink_capacity: u32,
    pub cwnd_multiplier: u32,
    pub max_sending_window: u32,
    pub masks: Vec<KcpMask>,
}

impl Default for KcpSettings {
    fn default() -> Self {
        Self {
            mtu: 1350,
            tti: 50,
            uplink_capacity: 5,
            downlink_capacity: 20,
            cwnd_multiplier: 0,
            max_sending_window: 0,
            masks: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KcpMask {
    Original,
    Aes128Gcm(zeroize::Zeroizing<String>),
    Header(KcpHeader),
    Noise,
    HeaderCustom,
    Sudoku,
    Salamander,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KcpHeader {
    Dns(String),
    Dtls,
    Srtp,
    Utp,
    Wechat,
    Wireguard,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsOutboundSettings {
    pub rewrite_network: Option<Network>,
    pub rewrite_address: Option<TargetAddr>,
    pub rewrite_port: u16,
    pub user_level: u32,
    pub rules: Vec<DnsOutboundRule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsOutboundRule {
    pub action: DnsOutboundRuleAction,
    pub r_code: u16,
    pub qtype_ranges: Vec<DnsQTypeRange>,
    pub domain_matchers: Option<DomainMatcherSet>,
}

impl Default for DnsOutboundRule {
    fn default() -> Self {
        Self {
            action: DnsOutboundRuleAction::Direct,
            r_code: 0,
            qtype_ranges: Vec::new(),
            domain_matchers: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsOutboundRuleAction {
    Direct,
    Drop,
    Return,
    Hijack,
}

impl Default for DnsOutboundRuleAction {
    fn default() -> Self {
        Self::Direct
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsQTypeRange {
    pub start: u16,
    pub end: u16,
}

impl DnsQTypeRange {
    pub const fn single(qtype: u16) -> Self {
        Self { start: qtype, end: qtype }
    }

    pub fn new(start: u16, end: u16) -> Result<Self, ConfigModelError> {
        if start > end {
            return Err(ConfigModelError::InvalidDnsQTypeRange { start, end });
        }
        Ok(Self { start, end })
    }

    pub fn contains(&self, qtype: u16) -> bool {
        (self.start..=self.end).contains(&qtype)
    }
}

impl Default for DnsQTypeRange {
    fn default() -> Self {
        Self { start: 0, end: 0 }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct VmessOutboundSettings {
    pub server: TargetAddr,
    pub port: u16,
    pub user_id: zeroize::Zeroizing<[u8; 16]>,
    pub security: String,
    pub options: xray_proxy::vmess::Options,
    pub level: u32,
}

impl fmt::Debug for VmessOutboundSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmessOutboundSettings")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("user_id", &"<redacted>")
            .field("security", &self.security)
            .field("options", &self.options)
            .field("level", &self.level)
            .finish()
    }
}

impl Default for VmessOutboundSettings {
    fn default() -> Self {
        Self {
            server: TargetAddr::Domain(String::new()),
            port: 0,
            user_id: zeroize::Zeroizing::new([0_u8; 16]),
            security: "auto".to_owned(),
            options: xray_proxy::vmess::Options::default(),
            level: 0,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct TrojanOutboundSettings {
    pub server: TargetAddr,
    pub port: u16,
    pub password: zeroize::Zeroizing<String>,
    pub level: u32,
}

impl fmt::Debug for TrojanOutboundSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrojanOutboundSettings")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("password", &"<redacted>")
            .field("level", &self.level)
            .finish()
    }
}

impl Default for TrojanOutboundSettings {
    fn default() -> Self {
        Self {
            server: TargetAddr::Domain(String::new()),
            port: 0,
            password: zeroize::Zeroizing::new(String::new()),
            level: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SocksOutboundSettings {
    pub server: TargetAddr,
    pub port: u16,
    pub account: Option<xray_proxy::inbound::SocksAccount>,
    pub level: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpOutboundSettings {
    pub server: TargetAddr,
    pub port: u16,
    pub account: Option<xray_proxy::outbound::HttpAccount>,
    pub level: u32,
    pub headers: Vec<(String, xray_proxy::outbound::HttpHeaderTemplate)>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Shadowsocks2022OutboundSettings {
    pub server: TargetAddr,
    pub port: u16,
    pub method: String,
    pub password: zeroize::Zeroizing<String>,
    pub level: u32,
}

impl fmt::Debug for Shadowsocks2022OutboundSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shadowsocks2022OutboundSettings")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("method", &self.method)
            .field("password", &"<redacted>")
            .field("level", &self.level)
            .finish()
    }
}

impl Default for Shadowsocks2022OutboundSettings {
    fn default() -> Self {
        Self {
            server: TargetAddr::Domain(String::new()),
            port: 0,
            method: String::new(),
            password: zeroize::Zeroizing::new(String::new()),
            level: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VlessOutboundSettings {
    pub server: TargetAddr,
    pub port: u16,
    pub users: Vec<VlessUser>,
    pub reverse: Option<VlessReverseSettings>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VlessReverseSettings {
    pub tag: String,
    pub email: String,
    pub sniffing: Option<InboundSniffingConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessUser {
    pub id: Uuid,
    pub encryption: crate::VlessEncryption,
    pub flow: Option<String>,
    pub level: u32,
    pub vision_seed: [u32; 4],
    pub pre_connections: u32,
}

impl Default for VlessUser {
    fn default() -> Self {
        Self {
            id: Uuid::nil(),
            encryption: crate::VlessEncryption::default(),
            flow: None,
            level: 0,
            vision_seed: [0; 4],
            pre_connections: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyConfig {
    pub levels: BTreeMap<u32, PolicyLevelConfig>,
    pub system: PolicySystemConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyLevelConfig {
    pub handshake: Option<u32>,
    pub conn_idle: Option<u32>,
    pub uplink_only: Option<u32>,
    pub downlink_only: Option<u32>,
    pub stats_user_uplink: bool,
    pub stats_user_downlink: bool,
    pub buffer_size: Option<i32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicySystemConfig {
    pub stats_inbound_uplink: bool,
    pub stats_inbound_downlink: bool,
    pub stats_outbound_uplink: bool,
    pub stats_outbound_downlink: bool,
}

/// One outbound's stream: network + transport + security + masks + sockopt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamSettings {
    pub network: Network,
    pub transport: StreamTransport,
    pub security: StreamSecurity,
    pub quic_params: Option<QuicParamsSettings>,
    pub tcp_fragment: Option<TcpFragmentSettings>,
    pub tcp_header_custom: Option<HeaderCustomTcp>,
    pub udp_header_custom: Option<HeaderCustomUdp>,
    pub tcp_sudoku: Option<SudokuMask>,
    pub udp_sudoku: Option<UdpSudoku>,
    pub tcp_xmc: Option<XmcMask>,
    pub udp_xdns: Option<XdnsMask>,
    pub udp_realm: Option<RealmMask>,
    pub udp_xicmp: Option<XicmpMask>,
    pub udp_noise: Option<UdpNoiseSettings>,
    pub udp_salamander: Option<SalamanderMask>,
    pub socket_options: Option<SocketOptions>,
}

impl Default for StreamSettings {
    fn default() -> Self {
        Self {
            network: Network::Tcp,
            transport: StreamTransport::Raw,
            security: StreamSecurity::None,
            quic_params: None,
            tcp_fragment: None,
            tcp_header_custom: None,
            udp_header_custom: None,
            tcp_sudoku: None,
            udp_sudoku: None,
            tcp_xmc: None,
            udp_xdns: None,
            udp_realm: None,
            udp_xicmp: None,
            udp_noise: None,
            udp_salamander: None,
            socket_options: None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct SalamanderMask {
    pub password: zeroize::Zeroizing<String>,
    /// `packetSize` when its upper bound is positive, which selects Gecko:
    /// `1 <= from <= to <= 2048`. Not on mKCP.
    pub gecko_packet_size: Option<FragmentRange>,
}

impl fmt::Debug for SalamanderMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderMask")
            .field("password", &"<redacted>")
            .field("gecko_packet_size", &self.gecko_packet_size)
            .finish()
    }
}

impl Default for SalamanderMask {
    fn default() -> Self {
        Self {
            password: zeroize::Zeroizing::new(String::new()),
            gecko_packet_size: None,
        }
    }
}

/// Bounded FinalMask UDP prelude; ranges are inclusive and delays follow each packet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UdpNoiseSettings {
    pub items: Vec<UdpNoiseItem>,
    pub reset_secs: FragmentRange,
    pub before_salamander: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UdpNoiseItem {
    pub packet: Vec<u8>,
    pub random_length: FragmentRange,
    pub random_bytes: FragmentRange,
    pub delay_ms: FragmentRange,
    pub segments: Vec<NoiseSegment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoiseSegment {
    Bytes(Vec<u8>),
    Random(FragmentRange),
    RandomLetters(FragmentRange),
    RandomDigits(FragmentRange),
    Timestamp,
    Counter,
    Nonce,
}

impl NoiseSegment {
    /// The longest packet a segment can build, as Xray-core's
    /// `NoiseSegment` sizes it.
    pub fn max_len(&self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes.len(),
            Self::Random(size) | Self::RandomLetters(size) | Self::RandomDigits(size) => {
                size.to as usize
            }
            Self::Timestamp | Self::Counter => 4,
            Self::Nonce => 8,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderCustomTcp {
    pub clients: Vec<Vec<HeaderCustomItem>>,
    pub servers: Vec<Vec<HeaderCustomItem>>,
    pub errors: Vec<Vec<HeaderCustomItem>>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct SudokuMask {
    pub password: zeroize::Zeroizing<String>,
    /// `ascii`: empty, `entropy` or `prefer_entropy`, or `ascii` or
    /// `prefer_ascii`, as given.
    pub ascii: String,
    pub custom_table: String,
    pub custom_tables: Vec<String>,
    pub padding_min: u32,
    pub padding_max: u32,
}

impl fmt::Debug for SudokuMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SudokuMask")
            .field("password", &"<redacted>")
            .field("ascii", &self.ascii)
            .field("custom_table", &self.custom_table)
            .field("custom_tables", &self.custom_tables)
            .field("padding_min", &self.padding_min)
            .field("padding_max", &self.padding_max)
            .finish()
    }
}

impl Default for SudokuMask {
    fn default() -> Self {
        Self {
            password: zeroize::Zeroizing::new(String::new()),
            ascii: String::new(),
            custom_table: String::new(),
            custom_tables: Vec::new(),
            padding_min: 0,
            padding_max: 0,
        }
    }
}

/// The `sudoku` UDP mask and its place among a QUIC carrier's other masks;
/// mKCP keeps its own order in `KcpSettings::masks`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UdpSudoku {
    pub mask: SudokuMask,
    pub before_salamander: bool,
    pub before_noise: bool,
    pub before_header_custom: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XdnsMask {
    pub domains: Vec<XdnsDomain>,
    pub resolvers: Vec<XdnsResolver>,
    pub extra_poll: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XdnsDomain {
    pub name: String,
    pub len_limit: i32,
    pub label_limit: i32,
    pub types: Vec<u16>,
    pub edns0: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdnsResolver {
    pub protocol: XdnsProtocol,
    pub address: std::net::SocketAddr,
}

impl Default for XdnsResolver {
    fn default() -> Self {
        Self {
            protocol: XdnsProtocol::Udp,
            address: SocketAddr::from(([8, 8, 8, 8], 53)),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum XdnsProtocol {
    #[default]
    Udp,
    Tcp,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XicmpMask {
    pub dgram: bool,
    pub ips: Vec<std::net::IpAddr>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RealmMask {
    /// `realm://` reaches the rendezvous over HTTPS, `realm+http://` over
    /// HTTP.
    pub scheme: RealmScheme,
    /// The rendezvous host as `url.Hostname` reads it, without brackets.
    pub host: String,
    /// The port as the URL spells it, which Go keeps for the `Host` header;
    /// `443` or `80` when it names none.
    pub port_text: String,
    /// The port's value.
    pub port: u16,
    /// The URL's user information, unescaped: the rendezvous's bearer token.
    pub token: zeroize::Zeroizing<String>,
    /// The URL's path without its leading slash, unescaped.
    pub id: String,
    pub stun_servers: Vec<RealmStunServer>,
    /// `tlsConfig`, for an HTTPS rendezvous.
    pub tls: Option<TlsSettings>,
    pub ip_mode: RealmIpMode,
    /// `portMapping`, which DMcore reads but does not act on yet.
    pub port_mapping: Option<RealmPortMapping>,
}

impl fmt::Debug for RealmMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealmMask")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("token", &"<redacted>")
            .field("id", &self.id)
            .field("stun_servers", &self.stun_servers)
            .field("tls", &self.tls.is_some())
            .field("ip_mode", &self.ip_mode)
            .field("port_mapping", &self.port_mapping)
            .finish()
    }
}

impl Default for RealmMask {
    fn default() -> Self {
        Self {
            scheme: RealmScheme::Https,
            host: String::new(),
            port_text: "443".to_owned(),
            port: 443,
            token: zeroize::Zeroizing::new(String::new()),
            id: String::new(),
            stun_servers: Vec::new(),
            tls: None,
            ip_mode: RealmIpMode::Dual,
            port_mapping: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RealmScheme {
    Https,
    Http,
}

impl Default for RealmScheme {
    fn default() -> Self {
        Self::Https
    }
}

/// One `stunServers` entry, split as `net.SplitHostPort` splits it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RealmStunServer {
    pub host: String,
    pub port_text: String,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RealmIpMode {
    #[default]
    Dual,
    V4,
    V6,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RealmPortMapping {
    pub enabled: bool,
    pub timeout: i64,
    pub lifetime: i64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct XmcMask {
    /// The handshake's server address; empty sends the server's IP address.
    pub hostname: String,
    pub password: zeroize::Zeroizing<String>,
    pub profiles: Vec<XmcProfile>,
}

impl fmt::Debug for XmcMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XmcMask")
            .field("hostname", &self.hostname)
            .field("password", &"<redacted>")
            .field("profiles", &self.profiles)
            .finish()
    }
}

impl Default for XmcMask {
    fn default() -> Self {
        Self {
            hostname: String::new(),
            password: zeroize::Zeroizing::new(String::new()),
            profiles: Vec::new(),
        }
    }
}

/// A signed Minecraft profile the `xmc` client logs in as, which its server
/// must hold too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmcProfile {
    pub username: String,
    pub uuid: [u8; 16],
    pub textures_value: String,
    pub textures_signature: String,
}

impl Default for XmcProfile {
    fn default() -> Self {
        Self {
            username: String::new(),
            uuid: [0_u8; 16],
            textures_value: String::new(),
            textures_signature: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderCustomUdp {
    pub standalone: bool,
    pub client: Vec<HeaderCustomItem>,
    pub server: Vec<HeaderCustomItem>,
    pub before_salamander: bool,
    pub before_noise: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderCustomItem {
    pub delay: (i32, i32),
    pub rand: i32,
    pub rand_range: (i32, i32),
    pub packet: Vec<u8>,
    pub capture: String,
    pub reuse: String,
    pub transform: Option<HeaderCustomExpr>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderCustomExpr {
    pub op: String,
    pub args: Vec<HeaderCustomArg>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderCustomArg {
    Bytes(Vec<u8>),
    U64(u64),
    Reuse(String),
    Metadata(String),
    Transform(HeaderCustomExpr),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcpFragmentSettings {
    pub packets: FragmentPackets,
    pub lengths: Vec<FragmentRange>,
    pub delays_ms: Vec<FragmentRange>,
    pub max_split: FragmentRange,
    pub folded_final_rules: Option<Vec<FreedomFinalRule>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentPackets {
    TlsHello,
    AllWrites,
}

impl Default for FragmentPackets {
    fn default() -> Self {
        Self::TlsHello
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentRange {
    pub from: u32,
    pub to: u32,
}

impl Default for FragmentRange {
    fn default() -> Self {
        Self { from: 0, to: 0 }
    }
}

impl FragmentRange {
    pub fn is_empty(&self) -> bool {
        self.from == 0 && self.to == 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicParamsSettings {
    pub congestion: QuicCongestion,
    pub bbr_profile: QuicBbrProfile,
    pub brutal_up_bytes_per_sec: u64,
    pub brutal_down_bytes_per_sec: u64,
    pub udp_hop: QuicUdpHopSettings,
    pub init_stream_receive_window: u64,
    pub max_stream_receive_window: u64,
    pub init_connection_receive_window: u64,
    pub max_connection_receive_window: u64,
    pub max_idle_timeout_secs: i64,
    pub keep_alive_period_secs: i64,
    pub disable_path_mtu_discovery: bool,
    pub max_incoming_streams: i64,
    pub disable_chrome_parrot: bool,
    pub disable_gso: bool,
    pub disable_stateless_reset: bool,
    pub brutal_disable_loss_compensation: bool,
    pub debug: bool,
}

impl Default for QuicParamsSettings {
    fn default() -> Self {
        Self {
            congestion: QuicCongestion::Default,
            bbr_profile: QuicBbrProfile::Standard,
            brutal_up_bytes_per_sec: 0,
            brutal_down_bytes_per_sec: 0,
            udp_hop: QuicUdpHopSettings::default(),
            init_stream_receive_window: 0,
            max_stream_receive_window: 0,
            init_connection_receive_window: 0,
            max_connection_receive_window: 0,
            max_idle_timeout_secs: 0,
            keep_alive_period_secs: 0,
            disable_path_mtu_discovery: false,
            max_incoming_streams: 0,
            disable_chrome_parrot: false,
            disable_gso: false,
            disable_stateless_reset: false,
            brutal_disable_loss_compensation: false,
            debug: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum QuicCongestion {
    #[default]
    Default,
    Brutal,
    Reno,
    Bbr,
    ForceBrutal,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum QuicBbrProfile {
    Conservative,
    #[default]
    Standard,
    Aggressive,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuicUdpHopSettings {
    pub ports: Vec<u16>,
    pub interval: QuicIntervalRange,
    pub local: bool,
    pub remote: bool,
    pub remote_once: bool,
    pub remote_ips: Vec<IpCidr>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuicIntervalRange {
    pub from: i32,
    pub to: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamTransport {
    Raw,
    Hysteria(HysteriaSettings),
    WebSocket(WebSocketSettings),
    HttpUpgrade(HttpUpgradeSettings),
    Grpc(GrpcSettings),
    Xhttp(Box<XhttpSettings>),
    Kcp(KcpSettings),
    Masque(Box<MasqueSettings>),
    Xdrive(Box<XdriveSettings>),
}

impl Default for StreamTransport {
    fn default() -> Self {
        Self::Raw
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XhttpRange {
    pub from: i32,
    pub to: i32,
}

impl XhttpRange {
    pub fn is_empty(&self) -> bool {
        self.from == 0 && self.to == 0
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum XhttpMode {
    #[default]
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum XhttpPaddingPlacement {
    #[default]
    Cookie,
    Header,
    Query,
    QueryInHeader,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum XhttpPaddingMethod {
    #[default]
    RepeatX,
    Tokenish,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum XhttpPlacement {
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XhttpXmuxSettings {
    pub max_concurrency: XhttpRange,
    pub max_connections: XhttpRange,
    pub c_max_reuse_times: XhttpRange,
    pub h_max_request_times: XhttpRange,
    pub h_max_reusable_secs: XhttpRange,
    pub h_keep_alive_period_secs: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XhttpSettings {
    pub download: Option<Box<XhttpDownloadSettings>>,
    pub h2_stream_receive_window: Option<u32>,
    pub host: Option<String>,
    pub path: String,
    pub mode: XhttpMode,
    pub headers: Vec<(String, String)>,
    pub x_padding_bytes: XhttpRange,
    pub x_padding_obfs_mode: bool,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub x_padding_placement: XhttpPaddingPlacement,
    pub x_padding_method: XhttpPaddingMethod,
    pub uplink_http_method: String,
    pub session_placement: XhttpPlacement,
    pub session_key: String,
    pub session_id_table: String,
    pub session_id_length: XhttpRange,
    pub seq_placement: XhttpPlacement,
    pub seq_key: String,
    pub uplink_data_placement: XhttpUplinkDataPlacement,
    pub uplink_data_key: String,
    pub uplink_chunk_size: XhttpRange,
    pub no_grpc_header: bool,
    pub no_sse_header: bool,
    pub sc_max_each_post_bytes: XhttpRange,
    pub sc_min_posts_interval_ms: XhttpRange,
    pub sc_max_buffered_posts: i64,
    pub sc_stream_up_server_secs: XhttpRange,
    pub server_max_header_bytes: i32,
    pub xmux: XhttpXmuxSettings,
}

impl Default for XhttpSettings {
    fn default() -> Self {
        Self {
            download: None,
            h2_stream_receive_window: None,
            host: None,
            path: String::new(),
            mode: XhttpMode::Auto,
            headers: Vec::new(),
            x_padding_bytes: XhttpRange::default(),
            x_padding_obfs_mode: false,
            x_padding_key: String::new(),
            x_padding_header: String::new(),
            x_padding_placement: XhttpPaddingPlacement::Cookie,
            x_padding_method: XhttpPaddingMethod::RepeatX,
            uplink_http_method: String::new(),
            session_placement: XhttpPlacement::Path,
            session_key: String::new(),
            session_id_table: String::new(),
            session_id_length: XhttpRange::default(),
            seq_placement: XhttpPlacement::Path,
            seq_key: String::new(),
            uplink_data_placement: XhttpUplinkDataPlacement::Auto,
            uplink_data_key: String::new(),
            uplink_chunk_size: XhttpRange::default(),
            no_grpc_header: false,
            no_sse_header: false,
            sc_max_each_post_bytes: XhttpRange::default(),
            sc_min_posts_interval_ms: XhttpRange::default(),
            sc_max_buffered_posts: 0,
            sc_stream_up_server_secs: XhttpRange::default(),
            server_max_header_bytes: 0,
            xmux: XhttpXmuxSettings::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XhttpDownloadSettings {
    pub address: TargetAddr,
    pub port: u16,
    pub stream: StreamSettings,
}

impl Default for XhttpDownloadSettings {
    fn default() -> Self {
        Self {
            address: TargetAddr::Domain(String::new()),
            port: 0,
            stream: StreamSettings::default(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrpcSettings {
    pub service_name: String,
    pub multi_mode: bool,
    pub authority: Option<String>,
    pub user_agent: Option<String>,
    pub idle_timeout_secs: u32,
    pub health_check_timeout_secs: u32,
    pub permit_without_stream: bool,
    pub initial_windows_size: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebSocketSettings {
    pub path: String,
    pub host: Option<String>,
    pub headers: Vec<(String, String)>,
    pub early_data_bytes: u32,
    pub heartbeat_period_secs: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpUpgradeSettings {
    pub path: String,
    pub host: Option<String>,
    pub headers: Vec<(String, String)>,
    pub early_data_bytes: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SocketOptions {
    pub happy_eyeballs: Option<HappyEyeballsSettings>,
    pub domain_strategy: DomainStrategy,
    pub address_port_strategy: AddressPortStrategy,
    pub mark: i32,
    pub tcp_fast_open: i32,
    pub tproxy: TproxyMode,
    pub tcp_keep_alive_idle: i32,
    pub tcp_keep_alive_interval: i32,
    pub tcp_congestion: String,
    pub tcp_window_clamp: i32,
    pub tcp_max_seg: i32,
    pub tcp_user_timeout: i32,
    pub interface: String,
    pub tcp_mptcp: bool,
    pub penetrate: bool,
    pub custom: Vec<CustomSocketOption>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AddressPortStrategy {
    #[default]
    None,
    SrvPortOnly,
    SrvAddressOnly,
    SrvPortAndAddress,
    TxtPortOnly,
    TxtAddressOnly,
    TxtPortAndAddress,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AddressPortRecords {
    #[default]
    Srv,
    Txt,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TproxyMode {
    #[default]
    Off,
    Tproxy,
    Redirect,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CustomSocketOption {
    pub system: String,
    pub network: String,
    pub level: String,
    pub opt: String,
    pub value: String,
    pub kind: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DomainStrategy {
    #[default]
    AsIs,
    UseIp,
    UseIpv4,
    UseIpv6,
    UseIpv4v6,
    UseIpv6v4,
    ForceIp,
    ForceIpv4,
    ForceIpv6,
    ForceIpv4v6,
    ForceIpv6v4,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AddressFamilies {
    #[default]
    Both,
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HappyEyeballsSettings {
    pub prioritize_ipv6: bool,
    pub interleave: u32,
    pub try_delay_ms: u64,
    pub max_concurrent_try: u32,
}

impl Default for HappyEyeballsSettings {
    fn default() -> Self {
        Self {
            prioritize_ipv6: false,
            interleave: 0,
            try_delay_ms: 300,
            max_concurrent_try: 4,
        }
    }
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamSecurity {
    None,
    Tls(TlsSettings),
    Reality(RealitySettings),
}

impl Default for StreamSecurity {
    fn default() -> Self {
        Self::None
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsSettings {
    pub server_name: Option<String>,
    pub fingerprint: Option<String>,
    pub pinned_peer_cert_sha256: Vec<[u8; 32]>,
    pub verify_peer_cert_by_name: Vec<String>,
    pub allow_insecure: bool,
    pub alpn: Vec<String>,
    /// `tlsSettings.cipherSuites`, verbatim as emitted by the app: a
    /// colon-joined string (the Go fork splits it on `:`) or an array of
    /// suite names. The transport half — carrying this into
    /// `TlsClientConfig` and honouring it in the TLS handshake — is still
    /// open (same as `enable_session_resumption`, audit-1029 m1); this
    /// field is the parser/model side of that plumbing.
    pub cipher_suites: Vec<String>,
    /// `tlsSettings.curvePreferences`, an array of curve names (a
    /// comma-separated string is accepted too). Same transport-half caveat
    /// as `cipher_suites`.
    pub curve_preferences: Vec<String>,
    pub ech_config_list: Option<String>,
    pub ech_dialer_proxy: Option<String>,
    /// `tlsSettings.enableSessionResumption`, verbatim. `None` means the
    /// field was absent (transport default); `Some(false)` must disable
    /// session resumption even on the unshaped path, and `Some(true)` on
    /// a fingerprinted (shaped) member is honoured only if the transport
    /// can resume without breaking the fingerprint shape. The transport
    /// half — carrying this into `TlsClientConfig` and honouring it in
    /// `tls.rs` — is still open (audit-1029 m1); this field is the
    /// parser/model side of that plumbing.
    pub enable_session_resumption: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealitySettings {
    pub server_name: String,
    pub fingerprint: String,
    pub public_key: [u8; 32],
    pub short_id: RealityShortId,
    pub spider_x: String,
    pub mldsa65_verify: Option<Vec<u8>>,
}

impl Default for RealitySettings {
    fn default() -> Self {
        Self {
            server_name: String::new(),
            fingerprint: String::new(),
            public_key: [0_u8; 32],
            short_id: RealityShortId::default(),
            spider_x: String::new(),
            mldsa65_verify: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealityShortId {
    pub bytes: [u8; 8],
    pub len: u8,
}

impl Default for RealityShortId {
    fn default() -> Self {
        Self {
            bytes: [0_u8; 8],
            len: 0,
        }
    }
}

impl RealityShortId {
    pub fn new(bytes: &[u8]) -> Result<Self, ConfigModelError> {
        if bytes.len() > 8 {
            return Err(ConfigModelError::RealityShortIdTooLong);
        }
        let mut stored = [0_u8; 8];
        stored[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            bytes: stored,
            len: bytes.len() as u8,
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// Hex spelling, as the JSON `shortId` field carries it.
    pub fn to_hex(&self) -> String {
        self.as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}


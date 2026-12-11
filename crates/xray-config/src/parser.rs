//! Xray JSON parsing (DMcore 0.11.0 rewrite).
//!
//! One pass over a `serde_json::Value`: unknown fields are rejected with
//! their JSON path (see `surface`), durations are Xray duration strings
//! (`"5s"`, `"30s"`, `"10m"`), and matcher expansion is bounded by
//! [`MatcherBudget`] (250,000 domain / 750,000 IP / 1,000,000 total
//! matchers; exceeding a budget is a hard parse error, never a silent
//! truncation). Geodata entries are expanded through [`GeodataLoader`],
//! so the per-entry 200,000-domain cap fires here at load time.
//!
//! Errors accumulate as [`Diagnostic`] values; any error diagnostic makes
//! the whole parse fail. Warnings (deprecated spellings, advisory
//! fingerprints) do not.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

use crate::surface;
use serde_json::Value;
use xray_routing::{
    DomainMatcherSet, DomainMatcherSetBuilder, IpMatcherSet, IpMatcherSetBuilder, RegexMatcher,
};

use crate::model::build_domain_matcher_set;
use crate::{
    geodata::{default_geodata_dirs, GeodataLoader},
    AddressPortStrategy, AutoselectOutboundSettings, BlackholeOutboundSettings,
    BlackholeResponse, CoreConfig, CustomSocketOption, Diagnostic, DnsConfig, DnsFakeIpConfig,
    DnsHostTarget, DnsIpFilter, DnsNameServerConfig, DnsOutboundRule, DnsOutboundRuleAction,
    DnsOutboundSettings, DnsQTypeRange, DnsQueryStrategy, DnsServerConfig, DnsServerEndpoint,
    DnsServerTransport, DomainHostIndex, DomainMatcher, DomainNameMode, DomainStrategy,
    FreedomBlockDelay, FreedomFinalRule, FreedomNoise, FreedomNoiseFamily, FreedomNoisePacket,
    FreedomOutboundSettings, FreedomRedirect, FreedomRuleAction, FreedomRuleLogLevel,
    FragmentRange, GrpcSettings, HappyEyeballsSettings, HeaderCustomArg, HeaderCustomExpr, HeaderCustomItem,
    HeaderCustomTcp, HeaderCustomUdp, HttpInboundSettings, HttpOutboundSettings,
    HttpUpgradeSettings, HysteriaOutboundSettings, HysteriaSettings, InboundConfig,
    InboundProtocol, InboundSniffingConfig, IpCidr, KcpHeader, KcpMask, KcpSettings,
    LoopbackOutboundSettings, MasqueOutboundSettings, MasqueSettings, MasqueWarpSettings,
    MuxSettings, MuxUdp443, Network, NoiseSegment, ObservatoryConfig, OutboundConfig,
    OutboundProxySettings, OutboundSettings, PolicyConfig, PolicyLevelConfig, PolicySystemConfig,
    ProxyProtocolVersion, QuicBbrProfile, QuicCongestion, QuicIntervalRange, QuicParamsSettings,
    QuicUdpHopSettings, RealitySettings, RealityShortId, RealmIpMode, RealmMask, RealmPortMapping,
    RealmScheme, RealmStunServer, RoutingAttributes, RoutingBalancer, RoutingBalancerStrategy, RoutingConfig,
    RoutingDomainStrategy, RoutingLeastLoadCost, RoutingLeastLoadSettings, RoutingOrigin,
    RoutingPortRange, RoutingRule, RoutingRuleTarget, RoutingUsers, SalamanderMask,
    Shadowsocks2022OutboundSettings, SniffingDestination, SocketOptions, SocksInboundSettings,
    SocksOutboundSettings, StreamSecurity, StreamSettings, StreamTransport, SudokuMask, TargetAddr,
    TcpFragmentSettings, TlsSettings, TproxyMode, TproxySettings, TrojanOutboundSettings,
    UdpNoiseItem, UdpNoiseSettings, UdpSudoku, VlessOutboundSettings, VlessReverseSettings,
    VlessUser, VmessOutboundSettings, WebSocketSettings, WireguardAmneziaSettings,
    WireguardMagicHeader, WireguardOutboundSettings, WireguardPeerSettings, XdnsDomain, XdnsMask,
    XdnsProtocol, XdnsResolver, XdriveS3Settings, XdriveService, XdriveSettings,
    XhttpDownloadSettings, XhttpMode, XhttpPaddingMethod, XhttpPaddingPlacement, XhttpPlacement,
    XhttpRange, XhttpSettings, XhttpUplinkDataPlacement, XhttpXmuxSettings, XicmpMask, XmcMask,
    XmcProfile, DEFAULT_DNS_POLICY_KEY, DEFAULT_OBSERVATORY_PROBE_INTERVAL,
    DEFAULT_OBSERVATORY_PROBE_URL, MAX_DNS_SERVER_TIMEOUT_MS, MAX_DNS_SERVE_EXPIRED_TTL_SECONDS,
    OBSERVATORY_PROBE_TIMEOUT,
};

pub const MAX_ROUTING_RULES: usize = 4_096;
pub const MAX_OBSERVATORY_SUBJECT_SELECTORS: usize = 4_096;
const MIN_OBSERVATORY_PROBE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);
const MAX_OBSERVATORY_PROBE_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(24 * 60 * 60);
pub const MAX_DNS_OUTBOUND_RULES: usize = 4_096;
pub const MAX_DNS_QTYPE_SELECTORS: usize = 65_536;
pub const MAX_ROUTING_PORT_SELECTORS: usize = 65_536;
pub const MAX_CONFIG_DOMAIN_MATCHERS: usize = 250_000;
pub const MAX_CONFIG_IP_MATCHERS: usize = 750_000;
pub const MAX_CONFIG_MATCHERS: usize = 1_000_000;
const MAX_CONFIG_GEODATA_ATTR_FILTERS: usize = 32;
const MAX_CONFIG_GEODATA_ATTRIBUTE_SIZE: usize = 256;
pub const MAX_DNS_SERVERS: usize = 8;
const DEFAULT_FAKE_IP_POOL_SIZE: u32 = 32_768;
const TUN_DNS_ANCHOR: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const TUN_CLIENT_IPV4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const MAX_LOOPBACK_CHAIN: usize = 8;

/// The transport `streamSettings.network` names, before their settings block
/// has been read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamNetwork {
    Raw,
    Hysteria,
    WebSocket,
    HttpUpgrade,
    Grpc,
    Xhttp,
    Kcp,
    Masque,
    Xdrive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpMatcherParseMode {
    Routing,
    XrayDns,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum U16SelectorKind {
    DnsQType,
    RoutingPort,
}

/// Reads an Xray duration string: a run of `<number><unit>` pairs,
/// units ns/us/µs/μs/ms/s/m/h. Empty or signed input is not a duration.
fn parse_xray_duration(raw: &str) -> Option<std::time::Duration> {
    if raw.is_empty() || raw.starts_with(['-', '+']) {
        return None;
    }

    let mut rest = raw;
    let mut total_seconds = 0.0f64;
    while !rest.is_empty() {
        let number_end = rest
            .char_indices()
            .take_while(|(_, ch)| ch.is_ascii_digit() || *ch == '.')
            .map(|(index, ch)| index + ch.len_utf8())
            .last()?;
        let number = rest[..number_end].parse::<f64>().ok()?;
        if !number.is_finite() || number < 0.0 {
            return None;
        }
        rest = &rest[number_end..];
        let (unit, multiplier) = [
            ("ns", 1e-9),
            ("us", 1e-6),
            ("µs", 1e-6),
            ("μs", 1e-6),
            ("ms", 1e-3),
            ("s", 1.0),
            ("m", 60.0),
            ("h", 3600.0),
        ]
        .into_iter()
        .find(|(unit, _)| rest.starts_with(unit))?;
        total_seconds += number * multiplier;
        rest = &rest[unit.len()..];
    }

    std::time::Duration::try_from_secs_f64(total_seconds).ok()
}

fn insert_domain_matchers(
    builder: &mut DomainMatcherSetBuilder,
    matchers: &[DomainMatcher],
    mode: DomainNameMode,
) {
    for matcher in matchers {
        builder.insert(matcher, mode);
    }
}

#[derive(Debug, Clone, Copy)]
struct MatcherBudgetLimits {
    routing_rules: usize,
    domain_matchers: usize,
    ip_matchers: usize,
    total_matchers: usize,
}

const DEFAULT_MATCHER_BUDGET_LIMITS: MatcherBudgetLimits = MatcherBudgetLimits {
    routing_rules: MAX_ROUTING_RULES,
    domain_matchers: MAX_CONFIG_DOMAIN_MATCHERS,
    ip_matchers: MAX_CONFIG_IP_MATCHERS,
    total_matchers: MAX_CONFIG_MATCHERS,
};

/// The per-config matcher budget: 250,000 domain matchers, 750,000 IP
/// matchers, 1,000,000 total. Consuming past a cap is a hard error, never
/// a silent truncation.
#[derive(Debug)]
pub struct MatcherBudget {
    limits: MatcherBudgetLimits,
    domain_matchers: usize,
    ip_matchers: usize,
}

impl MatcherBudget {
    pub fn new() -> Self {
        Self {
            limits: DEFAULT_MATCHER_BUDGET_LIMITS,
            domain_matchers: 0,
            ip_matchers: 0,
        }
    }

    pub fn remaining_domain_matchers(&self) -> usize {
        self.limits
            .domain_matchers
            .saturating_sub(self.domain_matchers)
            .min(self.remaining_total_matchers())
    }

    pub fn remaining_ip_matchers(&self) -> usize {
        self.limits
            .ip_matchers
            .saturating_sub(self.ip_matchers)
            .min(self.remaining_total_matchers())
    }

    pub fn remaining_total_matchers(&self) -> usize {
        self.limits
            .total_matchers
            .saturating_sub(self.domain_matchers.saturating_add(self.ip_matchers))
    }

    pub fn consume_domain_matchers(&mut self, count: usize) -> bool {
        if count > self.remaining_domain_matchers() {
            return false;
        }
        self.domain_matchers += count;
        true
    }

    pub fn consume_ip_matchers(&mut self, count: usize) -> bool {
        if count > self.remaining_ip_matchers() {
            return false;
        }
        self.ip_matchers += count;
        true
    }

    pub fn domain_matchers(&self) -> usize {
        self.domain_matchers
    }

    pub fn ip_matchers(&self) -> usize {
        self.ip_matchers
    }
}

impl Default for MatcherBudget {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Default)]
struct SelectorBudget {
    dns_outbound_rules: usize,
    dns_qtype_selectors: usize,
    routing_port_selectors: usize,
}

impl SelectorBudget {
    fn consume_dns_outbound_rules(&mut self, count: usize) -> bool {
        let Some(next) = self.dns_outbound_rules.checked_add(count) else {
            return false;
        };
        if next > MAX_DNS_OUTBOUND_RULES {
            return false;
        }
        self.dns_outbound_rules = next;
        true
    }

    fn consume_dns_qtype_selector(&mut self) -> bool {
        if self.dns_qtype_selectors >= MAX_DNS_QTYPE_SELECTORS {
            return false;
        }
        self.dns_qtype_selectors += 1;
        true
    }

    fn consume_routing_port_selector(&mut self) -> bool {
        if self.routing_port_selectors >= MAX_ROUTING_PORT_SELECTORS {
            return false;
        }
        self.routing_port_selectors += 1;
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedConfig {
    pub config: CoreConfig,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("xray config parse failed")]
pub struct ConfigParseError {
    pub diagnostics: Vec<Diagnostic>,
}

/// Structural check of an ECHConfigList (RFC 9849 §4): a uint16 total
/// length followed by that many bytes of ECHConfig structs, each
/// `version (0xfe0d, ECH v18) + uint16 contents length + contents`.
/// At least one entry is required.
pub fn valid_ech_config_list_bytes(bytes: &[u8]) -> bool {
    if bytes.len() < 2 {
        return false;
    }
    let total = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if total != bytes.len() - 2 {
        return false;
    }
    let mut rest = &bytes[2..];
    if rest.is_empty() {
        return false;
    }
    while !rest.is_empty() {
        if rest.len() < 4 {
            return false;
        }
        if u16::from_be_bytes([rest[0], rest[1]]) != 0xfe0d {
            return false;
        }
        let contents_len = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        if rest.len() < 4 + contents_len {
            return false;
        }
        rest = &rest[4 + contents_len..];
    }
    true
}

pub fn parse_xray_json(raw: &str) -> Result<ParsedConfig, ConfigParseError> {
    parse_xray_json_with_loader(raw, GeodataLoader::default())
}

pub fn parse_xray_json_with_geodata_dir<P: AsRef<Path>>(
    raw: &str,
    dir: P,
) -> Result<ParsedConfig, ConfigParseError> {
    parse_xray_json_with_geodata_dirs(raw, &[dir])
}

pub fn parse_xray_json_with_geodata_dirs<P: AsRef<Path>>(
    raw: &str,
    dirs: &[P],
) -> Result<ParsedConfig, ConfigParseError> {
    parse_xray_json_with_loader(
        raw,
        GeodataLoader::from_dirs(geodata_dirs_with_defaults(dirs)),
    )
}

pub fn parse_xray_json_with_exclusive_geodata_dirs<P: AsRef<Path>>(
    raw: &str,
    dirs: &[P],
) -> Result<ParsedConfig, ConfigParseError> {
    parse_xray_json_with_loader(raw, GeodataLoader::from_dirs(configured_geodata_dirs(dirs)))
}

fn configured_geodata_dirs<P: AsRef<Path>>(dirs: &[P]) -> Vec<PathBuf> {
    dirs.iter().map(|dir| dir.as_ref().to_path_buf()).collect()
}

fn geodata_dirs_with_defaults<P: AsRef<Path>>(dirs: &[P]) -> Vec<PathBuf> {
    let mut search_dirs = configured_geodata_dirs(dirs);

    for dir in default_geodata_dirs() {
        if !search_dirs.iter().any(|existing| existing == &dir) {
            search_dirs.push(dir);
        }
    }
    search_dirs
}

fn parse_xray_json_with_loader(
    raw: &str,
    geodata_loader: GeodataLoader,
) -> Result<ParsedConfig, ConfigParseError> {
    parse_xray_json_with_loader_and_limits(raw, geodata_loader, DEFAULT_MATCHER_BUDGET_LIMITS)
}

fn parse_xray_json_with_loader_and_limits(
    raw: &str,
    geodata_loader: GeodataLoader,
    matcher_budget_limits: MatcherBudgetLimits,
) -> Result<ParsedConfig, ConfigParseError> {
    let value = serde_json::from_str::<Value>(raw).map_err(|err| ConfigParseError {
        diagnostics: vec![Diagnostic::error("$", err.to_string())],
    })?;

    let mut parser = Parser {
        root: &value,
        diagnostics: Vec::new(),
        geodata_loader,
        matcher_budget: MatcherBudget {
            limits: matcher_budget_limits,
            domain_matchers: 0,
            ip_matchers: 0,
        },
        selector_budget: SelectorBudget::default(),
        parsing_xhttp_download: false,
        lenient_unknown_fields: false,
    };
    let config = parser.parse_config();

    if parser
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity == crate::DiagnosticSeverity::Error)
    {
        Err(ConfigParseError {
            diagnostics: parser.diagnostics,
        })
    } else {
        Ok(ParsedConfig {
            config,
            diagnostics: parser.diagnostics,
        })
    }
}

struct Parser<'a> {
    root: &'a Value,
    diagnostics: Vec<Diagnostic>,
    geodata_loader: GeodataLoader,
    matcher_budget: MatcherBudget,
    selector_budget: SelectorBudget,
    parsing_xhttp_download: bool,
    /// F-T9 passthrough: while one outbound is re-parsed leniently,
    /// `reject_unknown_fields` is a no-op for that outbound's subtree
    /// only. Set and cleared inside `parse_outbound`, nowhere else.
    lenient_unknown_fields: bool,
}

impl Parser<'_> {
    fn parse_config(&mut self) -> CoreConfig {
        self.validate_top_level_fields();
        let inbounds = self.parse_inbounds();
        let outbounds = self.parse_outbounds();
        let routing = self.parse_routing();
        let observatory = self.parse_observatory();
        let dns = self.parse_dns();
        let policy = self.parse_policy();
        let default_outbound_tag = outbounds.first().and_then(|outbound| outbound.tag.clone());

        CoreConfig {
            inbounds,
            outbounds,
            default_outbound_tag,
            routing,
            observatory,
            dns,
            policy,
        }
    }

    fn validate_top_level_fields(&mut self) {
        self.reject_unknown_fields(self.root, "$", &surface::ROOT);
        // Subscription labels: Remnawave's XRAY_JSON names every profile in
        // `remarks` and may describe it in `meta`. Xray-core decodes the root
        // without these keys, so they never reach its runtime.
        if self
            .root
            .get("remarks")
            .is_some_and(|remarks| !remarks.is_string() && !remarks.is_null())
        {
            self.error("$.remarks", "field `remarks` must be a string or null");
        }
        if self
            .root
            .get("meta")
            .is_some_and(|meta| !meta.is_object() && !meta.is_null())
        {
            self.error("$.meta", "field `meta` must be an object or null");
        }
        // Xray-core v26.10.31 refuses any legacy reverse proxy, bridges and
        // portals alike, before reading it.
        if self
            .root
            .get("reverse")
            .is_some_and(|reverse| !reverse.is_null())
        {
            self.error(
                "$.reverse",
                "The feature \"legacy reverse\" has been removed and migrated to \"VLESS Reverse Proxy\". Please update your config(s) according to release note and documentation.",
            );
        }
    }

    fn parse_observatory(&mut self) -> Option<ObservatoryConfig> {
        let observatory = match self.root.get("observatory") {
            None | Some(Value::Null) => return None,
            Some(Value::Object(_)) => self.root.get("observatory").unwrap(),
            Some(_) => {
                self.error("$.observatory", "observatory must be an object");
                return None;
            }
        };
        let path = "$.observatory".to_owned();
        self.reject_unknown_fields(observatory, &path, &surface::OBSERVATORY);
        let subject_selectors = self
            .string_array_at(observatory, "subjectSelector", format!("{path}.subjectSelector"))
            .unwrap_or_default();
        if subject_selectors.len() > MAX_OBSERVATORY_SUBJECT_SELECTORS {
            self.error(
                format!("{path}.subjectSelector"),
                "observatory subjectSelector holds more than 4096 selectors",
            );
            return None;
        }
        let probe_url = self
            .optional_string_at(observatory, "probeURL", format!("{path}.probeURL"))
            .unwrap_or(DEFAULT_OBSERVATORY_PROBE_URL)
            .to_owned();
        let probe_interval = self
            .duration_at(observatory, "probeInterval", format!("{path}.probeInterval"))
            .unwrap_or(DEFAULT_OBSERVATORY_PROBE_INTERVAL);
        if probe_interval < MIN_OBSERVATORY_PROBE_INTERVAL
            || probe_interval > MAX_OBSERVATORY_PROBE_INTERVAL
        {
            self.error(
                format!("{path}.probeInterval"),
                "observatory probeInterval must be between 1s and 24h",
            );
            return None;
        }
        let enable_concurrency = self
            .optional_bool_at(observatory, "enableConcurrency", format!("{path}.enableConcurrency"))
            .unwrap_or(false);
        Some(ObservatoryConfig {
            subject_selectors,
            probe_url,
            probe_interval,
            enable_concurrency,
        })
    }

    fn parse_policy(&mut self) -> PolicyConfig {
        let policy = match self.root.get("policy") {
            None | Some(Value::Null) => return PolicyConfig::default(),
            Some(Value::Object(_)) => self.root.get("policy").unwrap(),
            Some(_) => {
                self.error("$.policy", "policy must be an object");
                return PolicyConfig::default();
            }
        };
        let policy_path = "$.policy".to_owned();
        self.reject_unknown_fields(policy, &policy_path, &surface::POLICY);
        let mut config = PolicyConfig::default();
        if let Some(levels) = policy.get("levels") {
            config.levels = self.parse_policy_levels(levels, &policy_path);
        }
        if let Some(system) = policy.get("system") {
            config.system = self.parse_policy_system(system, &policy_path);
        }
        config
    }

    fn parse_policy_levels(
        &mut self,
        levels: &Value,
        policy_path: &str,
    ) -> std::collections::BTreeMap<u32, PolicyLevelConfig> {
        let mut out = std::collections::BTreeMap::new();
        let Some(levels) = levels.as_object() else {
            self.error(format!("{policy_path}.levels"), "policy levels must be an object");
            return out;
        };
        for (key, value) in levels {
            let level_path = format!("{policy_path}.levels.{key}");
            let Ok(level) = key.parse::<u32>() else {
                self.error(level_path, format!("policy level `{key}` is not a number"));
                continue;
            };
            let Some(value) = value.as_object() else {
                self.error(level_path, "policy level must be an object");
                continue;
            };
            let value = Value::Object(value.clone());
            self.reject_unknown_fields(&value, &level_path, &surface::POLICY_LEVEL);
            let mut config = PolicyLevelConfig::default();
            config.handshake = self.optional_u32_at(&value, "handshake", format!("{level_path}.handshake"));
            config.conn_idle = self.optional_u32_at(&value, "connIdle", format!("{level_path}.connIdle"));
            config.uplink_only = self.optional_u32_at(&value, "uplinkOnly", format!("{level_path}.uplinkOnly"));
            config.downlink_only = self.optional_u32_at(&value, "downlinkOnly", format!("{level_path}.downlinkOnly"));
            config.stats_user_uplink = self
                .optional_bool_at(&value, "statsUserUplink", format!("{level_path}.statsUserUplink"))
                .unwrap_or(false);
            config.stats_user_downlink = self
                .optional_bool_at(&value, "statsUserDownlink", format!("{level_path}.statsUserDownlink"))
                .unwrap_or(false);
            config.buffer_size = self.optional_i32_at(&value, "bufferSize", format!("{level_path}.bufferSize"));
            out.insert(level, config);
        }
        out
    }

    fn parse_policy_system(&mut self, system: &Value, policy_path: &str) -> PolicySystemConfig {
        let system_path = format!("{policy_path}.system");
        let Some(system) = system.as_object() else {
            self.error(system_path, "policy system must be an object");
            return PolicySystemConfig::default();
        };
        let system = Value::Object(system.clone());
        self.reject_unknown_fields(&system, &system_path, &surface::POLICY_SYSTEM);
        PolicySystemConfig {
            stats_inbound_uplink: self
                .optional_bool_at(&system, "statsInboundUplink", format!("{system_path}.statsInboundUplink"))
                .unwrap_or(false),
            stats_inbound_downlink: self
                .optional_bool_at(&system, "statsInboundDownlink", format!("{system_path}.statsInboundDownlink"))
                .unwrap_or(false),
            stats_outbound_uplink: self
                .optional_bool_at(&system, "statsOutboundUplink", format!("{system_path}.statsOutboundUplink"))
                .unwrap_or(false),
            stats_outbound_downlink: self
                .optional_bool_at(&system, "statsOutboundDownlink", format!("{system_path}.statsOutboundDownlink"))
                .unwrap_or(false),
        }
    }

    fn parse_inbounds(&mut self) -> Vec<InboundConfig> {
        let inbounds = match self.root.get("inbounds") {
            None | Some(Value::Null) => return Vec::new(),
            Some(Value::Array(inbounds)) => inbounds,
            Some(_) => {
                self.error("$.inbounds", "inbounds must be an array");
                return Vec::new();
            }
        };
        let mut out = Vec::with_capacity(inbounds.len());
        for (index, inbound) in inbounds.iter().enumerate() {
            if let Some(parsed) = self.parse_inbound(inbound, index) {
                out.push(parsed);
            }
        }
        out
    }

    fn parse_inbound(&mut self, inbound: &Value, index: usize) -> Option<InboundConfig> {
        let path = format!("$.inbounds[{index}]");
        let Some(inbound) = inbound.as_object() else {
            self.error(path, "inbound must be an object");
            return None;
        };
        let inbound = Value::Object(inbound.clone());
        let protocol = self
            .optional_string_at(&inbound, "protocol", format!("{path}.protocol"))
            .unwrap_or("")
            .to_owned();
        let is_tproxy = matches!(protocol.as_str(), "dokodemo-door" | "tunnel");
        if is_tproxy {
            self.reject_unknown_fields(&inbound, &path, &surface::TPROXY_INBOUND);
        } else {
            self.reject_unknown_fields(&inbound, &path, &surface::INBOUND);
        }
        let tag = self
            .optional_string_at(&inbound, "tag", format!("{path}.tag"))
            .map(str::to_owned);
        let listen = self
            .optional_string_at(&inbound, "listen", format!("{path}.listen"))
            .unwrap_or("0.0.0.0")
            .to_owned();
        let port = self
            .nullable_u16_at(&inbound, "port", format!("{path}.port"))
            .unwrap_or(0);
        let sniffing = inbound
            .get("sniffing")
            .map(|sniffing| self.parse_inbound_sniffing(sniffing, &path))
            .flatten();
        let user_level = self.parse_inbound_user_level(&inbound, index);
        let allow_unauthenticated_lan = self.parse_allow_unauthenticated_lan(&inbound, &path);
        let settings = inbound.get("settings").cloned().unwrap_or(Value::Null);
        let settings_path = format!("{path}.settings");

        let protocol = match protocol.as_str() {
            "socks" => {
                self.validate_socks_inbound_settings(&settings, &settings_path);
                let auth = parse_socks_inbound_auth(&settings);
                let udp = settings
                    .get("udp")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let udp_address = settings
                    .get("ip")
                    .and_then(Value::as_str)
                    .and_then(|text| text.parse::<IpAddr>().ok());
                InboundProtocol::Socks(SocksInboundSettings {
                    auth,
                    udp,
                    udp_address,
                })
            }
            "http" => {
                self.validate_http_inbound_settings(&settings, &settings_path);
                let accounts = parse_http_inbound_accounts(&settings);
                InboundProtocol::Http(HttpInboundSettings { accounts })
            }
            "dokodemo-door" | "tunnel" => {
                let (tcp, udp, mark) = self.parse_tproxy_settings(&settings, &settings_path, &inbound, &path);
                InboundProtocol::Tproxy(TproxySettings { tcp, udp, mark })
            }
            "tun" => {
                self.validate_tun_inbound_settings(&settings, index);
                InboundProtocol::Tun
            }
            other => {
                self.error(
                    format!("{path}.protocol"),
                    format!("unsupported inbound protocol `{other}`"),
                );
                return None;
            }
        };
        Some(InboundConfig {
            tag,
            protocol,
            listen,
            port,
            allow_unauthenticated_lan,
            sniffing,
            user_level,
        })
    }

    fn parse_allow_unauthenticated_lan(&mut self, inbound: &Value, path: &str) -> bool {
        // `allowUnauthenticatedLan` may sit on the inbound or inside its
        // settings; the settings value wins when both are present.
        let mut value = self
            .optional_bool_at(
                inbound,
                "allowUnauthenticatedLan",
                format!("{path}.allowUnauthenticatedLan"),
            )
            .unwrap_or(false);
        if let Some(settings) = inbound.get("settings") {
            if let Some(settings_value) = self.optional_bool_at(
                settings,
                "allowUnauthenticatedLan",
                format!("{path}.settings.allowUnauthenticatedLan"),
            ) {
                value = settings_value;
            }
        }
        value
    }

    fn parse_inbound_user_level(&mut self, inbound: &Value, index: usize) -> Option<u32> {
        let path = format!("$.inbounds[{index}]");
        let mut level = self.optional_u32_at(inbound, "userLevel", format!("{path}.userLevel"));
        if let Some(settings) = inbound.get("settings") {
            if let Some(settings_level) =
                self.optional_u32_at(settings, "userLevel", format!("{path}.settings.userLevel"))
            {
                level = Some(settings_level);
            }
        }
        level
    }

    fn validate_tun_inbound_settings(&mut self, settings: &Value, index: usize) {
        // A TUN inbound carries no settings the core reads; anything but an
        // empty object is refused rather than silently ignored.
        let path = format!("$.inbounds[{index}].settings");
        match settings {
            Value::Null => {}
            Value::Object(object) if object.is_empty() => {}
            Value::Object(_) => {
                self.error(path, "tun inbound settings must be empty");
            }
            _ => {
                self.error(path, "tun inbound settings must be an object");
            }
        }
    }

    fn parse_inbound_sniffing(
        &mut self,
        sniffing: &Value,
        inbound_path: &str,
    ) -> Option<InboundSniffingConfig> {
        let sniffing_path = format!("{inbound_path}.sniffing");
        let Some(sniffing) = sniffing.as_object() else {
            self.error(sniffing_path, "sniffing must be an object");
            return None;
        };
        let sniffing = Value::Object(sniffing.clone());
        self.parse_sniffing(&sniffing, &sniffing_path)
    }

    fn parse_sniffing(&mut self, sniffing: &Value, sniffing_path: &str) -> Option<InboundSniffingConfig> {
        self.reject_unknown_fields(sniffing, sniffing_path, &surface::SNIFFING);
        let enabled = self
            .optional_bool_at(sniffing, "enabled", format!("{sniffing_path}.enabled"))
            .unwrap_or(false);
        let dest_override = self.parse_sniffing_dest_override(sniffing, sniffing_path);
        let metadata_only = self
            .optional_bool_at(sniffing, "metadataOnly", format!("{sniffing_path}.metadataOnly"))
            .unwrap_or(false);
        let route_only = self
            .optional_bool_at(sniffing, "routeOnly", format!("{sniffing_path}.routeOnly"))
            .unwrap_or(false);
        let domains_excluded = self.sniffing_domains_excluded(sniffing, sniffing_path);
        let ips_excluded = self.sniffing_ips_excluded(sniffing, sniffing_path);
        Some(InboundSniffingConfig {
            enabled,
            dest_override,
            metadata_only,
            route_only,
            domains_excluded,
            ips_excluded,
        })
    }

    fn parse_sniffing_dest_override(
        &mut self,
        sniffing: &Value,
        sniffing_path: &str,
    ) -> Vec<SniffingDestination> {
        let mut out = Vec::new();
        let Some(values) = sniffing.get("destOverride") else {
            return out;
        };
        let Some(values) = values.as_array() else {
            self.error(
                format!("{sniffing_path}.destOverride"),
                "sniffing destOverride must be an array of strings",
            );
            return out;
        };
        for value in values {
            match value.as_str() {
                Some("http") => out.push(SniffingDestination::Http),
                Some("tls") => out.push(SniffingDestination::Tls),
                Some("quic") => out.push(SniffingDestination::Quic),
                Some(other) => {
                    self.error(
                        format!("{sniffing_path}.destOverride"),
                        format!("unknown sniffing destOverride `{other}`"),
                    );
                }
                None => {
                    self.error(
                        format!("{sniffing_path}.destOverride"),
                        "sniffing destOverride entries must be strings",
                    );
                }
            }
        }
        out
    }

    fn sniffing_domains_excluded(
        &mut self,
        sniffing: &Value,
        sniffing_path: &str,
    ) -> DomainMatcherSet {
        let mut builder = DomainMatcherSet::builder();
        let mut entries: Vec<String> = Vec::new();
        for key in ["domainsExcluded", "excludedDomains"] {
            if let Some(Value::Array(values)) = sniffing.get(key) {
                if key == "excludedDomains" {
                    self.warning(
                        format!("{sniffing_path}.excludedDomains"),
                        "sniffing excludedDomains is deprecated; use domainsExcluded",
                    );
                }
                for value in values {
                    if let Some(text) = value.as_str() {
                        entries.push(text.to_owned());
                    }
                }
            }
        }
        for entry in &entries {
            let remaining = self.matcher_budget.remaining_domain_matchers();
            if remaining == 0 {
                self.domain_matcher_budget_error(sniffing_path);
                break;
            }
            let Some(matchers) =
                self.domain_rule(entry, sniffing_path, remaining, PlainDomain::Substring)
            else {
                continue;
            };
            if !self.matcher_budget.consume_domain_matchers(matchers.len()) {
                self.domain_matcher_budget_error(sniffing_path);
                break;
            }
            insert_domain_matchers(&mut builder, &matchers, DomainNameMode::Routing);
        }
        match build_domain_matcher_set(builder) {
            Ok(set) => set,
            Err(error) => {
                self.error(sniffing_path, error.to_string());
                DomainMatcherSet::compile(&[], DomainNameMode::Routing)
                    .expect("empty matcher set compiles")
            }
        }
    }

    fn sniffing_ips_excluded(
        &mut self,
        sniffing: &Value,
        sniffing_path: &str,
    ) -> IpMatcherSet {
        let mut builder = IpMatcherSet::builder();
        let mut count = 0usize;
        if let Some(Value::Array(values)) = sniffing.get("ipsExcluded") {
            for value in values {
                if let Some(text) = value.as_str() {
                    if self.parse_ip_matcher_into(text, &mut builder, IpMatcherParseMode::Routing, sniffing_path) {
                        count += 1;
                    }
                }
            }
        }
        if !self.matcher_budget.consume_ip_matchers(count) {
            self.ip_matcher_budget_error(sniffing_path);
        }
        builder.build()
    }

    fn validate_socks_inbound_settings(&mut self, settings: &Value, settings_path: &str) {
        match settings {
            Value::Null => {}
            Value::Object(_) => {
                self.reject_unknown_fields(settings, settings_path, &surface::SOCKS_SETTINGS);
            }
            _ => {
                self.error(settings_path, "socks inbound settings must be an object");
            }
        }
    }

    fn validate_http_inbound_settings(&mut self, settings: &Value, settings_path: &str) {
        match settings {
            Value::Null => {}
            Value::Object(_) => {
                self.reject_unknown_fields(settings, settings_path, &surface::HTTP_SETTINGS);
            }
            _ => {
                self.error(settings_path, "http inbound settings must be an object");
            }
        }
    }

    fn parse_tproxy_settings(
        &mut self,
        settings: &Value,
        settings_path: &str,
        inbound: &Value,
        inbound_path: &str,
    ) -> (bool, bool, u32) {
        let mut tcp = true;
        let mut udp = false;
        let mut mark = 0u32;
        if let Some(settings) = settings.as_object() {
            let settings = Value::Object(settings.clone());
            self.reject_unknown_fields(&settings, settings_path, &surface::TPROXY_SETTINGS);
            if let Some(network) = self.optional_string_at(&settings, "network", format!("{settings_path}.network")) {
                let (t, u) = parse_network_list(network);
                tcp = t;
                udp = u;
            }
            if let Some(mark_value) = self.optional_u32_at(&settings, "mark", format!("{settings_path}.mark")) {
                mark = mark_value;
            }
            if self.optional_bool_at(&settings, "followRedirect", format!("{settings_path}.followRedirect")).is_some() {
                // Read and ignored: the core always follows the redirect the
                // TPROXY socket reports.
            }
        }
        if let Some(stream) = inbound.get("streamSettings") {
            let stream_path = format!("{inbound_path}.streamSettings");
            if let Some(stream) = stream.as_object() {
                let stream = Value::Object(stream.clone());
                self.reject_unknown_fields(&stream, &stream_path, &surface::TPROXY_STREAM);
                if let Some(network) = self.optional_string_at(&stream, "network", format!("{stream_path}.network")) {
                    let (t, u) = parse_network_list(network);
                    tcp = t;
                    udp = u;
                }
                if let Some(sockopt) = stream.get("sockopt") {
                    let sockopt_path = format!("{stream_path}.sockopt");
                    if let Some(sockopt) = sockopt.as_object() {
                        let sockopt = Value::Object(sockopt.clone());
                        self.reject_unknown_fields(&sockopt, &sockopt_path, &surface::TPROXY_SOCKOPT);
                        if let Some(tproxy) = self.optional_string_at(&sockopt, "tproxy", format!("{sockopt_path}.tproxy")) {
                            if tproxy.eq_ignore_ascii_case("off") {
                                tcp = false;
                                udp = false;
                            }
                        }
                        if let Some(mark_value) = self.optional_i32_at(&sockopt, "mark", format!("{sockopt_path}.mark")) {
                            mark = mark_value as u32;
                        }
                    }
                }
            }
        }
        (tcp, udp, mark)
    }
}

/// `network` as a comma-separated string or array: "tcp", "udp" or "tcp,udp".
fn parse_network_list(value: &str) -> (bool, bool) {
    let mut tcp = false;
    let mut udp = false;
    for part in value.split(',') {
        match part.trim().to_ascii_lowercase().as_str() {
            "tcp" => tcp = true,
            "udp" => udp = true,
            _ => {}
        }
    }
    (tcp, udp)
}

fn parse_socks_inbound_auth(settings: &Value) -> xray_proxy::inbound::SocksInboundAuth {
    use xray_proxy::inbound::{SocksAccount, SocksInboundAuth};
    let mut accounts: Vec<SocksAccount> = Vec::new();
    if let Some(auth) = settings.get("auth").and_then(Value::as_str) {
        if auth.eq_ignore_ascii_case("password") {
            for key in ["accounts", "users"] {
                if let Some(Value::Array(values)) = settings.get(key) {
                    for value in values {
                        let user = value.get("user").and_then(Value::as_str).unwrap_or("");
                        let pass = value.get("pass").and_then(Value::as_str).unwrap_or("");
                        if let Some(account) =
                            SocksAccount::new(user.as_bytes(), pass.as_bytes())
                        {
                            // One account per name, the last given, as
                            // Xray-core keeps them.
                            if let Some(existing) = accounts
                                .iter_mut()
                                .find(|known| known.user() == user.as_bytes())
                            {
                                *existing = account;
                            } else {
                                accounts.push(account);
                            }
                        }
                    }
                }
            }
            return SocksInboundAuth::Password(accounts);
        }
    }
    SocksInboundAuth::NoAuth
}

fn parse_http_inbound_accounts(settings: &Value) -> xray_proxy::inbound::HttpInboundAccounts {
    let mut accounts = xray_proxy::inbound::HttpInboundAccounts::default();
    for key in ["accounts", "users"] {
        if let Some(Value::Array(values)) = settings.get(key) {
            for value in values {
                let user = value.get("user").and_then(Value::as_str).unwrap_or("");
                let pass = value.get("pass").and_then(Value::as_str).unwrap_or("");
                accounts.insert(user.as_bytes(), pass.as_bytes());
            }
        }
    }
    accounts
}

impl Parser<'_> {
    fn parse_outbounds(&mut self) -> Vec<OutboundConfig> {
        let outbounds = match self.root.get("outbounds") {
            None | Some(Value::Null) => return Vec::new(),
            Some(Value::Array(outbounds)) => outbounds,
            Some(_) => {
                self.error("$.outbounds", "outbounds must be an array");
                return Vec::new();
            }
        };
        let mut out = Vec::with_capacity(outbounds.len());
        for (index, outbound) in outbounds.iter().enumerate() {
            if let Some(parsed) = self.parse_outbound(outbound, index) {
                out.push(parsed);
            }
        }
        out
    }

    /// Custom-outbound passthrough (F-T9): an outbound the strict surface
    /// rejects *only* for unknown fields is re-parsed leniently — the
    /// verbatim JSON the app's `custom-outbound` slot emits (tag forced,
    /// everything else as-written) passes through with its known fields
    /// typed and the unknown ones ignored, plus one warning naming them.
    /// Value errors (bad types, bad values, unknown protocols) still fail
    /// the config exactly as before, and every other subtree (inbounds,
    /// routing, dns, policy, top level) stays strict: the exemption is
    /// per-outbound and only ever triggers on unknown-field errors.
    fn parse_outbound(&mut self, outbound: &Value, index: usize) -> Option<OutboundConfig> {
        let path = format!("$.outbounds[{index}]");
        let checkpoint = self.diagnostics.len();
        let strict = self.parse_outbound_strict(outbound, index);
        let strict_errors: Vec<Diagnostic> = self.diagnostics[checkpoint..]
            .iter()
            .filter(|diagnostic| diagnostic.severity == crate::DiagnosticSeverity::Error)
            .cloned()
            .collect();
        if strict_errors.is_empty() {
            return strict;
        }
        let Some(object) = outbound.as_object() else {
            return strict;
        };
        let protocol_present = object
            .get("protocol")
            .and_then(Value::as_str)
            .is_some_and(|protocol| !protocol.is_empty());
        let tag_present = object
            .get("tag")
            .and_then(Value::as_str)
            .is_some_and(|tag| !tag.is_empty());
        let only_unknown_fields = strict_errors
            .iter()
            .all(|diagnostic| diagnostic.message.starts_with("unknown field `"));
        if !protocol_present || !tag_present || !only_unknown_fields {
            return strict;
        }
        let unknown_paths: Vec<String> = strict_errors
            .iter()
            .filter_map(|diagnostic| diagnostic.path.clone())
            .collect();
        self.diagnostics.truncate(checkpoint);
        self.lenient_unknown_fields = true;
        let lenient = self.parse_outbound_strict(outbound, index);
        self.lenient_unknown_fields = false;
        if self.diagnostics[checkpoint..]
            .iter()
            .any(|diagnostic| diagnostic.severity == crate::DiagnosticSeverity::Error)
        {
            // Not a clean passthrough after all: restore the strict
            // diagnostics verbatim, so the failure reads exactly as it
            // did before the exemption existed.
            self.diagnostics.truncate(checkpoint);
            self.diagnostics.extend(strict_errors);
            return strict;
        }
        self.warning(
            path,
            format!(
                "custom outbound passes through with unknown field(s) ignored: {}",
                unknown_paths.join(", ")
            ),
        );
        lenient
    }

    fn parse_outbound_strict(&mut self, outbound: &Value, index: usize) -> Option<OutboundConfig> {
        let path = format!("$.outbounds[{index}]");
        let Some(outbound) = outbound.as_object() else {
            self.error(path, "outbound must be an object");
            return None;
        };
        let outbound = Value::Object(outbound.clone());
        self.reject_unknown_fields(&outbound, &path, &surface::OUTBOUND);
        let tag = self
            .optional_string_at(&outbound, "tag", format!("{path}.tag"))
            .map(str::to_owned);
        let protocol = self
            .optional_string_at(&outbound, "protocol", format!("{path}.protocol"))
            .unwrap_or("")
            .to_owned();
        let settings_path = format!("{path}.settings");
        let settings = outbound.get("settings").cloned().unwrap_or(Value::Null);

        let stream = self.parse_stream_settings(&outbound, &path);
        let mux = match outbound.get("mux") {
            None | Some(Value::Null) => None,
            Some(mux) => self.parse_mux(mux, &format!("{path}.mux")),
        };
        let proxy_settings = match outbound.get("proxySettings") {
            None | Some(Value::Null) => None,
            Some(proxy) => self.parse_outbound_proxy_settings(proxy, &format!("{path}.proxySettings")),
        };
        self.validate_outbound_compatibility(&outbound, index);

        let settings = match protocol.as_str() {
            "freedom" => OutboundSettings::Freedom(self.parse_freedom_settings(&settings, &settings_path)),
            "dns" => OutboundSettings::Dns(self.parse_dns_outbound_settings(&settings, &settings_path)?),
            "vless" => OutboundSettings::Vless(self.parse_vless_settings(&settings, &settings_path)?),
            "trojan" => OutboundSettings::Trojan(self.parse_trojan_settings(&settings, &settings_path)?),
            "vmess" => OutboundSettings::Vmess(self.parse_vmess_settings(&settings, &settings_path)?),
            "shadowsocks" => OutboundSettings::Shadowsocks2022(self.parse_shadowsocks_settings(&settings, &settings_path)?),
            "hysteria" => OutboundSettings::Hysteria(self.parse_hysteria_settings(&settings, &settings_path)?),
            "wireguard" => OutboundSettings::Wireguard(self.parse_wireguard_settings(&settings, &settings_path)?),
            "blackhole" => OutboundSettings::Blackhole(self.parse_blackhole_settings(&settings, &settings_path)),
            "loopback" => OutboundSettings::Loopback(self.parse_loopback_settings(&settings, &settings_path)?),
            "socks" => OutboundSettings::Socks(self.parse_socks_outbound_settings(&settings, &settings_path)?),
            "http" => OutboundSettings::Http(self.parse_http_outbound_settings(&settings, &settings_path)?),
            "masque" => OutboundSettings::Masque(self.parse_masque_settings(&settings, &settings_path)?),
            "autoselect" => OutboundSettings::Autoselect(self.parse_autoselect_settings(&outbound, index)?),
            other => {
                self.error(
                    format!("{path}.protocol"),
                    format!("unsupported outbound protocol `{other}`"),
                );
                return None;
            }
        };
        Some(OutboundConfig {
            tag,
            mux,
            proxy_settings,
            stream,
            settings,
        })
    }

    fn validate_outbound_compatibility(&mut self, _outbound: &Value, _index: usize) {
        // Reserved for cross-field compatibility checks (e.g. Vision on a
        // transport that cannot carry it); the per-protocol parsers already
        // refuse the combinations the compat document lists.
    }

    fn parse_mux(&mut self, mux: &Value, mux_path: &str) -> Option<MuxSettings> {
        let Some(mux) = mux.as_object() else {
            self.error(mux_path, "mux must be an object");
            return None;
        };
        let mux = Value::Object(mux.clone());
        self.reject_unknown_fields(&mux, mux_path, &surface::MUX);
        let enabled = self
            .optional_bool_at(&mux, "enabled", format!("{mux_path}.enabled"))
            .unwrap_or(true);
        if !enabled {
            return None;
        }
        let concurrency = self
            .optional_i32_at(&mux, "concurrency", format!("{mux_path}.concurrency"))
            .unwrap_or(8) as i16;
        let xudp_concurrency = self
            .optional_i32_at(&mux, "xudpConcurrency", format!("{mux_path}.xudpConcurrency"))
            .unwrap_or(8) as i16;
        let udp443 = match self
            .optional_string_at(&mux, "xudpProxyUDP443", format!("{mux_path}.xudpProxyUDP443"))
            .unwrap_or("reject")
        {
            "allow" => MuxUdp443::Allow,
            "skip" => MuxUdp443::Skip,
            "reject" => MuxUdp443::Reject,
            other => {
                self.error(
                    format!("{mux_path}.xudpProxyUDP443"),
                    format!("unknown xudpProxyUDP443 `{other}`"),
                );
                return None;
            }
        };
        Some(MuxSettings {
            concurrency,
            xudp_concurrency,
            udp443,
        })
    }

    fn parse_outbound_proxy_settings(
        &mut self,
        proxy: &Value,
        path: &str,
    ) -> Option<OutboundProxySettings> {
        let Some(proxy) = proxy.as_object() else {
            self.error(path, "proxySettings must be an object");
            return None;
        };
        let proxy = Value::Object(proxy.clone());
        self.reject_unknown_fields(&proxy, path, &surface::PROXY);
        let tag = self
            .optional_string_at(&proxy, "tag", format!("{path}.tag"))
            .unwrap_or("")
            .to_owned();
        let transport_layer = self
            .optional_bool_at(&proxy, "transportLayer", format!("{path}.transportLayer"))
            .unwrap_or(false);
        Some(OutboundProxySettings {
            tag,
            transport_layer,
        })
    }

    fn parse_freedom_settings(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> FreedomOutboundSettings {
        let mut out = FreedomOutboundSettings::default();
        let Some(settings) = settings.as_object() else {
            if !settings.is_null() {
                self.error(settings_path, "freedom settings must be an object");
            }
            return out;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::FREEDOM_SETTINGS);
        if let Some(redirect) = settings.get("redirect") {
            if let Some(redirect) = self.freedom_redirect(redirect, settings_path) {
                out.redirect = redirect;
            }
        }
        out.user_level = self
            .optional_u32_at(&settings, "userLevel", format!("{settings_path}.userLevel"))
            .unwrap_or(0);
        if let Some(version) = self.optional_i32_at(
            &settings,
            "proxyProtocol",
            format!("{settings_path}.proxyProtocol"),
        ) {
            out.proxy_protocol = match version {
                1 => Some(ProxyProtocolVersion::V1),
                2 => Some(ProxyProtocolVersion::V2),
                _ => None,
            };
        }
        if let Some(Value::Array(rules)) = settings.get("finalRules") {
            for (index, rule) in rules.iter().enumerate() {
                if let Some(rule) =
                    self.parse_freedom_final_rule(rule, &format!("{settings_path}.finalRules[{index}]"))
                {
                    out.final_rules.push(rule);
                }
            }
        }
        if settings.get("ipsBlocked").is_some() {
            self.warning(
                format!("{settings_path}.ipsBlocked"),
                "freedom ipsBlocked is removed and ignored",
            );
        }
        if let Some(Value::Array(noises)) = settings.get("noises") {
            for (index, noise) in noises.iter().enumerate() {
                if let Some(noise) =
                    self.parse_freedom_noise(noise, &format!("{settings_path}.noises[{index}]"))
                {
                    out.noises.push(noise);
                }
            }
        }
        if settings.get("noise").is_some() {
            self.error(
                format!("{settings_path}.noise"),
                "freedom noise object is removed; use noises",
            );
        }
        if let Some(fragment) = settings.get("fragment") {
            self.parse_freedom_fragment(fragment, settings_path);
        }
        self.migrate_freedom_domain_strategy(&settings, settings_path);
        out
    }

    fn parse_freedom_final_rule(
        &mut self,
        rule: &Value,
        path: &str,
    ) -> Option<FreedomFinalRule> {
        let Some(rule) = rule.as_object() else {
            self.error(path, "freedom finalRules entries must be objects");
            return None;
        };
        let rule = Value::Object(rule.clone());
        self.reject_unknown_fields(&rule, path, &surface::FREEDOM_FINAL_RULE);
        let action = match self
            .optional_string_at(&rule, "action", format!("{path}.action"))
            .unwrap_or("allow")
        {
            "allow" => FreedomRuleAction::Allow,
            "block" => FreedomRuleAction::Block,
            other => {
                self.error(
                    format!("{path}.action"),
                    format!("unknown freedom finalRules action `{other}`"),
                );
                return None;
            }
        };
        let networks = self.parse_network_selector(&rule, "network", path);
        let port_ranges = self.parse_port_selector(&rule, "port", path);
        let ip_matchers = self.parse_ip_selector(&rule, "ip", path, IpMatcherParseMode::Routing);
        let (block_delay, log_level) = self.parse_freedom_block_options(&rule, path, action);
        Some(FreedomFinalRule {
            action,
            networks: networks?,
            port_ranges: port_ranges?,
            ip_matchers: ip_matchers?,
            block_delay,
            log_level,
        })
    }

    fn parse_freedom_block_options(
        &mut self,
        rule: &Value,
        path: &str,
        action: FreedomRuleAction,
    ) -> (Option<FreedomBlockDelay>, FreedomRuleLogLevel) {
        let mut delay: Option<FreedomBlockDelay> = None;
        // `delay` and its deprecated name `blockDelay` belong to block rules
        // only; blockDelay wins over delay when both are given.
        for key in ["delay", "blockDelay"] {
            if let Some(value) = rule.get(key) {
                if action != FreedomRuleAction::Block {
                    self.error(
                        format!("{path}.{key}"),
                        format!("freedom finalRules `{key}` belongs to block rules only"),
                    );
                    continue;
                }
                if key == "blockDelay" {
                    self.warning(
                        format!("{path}.blockDelay"),
                        "freedom finalRules blockDelay is deprecated; use delay",
                    );
                }
                if let Some(parsed) = parse_delay_range(value) {
                    if key == "blockDelay" || delay.is_none() {
                        delay = Some(parsed);
                    }
                } else {
                    self.error(
                        format!("{path}.{key}"),
                        "freedom finalRules delay must be seconds, an integer or a min-max range",
                    );
                }
            }
        }
        let log_level = match self
            .optional_string_at(&rule, "logLevel", format!("{path}.logLevel"))
            .unwrap_or("info")
        {
            "none" => FreedomRuleLogLevel::None,
            "debug" => FreedomRuleLogLevel::Debug,
            "info" => FreedomRuleLogLevel::Info,
            "warning" => FreedomRuleLogLevel::Warning,
            "error" => FreedomRuleLogLevel::Error,
            other => {
                self.error(
                    format!("{path}.logLevel"),
                    format!("unknown freedom finalRules logLevel `{other}`"),
                );
                return (delay, FreedomRuleLogLevel::Info);
            }
        };
        if action != FreedomRuleAction::Block
            && rule.get("logLevel").is_some_and(|v| {
                v.as_str().is_some_and(|text| !text.eq_ignore_ascii_case("info") && !text.is_empty())
            })
        {
            self.error(
                format!("{path}.logLevel"),
                "freedom finalRules logLevel belongs to block rules only",
            );
        }
        (delay, log_level)
    }

    fn parse_freedom_noise(&mut self, noise: &Value, path: &str) -> Option<FreedomNoise> {
        let Some(noise) = noise.as_object() else {
            self.error(path, "freedom noises entries must be objects");
            return None;
        };
        let noise = Value::Object(noise.clone());
        self.reject_unknown_fields(&noise, path, &surface::FREEDOM_NOISE);
        let kind = self
            .optional_string_at(&noise, "type", format!("{path}.type"))
            .unwrap_or("rand")
            .to_owned();
        let packet_text = self
            .optional_string_at(&noise, "packet", format!("{path}.packet"))
            .unwrap_or("")
            .to_owned();
        let packet = match kind.as_str() {
            "rand" => {
                let (from, to) = parse_u32_range(&packet_text).unwrap_or((0, 0));
                FreedomNoisePacket::Random(from, to)
            }
            "str" => FreedomNoisePacket::Bytes(packet_text.trim().as_bytes().to_vec()),
            "hex" => match decode_hex(packet_text.trim()) {
                Some(bytes) => FreedomNoisePacket::Bytes(bytes),
                None => {
                    self.error(format!("{path}.packet"), "freedom noise packet is not valid hex");
                    return None;
                }
            },
            "base64" => match decode_base64_flexible(packet_text.trim()) {
                Some(bytes) => FreedomNoisePacket::Bytes(bytes),
                None => {
                    self.error(
                        format!("{path}.packet"),
                        "freedom noise packet is not valid base64",
                    );
                    return None;
                }
            },
            other => {
                self.error(
                    format!("{path}.type"),
                    format!("unknown freedom noise type `{other}`"),
                );
                return None;
            }
        };
        if let FreedomNoisePacket::Bytes(bytes) = &packet {
            if bytes.len() > 4096 {
                self.error(format!("{path}.packet"), "freedom noise packet exceeds 4096 bytes");
                return None;
            }
        }
        let delay_ms = match noise.get("delay") {
            None | Some(Value::Null) => (0, 0),
            Some(value) => match parse_u32_range_value(value) {
                Some((from, to)) if to <= 1000 => (from, to),
                _ => {
                    self.error(
                        format!("{path}.delay"),
                        "freedom noise delay must be milliseconds, a number or range up to 1000",
                    );
                    return None;
                }
            },
        };
        let apply_to = match self
            .optional_string_at(&noise, "applyTo", format!("{path}.applyTo"))
            .unwrap_or("ip")
        {
            "ip" | "all" | "" => FreedomNoiseFamily::Ip,
            "ipv4" => FreedomNoiseFamily::Ipv4,
            "ipv6" => FreedomNoiseFamily::Ipv6,
            other => {
                self.error(
                    format!("{path}.applyTo"),
                    format!("unknown freedom noise applyTo `{other}`"),
                );
                return None;
            }
        };
        Some(FreedomNoise {
            packet,
            delay_ms,
            apply_to: apply_to,
        })
    }

    fn parse_freedom_fragment(&mut self, fragment: &Value, settings_path: &str) {
        // Only the bounded tlshello fragment option is supported; anything
        // else fails closed.
        let path = format!("{settings_path}.fragment");
        let Some(fragment) = fragment.as_object() else {
            self.error(path, "freedom fragment must be an object");
            return;
        };
        let fragment = Value::Object(fragment.clone());
        self.reject_unknown_fields(&fragment, &path, &surface::FREEDOM_FRAGMENT);
        if let Some(packets) = self.optional_string_at(&fragment, "packets", format!("{path}.packets")) {
            if !matches!(packets, "tlshello") {
                self.error(
                    format!("{path}.packets"),
                    "freedom fragment only supports packets tlshello",
                );
            }
        }
    }

    /// Freedom's `redirect`, read as Xray-core v26.10.31 reads it: Go's
    /// `net.SplitHostPort`, a decimal port that fits `uint32` and then 16
    /// bits, and `net.ParseAddress` for the host.
    fn freedom_redirect(&mut self, value: &Value, settings_path: &str) -> Option<FreedomRedirect> {
        let path = format!("{settings_path}.redirect");
        let Some(text) = value.as_str() else {
            self.error(path, "freedom redirect must be a host:port string");
            return None;
        };
        let (host, port) = split_host_port(text)?;
        let address = if host.is_empty() || host == "0.0.0.0" || host == "::" {
            None
        } else {
            Some(TargetAddr::from_str_or_ip(host))
        };
        let port = match port {
            0 => None,
            port => std::num::NonZeroU16::new(port),
        };
        if address.is_none() && port.is_none() {
            return Some(FreedomRedirect {
                address: None,
                port: None,
            });
        }
        Some(FreedomRedirect { address, port })
    }

    fn migrate_freedom_domain_strategy(&mut self, settings: &Value, settings_path: &str) {
        // `domainStrategy`, or `targetStrategy` when nonempty, is deprecated
        // and migrates to sockopt.domainStrategy, as in Xray-core. The
        // outbound's own streamSettings carries the migrated value; here we
        // only warn, because this parser runs before the stream is built.
        for key in ["domainStrategy", "targetStrategy"] {
            if let Some(value) = settings.get(key).and_then(Value::as_str) {
                if !value.is_empty() {
                    self.warning(
                        format!("{settings_path}.{key}"),
                        format!("freedom {key} is deprecated; it migrates to sockopt.domainStrategy"),
                    );
                }
            }
        }
    }

    fn parse_autoselect_settings(
        &mut self,
        outbound: &Value,
        index: usize,
    ) -> Option<AutoselectOutboundSettings> {
        let settings_path = format!("$.outbounds[{index}].settings");
        let settings = match outbound.get("settings") {
            None | Some(Value::Null) => {
                self.error(
                    settings_path,
                    "autoselect: no member outbounds (set outbounds or selector)",
                );
                return None;
            }
            Some(Value::Object(_)) => outbound.get("settings").unwrap(),
            Some(_) => {
                self.error(settings_path, "autoselect settings must be an object");
                return None;
            }
        };
        self.reject_unknown_fields(settings, &settings_path, &surface::AUTOSELECT_SETTINGS);

        let outbounds =
            self.string_array_at(settings, "outbounds", format!("{settings_path}.outbounds"))?;
        let selector =
            self.string_array_at(settings, "selector", format!("{settings_path}.selector"))?;
        if outbounds.is_empty() && selector.is_empty() {
            self.error(
                format!("{settings_path}.outbounds"),
                "autoselect: no member outbounds (set outbounds or selector)",
            );
            return None;
        }
        // Go's Build rejects a switchRatio outside [0, 1); zero means default.
        let switch_ratio_permille = match settings.get("switchRatio") {
            None | Some(Value::Null) => 0,
            Some(Value::Number(value)) => match value.as_f64() {
                Some(ratio) if (0.0..1.0).contains(&ratio) => (ratio * 1000.0).round() as u32,
                _ => {
                    self.error(
                        format!("{settings_path}.switchRatio"),
                        "autoselect switchRatio must be in [0, 1)",
                    );
                    return None;
                }
            },
            Some(_) => {
                self.error(
                    format!("{settings_path}.switchRatio"),
                    "autoselect switchRatio must be a number",
                );
                return None;
            }
        };
        Some(AutoselectOutboundSettings {
            outbounds,
            selector,
            probe_url: self
                .optional_string_at(settings, "probeURL", format!("{settings_path}.probeURL"))
                .unwrap_or_default()
                .to_owned(),
            fallback_probe_url: self
                .optional_string_at(
                    settings,
                    "fallbackProbeURL",
                    format!("{settings_path}.fallbackProbeURL"),
                )
                .unwrap_or_default()
                .to_owned(),
            probe_timeout: self.duration_at(
                settings,
                "probeTimeout",
                format!("{settings_path}.probeTimeout"),
            )?,
            active_interval: self.duration_at(
                settings,
                "activeInterval",
                format!("{settings_path}.activeInterval"),
            )?,
            standby_interval: self.duration_at(
                settings,
                "standbyInterval",
                format!("{settings_path}.standbyInterval"),
            )?,
            standby_count: self
                .optional_i32_at(
                    settings,
                    "standbyCount",
                    format!("{settings_path}.standbyCount"),
                )
                .unwrap_or_default(),
            sweep_interval: self.duration_at(
                settings,
                "sweepInterval",
                format!("{settings_path}.sweepInterval"),
            )?,
            idle_after: self.duration_at(
                settings,
                "idleAfter",
                format!("{settings_path}.idleAfter"),
            )?,
            switch_ratio_permille,
            switch_min_gain: self.duration_at(
                settings,
                "switchMinGain",
                format!("{settings_path}.switchMinGain"),
            )?,
            min_dwell: self.duration_at(
                settings,
                "minDwell",
                format!("{settings_path}.minDwell"),
            )?,
            retry: self.optional_bool_at(settings, "retry", format!("{settings_path}.retry")),
            max_attempts: self
                .optional_i32_at(
                    settings,
                    "maxAttempts",
                    format!("{settings_path}.maxAttempts"),
                )
                .unwrap_or_default(),
            max_replay_bytes: self
                .optional_i32_at(
                    settings,
                    "maxReplayBytes",
                    format!("{settings_path}.maxReplayBytes"),
                )
                .unwrap_or_default(),
            attempt_budget: self.duration_at(
                settings,
                "attemptBudget",
                format!("{settings_path}.attemptBudget"),
            )?,
            initial: self
                .optional_string_at(settings, "initial", format!("{settings_path}.initial"))
                .unwrap_or_default()
                .to_owned(),
            interrupt_stalled: self.optional_bool_at(
                settings,
                "interruptStalled",
                format!("{settings_path}.interruptStalled"),
            ),
            concurrency: self
                .optional_i32_at(
                    settings,
                    "concurrency",
                    format!("{settings_path}.concurrency"),
                )
                .unwrap_or_default(),
        })
    }
}

/// Splits `host:port` as Go's `net.SplitHostPort` does: `[v6]:port`,
/// `host:port`, or `host` with no port. Returns `None` on malformed input.
fn split_host_port(text: &str) -> Option<(&str, u16)> {
    if let Some(rest) = text.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']')?;
        let port_text = suffix.strip_prefix(':')?;
        let port: u32 = port_text.parse().ok()?;
        if port > u16::MAX as u32 {
            return None;
        }
        return Some((host, port as u16));
    }
    match text.rsplit_once(':') {
        Some((host, port_text)) if !port_text.is_empty() => {
            let port: u32 = port_text.parse().ok()?;
            if port > u16::MAX as u32 || host.contains(':') {
                return None;
            }
            Some((host, port as u16))
        }
        _ => Some((text, 0)),
    }
}

/// A delay as seconds: an integer, or a `min-max` range.
fn parse_delay_range(value: &Value) -> Option<FreedomBlockDelay> {
    match value {
        Value::Number(number) => {
            let secs = number.as_u64()?;
            if secs > u32::MAX as u64 {
                return None;
            }
            Some(FreedomBlockDelay {
                min_secs: secs as u32,
                max_secs: secs as u32,
            })
        }
        Value::String(text) => {
            let (min, max) = parse_u32_range(text)?;
            Some(FreedomBlockDelay {
                min_secs: min,
                max_secs: max,
            })
        }
        _ => None,
    }
}

/// Parses `N` or `N-M` into a `(from, to)` range of u32s.
fn parse_u32_range(text: &str) -> Option<(u32, u32)> {
    let text = text.trim();
    if let Some((from, to)) = text.split_once('-') {
        let from: u32 = from.trim().parse().ok()?;
        let to: u32 = to.trim().parse().ok()?;
        if from > to {
            return None;
        }
        Some((from, to))
    } else {
        let value: u32 = text.parse().ok()?;
        Some((value, value))
    }
}

fn parse_u32_range_value(value: &Value) -> Option<(u32, u32)> {
    match value {
        Value::Number(number) => {
            let n = number.as_u64()?;
            if n > u32::MAX as u64 {
                return None;
            }
            Some((n as u32, n as u32))
        }
        Value::String(text) => parse_u32_range(text),
        _ => None,
    }
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let high = hex_digit(pair[0])?;
        let low = hex_digit(pair[1])?;
        out.push(high * 16 + low);
    }
    Some(out)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_base64_flexible(text: &str) -> Option<Vec<u8>> {
    use base64::{engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD}, Engine};
    STANDARD
        .decode(text)
        .or_else(|_| STANDARD_NO_PAD.decode(text))
        .or_else(|_| URL_SAFE.decode(text))
        .or_else(|_| URL_SAFE_NO_PAD.decode(text))
        .ok()
}

impl Parser<'_> {
    /// Reads a server address + port from the flat form (`address`/`port`)
    /// or a `servers[0]` entry, whichever the settings carry.
    fn server_address_port(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Option<(TargetAddr, u16)> {
        if let Some(server) = settings
            .get("servers")
            .and_then(Value::as_array)
            .and_then(|servers| servers.first())
        {
            let address = self
                .optional_string_at(server, "address", format!("{settings_path}.servers[0].address"))
                .unwrap_or("")
                .to_owned();
            let port = self
                .nullable_u16_at(server, "port", format!("{settings_path}.servers[0].port"))
                .unwrap_or(0);
            return Some((TargetAddr::from_str_or_ip(&address), port));
        }
        let address = self
            .optional_string_at(settings, "address", format!("{settings_path}.address"))
            .unwrap_or("")
            .to_owned();
        let port = self
            .nullable_u16_at(settings, "port", format!("{settings_path}.port"))
            .unwrap_or(0);
        Some((TargetAddr::from_str_or_ip(&address), port))
    }

    fn parse_vless_settings(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Option<VlessOutboundSettings> {
        let Some(settings) = settings.as_object() else {
            self.error(settings_path, "vless settings must be an object");
            return None;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::VLESS);
        let (server, port) = self.server_address_port(&settings, settings_path)?;
        let mut users = Vec::new();
        if let Some(Value::Array(vnext)) = settings.get("vnext") {
            for (server_index, server_value) in vnext.iter().enumerate() {
                let server_path = format!("{settings_path}.vnext[{server_index}]");
                let Some(server_value) = server_value.as_object() else {
                    self.error(server_path, "vless vnext entries must be objects");
                    continue;
                };
                let server_value = Value::Object(server_value.clone());
                self.reject_unknown_fields(&server_value, &server_path, &surface::VLESS_SERVER);
                if let Some(Value::Array(list)) = server_value.get("users") {
                    for (user_index, user) in list.iter().enumerate() {
                        let user_path = format!("{server_path}.users[{user_index}]");
                        if let Some(user) = self.parse_vless_user(user, &user_path) {
                            users.push(user);
                        }
                    }
                }
            }
        } else {
            // Flat form: id/flow/encryption at the top level.
            if let Some(user) = self.parse_vless_user(&settings, settings_path) {
                users.push(user);
            }
        }
        if users.is_empty() {
            self.error(
                settings_path,
                "vless settings carry no users",
            );
            return None;
        }
        let reverse = match settings.get("reverse") {
            None | Some(Value::Null) => None,
            Some(reverse) => {
                let reverse_path = format!("{settings_path}.reverse");
                let Some(reverse) = reverse.as_object() else {
                    self.error(reverse_path, "vless reverse must be an object");
                    return None;
                };
                let reverse = Value::Object(reverse.clone());
                self.reject_unknown_fields(&reverse, &reverse_path, &surface::VLESS_REVERSE);
                let tag = self
                    .optional_string_at(&reverse, "tag", format!("{reverse_path}.tag"))
                    .unwrap_or("")
                    .to_owned();
                let email = String::new();
                let sniffing = reverse
                    .get("sniffing")
                    .map(|sniffing| self.parse_sniffing(sniffing, &format!("{reverse_path}.sniffing")))
                    .flatten();
                Some(VlessReverseSettings {
                    tag,
                    email,
                    sniffing,
                })
            }
        };
        Some(VlessOutboundSettings {
            server,
            port,
            users,
            reverse,
        })
    }

    fn parse_vless_user(&mut self, user: &Value, user_path: &str) -> Option<VlessUser> {
        let Some(user) = user.as_object() else {
            self.error(user_path, "vless user must be an object");
            return None;
        };
        let user = Value::Object(user.clone());
        // The flat settings form carries extra keys; only validate the user
        // object when it came from vnext.
        if user_path.contains(".users[") {
            self.reject_unknown_fields(&user, user_path, &surface::VLESS_USER);
        }
        let id_text = self
            .optional_string_at(&user, "id", format!("{user_path}.id"))
            .unwrap_or("");
        let id = crate::xray_uuid::parse(id_text).unwrap_or_else(uuid::Uuid::nil);
        if id.is_nil() {
            self.error(format!("{user_path}.id"), "vless user id is not a valid UUID");
            return None;
        }
        let encryption_value = self
            .optional_string_at(&user, "encryption", format!("{user_path}.encryption"));
        let encryption = parse_vless_encryption(
            self,
            encryption_value,
            format!("{user_path}.encryption"),
        )?;
        let flow = self
            .optional_string_at(&user, "flow", format!("{user_path}.flow"))
            .filter(|flow| !flow.is_empty())
            .map(str::to_owned);
        if let Some(flow) = &flow {
            if !matches!(flow.as_str(), "xtls-rprx-vision" | "xtls-rprx-vision-udp443") {
                self.error(
                    format!("{user_path}.flow"),
                    format!("unknown vless flow `{flow}`"),
                );
                return None;
            }
        }
        let level = self
            .optional_u32_at(&user, "level", format!("{user_path}.level"))
            .unwrap_or(0);
        Some(VlessUser {
            id,
            encryption,
            flow,
            level,
            vision_seed: [0; 4],
            pre_connections: 0,
        })
    }

    fn parse_vmess_settings(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Option<VmessOutboundSettings> {
        let Some(settings) = settings.as_object() else {
            self.error(settings_path, "vmess settings must be an object");
            return None;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::VMESS);
        let (mut server, mut port) = self.server_address_port(&settings, settings_path)?;
        let mut id_text = self
            .optional_string_at(&settings, "id", format!("{settings_path}.id"))
            .unwrap_or("")
            .to_owned();
        let mut security = self
            .optional_string_at(&settings, "security", format!("{settings_path}.security"))
            .unwrap_or("auto")
            .to_owned();
        let mut level = self
            .optional_u32_at(&settings, "level", format!("{settings_path}.level"))
            .unwrap_or(0);
        if let Some(Value::Array(vnext)) = settings.get("vnext") {
            if let Some(first) = vnext.first() {
                let server_path = format!("{settings_path}.vnext[0]");
                let Some(first) = first.as_object() else {
                    self.error(server_path, "vmess vnext entries must be objects");
                    return None;
                };
                let first = Value::Object(first.clone());
                self.reject_unknown_fields(&first, &server_path, &surface::VMESS_SERVER);
                server = TargetAddr::from_str_or_ip(
                    self.optional_string_at(&first, "address", format!("{server_path}.address"))
                        .unwrap_or(""),
                );
                port = self
                    .nullable_u16_at(&first, "port", format!("{server_path}.port"))
                    .unwrap_or(0);
                if let Some(Value::Array(users)) = first.get("users") {
                    if let Some(user) = users.first() {
                        let user_path = format!("{server_path}.users[0]");
                        let Some(user) = user.as_object() else {
                            self.error(user_path, "vmess user must be an object");
                            return None;
                        };
                        let user = Value::Object(user.clone());
                        self.reject_unknown_fields(&user, &user_path, &surface::VMESS_USER);
                        id_text = self
                            .optional_string_at(&user, "id", format!("{user_path}.id"))
                            .unwrap_or("")
                            .to_owned();
                        security = self
                            .optional_string_at(&user, "security", format!("{user_path}.security"))
                            .unwrap_or("auto")
                            .to_owned();
                        level = self
                            .optional_u32_at(&user, "level", format!("{user_path}.level"))
                            .unwrap_or(0);
                        if let Some(alter_id) = self.optional_i32_at(&user, "alterId", format!("{user_path}.alterId")) {
                            if alter_id != 0 {
                                self.error(
                                    format!("{user_path}.alterId"),
                                    "vmess alterId must be 0 (AEAD only)",
                                );
                                return None;
                            }
                        }
                    }
                }
            }
        }
        if let Some(alter_id) = self.optional_i32_at(&settings, "alterId", format!("{settings_path}.alterId")) {
            if alter_id != 0 {
                self.error(
                    format!("{settings_path}.alterId"),
                    "vmess alterId must be 0 (AEAD only)",
                );
                return None;
            }
        }
        let id = crate::xray_uuid::parse(&id_text).unwrap_or_else(uuid::Uuid::nil);
        if id.is_nil() {
            self.error(format!("{settings_path}.id"), "vmess id is not a valid UUID");
            return None;
        }
        let mut user_id = [0_u8; 16];
        user_id.copy_from_slice(id.as_bytes());
        let options = parse_vmess_experiments(
            self.optional_string_at(&settings, "experiments", format!("{settings_path}.experiments")),
        );
        Some(VmessOutboundSettings {
            server,
            port,
            user_id: zeroize::Zeroizing::new(user_id),
            security,
            options,
            level,
        })
    }

    fn parse_trojan_settings(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Option<TrojanOutboundSettings> {
        let Some(settings) = settings.as_object() else {
            self.error(settings_path, "trojan settings must be an object");
            return None;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::TROJAN);
        let (mut server, mut port) = self.server_address_port(&settings, settings_path)?;
        let mut password = self
            .optional_string_at(&settings, "password", format!("{settings_path}.password"))
            .unwrap_or("")
            .to_owned();
        let mut level = self
            .optional_u32_at(&settings, "level", format!("{settings_path}.level"))
            .unwrap_or(0);
        if let Some(Value::Array(servers)) = settings.get("servers") {
            if let Some(first) = servers.first() {
                let server_path = format!("{settings_path}.servers[0]");
                let Some(first) = first.as_object() else {
                    self.error(server_path, "trojan servers entries must be objects");
                    return None;
                };
                let first = Value::Object(first.clone());
                self.reject_unknown_fields(&first, &server_path, &surface::TROJAN_SERVER);
                server = TargetAddr::from_str_or_ip(
                    self.optional_string_at(&first, "address", format!("{server_path}.address"))
                        .unwrap_or(""),
                );
                port = self
                    .nullable_u16_at(&first, "port", format!("{server_path}.port"))
                    .unwrap_or(0);
                password = self
                    .optional_string_at(&first, "password", format!("{server_path}.password"))
                    .unwrap_or("")
                    .to_owned();
                level = self
                    .optional_u32_at(&first, "level", format!("{server_path}.level"))
                    .unwrap_or(0);
                if let Some(flow) = self.optional_string_at(&first, "flow", format!("{server_path}.flow")) {
                    if !flow.is_empty() {
                        self.error(
                            format!("{server_path}.flow"),
                            "trojan flow is not supported",
                        );
                        return None;
                    }
                }
            }
        }
        if password.is_empty() || password.len() > xray_proxy::trojan::MAX_PASSWORD_LENGTH {
            self.error(
                format!("{settings_path}.password"),
                "trojan password must be 1..=4096 bytes",
            );
            return None;
        }
        Some(TrojanOutboundSettings {
            server,
            port,
            password: zeroize::Zeroizing::new(password),
            level,
        })
    }

    fn parse_shadowsocks_settings(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Option<Shadowsocks2022OutboundSettings> {
        let Some(settings) = settings.as_object() else {
            self.error(settings_path, "shadowsocks settings must be an object");
            return None;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::SHADOWSOCKS);
        let (mut server, mut port) = self.server_address_port(&settings, settings_path)?;
        let mut method = self
            .optional_string_at(&settings, "method", format!("{settings_path}.method"))
            .unwrap_or("")
            .to_owned();
        let mut password = self
            .optional_string_at(&settings, "password", format!("{settings_path}.password"))
            .unwrap_or("")
            .to_owned();
        let mut level = self
            .optional_u32_at(&settings, "level", format!("{settings_path}.level"))
            .unwrap_or(0);
        if let Some(Value::Array(servers)) = settings.get("servers") {
            if let Some(first) = servers.first() {
                let server_path = format!("{settings_path}.servers[0]");
                let Some(first) = first.as_object() else {
                    self.error(server_path, "shadowsocks servers entries must be objects");
                    return None;
                };
                let first = Value::Object(first.clone());
                self.reject_unknown_fields(&first, &server_path, &surface::SHADOWSOCKS_SERVER);
                server = TargetAddr::from_str_or_ip(
                    self.optional_string_at(&first, "address", format!("{server_path}.address"))
                        .unwrap_or(""),
                );
                port = self
                    .nullable_u16_at(&first, "port", format!("{server_path}.port"))
                    .unwrap_or(0);
                if let Some(value) = self.optional_string_at(&first, "method", format!("{server_path}.method")) {
                    method = value.to_owned();
                }
                if let Some(value) = self.optional_string_at(&first, "password", format!("{server_path}.password")) {
                    password = value.to_owned();
                }
                level = self
                    .optional_u32_at(&first, "level", format!("{server_path}.level"))
                    .unwrap_or(level);
            }
        }
        // method+password must also be top-level, not only per-server, or
        // the generated config gets an empty cipher.
        if method.is_empty() || password.is_empty() {
            self.error(
                settings_path,
                "shadowsocks method and password must be set at the top level",
            );
            return None;
        }
        if xray_proxy::shadowsocks::Method::new(&method, &password).is_err() {
            self.error(
                format!("{settings_path}.method"),
                format!("unsupported shadowsocks method `{method}`"),
            );
            return None;
        }
        Some(Shadowsocks2022OutboundSettings {
            server,
            port,
            method,
            password: zeroize::Zeroizing::new(password),
            level,
        })
    }

    fn parse_socks_outbound_settings(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Option<SocksOutboundSettings> {
        let Some(settings) = settings.as_object() else {
            self.error(settings_path, "socks settings must be an object");
            return None;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::SOCKS_OUTBOUND);
        let (mut server, mut port) = self.server_address_port(&settings, settings_path)?;
        let mut account = None;
        let mut level = self
            .optional_u32_at(&settings, "level", format!("{settings_path}.level"))
            .unwrap_or(0);
        if let Some(Value::Array(servers)) = settings.get("servers") {
            if let Some(first) = servers.first() {
                let server_path = format!("{settings_path}.servers[0]");
                let Some(first) = first.as_object() else {
                    self.error(server_path, "socks servers entries must be objects");
                    return None;
                };
                let first = Value::Object(first.clone());
                self.reject_unknown_fields(&first, &server_path, &surface::SOCKS_OUTBOUND_SERVER);
                server = TargetAddr::from_str_or_ip(
                    self.optional_string_at(&first, "address", format!("{server_path}.address"))
                        .unwrap_or(""),
                );
                port = self
                    .nullable_u16_at(&first, "port", format!("{server_path}.port"))
                    .unwrap_or(0);
                if let Some(Value::Array(users)) = first.get("users") {
                    if let Some(user) = users.first() {
                        let user_path = format!("{server_path}.users[0]");
                        let Some(user) = user.as_object() else {
                            self.error(user_path, "socks user must be an object");
                            return None;
                        };
                        let user = Value::Object(user.clone());
                        self.reject_unknown_fields(&user, &user_path, &surface::SOCKS_OUTBOUND_USER);
                        account = parse_socks_account(&user);
                        level = self
                            .optional_u32_at(&user, "level", format!("{user_path}.level"))
                            .unwrap_or(level);
                    }
                }
            }
        } else {
            account = parse_socks_account(&settings);
        }
        Some(SocksOutboundSettings {
            server,
            port,
            account,
            level,
        })
    }

    fn parse_http_outbound_settings(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Option<HttpOutboundSettings> {
        let Some(settings) = settings.as_object() else {
            self.error(settings_path, "http settings must be an object");
            return None;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::HTTP_OUTBOUND);
        let (mut server, mut port) = self.server_address_port(&settings, settings_path)?;
        let mut account = None;
        let mut level = self
            .optional_u32_at(&settings, "level", format!("{settings_path}.level"))
            .unwrap_or(0);
        let mut headers = Vec::new();
        if let Some(Value::Array(servers)) = settings.get("servers") {
            if let Some(first) = servers.first() {
                let server_path = format!("{settings_path}.servers[0]");
                let Some(first) = first.as_object() else {
                    self.error(server_path, "http servers entries must be objects");
                    return None;
                };
                let first = Value::Object(first.clone());
                self.reject_unknown_fields(&first, &server_path, &surface::HTTP_OUTBOUND_SERVER);
                server = TargetAddr::from_str_or_ip(
                    self.optional_string_at(&first, "address", format!("{server_path}.address"))
                        .unwrap_or(""),
                );
                port = self
                    .nullable_u16_at(&first, "port", format!("{server_path}.port"))
                    .unwrap_or(0);
                if let Some(Value::Array(users)) = first.get("users") {
                    if let Some(user) = users.first() {
                        let user_path = format!("{server_path}.users[0]");
                        let Some(user) = user.as_object() else {
                            self.error(user_path, "http user must be an object");
                            return None;
                        };
                        let user = Value::Object(user.clone());
                        self.reject_unknown_fields(&user, &user_path, &surface::HTTP_OUTBOUND_USER);
                        account = parse_http_account(&user);
                        level = self
                            .optional_u32_at(&user, "level", format!("{user_path}.level"))
                            .unwrap_or(level);
                    }
                }
            }
        } else {
            account = parse_http_account(&settings);
        }
        if let Some(Value::Object(headers_value)) = settings.get("headers") {
            for (name, template) in headers_value {
                match template.as_str() {
                    Some(text) => match xray_proxy::outbound::HttpHeaderTemplate::parse(text) {
                        Ok(parsed) => headers.push((name.clone(), parsed)),
                        Err(message) => {
                            self.error(
                                format!("{settings_path}.headers.{name}"),
                                format!("invalid http header template: {message}"),
                            );
                            return None;
                        }
                    },
                    None => {
                        self.error(
                            format!("{settings_path}.headers.{name}"),
                            "http header templates must be strings",
                        );
                        return None;
                    }
                }
            }
        }
        Some(HttpOutboundSettings {
            server,
            port,
            account,
            level,
            headers,
        })
    }

    fn parse_wireguard_settings(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Option<WireguardOutboundSettings> {
        let Some(settings) = settings.as_object() else {
            self.error(settings_path, "wireguard settings must be an object");
            return None;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::WIREGUARD);
        let secret_text = self
            .optional_string_at(&settings, "secretKey", format!("{settings_path}.secretKey"))
            .unwrap_or("");
        let secret_key = match xray_proxy::wireguard::KeyMaterial::parse(secret_text) {
            Ok(key) => key,
            Err(_) => {
                self.error(
                    format!("{settings_path}.secretKey"),
                    "wireguard secretKey must encode exactly 32 bytes in hex or base64",
                );
                return None;
            }
        };
        let mut addresses = Vec::new();
        if let Some(Value::Array(values)) = settings.get("address") {
            for value in values {
                if let Some(text) = value.as_str() {
                    match parse_ip_or_cidr_address(text) {
                        Some(ip) => addresses.push(ip),
                        None => {
                            self.error(
                                format!("{settings_path}.address"),
                                format!("wireguard address `{text}` is not an IP address"),
                            );
                            return None;
                        }
                    }
                }
            }
        }
        let mut peers = Vec::new();
        if let Some(Value::Array(values)) = settings.get("peers") {
            for (index, peer) in values.iter().enumerate() {
                let peer_path = format!("{settings_path}.peers[{index}]");
                if let Some(peer) = self.parse_wireguard_peer(peer, &peer_path) {
                    peers.push(peer);
                }
            }
        }
        if peers.is_empty() {
            self.error(settings_path, "wireguard settings carry no peers");
            return None;
        }
        let amnezia = match self.parse_wireguard_awg(&settings, settings_path) {
            Ok(amnezia) => amnezia,
            Err(()) => return None,
        };
        let mtu = self
            .optional_u32_at(&settings, "mtu", format!("{settings_path}.mtu"))
            .map(|mtu| mtu as u16)
            .unwrap_or_else(|| {
                // AmneziaWG 3.1 wants a 1280 MTU; only the default
                // moves — an explicit mtu is still clamped as usual.
                if amnezia.as_ref().map(|a| a.is_active()).unwrap_or(false) {
                    1280
                } else {
                    1420
                }
            });
        // WG MTU clamp 1280..=1420.
        let mtu = mtu.clamp(1280, 1420);
        let mut remote_dns = Vec::new();
        if let Some(Value::Array(values)) = settings.get("remoteDNS") {
            for value in values {
                if let Some(text) = value.as_str() {
                    match text.parse::<IpAddr>() {
                        Ok(ip) => remote_dns.push(ip),
                        Err(_) => {
                            self.error(
                                format!("{settings_path}.remoteDNS"),
                                format!("wireguard remoteDNS `{text}` is not an IP address"),
                            );
                            return None;
                        }
                    }
                }
            }
        }
        if !remote_dns.is_empty() {
            let covered = remote_dns.iter().any(|dns| {
                peers.iter().any(|peer| {
                    peer.allowed_ips
                        .iter()
                        .any(|allowed| allowed.contains(*dns))
                })
            });
            if !covered {
                self.warning(
                    format!("{settings_path}.remoteDNS"),
                    "wireguard remoteDNS servers are not routed through the tunnel (split tunnel sends DNS outside it)",
                );
            }
        }
        Some(WireguardOutboundSettings {
            secret_key,
            peers,
            addresses,
            mtu,
            remote_dns,
            amnezia,
        })
    }

    /// Parse `settings.awg` (AmneziaWG 3.1 framing, app-emitted keys
    /// `Jc`/`Jmin`/`Jmax`/`S1`–`S4`/`H1`–`H4`, values as JSON numbers
    /// or strings; headers also accept a `lo-hi` range string).
    /// `Ok(None)` when absent; `Err(())` on a hard error (diagnostic
    /// already recorded).
    fn parse_wireguard_awg(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Result<Option<WireguardAmneziaSettings>, ()> {
        let Some(awg) = settings.get("awg") else {
            return Ok(None);
        };
        if matches!(awg, Value::Null) {
            return Ok(None);
        }
        let awg_path = format!("{settings_path}.awg");
        let Some(awg) = awg.as_object() else {
            self.error(&awg_path, "wireguard awg must be an object");
            return Err(());
        };
        let awg = Value::Object(awg.clone());
        self.reject_unknown_fields(&awg, &awg_path, &surface::WIREGUARD_AWG);
        // 3.1 header protection needs a key and S1-S4 >= 12; the
        // engine has no such mode, so fail loudly instead of
        // connecting with framing the peer will reject.
        if let Some(value) = awg.get("HeaderProtectionKey") {
            let present = !matches!(value, Value::Null)
                && value.as_str().map(|s| !s.trim().is_empty()).unwrap_or(true);
            if present {
                self.error(
                    format!("{awg_path}.HeaderProtectionKey"),
                    "wireguard awg HeaderProtectionKey is not supported by this core",
                );
                return Err(());
            }
        }
        // Client-side-only knobs the engine does not honour: the peer
        // never requires them, so warn once and ignore.
        let ignored: Vec<&str> = [
            "I1",
            "I2",
            "I3",
            "I4",
            "I5",
            "ContentPaddingAddition",
            "RekeyAfterTime",
            "RekeyTimeout",
            "RejectAfterTime",
            "KeepaliveTimeout",
            "MaxHandshakeAttempts",
            "RandomTrailers",
            "DisableCookies",
        ]
        .into_iter()
        .filter(|key| {
            awg.get(key).is_some_and(|v| {
                !matches!(v, Value::Null)
                    && v.as_str().map(|s| !s.trim().is_empty()).unwrap_or(true)
            })
        })
        .collect();
        if !ignored.is_empty() {
            self.warning(
                &awg_path,
                format!(
                    "wireguard awg keys {} are ignored by this core (not honoured)",
                    ignored.join(", ")
                ),
            );
        }
        let parsed = WireguardAmneziaSettings {
            junk_packet_count: self.awg_u8_at(&awg, "Jc", format!("{awg_path}.Jc"))?,
            junk_packet_min_size: self.awg_u16_at(&awg, "Jmin", format!("{awg_path}.Jmin"))?,
            junk_packet_max_size: self.awg_u16_at(&awg, "Jmax", format!("{awg_path}.Jmax"))?,
            init_packet_junk_size: self.awg_u16_at(&awg, "S1", format!("{awg_path}.S1"))?,
            response_packet_junk_size: self.awg_u16_at(&awg, "S2", format!("{awg_path}.S2"))?,
            cookie_packet_junk_size: self.awg_u16_at(&awg, "S3", format!("{awg_path}.S3"))?,
            transport_packet_junk_size: self.awg_u16_at(&awg, "S4", format!("{awg_path}.S4"))?,
            init_packet_magic_header: self.awg_header_at(&awg, "H1", format!("{awg_path}.H1"))?,
            response_packet_magic_header: self.awg_header_at(
                &awg,
                "H2",
                format!("{awg_path}.H2"),
            )?,
            cookie_packet_magic_header: self.awg_header_at(&awg, "H3", format!("{awg_path}.H3"))?,
            transport_packet_magic_header: self.awg_header_at(
                &awg,
                "H4",
                format!("{awg_path}.H4"),
            )?,
        };
        if let Err(detail) = parsed.validate() {
            self.error(&awg_path, format!("wireguard awg {detail}"));
            return Err(());
        }
        Ok(Some(parsed))
    }

    /// Raw text of an `awg` number field: a JSON number or a numeric
    /// string. `Ok(None)` when missing/null.
    fn awg_number_text(
        &mut self,
        awg: &Value,
        key: &str,
        path: String,
    ) -> Result<Option<String>, ()> {
        match awg.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Number(n)) => Ok(Some(n.to_string())),
            Some(Value::String(s)) => Ok(Some(s.trim().to_string())),
            Some(_) => {
                self.error(path, format!("wireguard awg `{key}` must be a number"));
                Err(())
            }
        }
    }

    /// An `awg` count/size: a JSON number or a numeric string.
    /// Missing/null reads as 0.
    fn awg_u16_at(&mut self, awg: &Value, key: &str, path: String) -> Result<u16, ()> {
        let Some(raw) = self.awg_number_text(awg, key, path.clone())? else {
            return Ok(0);
        };
        raw.parse::<u64>()
            .ok()
            .and_then(|v| u16::try_from(v).ok())
            .map_or_else(
                || {
                    self.error(path, format!("wireguard awg `{key}` must fit in u16"));
                    Err(())
                },
                Ok,
            )
    }

    /// An `awg` count: a JSON number or a numeric string.
    /// Missing/null reads as 0.
    fn awg_u8_at(&mut self, awg: &Value, key: &str, path: String) -> Result<u8, ()> {
        let Some(raw) = self.awg_number_text(awg, key, path.clone())? else {
            return Ok(0);
        };
        raw.parse::<u64>()
            .ok()
            .and_then(|v| u8::try_from(v).ok())
            .map_or_else(
                || {
                    self.error(path, format!("wireguard awg `{key}` must fit in u8"));
                    Err(())
                },
                Ok,
            )
    }

    /// An `awg` magic header: a JSON number, a numeric string, or a
    /// `lo-hi` range string. Missing/null reads as unset (0, 0).
    fn awg_header_at(
        &mut self,
        awg: &Value,
        key: &str,
        path: String,
    ) -> Result<WireguardMagicHeader, ()> {
        let Some(raw) = self.awg_number_text(awg, key, path.clone())? else {
            return Ok(WireguardMagicHeader::default());
        };
        let bad = |this: &mut Self| {
            this.error(
                path.clone(),
                format!("wireguard awg `{key}` must be a number or a lo-hi range"),
            );
            Err(())
        };
        let parse = |text: &str| text.parse::<u64>().ok().and_then(|v| u32::try_from(v).ok());
        let (start, end) = match raw.split_once('-') {
            Some((lo, hi)) => match (parse(lo.trim()), parse(hi.trim())) {
                (Some(lo), Some(hi)) => (lo, hi),
                _ => return bad(self),
            },
            None => match parse(&raw) {
                Some(v) => (v, v),
                None => return bad(self),
            },
        };
        if start > end {
            self.error(
                path,
                format!("wireguard awg `{key}` range start must not exceed end"),
            );
            return Err(());
        }
        Ok(WireguardMagicHeader { start, end })
    }

    fn parse_wireguard_peer(
        &mut self,
        peer: &Value,
        peer_path: &str,
    ) -> Option<WireguardPeerSettings> {
        let Some(peer) = peer.as_object() else {
            self.error(peer_path, "wireguard peer must be an object");
            return None;
        };
        let peer = Value::Object(peer.clone());
        self.reject_unknown_fields(&peer, peer_path, &surface::WIREGUARD_PEER);
        let public_text = self
            .optional_string_at(&peer, "publicKey", format!("{peer_path}.publicKey"))
            .unwrap_or("");
        let public_key = match xray_proxy::wireguard::KeyMaterial::parse(public_text) {
            Ok(key) => key,
            Err(_) => {
                self.error(
                    format!("{peer_path}.publicKey"),
                    "wireguard publicKey must encode exactly 32 bytes in hex or base64",
                );
                return None;
            }
        };
        let preshared_key = match self.optional_string_at(
            &peer,
            "preSharedKey",
            format!("{peer_path}.preSharedKey"),
        ) {
            None => None,
            Some(text) => match xray_proxy::wireguard::KeyMaterial::parse(text) {
                Ok(key) => Some(key),
                Err(_) => {
                    self.error(
                        format!("{peer_path}.preSharedKey"),
                        "wireguard preSharedKey must encode exactly 32 bytes in hex or base64",
                    );
                    return None;
                }
            },
        };
        let (endpoint, port) = match self.optional_string_at(
            &peer,
            "endpoint",
            format!("{peer_path}.endpoint"),
        ) {
            Some(text) => match split_host_port(text) {
                Some((host, port)) => (TargetAddr::from_str_or_ip(host), port),
                None => {
                    self.error(
                        format!("{peer_path}.endpoint"),
                        "wireguard endpoint must be host:port",
                    );
                    return None;
                }
            },
            None => match self.server_address_port(&peer, peer_path) {
                Some((endpoint, port)) if !matches!(&endpoint, TargetAddr::Domain(domain) if domain.is_empty()) => {
                    (endpoint, port)
                }
                _ => {
                    self.error(
                        format!("{peer_path}.endpoint"),
                        "wireguard peer needs an endpoint",
                    );
                    return None;
                }
            },
        };
        let mut allowed_ips = Vec::new();
        if let Some(Value::Array(values)) = peer.get("allowedIPs") {
            for value in values {
                if let Some(text) = value.as_str() {
                    match text.parse::<xray_proxy::wireguard::AllowedIp>() {
                        Ok(allowed) => allowed_ips.push(allowed),
                        Err(_) => {
                            self.error(
                                format!("{peer_path}.allowedIPs"),
                                format!("wireguard allowedIPs `{text}` is not a CIDR"),
                            );
                            return None;
                        }
                    }
                }
            }
        }
        let keepalive = self
            .optional_u16_at(&peer, "keepAlive", format!("{peer_path}.keepAlive"))
            .unwrap_or(0);
        Some(WireguardPeerSettings {
            public_key,
            preshared_key,
            endpoint,
            port,
            allowed_ips,
            keepalive,
        })
    }

    fn parse_hysteria_settings(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Option<HysteriaOutboundSettings> {
        let Some(settings) = settings.as_object() else {
            self.error(settings_path, "hysteria settings must be an object");
            return None;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::HYSTERIA);
        if let Some(version) = self.optional_i32_at(&settings, "version", format!("{settings_path}.version")) {
            if version != 2 {
                self.error(
                    format!("{settings_path}.version"),
                    "hysteria version must be 2",
                );
                return None;
            }
        }
        let (server, port) = self.server_address_port(&settings, settings_path)?;
        Some(HysteriaOutboundSettings { server, port })
    }

    fn parse_blackhole_settings(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> BlackholeOutboundSettings {
        let mut out = BlackholeOutboundSettings::default();
        let Some(settings) = settings.as_object() else {
            if !settings.is_null() {
                self.error(settings_path, "blackhole settings must be an object");
            }
            return out;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::BLACKHOLE_SETTINGS);
        if let Some(response) = settings.get("response") {
            let response_path = format!("{settings_path}.response");
            let Some(response) = response.as_object() else {
                self.error(response_path, "blackhole response must be an object");
                return out;
            };
            let response = Value::Object(response.clone());
            self.reject_unknown_fields(&response, &response_path, &surface::BLACKHOLE_RESPONSE);
            let kind = self
                .optional_string_at(&response, "type", format!("{response_path}.type"))
                .unwrap_or("")
                .to_ascii_lowercase();
            out.response = match kind.as_str() {
                "none" | "" => BlackholeResponse::None,
                "http" => BlackholeResponse::Http,
                "custom" => match response.get("customResponseData").and_then(Value::as_str) {
                    Some(data) => match decode_base64_flexible(data) {
                        Some(bytes) if bytes.len() <= 65_535 => {
                            BlackholeResponse::Custom(bytes)
                        }
                        _ => {
                            self.error(
                                format!("{response_path}.customResponseData"),
                                "blackhole customResponseData must be base64 of at most 65535 bytes",
                            );
                            return out;
                        }
                    },
                    None => BlackholeResponse::Custom(Vec::new()),
                },
                other => {
                    self.error(
                        format!("{response_path}.type"),
                        format!("unknown blackhole response type `{other}`"),
                    );
                    return out;
                }
            };
        }
        out
    }

    fn parse_loopback_settings(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Option<LoopbackOutboundSettings> {
        let mut inbound_tag = String::new();
        if let Some(settings) = settings.as_object() {
            let settings = Value::Object(settings.clone());
            self.reject_unknown_fields(&settings, settings_path, &surface::LOOPBACK_SETTINGS);
            inbound_tag = self
                .nullable_string_at(&settings, "inboundTag", format!("{settings_path}.inboundTag"))
                .unwrap_or("")
                .to_owned();
            if let Some(sniffing) = settings.get("sniffing") {
                let sniffing_path = format!("{settings_path}.sniffing");
                if let Some(sniffing) = sniffing.as_object() {
                    let sniffing = Value::Object(sniffing.clone());
                    if let Some(enabled) =
                        self.optional_bool_at(&sniffing, "enabled", format!("{sniffing_path}.enabled"))
                    {
                        if enabled {
                            self.error(
                                sniffing_path,
                                "loopback sniffing is refused for now",
                            );
                            return None;
                        }
                    }
                    self.parse_sniffing(&sniffing, &sniffing_path);
                }
            }
        } else if !settings.is_null() {
            self.error(settings_path, "loopback settings must be an object");
            return None;
        }
        Some(LoopbackOutboundSettings { inbound_tag })
    }

    fn parse_dns_outbound_settings(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Option<DnsOutboundSettings> {
        let settings = match settings {
            Value::Null => return Some(DnsOutboundSettings::default()),
            settings if settings.is_object() => settings,
            _ => {
                self.error(
                    settings_path,
                    "dns outbound settings must be an object or null",
                );
                return None;
            }
        };

        self.reject_unknown_fields(settings, settings_path, &surface::DNS_OUTBOUND);

        // Xray unmarshals both spellings before Build applies the legacy
        // aliases. Keep type errors from either field visible, but defer
        // semantic validation until the effective value is known.
        let canonical_network = self.dns_rewrite_text_at(
            settings,
            "rewriteNetwork",
            format!("{settings_path}.rewriteNetwork"),
        )?;
        let legacy_network =
            self.dns_rewrite_text_at(settings, "network", format!("{settings_path}.network"))?;
        let rewrite_network = match legacy_network.filter(|network| !network.is_empty()) {
            Some(network) => {
                self.parse_dns_rewrite_network(network, format!("{settings_path}.network"))
            }
            None => canonical_network.and_then(|network| {
                self.parse_dns_rewrite_network(network, format!("{settings_path}.rewriteNetwork"))
            }),
        };

        let canonical_address = self.dns_rewrite_text_at(
            settings,
            "rewriteAddress",
            format!("{settings_path}.rewriteAddress"),
        )?;
        let legacy_address =
            self.dns_rewrite_text_at(settings, "address", format!("{settings_path}.address"))?;
        let rewrite_address = match legacy_address {
            Some(address) => {
                self.parse_dns_rewrite_address(address, format!("{settings_path}.address"))
            }
            None => canonical_address.and_then(|address| {
                self.parse_dns_rewrite_address(address, format!("{settings_path}.rewriteAddress"))
            }),
        };

        let mut rewrite_port = self.nullable_u16_at(
            settings,
            "rewritePort",
            format!("{settings_path}.rewritePort"),
        )?;
        let alias_port = self.nullable_u16_at(settings, "port", format!("{settings_path}.port"))?;
        if alias_port != 0 {
            rewrite_port = alias_port;
        }

        let user_level =
            self.nullable_u32_at(settings, "userLevel", format!("{settings_path}.userLevel"))?;

        let rules_present = settings.get("rules").is_some_and(|value| !value.is_null());
        let legacy_present = ["nonIPQuery", "blockTypes"]
            .iter()
            .any(|field| settings.get(*field).is_some_and(|value| !value.is_null()));
        if rules_present && legacy_present {
            self.error(
                format!("{settings_path}.rules"),
                "legacy nonIPQuery and blockTypes cannot be mixed with rules",
            );
            return None;
        }

        let rules = if legacy_present {
            let rules = self.parse_legacy_dns_outbound_rules(settings, settings_path)?;
            self.warning(
                settings_path,
                "dns outbound nonIPQuery and blockTypes are deprecated; use rules",
            );
            rules
        } else {
            self.parse_dns_outbound_rules(settings.get("rules"), settings_path)?
        };

        Some(DnsOutboundSettings {
            rewrite_network,
            rewrite_address,
            rewrite_port,
            user_level,
            rules,
        })
    }

    fn parse_dns_outbound_rule(
        &mut self,
        rule: &Value,
        rule_path: &str,
    ) -> Option<DnsOutboundRule> {
        if !rule.is_object() {
            self.error(rule_path, "dns outbound rule must be an object");
            return None;
        }
        self.reject_unknown_fields(rule, rule_path, &surface::DNS_RULE);

        let action_path = format!("{rule_path}.action");
        let (action, legacy_reject) = match rule.get("action") {
            Some(Value::String(action)) if action.eq_ignore_ascii_case("direct") => {
                (DnsOutboundRuleAction::Direct, false)
            }
            Some(Value::String(action)) if action.eq_ignore_ascii_case("drop") => {
                (DnsOutboundRuleAction::Drop, false)
            }
            Some(Value::String(action)) if action.eq_ignore_ascii_case("return") => {
                (DnsOutboundRuleAction::Return, false)
            }
            Some(Value::String(action)) if action.eq_ignore_ascii_case("reject") => {
                self.warning(
                    &action_path,
                    "dns outbound action Reject is deprecated; use Return with rCode 5",
                );
                (DnsOutboundRuleAction::Return, true)
            }
            Some(Value::String(action)) if action.eq_ignore_ascii_case("hijack") => {
                (DnsOutboundRuleAction::Hijack, false)
            }
            Some(Value::String(action)) => {
                self.error(
                    action_path,
                    format!("unknown dns outbound action `{action}`"),
                );
                return None;
            }
            Some(_) => {
                self.error(action_path, "dns outbound rule action must be a string");
                return None;
            }
            None => {
                self.error(action_path, "missing dns outbound rule action");
                return None;
            }
        };

        let canonical_qtype = rule.get("qType").filter(|value| !value.is_null());
        let legacy_qtype = rule.get("qtype").filter(|value| !value.is_null());
        if canonical_qtype.is_some() && legacy_qtype.is_some() {
            self.error(
                format!("{rule_path}.qtype"),
                "dns outbound qType cannot be combined with deprecated qtype",
            );
            return None;
        }
        let (raw_qtype, qtype_path) = if let Some(raw) = legacy_qtype {
            let path = format!("{rule_path}.qtype");
            self.warning(&path, "dns outbound qtype is deprecated; use qType");
            (Some(raw), path)
        } else {
            (canonical_qtype, format!("{rule_path}.qType"))
        };
        let qtype_ranges = self.parse_dns_qtype_ranges(raw_qtype, &qtype_path)?;
        let domain_matchers =
            self.parse_dns_outbound_domain_matchers(rule.get("domain"), rule_path)?;
        let explicit_r_code = rule.get("rCode").is_some();
        let parsed_r_code = self.nullable_u16_at(rule, "rCode", format!("{rule_path}.rCode"))?;
        let r_code = if legacy_reject && !explicit_r_code {
            5
        } else {
            parsed_r_code
        };
        Some(DnsOutboundRule {
            action,
            r_code,
            qtype_ranges,
            domain_matchers,
        })
    }

    fn parse_masque_settings(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Option<MasqueOutboundSettings> {
        let Some(settings) = settings.as_object() else {
            self.error(settings_path, "masque settings must be an object");
            return None;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::MASQUE);
        let (server, port) = self.server_address_port(&settings, settings_path)?;
        let mut remote_dns = Vec::new();
        if let Some(Value::Array(values)) = settings.get("remoteDNS") {
            for value in values {
                if let Some(text) = value.as_str() {
                    match text.parse::<IpAddr>() {
                        Ok(ip) => remote_dns.push(ip),
                        Err(_) => {
                            self.error(
                                format!("{settings_path}.remoteDNS"),
                                format!("masque remoteDNS `{text}` is not an IP address"),
                            );
                            return None;
                        }
                    }
                }
            }
        }
        Some(MasqueOutboundSettings {
            server,
            port,
            remote_dns,
        })
    }
}

fn parse_socks_account(settings: &Value) -> Option<xray_proxy::inbound::SocksAccount> {
    let user = settings.get("user").and_then(Value::as_str).unwrap_or("");
    let pass = settings.get("pass").and_then(Value::as_str).unwrap_or("");
    if user.is_empty() && pass.is_empty() {
        return None;
    }
    xray_proxy::inbound::SocksAccount::new(user.as_bytes(), pass.as_bytes())
}

fn parse_http_account(settings: &Value) -> Option<xray_proxy::outbound::HttpAccount> {
    let user = settings.get("user").and_then(Value::as_str).unwrap_or("");
    let pass = settings.get("pass").and_then(Value::as_str).unwrap_or("");
    if user.is_empty() && pass.is_empty() {
        return None;
    }
    xray_proxy::outbound::HttpAccount::new(user, pass)
}

/// Parses a VLESS `encryption` value: `none`, or the mlkem768x25519plus
/// scheme `mlkem768x25519plus.<mode>.<rtt>[.<padding>...].<key>...`
/// (see `xray_vless_encryption::Encryption::from_str`).
/// An unparseable non-`"none"` value records an error diagnostic and
/// returns `None`, so the config is rejected instead of silently
/// downgrading to plaintext `none`. The rejected value is never echoed
/// into the diagnostic: it may carry key material.
fn parse_vless_encryption(
    parser: &mut Parser<'_>,
    value: Option<&str>,
    path: String,
) -> Option<crate::VlessEncryption> {
    match value {
        None | Some("") | Some("none") => Some(crate::VlessEncryption::default()),
        Some(text) => match text.parse::<crate::VlessEncryption>() {
            Ok(encryption) => Some(encryption),
            Err(_) => {
                parser.error(
                    path,
                    "unsupported vless encryption (expected `none` or `mlkem768x25519plus.<mode>.<rtt>...`)",
                );
                None
            }
        },
    }
}

/// Parses VMess `experiments` (authenticated-length / no-termination flags).
fn parse_vmess_experiments(value: Option<&str>) -> xray_proxy::vmess::Options {
    let mut options = xray_proxy::vmess::Options::default();
    if let Some(text) = value {
        for part in text.split(',') {
            match part.trim() {
                "authenticated-length" => options.authenticated_length = true,
                "no-termination-signal" => options.no_termination_signal = true,
                _ => {}
            }
        }
    }
    options
}

/// An `address` value that may itself be `ip/prefix`: returns the IP.
fn parse_ip_or_cidr_address(text: &str) -> Option<IpAddr> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some(ip);
    }
    let (address, _) = text.split_once('/')?;
    address.parse::<IpAddr>().ok()
}

/// Parses a DNS qType selector: a number, or a comma-separated string of
/// types and `from-to` ranges. A reversed range adds no type.
impl Parser<'_> {
    fn parse_stream_settings(&mut self, outbound: &Value, outbound_path: &str) -> StreamSettings {
        let mut stream = StreamSettings::default();
        let Some(stream_value) = outbound.get("streamSettings") else {
            return stream;
        };
        let path = format!("{outbound_path}.streamSettings");
        let Some(stream_value) = stream_value.as_object() else {
            self.error(path, "streamSettings must be an object");
            return stream;
        };
        let stream_value = Value::Object(stream_value.clone());
        self.reject_unknown_fields(&stream_value, &path, &surface::STREAM);
        let network = match self
            .optional_string_at(&stream_value, "network", format!("{path}.network"))
            .unwrap_or("tcp")
        {
            "tcp" | "raw" => StreamNetwork::Raw,
            "ws" | "websocket" => StreamNetwork::WebSocket,
            "httpupgrade" => StreamNetwork::HttpUpgrade,
            "grpc" => StreamNetwork::Grpc,
            "xhttp" | "splithttp" => StreamNetwork::Xhttp,
            "kcp" | "mkcp" => StreamNetwork::Kcp,
            "hysteria" => StreamNetwork::Hysteria,
            "masque" => StreamNetwork::Masque,
            "xdrive" => StreamNetwork::Xdrive,
            other => {
                self.error(
                    format!("{path}.network"),
                    format!("unsupported stream network `{other}`"),
                );
                return stream;
            }
        };
        stream.network = match network {
            StreamNetwork::Raw | StreamNetwork::WebSocket | StreamNetwork::HttpUpgrade
            | StreamNetwork::Grpc | StreamNetwork::Xhttp | StreamNetwork::Kcp => Network::Tcp,
            StreamNetwork::Hysteria | StreamNetwork::Masque | StreamNetwork::Xdrive => Network::Udp,
        };
        // Security: tls / reality / none.
        let security = self
            .optional_string_at(&stream_value, "security", format!("{path}.security"))
            .unwrap_or("none")
            .to_owned();
        match security.as_str() {
            "none" | "" => stream.security = StreamSecurity::None,
            "tls" => {
                let tls_path = format!("{path}.tlsSettings");
                match stream_value.get("tlsSettings") {
                    Some(tls) => match self.parse_tls_settings(tls, &tls_path) {
                        Some(tls) => stream.security = StreamSecurity::Tls(tls),
                        None => return stream,
                    },
                    None => stream.security = StreamSecurity::Tls(TlsSettings::default()),
                }
            }
            "reality" => {
                let reality_path = format!("{path}.realitySettings");
                match stream_value.get("realitySettings") {
                    Some(reality) => match self.parse_reality_settings(reality, &reality_path) {
                        Some(reality) => stream.security = StreamSecurity::Reality(reality),
                        None => return stream,
                    },
                    None => {
                        self.error(reality_path, "realitySettings is required for reality security");
                        return stream;
                    }
                }
            }
            other => {
                self.error(
                    format!("{path}.security"),
                    format!("unsupported stream security `{other}`"),
                );
                return stream;
            }
        }
        // gRPC has no xtls-rprx-vision: a Vision flow on gRPC is refused by
        // the VLESS parser already; here the transport itself is plain.
        match network {
            StreamNetwork::Raw => {
                stream.transport = StreamTransport::Raw;
                self.validate_raw_header(&stream_value, &path);
            }
            StreamNetwork::WebSocket => {
                let ws_path = format!("{path}.wsSettings");
                match stream_value.get("wsSettings") {
                    Some(ws) => match self.parse_ws_settings(ws, &ws_path) {
                        Some(ws) => stream.transport = StreamTransport::WebSocket(ws),
                        None => return stream,
                    },
                    None => {
                        stream.transport =
                            StreamTransport::WebSocket(WebSocketSettings::default());
                    }
                }
            }
            StreamNetwork::HttpUpgrade => {
                let http_path = format!("{path}.httpupgradeSettings");
                match stream_value.get("httpupgradeSettings") {
                    Some(settings) => match self.parse_httpupgrade_settings(settings, &http_path) {
                        Some(settings) => {
                            stream.transport = StreamTransport::HttpUpgrade(settings);
                        }
                        None => return stream,
                    },
                    None => {
                        stream.transport =
                            StreamTransport::HttpUpgrade(HttpUpgradeSettings::default());
                    }
                }
            }
            StreamNetwork::Grpc => {
                let grpc_path = format!("{path}.grpcSettings");
                match stream_value.get("grpcSettings") {
                    Some(grpc) => match self.parse_grpc_settings(grpc, &grpc_path) {
                        Some(grpc) => stream.transport = StreamTransport::Grpc(grpc),
                        None => return stream,
                    },
                    None => stream.transport = StreamTransport::Grpc(GrpcSettings::default()),
                }
            }
            StreamNetwork::Xhttp => {
                let xhttp_path = format!("{path}.xhttpSettings");
                let xhttp_value = stream_value
                    .get("xhttpSettings")
                    .or_else(|| stream_value.get("splithttpSettings"));
                match xhttp_value {
                    Some(xhttp) => match self.parse_xhttp_settings(xhttp, &xhttp_path) {
                        Some(xhttp) => stream.transport = StreamTransport::Xhttp(Box::new(xhttp)),
                        None => return stream,
                    },
                    None => {
                        stream.transport =
                            StreamTransport::Xhttp(Box::new(XhttpSettings::default()));
                    }
                }
            }
            StreamNetwork::Kcp => {
                let kcp_path = format!("{path}.kcpSettings");
                match stream_value.get("kcpSettings") {
                    Some(kcp) => match self.parse_kcp_settings(kcp, &kcp_path) {
                        Some(kcp) => stream.transport = StreamTransport::Kcp(kcp),
                        None => return stream,
                    },
                    None => stream.transport = StreamTransport::Kcp(KcpSettings::default()),
                }
            }
            StreamNetwork::Hysteria => {
                let hysteria_path = format!("{path}.hysteriaSettings");
                match stream_value.get("hysteriaSettings") {
                    Some(settings) => match self.parse_hysteria_transport(settings, &hysteria_path) {
                        Some(settings) => {
                            stream.transport = StreamTransport::Hysteria(settings);
                        }
                        None => return stream,
                    },
                    None => {
                        stream.transport =
                            StreamTransport::Hysteria(HysteriaSettings::default());
                    }
                }
            }
            StreamNetwork::Masque => {
                let masque_path = format!("{path}.masqueSettings");
                match stream_value.get("masqueSettings") {
                    Some(masque) => match self.parse_masque_transport(masque, &masque_path) {
                        Some(masque) => {
                            stream.transport = StreamTransport::Masque(Box::new(masque));
                        }
                        None => return stream,
                    },
                    None => {
                        stream.transport =
                            StreamTransport::Masque(Box::new(MasqueSettings::default()));
                    }
                }
            }
            StreamNetwork::Xdrive => {
                let xdrive_path = format!("{path}.xdriveSettings");
                match stream_value.get("xdriveSettings") {
                    Some(xdrive) => match self.parse_xdrive_transport(xdrive, &xdrive_path) {
                        Some(mut xdrive) => {
                            xdrive.fronting = xdrive_fronting(&stream_value);
                            stream.transport = StreamTransport::Xdrive(Box::new(xdrive));
                        }
                        None => return stream,
                    },
                    None => {
                        stream.transport = StreamTransport::Xdrive(Box::new(XdriveSettings {
                            fronting: xdrive_fronting(&stream_value),
                            ..XdriveSettings::default()
                        }));
                    }
                }
            }
        }
        if let Some(sockopt) = stream_value.get("sockopt") {
            let sockopt_path = format!("{path}.sockopt");
            if let Some(sockopt) = self.parse_sockopt(sockopt, &sockopt_path) {
                stream.socket_options = Some(sockopt);
            }
        }
        // MASQUE runs over HTTP/3 unless its ALPN asks for HTTP/2 alone.
        let tls_alpn = match &stream.security {
            StreamSecurity::Tls(tls) => Some(tls.alpn.clone()),
            _ => None,
        };
        let masque_h3 = network == StreamNetwork::Masque
            && tls_alpn
                .as_ref()
                .is_some_and(|alpn| !masque_uses_http2(alpn));
        // XDRIVE reaches an HTTP storage over HTTP/3 only when that is the
        // one protocol its ALPN names.
        let xdrive_h3 = network == StreamNetwork::Xdrive
            && tls_alpn
                .as_ref()
                .is_some_and(|alpn| alpn.len() == 1 && alpn[0] == "h3");
        let is_quic = network == StreamNetwork::Hysteria
            || masque_h3
            || xdrive_h3
            || (network == StreamNetwork::Xhttp
                && tls_alpn
                    .as_ref()
                    .is_some_and(|alpn| alpn.len() == 1 && alpn[0] == "h3"));
        // Freedom's flows and WireGuard's socket carry plain datagrams.
        let direct_udp = matches!(
            outbound
                .get("protocol")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("freedom" | "direct" | "wireguard")
        );
        if let Some(finalmask) = stream_value.get("finalmask") {
            self.parse_finalmask(
                finalmask,
                &format!("{path}.finalmask"),
                &mut stream,
                network,
                is_quic,
                direct_udp,
            );
        }
        // Xray-core v26.10.31's REALITY server asserts that its connection
        // can half-close, which xmc's server connection cannot: every
        // connection through both panics the server, so no server takes them.
        if stream.tcp_xmc.is_some() && matches!(stream.security, StreamSecurity::Reality(_)) {
            self.error(
                format!("{path}.security"),
                "REALITY cannot run over an xmc mask: Xray-core's REALITY server panics on every connection through one",
            );
        }
        stream
    }

    fn validate_raw_header(&mut self, stream_value: &Value, path: &str) {
        for key in ["tcpSettings", "rawSettings"] {
            if let Some(settings) = stream_value.get(key) {
                let settings_path = format!("{path}.{key}");
                let Some(settings) = settings.as_object() else {
                    self.error(settings_path, "raw settings must be an object");
                    continue;
                };
                let settings = Value::Object(settings.clone());
                self.reject_unknown_fields(&settings, &settings_path, &surface::RAW);
                if let Some(header) = settings.get("header") {
                    let header_path = format!("{settings_path}.header");
                    let Some(header) = header.as_object() else {
                        self.error(header_path, "raw header must be an object");
                        continue;
                    };
                    let header = Value::Object(header.clone());
                    self.reject_unknown_fields(&header, &header_path, &surface::RAW_HEADER);
                    if let Some(kind) = self.optional_string_at(&header, "type", format!("{header_path}.type")) {
                        if !matches!(kind, "none" | "http") {
                            self.error(
                                format!("{header_path}.type"),
                                format!("unknown raw header type `{kind}`"),
                            );
                        }
                    }
                }
            }
        }
    }

    fn parse_tls_settings(&mut self, tls: &Value, tls_path: &str) -> Option<TlsSettings> {
        let Some(tls) = tls.as_object() else {
            self.error(tls_path, "tlsSettings must be an object");
            return None;
        };
        let tls = Value::Object(tls.clone());
        self.reject_unknown_fields(&tls, tls_path, &surface::TLS);
        let server_name = self
            .optional_string_at(&tls, "serverName", format!("{tls_path}.serverName"))
            .filter(|name| !name.is_empty())
            .map(str::to_owned);
        let fingerprint = self
            .optional_string_at(&tls, "fingerprint", format!("{tls_path}.fingerprint"))
            .filter(|fp| !fp.is_empty())
            .map(str::to_owned);
        let allow_insecure = self
            .optional_bool_at(&tls, "allowInsecure", format!("{tls_path}.allowInsecure"))
            .unwrap_or(false);
        let alpn = self
            .string_array_at(&tls, "alpn", format!("{tls_path}.alpn"))
            .unwrap_or_default();
        let cipher_suites = parse_cipher_suites(
            tls.get("cipherSuites"),
            tls_path,
            &mut self.diagnostics,
        );
        let curve_preferences = parse_comma_or_array_string(tls.get("curvePreferences"));
        let pinned_peer_cert_sha256 = parse_pinned_certs(
            tls.get("pinnedPeerCertSha256"),
            tls_path,
            &mut self.diagnostics,
        );
        let verify_peer_cert_by_name = parse_comma_or_array_string(
            tls.get("verifyPeerCertByName"),
        );
        let ech_config_list = self.parse_ech_config_list(&tls, tls_path);
        let ech_dialer_proxy = self
            .optional_string_at(&tls, "echSockopt", format!("{tls_path}.echSockopt"))
            .map(str::to_owned);
        let enable_session_resumption = self
            .optional_bool_at(&tls, "enableSessionResumption", format!("{tls_path}.enableSessionResumption"));
        Some(TlsSettings {
            server_name,
            fingerprint,
            pinned_peer_cert_sha256,
            verify_peer_cert_by_name,
            allow_insecure,
            alpn,
            cipher_suites,
            curve_preferences,
            ech_config_list,
            ech_dialer_proxy,
            enable_session_resumption,
        })
    }

    fn parse_ech_config_list(&mut self, tls: &Value, tls_path: &str) -> Option<String> {
        let Some(list) = tls.get("echConfigList").and_then(Value::as_str) else {
            return None;
        };
        if list.is_empty() {
            return None;
        }
        let bytes = match decode_base64_flexible(list) {
            Some(bytes) => bytes,
            None => {
                self.error(
                    format!("{tls_path}.echConfigList"),
                    "echConfigList must be base64",
                );
                return None;
            }
        };
        if !valid_ech_config_list_bytes(&bytes) {
            self.error(
                format!("{tls_path}.echConfigList"),
                "echConfigList is not a valid ECHConfigList",
            );
            return None;
        }
        Some(list.to_owned())
    }

    fn parse_reality_settings(&mut self, reality: &Value, reality_path: &str) -> Option<RealitySettings> {
        let Some(reality) = reality.as_object() else {
            self.error(reality_path, "realitySettings must be an object");
            return None;
        };
        let reality = Value::Object(reality.clone());
        // REALITY has no dedicated surface table: its fields are the Go
        // RealityConfig fields, checked inline.
        for key in reality.as_object().into_iter().flat_map(|object| object.keys()) {
            if ![
                "serverName", "fingerprint", "publicKey", "shortId", "spiderX", "mldsa65Verify",
            ]
            .contains(&key.as_str())
            {
                self.error(
                    format!("{reality_path}.{key}"),
                    format!("unknown field `{reality_path}.{key}`"),
                );
            }
        }
        let server_name = self
            .optional_string_at(&reality, "serverName", format!("{reality_path}.serverName"))
            .unwrap_or("")
            .to_owned();
        let fingerprint = self
            .optional_string_at(&reality, "fingerprint", format!("{reality_path}.fingerprint"))
            .unwrap_or("")
            .to_owned();
        if !fingerprint.is_empty() {
            if !xray_utls::is_reality_fingerprint_supported(&fingerprint) {
                // Unknown to uTLS, or a TLS-1.2-era profile with no
                // X25519 key share: the transport rejects it at dial
                // time (`validate_reality_fingerprint`), so the config
                // is rejected here instead of failing at first dial.
                // Fingerprints that are REALITY-capable but refused by
                // v26.10.21 servers still work against older servers,
                // so those stay a warning below.
                self.error(
                    format!("{reality_path}.fingerprint"),
                    format!(
                        "REALITY fingerprint `{fingerprint}` cannot be used for REALITY (unknown name, or no X25519 key share)"
                    ),
                );
                return None;
            }
            if !xray_utls::is_reality_fingerprint_hybrid(&fingerprint) {
                self.warning(
                    format!("{reality_path}.fingerprint"),
                    format!("REALITY fingerprint `{fingerprint}` is refused by v26.10.21 servers; it only works against older servers"),
                );
            }
        }
        let public_key_text = self
            .optional_string_at(&reality, "publicKey", format!("{reality_path}.publicKey"))
            .unwrap_or("");
        let public_key = match decode_base64_flexible(public_key_text) {
            Some(bytes) if bytes.len() == 32 => {
                let mut key = [0_u8; 32];
                key.copy_from_slice(&bytes);
                key
            }
            _ => {
                self.error(
                    format!("{reality_path}.publicKey"),
                    "reality publicKey must be base64 of exactly 32 bytes",
                );
                return None;
            }
        };
        let short_id = match self.optional_string_at(&reality, "shortId", format!("{reality_path}.shortId")) {
            None | Some("") => RealityShortId::default(),
            Some(text) => match decode_hex(text) {
                Some(bytes) => match RealityShortId::new(&bytes) {
                    Ok(id) => id,
                    Err(_) => {
                        self.error(
                            format!("{reality_path}.shortId"),
                            "reality shortId cannot exceed 8 bytes",
                        );
                        return None;
                    }
                },
                None => {
                    self.error(
                        format!("{reality_path}.shortId"),
                        "reality shortId must be hex",
                    );
                    return None;
                }
            },
        };
        let spider_x = self
            .optional_string_at(&reality, "spiderX", format!("{reality_path}.spiderX"))
            .unwrap_or("")
            .to_owned();
        let mldsa65_verify = match reality.get("mldsa65Verify").and_then(Value::as_str) {
            None | Some("") => None,
            Some(text) => match decode_base64_flexible(text) {
                Some(bytes) => Some(bytes),
                None => {
                    self.error(
                        format!("{reality_path}.mldsa65Verify"),
                        "reality mldsa65Verify must be base64",
                    );
                    return None;
                }
            },
        };
        Some(RealitySettings {
            server_name,
            fingerprint,
            public_key,
            short_id,
            spider_x,
            mldsa65_verify,
        })
    }

    fn parse_ws_settings(&mut self, ws: &Value, ws_path: &str) -> Option<WebSocketSettings> {
        let Some(ws) = ws.as_object() else {
            self.error(ws_path, "wsSettings must be an object");
            return None;
        };
        let ws = Value::Object(ws.clone());
        self.reject_unknown_fields(&ws, ws_path, &surface::WEBSOCKET);
        let (path, early_data_bytes) = split_early_data_from_path(
            self.optional_string_at(&ws, "path", format!("{ws_path}.path"))
                .unwrap_or(""),
        );
        let mut host = self
            .optional_string_at(&ws, "host", format!("{ws_path}.host"))
            .filter(|host| !host.is_empty())
            .map(str::to_owned);
        let mut headers = parse_string_headers(ws.get("headers"));

        // Xray folds a `Host` key of any casing out of `headers` and into
        // `host`, keeping the explicit `host` when both are set, and warns.
        if let Some(position) = headers
            .iter()
            .position(|(name, _)| name.eq_ignore_ascii_case("host"))
        {
            let (_, value) = headers.remove(position);
            headers.retain(|(name, _)| !name.eq_ignore_ascii_case("host"));
            if host.is_none() {
                host = Some(value);
            }
            self.warning(
                format!("{ws_path}.headers"),
                "`host` in `headers` is deprecated; use the independent `host` field",
            );
        }

        let heartbeat_period_secs = self
            .optional_u32_at(&ws, "heartbeatPeriod", format!("{ws_path}.heartbeatPeriod"))
            .unwrap_or(0);
        Some(WebSocketSettings {
            path,
            host,
            // Go's `header.Add` MIME-canonicalizes the key on the way in, so a
            // config that writes `accept` puts `Accept` on the wire.
            headers: headers
                .into_iter()
                .map(|(name, value)| (canonical_header_name(&name), value))
                .collect(),
            early_data_bytes,
            heartbeat_period_secs,
        })
    }

    fn parse_httpupgrade_settings(
        &mut self,
        settings: &Value,
        path: &str,
    ) -> Option<HttpUpgradeSettings> {
        let Some(settings) = settings.as_object() else {
            self.error(path, "httpupgradeSettings must be an object");
            return None;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, path, &surface::HTTPUPGRADE);
        let (raw_path, early_data_bytes) = split_early_data_from_path(
            self.optional_string_at(&settings, "path", format!("{path}.path"))
                .unwrap_or(""),
        );
        if early_data_bytes > 0 {
            self.warning(
                format!("{path}.path"),
                "httpupgrade `ed` is parsed for compatibility, but the client waits for the 101 response to avoid losing coalesced payload bytes in Xray's inbound handler",
            );
        }
        let host = self
            .optional_string_at(&settings, "host", format!("{path}.host"))
            .filter(|host| !host.is_empty())
            .map(str::to_owned);
        let headers = parse_string_headers(settings.get("headers"));

        // Where websocket folds it away with a warning, httpupgrade refuses:
        // its `Host` comes from `host` alone.
        if headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("host"))
        {
            self.error(
                format!("{path}.headers"),
                "`headers` can't contain `host`; use the independent `host` field",
            );
            return None;
        }

        Some(HttpUpgradeSettings {
            path: raw_path,
            host,
            // No canonicalization here: Xray assigns straight into the header
            // map so that a config keeps the casing it wrote.
            headers,
            early_data_bytes,
        })
    }

    fn parse_grpc_settings(&mut self, grpc: &Value, grpc_path: &str) -> Option<GrpcSettings> {
        let Some(grpc) = grpc.as_object() else {
            self.error(grpc_path, "grpcSettings must be an object");
            return None;
        };
        let grpc = Value::Object(grpc.clone());
        self.reject_unknown_fields(&grpc, grpc_path, &surface::GRPC);
        Some(GrpcSettings {
            service_name: self
                .optional_string_at(&grpc, "serviceName", format!("{grpc_path}.serviceName"))
                .unwrap_or("")
                .to_owned(),
            multi_mode: self
                .optional_bool_at(&grpc, "multiMode", format!("{grpc_path}.multiMode"))
                .unwrap_or(false),
            authority: self
                .optional_string_at(&grpc, "authority", format!("{grpc_path}.authority"))
                .filter(|authority| !authority.is_empty())
                .map(str::to_owned),
            user_agent: None,
            idle_timeout_secs: self
                .optional_u32_at(&grpc, "idle_timeout", format!("{grpc_path}.idle_timeout"))
                .unwrap_or(0),
            health_check_timeout_secs: self
                .optional_u32_at(&grpc, "health_check_timeout", format!("{grpc_path}.health_check_timeout"))
                .unwrap_or(0),
            permit_without_stream: self
                .optional_bool_at(&grpc, "permit_without_stream", format!("{grpc_path}.permit_without_stream"))
                .unwrap_or(false),
            initial_windows_size: self
                .optional_u32_at(&grpc, "initial_windows_size", format!("{grpc_path}.initial_windows_size"))
                .unwrap_or(0),
        })
    }

    fn parse_xhttp_settings(&mut self, xhttp: &Value, xhttp_path: &str) -> Option<XhttpSettings> {
        let Some(xhttp) = xhttp.as_object() else {
            self.error(xhttp_path, "xhttpSettings must be an object");
            return None;
        };
        let xhttp = Value::Object(xhttp.clone());
        self.reject_unknown_fields(&xhttp, xhttp_path, &surface::XHTTP);
        let mut out = XhttpSettings::default();
        out.host = self
            .optional_string_at(&xhttp, "host", format!("{xhttp_path}.host"))
            .filter(|host| !host.is_empty())
            .map(str::to_owned);
        out.path = self
            .optional_string_at(&xhttp, "path", format!("{xhttp_path}.path"))
            .unwrap_or("")
            .to_owned();
        out.mode = match self
            .optional_string_at(&xhttp, "mode", format!("{xhttp_path}.mode"))
            .unwrap_or("auto")
        {
            "auto" | "" => XhttpMode::Auto,
            "packet-up" => XhttpMode::PacketUp,
            "stream-up" => XhttpMode::StreamUp,
            "stream-one" => XhttpMode::StreamOne,
            other => {
                self.error(
                    format!("{xhttp_path}.mode"),
                    format!("unknown xhttp mode `{other}`"),
                );
                return None;
            }
        };
        out.headers = parse_string_headers(xhttp.get("headers"));
        out.x_padding_bytes = parse_xhttp_range(
            xhttp.get("xPaddingBytes"),
            &format!("{xhttp_path}.xPaddingBytes"),
            &mut self.diagnostics,
        )
        .unwrap_or_default();
        out.x_padding_obfs_mode = self
            .optional_bool_at(&xhttp, "xPaddingObfsMode", format!("{xhttp_path}.xPaddingObfsMode"))
            .unwrap_or(false);
        out.x_padding_key = self
            .optional_string_at(&xhttp, "xPaddingKey", format!("{xhttp_path}.xPaddingKey"))
            .unwrap_or("")
            .to_owned();
        out.x_padding_header = self
            .optional_string_at(&xhttp, "xPaddingHeader", format!("{xhttp_path}.xPaddingHeader"))
            .unwrap_or("")
            .to_owned();
        out.x_padding_placement = match self
            .optional_string_at(&xhttp, "xPaddingPlacement", format!("{xhttp_path}.xPaddingPlacement"))
            .unwrap_or("cookie")
        {
            "cookie" => XhttpPaddingPlacement::Cookie,
            "header" => XhttpPaddingPlacement::Header,
            "query" => XhttpPaddingPlacement::Query,
            "queryInHeader" => XhttpPaddingPlacement::QueryInHeader,
            other => {
                self.error(
                    format!("{xhttp_path}.xPaddingPlacement"),
                    format!("unknown xhttp xPaddingPlacement `{other}`"),
                );
                return None;
            }
        };
        out.x_padding_method = match self
            .optional_string_at(&xhttp, "xPaddingMethod", format!("{xhttp_path}.xPaddingMethod"))
            .unwrap_or("repeat-x")
        {
            "repeat-x" => XhttpPaddingMethod::RepeatX,
            "tokenish" => XhttpPaddingMethod::Tokenish,
            other => {
                self.error(
                    format!("{xhttp_path}.xPaddingMethod"),
                    format!("unknown xhttp xPaddingMethod `{other}`"),
                );
                return None;
            }
        };
        out.uplink_http_method = self
            .optional_string_at(&xhttp, "uplinkHTTPMethod", format!("{xhttp_path}.uplinkHTTPMethod"))
            .unwrap_or("")
            .to_owned();
        out.session_placement = parse_xhttp_placement(
            self.optional_string_at(&xhttp, "sessionIDPlacement", format!("{xhttp_path}.sessionIDPlacement")),
        );
        out.session_key = self
            .optional_string_at(&xhttp, "sessionIDKey", format!("{xhttp_path}.sessionIDKey"))
            .unwrap_or("")
            .to_owned();
        out.session_id_table = self
            .optional_string_at(&xhttp, "sessionIDTable", format!("{xhttp_path}.sessionIDTable"))
            .unwrap_or("")
            .to_owned();
        out.session_id_length = parse_xhttp_range(
            xhttp.get("sessionIDLength"),
            &format!("{xhttp_path}.sessionIDLength"),
            &mut self.diagnostics,
        )
        .unwrap_or_default();
        out.seq_placement = parse_xhttp_placement(
            self.optional_string_at(&xhttp, "seqPlacement", format!("{xhttp_path}.seqPlacement")),
        );
        out.seq_key = self
            .optional_string_at(&xhttp, "seqKey", format!("{xhttp_path}.seqKey"))
            .unwrap_or("")
            .to_owned();
        out.uplink_data_placement = match self
            .optional_string_at(&xhttp, "uplinkDataPlacement", format!("{xhttp_path}.uplinkDataPlacement"))
            .unwrap_or("auto")
        {
            "auto" => XhttpUplinkDataPlacement::Auto,
            "body" => XhttpUplinkDataPlacement::Body,
            "cookie" => XhttpUplinkDataPlacement::Cookie,
            "header" => XhttpUplinkDataPlacement::Header,
            other => {
                self.error(
                    format!("{xhttp_path}.uplinkDataPlacement"),
                    format!("unknown xhttp uplinkDataPlacement `{other}`"),
                );
                return None;
            }
        };
        out.uplink_data_key = self
            .optional_string_at(&xhttp, "uplinkDataKey", format!("{xhttp_path}.uplinkDataKey"))
            .unwrap_or("")
            .to_owned();
        out.uplink_chunk_size = parse_xhttp_range(
            xhttp.get("uplinkChunkSize"),
            &format!("{xhttp_path}.uplinkChunkSize"),
            &mut self.diagnostics,
        )
        .unwrap_or_default();
        out.no_grpc_header = self
            .optional_bool_at(&xhttp, "noGRPCHeader", format!("{xhttp_path}.noGRPCHeader"))
            .unwrap_or(false);
        out.no_sse_header = self
            .optional_bool_at(&xhttp, "noSSEHeader", format!("{xhttp_path}.noSSEHeader"))
            .unwrap_or(false);
        out.sc_max_each_post_bytes = parse_xhttp_range(
            xhttp.get("scMaxEachPostBytes"),
            &format!("{xhttp_path}.scMaxEachPostBytes"),
            &mut self.diagnostics,
        )
        .unwrap_or_default();
        out.sc_min_posts_interval_ms = parse_xhttp_range(
            xhttp.get("scMinPostsIntervalMs"),
            &format!("{xhttp_path}.scMinPostsIntervalMs"),
            &mut self.diagnostics,
        )
        .unwrap_or_default();
        out.sc_max_buffered_posts = self
            .optional_i64_at(&xhttp, "scMaxBufferedPosts", format!("{xhttp_path}.scMaxBufferedPosts"))
            .unwrap_or(0);
        out.sc_stream_up_server_secs = parse_xhttp_range(
            xhttp.get("scStreamUpServerSecs"),
            &format!("{xhttp_path}.scStreamUpServerSecs"),
            &mut self.diagnostics,
        )
        .unwrap_or_default();
        out.server_max_header_bytes = self
            .optional_i32_at(&xhttp, "serverMaxHeaderBytes", format!("{xhttp_path}.serverMaxHeaderBytes"))
            .unwrap_or(0);
        out.h2_stream_receive_window = self
            .optional_u32_at(&xhttp, "h2StreamReceiveWindow", format!("{xhttp_path}.h2StreamReceiveWindow"));
        if let Some(xmux) = xhttp.get("xmux") {
            out.xmux = self.parse_xmux_settings(xmux, &format!("{xhttp_path}.xmux"));
        }
        if let Some(extra) = xhttp.get("extra") {
            // `extra` is an effective replacement: its fields override the
            // ones above, and its xmux overrides the xmux above.
            if let Some(extra) = extra.as_object() {
                let extra = Value::Object(extra.clone());
                if let Some(mode) = self.optional_string_at(&extra, "mode", format!("{xhttp_path}.extra.mode")) {
                    out.mode = match mode {
                        "auto" => XhttpMode::Auto,
                        "packet-up" => XhttpMode::PacketUp,
                        "stream-up" => XhttpMode::StreamUp,
                        "stream-one" => XhttpMode::StreamOne,
                        other => {
                            self.error(
                                format!("{xhttp_path}.extra.mode"),
                                format!("unknown xhttp mode `{other}`"),
                            );
                            return None;
                        }
                    };
                }
                if let Some(xmux) = extra.get("xmux") {
                    out.xmux = self.parse_xmux_settings(xmux, &format!("{xhttp_path}.extra.xmux"));
                }
            } else if !extra.is_null() {
                self.error(format!("{xhttp_path}.extra"), "xhttp extra must be an object");
                return None;
            }
        }
        if let Some(download) = xhttp.get("downloadSettings") {
            out.download = self.parse_xhttp_download_settings(download, &format!("{xhttp_path}.downloadSettings"));
        }
        Some(out)
    }

    fn parse_xmux_settings(&mut self, xmux: &Value, xmux_path: &str) -> XhttpXmuxSettings {
        let mut out = XhttpXmuxSettings::default();
        let Some(xmux) = xmux.as_object() else {
            self.error(xmux_path, "xmux must be an object");
            return out;
        };
        let xmux = Value::Object(xmux.clone());
        self.reject_unknown_fields(&xmux, xmux_path, &surface::XMUX);
        out.max_concurrency = parse_xhttp_range(
            xmux.get("maxConcurrency"),
            &format!("{xmux_path}.maxConcurrency"),
            &mut self.diagnostics,
        )
        .unwrap_or_default();
        out.max_connections = parse_xhttp_range(
            xmux.get("maxConnections"),
            &format!("{xmux_path}.maxConnections"),
            &mut self.diagnostics,
        )
        .unwrap_or_default();
        out.c_max_reuse_times = parse_xhttp_range(
            xmux.get("cMaxReuseTimes"),
            &format!("{xmux_path}.cMaxReuseTimes"),
            &mut self.diagnostics,
        )
        .unwrap_or_default();
        out.h_max_request_times = parse_xhttp_range(
            xmux.get("hMaxRequestTimes"),
            &format!("{xmux_path}.hMaxRequestTimes"),
            &mut self.diagnostics,
        )
        .unwrap_or_default();
        out.h_max_reusable_secs = parse_xhttp_range(
            xmux.get("hMaxReusableSecs"),
            &format!("{xmux_path}.hMaxReusableSecs"),
            &mut self.diagnostics,
        )
        .unwrap_or_default();
        out.h_keep_alive_period_secs = self
            .optional_i64_at(&xmux, "hKeepAlivePeriod", format!("{xmux_path}.hKeepAlivePeriod"))
            .unwrap_or(0);
        out
    }

    fn parse_xhttp_download_settings(
        &mut self,
        download: &Value,
        download_path: &str,
    ) -> Option<Box<XhttpDownloadSettings>> {
        let Some(download) = download.as_object() else {
            self.error(download_path, "xhttp downloadSettings must be an object");
            return None;
        };
        let download = Value::Object(download.clone());
        // address/port are read, then the rest parses as streamSettings.
        let address = self
            .optional_string_at(&download, "address", format!("{download_path}.address"))
            .unwrap_or("")
            .to_owned();
        let port = self
            .nullable_u16_at(&download, "port", format!("{download_path}.port"))
            .unwrap_or(0);
        let mut stream_value = download.clone();
        if let Some(object) = stream_value.as_object_mut() {
            object.remove("address");
            object.remove("port");
        }
        let was_downloading = self.parsing_xhttp_download;
        self.parsing_xhttp_download = true;
        let stream = self.parse_stream_settings(
            &Value::Object({
                let mut wrapper = serde_json::Map::new();
                wrapper.insert("streamSettings".to_owned(), stream_value);
                wrapper
            }),
            download_path,
        );
        self.parsing_xhttp_download = was_downloading;
        Some(Box::new(XhttpDownloadSettings {
            address: TargetAddr::from_str_or_ip(&address),
            port,
            stream,
        }))
    }

    fn parse_kcp_settings(&mut self, kcp: &Value, kcp_path: &str) -> Option<KcpSettings> {
        let Some(kcp) = kcp.as_object() else {
            self.error(kcp_path, "kcpSettings must be an object");
            return None;
        };
        let kcp = Value::Object(kcp.clone());
        self.reject_unknown_fields(&kcp, kcp_path, &surface::KCP_SETTINGS);
        let mut out = KcpSettings::default();
        out.mtu = self
            .optional_u32_at(&kcp, "mtu", format!("{kcp_path}.mtu"))
            .unwrap_or(1350);
        out.tti = self
            .optional_u32_at(&kcp, "tti", format!("{kcp_path}.tti"))
            .unwrap_or(50);
        out.uplink_capacity = self
            .optional_u32_at(&kcp, "uplinkCapacity", format!("{kcp_path}.uplinkCapacity"))
            .unwrap_or(5);
        out.downlink_capacity = self
            .optional_u32_at(&kcp, "downlinkCapacity", format!("{kcp_path}.downlinkCapacity"))
            .unwrap_or(20);
        out.cwnd_multiplier = self
            .optional_u32_at(&kcp, "cwndMultiplier", format!("{kcp_path}.cwndMultiplier"))
            .unwrap_or(0);
        out.max_sending_window = self
            .optional_u32_at(&kcp, "maxSendingWindow", format!("{kcp_path}.maxSendingWindow"))
            .unwrap_or(0);
        if let Some(header) = kcp.get("header") {
            out.masks = self.parse_kcp_header(header, kcp_path);
        }
        if let Some(seed) = kcp.get("seed").and_then(Value::as_str) {
            if !seed.is_empty() {
                out.masks
                    .push(KcpMask::Aes128Gcm(zeroize::Zeroizing::new(seed.to_owned())));
            }
        }
        Some(out)
    }

    fn parse_kcp_header(&mut self, header: &Value, kcp_path: &str) -> Vec<KcpMask> {
        let mut masks = Vec::new();
        let Some(header) = header.as_object() else {
            self.error(format!("{kcp_path}.header"), "kcp header must be an object");
            return masks;
        };
        let header = Value::Object(header.clone());
        let kind = self
            .optional_string_at(&header, "type", format!("{kcp_path}.header.type"))
            .unwrap_or("none")
            .to_ascii_lowercase();
        match kind.as_str() {
            "none" | "" => {}
            "dns" => {
                let domain = self
                    .optional_string_at(&header, "domain", format!("{kcp_path}.header.domain"))
                    .unwrap_or("www.baidu.com")
                    .to_owned();
                masks.push(KcpMask::Header(KcpHeader::Dns(domain)));
            }
            "dtls" => masks.push(KcpMask::Header(KcpHeader::Dtls)),
            "srtp" => masks.push(KcpMask::Header(KcpHeader::Srtp)),
            "utp" => masks.push(KcpMask::Header(KcpHeader::Utp)),
            "wechat-video" | "wechat" => masks.push(KcpMask::Header(KcpHeader::Wechat)),
            "wireguard" => masks.push(KcpMask::Header(KcpHeader::Wireguard)),
            other => {
                self.error(
                    format!("{kcp_path}.header.type"),
                    format!("unknown kcp header type `{other}`"),
                );
            }
        }
        masks
    }

    fn parse_hysteria_transport(
        &mut self,
        settings: &Value,
        path: &str,
    ) -> Option<HysteriaSettings> {
        let Some(settings) = settings.as_object() else {
            self.error(path, "hysteriaSettings must be an object");
            return None;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, path, &surface::HYSTERIA_TRANSPORT);
        if let Some(version) = self.optional_i32_at(&settings, "version", format!("{path}.version")) {
            if version != 2 {
                self.error(format!("{path}.version"), "hysteria version must be 2");
                return None;
            }
        }
        let auth = self
            .optional_string_at(&settings, "auth", format!("{path}.auth"))
            .unwrap_or("")
            .to_owned();
        // `pinSHA256`: one SHA-256 hex digest of the peer's leaf
        // certificate (separators stripped); anything else is a
        // config error, not a silent ignore.
        let pin_sha256 = match self.optional_string_at(&settings, "pinSHA256", format!("{path}.pinSHA256")) {
            Some(text) => {
                let cleaned: String = text.chars().filter(|c| *c != ':' && *c != '-').collect();
                match decode_hex(&cleaned) {
                    Some(bytes) if bytes.len() == 32 => {
                        let mut digest = [0_u8; 32];
                        digest.copy_from_slice(&bytes);
                        Some(digest)
                    }
                    _ => {
                        self.error(
                            format!("{path}.pinSHA256"),
                            "pinSHA256 must be one SHA-256 hex digest (64 hex characters)",
                        );
                        return None;
                    }
                }
            }
            None => None,
        };
        Some(HysteriaSettings {
            auth: zeroize::Zeroizing::new(auth),
            pin_sha256,
            salamander_password: None,
            gecko_packet_size: None,
        })
    }

    fn parse_masque_transport(&mut self, masque: &Value, masque_path: &str) -> Option<MasqueSettings> {
        let Some(masque) = masque.as_object() else {
            self.error(masque_path, "masqueSettings must be an object");
            return None;
        };
        let masque = Value::Object(masque.clone());
        self.reject_unknown_fields(&masque, masque_path, &surface::MASQUE_TRANSPORT);
        let mut out = MasqueSettings::default();
        out.host = self
            .optional_string_at(&masque, "host", format!("{masque_path}.host"))
            .unwrap_or("")
            .to_owned();
        out.path = self
            .optional_string_at(&masque, "path", format!("{masque_path}.path"))
            .unwrap_or("")
            .to_owned();
        if let Some(Value::Object(headers)) = masque.get("headers") {
            for (name, value) in headers {
                if let Some(text) = value.as_str() {
                    out.headers
                        .push((name.clone(), zeroize::Zeroizing::new(text.to_owned())));
                }
            }
        }
        if let Some(warp) = masque.get("warp") {
            let warp_path = format!("{masque_path}.warp");
            let Some(warp) = warp.as_object() else {
                self.error(warp_path, "masque warp must be an object");
                return None;
            };
            let warp = Value::Object(warp.clone());
            self.reject_unknown_fields(&warp, &warp_path, &surface::MASQUE_WARP);
            let private_key = match self.optional_string_at(&warp, "privateKey", format!("{warp_path}.privateKey")) {
                Some(text) => match decode_base64_flexible(text) {
                    Some(bytes) => zeroize::Zeroizing::new(bytes),
                    None => {
                        self.error(
                            format!("{warp_path}.privateKey"),
                            "masque warp privateKey must be base64",
                        );
                        return None;
                    }
                },
                None => zeroize::Zeroizing::new(Vec::new()),
            };
            let public_key = match self.optional_string_at(&warp, "publicKey", format!("{warp_path}.publicKey")) {
                Some(text) => match decode_base64_flexible(text) {
                    Some(bytes) => bytes,
                    None => {
                        self.error(
                            format!("{warp_path}.publicKey"),
                            "masque warp publicKey must be base64",
                        );
                        return None;
                    }
                },
                None => Vec::new(),
            };
            let mut addresses = Vec::new();
            if let Some(Value::Array(values)) = warp.get("address") {
                for value in values {
                    if let Some(text) = value.as_str() {
                        match text.parse::<xray_proxy::wireguard::AllowedIp>() {
                            Ok(allowed) => {
                                addresses.push((allowed.network(), allowed.prefix_length()));
                            }
                            Err(_) => {
                                self.error(
                                    format!("{warp_path}.address"),
                                    format!("masque warp address `{text}` is not a CIDR"),
                                );
                                return None;
                            }
                        }
                    }
                }
            }
            out.warp = Some(MasqueWarpSettings {
                private_key,
                public_key,
                addresses,
            });
        }
        if let Some(xmux) = masque.get("xmux") {
            out.xmux = self.parse_xmux_settings(xmux, &format!("{masque_path}.xmux"));
        }
        Some(out)
    }

    fn parse_xdrive_transport(&mut self, xdrive: &Value, xdrive_path: &str) -> Option<XdriveSettings> {
        let Some(xdrive) = xdrive.as_object() else {
            self.error(xdrive_path, "xdriveSettings must be an object");
            return None;
        };
        let xdrive = Value::Object(xdrive.clone());
        self.reject_unknown_fields(&xdrive, xdrive_path, &surface::XDRIVE);
        let mut out = XdriveSettings::default();
        out.remote_folder = self
            .optional_string_at(&xdrive, "remoteFolder", format!("{xdrive_path}.remoteFolder"))
            .unwrap_or("")
            .to_owned();
        out.service = match self
            .optional_string_at(&xdrive, "service", format!("{xdrive_path}.service"))
            .unwrap_or("")
        {
            "" => XdriveService::Unset,
            "local" => XdriveService::Local,
            "google-drive" | "googledrive" => XdriveService::GoogleDrive,
            "template" => XdriveService::Template,
            "s3" => XdriveService::S3,
            other => {
                self.error(
                    format!("{xdrive_path}.service"),
                    format!("unknown xdrive service `{other}`"),
                );
                return None;
            }
        };
        if let Some(Value::Array(secrets)) = xdrive.get("secrets") {
            for secret in secrets {
                if let Some(text) = secret.as_str() {
                    out.secrets
                        .push(zeroize::Zeroizing::new(text.to_owned()));
                }
            }
        }
        out.segment_bytes = self
            .optional_u32_at(&xdrive, "segmentBytes", format!("{xdrive_path}.segmentBytes"))
            .unwrap_or(0);
        out.flush_interval_ms = self
            .optional_u32_at(&xdrive, "flushIntervalMs", format!("{xdrive_path}.flushIntervalMs"))
            .unwrap_or(0);
        out.poll_interval_ms = self
            .optional_u32_at(&xdrive, "pollIntervalMs", format!("{xdrive_path}.pollIntervalMs"))
            .unwrap_or(0);
        out.max_poll_interval_ms = self
            .optional_u32_at(&xdrive, "maxPollIntervalMs", format!("{xdrive_path}.maxPollIntervalMs"))
            .unwrap_or(0);
        out.session_ttl_seconds = self
            .optional_u32_at(&xdrive, "sessionTtlSeconds", format!("{xdrive_path}.sessionTtlSeconds"))
            .unwrap_or(0);
        out.concurrency = self
            .optional_u32_at(&xdrive, "concurrency", format!("{xdrive_path}.concurrency"))
            .unwrap_or(0);
        out.eager_window_ms = self
            .optional_u32_at(&xdrive, "eagerWindowMs", format!("{xdrive_path}.eagerWindowMs"))
            .unwrap_or(0);
        out.hole_timeout_ms = self
            .optional_u32_at(&xdrive, "holeTimeoutMs", format!("{xdrive_path}.holeTimeoutMs"))
            .unwrap_or(0);
        out.template = self
            .optional_string_at(&xdrive, "template", format!("{xdrive_path}.template"))
            .map(|text| zeroize::Zeroizing::new(text.to_owned()));
        if let Some(s3) = xdrive.get("s3") {
            let s3_path = format!("{xdrive_path}.s3");
            let Some(s3) = s3.as_object() else {
                self.error(s3_path, "xdrive s3 must be an object");
                return None;
            };
            let s3 = Value::Object(s3.clone());
            self.reject_unknown_fields(&s3, &s3_path, &surface::XDRIVE_S3);
            out.s3 = Some(XdriveS3Settings {
                endpoint: self
                    .optional_string_at(&s3, "endpoint", format!("{s3_path}.endpoint"))
                    .unwrap_or("")
                    .to_owned(),
                region: self
                    .optional_string_at(&s3, "region", format!("{s3_path}.region"))
                    .unwrap_or("")
                    .to_owned(),
                bucket: self
                    .optional_string_at(&s3, "bucket", format!("{s3_path}.bucket"))
                    .unwrap_or("")
                    .to_owned(),
                path_style: self
                    .optional_bool_at(&s3, "pathStyle", format!("{s3_path}.pathStyle"))
                    .unwrap_or(false),
            });
        }
        if let Some(xmux) = xdrive.get("xmux") {
            out.xmux = self.parse_xmux_settings(xmux, &format!("{xdrive_path}.xmux"));
        }
        Some(out)
    }

    fn parse_finalmask(
        &mut self,
        finalmask: &Value,
        finalmask_path: &str,
        stream: &mut StreamSettings,
        network: StreamNetwork,
        is_quic: bool,
        direct_udp: bool,
    ) {
        let Some(finalmask) = finalmask.as_object() else {
            self.error(finalmask_path, "finalmask must be an object");
            return;
        };
        let finalmask = Value::Object(finalmask.clone());
        self.reject_unknown_fields(&finalmask, finalmask_path, &surface::FINALMASK);
        // The client opens its own resolver sockets and never uses the one
        // under it, so Xray-core dials the masks listed after it for nothing.
        let legacy_hop = finalmask
            .get("quicParams")
            .and_then(|quic| quic.get("udpHop"))
            .is_some_and(|hop| !hop.is_null());
        if let Some(quic_params) = finalmask.get("quicParams") {
            let quic_path = format!("{finalmask_path}.quicParams");
            // `quicParams` is a Go pointer, so null reads as no quicParams.
            if !quic_params.is_null() {
                if let Some(params) =
                    self.parse_quic_params(quic_params, &quic_path, network, is_quic)
                {
                    stream.quic_params = Some(params);
                }
            }
        }
        if let Some(Value::Array(tcp_masks)) = finalmask.get("tcp") {
            self.parse_tcp_masks(tcp_masks, finalmask_path, stream, network);
        }
        let mut had_hop = false;
        if let Some(Value::Array(udp_masks)) = finalmask.get("udp") {
            had_hop =
                self.parse_udp_masks(udp_masks, finalmask_path, stream, network, is_quic);
        }
        if legacy_hop && had_hop {
            self.error(
                finalmask_path,
                "legacy quicParams.udpHop and an udphop mask cannot be combined",
            );
        }
        self.validate_finalmask_carriers(
            finalmask_path,
            stream,
            network,
            is_quic,
            direct_udp,
            &finalmask,
        );
    }

    /// The carrier rules for the UDP masks: which transports carry plain
    /// datagrams, and which masks cannot run together.
    fn validate_finalmask_carriers(
        &mut self,
        finalmask_path: &str,
        stream: &StreamSettings,
        network: StreamNetwork,
        is_quic: bool,
        direct_udp: bool,
        finalmask: &Value,
    ) {
        // Freedom's flows and WireGuard's socket carry plain datagrams,
        // which Xray-core's `FinalMask.DialUDP` masks as it masks a QUIC
        // carrier's.
        let udp_carrier =
            matches!(network, StreamNetwork::Kcp) || is_quic || direct_udp;
        let udp_path = format!("{finalmask_path}.udp");
        let has = |kind: &str| {
            finalmask
                .get("udp")
                .and_then(Value::as_array)
                .is_some_and(|masks| {
                    masks.iter().any(|mask| {
                        mask.get("type")
                            .and_then(Value::as_str)
                            .is_some_and(|t| crate::go_lowercase(t) == kind)
                    })
                })
        };
        if stream.udp_noise.is_some() && !udp_carrier {
            self.error(
                &udp_path,
                "UDP noise requires Hysteria, mKCP or XHTTP with exact h3 ALPN",
            );
        }
        if stream.udp_sudoku.is_some() && !udp_carrier {
            self.error(
                &udp_path,
                "a sudoku UDP mask requires mKCP, Hysteria or XHTTP with exact h3 ALPN",
            );
        }
        if stream.udp_header_custom.is_some() && !udp_carrier {
            self.error(
                &udp_path,
                "a header-custom UDP mask requires mKCP, Hysteria or XHTTP with exact h3 ALPN",
            );
        }
        if stream.udp_xdns.is_some() {
            if !udp_carrier {
                self.error(
                    &udp_path,
                    "an xdns UDP mask requires mKCP, Hysteria or XHTTP with exact h3 ALPN",
                );
            }
            // Both must be the last mask; under xdns, Xray-core opens the
            // hopping socket and never uses it.
            if has("udphop") {
                self.error(&udp_path, "an xdns UDP mask cannot be combined with udphop");
            }
            // One xdns packet takes 4096 bytes; sudoku's datagram is four
            // times a QUIC packet of at least 1200, or a WireGuard packet.
            if is_quic && stream.udp_sudoku.is_some() {
                self.error(
                    &udp_path,
                    "a sudoku UDP mask cannot run under xdns on QUIC: its datagrams exceed the 4096 bytes an xdns packet takes",
                );
            }
            if direct_udp && stream.udp_sudoku.is_some() {
                self.error(
                    &udp_path,
                    "a sudoku UDP mask cannot run under xdns on freedom or WireGuard: its datagrams exceed the 4096 bytes an xdns packet takes",
                );
            }
        }
        if stream.udp_realm.is_some() {
            if !udp_carrier {
                self.error(
                    &udp_path,
                    "a realm UDP mask requires mKCP, Hysteria or XHTTP with exact h3 ALPN",
                );
            }
            // Its rendezvous introduces the socket first, which only the
            // QUIC carriers and mKCP do here.
            if direct_udp {
                self.error(
                    &udp_path,
                    "a realm UDP mask is not supported on freedom or WireGuard yet",
                );
            }
            // Each must be the last mask, and each sends somewhere else than
            // the other expects: udphop to the server's ports, xdns to its
            // resolvers.
            for other in ["udphop", "xdns"] {
                if has(other) {
                    self.error(
                        &udp_path,
                        format!("a realm UDP mask cannot be combined with {other}"),
                    );
                }
            }
            // Xray-core writes to the server's address under realm but reads
            // from the punched peer's, so a header-custom mask's state never
            // matches, as under udphop.
            if stream.udp_header_custom.is_some() {
                self.error(
                    &udp_path,
                    "a header-custom UDP mask cannot be combined with realm",
                );
            }
        }
        if stream.udp_xicmp.is_some() {
            if !udp_carrier {
                self.error(
                    &udp_path,
                    "an xicmp UDP mask requires mKCP, Hysteria or XHTTP with exact h3 ALPN",
                );
            }
            // Each must be the last mask: udphop and xicmp both open their
            // own sockets, xdns sends to resolvers and realm punches.
            for other in ["udphop", "xdns", "realm"] {
                if has(other) {
                    self.error(
                        &udp_path,
                        format!("an xicmp UDP mask cannot be combined with {other}"),
                    );
                }
            }
            // Xray-core writes to the server's address and port under xicmp
            // but reads from the replying address without one, so a
            // header-custom mask's state never matches.
            if stream.udp_header_custom.is_some() {
                self.error(
                    &udp_path,
                    "a header-custom UDP mask cannot be combined with xicmp",
                );
            }
            // An echo carries at most 4080 bytes; sudoku's datagram is four
            // times a QUIC packet of at least 1200, or a WireGuard packet.
            if is_quic && stream.udp_sudoku.is_some() {
                self.error(
                    &udp_path,
                    "a sudoku UDP mask cannot run under xicmp on QUIC: its datagrams exceed the 4080 bytes an echo carries",
                );
            }
            if direct_udp && stream.udp_sudoku.is_some() {
                self.error(
                    &udp_path,
                    "a sudoku UDP mask cannot run under xicmp on freedom or WireGuard: its datagrams exceed the 4080 bytes an echo carries",
                );
            }
        }
        // Xray-core writes to 0.0.0.0:0 under udphop but reads from the hop's
        // address, so its standalone reply never completes and prefix
        // captures never match.
        if stream.udp_header_custom.is_some() && has("udphop") {
            self.error(
                &udp_path,
                "a header-custom UDP mask cannot be combined with udphop",
            );
        }
        // Hysteria reads its own Salamander mask; the other UDP carriers take
        // one here, at its place among their masks.
        if let Some(salamander) = &stream.udp_salamander {
            if !udp_carrier {
                self.error(
                    &udp_path,
                    "Salamander requires Hysteria, mKCP, XHTTP with exact h3 ALPN, MASQUE over HTTP/3, XDRIVE with exact h3 ALPN, freedom or WireGuard",
                );
            }
            if network == StreamNetwork::Kcp && salamander.gecko_packet_size.is_some() {
                self.error(
                    &udp_path,
                    "Gecko, Salamander's packetSize, is not supported on mKCP yet",
                );
            }
        }
    }

    /// `finalmask.tcp`: at most one `fragment`, one `header-custom` and one
    /// `sudoku` or `xmc` mask. The fragment and `header-custom` may stand
    /// together only with the fragment first: Xray-core fragments just the
    /// first write through it, which after `header-custom` is the handshake
    /// rather than the TLS ClientHello. Any number of filters may stand
    /// anywhere: Xray-core's client wraps nothing in them, and no TCP mask
    /// has to be outermost there.
    fn parse_tcp_masks(
        &mut self,
        masks: &[Value],
        finalmask_path: &str,
        stream: &mut StreamSettings,
        _network: StreamNetwork,
    ) {
        let mut saw_fragment = false;
        let mut saw_header_custom = false;
        let mut saw_sudoku_or_xmc: Option<&str> = None;
        for (index, mask) in masks.iter().enumerate() {
            let mask_path = format!("{finalmask_path}.tcp[{index}]");
            self.reject_unknown_fields(mask, &mask_path, &surface::TCP_MASK_ENTRY);
            let kind = mask
                .get("type")
                .and_then(Value::as_str)
                .map(crate::go_lowercase);
            let settings = mask.get("settings").cloned().unwrap_or(Value::Null);
            let settings_path = format!("{mask_path}.settings");
            if kind.as_deref() == Some("filter") {
                self.validate_filter_mask(&settings, &settings_path);
                continue;
            }
            // Sudoku and xmc transform every byte the masks before them
            // write, so either goes last here, outermost on the wire.
            if let Some(last) = saw_sudoku_or_xmc {
                self.error(&mask_path, format!("{last} must be the last TCP mask here"));
                continue;
            }
            match kind.as_deref() {
                Some("sudoku") => {
                    saw_sudoku_or_xmc = Some("sudoku");
                    stream.tcp_sudoku = self.parse_sudoku_mask(&settings, &settings_path);
                }
                Some("xmc") => {
                    saw_sudoku_or_xmc = Some("xmc");
                    stream.tcp_xmc = self.parse_xmc_mask(&settings, &settings_path);
                }
                Some("fragment") if !saw_fragment && !saw_header_custom => {
                    saw_fragment = true;
                    stream.tcp_fragment = self.parse_tcp_fragment(&settings, &settings_path);
                }
                Some("fragment") if !saw_fragment => {
                    self.error(
                        &mask_path,
                        "a fragment mask after header-custom would cut the header-custom handshake, which is not supported here; put it first",
                    );
                }
                Some("header-custom") if !saw_header_custom => {
                    saw_header_custom = true;
                    stream.tcp_header_custom =
                        self.parse_header_custom_tcp(&settings, &settings_path);
                }
                _ => {
                    self.error(
                        &mask_path,
                        "only one fragment, one header-custom and one sudoku or xmc TCP mask are supported",
                    );
                }
            }
        }
    }

    fn parse_udp_hop_mask(
        &mut self,
        masks: &[Value],
        index: usize,
        finalmask_path: &str,
        is_quic: bool,
    ) -> Option<QuicUdpHopSettings> {
        let mask = &masks[index];
        let path = format!("{finalmask_path}.udp[{index}].settings");
        // Xray applies UDP masks to any UDP dial; here the QUIC carriers hop.
        // Xray reverses the list and dials only an outermost udphop, so any
        // mask after it fails every dial with "incorrect index". A filter
        // there fails them too: the check counts places, not what wraps.
        if !is_quic || index + 1 != masks.len() {
            self.error(
                &path,
                "udphop requires Hysteria or XHTTP with exact h3 ALPN and must be the last UDP mask",
            );
        }
        let settings = mask.get("settings").filter(|s| s.is_object());
        let Some(settings) = settings else {
            self.error(path, "udphop settings must be an object");
            return None;
        };
        self.reject_unknown_fields(settings, &path, &surface::UDP_HOP_MASK);
        // Xray splits `mode` at commas without trimming and refuses any part
        // that is not a mode, an empty one included.
        let (mut local, mut remote, mut remote_once) = (false, false, false);
        match settings.get("mode") {
            None | Some(Value::Null) | Some(Value::String(_)) => {
                let mode = settings.get("mode").and_then(Value::as_str).unwrap_or("");
                for part in mode.split(',') {
                    match part.to_ascii_lowercase().as_str() {
                        "intervallocal" => local = true,
                        "intervalremote" => remote = true,
                        "perconnremote" => remote_once = true,
                        _ => self.error(
                            format!("{path}.mode"),
                            format!(
                                "udphop mode `{part}` is not intervalLocal, intervalRemote or perConnRemote"
                            ),
                        ),
                    }
                }
            }
            Some(_) => self.error(format!("{path}.mode"), "udphop mode must be a string"),
        }
        let remote_ips = self.parse_udp_hop_remote_ips(settings.get("remoteIPs"), &path);
        let mut hop = self.parse_udp_hop_fields(settings, &path, "remotePorts")?;
        if (hop.interval.from == 0) != (hop.interval.to == 0) {
            self.error(
                format!("{path}.interval"),
                "udphop interval must be zero or have both bounds at least 5 seconds",
            );
        }
        hop.local = local;
        hop.remote = remote;
        hop.remote_once = remote_once;
        hop.remote_ips = remote_ips;
        Some(hop)
    }

    /// Xray's `remoteIPs`: each an IP or a prefix, as `netip` reads them.
    fn parse_udp_hop_remote_ips(&mut self, raw: Option<&Value>, path: &str) -> Vec<IpCidr> {
        let path = format!("{path}.remoteIPs");
        let entries = match raw {
            None | Some(Value::Null) => return Vec::new(),
            Some(Value::Array(entries)) => entries,
            Some(_) => {
                self.error(path, "udphop remoteIPs must be an array of strings");
                return Vec::new();
            }
        };
        let mut ips = Vec::with_capacity(entries.len());
        for (i, entry) in entries.iter().enumerate() {
            let parsed = entry.as_str().and_then(parse_netip_prefix_or_addr);
            match parsed {
                Some(cidr) => ips.push(cidr),
                None => self.error(
                    format!("{path}[{i}]"),
                    "udphop remoteIPs entries must be an IP address or prefix",
                ),
            }
        }
        ips
    }

    /// The `finalmask.udp` list: one of each mask at most (mKCP takes any
    /// number of `mkcp-legacy` masks besides these, and every carrier any
    /// number of filters), each parsed at its own place among the others.
    /// Returns whether a udphop mask parsed, for the legacy-combination
    /// check in `parse_finalmask`.
    fn parse_udp_masks(
        &mut self,
        masks: &[Value],
        finalmask_path: &str,
        stream: &mut StreamSettings,
        network: StreamNetwork,
        is_quic: bool,
    ) -> bool {
        let udp_path = format!("{finalmask_path}.udp");
        // Owned result: `go_lowercase` borrows its input, and a borrowed
        // `Cow` return would tie the closure's output lifetime to a
        // parameter the compiler cannot name. The kind is only compared,
        // never stored, so owning it costs nothing here.
        let kind_of = |mask: &Value| -> Option<String> {
            mask.get("type")
                .and_then(Value::as_str)
                .map(|name| crate::go_lowercase(name).into_owned())
        };
        let position = |name: &str| {
            masks
                .iter()
                .position(|mask| kind_of(mask).as_deref() == Some(name))
        };
        // mKCP takes any number of `mkcp-legacy` masks besides these, and
        // every carrier any number of filters, which wrap nothing on a
        // client.
        let counted = |mask: &Value| {
            !matches!(kind_of(mask).as_deref(), Some("mkcp-legacy" | "filter"))
        };
        if masks.iter().filter(|mask| counted(mask)).count() > 8 {
            self.error(
                &udp_path,
                "at most one udphop, one noise, one Salamander, one header-custom, one sudoku, one xdns, one realm and one xicmp mask are supported",
            );
        }
        // First pass: the list's shape — unknown or repeated kinds fail
        // here, filters are validated here.
        let mut seen: Vec<String> = Vec::new();
        for (index, mask) in masks.iter().enumerate() {
            let mask_path = format!("{udp_path}[{index}]");
            let Some(mask) = mask.as_object() else {
                self.error(mask_path, "finalmask udp entries must be objects");
                continue;
            };
            let mask = Value::Object(mask.clone());
            self.reject_unknown_fields(&mask, &mask_path, &surface::FINALMASK_ENTRY);
            // Bind the owned kind first: matching on the temporary's
            // `as_deref()` would drop it while `seen` still borrows it.
            let kind = kind_of(&mask);
            match kind.as_deref() {
                Some("filter") => {
                    self.validate_filter_mask(
                        mask.get("settings").unwrap_or(&Value::Null),
                        &format!("{mask_path}.settings"),
                    );
                }
                Some(
                    kind @ ("noise"
                    | "salamander"
                    | "udphop"
                    | "header-custom"
                    | "sudoku"
                    | "xdns"
                    | "realm"
                    | "xicmp"),
                ) => {
                    if seen.iter().any(|seen_kind| seen_kind.as_str() == kind) {
                        self.error(
                            &mask_path,
                            "only one udphop, one noise, one Salamander, one header-custom, one sudoku, one xdns, one realm and one xicmp UDP mask are supported",
                        );
                    } else {
                        seen.push(kind.to_owned());
                    }
                }
                Some("mkcp-legacy") if network == StreamNetwork::Kcp => {}
                Some("mkcp-legacy") => {
                    self.error(&mask_path, "mkcp-legacy requires mKCP");
                }
                _ => {
                    self.error(
                        &mask_path,
                        "only one udphop, one noise, one Salamander, one header-custom, one sudoku, one xdns, one realm and one xicmp UDP mask are supported",
                    );
                }
            }
        }
        let noise_i = position("noise");
        let salamander_i = position("salamander");
        let header_i = position("header-custom");
        // A mask after xdns or realm is dialled for nothing; a filter there
        // wraps nothing anyway.
        let has_non_filter_after = |i: usize| {
            masks[i + 1..]
                .iter()
                .any(|mask| !matches!(kind_of(mask).as_deref(), Some("filter")))
        };
        let mut had_hop = false;
        let mut parsed: Vec<String> = Vec::new();
        for (index, mask) in masks.iter().enumerate() {
            let mask_path = format!("{udp_path}[{index}]");
            let Some(mask) = mask.as_object() else {
                continue;
            };
            let mask = Value::Object(mask.clone());
            let kind = kind_of(&mask).unwrap_or_default();
            // A repeated kind was already refused above; only the first
            // occurrence is read.
            if matches!(
                kind.as_str(),
                "noise" | "salamander" | "udphop" | "header-custom" | "sudoku" | "xdns"
                    | "realm" | "xicmp"
            ) && parsed.contains(&kind)
            {
                continue;
            }
            parsed.push(kind.clone());
            let settings = mask.get("settings").cloned().unwrap_or(Value::Null);
            let settings_path = format!("{mask_path}.settings");
            match kind.as_str() {
                "noise" => {
                    let before_salamander =
                        salamander_i.is_some_and(|s| index < s);
                    stream.udp_noise = self.parse_udp_noise(
                        &settings,
                        &settings_path,
                        before_salamander,
                    );
                }
                "header-custom" => {
                    let before_salamander =
                        salamander_i.is_some_and(|s| index < s);
                    let before_noise = noise_i.is_some_and(|n| index < n);
                    stream.udp_header_custom = self.parse_header_custom_udp(
                        &settings,
                        &settings_path,
                        before_salamander,
                        before_noise,
                    );
                }
                "salamander" => {
                    let parsed = self.parse_salamander_mask(&settings, &settings_path);
                    if let StreamTransport::Hysteria(hysteria) = &mut stream.transport {
                        if let Some(parsed) = &parsed {
                            hysteria.salamander_password = Some(parsed.password.clone());
                            hysteria.gecko_packet_size = parsed.gecko_packet_size;
                        }
                    }
                    // Hysteria reads its own Salamander mask; the other UDP
                    // carriers take one here.
                    if network != StreamNetwork::Hysteria {
                        stream.udp_salamander = parsed;
                    }
                }
                "sudoku" => {
                    let parsed = self.parse_sudoku_mask(&settings, &settings_path);
                    let before = |name: Option<usize>| name.is_some_and(|other| index < other);
                    stream.udp_sudoku = Some(UdpSudoku {
                        mask: parsed.unwrap_or_default(),
                        before_salamander: before(salamander_i),
                        before_noise: before(noise_i),
                        before_header_custom: before(header_i),
                    });
                }
                "xdns" => {
                    if has_non_filter_after(index) {
                        self.error(
                            &mask_path,
                            "xdns must be the last UDP mask: Xray-core dials the masks listed after it and never uses them",
                        );
                    }
                    stream.udp_xdns = self.parse_xdns_mask(&settings, &settings_path);
                }
                "realm" => {
                    if has_non_filter_after(index) {
                        self.error(
                            &mask_path,
                            "realm must be the last UDP mask: the masks listed after it would wrap its STUN and punch packets; list noise before realm",
                        );
                    }
                    stream.udp_realm = self.parse_realm_mask(&settings, &settings_path);
                }
                "xicmp" => {
                    // It opens its own sockets, so Xray-core dials it only
                    // outermost, and fails every dial with "incorrect index"
                    // elsewhere, a filter after it included.
                    if index + 1 != masks.len() {
                        self.error(
                            &mask_path,
                            "xicmp must be the last UDP mask: Xray-core fails every dial with it anywhere else",
                        );
                    }
                    stream.udp_xicmp = self.parse_xicmp_mask(&settings, &settings_path);
                }
                "udphop" => {
                    if let Some(hop) =
                        self.parse_udp_hop_mask(masks, index, finalmask_path, is_quic)
                    {
                        had_hop = true;
                        stream
                            .quic_params
                            .get_or_insert_with(Default::default)
                            .udp_hop = hop;
                    }
                }
                "mkcp-legacy" => {
                    if matches!(network, StreamNetwork::Kcp) {
                        if let StreamTransport::Kcp(kcp) = &mut stream.transport {
                            if let Some(mask) =
                                self.parse_mkcp_legacy_mask(&settings, &settings_path)
                            {
                                kcp.masks.push(mask);
                            }
                        }
                    }
                }
                "filter" => {}
                _ => {}
            }
        }
        had_hop
    }

    fn validate_filter_mask(&mut self, settings: &Value, settings_path: &str) {
        // Filter settings take blockedSourceIPs and allowedSourceIPs, IP
        // rules as geodata.ParseIPRules reads them. Field names match
        // case-insensitively and unknown fields are ignored, as Go's JSON
        // decoding does — so no grammar node fails closed here.
        let Some(settings) = settings.as_object() else {
            if !settings.is_null() {
                self.error(settings_path, "filter mask settings must be an object");
            }
            return;
        };
        for (key, value) in settings {
            if !matches!(
                key.to_ascii_lowercase().as_str(),
                "blockedsourceips" | "allowedsourceips"
            ) {
                continue;
            }
            if let Some(text) = value.as_str() {
                self.validate_ip_rule_list(text, settings_path);
            } else if value.as_array().is_some() {
                // Array form is accepted the same way.
            }
        }
    }

    fn validate_ip_rule_list(&mut self, text: &str, settings_path: &str) {
        for rule in text.split(',') {
            let rule = rule.trim();
            if rule.is_empty() {
                continue;
            }
            if rule.starts_with("geoip:") || rule.starts_with("ext:") || rule.starts_with("ext-ip:") {
                let (file, code) = match rule.split_once(':') {
                    Some(("geoip", code)) => ("geoip.dat", code),
                    Some(("ext", rest)) | Some(("ext-ip", rest)) => {
                        match rest.split_once(':') {
                            Some((file, code)) => (file, code),
                            None => {
                                self.error(
                                    settings_path,
                                    format!("filter mask IP rule `{rule}` has no code"),
                                );
                                continue;
                            }
                        }
                    }
                    _ => continue,
                };
                let (file, code) = (file.trim(), code.trim());
                if let Err(error) = self.geodata_loader.check_code(file, code) {
                    self.error(settings_path, error.to_string());
                }
            }
        }
    }

    fn parse_mkcp_legacy_mask(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Option<KcpMask> {
        let Some(settings) = settings.as_object() else {
            if !settings.is_null() {
                self.error(settings_path, "mkcp-legacy mask settings must be an object");
            }
            return Some(KcpMask::Original);
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::MKCP_LEGACY);
        let header = self
            .optional_string_at(&settings, "header", format!("{settings_path}.header"))
            .unwrap_or("")
            .to_ascii_lowercase();
        let value = self
            .optional_string_at(&settings, "value", format!("{settings_path}.value"))
            .unwrap_or("")
            .to_owned();
        match header.as_str() {
            "" => {
                if value.is_empty() {
                    Some(KcpMask::Original)
                } else {
                    Some(KcpMask::Aes128Gcm(zeroize::Zeroizing::new(value)))
                }
            }
            "dns" => Some(KcpMask::Header(KcpHeader::Dns(if value.is_empty() {
                "www.baidu.com".to_owned()
            } else {
                value
            }))),
            "dtls" => Some(KcpMask::Header(KcpHeader::Dtls)),
            "srtp" => Some(KcpMask::Header(KcpHeader::Srtp)),
            "utp" => Some(KcpMask::Header(KcpHeader::Utp)),
            "wechat" => Some(KcpMask::Header(KcpHeader::Wechat)),
            "wireguard" => Some(KcpMask::Header(KcpHeader::Wireguard)),
            other => {
                self.error(
                    format!("{settings_path}.header"),
                    format!("unknown mkcp-legacy header `{other}`"),
                );
                None
            }
        }
    }

    fn parse_tcp_fragment(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Option<TcpFragmentSettings> {
        let Some(settings) = settings.as_object() else {
            self.error(settings_path, "fragment mask settings must be an object");
            return None;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::TCP_FRAGMENT);
        let packets = match self
            .optional_string_at(&settings, "packets", format!("{settings_path}.packets"))
            .unwrap_or("tlshello")
        {
            "tlshello" => crate::FragmentPackets::TlsHello,
            "all" => crate::FragmentPackets::AllWrites,
            other => {
                self.error(
                    format!("{settings_path}.packets"),
                    format!("unknown fragment packets `{other}`"),
                );
                return None;
            }
        };
        let lengths = parse_fragment_ranges(
            settings.get("length").or_else(|| settings.get("lengths")),
        );
        let delays_ms = parse_fragment_ranges(
            settings.get("delay").or_else(|| settings.get("delays")),
        );
        let max_split = parse_fragment_range_value(settings.get("maxSplit")).unwrap_or_default();
        Some(TcpFragmentSettings {
            packets,
            lengths,
            delays_ms,
            max_split,
            folded_final_rules: None,
        })
    }

    /// `HeaderCustomTCP`: `clients`, `servers` and `errors`, each a list of
    /// item sequences. Absent or null settings read as `{}`.
    fn parse_header_custom_tcp(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Option<HeaderCustomTcp> {
        if settings.is_null() {
            return Some(HeaderCustomTcp::default());
        }
        if !settings.is_object() {
            self.error(settings_path, "header-custom settings must be an object or null");
            return None;
        }
        self.reject_unknown_fields(settings, settings_path, &surface::HEADER_CUSTOM_TCP);
        let mut valid = true;
        let sequences = |parser: &mut Self, key: &str| {
            let key_path = format!("{settings_path}.{key}");
            match settings.get(key) {
                None | Some(Value::Null) => Some(Vec::new()),
                Some(Value::Array(sequences)) => sequences
                    .iter()
                    .enumerate()
                    .map(|(i, sequence)| {
                        parser.parse_header_custom_items(
                            sequence,
                            &format!("{key_path}[{i}]"),
                            true,
                        )
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
                    .collect::<Option<Vec<_>>>(),
                Some(_) => {
                    parser.error(key_path, "header-custom sequences must be an array or null");
                    None
                }
            }
        };
        let clients = sequences(self, "clients");
        let servers = sequences(self, "servers");
        let errors = sequences(self, "errors");
        valid &= clients.is_some() && servers.is_some() && errors.is_some();
        valid.then(|| HeaderCustomTcp {
            clients: clients.unwrap_or_default(),
            servers: servers.unwrap_or_default(),
            errors: errors.unwrap_or_default(),
        })
    }

    /// The `header-custom` entry of `finalmask.udp`, as `HeaderCustomUDP.Build`
    /// reads it, with its place among the noise and Salamander masks.
    fn parse_header_custom_udp(
        &mut self,
        settings: &Value,
        settings_path: &str,
        before_salamander: bool,
        before_noise: bool,
    ) -> Option<HeaderCustomUdp> {
        let settings = match settings {
            Value::Null => {
                return Some(HeaderCustomUdp {
                    standalone: false,
                    client: Vec::new(),
                    server: Vec::new(),
                    before_salamander,
                    before_noise,
                })
            }
            settings if settings.is_object() => settings,
            _ => {
                self.error(
                    settings_path,
                    "header-custom settings must be an object or null",
                );
                return None;
            }
        };
        self.reject_unknown_fields(settings, settings_path, &surface::HEADER_CUSTOM_UDP);
        let mode = self.nullable_string_at(settings, "mode", format!("{settings_path}.mode"))?;
        // A switch on the exact string there.
        let standalone = match mode {
            "" | "prefix" => false,
            "standalone" => true,
            _ => {
                self.error(format!("{settings_path}.mode"), "unknown udp mode");
                return None;
            }
        };
        let client = self.parse_header_custom_items(
            settings.get("client").unwrap_or(&Value::Null),
            &format!("{settings_path}.client"),
            false,
        );
        let server = self.parse_header_custom_items(
            settings.get("server").unwrap_or(&Value::Null),
            &format!("{settings_path}.server"),
            false,
        );
        Some(HeaderCustomUdp {
            standalone,
            client: client?,
            server: server?,
            before_salamander,
            before_noise,
        })
    }

    /// One sequence: an array of items, or null for none.
    fn parse_header_custom_items(
        &mut self,
        value: &Value,
        path: &str,
        tcp: bool,
    ) -> Option<Vec<HeaderCustomItem>> {
        match value {
            Value::Null => Some(Vec::new()),
            Value::Array(items) => items
                .iter()
                .enumerate()
                .map(|(i, item)| {
                    self.parse_header_custom_item(item, &format!("{path}[{i}]"), tcp)
                })
                .collect::<Vec<_>>()
                .into_iter()
                .collect(),
            _ => {
                self.error(path, "a header-custom sequence must be an array or null");
                None
            }
        }
    }

    /// One `TCPItem` or `UDPItem`, checked as `validateCustomItemSpec` and
    /// the build loop check it.
    fn parse_header_custom_item(
        &mut self,
        item: &Value,
        path: &str,
        tcp: bool,
    ) -> Option<HeaderCustomItem> {
        // Go leaves a null element as the zero item, which has no kind.
        let empty = Value::Object(Default::default());
        let item = if item.is_null() { &empty } else { item };
        if !item.is_object() {
            self.error(path, "a header-custom item must be an object");
            return None;
        }
        self.reject_unknown_fields(
            item,
            path,
            if tcp {
                &surface::HEADER_CUSTOM_TCP_ITEM
            } else {
                &surface::HEADER_CUSTOM_UDP_ITEM
            },
        );
        let capture = self.nullable_string_at(item, "capture", format!("{path}.capture"));
        let reuse = self.nullable_string_at(item, "reuse", format!("{path}.reuse"));
        let kind = self.nullable_string_at(item, "type", format!("{path}.type"));
        let rand = match item.get("rand") {
            None | Some(Value::Null) => Some(0),
            Some(raw) => match raw.as_i64().and_then(|value| i32::try_from(value).ok()) {
                Some(value) => Some(value),
                None => {
                    self.error(format!("{path}.rand"), "field `rand` must fit in i32");
                    None
                }
            },
        };
        let delay = if tcp {
            self.go_int32_range(item.get("delay"), &format!("{path}.delay"))
        } else {
            Some((0, 0))
        };
        let rand_range = match item.get("randRange") {
            None | Some(Value::Null) => Some((0, 255)),
            Some(raw) => self.go_int32_range(Some(raw), &format!("{path}.randRange")),
        };
        // `transform` is a pointer: null is no transform.
        let transform = match item.get("transform") {
            None | Some(Value::Null) => Some(None),
            Some(raw) => self
                .parse_header_custom_transform(raw, &format!("{path}.transform"))
                .map(Some),
        };
        let (capture, reuse, kind, rand, delay, rand_range, transform) = (
            capture?,
            reuse?,
            kind?,
            rand?,
            delay?,
            rand_range?,
            transform?,
        );
        let mut valid = true;
        for (key, name) in [("capture", capture), ("reuse", reuse)] {
            if !is_custom_var_name(name) {
                self.error(format!("{path}.{key}"), "invalid variable name");
                valid = false;
            }
        }
        // A present `packet` counts as one kind even when it is null, as a
        // non-empty `json.RawMessage` does there.
        let kinds = usize::from(item.get("packet").is_some())
            + usize::from(rand > 0)
            + usize::from(!reuse.is_empty())
            + usize::from(transform.is_some());
        if kinds > 1 || (kinds == 0 && !capture.is_empty()) {
            self.error(path, "exactly one item kind must be set");
            valid = false;
        }
        if rand > MAX_HEADER_CUSTOM_RAND {
            self.error(
                format!("{path}.rand"),
                format!("rand is at most {MAX_HEADER_CUSTOM_RAND} bytes here"),
            );
            valid = false;
        }
        if rand_range.0 < 0 || rand_range.1 > 255 {
            self.error(format!("{path}.randRange"), "invalid randRange");
            valid = false;
        }
        let packet = match xray_byte_slice(item.get("packet"), kind) {
            Some(packet) => packet,
            None => {
                self.error(
                    format!("{path}.packet"),
                    "invalid packet or type (array, str, hex, base64)",
                );
                valid = false;
                Vec::new()
            }
        };
        valid.then(|| HeaderCustomItem {
            delay,
            rand,
            rand_range,
            packet,
            capture: capture.to_owned(),
            reuse: reuse.to_owned(),
            transform,
        })
    }

    /// A `CustomTransform`: a nonempty `op` over nonempty `args`.
    fn parse_header_custom_transform(
        &mut self,
        raw: &Value,
        path: &str,
    ) -> Option<HeaderCustomExpr> {
        if !raw.is_object() {
            self.error(path, "a header-custom transform must be an object or null");
            return None;
        }
        self.reject_unknown_fields(raw, path, &surface::HEADER_CUSTOM_TRANSFORM);
        let op = self.nullable_string_at(raw, "op", format!("{path}.op"))?;
        let args = match raw.get("args") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(args)) => args
                .iter()
                .enumerate()
                .map(|(i, arg)| self.parse_header_custom_arg(arg, &format!("{path}.args[{i}]")))
                .collect::<Vec<_>>()
                .into_iter()
                .collect::<Option<Vec<_>>>()?,
            Some(_) => {
                self.error(
                    format!("{path}.args"),
                    "transform args must be an array or null",
                );
                return None;
            }
        };
        if op.is_empty() {
            self.error(format!("{path}.op"), "transform op is required");
            return None;
        }
        if args.is_empty() {
            self.error(format!("{path}.args"), "transform args are required");
            return None;
        }
        Some(HeaderCustomExpr {
            op: op.to_owned(),
            args,
        })
    }

    /// A `CustomTransformArg`: exactly one of `bytes`, `u64`, `reuse`,
    /// `metadata` and `transform`.
    fn parse_header_custom_arg(&mut self, raw: &Value, path: &str) -> Option<HeaderCustomArg> {
        if !raw.is_object() {
            self.error(path, "a transform arg must be an object");
            return None;
        }
        self.reject_unknown_fields(raw, path, &surface::HEADER_CUSTOM_ARG);
        let kind = self.nullable_string_at(raw, "type", format!("{path}.type"));
        let reuse = self.nullable_string_at(raw, "reuse", format!("{path}.reuse"));
        let metadata = self.nullable_string_at(raw, "metadata", format!("{path}.metadata"));
        let u64 = match raw.get("u64") {
            None | Some(Value::Null) => Some(None),
            Some(value) => match value.as_u64() {
                Some(value) => Some(Some(value)),
                None => {
                    self.error(format!("{path}.u64"), "field `u64` must fit in u64");
                    None
                }
            },
        };
        let transform = match raw.get("transform") {
            None | Some(Value::Null) => Some(None),
            Some(value) => self
                .parse_header_custom_transform(value, &format!("{path}.transform"))
                .map(Some),
        };
        let (kind, reuse, metadata, u64, transform) = (kind?, reuse?, metadata?, u64?, transform?);
        let kinds = usize::from(raw.get("bytes").is_some())
            + usize::from(u64.is_some())
            + usize::from(!reuse.is_empty())
            + usize::from(!metadata.is_empty())
            + usize::from(transform.is_some());
        if kinds != 1 {
            self.error(path, "transform arg must set exactly one value");
            return None;
        }
        if raw.get("bytes").is_some() {
            return match xray_byte_slice(raw.get("bytes"), kind) {
                Some(bytes) => Some(HeaderCustomArg::Bytes(bytes)),
                None => {
                    self.error(
                        format!("{path}.bytes"),
                        "invalid bytes or type (array, str, hex, base64)",
                    );
                    None
                }
            };
        }
        if let Some(value) = u64 {
            return Some(HeaderCustomArg::U64(value));
        }
        if !reuse.is_empty() {
            if !is_custom_var_name(reuse) {
                self.error(format!("{path}.reuse"), "invalid variable name");
                return None;
            }
            return Some(HeaderCustomArg::Reuse(reuse.to_owned()));
        }
        if !metadata.is_empty() {
            return Some(HeaderCustomArg::Metadata(metadata.to_owned()));
        }
        transform.map(HeaderCustomArg::Transform)
    }

    /// Go's `Int32Range`: a JSON integer, or a range string such as `"-5-10"`;
    /// null is zero, and the two ends come back in order.
    fn go_int32_range(&mut self, raw: Option<&Value>, path: &str) -> Option<(i32, i32)> {
        let pair = match raw {
            None | Some(Value::Null) => Some((0, 0)),
            Some(Value::String(text)) => parse_xhttp_range_string(text),
            Some(value) => value
                .as_i64()
                .and_then(|value| i32::try_from(value).ok())
                .map(|value| (value, value)),
        };
        match pair {
            Some((left, right)) => Some((left.min(right), left.max(right))),
            None => {
                self.error(
                    path,
                    "invalid integer range, expected either string of form \"1-2\" or plain integer",
                );
                None
            }
        }
    }

    /// `XMC`: `hostname`, `password` and `profiles`. Absent or null settings
    /// read as `{}`, which has no profiles.
    fn parse_xmc_mask(&mut self, settings: &Value, settings_path: &str) -> Option<XmcMask> {
        let empty = Value::Object(Default::default());
        let settings = match settings {
            Value::Null => &empty,
            Value::Object(_) => settings,
            _ => {
                self.error(settings_path, "xmc settings must be an object or null");
                return None;
            }
        };
        self.reject_unknown_fields(settings, settings_path, &surface::XMC_MASK);
        let hostname = self.nullable_string_at(settings, "hostname", format!("{settings_path}.hostname"));
        let password = self.nullable_string_at(settings, "password", format!("{settings_path}.password"));
        let profiles = self.xmc_profiles(settings, &format!("{settings_path}.profiles"));
        let (hostname, password, profiles) = (hostname?, password?, profiles?);
        if profiles.is_empty() {
            self.error(
                format!("{settings_path}.profiles"),
                "minecraft profiles are required",
            );
            return None;
        }
        if password.is_empty() {
            self.error(format!("{settings_path}.password"), "empty password");
            return None;
        }
        // Xray-core takes a longer password and then fails every login.
        if password.len() > MAX_XMC_PASSWORD {
            self.error(
                format!("{settings_path}.password"),
                format!(
                    "an xmc password is at most {MAX_XMC_PASSWORD} bytes, which RSA-1024 carries beside the server's verify token"
                ),
            );
            return None;
        }
        Some(XmcMask {
            hostname: hostname.to_owned(),
            password: zeroize::Zeroizing::new(password.to_owned()),
            profiles,
        })
    }

    /// `profiles`: null or an array of profiles, a null entry read as an
    /// empty profile, which has no valid username.
    fn xmc_profiles(&mut self, settings: &Value, path: &str) -> Option<Vec<XmcProfile>> {
        let items = match settings.get("profiles") {
            None | Some(Value::Null) => return Some(Vec::new()),
            Some(Value::Array(items)) => items,
            Some(_) => {
                self.error(path, "xmc profiles must be an array or null");
                return None;
            }
        };
        let empty = Value::Object(Default::default());
        let mut profiles = Vec::with_capacity(items.len());
        let mut valid = true;
        for (i, item) in items.iter().enumerate() {
            let item_path = format!("{path}[{i}]");
            let item = match item {
                Value::Null => &empty,
                Value::Object(_) => item,
                _ => {
                    self.error(item_path, "an xmc profile must be an object or null");
                    valid = false;
                    continue;
                }
            };
            match self.xmc_profile(item, &item_path) {
                Some(profile) => profiles.push(profile),
                None => valid = false,
            }
        }
        valid.then_some(profiles)
    }

    /// `XMCProfile.Build`.
    fn xmc_profile(&mut self, profile: &Value, path: &str) -> Option<XmcProfile> {
        self.reject_unknown_fields(profile, path, &surface::XMC_PROFILE);
        let field = |parser: &mut Self, key: &str| {
            parser
                .nullable_string_at(profile, key, format!("{path}.{key}"))
                .map(str::to_owned)
        };
        let username = field(self, "username");
        let uuid = field(self, "uuid");
        let textures_value = field(self, "texturesValue");
        let textures_signature = field(self, "texturesSignature");
        let (username, uuid, textures_value, textures_signature) =
            (username?, uuid?, textures_value?, textures_signature?);
        let name_valid = (3..=16).contains(&username.len())
            && username
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
        if !name_valid {
            self.error(
                format!("{path}.username"),
                format!("invalid minecraft profile username: {username:?}"),
            );
            return None;
        }
        let Some(uuid) = crate::xray_uuid::parse_google(&uuid) else {
            self.error(format!("{path}.uuid"), "invalid minecraft profile UUID");
            return None;
        };
        if textures_value.is_empty() || textures_signature.is_empty() {
            self.error(path, "incomplete minecraft profile textures");
            return None;
        }
        let mut uuid_bytes = [0u8; 16];
        uuid_bytes.copy_from_slice(uuid.as_bytes());
        Some(XmcProfile {
            username,
            uuid: uuid_bytes,
            textures_value,
            textures_signature,
        })
    }

    /// The settings of a `sudoku` mask, TCP or UDP. Xray-core leaves an
    /// unknown `ascii` mode or a malformed custom table to fail every dial;
    /// here they fail the configuration.
    fn parse_sudoku_mask(&mut self, settings: &Value, settings_path: &str) -> Option<SudokuMask> {
        if settings.is_null() {
            return Some(SudokuMask::default());
        }
        let Some(settings) = settings.as_object() else {
            self.error(settings_path, "sudoku settings must be an object or null");
            return None;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::SUDOKU_MASK);
        let string = |parser: &mut Self, key: &str| {
            parser
                .nullable_string_at(&settings, key, format!("{settings_path}.{key}"))
                .map(str::to_owned)
        };
        let password = string(self, "password");
        let ascii = string(self, "ascii");
        let custom_table = string(self, "customTable");
        let legacy_custom_table = string(self, "custom_table");
        let custom_tables = self.sudoku_tables(&settings, "customTables", settings_path);
        let legacy_custom_tables = self.sudoku_tables(&settings, "custom_tables", settings_path);
        let padding_min =
            self.nullable_u32_at(&settings, "paddingMin", format!("{settings_path}.paddingMin"));
        let legacy_padding_min =
            self.nullable_u32_at(&settings, "padding_min", format!("{settings_path}.padding_min"));
        let padding_max =
            self.nullable_u32_at(&settings, "paddingMax", format!("{settings_path}.paddingMax"));
        let legacy_padding_max =
            self.nullable_u32_at(&settings, "padding_max", format!("{settings_path}.padding_max"));
        // The camelCase field wins unless it is empty or zero, as in Build.
        let either = |value: String, legacy: String| if value.is_empty() { legacy } else { value };
        let either_list =
            |value: Vec<String>, legacy: Vec<String>| if value.is_empty() { legacy } else { value };
        let either_u32 = |value: u32, legacy: u32| if value == 0 { legacy } else { value };
        let mask = SudokuMask {
            password: zeroize::Zeroizing::new(password?),
            ascii: ascii?,
            custom_table: either(custom_table?, legacy_custom_table?),
            custom_tables: either_list(custom_tables?, legacy_custom_tables?),
            padding_min: either_u32(padding_min?, legacy_padding_min?),
            padding_max: either_u32(padding_max?, legacy_padding_max?),
        };
        let mut valid = true;
        let ascii_mode = match mask.ascii.trim().to_lowercase().as_str() {
            "" | "entropy" | "prefer_entropy" => false,
            "ascii" | "prefer_ascii" => true,
            _ => {
                self.error(
                    format!("{settings_path}.ascii"),
                    "sudoku ascii is entropy, prefer_entropy, ascii or prefer_ascii",
                );
                valid = false;
                false
            }
        };
        // ASCII mode never reads the custom tables.
        if !ascii_mode {
            let tables: Vec<&str> = if mask.custom_tables.is_empty() {
                vec![&mask.custom_table]
            } else {
                mask.custom_tables.iter().map(String::as_str).collect()
            };
            for table in tables {
                let cleaned = table.trim().to_lowercase().replace(' ', "");
                let count = |wanted| cleaned.chars().filter(|&c| c == wanted).count();
                if !cleaned.is_empty()
                    && (cleaned.len() != 8 || count('x') != 2 || count('p') != 2 || count('v') != 4)
                {
                    self.error(
                        format!("{settings_path}.customTable"),
                        "a sudoku custom table is 8 characters: 2 x, 2 p and 4 v",
                    );
                    valid = false;
                }
            }
        }
        valid.then_some(mask)
    }

    /// A list of custom tables: null or an array of strings, a null entry
    /// read as empty, as Go reads `[]string`.
    fn sudoku_tables(&mut self, settings: &Value, key: &str, path: &str) -> Option<Vec<String>> {
        match settings.get(key) {
            None | Some(Value::Null) => Some(Vec::new()),
            Some(Value::Array(items)) => items
                .iter()
                .enumerate()
                .map(|(i, item)| match item {
                    Value::Null => Some(String::new()),
                    Value::String(table) => Some(table.clone()),
                    _ => {
                        self.error(format!("{path}.{key}[{i}]"), "must be a string");
                        None
                    }
                })
                .collect::<Vec<_>>()
                .into_iter()
                .collect(),
            Some(_) => {
                self.error(
                    format!("{path}.{key}"),
                    "must be an array of strings or null",
                );
                None
            }
        }
    }

    fn parse_salamander_mask(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Option<SalamanderMask> {
        let Some(settings) = settings.as_object() else {
            self.error(settings_path, "salamander mask settings must be an object");
            return None;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::SALAMANDER);
        let password = self
            .optional_string_at(&settings, "password", format!("{settings_path}.password"))
            .unwrap_or("")
            .to_owned();
        if !(4..=4096).contains(&password.len()) {
            self.error(
                format!("{settings_path}.password"),
                "salamander password must be 4..=4096 UTF-8 bytes",
            );
            return None;
        }
        let gecko_packet_size = match settings.get("packetSize") {
            None | Some(Value::Null) => None,
            Some(value) => match parse_fragment_range_value(Some(value)) {
                Some(range) if range.to > 0 => {
                    if range.from < 1 || range.from > range.to || range.to > 2048 {
                        self.error(
                            format!("{settings_path}.packetSize"),
                            "salamander packetSize selects Gecko with 1 <= from <= to <= 2048",
                        );
                        return None;
                    }
                    Some(range)
                }
                _ => None,
            },
        };
        Some(SalamanderMask {
            password: zeroize::Zeroizing::new(password),
            gecko_packet_size,
        })
    }

    fn parse_udp_noise(
        &mut self,
        settings: &Value,
        settings_path: &str,
        before_salamander: bool,
    ) -> Option<UdpNoiseSettings> {
        let Some(settings) = settings.as_object() else {
            self.error(settings_path, "noise mask settings must be an object");
            return None;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::UDP_NOISE);
        // Xray-core runs a nonempty script in Lua instead of the items.
        if settings
            .get("script")
            .is_some_and(|script| script.as_str() != Some(""))
        {
            self.error(
                format!("{settings_path}.script"),
                "a noise script runs Lua, which is not supported yet",
            );
        }
        let reset_secs = self
            .fragment_range(settings.get("reset"), &format!("{settings_path}.reset"))?;
        let items = match settings.get("noise") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) if items.len() <= 16 => {
                let mut result = Vec::new();
                for (i, item) in items.iter().enumerate() {
                    let p = format!("{settings_path}.noise[{i}]");
                    if !item.is_object() {
                        self.error(p, "noise item must be an object");
                        continue;
                    }
                    self.reject_unknown_fields(item, &p, &surface::UDP_NOISE_ITEM);
                    let random_length =
                        self.fragment_range(item.get("rand"), &format!("{p}.rand"))?;
                    let random_bytes = if item.get("randRange").is_none_or(Value::is_null) {
                        FragmentRange { from: 0, to: 255 }
                    } else {
                        self.fragment_range(item.get("randRange"), &format!("{p}.randRange"))?
                    };
                    let delay_ms =
                        self.fragment_range(item.get("delay"), &format!("{p}.delay"))?;
                    if random_length.to > 0 && item.get("packet").is_some() {
                        self.error(&p, "packet and nonzero rand cannot be combined");
                    }
                    // Xray-core skips randRange's bounds for an `exp` item.
                    let exp = item
                        .get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|kind| crate::go_lowercase(kind) == "exp");
                    if exp {
                        let segments = self.noise_exp(item.get("packet"), &p)?;
                        let length = segments.iter().map(NoiseSegment::max_len).sum::<usize>();
                        if length > 4096 || delay_ms.to > 1000 {
                            self.error(&p, "an exp noise packet takes at most 4096 bytes here, and delay 0..1000 milliseconds");
                        }
                        result.push(UdpNoiseItem {
                            packet: Vec::new(),
                            random_length: FragmentRange::default(),
                            random_bytes,
                            delay_ms,
                            segments,
                        });
                        continue;
                    }
                    let packet = self.noise_packet(item.get("packet"), item.get("type"), &p)?;
                    if random_length.to > 4096
                        || packet.len() > 4096
                        || random_bytes.to > 255
                        || delay_ms.to > 1000
                    {
                        self.error(&p, "noise supports 0..4096 bytes, randRange 0..255 and delay 0..1000 milliseconds");
                    }
                    result.push(UdpNoiseItem {
                        packet,
                        random_length,
                        random_bytes,
                        delay_ms,
                        segments: Vec::new(),
                    });
                }
                result
            }
            _ => {
                self.error(
                    format!("{settings_path}.noise"),
                    "noise must be an array of at most 16 items",
                );
                return None;
            }
        };
        if items.iter().map(|i| i.delay_ms.to as u64).sum::<u64>() > 10_000 {
            self.error(settings_path, "total noise delay must not exceed 10 seconds");
        }
        Some(UdpNoiseSettings {
            items,
            reset_secs,
            before_salamander,
        })
    }

    fn noise_packet(
        &mut self,
        packet: Option<&Value>,
        kind: Option<&Value>,
        path: &str,
    ) -> Option<Vec<u8>> {
        let kind = match kind {
            None | Some(Value::Null) => "",
            Some(Value::String(s)) => s,
            _ => {
                self.error(path, "noise type must be a string");
                return None;
            }
        };
        let packet = packet.unwrap_or(&Value::Null);
        let result = match kind.to_ascii_lowercase().as_str() {
            "" | "array" => match packet {
                Value::Null => Some(Vec::new()),
                Value::Array(items) => items
                    .iter()
                    .map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                    .collect(),
                Value::String(s) => {
                    use base64::{engine::general_purpose::STANDARD, Engine as _};
                    STANDARD.decode(s.replace(['\r', '\n'], "")).ok()
                }
                _ => None,
            },
            "str" => packet.as_str().map(|s| s.as_bytes().to_vec()),
            "base64" => packet.as_str().and_then(|s| {
                use base64::{engine::general_purpose::STANDARD, Engine as _};
                STANDARD.decode(s.replace(['\r', '\n'], "")).ok()
            }),
            // Go's `hex.DecodeString`, which takes no sign.
            "hex" => packet.as_str().and_then(|s| decode_hex(s)),
            _ => None,
        };
        if result.is_none() {
            self.error(
                format!("{path}.packet"),
                "invalid noise packet or type (array, str, hex, base64, exp)",
            );
        }
        result
    }

    /// The segments of an `exp` item's packet, which must be a string.
    fn noise_exp(&mut self, packet: Option<&Value>, path: &str) -> Option<Vec<NoiseSegment>> {
        let path = format!("{path}.packet");
        let Some(Value::String(exp)) = packet else {
            self.error(path, "the packet of an exp noise item must be a string");
            return None;
        };
        parse_noise_exp(exp)
            .map_err(|message| self.error(path, message))
            .ok()
    }

    fn parse_xdns_mask(&mut self, settings: &Value, settings_path: &str) -> Option<XdnsMask> {
        let Some(settings) = settings.as_object() else {
            self.error(settings_path, "xdns mask settings must be an object");
            return None;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::XDNS_MASK);
        let domains = self.xdns_domains(&settings, settings_path)?;
        let resolvers = self.xdns_resolvers(&settings, settings_path)?;
        let extra_poll = match self
            .go_i32_at(&settings, "extraPoll", format!("{settings_path}.extraPoll"))
        {
            Some(value @ 0..=3) => value as u8,
            Some(_) => {
                self.error(
                    format!("{settings_path}.extraPoll"),
                    "extraPoll must be 0 to 3",
                );
                return None;
            }
            None => return None,
        };
        // Xray-core builds these empty and fails every dial.
        if domains.is_empty() {
            self.error(format!("{settings_path}.domains"), "xdns needs a domain name");
            return None;
        }
        if resolvers.is_empty() {
            self.error(
                format!("{settings_path}.resolvers"),
                "xdns needs a resolver address",
            );
            return None;
        }
        Some(XdnsMask {
            domains,
            resolvers,
            extra_poll,
        })
    }

    /// `domains`: one entry per name, each name read as `NewDomain` reads
    /// it.
    fn xdns_domains(&mut self, settings: &Value, path: &str) -> Option<Vec<XdnsDomain>> {
        let entries = match settings.get("domains") {
            None | Some(Value::Null) => return Some(Vec::new()),
            Some(Value::Array(entries)) => entries,
            Some(_) => {
                self.error(format!("{path}.domains"), "xdns domains must be an array");
                return None;
            }
        };
        let mut domains = Vec::new();
        let mut valid = true;
        for (i, entry) in entries.iter().enumerate() {
            let path = format!("{path}.domains[{i}]");
            if !entry.is_object() {
                self.error(path, "an xdns domain must be an object");
                valid = false;
                continue;
            }
            self.reject_unknown_fields(entry, &path, &surface::XDNS_DOMAIN);
            let Some(entries) =
                self.string_list(entry.get("names"), &format!("{path}.names"))
            else {
                valid = false;
                continue;
            };
            let names = entries.unwrap_or_default();
            let (Some(len_limit), Some(label_limit), Some(edns0)) = (
                self.go_i32_at(entry, "lenLimit", format!("{path}.lenLimit")),
                self.go_i32_at(entry, "labelLimit", format!("{path}.labelLimit")),
                self.go_i32_at(entry, "edns0", format!("{path}.edns0")),
            ) else {
                valid = false;
                continue;
            };
            let Some(types) = self.xdns_types(entry, &format!("{path}.types")) else {
                valid = false;
                continue;
            };
            let len_limit = if len_limit == 0 { 255 } else { len_limit };
            let label_limit = if label_limit == 0 { 63 } else { label_limit };
            // Go keeps the low 16 bits of a size.
            let edns0 = edns0 as u16;
            for (j, name) in names.into_iter().enumerate() {
                if let Err(message) =
                    check_xdns_domain(name.text, len_limit, label_limit, edns0)
                {
                    self.error(format!("{path}.names[{j}]"), message);
                    valid = false;
                    continue;
                }
                domains.push(XdnsDomain {
                    name: name.text.to_owned(),
                    len_limit,
                    label_limit,
                    types: types.clone(),
                    edns0,
                });
            }
        }
        valid.then_some(domains)
    }

    /// `types`: record types, each kept to 16 bits as Go converts it. Xray
    /// reads them only at dial, where one it does not know fails every
    /// dial; here it is refused.
    fn xdns_types(&mut self, entry: &Value, path: &str) -> Option<Vec<u16>> {
        let items = match entry.get("types") {
            None | Some(Value::Null) => return Some(Vec::new()),
            Some(Value::Array(items)) => items,
            Some(_) => {
                self.error(path, "xdns types must be an array of numbers");
                return None;
            }
        };
        let mut types = Vec::with_capacity(items.len());
        for (i, item) in items.iter().enumerate() {
            let value = match item {
                Value::Null => Some(0),
                _ => item.as_i64().and_then(|value| i32::try_from(value).ok()),
            };
            match value.map(|value| value as u16) {
                Some(qtype @ (1 | 5 | 16 | 28)) => types.push(qtype),
                Some(_) => {
                    self.error(
                        format!("{path}[{i}]"),
                        "xdns record types are A (1), CNAME (5), TXT (16) and AAAA (28)",
                    );
                    return None;
                }
                None => {
                    self.error(format!("{path}[{i}]"), "must be a 32-bit integer");
                    return None;
                }
            }
        }
        Some(types)
    }

    /// `resolvers`: every address of every entry. `worker` is read and, as
    /// Xray reads it, only DNS over HTTPS would use it.
    fn xdns_resolvers(&mut self, settings: &Value, path: &str) -> Option<Vec<XdnsResolver>> {
        let entries = match settings.get("resolvers") {
            None | Some(Value::Null) => return Some(Vec::new()),
            Some(Value::Array(entries)) => entries,
            Some(_) => {
                self.error(format!("{path}.resolvers"), "xdns resolvers must be an array");
                return None;
            }
        };
        let mut resolvers = Vec::new();
        let mut valid = true;
        for (i, entry) in entries.iter().enumerate() {
            let path = format!("{path}.resolvers[{i}]");
            if !entry.is_object() {
                self.error(path, "an xdns resolver must be an object");
                valid = false;
                continue;
            }
            self.reject_unknown_fields(entry, &path, &surface::XDNS_RESOLVER);
            for key in ["tlsConfig", "quicConfig"] {
                if entry.get(key).is_some_and(|value| !value.is_null()) {
                    self.error(
                        format!("{path}.{key}"),
                        "tlsConfig and quicConfig are for DNS over HTTPS resolvers, which DMcore does not support yet",
                    );
                    valid = false;
                }
            }
            if self
                .go_i32_at(entry, "worker", format!("{path}.worker"))
                .is_none()
            {
                valid = false;
            }
            let Some(addrs) =
                self.string_list(entry.get("addrs"), &format!("{path}.addrs"))
            else {
                valid = false;
                continue;
            };
            for (j, addr) in addrs.unwrap_or_default().iter().enumerate() {
                match resolver_address(addr.text) {
                    Ok(resolver) => resolvers.push(resolver),
                    Err(message) => {
                        self.error(format!("{path}.addrs[{j}]"), message);
                        valid = false;
                    }
                }
            }
        }
        valid.then_some(resolvers)
    }

    fn parse_realm_mask(&mut self, settings: &Value, settings_path: &str) -> Option<RealmMask> {
        let Some(settings) = settings.as_object() else {
            self.error(settings_path, "realm mask settings must be an object");
            return None;
        };
        let settings = Value::Object(settings.clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::REALM_MASK);
        let url = self
            .nullable_string_at(&settings, "url", format!("{settings_path}.url"))
            .map(ToOwned::to_owned);
        let stun_servers =
            self.go_string_list_at(&settings, "stunServers", format!("{settings_path}.stunServers"));
        let tls_path = format!("{settings_path}.tlsConfig");
        let tls = match settings.get("tlsConfig") {
            None | Some(Value::Null) => Some(None),
            Some(value) if value.is_object() => {
                self.parse_tls_settings(value, &tls_path).map(Some)
            }
            Some(_) => {
                self.error(&tls_path, "realm tlsConfig must be an object or null");
                None
            }
        };
        let ip_mode = self
            .nullable_string_at(&settings, "ipMode", format!("{settings_path}.ipMode"))
            .map(|mode| match crate::go_lowercase(mode).as_ref() {
                "v4" => RealmIpMode::V4,
                "v6" => RealmIpMode::V6,
                // Xray-core reads anything else as dual.
                _ => RealmIpMode::Dual,
            });
        let port_mapping = self.realm_port_mapping(&settings, &format!("{settings_path}.portMapping"));
        let (url, stun_servers, tls, ip_mode, port_mapping) =
            (url?, stun_servers?, tls?, ip_mode?, port_mapping?);
        let url_path = format!("{settings_path}.url");
        let endpoint = match realm_url(&url) {
            Ok(endpoint) => endpoint,
            Err(message) => {
                self.error(url_path, message);
                return None;
            }
        };
        let stun_path = format!("{settings_path}.stunServers");
        if stun_servers.is_empty() {
            self.error(&stun_path, "realm needs stunServers");
            return None;
        }
        let mut servers = Vec::with_capacity(stun_servers.len());
        for (j, server) in stun_servers.iter().enumerate() {
            match stun_server(server) {
                Ok(server) => servers.push(server),
                Err(message) => self.error(format!("{stun_path}[{j}]"), message),
            }
        }
        if servers.len() != stun_servers.len() {
            return None;
        }
        Some(RealmMask {
            scheme: endpoint.scheme,
            host: endpoint.host,
            port_text: endpoint.port_text,
            port: endpoint.port,
            token: endpoint.token,
            id: endpoint.id,
            stun_servers: servers,
            tls,
            ip_mode,
            port_mapping,
        })
    }

    /// `portMapping`, decoded into Xray-core's `realm.PortMapping`.
    fn realm_port_mapping(
        &mut self,
        settings: &Value,
        path: &str,
    ) -> Option<Option<RealmPortMapping>> {
        let mapping = match settings.get("portMapping") {
            None | Some(Value::Null) => return Some(None),
            Some(mapping) if mapping.is_object() => mapping,
            Some(_) => {
                self.error(path, "realm portMapping must be an object or null");
                return None;
            }
        };
        self.reject_unknown_fields(mapping, path, &surface::REALM_PORT_MAPPING);
        let enabled = self.go_bool_at(mapping, "enabled", format!("{path}.enabled"));
        let timeout = self.go_i64_at(mapping, "timeout", format!("{path}.timeout"));
        let lifetime = self.go_i64_at(mapping, "lifetime", format!("{path}.lifetime"));
        Some(Some(RealmPortMapping {
            enabled: enabled?,
            timeout: timeout?,
            lifetime: lifetime?,
        }))
    }

    fn parse_xicmp_mask(&mut self, settings: &Value, settings_path: &str) -> Option<XicmpMask> {
        // Absent settings read as `{}`, as for every mask.
        let settings = match settings {
            Value::Null => return Some(XicmpMask::default()),
            settings if settings.is_object() => settings,
            _ => {
                self.error(settings_path, "xicmp mask settings must be an object");
                return None;
            }
        };
        let settings = Value::Object(settings.as_object().unwrap().clone());
        self.reject_unknown_fields(&settings, settings_path, &surface::XICMP_MASK);
        let dgram = self
            .go_bool_at(&settings, "dgram", format!("{settings_path}.dgram"))?;
        let ips = self.go_string_list_at(&settings, "ips", format!("{settings_path}.ips"))?;
        let mut addresses = Vec::with_capacity(ips.len());
        for (j, ip) in ips.iter().enumerate() {
            match netip_addr(ip) {
                Some(address) => addresses.push(address),
                None => self.error(
                    format!("{settings_path}.ips[{j}]"),
                    format!("xicmp ips are IP addresses, not {ip:?}"),
                ),
            }
        }
        (addresses.len() == ips.len()).then_some(XicmpMask {
            dgram,
            ips: addresses,
        })
    }

    /// Parses the supported stream-wide `finalmask.quicParams` subset.
    fn parse_quic_params(
        &mut self,
        params: &Value,
        quic_path: &str,
        network: StreamNetwork,
        is_quic: bool,
    ) -> Option<QuicParamsSettings> {
        let Some(params) = params.as_object() else {
            self.error(quic_path, "quicParams must be an object or null");
            return None;
        };
        let params = Value::Object(params.clone());
        self.reject_unknown_fields(&params, quic_path, &surface::QUIC_PARAMS);

        // Go's encoding/json treats null for scalar struct fields as their
        // existing zero value. The nullable helpers below preserve that rule.
        let congestion = match crate::go_lowercase(
            self.nullable_string_at(&params, "congestion", format!("{quic_path}.congestion"))?,
        )
        .as_ref()
        {
            "" => QuicCongestion::Default,
            "brutal" => QuicCongestion::Brutal,
            "reno" => QuicCongestion::Reno,
            "bbr" => QuicCongestion::Bbr,
            "force-brutal" => QuicCongestion::ForceBrutal,
            unsupported => {
                self.error(
                    format!("{quic_path}.congestion"),
                    format!("unsupported QUIC congestion control `{unsupported}`"),
                );
                return None;
            }
        };
        // Xray-core accepts every profile wherever quicParams goes; its
        // Hysteria and XHTTP H3 dialers run them all.
        let bbr_profile = match crate::go_lowercase(
            self.nullable_string_at(&params, "bbrProfile", format!("{quic_path}.bbrProfile"))?,
        )
        .as_ref()
        {
            "" | "standard" => QuicBbrProfile::Standard,
            "conservative" => QuicBbrProfile::Conservative,
            "aggressive" => QuicBbrProfile::Aggressive,
            unsupported => {
                self.error(
                    format!("{quic_path}.bbrProfile"),
                    format!("unsupported QUIC BBR profile `{unsupported}`"),
                );
                return None;
            }
        };

        let brutal_up_bytes_per_sec = self.quic_bandwidth_at(&params, "brutalUp", quic_path)?;
        let brutal_down_bytes_per_sec =
            self.quic_bandwidth_at(&params, "brutalDown", quic_path)?;
        if brutal_up_bytes_per_sec > 0 && brutal_up_bytes_per_sec < 65_536 {
            self.error(
                format!("{quic_path}.brutalUp"),
                "brutalUp must be at least 65536 bytes per second",
            );
        }
        if brutal_down_bytes_per_sec > 0 && brutal_down_bytes_per_sec < 65_536 {
            self.error(
                format!("{quic_path}.brutalDown"),
                "brutalDown must be at least 65536 bytes per second",
            );
        }
        if congestion == QuicCongestion::ForceBrutal && brutal_up_bytes_per_sec == 0 {
            self.error(
                format!("{quic_path}.congestion"),
                "force-brutal requires nonzero brutalUp",
            );
        }
        if is_quic && network == StreamNetwork::Xhttp && congestion == QuicCongestion::Brutal {
            self.error(
                format!("{quic_path}.congestion"),
                "congestion `brutal` follows the rate a Hysteria server announces, and Xray's XHTTP dialer panics on it; use bbr, reno or force-brutal",
            );
        }

        let udp_hop = self.parse_quic_udp_hop(&params, quic_path, is_quic)?;
        let init_stream_receive_window =
            self.quic_u64_at(&params, "initStreamReceiveWindow", quic_path)?;
        let max_stream_receive_window =
            self.quic_u64_at(&params, "maxStreamReceiveWindow", quic_path)?;
        let init_connection_receive_window =
            self.quic_u64_at(&params, "initConnectionReceiveWindow", quic_path)?;
        let max_connection_receive_window =
            self.quic_u64_at(&params, "maxConnectionReceiveWindow", quic_path)?;
        for (key, value) in [
            ("initStreamReceiveWindow", init_stream_receive_window),
            ("maxStreamReceiveWindow", max_stream_receive_window),
            (
                "initConnectionReceiveWindow",
                init_connection_receive_window,
            ),
            (
                "maxConnectionReceiveWindow",
                max_connection_receive_window,
            ),
        ] {
            if value > 0 && value < 16_384 {
                self.error(
                    format!("{quic_path}.{key}"),
                    format!("{key} must be at least 16384"),
                );
            }
        }

        let max_idle_timeout_secs = self.quic_i64_at(&params, "maxIdleTimeout", quic_path)?;
        if max_idle_timeout_secs != 0 && !(4..=120).contains(&max_idle_timeout_secs) {
            self.error(
                format!("{quic_path}.maxIdleTimeout"),
                "maxIdleTimeout must be zero or between 4 and 120 seconds",
            );
        }
        let keep_alive_period_secs = self.quic_i64_at(&params, "keepAlivePeriod", quic_path)?;
        if keep_alive_period_secs != 0 && !(2..=60).contains(&keep_alive_period_secs) {
            self.error(
                format!("{quic_path}.keepAlivePeriod"),
                "keepAlivePeriod must be zero or between 2 and 60 seconds",
            );
        }
        let max_incoming_streams = self.quic_i64_at(&params, "maxIncomingStreams", quic_path)?;
        if max_incoming_streams != 0 && max_incoming_streams < 8 {
            self.error(
                format!("{quic_path}.maxIncomingStreams"),
                "maxIncomingStreams must be zero or at least 8",
            );
        }

        Some(QuicParamsSettings {
            congestion,
            bbr_profile,
            brutal_up_bytes_per_sec,
            brutal_down_bytes_per_sec,
            udp_hop,
            init_stream_receive_window,
            max_stream_receive_window,
            init_connection_receive_window,
            max_connection_receive_window,
            max_idle_timeout_secs,
            keep_alive_period_secs,
            disable_path_mtu_discovery: self.quic_bool_at(
                &params,
                "disablePathMTUDiscovery",
                quic_path,
            )?,
            max_incoming_streams,
            disable_chrome_parrot: self.quic_bool_at(&params, "disableChromeParrot", quic_path)?,
            disable_gso: self.quic_bool_at(&params, "disableGSO", quic_path)?,
            disable_stateless_reset: self.quic_bool_at(
                &params,
                "disableStatelessReset",
                quic_path,
            )?,
            brutal_disable_loss_compensation: self.quic_bool_at(
                &params,
                "brutalDisableLossCompensation",
                quic_path,
            )?,
            debug: self.quic_bool_at(&params, "debug", quic_path)?,
        })
    }

    fn quic_bandwidth_at(
        &mut self,
        quic: &Value,
        key: &str,
        quic_path: &str,
    ) -> Option<u64> {
        let Some(raw) = quic.get(key) else {
            return Some(0);
        };
        let value = match raw {
            Value::Null => return Some(0),
            Value::String(value) => value,
            _ => {
                self.error(
                    format!("{quic_path}.{key}"),
                    format!("field `{key}` must be a bandwidth string or null"),
                );
                return None;
            }
        };
        match parse_quic_bandwidth(value) {
            Ok(bytes_per_sec) => Some(bytes_per_sec),
            Err(message) => {
                self.error(format!("{quic_path}.{key}"), message);
                None
            }
        }
    }

    fn parse_quic_udp_hop(
        &mut self,
        quic: &Value,
        quic_path: &str,
        is_quic: bool,
    ) -> Option<QuicUdpHopSettings> {
        let Some(udp_hop) = quic.get("udpHop") else {
            return Some(QuicUdpHopSettings::default());
        };
        if udp_hop.is_null() {
            return Some(QuicUdpHopSettings::default());
        }
        let udp_hop_path = format!("{quic_path}.udpHop");
        // Only QUIC carriers use quicParams; pointing others at the udphop
        // mask, which they reject, would trade a no-op for a parse error.
        if is_quic {
            self.warning(&udp_hop_path, "legacy udpHop: migrate to finalmask.udp udphop with mode=intervalLocal,intervalRemote and remotePorts");
        } else {
            self.warning(&udp_hop_path, "legacy udpHop has no effect: UDP hopping applies only to Hysteria and XHTTP with exact h3 ALPN");
        }
        self.parse_udp_hop_fields(udp_hop, &udp_hop_path, "ports")
    }

    fn parse_udp_hop_fields(
        &mut self,
        udp_hop: &Value,
        udp_hop_path: &str,
        ports_key: &str,
    ) -> Option<QuicUdpHopSettings> {
        if !udp_hop.is_object() {
            self.error(udp_hop_path, "udpHop must be an object or null");
            return None;
        }
        if ports_key == "ports" {
            self.reject_unknown_fields(udp_hop, udp_hop_path, &surface::UDP_HOP);
        }

        let ports = match udp_hop.get(ports_key) {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Number(number)) => match number.as_u64() {
                Some(0) => Vec::new(),
                Some(port) if port <= u16::MAX as u64 => vec![port as u16],
                _ => {
                    self.error(
                        format!("{udp_hop_path}.{ports_key}"),
                        "udpHop ports must be 0 or a port in 1..=65535",
                    );
                    return None;
                }
            },
            Some(Value::String(ports)) => match parse_quic_udp_hop_ports(ports) {
                Ok(ports) => ports,
                Err(message) => {
                    self.error(format!("{udp_hop_path}.{ports_key}"), message);
                    return None;
                }
            },
            Some(_) => {
                self.error(
                    format!("{udp_hop_path}.{ports_key}"),
                    "udpHop ports must be an integer, comma-separated string, or null",
                );
                return None;
            }
        };

        let interval = match udp_hop.get("interval") {
            None | Some(Value::Null) => QuicIntervalRange::default(),
            Some(raw) => {
                let range = if let Some(value) = raw.as_i64() {
                    i32::try_from(value).ok().map(|value| (value, value))
                } else if let Some(value) = raw.as_str() {
                    parse_xhttp_range_string(value)
                } else {
                    None
                };
                let Some((left, right)) = range else {
                    self.error(
                        format!("{udp_hop_path}.interval"),
                        "udpHop interval must be an i32, i32 range string, or null",
                    );
                    return None;
                };
                QuicIntervalRange {
                    from: left.min(right),
                    to: left.max(right),
                }
            }
        };
        if (interval.from != 0 && interval.from < 5) || (interval.to != 0 && interval.to < 5) {
            self.error(
                format!("{udp_hop_path}.interval"),
                "udpHop interval bounds must be zero or at least 5 seconds",
            );
        }

        // The legacy `quicParams.udpHop` hops the local socket and the
        // remote port together when it has ports; a mask's `mode` sets its
        // own.
        let hops = !ports.is_empty();
        Some(QuicUdpHopSettings {
            ports,
            interval,
            local: hops,
            remote: hops,
            remote_once: false,
            remote_ips: Vec::new(),
        })
    }

    fn quic_u64_at(&mut self, quic: &Value, key: &str, quic_path: &str) -> Option<u64> {
        match quic.get(key) {
            None | Some(Value::Null) => Some(0),
            Some(raw) => match raw.as_u64() {
                Some(value) => Some(value),
                None => {
                    self.error(
                        format!("{quic_path}.{key}"),
                        format!("field `{key}` must fit in u64"),
                    );
                    None
                }
            },
        }
    }

    fn quic_i64_at(&mut self, quic: &Value, key: &str, quic_path: &str) -> Option<i64> {
        match quic.get(key) {
            None | Some(Value::Null) => Some(0),
            Some(raw) => match raw.as_i64() {
                Some(value) => Some(value),
                None => {
                    self.error(
                        format!("{quic_path}.{key}"),
                        format!("field `{key}` must fit in i64"),
                    );
                    None
                }
            },
        }
    }

    fn quic_bool_at(&mut self, quic: &Value, key: &str, quic_path: &str) -> Option<bool> {
        match quic.get(key) {
            None | Some(Value::Null) => Some(false),
            Some(Value::Bool(value)) => Some(*value),
            Some(_) => {
                self.error(
                    format!("{quic_path}.{key}"),
                    format!("field `{key}` must be a boolean or null"),
                );
                None
            }
        }
    }

    fn parse_sockopt(&mut self, sockopt: &Value, sockopt_path: &str) -> Option<SocketOptions> {
        let Some(sockopt) = sockopt.as_object() else {
            self.error(sockopt_path, "sockopt must be an object");
            return None;
        };
        let sockopt = Value::Object(sockopt.clone());
        self.reject_unknown_fields(&sockopt, sockopt_path, &surface::SOCKOPT);
        let mut out = SocketOptions::default();
        out.mark = self
            .optional_i32_at(&sockopt, "mark", format!("{sockopt_path}.mark"))
            .unwrap_or(0);
        out.tcp_fast_open = self
            .optional_i32_at(&sockopt, "tcpFastOpen", format!("{sockopt_path}.tcpFastOpen"))
            .unwrap_or(0);
        out.tproxy = match self
            .optional_string_at(&sockopt, "tproxy", format!("{sockopt_path}.tproxy"))
            .unwrap_or("off")
        {
            "off" => TproxyMode::Off,
            "tproxy" => TproxyMode::Tproxy,
            "redirect" => TproxyMode::Redirect,
            other => {
                self.error(
                    format!("{sockopt_path}.tproxy"),
                    format!("unknown sockopt tproxy `{other}`"),
                );
                return None;
            }
        };
        out.domain_strategy = parse_domain_strategy(
            self.optional_string_at(&sockopt, "domainStrategy", format!("{sockopt_path}.domainStrategy")),
        );
        out.tcp_keep_alive_interval = self
            .optional_i32_at(&sockopt, "tcpKeepAliveInterval", format!("{sockopt_path}.tcpKeepAliveInterval"))
            .unwrap_or(0);
        out.tcp_keep_alive_idle = self
            .optional_i32_at(&sockopt, "tcpKeepAliveIdle", format!("{sockopt_path}.tcpKeepAliveIdle"))
            .unwrap_or(0);
        out.tcp_congestion = self
            .optional_string_at(&sockopt, "tcpCongestion", format!("{sockopt_path}.tcpCongestion"))
            .unwrap_or("")
            .to_owned();
        out.tcp_window_clamp = self
            .optional_i32_at(&sockopt, "tcpWindowClamp", format!("{sockopt_path}.tcpWindowClamp"))
            .unwrap_or(0);
        out.tcp_max_seg = self
            .optional_i32_at(&sockopt, "tcpMaxSeg", format!("{sockopt_path}.tcpMaxSeg"))
            .unwrap_or(0);
        out.tcp_user_timeout = self
            .optional_i32_at(&sockopt, "tcpUserTimeout", format!("{sockopt_path}.tcpUserTimeout"))
            .unwrap_or(0);
        out.interface = self
            .optional_string_at(&sockopt, "interface", format!("{sockopt_path}.interface"))
            .unwrap_or("")
            .to_owned();
        out.tcp_mptcp = self
            .optional_bool_at(&sockopt, "tcpMptcp", format!("{sockopt_path}.tcpMptcp"))
            .unwrap_or(false);
        out.penetrate = self
            .optional_bool_at(&sockopt, "penetrate", format!("{sockopt_path}.penetrate"))
            .unwrap_or(false);
        out.address_port_strategy = parse_address_port_strategy(
            self.optional_string_at(&sockopt, "addressPortStrategy", format!("{sockopt_path}.addressPortStrategy")),
        );
        if let Some(happy) = sockopt.get("happyEyeballs") {
            let happy_path = format!("{sockopt_path}.happyEyeballs");
            let Some(happy) = happy.as_object() else {
                self.error(happy_path, "happyEyeballs must be an object");
                return None;
            };
            let happy = Value::Object(happy.clone());
            self.reject_unknown_fields(&happy, &happy_path, &surface::HAPPY_EYEBALLS);
            out.happy_eyeballs = Some(HappyEyeballsSettings {
                prioritize_ipv6: self
                    .optional_bool_at(&happy, "prioritizeIPv6", format!("{happy_path}.prioritizeIPv6"))
                    .unwrap_or(false),
                interleave: self
                    .optional_u32_at(&happy, "interleave", format!("{happy_path}.interleave"))
                    .unwrap_or(0),
                try_delay_ms: self
                    .optional_u64_at(&happy, "tryDelayMs", format!("{happy_path}.tryDelayMs"))
                    .unwrap_or(300),
                max_concurrent_try: self
                    .optional_u32_at(&happy, "maxConcurrentTry", format!("{happy_path}.maxConcurrentTry"))
                    .unwrap_or(4),
            });
        }
        if let Some(Value::Array(custom)) = sockopt.get("customSockopt") {
            for (index, entry) in custom.iter().enumerate() {
                let entry_path = format!("{sockopt_path}.customSockopt[{index}]");
                let Some(entry) = entry.as_object() else {
                    self.error(entry_path, "customSockopt entries must be objects");
                    continue;
                };
                let entry = Value::Object(entry.clone());
                self.reject_unknown_fields(&entry, &entry_path, &surface::CUSTOM_SOCKOPT);
                out.custom.push(CustomSocketOption {
                    system: self
                        .optional_string_at(&entry, "system", format!("{entry_path}.system"))
                        .unwrap_or("")
                        .to_owned(),
                    network: self
                        .optional_string_at(&entry, "network", format!("{entry_path}.network"))
                        .unwrap_or("")
                        .to_owned(),
                    level: self
                        .optional_string_at(&entry, "level", format!("{entry_path}.level"))
                        .unwrap_or("")
                        .to_owned(),
                    opt: self
                        .optional_string_at(&entry, "opt", format!("{entry_path}.opt"))
                        .unwrap_or("")
                        .to_owned(),
                    value: self
                        .optional_string_at(&entry, "value", format!("{entry_path}.value"))
                        .unwrap_or("")
                        .to_owned(),
                    kind: self
                        .optional_string_at(&entry, "type", format!("{entry_path}.type"))
                        .unwrap_or("")
                        .to_owned(),
                });
            }
        }
        if let Some(dialer_proxy) = sockopt.get("dialerProxy") {
            if !dialer_proxy.is_null() {
                self.warning(
                    format!("{sockopt_path}.dialerProxy"),
                    "sockopt dialerProxy is read but not acted on by this core yet",
                );
            }
        }
        Some(out)
    }
}

/// A sudoku `customTable` is 8 characters of 2 x, 2 p and 4 v.
fn parse_fragment_ranges(value: Option<&Value>) -> Vec<crate::FragmentRange> {
    match value {
        Some(Value::String(text)) => parse_fragment_range_value(Some(&Value::String(text.clone())))
            .map(|range| vec![range])
            .unwrap_or_default(),
        Some(Value::Array(values)) => values
            .iter()
            .filter_map(|value| parse_fragment_range_value(Some(value)))
            .collect(),
        Some(Value::Number(_)) => parse_fragment_range_value(value)
            .map(|range| vec![range])
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn parse_fragment_range_value(value: Option<&Value>) -> Option<crate::FragmentRange> {
    match value {
        Some(Value::Number(number)) => {
            let n = number.as_u64()?;
            if n > u32::MAX as u64 {
                return None;
            }
            Some(crate::FragmentRange {
                from: n as u32,
                to: n as u32,
            })
        }
        Some(Value::String(text)) => {
            let (from, to) = parse_xhttp_range_string(text)?;
            if from < 0 || to < 0 {
                return None;
            }
            Some(crate::FragmentRange {
                from: from as u32,
                to: to as u32,
            })
        }
        _ => None,
    }
}

fn is_re2_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\x0c' | '\r' | ' ')
}

/// Xray-core's `parseNoiseExp`: segments `<key arg>`, nothing but whitespace
/// between them. A key is lowercase letters; its argument follows after
/// whitespace and runs to the next `>`.
fn parse_noise_exp(exp: &str) -> Result<Vec<crate::NoiseSegment>, String> {
    let mut segments = Vec::new();
    let mut rest = exp;
    loop {
        // Between segments, whatever Go's `strings.TrimSpace` removes.
        let segment = rest.trim_start();
        if segment.is_empty() {
            break;
        }
        let near = || format!("invalid noise exp near {segment}");
        let tag = segment.strip_prefix('<').ok_or_else(near)?;
        let tag = tag.trim_start_matches(is_re2_space);
        let key_len = tag
            .find(|c: char| !c.is_ascii_lowercase())
            .unwrap_or(tag.len());
        let close = tag.find('>').ok_or_else(near)?;
        if key_len == 0 || key_len > close {
            return Err(near());
        }
        let (key, inside) = (&tag[..key_len], &tag[key_len..close]);
        let arg = if inside.is_empty() || inside.starts_with(is_re2_space) {
            inside.trim_matches(is_re2_space)
        } else {
            return Err(near());
        };
        segments.push(noise_segment(key, arg)?);
        rest = &tag[close + 1..];
    }
    if segments.is_empty() {
        return Err(format!("empty noise exp: {exp}"));
    }
    Ok(segments)
}

/// Xray-core's `buildNoiseSegment`.
fn noise_segment(key: &str, arg: &str) -> Result<crate::NoiseSegment, String> {
    use crate::NoiseSegment;
    let size = || {
        if arg.is_empty() {
            return Err(format!("<{key}> in noise exp needs a size"));
        }
        match parse_xhttp_range_string(arg) {
            Some((from, to)) if from >= 0 && from <= to && to <= 65_535 => {
                Ok(crate::FragmentRange {
                    from: from as u32,
                    to: to as u32,
                })
            }
            _ => Err(format!("invalid size in noise exp: {arg}")),
        }
    };
    let bare = |segment| {
        if arg.is_empty() {
            Ok(segment)
        } else {
            Err(format!("<{key}> in noise exp takes no argument"))
        }
    };
    match key {
        "b" => {
            let digits = arg.split_whitespace().collect::<String>();
            let digits = digits.strip_prefix("0x").unwrap_or(&digits);
            let digits = digits.strip_prefix("0X").unwrap_or(digits);
            if digits.is_empty() {
                return Err("empty bytes in noise exp".to_owned());
            }
            decode_hex(digits)
                .map(NoiseSegment::Bytes)
                .ok_or_else(|| format!("invalid hex in noise exp: {arg}"))
        }
        "r" => size().map(NoiseSegment::Random),
        "rc" => size().map(NoiseSegment::RandomLetters),
        "rd" => size().map(NoiseSegment::RandomDigits),
        "t" => bare(NoiseSegment::Timestamp),
        "c" => bare(NoiseSegment::Counter),
        "n" => bare(NoiseSegment::Nonce),
        _ => Err(format!("unknown <{key}> in noise exp")),
    }
}

/// Parses an XHTTP range: a number, a `from-to` string, or a two-element
/// array. Returns `None` on malformed input.
fn parse_xhttp_range(
    value: Option<&Value>,
    path: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<XhttpRange> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::Number(number)) => {
            let n = number.as_i64()?;
            Some(XhttpRange {
                from: n as i32,
                to: n as i32,
            })
        }
        Some(Value::String(text)) => match parse_xhttp_range_string(text) {
            Some((from, to)) => Some(XhttpRange { from, to }),
            None => {
                diagnostics.push(Diagnostic::error(
                    path,
                    "range must be a number or a from-to string",
                ));
                None
            }
        },
        Some(Value::Array(values)) if values.len() == 2 => {
            let from = values[0].as_i64()?;
            let to = values[1].as_i64()?;
            Some(XhttpRange {
                from: from as i32,
                to: to as i32,
            })
        }
        Some(_) => {
            diagnostics.push(Diagnostic::error(
                path,
                "range must be a number, a from-to string, or a two-element array",
            ));
            None
        }
    }
}

fn parse_xhttp_placement(value: Option<&str>) -> XhttpPlacement {
    match value {
        Some("path") | None | Some("") => XhttpPlacement::Path,
        Some("cookie") => XhttpPlacement::Cookie,
        Some("header") => XhttpPlacement::Header,
        Some("query") => XhttpPlacement::Query,
        Some(_) => XhttpPlacement::Path,
    }
}

fn parse_domain_strategy(value: Option<&str>) -> DomainStrategy {
    match value {
        None | Some("") | Some("AsIs") => DomainStrategy::AsIs,
        Some("UseIP") => DomainStrategy::UseIp,
        Some("UseIPv4") => DomainStrategy::UseIpv4,
        Some("UseIPv6") => DomainStrategy::UseIpv6,
        Some("UseIPv4v6") => DomainStrategy::UseIpv4v6,
        Some("UseIPv6v4") => DomainStrategy::UseIpv6v4,
        Some("ForceIP") => DomainStrategy::ForceIp,
        Some("ForceIPv4") => DomainStrategy::ForceIpv4,
        Some("ForceIPv6") => DomainStrategy::ForceIpv6,
        Some("ForceIPv4v6") => DomainStrategy::ForceIpv4v6,
        Some("ForceIPv6v4") => DomainStrategy::ForceIpv6v4,
        Some(_) => DomainStrategy::AsIs,
    }
}

fn parse_address_port_strategy(value: Option<&str>) -> AddressPortStrategy {
    match value {
        None | Some("") | Some("none") => AddressPortStrategy::None,
        Some("srvPortOnly") => AddressPortStrategy::SrvPortOnly,
        Some("srvAddressOnly") => AddressPortStrategy::SrvAddressOnly,
        Some("srvPortAndAddress") => AddressPortStrategy::SrvPortAndAddress,
        Some("txtPortOnly") => AddressPortStrategy::TxtPortOnly,
        Some("txtAddressOnly") => AddressPortStrategy::TxtAddressOnly,
        Some("txtPortAndAddress") => AddressPortStrategy::TxtPortAndAddress,
        Some(_) => AddressPortStrategy::None,
    }
}

/// `tlsSettings.cipherSuites`: the Go fork's TLSConfig splits a string
/// on `:` — the app emits the suites colon-joined — and an array of suite
/// names is accepted too. A value of any other shape is a value error,
/// never silently dropped.
fn parse_cipher_suites(
    value: Option<&Value>,
    path: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<String> {
    match value {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(text)) => text
            .split(':')
            .map(str::trim)
            .filter(|suite| !suite.is_empty())
            .map(str::to_owned)
            .collect(),
        Some(Value::Array(values)) => {
            let mut out = Vec::with_capacity(values.len());
            for item in values {
                match item {
                    Value::String(item) => out.push(item.clone()),
                    _ => {
                        diagnostics.push(Diagnostic::error(
                            format!("{path}.cipherSuites"),
                            "cipherSuites must be a colon-separated string or an array of strings",
                        ));
                        return Vec::new();
                    }
                }
            }
            out
        }
        Some(_) => {
            diagnostics.push(Diagnostic::error(
                format!("{path}.cipherSuites"),
                "cipherSuites must be a colon-separated string or an array of strings",
            ));
            Vec::new()
        }
    }
}

fn parse_pinned_certs(
    value: Option<&Value>,
    path: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<[u8; 32]> {
    let mut out = Vec::new();
    let Some(value) = value else {
        return out;
    };
    let texts: Vec<&str> = match value {
        Value::String(text) => text.split(',').collect(),
        Value::Array(values) => values
            .iter()
            .filter_map(Value::as_str)
            .collect(),
        _ => {
            diagnostics.push(Diagnostic::error(
                format!("{path}.pinnedPeerCertSha256"),
                "pinnedPeerCertSha256 must be a string or an array of strings",
            ));
            return out;
        }
    };
    for text in texts {
        let text = text.trim().replace([':', '-'], "");
        match decode_hex(&text) {
            Some(bytes) if bytes.len() == 32 => {
                let mut digest = [0_u8; 32];
                digest.copy_from_slice(&bytes);
                out.push(digest);
            }
            _ => {
                diagnostics.push(Diagnostic::error(
                    format!("{path}.pinnedPeerCertSha256"),
                    "pinnedPeerCertSha256 entries must be 32-byte hex digests",
                ));
            }
        }
    }
    out
}

/// A value that is a string or a comma-separated string of strings.
fn parse_comma_or_array_string(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(text)) => text
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect(),
        Some(Value::Array(values)) => values
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

/// Headers as an object of string values, or an array of `name: value`
/// strings.
fn parse_string_headers(value: Option<&Value>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    match value {
        Some(Value::Object(object)) => {
            for (name, value) in object {
                if let Some(text) = value.as_str() {
                    out.push((name.clone(), text.to_owned()));
                }
            }
        }
        Some(Value::Array(values)) => {
            for value in values {
                if let Some(text) = value.as_str() {
                    if let Some((name, header_value)) = text.split_once(':') {
                        out.push((name.trim().to_owned(), header_value.trim().to_owned()));
                    }
                }
            }
        }
        _ => {}
    }
    out
}

/// One entry of a `StringList`, with the path an error about it names.
struct ListEntry<'v> {
    text: &'v str,
    path: String,
}

/// A `PortList`: the ranges a port can match, and whether the list had any
/// range at all. Xray-core keeps a reversed range, which matches no port.
struct PortList {
    ranges: Vec<RoutingPortRange>,
    has_ranges: bool,
}

/// What `geodata.ParseDomainRule` makes of text with no known prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlainDomain {
    /// A substring, as routing rules, DNS servers' `domains` and the DNS
    /// outbound's rules read it.
    Substring,
    /// The whole name, as `dns.hosts` keys read it.
    Full,
}

/// The legacy `nonIPQuery` modes of the DNS outbound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LegacyDnsNonIpMode {
    Reject,
    Drop,
    Skip,
}

const MAX_ROUTING_BALANCERS: usize = 256;
const MAX_ROUTING_BALANCER_SELECTORS: usize = 4_096;
const MAX_LEAST_LOAD_EXPECTED: u64 = 16;
const MAX_LEAST_LOAD_BASELINES: usize = 16;
const MAX_LEAST_LOAD_COSTS: usize = 64;
const MAX_LEAST_LOAD_COST: f64 = 1_000.0;

impl Parser<'_> {
    fn optional_string_at<'a>(
        &mut self,
        value: &'a Value,
        key: &str,
        path: String,
    ) -> Option<&'a str> {
        match value.get(key) {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) => Some(value),
            Some(_) => {
                self.error(path, format!("field `{key}` must be a string"));
                None
            }
        }
    }

    fn nullable_string_at<'a>(
        &mut self,
        value: &'a Value,
        key: &str,
        path: String,
    ) -> Option<&'a str> {
        match value.get(key) {
            None | Some(Value::Null) => Some(""),
            Some(Value::String(value)) => Some(value),
            Some(_) => {
                self.error(path, format!("field `{key}` must be a string or null"));
                None
            }
        }
    }

    fn optional_bool_at(&mut self, value: &Value, key: &str, path: String) -> Option<bool> {
        match value.get(key) {
            None | Some(Value::Null) => None,
            Some(Value::Bool(value)) => Some(*value),
            Some(_) => {
                self.error(path, format!("field `{key}` must be a boolean"));
                None
            }
        }
    }

    fn string_array_at(&mut self, value: &Value, key: &str, path: String) -> Option<Vec<String>> {
        match value.get(key) {
            None | Some(Value::Null) => Some(Vec::new()),
            Some(Value::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        Value::String(item) => out.push(item.clone()),
                        _ => {
                            self.error(path, format!("field `{key}` must be an array of strings"));
                            return None;
                        }
                    }
                }
                Some(out)
            }
            Some(_) => {
                self.error(path, format!("field `{key}` must be an array of strings"));
                None
            }
        }
    }

    fn duration_at(
        &mut self,
        value: &Value,
        key: &str,
        path: String,
    ) -> Option<std::time::Duration> {
        match value.get(key) {
            None | Some(Value::Null) => Some(std::time::Duration::ZERO),
            Some(Value::String(raw)) if raw.is_empty() => Some(std::time::Duration::ZERO),
            Some(Value::String(raw)) => match parse_xray_duration(raw) {
                Some(duration) => Some(duration),
                None => {
                    self.error(
                        path,
                        format!("field `{key}` must be a valid Xray duration string"),
                    );
                    None
                }
            },
            Some(_) => {
                self.error(
                    path,
                    format!("field `{key}` must be a duration string or null"),
                );
                None
            }
        }
    }

    fn nullable_u16_at(&mut self, value: &Value, key: &str, path: String) -> Option<u16> {
        match value.get(key) {
            None | Some(Value::Null) => Some(0),
            Some(raw) => match raw.as_u64().and_then(|value| u16::try_from(value).ok()) {
                Some(value) => Some(value),
                None => {
                    self.error(path, format!("field `{key}` must fit in u16 or be null"));
                    None
                }
            },
        }
    }

    fn nullable_u32_at(&mut self, value: &Value, key: &str, path: String) -> Option<u32> {
        match value.get(key) {
            None | Some(Value::Null) => Some(0),
            Some(raw) => match raw.as_u64().and_then(|value| u32::try_from(value).ok()) {
                Some(value) => Some(value),
                None => {
                    self.error(path, format!("field `{key}` must fit in u32 or be null"));
                    None
                }
            },
        }
    }

    fn u16_at(&mut self, value: &Value, key: &str, path: String) -> Option<u16> {
        let Some(raw) = value.get(key).and_then(Value::as_u64) else {
            self.error(path, format!("missing numeric field `{key}`"));
            return None;
        };
        match u16::try_from(raw) {
            Ok(port) => Some(port),
            Err(_) => {
                self.error(path, format!("field `{key}` must fit in u16"));
                None
            }
        }
    }

    fn optional_u32_at(&mut self, value: &Value, key: &str, path: String) -> Option<u32> {
        match value.get(key) {
            None | Some(Value::Null) => None,
            Some(raw) => match raw.as_u64().and_then(|value| u32::try_from(value).ok()) {
                Some(value) => Some(value),
                None => {
                    self.error(path, format!("field `{key}` must fit in u32"));
                    None
                }
            },
        }
    }

    fn optional_u64_at(&mut self, value: &Value, key: &str, path: String) -> Option<u64> {
        match value.get(key) {
            None | Some(Value::Null) => None,
            Some(raw) => match raw.as_u64() {
                Some(value) => Some(value),
                None => {
                    self.error(path, format!("field `{key}` must fit in u64"));
                    None
                }
            },
        }
    }

    fn optional_i32_at(&mut self, value: &Value, key: &str, path: String) -> Option<i32> {
        match value.get(key) {
            None | Some(Value::Null) => None,
            Some(raw) => match raw.as_i64().and_then(|value| i32::try_from(value).ok()) {
                Some(value) => Some(value),
                None => {
                    self.error(path, format!("field `{key}` must fit in i32"));
                    None
                }
            },
        }
    }

    /// A Go bool field: missing or null reads as false, a JSON value of
    /// another kind is an error.
    fn go_bool_at(&mut self, value: &Value, key: &str, path: String) -> Option<bool> {
        match value.get(key) {
            None | Some(Value::Null) => Some(false),
            Some(Value::Bool(value)) => Some(*value),
            Some(_) => {
                self.error(path, format!("field `{key}` must be a boolean or null"));
                None
            }
        }
    }

    /// A Go string list field: missing or null reads as empty, a string
    /// splits at commas, an array holds strings, anything else is an error.
    fn go_string_list_at(&mut self, value: &Value, key: &str, path: String) -> Option<Vec<String>> {
        match self.string_list(value.get(key), &path) {
            Some(entries) => Some(
                entries
                    .unwrap_or_default()
                    .into_iter()
                    .map(|entry| entry.text.to_owned())
                    .collect(),
            ),
            None => None,
        }
    }

    /// A Go int32 field: missing or null reads as 0, a JSON number outside
    /// the int32 range or of another kind is an error.
    fn go_i32_at(&mut self, value: &Value, key: &str, path: String) -> Option<i32> {
        match value.get(key) {
            None | Some(Value::Null) => Some(0),
            Some(raw) => match raw.as_i64().and_then(|value| i32::try_from(value).ok()) {
                Some(value) => Some(value),
                None => {
                    self.error(path, "must be a 32-bit integer");
                    None
                }
            },
        }
    }

    /// A Go int64 field: missing or null reads as 0, a JSON number outside
    /// the int64 range or of another kind is an error.
    fn go_i64_at(&mut self, value: &Value, key: &str, path: String) -> Option<i64> {
        match value.get(key) {
            None | Some(Value::Null) => Some(0),
            Some(raw) => match raw.as_i64() {
                Some(value) => Some(value),
                None => {
                    self.error(path, "must be a 64-bit integer");
                    None
                }
            },
        }
    }

    /// A fragment range: a nonnegative i32 or i32 range string, normalized
    /// so `from` is the smaller bound. Missing or null reads as zero.
    fn fragment_range(&mut self, raw: Option<&Value>, path: &str) -> Option<FragmentRange> {
        let pair = match raw {
            None | Some(Value::Null) => Some((0, 0)),
            Some(Value::String(s)) => parse_xhttp_range_string(s),
            Some(v) => v
                .as_i64()
                .and_then(|n| i32::try_from(n).ok())
                .map(|n| (n, n)),
        };
        match pair {
            Some((a, b)) if a >= 0 && b >= 0 => Some(FragmentRange {
                from: a.min(b) as u32,
                to: a.max(b) as u32,
            }),
            _ => {
                self.error(
                    path,
                    "fragment range must be a nonnegative i32 or i32 range string",
                );
                None
            }
        }
    }

    fn optional_i64_at(&mut self, value: &Value, key: &str, path: String) -> Option<i64> {
        match value.get(key) {
            None | Some(Value::Null) => None,
            Some(raw) => match raw.as_i64() {
                Some(value) => Some(value),
                None => {
                    self.error(path, format!("field `{key}` must fit in i64"));
                    None
                }
            },
        }
    }

    fn optional_u16_at(&mut self, value: &Value, key: &str, path: String) -> Option<u16> {
        match value.get(key) {
            None | Some(Value::Null) => None,
            Some(raw) => match raw.as_u64().and_then(|value| u16::try_from(value).ok()) {
                Some(value) => Some(value),
                None => {
                    self.error(path, format!("field `{key}` must fit in u16"));
                    None
                }
            },
        }
    }

    fn error(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.diagnostics.push(Diagnostic::error(path, message));
    }

    fn warning(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.diagnostics.push(Diagnostic::warning(path, message));
    }

    fn reject_unknown_fields(&mut self, value: &Value, path: &str, table: &surface::ObjectFields) {
        // F-T9: during a custom-outbound lenient re-parse, unknown fields
        // in this outbound's subtree are ignored (and reported once as a
        // warning by the caller), never errors.
        if self.lenient_unknown_fields {
            return;
        }
        surface::reject_unknown_fields(&mut self.diagnostics, value, path, table);
    }

    fn domain_matcher_budget_error(&mut self, path: &str) {
        self.error(
            path,
            format!(
                "configuration exceeds the domain matcher budget (maximum {} domain matchers and {} total domain/IP matchers)",
                self.matcher_budget.limits.domain_matchers,
                self.matcher_budget.limits.total_matchers
            ),
        );
    }

    fn ip_matcher_budget_error(&mut self, path: &str) {
        self.error(
            path,
            format!(
                "configuration exceeds the IP matcher budget (maximum {} IP matchers and {} total domain/IP matchers)",
                self.matcher_budget.limits.ip_matchers,
                self.matcher_budget.limits.total_matchers
            ),
        );
    }

    fn dns_qtype_selector_budget_error(&mut self, path: &str) {
        self.error(
            path,
            format!(
                "configuration exceeds the DNS qtype selector budget (maximum {MAX_DNS_QTYPE_SELECTORS})"
            ),
        );
    }

    fn routing_port_selector_budget_error(&mut self, path: &str) {
        self.error(
            path,
            format!(
                "configuration exceeds the routing port selector budget (maximum {MAX_ROUTING_PORT_SELECTORS})"
            ),
        );
    }

    fn consume_u16_selector(&mut self, kind: U16SelectorKind, path: &str) -> bool {
        let ok = match kind {
            U16SelectorKind::DnsQType => self.selector_budget.consume_dns_qtype_selector(),
            U16SelectorKind::RoutingPort => self.selector_budget.consume_routing_port_selector(),
        };
        if !ok {
            match kind {
                U16SelectorKind::DnsQType => self.dns_qtype_selector_budget_error(path),
                U16SelectorKind::RoutingPort => self.routing_port_selector_budget_error(path),
            }
        }
        ok
    }

    fn build_domain_matcher_set(
        &mut self,
        builder: DomainMatcherSetBuilder,
        path: &str,
    ) -> Option<DomainMatcherSet> {
        match crate::model::build_domain_matcher_set(builder) {
            Ok(matchers) => Some(matchers),
            Err(error) => {
                self.error(path, error.to_string());
                None
            }
        }
    }

    /// Xray-core's `StringList`: an array of strings, where Go reads `null`
    /// as an empty string, or one string split at commas without trimming.
    /// `None` inside is an absent or `null` list.
    fn string_list<'v>(
        &mut self,
        raw: Option<&'v Value>,
        path: &str,
    ) -> Option<Option<Vec<ListEntry<'v>>>> {
        let entries = match raw {
            None | Some(Value::Null) => return Some(None),
            Some(Value::String(list)) => list
                .split(',')
                .enumerate()
                .map(|(index, text)| ListEntry {
                    text,
                    path: format!("{path}[{index}]"),
                })
                .collect(),
            Some(Value::Array(items)) => {
                let mut entries = Vec::with_capacity(items.len());
                for (index, item) in items.iter().enumerate() {
                    let text = match item {
                        Value::String(text) => text.as_str(),
                        Value::Null => "",
                        _ => {
                            self.error(format!("{path}[{index}]"), "list entry must be a string");
                            return None;
                        }
                    };
                    entries.push(ListEntry {
                        text,
                        path: format!("{path}[{index}]"),
                    });
                }
                entries
            }
            Some(_) => {
                self.error(path, "must be a string or an array of strings");
                return None;
            }
        };
        Some(Some(entries))
    }

    /// Xray-core's `NetworkList`, as a `StringList` of names. Names other
    /// than `tcp` and `udp` are kept as networks nothing travels over, and an
    /// empty list sets no condition.
    fn network_list(
        &mut self,
        raw: Option<&Value>,
        path: &str,
    ) -> Option<Option<Vec<Network>>> {
        let Some(entries) = self.string_list(raw, path)? else {
            return Some(None);
        };
        if entries.is_empty() {
            return Some(None);
        }
        let mut networks = Vec::with_capacity(2);
        for entry in entries {
            let network = if entry.text.eq_ignore_ascii_case("tcp") {
                Network::Tcp
            } else if entry.text.eq_ignore_ascii_case("udp") {
                Network::Udp
            } else {
                continue;
            };
            if !networks.contains(&network) {
                networks.push(network);
            }
        }
        Some(Some(networks))
    }

    /// Xray-core's `PortList`: a number, or a comma-separated string of
    /// ports and `from-to` ranges. A number of zero and empty entries add no
    /// range. Deliberately, a number above 65535 is rejected: Xray-core keeps
    /// it and truncates it to 16 bits when matching, so 65617 would match
    /// port 81. `kind` picks the budget the entries count against.
    fn port_list(
        &mut self,
        raw: Option<&Value>,
        path: &str,
        kind: U16SelectorKind,
    ) -> Option<Option<PortList>> {
        let mut pairs = Vec::new();
        let mut has_ranges = false;
        match raw {
            None | Some(Value::Null) => return Some(None),
            Some(Value::Number(number)) => {
                let Some(port) = number.as_u64().and_then(|port| u32::try_from(port).ok()) else {
                    self.error(path, "port must be a nonnegative integer or a string");
                    return None;
                };
                if port != 0 {
                    if !self.consume_u16_selector(kind, path) {
                        return None;
                    }
                    let Ok(port) = u16::try_from(port) else {
                        self.error(
                            path,
                            format!(
                                "port {port} exceeds 65535; Xray-core would truncate it to 16 bits"
                            ),
                        );
                        return None;
                    };
                    pairs.push((port, port));
                    has_ranges = true;
                }
            }
            Some(Value::String(entries)) => {
                for (index, entry) in entries.split(',').enumerate() {
                    let entry_path = format!("{path}[{index}]");
                    let entry = entry.trim();
                    if entry.is_empty() {
                        continue;
                    }
                    if !self.consume_u16_selector(kind, &entry_path) {
                        return None;
                    }
                    let range = if entry.contains('-') || entry.contains("env:") {
                        self.port_range_entry(entry, &entry_path)?
                    } else {
                        let Some(port) = json_uint_port(entry) else {
                            self.error(&entry_path, format!("invalid port `{entry}`"));
                            return None;
                        };
                        Some((port, port))
                    };
                    has_ranges = true;
                    pairs.extend(range);
                }
            }
            Some(_) => {
                self.error(path, "port must be a number or a string");
                return None;
            }
        }
        // Normalized ranges are ordered, so none is lost here.
        let ranges = normalize_u16_ranges(pairs)
            .into_iter()
            .filter_map(|(start, end)| RoutingPortRange::new(start, end).ok())
            .collect();
        Some(Some(PortList { ranges, has_ranges }))
    }

    /// A `from-to` range. `None` inside is a reversed range, which Xray-core
    /// keeps and never matches.
    fn port_range_entry(&mut self, entry: &str, path: &str) -> Option<Option<(u16, u16)>> {
        if entry.starts_with("env:") {
            self.error(path, "port environment references are not supported");
            return None;
        }
        let (start, end) = entry.split_once('-').unwrap_or((entry, entry));
        let (Some(start), Some(end)) = (decimal_port(start), decimal_port(end)) else {
            self.error(path, format!("invalid port range `{entry}`"));
            return None;
        };
        Some((start <= end).then_some((start, end)))
    }

    /// A domain rule as Xray-core's `geodata.ParseDomainRule` reads it:
    /// `geosite:` and the `ext:` spellings name geodata, whose selection may
    /// hold no domain; the custom prefixes take any value, even an empty one;
    /// anything else, even text with a colon, is `plain`.
    fn domain_rule(
        &mut self,
        value: &str,
        path: &str,
        max_matchers: usize,
        plain: PlainDomain,
    ) -> Option<Vec<DomainMatcher>> {
        if let Some(spec) = value.strip_prefix("geosite:") {
            return self.parse_geosite_matchers("geosite.dat", spec, path, max_matchers);
        }
        for prefix in ["ext:", "ext-domain:", "ext-site:"] {
            if let Some(spec) = value.strip_prefix(prefix) {
                return self.parse_external_geosite_matchers(spec, path, max_matchers);
            }
        }
        let matcher = if let Some(pattern) = value.strip_prefix("regexp:") {
            self.domain_regex(pattern.to_owned(), path)?
        } else if let Some(domain) = value.strip_prefix("domain:") {
            DomainMatcher::Suffix(domain.to_owned())
        } else if let Some(domain) = value.strip_prefix("full:") {
            DomainMatcher::Full(domain.to_owned())
        } else if let Some(keyword) = value.strip_prefix("keyword:") {
            DomainMatcher::Keyword(keyword.to_owned())
        } else if let Some(text) = value.strip_prefix("dotless:") {
            if text.contains('.') {
                self.error(path, "dotless domain matcher must not contain a dot");
                return None;
            }
            self.domain_regex(format!("^[^.]*{text}[^.]*$"), path)?
        } else {
            match plain {
                PlainDomain::Substring => DomainMatcher::Keyword(value.to_owned()),
                PlainDomain::Full => DomainMatcher::Full(value.to_owned()),
            }
        };
        Some(vec![matcher])
    }

    /// A `StringList` of domain rules as `geodata.ParseDomainRules` reads
    /// them, plain text being a substring, compiled for `mode`. `None`
    /// inside is an absent, `null` or empty list, which Xray-core treats as
    /// no condition.
    fn domain_rule_list(
        &mut self,
        raw: Option<&Value>,
        path: &str,
        mode: DomainNameMode,
    ) -> Option<Option<DomainMatcherSet>> {
        let Some(entries) = self.string_list(raw, path)? else {
            return Some(None);
        };
        if entries.is_empty() {
            return Some(None);
        }
        let mut matchers = DomainMatcherSet::builder();
        for entry in entries {
            let remaining = self.matcher_budget.remaining_domain_matchers();
            if remaining == 0 {
                self.domain_matcher_budget_error(&entry.path);
                return None;
            }
            let parsed =
                self.domain_rule(entry.text, &entry.path, remaining, PlainDomain::Substring)?;
            if !self.matcher_budget.consume_domain_matchers(parsed.len()) {
                self.domain_matcher_budget_error(&entry.path);
                return None;
            }
            insert_domain_matchers(&mut matchers, &parsed, mode);
        }
        Some(Some(self.build_domain_matcher_set(matchers, path)?))
    }

    fn domain_regex(&mut self, pattern: String, path: &str) -> Option<DomainMatcher> {
        match RegexMatcher::new(pattern) {
            Ok(matcher) => Some(DomainMatcher::Regex(matcher)),
            Err(error) => {
                self.error(path, error.to_string());
                None
            }
        }
    }

    /// A `network` field of a freedom final rule: absent or null sets no
    /// condition; an empty list also sets none.
    fn parse_network_selector(
        &mut self,
        rule: &Value,
        key: &str,
        path: &str,
    ) -> Option<Option<Vec<Network>>> {
        self.network_list(rule.get(key), &format!("{path}.{key}"))
    }

    /// A `port` field of a freedom final rule: absent or null sets no
    /// condition. Unlike a routing rule, a final rule checks ports only for
    /// a nonzero `port`, so `0` and `""` match every port.
    fn parse_port_selector(
        &mut self,
        rule: &Value,
        key: &str,
        path: &str,
    ) -> Option<Option<Vec<RoutingPortRange>>> {
        let list = self.port_list(rule.get(key), &format!("{path}.{key}"), U16SelectorKind::RoutingPort)?;
        Some(list.filter(|list| list.has_ranges).map(|list| list.ranges))
    }

    /// An `ip` field of a freedom final rule: absent, null or empty sets no
    /// condition.
    fn parse_ip_selector(
        &mut self,
        rule: &Value,
        key: &str,
        path: &str,
        mode: IpMatcherParseMode,
    ) -> Option<Option<IpMatcherSet>> {
        let Some(entries) = self.string_list(rule.get(key), &format!("{path}.{key}"))? else {
            return Some(None);
        };
        if entries.is_empty() {
            return Some(None);
        }
        let mut matchers = IpMatcherSet::builder();
        for entry in entries {
            if self.matcher_budget.remaining_ip_matchers() == 0 {
                self.ip_matcher_budget_error(&entry.path);
                return None;
            }
            let inserted =
                self.parse_ip_matcher_with_mode(entry.text, &entry.path, mode, &mut matchers)?;
            if !self.matcher_budget.consume_ip_matchers(inserted) {
                self.ip_matcher_budget_error(&entry.path);
                return None;
            }
        }
        Some(Some(matchers.build()))
    }

    /// One IP matcher text into a builder, as the sniffing `ipsExcluded`
    /// list reads it. Returns whether a matcher was inserted.
    fn parse_ip_matcher_into(
        &mut self,
        value: &str,
        matchers: &mut IpMatcherSetBuilder,
        mode: IpMatcherParseMode,
        path: &str,
    ) -> bool {
        self.parse_ip_matcher_with_mode(value, path, mode, matchers)
            .is_some()
    }

    fn parse_external_geosite_matchers(
        &mut self,
        spec: &str,
        path: &str,
        max_matchers: usize,
    ) -> Option<Vec<DomainMatcher>> {
        let (file_name, code_spec) = self.parse_external_geodata_ref(spec, path)?;
        self.parse_geosite_matchers(file_name, code_spec, path, max_matchers)
    }

    /// The domains a geosite code selects. As in Xray-core, a code whose
    /// attributes select no domain is allowed, and the rule it makes matches
    /// no domain.
    fn parse_geosite_matchers(
        &mut self,
        file_name: &str,
        code_spec: &str,
        path: &str,
        max_matchers: usize,
    ) -> Option<Vec<DomainMatcher>> {
        let (code, attrs) = self.parse_geosite_code_and_attrs(code_spec, path)?;
        match self
            .geodata_loader
            .load_site_matchers(file_name, code, &attrs, max_matchers)
        {
            Ok(matchers) => Some(matchers),
            Err(error) => {
                self.error(path, error.to_string());
                None
            }
        }
    }

    /// Builds routing IP matchers from `(entry, path)` pairs, where `None` is
    /// an entry that is not a string.
    fn routing_ip_matcher_set<'v>(
        &mut self,
        entries: impl IntoIterator<Item = (Option<&'v str>, String)>,
    ) -> Option<IpMatcherSet> {
        let mut matchers = IpMatcherSet::builder();

        for (value, item_path) in entries {
            let Some(value) = value else {
                self.error(&item_path, "routing matcher must be a string");
                return None;
            };
            if value.is_empty() {
                self.error(&item_path, "routing matcher cannot be empty");
                return None;
            }

            if self.matcher_budget.remaining_ip_matchers() == 0 {
                self.ip_matcher_budget_error(&item_path);
                return None;
            }
            let inserted = self.parse_ip_matcher(value, &item_path, &mut matchers)?;
            if !self.matcher_budget.consume_ip_matchers(inserted) {
                self.ip_matcher_budget_error(&item_path);
                return None;
            }
        }

        Some(matchers.build())
    }

    fn parse_ip_matcher(
        &mut self,
        value: &str,
        path: &str,
        matchers: &mut IpMatcherSetBuilder,
    ) -> Option<usize> {
        self.parse_ip_matcher_with_mode(value, path, IpMatcherParseMode::Routing, matchers)
    }

    fn parse_dns_ip_matcher(
        &mut self,
        value: &str,
        path: &str,
        matchers: &mut IpMatcherSetBuilder,
    ) -> Option<usize> {
        self.parse_ip_matcher_with_mode(value, path, IpMatcherParseMode::XrayDns, matchers)
    }

    fn parse_ip_matcher_with_mode(
        &mut self,
        value: &str,
        path: &str,
        mode: IpMatcherParseMode,
        matchers: &mut IpMatcherSetBuilder,
    ) -> Option<usize> {
        let (value, inverse) = strip_inverse_prefix(value);
        if let Some(code) = value.strip_prefix("geoip:") {
            let (code, code_inverse) = strip_inverse_prefix(code);
            let inverse = inverse ^ code_inverse;
            if code.is_empty() {
                self.error(path, "geoip code cannot be empty");
                return None;
            }
            if mode == IpMatcherParseMode::Routing && code.eq_ignore_ascii_case("private") {
                matchers.insert_private_networks(inverse);
                return Some(1);
            }
            return self.parse_geoip_matchers("geoip.dat", code, inverse, path, mode, matchers);
        }

        if let Some(spec) = value.strip_prefix("ext-ip:") {
            return self.parse_external_geoip_matchers(spec, inverse, path, mode, matchers);
        }
        if let Some(spec) = value.strip_prefix("ext:") {
            return self.parse_external_geoip_matchers(spec, inverse, path, mode, matchers);
        }

        let cidr = self.parse_ip_cidr(value, path)?;
        matchers.insert_cidr(cidr.cidr(), inverse);
        Some(1)
    }

    fn parse_external_geoip_matchers(
        &mut self,
        spec: &str,
        inverse: bool,
        path: &str,
        mode: IpMatcherParseMode,
        matchers: &mut IpMatcherSetBuilder,
    ) -> Option<usize> {
        let (file_name, code) = self.parse_external_geodata_ref(spec, path)?;
        let (code, code_inverse) = strip_inverse_prefix(code);
        let inverse = inverse ^ code_inverse;
        if code.is_empty() {
            self.error(path, "geoip code cannot be empty");
            return None;
        }

        self.parse_geoip_matchers(file_name, code, inverse, path, mode, matchers)
    }

    fn parse_geoip_matchers(
        &mut self,
        file_name: &str,
        code: &str,
        inverse: bool,
        path: &str,
        mode: IpMatcherParseMode,
        matchers: &mut IpMatcherSetBuilder,
    ) -> Option<usize> {
        let max_matchers = self.matcher_budget.remaining_ip_matchers();
        let inserted = match mode {
            IpMatcherParseMode::Routing => self.geodata_loader.load_ip_matchers(
                file_name,
                code,
                inverse,
                max_matchers,
                matchers,
            ),
            IpMatcherParseMode::XrayDns => self.geodata_loader.load_dns_ip_matchers(
                file_name,
                code,
                inverse,
                max_matchers,
                matchers,
            ),
        };
        match inserted {
            Ok(0) => {
                self.error(
                    path,
                    format!("geoip `{file_name}:{code}` produced no IP matchers"),
                );
                None
            }
            Ok(inserted) => Some(inserted),
            Err(error) => {
                self.error(path, error.to_string());
                None
            }
        }
    }

    fn parse_external_geodata_ref<'value>(
        &mut self,
        spec: &'value str,
        path: &str,
    ) -> Option<(&'value str, &'value str)> {
        let Some((file_name, code)) = spec.split_once(':') else {
            self.error(path, "external geodata matcher must be file:code");
            return None;
        };
        if file_name.is_empty() {
            self.error(path, "external geodata file cannot be empty");
            return None;
        }
        if code.is_empty() {
            self.error(path, "external geodata code cannot be empty");
            return None;
        }

        Some((file_name, code))
    }

    fn parse_geosite_code_and_attrs<'value>(
        &mut self,
        spec: &'value str,
        path: &str,
    ) -> Option<(&'value str, Vec<String>)> {
        let mut parts = spec.split('@');
        let code = parts.next().unwrap_or_default();
        if code.is_empty() {
            self.error(path, "geosite code cannot be empty");
            return None;
        }

        let mut attrs = HashSet::new();
        for attr in parts {
            if attr.is_empty() {
                self.error(path, "geosite attribute cannot be empty");
                return None;
            }
            if attr.len() > MAX_CONFIG_GEODATA_ATTRIBUTE_SIZE {
                self.error(
                    path,
                    format!(
                        "geosite attribute is {} bytes; maximum supported size is {} bytes",
                        attr.len(),
                        MAX_CONFIG_GEODATA_ATTRIBUTE_SIZE
                    ),
                );
                return None;
            }
            attrs.insert(attr.to_ascii_lowercase());
            if attrs.len() > MAX_CONFIG_GEODATA_ATTR_FILTERS {
                self.error(
                    path,
                    format!(
                        "geosite reference contains more than {} unique attribute filters",
                        MAX_CONFIG_GEODATA_ATTR_FILTERS
                    ),
                );
                return None;
            }
        }

        let mut attrs = attrs.into_iter().collect::<Vec<_>>();
        attrs.sort_unstable();
        Some((code, attrs))
    }

    fn parse_ip_cidr(&mut self, value: &str, path: &str) -> Option<IpCidr> {
        let (ip, prefix) = match value.split_once('/') {
            Some((ip, "")) => (ip, None),
            Some((ip, prefix)) => {
                let Some(prefix) = prefix.parse::<u8>().ok() else {
                    self.error(path, format!("invalid routing CIDR prefix `{prefix}`"));
                    return None;
                };
                (ip, Some(prefix))
            }
            None => (value, None),
        };

        let Some(ip) = parse_xray_ip_address(ip) else {
            self.error(path, format!("invalid routing IP matcher `{value}`"));
            return None;
        };

        let prefix = match prefix {
            Some(prefix) => prefix,
            None => {
                if ip.is_ipv4() {
                    32
                } else {
                    128
                }
            }
        };
        match IpCidr::new(ip, prefix) {
            Ok(cidr) => Some(cidr),
            Err(error) => {
                self.error(path, error.to_string());
                None
            }
        }
    }
}

impl Parser<'_> {
    fn parse_routing(&mut self) -> RoutingConfig {
        let Some(routing) = self.root.get("routing") else {
            return RoutingConfig::default();
        };
        let routing_path = "$.routing";
        if !routing.is_object() {
            self.error(routing_path, "routing must be an object");
            return RoutingConfig::default();
        }

        self.reject_unknown_fields(routing, routing_path, &surface::ROUTING);

        let domain_strategy = self.parse_routing_domain_strategy(routing);

        let balancers = self.parse_routing_balancers(routing);
        let balancer_tags = balancers
            .iter()
            .map(|balancer| balancer.tag.as_str())
            .collect::<HashSet<_>>();
        RoutingConfig {
            rules: self.parse_routing_rules(routing, &balancer_tags),
            balancers,
            domain_strategy,
        }
    }

    fn parse_routing_balancers(&mut self, routing: &Value) -> Vec<RoutingBalancer> {
        let Some(raw_balancers) = routing.get("balancers") else {
            return Vec::new();
        };
        let Some(balancers) = raw_balancers.as_array() else {
            self.error("$.routing.balancers", "field `balancers` must be an array");
            return Vec::new();
        };
        if balancers.len() > MAX_ROUTING_BALANCERS {
            self.error(
                "$.routing.balancers",
                format!(
                    "routing config contains {} balancers; maximum supported per configuration is {MAX_ROUTING_BALANCERS}",
                    balancers.len()
                ),
            );
            return Vec::new();
        }

        let mut seen_tags = HashSet::with_capacity(balancers.len());
        let mut selector_count = 0usize;
        balancers
            .iter()
            .enumerate()
            .filter_map(|(index, balancer)| {
                let parsed = self.parse_routing_balancer(balancer, index, &mut selector_count)?;
                if !seen_tags.insert(parsed.tag.clone()) {
                    self.error(
                        format!("$.routing.balancers[{index}].tag"),
                        format!("duplicate routing balancer tag {:?}", parsed.tag),
                    );
                    return None;
                }
                Some(parsed)
            })
            .collect()
    }

    fn parse_routing_balancer(
        &mut self,
        balancer: &Value,
        index: usize,
        selector_count: &mut usize,
    ) -> Option<RoutingBalancer> {
        let path = format!("$.routing.balancers[{index}]");
        if !balancer.is_object() {
            self.error(&path, "routing balancer must be an object");
            return None;
        }
        self.reject_unknown_fields(balancer, &path, &surface::BALANCER);

        let tag_path = format!("{path}.tag");
        let tag = self.optional_string_at(balancer, "tag", tag_path.clone())?;
        if tag.is_empty() {
            self.error(tag_path, "routing balancer tag cannot be empty");
            return None;
        }

        let selector_path = format!("{path}.selector");
        let selectors = match balancer.get("selector") {
            Some(Value::String(selector)) => vec![selector.clone()],
            Some(Value::Array(values)) => {
                let mut selectors = Vec::with_capacity(values.len());
                for (selector_index, selector) in values.iter().enumerate() {
                    let Some(selector) = selector.as_str() else {
                        self.error(
                            format!("{selector_path}[{selector_index}]"),
                            "routing balancer selector must be a string",
                        );
                        return None;
                    };
                    selectors.push(selector.to_owned());
                }
                selectors
            }
            Some(_) => {
                self.error(
                    selector_path,
                    "routing balancer selector must be a string or array",
                );
                return None;
            }
            None => {
                self.error(selector_path, "missing routing balancer selector");
                return None;
            }
        };
        if selectors.is_empty() {
            self.error(
                format!("{path}.selector"),
                "routing balancer selector cannot be empty",
            );
            return None;
        }
        *selector_count = selector_count.saturating_add(selectors.len());
        if *selector_count > MAX_ROUTING_BALANCER_SELECTORS {
            self.error(
                format!("{path}.selector"),
                format!(
                    "configuration exceeds the routing balancer selector budget (maximum {MAX_ROUTING_BALANCER_SELECTORS})"
                ),
            );
            return None;
        }

        let strategy = self.parse_routing_balancer_strategy(balancer, &path)?;
        let fallback_tag = match balancer.get("fallbackTag") {
            None | Some(Value::Null) => None,
            Some(Value::String(tag)) if tag.is_empty() => None,
            Some(Value::String(tag)) => Some(tag.clone()),
            Some(_) => {
                self.error(
                    format!("{path}.fallbackTag"),
                    "routing balancer fallbackTag must be a string or null",
                );
                return None;
            }
        };

        Some(RoutingBalancer {
            tag: tag.to_owned(),
            selectors,
            strategy,
            fallback_tag,
        })
    }

    fn parse_routing_balancer_strategy(
        &mut self,
        balancer: &Value,
        balancer_path: &str,
    ) -> Option<RoutingBalancerStrategy> {
        let Some(strategy) = balancer.get("strategy") else {
            return Some(RoutingBalancerStrategy::Random);
        };
        if strategy.is_null() {
            return Some(RoutingBalancerStrategy::Random);
        }
        let strategy_path = format!("{balancer_path}.strategy");
        if !strategy.is_object() {
            self.error(
                strategy_path,
                "routing balancer strategy must be an object or null",
            );
            return None;
        }
        self.reject_unknown_fields(strategy, &strategy_path, &surface::BALANCER_STRATEGY);
        let kind = match strategy.get("type") {
            None | Some(Value::Null) => "random",
            Some(Value::String(kind)) => kind.as_str(),
            Some(_) => {
                self.error(
                    format!("{strategy_path}.type"),
                    "routing balancer strategy type must be a string or null",
                );
                return None;
            }
        };
        if kind.eq_ignore_ascii_case("leastload") {
            return self
                .parse_least_load_settings(strategy.get("settings"), &strategy_path)
                .map(RoutingBalancerStrategy::LeastLoad);
        }
        if let Some(settings) = strategy.get("settings") {
            match settings {
                Value::Null => {}
                Value::Object(settings) if settings.is_empty() => {}
                _ => self.error(
                    format!("{strategy_path}.settings"),
                    "routing balancer strategy settings are only supported for leastLoad",
                ),
            }
        }
        if kind.eq_ignore_ascii_case("random") {
            Some(RoutingBalancerStrategy::Random)
        } else if kind.eq_ignore_ascii_case("roundrobin") {
            Some(RoutingBalancerStrategy::RoundRobin)
        } else if kind.eq_ignore_ascii_case("leastping") {
            Some(RoutingBalancerStrategy::LeastPing)
        } else {
            self.error(
                format!("{strategy_path}.type"),
                format!("unsupported routing balancer strategy `{kind}`"),
            );
            None
        }
    }

    fn parse_least_load_settings(
        &mut self,
        raw_settings: Option<&Value>,
        strategy_path: &str,
    ) -> Option<RoutingLeastLoadSettings> {
        let settings_path = format!("{strategy_path}.settings");
        let settings_value = match raw_settings {
            None | Some(Value::Null) => return Some(RoutingLeastLoadSettings::default()),
            Some(settings @ Value::Object(_)) => settings,
            Some(_) => {
                self.error(
                    &settings_path,
                    "leastLoad settings must be an object or null",
                );
                return None;
            }
        };
        self.reject_unknown_fields(settings_value, &settings_path, &surface::LEAST_LOAD);
        let settings = settings_value
            .as_object()
            .expect("leastLoad settings were validated as an object");

        let expected = match settings.get("expected") {
            None | Some(Value::Null) => 0,
            Some(value) => match value.as_u64() {
                Some(value) if value <= MAX_LEAST_LOAD_EXPECTED => value as u8,
                _ => {
                    self.error(
                        format!("{settings_path}.expected"),
                        format!(
                            "leastLoad expected must be an integer between 0 and {MAX_LEAST_LOAD_EXPECTED}"
                        ),
                    );
                    return None;
                }
            },
        };
        let max_rtt = match settings.get("maxRTT") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) if value.is_empty() => None,
            Some(Value::String(value)) => match parse_xray_duration(value) {
                Some(duration) if duration.is_zero() => None,
                Some(duration) if duration <= OBSERVATORY_PROBE_TIMEOUT => Some(duration),
                _ => {
                    self.error(
                        format!("{settings_path}.maxRTT"),
                        "leastLoad maxRTT must be a valid duration no greater than the 5s probe timeout",
                    );
                    return None;
                }
            },
            Some(_) => {
                self.error(
                    format!("{settings_path}.maxRTT"),
                    "leastLoad maxRTT must be a duration string or null",
                );
                return None;
            }
        };
        let tolerance_millionths = match settings.get("tolerance") {
            None | Some(Value::Null) => 0,
            Some(value) => match value.as_f64() {
                Some(value) if value.is_finite() && (0.0..=1.0).contains(&value) => {
                    if value == 0.0 {
                        0
                    } else {
                        ((value * 1_000_000.0).round() as u32).max(1)
                    }
                }
                _ => {
                    self.error(
                        format!("{settings_path}.tolerance"),
                        "leastLoad tolerance must be a number between 0 and 1",
                    );
                    return None;
                }
            },
        };
        let baselines =
            self.parse_least_load_baselines(settings.get("baselines"), &settings_path)?;
        let costs = self.parse_least_load_costs(settings.get("costs"), &settings_path)?;

        Some(RoutingLeastLoadSettings {
            expected,
            max_rtt,
            tolerance_millionths,
            baselines,
            costs,
        })
    }

    fn parse_least_load_baselines(
        &mut self,
        raw: Option<&Value>,
        settings_path: &str,
    ) -> Option<Vec<std::time::Duration>> {
        let path = format!("{settings_path}.baselines");
        let values = match raw {
            None | Some(Value::Null) => return Some(Vec::new()),
            Some(Value::Array(values)) if values.len() <= MAX_LEAST_LOAD_BASELINES => values,
            Some(Value::Array(_)) => {
                self.error(
                    &path,
                    format!("leastLoad baselines may contain at most {MAX_LEAST_LOAD_BASELINES} entries"),
                );
                return None;
            }
            Some(_) => {
                self.error(&path, "leastLoad baselines must be an array or null");
                return None;
            }
        };
        values
            .iter()
            .enumerate()
            .map(
                |(index, value)| match value.as_str().and_then(parse_xray_duration) {
                    Some(duration)
                        if !duration.is_zero() && duration <= OBSERVATORY_PROBE_TIMEOUT =>
                    {
                        Some(duration)
                    }
                    _ => {
                        self.error(
                            format!("{path}[{index}]"),
                            "leastLoad baseline must be a positive duration no greater than 5s",
                        );
                        None
                    }
                },
            )
            .collect()
    }

    fn parse_least_load_costs(
        &mut self,
        raw: Option<&Value>,
        settings_path: &str,
    ) -> Option<Vec<RoutingLeastLoadCost>> {
        let path = format!("{settings_path}.costs");
        let values = match raw {
            None | Some(Value::Null) => return Some(Vec::new()),
            Some(Value::Array(values)) if values.len() <= MAX_LEAST_LOAD_COSTS => values,
            Some(Value::Array(_)) => {
                self.error(
                    &path,
                    format!("leastLoad costs may contain at most {MAX_LEAST_LOAD_COSTS} entries"),
                );
                return None;
            }
            Some(_) => {
                self.error(&path, "leastLoad costs must be an array or null");
                return None;
            }
        };
        values
            .iter()
            .enumerate()
            .map(|(index, value)| {
                let item_path = format!("{path}[{index}]");
                let Some(cost) = value.as_object() else {
                    self.error(&item_path, "leastLoad cost must be an object");
                    return None;
                };
                self.reject_unknown_fields(value, &item_path, &surface::LEAST_LOAD_COST);
                if cost.get("regexp").and_then(Value::as_bool).unwrap_or(false) {
                    self.error(
                        format!("{item_path}.regexp"),
                        "leastLoad regexp costs are not supported by the bounded mobile profile",
                    );
                    return None;
                }
                if cost.get("regexp").is_some_and(|value| !value.is_boolean()) {
                    self.error(
                        format!("{item_path}.regexp"),
                        "leastLoad cost regexp must be a boolean",
                    );
                    return None;
                }
                let Some(tag_substring) = cost.get("match").and_then(Value::as_str) else {
                    self.error(
                        format!("{item_path}.match"),
                        "leastLoad cost match must be a string",
                    );
                    return None;
                };
                if tag_substring.is_empty() {
                    self.error(
                        format!("{item_path}.match"),
                        "leastLoad cost match cannot be empty",
                    );
                    return None;
                }
                let Some(value) = cost.get("value").and_then(Value::as_f64) else {
                    self.error(
                        format!("{item_path}.value"),
                        "leastLoad cost value must be a number",
                    );
                    return None;
                };
                if !value.is_finite() || value <= 0.0 || value > MAX_LEAST_LOAD_COST {
                    self.error(
                        format!("{item_path}.value"),
                        format!("leastLoad cost value must be greater than 0 and no greater than {MAX_LEAST_LOAD_COST}"),
                    );
                    return None;
                }
                Some(RoutingLeastLoadCost {
                    tag_substring: tag_substring.to_owned(),
                    value_millionths: ((value * 1_000_000.0).round() as u64).max(1),
                })
            })
            .collect()
    }

    fn parse_routing_domain_strategy(&mut self, routing: &Value) -> RoutingDomainStrategy {
        match self.optional_string_at(
            routing,
            "domainStrategy",
            "$.routing.domainStrategy".to_owned(),
        ) {
            None | Some("AsIs") => RoutingDomainStrategy::AsIs,
            Some("IPIfNonMatch") => RoutingDomainStrategy::IpIfNonMatch,
            Some("IPOnDemand") => RoutingDomainStrategy::IpOnDemand,
            Some(strategy) => {
                self.error(
                    "$.routing.domainStrategy",
                    format!("unsupported routing domainStrategy `{strategy}`"),
                );
                RoutingDomainStrategy::AsIs
            }
        }
    }

    fn parse_routing_rules(
        &mut self,
        routing: &Value,
        balancer_tags: &HashSet<&str>,
    ) -> Vec<RoutingRule> {
        let Some(raw_rules) = routing.get("rules") else {
            return Vec::new();
        };
        let Some(rules) = raw_rules.as_array() else {
            self.error("$.routing.rules", "field `rules` must be an array");
            return Vec::new();
        };
        if rules.len() > self.matcher_budget.limits.routing_rules {
            self.error(
                "$.routing.rules",
                format!(
                    "routing config contains {} rules; maximum supported per configuration is {}",
                    rules.len(),
                    self.matcher_budget.limits.routing_rules
                ),
            );
            return Vec::new();
        }

        rules
            .iter()
            .enumerate()
            .filter_map(|(index, rule)| self.parse_routing_rule(rule, index, balancer_tags))
            .collect()
    }

    fn parse_routing_rule(
        &mut self,
        rule: &Value,
        index: usize,
        balancer_tags: &HashSet<&str>,
    ) -> Option<RoutingRule> {
        let rule_path = format!("$.routing.rules[{index}]");
        if !rule.is_object() {
            self.error(&rule_path, "routing rule must be an object");
            return None;
        }

        self.reject_unknown_fields(rule, &rule_path, &surface::ROUTING_RULE);

        // Xray-core v26.10.31 does not read `type`, so any value is ignored.
        if !matches!(
            rule.get("ruleTag"),
            None | Some(Value::Null | Value::String(_))
        ) {
            self.error(
                format!("{rule_path}.ruleTag"),
                "field `ruleTag` must be a string",
            );
            return None;
        }
        let outbound_tag = self.routing_tag(rule, "outboundTag", &rule_path)?;
        let balancer_tag = self.routing_tag(rule, "balancerTag", &rule_path)?;
        // As in Xray-core, a nonempty outboundTag wins over balancerTag.
        let target = if !outbound_tag.is_empty() {
            RoutingRuleTarget::Outbound(outbound_tag.to_owned())
        } else if !balancer_tag.is_empty() {
            if !balancer_tags.contains(balancer_tag) {
                self.error(
                    format!("{rule_path}.balancerTag"),
                    format!("routing balancer {balancer_tag:?} is not configured"),
                );
                return None;
            }
            RoutingRuleTarget::Balancer(balancer_tag.to_owned())
        } else {
            self.error(
                format!("{rule_path}.outboundTag"),
                "routing rule requires outboundTag or balancerTag",
            );
            return None;
        };

        let inbound_tags = self
            .string_list(rule.get("inboundTag"), &format!("{rule_path}.inboundTag"))?
            .unwrap_or_default()
            .into_iter()
            .map(|entry| entry.text.to_owned())
            .collect();
        let networks = self.network_list(rule.get("network"), &format!("{rule_path}.network"))?;
        // Unlike a final rule, a routing rule checks ports for any `port`
        // given, so `0` and `""` match no port.
        let port_ranges = self
            .port_list(
                rule.get("port"),
                &format!("{rule_path}.port"),
                U16SelectorKind::RoutingPort,
            )?
            .map(|list| list.ranges);
        let domain_matchers = self.routing_rule_domains(rule, &rule_path)?;
        let ip_matchers = match self.string_list(rule.get("ip"), &format!("{rule_path}.ip"))? {
            Some(entries) if !entries.is_empty() => Some(
                self.routing_ip_matcher_set(
                    entries
                        .into_iter()
                        .map(|entry| (Some(entry.text), entry.path)),
                )?,
            ),
            _ => None,
        };
        let local_os = self.parse_routing_local_os(rule, &rule_path)?;
        let origin = self.routing_rule_origin(rule, &rule_path)?;
        // As in Xray-core, any entry sets a condition, and empty names drop.
        let protocols = self
            .string_list(rule.get("protocol"), &format!("{rule_path}.protocol"))?
            .filter(|entries| !entries.is_empty())
            .map(|entries| {
                entries
                    .into_iter()
                    .filter(|entry| !entry.text.is_empty())
                    .map(|entry| entry.text.to_owned())
                    .collect()
            });
        let attributes =
            self.routing_attributes(rule.get("attrs"), &format!("{rule_path}.attrs"))?;

        let rule = RoutingRule {
            inbound_tags,
            networks,
            port_ranges,
            domain_matchers,
            ip_matchers,
            local_os,
            origin,
            protocols,
            attributes,
            target,
        };
        if !rule.has_condition() {
            self.error(rule_path, "routing rule has no effective fields");
            return None;
        }
        Some(rule)
    }

    /// `sourceIP` (or `source`), `sourcePort`, `localIP`, `localPort` and
    /// `user`, read as Xray-core v26.10.31 reads them.
    fn routing_rule_origin(&mut self, rule: &Value, rule_path: &str) -> Option<RoutingOrigin> {
        // Go decodes both, but reads `source` only when `sourceIP` is absent
        // or null.
        let source_ip = self.string_list(rule.get("sourceIP"), &format!("{rule_path}.sourceIP"))?;
        let source = self.string_list(rule.get("source"), &format!("{rule_path}.source"))?;
        let source_ips = self.routing_ip_list(source_ip.or(source))?;
        let local_ips = {
            let local = self.string_list(rule.get("localIP"), &format!("{rule_path}.localIP"))?;
            self.routing_ip_list(local)?
        };
        let source_ports = self
            .port_list(
                rule.get("sourcePort"),
                &format!("{rule_path}.sourcePort"),
                U16SelectorKind::RoutingPort,
            )?
            .map(|list| list.ranges);
        let local_ports = self
            .port_list(
                rule.get("localPort"),
                &format!("{rule_path}.localPort"),
                U16SelectorKind::RoutingPort,
            )?
            .map(|list| list.ranges);
        let users = self.routing_users(rule.get("user"), &format!("{rule_path}.user"))?;
        Some(RoutingOrigin {
            source_ips,
            source_ports,
            local_ips,
            local_ports,
            users,
        })
    }

    /// IP rules from a `StringList`; an absent, `null` or empty list sets no
    /// condition.
    fn routing_ip_list(
        &mut self,
        entries: Option<Vec<ListEntry<'_>>>,
    ) -> Option<Option<IpMatcherSet>> {
        match entries {
            Some(entries) if !entries.is_empty() => Some(Some(
                self.routing_ip_matcher_set(
                    entries
                        .into_iter()
                        .map(|entry| (Some(entry.text), entry.path)),
                )?,
            )),
            _ => Some(None),
        }
    }

    /// `user`: names, and `regexp:` patterns longer than the prefix. As in
    /// Xray-core, any entry sets a condition, empty names are dropped, and a
    /// pattern that does not compile is ignored, here with a warning.
    fn routing_users(&mut self, raw: Option<&Value>, path: &str) -> Option<Option<RoutingUsers>> {
        let Some(entries) = self.string_list(raw, path)? else {
            return Some(None);
        };
        if entries.is_empty() {
            return Some(None);
        }
        let mut users = RoutingUsers::default();
        for entry in entries {
            match entry.text.strip_prefix("regexp:") {
                Some(pattern) if !pattern.is_empty() => match RegexMatcher::new(pattern) {
                    Ok(pattern) => users.patterns.push(pattern),
                    Err(error) => self.warning(
                        &entry.path,
                        format!("ignoring the user pattern, as Xray-core does: {error}"),
                    ),
                },
                _ if entry.text.is_empty() => {}
                _ => users.names.push(entry.text.to_owned()),
            }
        }
        Some(Some(users))
    }

    /// `attrs`, Go's `map[string]string` of attribute names to regular
    /// expressions. As in Xray-core, `null` or `{}` sets no condition, a
    /// `null` pattern reads as an empty one, and a pattern that does not
    /// compile fails the config, where Xray-core panics.
    fn routing_attributes(
        &mut self,
        raw: Option<&Value>,
        path: &str,
    ) -> Option<Option<RoutingAttributes>> {
        let entries = match raw {
            None | Some(Value::Null) => return Some(None),
            Some(Value::Object(entries)) => entries,
            Some(_) => {
                self.error(path, "field `attrs` must be an object of strings");
                return None;
            }
        };
        if entries.is_empty() {
            return Some(None);
        }
        let mut attributes = RoutingAttributes::default();
        for (name, pattern) in entries {
            let pattern_path = format!("{path}.{name}");
            let pattern = match pattern {
                Value::String(pattern) => pattern.as_str(),
                Value::Null => "",
                _ => {
                    self.error(pattern_path, "an attribute pattern must be a string");
                    return None;
                }
            };
            match RegexMatcher::new(pattern) {
                Ok(pattern) => attributes.insert(name, pattern),
                Err(error) => {
                    self.error(
                        pattern_path,
                        format!("attribute pattern does not compile: {}", error.message),
                    );
                    return None;
                }
            }
        }
        Some(Some(attributes))
    }

    /// `outboundTag` or `balancerTag`: a string, or empty when absent or
    /// `null`.
    fn routing_tag<'v>(&mut self, rule: &'v Value, key: &str, rule_path: &str) -> Option<&'v str> {
        match rule.get(key) {
            None | Some(Value::Null) => Some(""),
            Some(Value::String(tag)) => Some(tag),
            Some(_) => {
                self.error(
                    format!("{rule_path}.{key}"),
                    format!("field `{key}` must be a string"),
                );
                None
            }
        }
    }

    /// `domain` and `domains`, each a `StringList` of domain rules. As in
    /// Xray-core, `domains` replaces `domain` when both are given, though
    /// both must parse.
    fn routing_rule_domains(
        &mut self,
        rule: &Value,
        rule_path: &str,
    ) -> Option<Option<DomainMatcherSet>> {
        let domain =
            self.routing_domain_list(rule.get("domain"), &format!("{rule_path}.domain"))?;
        let domains =
            self.routing_domain_list(rule.get("domains"), &format!("{rule_path}.domains"))?;
        Some(
            if rule.get("domains").is_some_and(|value| !value.is_null()) {
                domains
            } else {
                domain
            },
        )
    }

    fn routing_domain_list(
        &mut self,
        raw: Option<&Value>,
        path: &str,
    ) -> Option<Option<DomainMatcherSet>> {
        self.domain_rule_list(raw, path, DomainNameMode::Routing)
    }

    /// Xray's `localOS` is a Go `StringList`: an array of strings, or one
    /// string split at commas without trimming. Names are not validated; one
    /// that is no `runtime.GOOS` value simply never matches.
    fn parse_routing_local_os(&mut self, rule: &Value, rule_path: &str) -> Option<Vec<String>> {
        let path = format!("{rule_path}.localOS");
        match rule.get("localOS") {
            None | Some(Value::Null) => Some(Vec::new()),
            // As in Go, `""` splits into one empty name that no platform has.
            Some(Value::String(names)) => Some(names.split(',').map(str::to_owned).collect()),
            Some(Value::Array(names)) => names
                .iter()
                .enumerate()
                .map(|(index, name)| match name {
                    Value::String(name) => Some(name.to_owned()),
                    // Go reads `null` as an empty name.
                    Value::Null => Some(String::new()),
                    _ => {
                        self.error(format!("{path}[{index}]"), "localOS entry must be a string");
                        None
                    }
                })
                .collect(),
            Some(_) => {
                self.error(
                    path,
                    "localOS must be a string, an array of strings or null",
                );
                None
            }
        }
    }
}

impl Parser<'_> {
    fn parse_dns(&mut self) -> DnsConfig {
        let Some(dns) = self.root.get("dns") else {
            return DnsConfig::default();
        };
        let dns_path = "$.dns";
        if !dns.is_object() {
            self.error(dns_path, "dns must be an object");
            return DnsConfig::default();
        }

        self.reject_unknown_fields(dns, dns_path, &surface::DNS);
        let (query_strategy, check_system_routes) = self.parse_dns_query_strategy(dns);
        let disable_cache = self
            .optional_bool_at(dns, "disableCache", "$.dns.disableCache".to_owned())
            .unwrap_or(false);
        let serve_stale = self
            .optional_bool_at(dns, "serveStale", "$.dns.serveStale".to_owned())
            .unwrap_or(false);
        let serve_expired_ttl = self
            .optional_u32_at(dns, "serveExpiredTTL", "$.dns.serveExpiredTTL".to_owned())
            .unwrap_or(0);
        if serve_stale && disable_cache {
            self.error(
                "$.dns.serveStale",
                "dns serveStale requires caching; disableCache must be false",
            );
        }
        if serve_stale && serve_expired_ttl == 0 {
            self.error(
                "$.dns.serveExpiredTTL",
                "dns serveStale requires an explicit nonzero bounded serveExpiredTTL",
            );
        }
        if serve_expired_ttl > MAX_DNS_SERVE_EXPIRED_TTL_SECONDS {
            self.error(
                "$.dns.serveExpiredTTL",
                format!(
                    "dns serveExpiredTTL must not exceed {MAX_DNS_SERVE_EXPIRED_TTL_SECONDS} seconds"
                ),
            );
        }
        DnsConfig {
            fake_ip: self.parse_dns_fake_ip(dns),
            servers: self.parse_dns_servers(dns, query_strategy),
            hosts: self.parse_dns_hosts(dns),
            tag: self
                .nullable_string_at(dns, "tag", "$.dns.tag".to_owned())
                .unwrap_or_default()
                .to_owned(),
            query_strategy,
            check_system_routes,
            disable_cache,
            serve_stale,
            serve_expired_ttl,
            disable_fallback: self
                .optional_bool_at(dns, "disableFallback", "$.dns.disableFallback".to_owned())
                .unwrap_or(false),
            disable_fallback_if_match: self
                .optional_bool_at(
                    dns,
                    "disableFallbackIfMatch",
                    "$.dns.disableFallbackIfMatch".to_owned(),
                )
                .unwrap_or(false),
            client_ip: self.parse_dns_client_ip(dns.get("clientIp"), "$.dns.clientIp"),
            // Go reads a JSON null into a bool as false.
            enable_parallel_query: match dns.get("enableParallelQuery") {
                None | Some(Value::Null) => false,
                Some(_) => self
                    .optional_bool_at(
                        dns,
                        "enableParallelQuery",
                        "$.dns.enableParallelQuery".to_owned(),
                    )
                    .unwrap_or(false),
            },
        }
    }

    /// Xray-core's `clientIp`: an IP address, read as Xray-core reads an
    /// address, that servers send as the EDNS client subnet. `null` or absent
    /// is none, and a domain fails, as in Xray-core.
    fn parse_dns_client_ip(&mut self, raw: Option<&Value>, path: &str) -> Option<IpAddr> {
        match raw? {
            Value::Null => None,
            Value::String(text) => match parse_xray_ip_address(text) {
                Some(ip) => Some(ip.to_canonical()),
                None => {
                    self.error(path, format!("dns clientIp `{text}` is not an IP address"));
                    None
                }
            },
            _ => {
                self.error(path, "dns clientIp must be a string");
                None
            }
        }
    }

    /// The global `queryStrategy`, and whether it is `UseSystem`.
    fn parse_dns_query_strategy(&mut self, dns: &Value) -> (DnsQueryStrategy, bool) {
        self.parse_dns_query_strategy_at(dns.get("queryStrategy"), "$.dns.queryStrategy")
    }

    /// A `queryStrategy` and whether it is `UseSystem`, which Xray-core reads
    /// as `UseIP` narrowed per lookup to the families the system has a route
    /// for.
    fn parse_dns_query_strategy_at(
        &mut self,
        raw_strategy: Option<&Value>,
        path: &str,
    ) -> (DnsQueryStrategy, bool) {
        let Some(raw_strategy) = raw_strategy else {
            return (DnsQueryStrategy::default(), false);
        };
        let Some(strategy) = raw_strategy.as_str() else {
            self.error(path, "dns queryStrategy must be a string");
            return (DnsQueryStrategy::default(), false);
        };

        let strategy_for = |strategy| (strategy, false);
        match strategy.to_ascii_lowercase().as_str() {
            "useip" | "use_ip" | "use-ip" => strategy_for(DnsQueryStrategy::UseIp),
            "useip4" | "useipv4" | "use_ip4" | "use_ipv4" | "use_ip_v4" | "use-ip4"
            | "use-ipv4" | "use-ip-v4" => strategy_for(DnsQueryStrategy::UseIpv4),
            "useip6" | "useipv6" | "use_ip6" | "use_ipv6" | "use_ip_v6" | "use-ip6"
            | "use-ipv6" | "use-ip-v6" => strategy_for(DnsQueryStrategy::UseIpv6),
            "usesys" | "usesystem" | "use_sys" | "use_system" | "use-sys" | "use-system" => {
                (DnsQueryStrategy::UseIp, true)
            }
            _ => {
                self.error(
                    path,
                    format!(
                        "unsupported dns queryStrategy `{strategy}`; expected UseIP, UseIPv4, UseIPv6, or UseSystem"
                    ),
                );
                (DnsQueryStrategy::default(), false)
            }
        }
    }

    fn parse_dns_servers(
        &mut self,
        dns: &Value,
        global_query_strategy: DnsQueryStrategy,
    ) -> Vec<DnsServerConfig> {
        let Some(raw_servers) = dns.get("servers") else {
            return Vec::new();
        };
        let Some(servers) = raw_servers.as_array() else {
            self.error("$.dns.servers", "field `servers` must be an array");
            return Vec::new();
        };
        if servers.len() > MAX_DNS_SERVERS {
            self.error(
                "$.dns.servers",
                format!(
                    "dns config contains {} servers; maximum supported per configuration is {}",
                    servers.len(),
                    MAX_DNS_SERVERS
                ),
            );
            return Vec::new();
        }

        servers
            .iter()
            .enumerate()
            .filter_map(|(index, server)| {
                let path = format!("$.dns.servers[{index}]");
                match server {
                    Value::String(server) => self.parse_dns_server(server, &path),
                    Value::Object(_) => {
                        self.parse_dns_name_server(server, &path, global_query_strategy)
                    }
                    _ => {
                        self.error(path, "dns server must be a string or an object");
                        None
                    }
                }
            })
            .collect()
    }

    fn parse_dns_name_server(
        &mut self,
        server: &Value,
        path: &str,
        global_query_strategy: DnsQueryStrategy,
    ) -> Option<DnsServerConfig> {
        self.reject_unknown_fields(server, path, &surface::DNS_SERVER);

        let address_path = format!("{path}.address");
        let Some(address) = self.optional_string_at(server, "address", address_path.clone()) else {
            if server.get("address").is_none() {
                self.error(address_path, "missing dns server address");
            }
            return None;
        };
        let port_path = format!("{path}.port");
        let port = if server.get("port").is_some() {
            self.u16_at(server, "port", port_path.clone())?
        } else {
            53
        };
        let port = if port == 0 { 53 } else { port };
        let (transport, endpoint, https_path) = match parse_dns_https_server_uri(address) {
            Ok(Some((transport, endpoint, https_path))) => (transport, endpoint, Some(https_path)),
            Ok(None) => match parse_dns_tcp_server_uri(address) {
                Ok(Some((transport, endpoint))) => (transport, endpoint, None),
                Ok(None) => (
                    DnsServerTransport::Classic,
                    self.parse_dns_server_endpoint(address, port, &address_path)?,
                    None,
                ),
                Err(message) => {
                    self.error(&address_path, message);
                    return None;
                }
            },
            Err(message) => {
                self.error(&address_path, message);
                return None;
            }
        };
        let domains = self.parse_dns_server_domains(server, path)?;
        let (expected_ips, unexpected_ips) = self.parse_dns_server_ip_filters(server, path)?;
        let timeout_path = format!("{path}.timeoutMs");
        let timeout_ms = match server.get("timeoutMs") {
            None | Some(Value::Null) => 0,
            Some(_) => self.optional_u64_at(server, "timeoutMs", timeout_path.clone())?,
        };
        if timeout_ms > MAX_DNS_SERVER_TIMEOUT_MS {
            self.error(
                timeout_path,
                format!(
                    "dns server timeoutMs {timeout_ms} exceeds the largest timeout safe across Xray duration conversions {MAX_DNS_SERVER_TIMEOUT_MS}ms"
                ),
            );
            return None;
        }
        let query_strategy_path = format!("{path}.queryStrategy");
        let (query_strategy, check_system_routes) =
            self.parse_dns_query_strategy_at(server.get("queryStrategy"), &query_strategy_path);
        if !dns_query_strategies_overlap(global_query_strategy, query_strategy) {
            self.error(
                query_strategy_path,
                "dns server queryStrategy has no address family in common with global dns.queryStrategy",
            );
            return None;
        }

        let tag = self
            .nullable_string_at(server, "tag", format!("{path}.tag"))
            .unwrap_or_default()
            .to_owned();
        let skip_fallback = self
            .optional_bool_at(server, "skipFallback", format!("{path}.skipFallback"))
            .unwrap_or(false);
        let client_ip =
            self.parse_dns_client_ip(server.get("clientIp"), &format!("{path}.clientIp"));
        let policy_key = Self::dns_policy_key(server, client_ip, skip_fallback, &tag);
        Some(DnsServerConfig::Policy(Box::new(DnsNameServerConfig {
            endpoint,
            transport,
            https_path,
            domains,
            expected_ips,
            unexpected_ips,
            tag,
            timeout_ms,
            skip_fallback,
            query_strategy,
            check_system_routes,
            final_query: self
                .optional_bool_at(server, "finalQuery", format!("{path}.finalQuery"))
                .unwrap_or(false),
            client_ip,
            policy_key,
        })))
    }

    /// The policy key Xray-core v26.10.31's config builder writes for an
    /// object server: its own `clientIp`, `skipFallback`, `queryStrategy` and
    /// `tag` (trimmed and lowercased), then its `domains`, `expectedIPs`,
    /// `expectIPs` and `unexpectedIPs` as written, each trimmed, lowercased
    /// and sorted.
    fn dns_policy_key(
        server: &Value,
        client_ip: Option<IpAddr>,
        skip_fallback: bool,
        tag: &str,
    ) -> String {
        let normalize = |text: &str| text.trim().to_lowercase();
        // Go's Address.String() puts an IPv6 address in brackets.
        let mut key = match client_ip {
            Some(IpAddr::V4(ip)) => format!("client={ip}|"),
            Some(IpAddr::V6(ip)) => format!("client=[{ip}]|"),
            None => "client=none|".to_owned(),
        };
        key.push_str(if skip_fallback { "skip=1|" } else { "skip=0|" });
        let query_strategy = server
            .get("queryStrategy")
            .and_then(Value::as_str)
            .unwrap_or_default();
        key.push_str(&format!(
            "qs={}|tag={}|",
            normalize(query_strategy),
            normalize(tag)
        ));
        for (field, name) in [
            ("domains", "domains"),
            ("expectedIPs", "expected"),
            ("expectIPs", "expect"),
            ("unexpectedIPs", "unexpected"),
        ] {
            let mut values: Vec<String> = go_string_list(server.get(field))
                .into_iter()
                .map(|value| normalize(&value))
                .collect();
            if values.is_empty() {
                key.push_str(&format!("{name}=[]|"));
            } else {
                values.sort();
                key.push_str(&format!("{name}={}|", values.join(",")));
            }
        }
        key
    }

    fn parse_dns_server_ip_filters(
        &mut self,
        server: &Value,
        path: &str,
    ) -> Option<(DnsIpFilter, DnsIpFilter)> {
        let expected_path = format!("{path}.expectedIPs");
        let alias_path = format!("{path}.expectIPs");
        let expected = self.parse_dns_string_list(server, "expectedIPs", &expected_path)?;
        let alias = self.parse_dns_string_list(server, "expectIPs", &alias_path)?;
        let expected_ips = if expected.is_empty() {
            self.parse_dns_ip_filter(&alias, &alias_path)?
        } else {
            self.parse_dns_ip_filter(&expected, &expected_path)?
        };

        let unexpected_path = format!("{path}.unexpectedIPs");
        let unexpected = self.parse_dns_string_list(server, "unexpectedIPs", &unexpected_path)?;
        let unexpected_ips = self.parse_dns_ip_filter(&unexpected, &unexpected_path)?;

        Some((expected_ips, unexpected_ips))
    }

    fn parse_dns_string_list<'value>(
        &mut self,
        value: &'value Value,
        key: &str,
        path: &str,
    ) -> Option<Vec<&'value str>> {
        let Some(raw) = value.get(key) else {
            return Some(Vec::new());
        };

        match raw {
            Value::Null => Some(Vec::new()),
            Value::String(values) => Some(values.split(',').collect()),
            Value::Array(values) => {
                let mut strings = Vec::with_capacity(values.len());
                for (index, value) in values.iter().enumerate() {
                    let Some(value) = value.as_str() else {
                        self.error(
                            format!("{path}[{index}]"),
                            "dns server IP matcher must be a string",
                        );
                        return None;
                    };
                    strings.push(value);
                }
                Some(strings)
            }
            _ => {
                self.error(path, format!("field `{key}` must be a string or an array"));
                None
            }
        }
    }

    fn parse_dns_ip_filter(
        &mut self,
        values: &[&str],
        path: &str,
    ) -> Option<DnsIpFilter> {
        let mut filter = DnsIpFilter::builder();
        for (index, value) in values.iter().copied().enumerate() {
            if value == "*" {
                filter.set_soft(true);
                continue;
            }

            let item_path = format!("{path}[{index}]");
            if self.matcher_budget.remaining_ip_matchers() == 0 {
                self.ip_matcher_budget_error(&item_path);
                return None;
            }
            let matchers = if dns_ip_rule_uses_geodata(value) {
                filter.geoip()
            } else {
                filter.custom()
            };
            let inserted = self.parse_dns_ip_matcher(value, &item_path, matchers)?;
            if !self.matcher_budget.consume_ip_matchers(inserted) {
                self.ip_matcher_budget_error(&item_path);
                return None;
            }
        }
        Some(filter.build())
    }

    fn parse_dns_server_endpoint(
        &mut self,
        address: &str,
        port: u16,
        path: &str,
    ) -> Option<DnsServerEndpoint> {
        if address.is_empty() {
            self.error(path, "dns server address cannot be empty");
            return None;
        }
        if address.trim() != address {
            self.error(
                path,
                "dns server address must not contain surrounding whitespace",
            );
            return None;
        }
        if let Ok(ip) = address.parse::<IpAddr>() {
            if is_tun_reserved_ip(ip) {
                self.error(
                    path,
                    "dns server cannot point at a tunnel-local DNS address",
                );
                return None;
            }
            return Some(DnsServerEndpoint::Ip(SocketAddr::new(ip, port)));
        }
        if is_special_dns_server(address) {
            self.error(
                path,
                format!("special dns server `{address}` is not supported yet"),
            );
            return None;
        }
        if address.parse::<SocketAddr>().is_ok() || address.contains(':') {
            self.error(
                path,
                "object dns server address must not include a port or unsupported URL scheme",
            );
            return None;
        }

        Some(DnsServerEndpoint::Domain {
            domain: address.to_owned(),
            port,
        })
    }

    /// A server's `domains`, a `StringList` of domain rules as Xray-core's
    /// `geodata.ParseDomainRules` reads them, plain text being a substring.
    fn parse_dns_server_domains(
        &mut self,
        server: &Value,
        path: &str,
    ) -> Option<DomainMatcherSet> {
        let domains_path = format!("{path}.domains");
        let domains =
            self.domain_rule_list(server.get("domains"), &domains_path, DomainNameMode::Dns)?;
        Some(domains.unwrap_or_default())
    }

    fn parse_dns_server(&mut self, server: &str, path: &str) -> Option<DnsServerConfig> {
        if server.is_empty() {
            self.error(path, "dns server cannot be empty");
            return None;
        }
        if server.trim() != server {
            self.error(path, "dns server must not contain surrounding whitespace");
            return None;
        }
        if is_special_dns_server(server) {
            self.error(
                path,
                format!("special dns server `{server}` is not supported yet"),
            );
            return None;
        }

        match parse_dns_https_server_uri(server) {
            Ok(Some((transport, endpoint, https_path))) => {
                return Some(dns_stream_server_policy(
                    transport,
                    endpoint,
                    Some(https_path),
                ));
            }
            Ok(None) => {}
            Err(message) => {
                self.error(path, message);
                return None;
            }
        }

        match parse_dns_tcp_server_uri(server) {
            Ok(Some((transport, endpoint))) => {
                return Some(dns_stream_server_policy(transport, endpoint, None));
            }
            Ok(None) => {}
            Err(message) => {
                self.error(path, message);
                return None;
            }
        }

        if let Ok(socket_addr) = server.parse::<SocketAddr>() {
            if socket_addr.port() == 0 {
                self.error(path, "dns server port must be greater than zero");
                return None;
            }
            if is_tun_reserved_ip(socket_addr.ip()) {
                self.error(
                    path,
                    "dns server cannot point at a tunnel-local DNS address",
                );
                return None;
            }
            return Some(DnsServerConfig::Ip(socket_addr));
        }
        if let Ok(ip) = server.parse::<IpAddr>() {
            if is_tun_reserved_ip(ip) {
                self.error(
                    path,
                    "dns server cannot point at a tunnel-local DNS address",
                );
                return None;
            }
            return Some(DnsServerConfig::Ip(SocketAddr::new(ip, 53)));
        }

        let (domain, port) = match server.rsplit_once(':') {
            Some((domain, port)) if !domain.contains(':') => {
                let Some(port) = port.parse::<u16>().ok() else {
                    self.error(path, format!("invalid dns server port `{port}`"));
                    return None;
                };
                if port == 0 {
                    self.error(path, "dns server port must be greater than zero");
                    return None;
                }
                (domain, port)
            }
            _ => (server, 53),
        };
        if domain.is_empty() {
            self.error(path, "dns server domain cannot be empty");
            return None;
        }

        Some(DnsServerConfig::Domain {
            domain: domain.to_owned(),
            port,
        })
    }

    fn parse_dns_hosts(&mut self, dns: &Value) -> DomainHostIndex<DnsHostTarget> {
        let mut index = DomainHostIndex::new();
        let Some(raw_hosts) = dns.get("hosts") else {
            return index;
        };
        let Some(hosts) = raw_hosts.as_object() else {
            self.error("$.dns.hosts", "field `hosts` must be an object");
            return index;
        };

        for (host, target) in hosts {
            let path = format!("$.dns.hosts.{host}");
            let Some(target) = self.parse_dns_host_target(target, &path) else {
                continue;
            };
            let remaining = self.matcher_budget.remaining_domain_matchers();
            if remaining == 0 {
                self.domain_matcher_budget_error(&path);
                continue;
            }
            let Some(matchers) = self.parse_dns_host_matcher(host, &path, remaining) else {
                continue;
            };
            if !self.matcher_budget.consume_domain_matchers(matchers.len()) {
                self.domain_matcher_budget_error(&path);
                continue;
            }
            index.extend(
                matchers
                    .into_iter()
                    .map(|matcher| (matcher, target.clone())),
            );
        }

        index
    }

    /// A `dns.hosts` key, a domain rule as Xray-core's
    /// `geodata.ParseDomainRule` reads it, plain text being the whole name.
    fn parse_dns_host_matcher(
        &mut self,
        value: &str,
        path: &str,
        max_matchers: usize,
    ) -> Option<Vec<DomainMatcher>> {
        self.domain_rule(value, path, max_matchers, PlainDomain::Full)
    }

    fn parse_dns_host_target(
        &mut self,
        target: &Value,
        path: &str,
    ) -> Option<DnsHostTarget> {
        if let Some(target) = target.as_str() {
            if let Some(rcode) = target.strip_prefix('#') {
                return self.parse_dns_host_rcode(rcode, path);
            }
            return Some(match target.parse::<IpAddr>() {
                Ok(ip) => DnsHostTarget::Ip(ip),
                Err(_) => DnsHostTarget::Domain(target.to_owned()),
            });
        }

        let Some(targets) = target.as_array() else {
            self.error(path, "dns host target must be a string or an array");
            return None;
        };
        if targets.is_empty() {
            self.error(path, "dns host target array must not be empty");
            return None;
        }

        let mut ips = Vec::with_capacity(targets.len());
        for (index, target) in targets.iter().enumerate() {
            let element_path = format!("{path}[{index}]");
            let Some(target) = target.as_str() else {
                self.error(element_path, "dns host target array item must be a string");
                return None;
            };
            let Ok(ip) = target.parse::<IpAddr>() else {
                self.error(
                    element_path,
                    "dns host target array item must be an IP address",
                );
                return None;
            };
            ips.push(ip);
        }

        Some(DnsHostTarget::Ips(ips))
    }

    /// Xray-core's `"#N"` hosts value (`app/dns/hosts.go`): answer with DNS
    /// RCODE `N`. Go accepts any `strconv.Atoi` integer and ORs it into the
    /// header flags; only the 4-bit RCODE range 0..=15 is accepted here.
    fn parse_dns_host_rcode(&mut self, rcode: &str, path: &str) -> Option<DnsHostTarget> {
        match rcode.parse::<i64>().map(u8::try_from) {
            Ok(Ok(rcode)) if rcode <= MAX_DNS_HOST_RCODE => Some(DnsHostTarget::Rcode(rcode)),
            _ => {
                self.error(
                    path,
                    "dns host rcode target must be `#` followed by a DNS RCODE from 0 to 15",
                );
                None
            }
        }
    }

    fn parse_dns_fake_ip(&mut self, dns: &Value) -> Option<DnsFakeIpConfig> {
        let fake_ip = dns.get("fakeIp")?;
        let fake_ip_path = "$.dns.fakeIp";
        if !fake_ip.is_object() {
            self.error(fake_ip_path, "dns fakeIp must be an object");
            return None;
        }

        self.reject_unknown_fields(fake_ip, fake_ip_path, &surface::FAKE_IP);
        let enabled = self
            .optional_bool_at(fake_ip, "enabled", format!("{fake_ip_path}.enabled"))
            .unwrap_or(false);
        let ttl = self
            .optional_u32_at(fake_ip, "ttl", format!("{fake_ip_path}.ttl"))
            .unwrap_or(60);

        if !enabled {
            return None;
        }
        if ttl == 0 {
            self.error(
                format!("{fake_ip_path}.ttl"),
                "fakeIp ttl must be greater than zero",
            );
            return None;
        }

        let ipv4_pool_path = format!("{fake_ip_path}.ipv4Pool");
        let Some(raw_pool) = self.optional_string_at(fake_ip, "ipv4Pool", ipv4_pool_path.clone())
        else {
            if fake_ip.get("ipv4Pool").is_none() {
                self.error(ipv4_pool_path, "missing fakeIp ipv4Pool");
            }
            return None;
        };
        let pool = self.parse_ip_cidr(raw_pool, &ipv4_pool_path)?;
        if !matches!(pool.network(), IpAddr::V4(_)) {
            self.error(ipv4_pool_path, "fakeIp ipv4Pool must be an IPv4 CIDR");
            return None;
        }

        let usable_address_count = fake_ip_usable_address_count(pool);
        if usable_address_count == 0 {
            self.error(ipv4_pool_path, "fakeIp ipv4Pool has no usable addresses");
            return None;
        }

        let pool_size_path = format!("{fake_ip_path}.poolSize");
        let explicit_pool_size = self.optional_u32_at(fake_ip, "poolSize", pool_size_path.clone());
        let pool_size = match explicit_pool_size {
            Some(0) => {
                self.error(pool_size_path, "fakeIp poolSize must be greater than zero");
                return None;
            }
            Some(pool_size) if u64::from(pool_size) > usable_address_count => {
                self.error(
                    pool_size_path,
                    format!(
                        "fakeIp poolSize exceeds the {usable_address_count} usable addresses in ipv4Pool"
                    ),
                );
                return None;
            }
            Some(pool_size) => pool_size,
            None => u32::try_from(usable_address_count.min(u64::from(DEFAULT_FAKE_IP_POOL_SIZE)))
                .unwrap_or(DEFAULT_FAKE_IP_POOL_SIZE),
        };

        Some(DnsFakeIpConfig {
            enabled,
            ipv4_pool: pool,
            pool_size,
            ttl,
        })
    }

    fn dns_rewrite_text_at<'a>(
        &mut self,
        settings: &'a Value,
        key: &str,
        path: String,
    ) -> Option<Option<&'a str>> {
        match settings.get(key) {
            None | Some(Value::Null) => Some(None),
            Some(Value::String(value)) => Some(Some(value)),
            Some(_) => {
                self.error(path, format!("field `{key}` must be a string or null"));
                None
            }
        }
    }

    fn parse_dns_rewrite_network(
        &mut self,
        network: &str,
        path: String,
    ) -> Option<Network> {
        if network.is_empty() {
            None
        } else if network.eq_ignore_ascii_case("tcp") {
            Some(Network::Tcp)
        } else if network.eq_ignore_ascii_case("udp") {
            Some(Network::Udp)
        } else {
            self.error(path, format!("unsupported dns rewrite network `{network}`"));
            None
        }
    }

    fn parse_dns_rewrite_address(
        &mut self,
        address: &str,
        path: String,
    ) -> Option<TargetAddr> {
        let address = normalize_xray_address_text(address);
        if address.starts_with("env:") {
            self.error(
                path,
                "dns rewrite address environment references are not supported",
            );
            return None;
        }
        if address.is_empty() {
            self.error(path, "dns rewrite address cannot be empty");
            return None;
        }

        Some(
            address
                .parse::<IpAddr>()
                .map_or_else(|_| TargetAddr::Domain(address.to_owned()), TargetAddr::Ip),
        )
    }

    fn parse_dns_outbound_rules(
        &mut self,
        raw_rules: Option<&Value>,
        settings_path: &str,
    ) -> Option<Vec<DnsOutboundRule>> {
        let rules_path = format!("{settings_path}.rules");
        let rules = match raw_rules {
            None | Some(Value::Null) => return Some(Vec::new()),
            Some(Value::Array(rules)) => rules,
            Some(_) => {
                self.error(&rules_path, "dns outbound rules must be an array or null");
                return None;
            }
        };
        if !self.selector_budget.consume_dns_outbound_rules(rules.len()) {
            self.error(
                &rules_path,
                format!(
                    "configuration exceeds the DNS outbound rule budget (maximum {MAX_DNS_OUTBOUND_RULES})"
                ),
            );
            return None;
        }

        let mut parsed = Vec::with_capacity(rules.len());
        for (index, rule) in rules.iter().enumerate() {
            parsed.push(self.parse_dns_outbound_rule(rule, &format!("{rules_path}[{index}]"))?);
        }
        Some(parsed)
    }

    /// A rule's `qType`, Xray-core's `PortList`. The rule then answers the
    /// types the ranges cover; with none, as when every range is reversed,
    /// it answers every type.
    fn parse_dns_qtype_ranges(
        &mut self,
        raw: Option<&Value>,
        path: &str,
    ) -> Option<Vec<DnsQTypeRange>> {
        let Some(list) = self.port_list(raw, path, U16SelectorKind::DnsQType)? else {
            return Some(Vec::new());
        };
        Some(
            list.ranges
                .into_iter()
                .filter_map(|range| DnsQTypeRange::new(range.start, range.end).ok())
                .collect(),
        )
    }

    /// A rule's `domain`, a `StringList` of domain rules. As in Xray-core,
    /// an absent, `null` or empty list sets no condition, while any rule in
    /// it does, even a geosite selection with no domain.
    fn parse_dns_outbound_domain_matchers(
        &mut self,
        raw: Option<&Value>,
        rule_path: &str,
    ) -> Option<Option<DomainMatcherSet>> {
        self.domain_rule_list(raw, &format!("{rule_path}.domain"), DomainNameMode::Dns)
    }

    fn parse_legacy_dns_outbound_rules(
        &mut self,
        settings: &Value,
        settings_path: &str,
    ) -> Option<Vec<DnsOutboundRule>> {
        let mode_path = format!("{settings_path}.nonIPQuery");
        let mode = match settings.get("nonIPQuery") {
            None | Some(Value::Null) => LegacyDnsNonIpMode::Reject,
            Some(Value::String(mode)) if mode.is_empty() => LegacyDnsNonIpMode::Reject,
            Some(Value::String(mode)) if mode == "reject" => LegacyDnsNonIpMode::Reject,
            Some(Value::String(mode)) if mode == "drop" => LegacyDnsNonIpMode::Drop,
            Some(Value::String(mode)) if mode == "skip" => LegacyDnsNonIpMode::Skip,
            Some(Value::String(mode)) => {
                self.error(
                    mode_path,
                    format!("unknown dns outbound nonIPQuery `{mode}`"),
                );
                return None;
            }
            Some(_) => {
                self.error(
                    mode_path,
                    "dns outbound nonIPQuery must be a string or null",
                );
                return None;
            }
        };

        let block_path = format!("{settings_path}.blockTypes");
        let mut blocked = Vec::new();
        match settings.get("blockTypes") {
            None | Some(Value::Null) => {}
            Some(Value::Array(values)) => {
                for (index, value) in values.iter().enumerate() {
                    let item_path = format!("{block_path}[{index}]");
                    if !self.selector_budget.consume_dns_qtype_selector() {
                        self.dns_qtype_selector_budget_error(&item_path);
                        return None;
                    }
                    let Some(value) = value.as_i64().and_then(|value| u16::try_from(value).ok())
                    else {
                        self.error(item_path, "dns outbound blockTypes value must fit in u16");
                        return None;
                    };
                    blocked.push((value, value));
                }
            }
            Some(_) => {
                self.error(
                    block_path,
                    "dns outbound blockTypes must be an array or null",
                );
                return None;
            }
        }
        let blocked = normalize_u16_ranges(blocked);
        let rule_count = usize::from(!blocked.is_empty()) + 2;
        if !self.selector_budget.consume_dns_outbound_rules(rule_count) {
            self.error(
                settings_path,
                format!(
                    "configuration exceeds the DNS outbound rule budget (maximum {MAX_DNS_OUTBOUND_RULES})"
                ),
            );
            return None;
        }

        let mut rules = Vec::with_capacity(rule_count);
        if !blocked.is_empty() {
            let mut qtype_ranges = Vec::with_capacity(blocked.len());
            for (start, end) in blocked {
                match DnsQTypeRange::new(start, end) {
                    Ok(range) => qtype_ranges.push(range),
                    Err(error) => {
                        self.error(&block_path, error.to_string());
                        return None;
                    }
                }
            }
            rules.push(DnsOutboundRule {
                action: if mode == LegacyDnsNonIpMode::Reject {
                    DnsOutboundRuleAction::Return
                } else {
                    DnsOutboundRuleAction::Drop
                },
                r_code: if mode == LegacyDnsNonIpMode::Reject {
                    5
                } else {
                    0
                },
                qtype_ranges,
                domain_matchers: None,
            });
        }
        rules.push(DnsOutboundRule {
            action: DnsOutboundRuleAction::Hijack,
            r_code: 0,
            qtype_ranges: vec![DnsQTypeRange::single(1), DnsQTypeRange::single(28)],
            domain_matchers: None,
        });
        rules.push(DnsOutboundRule {
            action: match mode {
                LegacyDnsNonIpMode::Reject => DnsOutboundRuleAction::Return,
                LegacyDnsNonIpMode::Drop => DnsOutboundRuleAction::Drop,
                LegacyDnsNonIpMode::Skip => DnsOutboundRuleAction::Direct,
            },
            r_code: if mode == LegacyDnsNonIpMode::Reject {
                5
            } else {
                0
            },
            qtype_ranges: Vec::new(),
            domain_matchers: None,
        });
        Some(rules)
    }
}

const MAX_DNS_HOST_RCODE: u8 = 15;

fn is_special_dns_server(address: &str) -> bool {
    address.eq_ignore_ascii_case("localhost") || address.eq_ignore_ascii_case("fakedns")
}

fn is_tun_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => matches!(ip, TUN_DNS_ANCHOR | TUN_CLIENT_IPV4),
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .is_some_and(|ip| matches!(ip, TUN_DNS_ANCHOR | TUN_CLIENT_IPV4)),
    }
}

fn dns_query_strategies_overlap(
    global: DnsQueryStrategy,
    server: DnsQueryStrategy,
) -> bool {
    global == DnsQueryStrategy::UseIp || server == DnsQueryStrategy::UseIp || global == server
}

fn parse_dns_https_server_uri(
    address: &str,
) -> Result<Option<(DnsServerTransport, DnsServerEndpoint, String)>, String> {
    let Some((scheme, remainder)) = address.split_once(':') else {
        return Ok(None);
    };
    let transport = if scheme.eq_ignore_ascii_case("https") {
        DnsServerTransport::HttpsRouted
    } else if scheme.eq_ignore_ascii_case("https+local") {
        DnsServerTransport::HttpsLocal
    } else {
        return Ok(None);
    };
    let Some(rest) = remainder.strip_prefix("//") else {
        return Err("dns HTTPS server URL must use `https://` or `https+local://`".to_owned());
    };
    if address
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(
            "dns HTTPS server URL must not contain whitespace or control characters".to_owned(),
        );
    }
    if address.contains('#') {
        return Err("dns HTTPS server URL must not include a fragment".to_owned());
    }
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err("dns HTTPS server URL must include a host".to_owned());
    }
    if authority.contains('@') {
        return Err("dns HTTPS server URL must not include userinfo".to_owned());
    }
    let suffix = &rest[authority_end..];
    if !suffix.is_ascii() || suffix.contains('\\') {
        return Err("dns HTTPS server URL contains an invalid path or query".to_owned());
    }
    let https_path = match suffix {
        "" => "/".to_owned(),
        suffix if suffix.starts_with('/') => suffix.to_owned(),
        suffix if suffix.starts_with('?') => format!("/{suffix}"),
        _ => return Err("dns HTTPS server URL contains an invalid path or query".to_owned()),
    };

    let endpoint = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((host, suffix)) = bracketed.split_once(']') else {
            return Err("dns HTTPS server URL contains a malformed bracketed IPv6 host".to_owned());
        };
        if host.is_empty() || host.contains(['[', ']']) {
            return Err("dns HTTPS server URL contains a malformed bracketed IPv6 host".to_owned());
        }
        let port = match suffix {
            "" => 443,
            suffix => {
                let Some(port) = suffix.strip_prefix(':') else {
                    return Err(
                        "dns HTTPS server URL authority contains unexpected data".to_owned()
                    );
                };
                parse_dns_https_server_port(port)?
            }
        };
        let socket = format!("[{host}]:{port}")
            .parse::<SocketAddr>()
            .map_err(|_| "dns HTTPS server URL contains an invalid IPv6 host".to_owned())?;
        if !socket.is_ipv6() {
            return Err("dns HTTPS server URL brackets are only valid for IPv6 hosts".to_owned());
        }
        DnsServerEndpoint::Ip(socket)
    } else {
        if authority.contains(['[', ']']) {
            return Err("dns HTTPS server URL contains malformed host brackets".to_owned());
        }
        if authority.bytes().filter(|byte| *byte == b':').count() > 1 {
            return Err("dns HTTPS server URL requires brackets around an IPv6 host".to_owned());
        }
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, parse_dns_https_server_port(port)?),
            None => (authority, 443),
        };
        if host.is_empty() {
            return Err("dns HTTPS server URL must include a host".to_owned());
        }
        if host.contains(['\\', '%']) {
            return Err("dns HTTPS server URL contains an invalid host".to_owned());
        }
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => DnsServerEndpoint::Ip(SocketAddr::new(ip.into(), port)),
            Ok(IpAddr::V6(_)) => {
                return Err("dns HTTPS server URL requires brackets around an IPv6 host".to_owned());
            }
            Err(_) => DnsServerEndpoint::Domain {
                domain: host.to_owned(),
                port,
            },
        }
    };

    if matches!(&endpoint, DnsServerEndpoint::Ip(address) if is_tun_reserved_ip(address.ip())) {
        return Err("dns server cannot point at a tunnel-local DNS address".to_owned());
    }

    Ok(Some((transport, endpoint, https_path)))
}

fn parse_dns_https_server_port(port: &str) -> Result<u16, String> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("dns HTTPS server URL contains an invalid port".to_owned());
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| "dns HTTPS server URL contains an invalid port".to_owned())?;
    if port == 0 {
        return Err("dns server port must be greater than zero".to_owned());
    }
    Ok(port)
}

fn parse_dns_tcp_server_uri(
    address: &str,
) -> Result<Option<(DnsServerTransport, DnsServerEndpoint)>, String> {
    let Some((scheme, remainder)) = address.split_once(':') else {
        return Ok(None);
    };
    let (transport, default_port) = if scheme.eq_ignore_ascii_case("tcp") {
        (DnsServerTransport::TcpRouted, 53)
    } else if scheme.eq_ignore_ascii_case("tcp+local") {
        (DnsServerTransport::TcpLocal, 53)
    } else if scheme.eq_ignore_ascii_case("tls") {
        (DnsServerTransport::TlsRouted, 853)
    } else if scheme.eq_ignore_ascii_case("quic+local") {
        (DnsServerTransport::QuicLocal, 853)
    } else {
        return Ok(None);
    };
    let Some(authority) = remainder.strip_prefix("//") else {
        return Err(
            "dns stream server URL must use `tcp://`, `tcp+local://`, `tls://`, or `quic+local://`"
                .to_owned(),
        );
    };
    if address
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(
            "dns TCP server URL must not contain whitespace or control characters".to_owned(),
        );
    }
    if authority.is_empty() {
        return Err("dns TCP server URL must include a host".to_owned());
    }
    if authority.contains('@') {
        return Err("dns TCP server URL must not include userinfo".to_owned());
    }
    if authority.contains('/') {
        return Err("dns TCP server URL must not include a path".to_owned());
    }
    if authority.contains('?') {
        return Err("dns TCP server URL must not include a query".to_owned());
    }
    if authority.contains('#') {
        return Err("dns TCP server URL must not include a fragment".to_owned());
    }

    let endpoint = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((host, suffix)) = bracketed.split_once(']') else {
            return Err("dns TCP server URL contains a malformed bracketed IPv6 host".to_owned());
        };
        if host.is_empty() || host.contains(['[', ']']) {
            return Err("dns TCP server URL contains a malformed bracketed IPv6 host".to_owned());
        }
        let port = match suffix {
            "" => default_port,
            suffix => {
                let Some(port) = suffix.strip_prefix(':') else {
                    return Err(
                        "dns TCP server URL must contain only a host and optional port".to_owned(),
                    );
                };
                parse_dns_tcp_server_port(port)?
            }
        };
        let socket = format!("[{host}]:{port}")
            .parse::<SocketAddr>()
            .map_err(|_| "dns TCP server URL contains an invalid bracketed IPv6 host".to_owned())?;
        if !socket.is_ipv6() {
            return Err("dns TCP server URL brackets are only valid for IPv6 hosts".to_owned());
        }
        DnsServerEndpoint::Ip(socket)
    } else {
        if authority.contains(['[', ']']) {
            return Err("dns TCP server URL contains malformed host brackets".to_owned());
        }
        if authority.bytes().filter(|byte| *byte == b':').count() > 1 {
            return Err("dns TCP server URL requires brackets around an IPv6 host".to_owned());
        }
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, parse_dns_tcp_server_port(port)?),
            None => (authority, default_port),
        };
        if host.is_empty() {
            return Err("dns TCP server URL must include a host".to_owned());
        }
        if host.contains(['\\', '%']) {
            return Err("dns TCP server URL contains an invalid host".to_owned());
        }
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => DnsServerEndpoint::Ip(SocketAddr::new(ip.into(), port)),
            Ok(IpAddr::V6(_)) => {
                return Err("dns TCP server URL requires brackets around an IPv6 host".to_owned());
            }
            Err(_) => DnsServerEndpoint::Domain {
                domain: host.to_owned(),
                port,
            },
        }
    };

    if matches!(&endpoint, DnsServerEndpoint::Ip(address) if is_tun_reserved_ip(address.ip())) {
        return Err("dns server cannot point at a tunnel-local DNS address".to_owned());
    }

    Ok(Some((transport, endpoint)))
}

fn parse_dns_tcp_server_port(port: &str) -> Result<u16, String> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("dns TCP server URL contains an invalid port".to_owned());
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| "dns TCP server URL contains an invalid port".to_owned())?;
    if port == 0 {
        return Err("dns server port must be greater than zero".to_owned());
    }
    Ok(port)
}

/// A field read as Go reads Xray-core's `StringList`, for the policy key only:
/// an array of strings, `null` entries empty; one string split at commas; or
/// nothing. The field's own parser reports what it refuses.
fn go_string_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(text)) => text.split(',').map(str::to_owned).collect(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().unwrap_or_default().to_owned())
            .collect(),
        _ => Vec::new(),
    }
}

fn dns_stream_server_policy(
    transport: DnsServerTransport,
    endpoint: DnsServerEndpoint,
    https_path: Option<String>,
) -> DnsServerConfig {
    DnsServerConfig::Policy(Box::new(DnsNameServerConfig {
        endpoint,
        transport,
        https_path,
        domains: DomainMatcherSet::default(),
        expected_ips: DnsIpFilter::default(),
        unexpected_ips: DnsIpFilter::default(),
        tag: String::new(),
        timeout_ms: 0,
        skip_fallback: false,
        query_strategy: DnsQueryStrategy::UseIp,
        check_system_routes: false,
        final_query: false,
        client_ip: None,
        policy_key: DEFAULT_DNS_POLICY_KEY.to_owned(),
    }))
}

fn fake_ip_usable_address_count(pool: IpCidr) -> u64 {
    let IpAddr::V4(network) = pool.network() else {
        return 0;
    };

    let address_count = 1_u64 << u32::from(32 - pool.prefix());
    let first_offset = u64::from(address_count > 2);
    let end_offset = if address_count > 2 {
        address_count - 1
    } else {
        address_count
    };
    let mut usable = end_offset - first_offset;

    let mask = if pool.prefix() == 0 {
        0
    } else {
        u32::MAX << u32::from(32 - pool.prefix())
    };
    let network_base = u32::from(network) & mask;
    for reserved in [TUN_DNS_ANCHOR, TUN_CLIENT_IPV4] {
        let reserved_offset = u32::from(reserved)
            .checked_sub(network_base)
            .map(u64::from)
            .filter(|offset| (first_offset..end_offset).contains(offset));
        if reserved_offset.is_some() {
            usable -= 1;
        }
    }

    usable
}

/// Parses Xray's `Bandwidth` spelling. JSON values are bits per second with
/// binary unit multipliers; the normalized runtime value is bytes per second.
fn parse_quic_bandwidth(value: &str) -> Result<u64, String> {
    let normalized = value.trim().to_lowercase();
    if normalized.is_empty() {
        return Ok(0);
    }

    let unit_start = normalized
        .char_indices()
        .find(|(_, character)| !character.is_ascii_digit() && *character != '.')
        .map_or(normalized.len(), |(index, _)| index);
    let (number, unit) = normalized.split_at(unit_start);
    let bits = number
        .parse::<f64>()
        .map_err(|_| "bandwidth must start with a decimal number".to_owned())?;
    let multiplier = match unit.trim() {
        "" | "b" | "bps" => 1_u64,
        "k" | "kb" | "kbps" => 1_024,
        "m" | "mb" | "mbps" => 1_024_u64.pow(2),
        "g" | "gb" | "gbps" => 1_024_u64.pow(3),
        "t" | "tb" | "tbps" => 1_024_u64.pow(4),
        unit => return Err(format!("unsupported bandwidth unit `{unit}`")),
    };
    let scaled_bits = bits * multiplier as f64;
    // The grammar cannot express a sign or exponent, but a very long decimal
    // can still overflow f64/u64. Reject it rather than relying on a target-
    // dependent float-to-integer conversion.
    if !scaled_bits.is_finite() || scaled_bits < 0.0 || scaled_bits >= u64::MAX as f64 {
        return Err("bandwidth is outside the supported u64 range".to_owned());
    }
    Ok((scaled_bits.trunc() as u64) / 8)
}

/// A `brutalUp`/`brutalDown` value: a JSON number is bytes per second
/// already; a string is a `Bandwidth` spelling. Reports and returns `None`
/// on malformed input.
/// Dedicated `PortList` parser for UDP hopping. Unlike routing selectors,
/// order and duplicates are wire/runtime significant and must be preserved.
pub(crate) fn parse_quic_udp_hop_ports(value: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for token in value
        .split(',')
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        if token.contains("env:") {
            return Err("environment-backed udpHop ports are unsupported".to_owned());
        }

        let (from, to) = match token.split_once('-') {
            Some((from, to)) => (parse_quic_udp_hop_port(from)?, parse_quic_udp_hop_port(to)?),
            None => {
                let port = parse_quic_udp_hop_port(token)?;
                (port, port)
            }
        };
        if from > to {
            return Err(format!("udpHop port range is reversed: {from}-{to}"));
        }
        if ports.len() + usize::from(to - from) + 1 > 65_535 {
            return Err("udpHop supports at most 65535 expanded ports".into());
        }
        ports.extend(from..=to);
    }
    Ok(ports)
}

fn parse_quic_udp_hop_port(value: &str) -> Result<u16, String> {
    let port = value
        .parse::<u32>()
        .map_err(|_| format!("invalid udpHop port `{value}`"))?;
    if !(1..=u16::MAX as u32).contains(&port) {
        return Err(format!("udpHop port `{value}` must be in 1..=65535"));
    }
    Ok(port as u16)
}

/// Xray's `Int32Range` syntax accepts a single signed number, an ordered or
/// reversed pair, and the empty string as its zero value. Parsing directly to
/// i32 also prevents the reference implementation's lossy `int`-to-`int32`
/// cast for an oversized string from turning into a surprising wire setting.
fn parse_xhttp_range_string(value: &str) -> Option<(i32, i32)> {
    if value.is_empty() {
        return Some((0, 0));
    }
    if let Ok(single) = value.parse::<i32>() {
        return Some((single, single));
    }

    let separator = value
        .char_indices()
        .find(|(index, character)| *character == '-' && *index != 0)?
        .0;
    let (left, right_with_separator) = value.split_at(separator);
    let right = right_with_separator.strip_prefix('-')?;
    Some((left.parse::<i32>().ok()?, right.parse::<i32>().ok()?))
}

/// A header-custom `packet`: an array of bytes, or a string. A string with a
/// `hex:` or `base64:` prefix is decoded; anything else is the packet's raw
/// bytes.
/// Splits `?ed=N` out of a configured path, returning the normalized path and
/// the early-data budget.
///
/// Xray strips `ed` at config-build time, so it never reaches the wire, and
/// re-encodes whatever query remains through Go's `url.Values.Encode()` —
/// which sorts parameters alphabetically. The server compares the whole path,
/// so both halves of that are load-bearing.
///
/// The rewrite is gated on `q.Get("ed") != ""`, which is narrower than it
/// looks: a path with no `ed`, or with an empty `ed=`, is passed through
/// byte-for-byte with its original parameter order. Sorting those too would
/// itself be a path mismatch.
///
/// Everything that makes Xray *skip* the rewrite is reproduced, because those
/// are the cases where rewriting anyway silently changes the path: a query
/// with no usable `ed`, a `url.Parse` failure (a control byte or a truncated
/// `%` escape), and a `?` that is really inside a `#` fragment.
///
/// When the rewrite fires, Xray stores `u.String()` rather than the decoded
/// path. That percent-escapes the path (and fragment) once at config-build
/// time while preserving an already-valid escape. HTTPUpgrade later assigns
/// that stored string to a fresh `URL.Path`, deliberately producing a second
/// escape; WebSocket reparses it as a URI and therefore keeps only one.
fn split_early_data_from_path(raw: &str) -> (String, u32) {
    let normalized_path = |path: &str| {
        if path.is_empty() {
            "/".to_owned()
        } else if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        }
    };

    // Go runs the value through `url.Parse` first and leaves the path
    // untouched when that fails, which a control byte does.
    if raw.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return (normalized_path(raw), 0);
    }

    // `url.Parse` splits the fragment off before the query, so a `?` that
    // follows a `#` is part of the fragment and never carries an `ed`.
    let (before_fragment, fragment) = match raw.split_once('#') {
        Some((before_fragment, fragment)) => (before_fragment, Some(fragment)),
        None => (raw, None),
    };

    let Some((path, query)) = before_fragment.split_once('?') else {
        return (normalized_path(raw), 0);
    };
    // The other way `url.Parse` fails: a `%` in the path that is not a
    // complete hex escape.
    if !has_valid_percent_escapes(path)
        || fragment.is_some_and(|fragment| !has_valid_percent_escapes(fragment))
    {
        return (normalized_path(raw), 0);
    }

    let parsed = parse_go_query(query);
    // `q.Get("ed")` reads the first value stored under the key, whatever it
    // is. A first `ed` that is empty ends the rewrite even when a later one
    // carries a number: `/x?ed=&ed=7` keeps its whole query and no early data.
    let Some(early_data) = parsed
        .iter()
        .find(|(key, _)| key == b"ed")
        .map(|(_, value)| value)
        .filter(|value| !value.is_empty())
    else {
        return (normalized_path(raw), 0);
    };

    // Go's `Ed, _ := strconv.Atoi(...); ed = uint32(Ed)` keeps zero on a
    // non-numeric value, truncates a wider one, wraps a negative one, and
    // saturates at `int` range on overflow — and deletes the parameter
    // regardless of which happened. Parsing wide and clamping reproduces all
    // four.
    let early_data = std::str::from_utf8(early_data)
        .ok()
        .and_then(|value| value.parse::<i128>().ok())
        .unwrap_or(0)
        .clamp(i64::MIN as i128, i64::MAX as i128) as i64 as u32;
    let kept = encode_go_query(parsed.into_iter().filter(|(key, _)| key != b"ed"));

    let mut normalized = escape_go_url_component(&normalized_path(path), GoUrlComponent::Path);
    if !kept.is_empty() {
        normalized.push('?');
        normalized.push_str(&kept);
    }
    if let Some(fragment) = fragment {
        normalized.push('#');
        normalized.push_str(&escape_go_url_component(fragment, GoUrlComponent::Fragment));
    }
    (normalized, early_data)
}

#[derive(Clone, Copy)]
enum GoUrlComponent {
    Path,
    Fragment,
}

/// The part of `url.URL.String()` relevant to an already-parsed path. A valid
/// `%XX` triplet is `RawPath`/`RawFragment` and keeps its original spelling;
/// other bytes follow Go's `shouldEscape` tables byte-for-byte.
fn escape_go_url_component(value: &str, component: GoUrlComponent) -> String {
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%'
            && bytes
                .get(index + 1..index + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
        {
            out.push('%');
            out.push(bytes[index + 1] as char);
            out.push(bytes[index + 2] as char);
            index += 3;
            continue;
        }

        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        let reserved = matches!(
            byte,
            b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@'
        );
        let safe = unreserved
            || match component {
                GoUrlComponent::Path => reserved && byte != b'?',
                GoUrlComponent::Fragment => reserved || matches!(byte, b'!' | b'(' | b')' | b'*'),
            };
        if safe {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
        index += 1;
    }
    out
}

/// Whether every `%` in the value begins a complete two-digit hex escape.
/// Go's `url.Parse` rejects a path where one does not, which makes Xray leave
/// the whole path alone.
fn has_valid_percent_escapes(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            index += 1;
            continue;
        }
        let valid = bytes
            .get(index + 1)
            .zip(bytes.get(index + 2))
            .is_some_and(|(high, low)| hex_digit(*high).is_some() && hex_digit(*low).is_some());
        if !valid {
            return false;
        }
        index += 3;
    }
    true
}

/// Go's `url.ParseQuery`: `&`-separated pairs, percent-decoded with `+` as a
/// space. Segments that are empty, contain `;`, or carry a broken escape are
/// dropped, and `url.URL.Query()` discards the resulting error.
///
/// Keys and values stay raw bytes. `%FF` decodes to one byte in Go and
/// re-encodes to `%FF`; forcing it through a `String` would replace it with
/// U+FFFD and put `%EF%BF%BD` on the wire.
fn parse_go_query(query: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    query
        .split('&')
        .filter(|segment| !segment.is_empty() && !segment.contains(';'))
        .filter_map(|segment| {
            let (key, value) = segment.split_once('=').unwrap_or((segment, ""));
            Some((query_unescape(key)?, query_unescape(value)?))
        })
        .collect()
}

/// Go's `url.Values.Encode`: keys sorted, values kept in their original order
/// within a key, every pair emitted as `key=value` even when the value is
/// empty.
fn encode_go_query(pairs: impl Iterator<Item = (Vec<u8>, Vec<u8>)>) -> String {
    let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = pairs.collect();
    pairs.sort_by(|(left, _), (right, _)| left.cmp(right));
    pairs
        .iter()
        .map(|(key, value)| format!("{}={}", query_escape(key), query_escape(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Go's `url.QueryUnescape`. `None` on a truncated or non-hex `%` escape,
/// which is how Go signals the segment should be dropped.
fn query_unescape(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                let high = hex_digit(*bytes.get(index + 1)?)?;
                let low = hex_digit(*bytes.get(index + 2)?)?;
                out.push((high << 4) | low);
                index += 3;
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    Some(out)
}

/// Go's `url.QueryEscape`: only unreserved characters survive, and a space
/// becomes `+`. Takes bytes, since a decoded escape need not be UTF-8.
fn query_escape(value: &[u8]) -> String {
    let mut out = String::with_capacity(value.len());
    for &byte in value {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            byte => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Go's `textproto.CanonicalMIMEHeaderKey`, which `http.Header.Add` applies:
/// the first letter and every letter after a `-` is upper-cased and the rest
/// lower-cased. A key holding a byte that is invalid in a header name is left
/// exactly as it came in, matching Go's bail-out.
fn canonical_header_name(name: &str) -> String {
    let valid = name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte));
    if !valid {
        return name.to_owned();
    }

    let mut canonical = String::with_capacity(name.len());
    let mut upper = true;
    for byte in name.bytes() {
        let byte = if upper {
            byte.to_ascii_uppercase()
        } else {
            byte.to_ascii_lowercase()
        };
        upper = byte == b'-';
        canonical.push(byte as char);
    }
    canonical
}

/// One `addrs` entry, as `XDNS.Build` parses it with `url.Parse`: `udp://`
/// when it names no scheme, port 53 when it names none. The host must be
/// an IP address here; Xray-core also resolves a name.
fn resolver_address(addr: &str) -> Result<XdnsResolver, String> {
    let url = if addr.contains("://") {
        addr.to_owned()
    } else {
        format!("udp://{addr}")
    };
    let (scheme, rest) = url.split_once("://").expect("a scheme");
    let protocol = match scheme.to_ascii_lowercase().as_str() {
        "udp" => XdnsProtocol::Udp,
        "tcp" => XdnsProtocol::Tcp,
        "https" => {
            return Err("DNS over HTTPS resolvers are not supported by DMcore yet".into());
        }
        _ => {
            return Err(format!(
                "xdns resolvers are udp:// or tcp://, not {scheme}://"
            ));
        }
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let (host, port) = if let Some(bracketed) = host_port.strip_prefix('[') {
        let (host, after) = bracketed
            .split_once(']')
            .ok_or("an xdns resolver's IPv6 address is missing its ]")?;
        let port = match after {
            "" => "",
            _ => after
                .strip_prefix(':')
                .ok_or("an xdns resolver's port follows a colon")?,
        };
        let ip = host
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| format!("{host:?} is not an IPv6 address"))?;
        (std::net::IpAddr::V6(ip), port)
    } else {
        let (host, port) = host_port.rsplit_once(':').unwrap_or((host_port, ""));
        let ip = host.parse::<std::net::Ipv4Addr>().map_err(|_| {
            format!("an xdns resolver must be an IP address, not {host:?}: DMcore does not resolve resolver names yet")
        })?;
        (std::net::IpAddr::V4(ip), port)
    };
    // Go's URL port is digits; Xray reads it as a 16-bit number.
    let port = if port.is_empty() {
        53
    } else {
        port.bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| port.parse::<u16>().ok())
            .flatten()
            .filter(|&port| port != 0)
            .ok_or_else(|| format!("{port:?} is not a port from 1 to 65535"))?
    };
    Ok(XdnsResolver {
        protocol,
        address: std::net::SocketAddr::new(host, port),
    })
}

/// `NewDomain`'s checks, in its order, with Go's IDNA conversion. A name Go
/// accepts and then cannot pack, which panics Xray's client at its first
/// query, is refused: an empty label or one longer than 63 bytes.
fn check_xdns_domain(name: &str, len_limit: i32, label_limit: i32, edns0: u16) -> Result<(), String> {
    if name.contains("..") {
        return Err("an xdns domain cannot have an empty label".into());
    }
    if !(0..=255).contains(&len_limit) {
        return Err("lenLimit must be 0 to 255".into());
    }
    if !(0..=63).contains(&label_limit) {
        return Err("labelLimit must be 0 to 63".into());
    }
    if edns0 != 0 && !(512..=4096).contains(&edns0) {
        return Err("edns0 must be 0 or 512 to 4096".into());
    }
    if let Err(label) = idna_to_ascii(name) {
        return Err(format!("the label {label:?} is not valid IDNA"));
    }
    if name
        .split('.')
        .any(|label| label.is_empty() || label.len() > 63)
    {
        return Err(
            "every label of an xdns domain must be 1 to 63 bytes: Xray-core accepts this one and its client panics at the first query"
                .into(),
        );
    }
    // The name on the wire, with its trailing dot.
    let length = name.len() + 1;
    if length > 255 {
        return Err("the xdns domain is longer than 254 bytes".into());
    }
    let len_limit = len_limit as usize;
    let label_limit = label_limit as usize;
    if len_limit < length + 1 {
        return Err("lenLimit is shorter than the domain".into());
    }
    let room = len_limit - length - 1;
    let mut total = room / (label_limit + 1) * label_limit;
    let left = room % (label_limit + 1);
    if left > 1 {
        total += left - 1;
    }
    if total * 5 / 8 < 17 {
        return Err("lenLimit and labelLimit leave a query under 17 bytes".into());
    }
    Ok(())
}

/// `idna.ToASCII` as the Punycode profile runs it, for whether it fails:
/// an `xn--` label that does not decode, or decodes to ASCII alone, and a
/// label holding U+FFFD, which it will not encode. The failing label is
/// returned.
fn idna_to_ascii(name: &str) -> Result<(), String> {
    for label in name.split('.') {
        let unicode = match label.strip_prefix("xn--") {
            Some(encoded) => {
                let decoded = punycode_decode(encoded).ok_or_else(|| encoded.to_owned())?;
                if !decoded.is_empty() && decoded.is_ascii() {
                    return Err(encoded.to_owned());
                }
                decoded
            }
            None => label.to_owned(),
        };
        if unicode.contains('\u{FFFD}') {
            return Err(unicode);
        }
    }
    Ok(())
}

/// Go's `idna` punycode decoder.
fn punycode_decode(encoded: &str) -> Option<String> {
    const BASE: i32 = 36;
    const TMIN: i32 = 1;
    const TMAX: i32 = 26;
    if encoded.is_empty() {
        return Some(String::new());
    }
    let start = encoded.rfind('-').map_or(0, |i| i + 1);
    if start == 1 {
        return None;
    }
    if start == encoded.len() {
        return Some(encoded[..encoded.len() - 1].to_owned());
    }
    let mut output: Vec<char> = if start == 0 {
        Vec::new()
    } else {
        encoded[..start - 1].chars().collect()
    };
    let madd = |a: i32, b: i32, c: i32| -> Option<i32> {
        let product = i64::from(b) * i64::from(c);
        (product <= i64::from(i32::MAX) - i64::from(a)).then(|| a + product as i32)
    };
    let adapt = |mut delta: i32, points: i32, first: bool| {
        delta /= if first { 700 } else { 2 };
        delta += delta / points;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + (BASE - TMIN + 1) * delta / (delta + 38)
    };
    let bytes = encoded.as_bytes();
    let mut pos = start;
    let (mut i, mut n, mut bias) = (0i32, 128i32, 72i32);
    while pos < bytes.len() {
        let old = i;
        let mut w = 1;
        let mut k = BASE;
        loop {
            let byte = *bytes.get(pos)?;
            let digit = match byte {
                b'0'..=b'9' => i32::from(byte - b'0') + 26,
                b'A'..=b'Z' => i32::from(byte - b'A'),
                b'a'..=b'z' => i32::from(byte - b'a'),
                _ => return None,
            };
            pos += 1;
            i = madd(i, digit, w)?;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = madd(0, w, BASE - t)?;
            k += BASE;
        }
        if output.len() >= 1024 {
            return None;
        }
        let x = output.len() as i32 + 1;
        bias = adapt(i - old, x, old == 0);
        n = n.wrapping_add(i / x);
        i %= x;
        // A surrogate is no rune Go keeps: its string holds U+FFFD there,
        // which encoding refuses.
        let c = char::from_u32(u32::try_from(n).ok()?)?;
        output.insert(i as usize, c);
        i += 1;
    }
    Some(output.into_iter().collect())
}

/// Xray's `usesHTTP2`: HTTP/2 when the TLS ALPN list names `h2` and not
/// `h3`; HTTP/3 otherwise, an empty list included.
fn masque_uses_http2(alpn: &[String]) -> bool {
    alpn.iter().any(|p| p == "h2") && !alpn.iter().any(|p| p == "h3")
}

/// Go's `netip.ParsePrefix`, then `netip.ParseAddr`, as Xray reads a
/// `remoteIPs` entry: an IP with an optional decimal `/bits`, without
/// brackets, a zone, a sign or leading zeros.
fn parse_netip_prefix_or_addr(text: &str) -> Option<IpCidr> {
    let (address, bits) = match text.split_once('/') {
        Some((address, bits)) => (address, Some(bits)),
        None => (text, None),
    };
    let ip: IpAddr = address.parse().ok()?;
    let bits = match bits {
        None if ip.is_ipv4() => 32,
        None => 128,
        Some(bits) => {
            if bits.is_empty()
                || !bits.bytes().all(|byte| byte.is_ascii_digit())
                || (bits.len() > 1 && bits.starts_with('0'))
            {
                return None;
            }
            bits.parse::<u8>().ok()?
        }
    };
    let max_bits = if ip.is_ipv4() { 32 } else { 128 };
    if bits > max_bits {
        return None;
    }
    IpCidr::new(ip, bits).ok()
}

/// `netip.ParseAddr`, keeping what `Addr.AsSlice` keeps: a zone, which Go
/// reads on an IPv6 address, is dropped, and an IPv4-mapped address is the
/// IPv4 address it sends to.
fn netip_addr(text: &str) -> Option<std::net::IpAddr> {
    if let Ok(ip) = text.parse::<std::net::Ipv4Addr>() {
        return Some(ip.into());
    }
    let (address, zone) = match text.split_once('%') {
        Some((address, zone)) => (address, Some(zone)),
        None => (text, None),
    };
    if zone.is_some_and(str::is_empty) {
        return None;
    }
    let ip = address.parse::<std::net::Ipv6Addr>().ok()?;
    Some(std::net::IpAddr::V6(ip).to_canonical())
}

struct RealmEndpoint {
    scheme: RealmScheme,
    host: String,
    port_text: String,
    port: u16,
    token: zeroize::Zeroizing<String>,
    id: String,
}

/// A realm rendezvous URL, as `Realm.Build` reads it: `realm://` (HTTPS) or
/// `realm+http://` (HTTP), a token as the user information, a host with an
/// optional port, and a realm name as the path.
fn realm_url(raw: &str) -> Result<RealmEndpoint, String> {
    let (scheme_text, rest) = raw
        .split_once("://")
        .ok_or_else(|| "realm url must be realm:// or realm+http://".to_owned())?;
    let scheme = match scheme_text.to_ascii_lowercase().as_str() {
        "realm" => RealmScheme::Https,
        "realm+http" => RealmScheme::Http,
        other => {
            return Err(format!(
                "realm url scheme is realm or realm+http, not {other:?}"
            ));
        }
    };
    let (authority, escaped_path) = rest.split_once('/').unwrap_or((rest, ""));
    let (user_info, host_port) = match authority.rsplit_once('@') {
        Some((user_info, host_port)) => (user_info, host_port),
        None => ("", authority),
    };
    let (host, port_text) = if let Some(rest) = host_port.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| "realm url host is missing its ]".to_owned())?;
        let port_text = match after {
            "" => "",
            _ => after
                .strip_prefix(':')
                .ok_or_else(|| "realm url port follows a colon".to_owned())?,
        };
        (host.to_owned(), port_text.to_owned())
    } else {
        match host_port.rsplit_once(':') {
            Some((host, port_text)) => (host.to_owned(), port_text.to_owned()),
            None => (host_port.to_owned(), String::new()),
        }
    };
    if host.is_empty() {
        return Err("realm url needs a host".to_owned());
    }
    let port_text = match port_text.as_str() {
        "" if scheme == RealmScheme::Http => "80".to_owned(),
        "" => "443".to_owned(),
        port => port.to_owned(),
    };
    let token = unescape_url_segment(user_info)
        .ok_or_else(|| "realm url token must be UTF-8 once unescaped".to_owned())?;
    if token.is_empty() {
        return Err("realm url needs a token before the host".to_owned());
    }
    let id = unescape_url_segment(escaped_path)
        .ok_or_else(|| "realm url name must be UTF-8 once unescaped".to_owned())?;
    if id.is_empty() {
        return Err("realm url needs a realm name as its path".to_owned());
    }
    // Xray-core accepts the rest and fails every dial.
    let port = port_text
        .parse::<u32>()
        .ok()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|&port| port != 0)
        .ok_or_else(|| format!("realm url port {port_text:?} is not a port from 1 to 65535"))?;
    if host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err() {
        return Err(format!(
            "realm url host {host:?} is neither a name nor an IP address"
        ));
    }
    // Go's HTTP client refuses a header value with a control byte.
    if token.bytes().any(|b| (b < b' ' && b != b'\t') || b == 0x7f) {
        return Err("realm url token must not hold control characters".to_owned());
    }
    Ok(RealmEndpoint {
        scheme,
        host,
        port_text,
        port,
        token: zeroize::Zeroizing::new(token),
        id,
    })
}

/// A STUN server `host:port`, as Go's `net.SplitHostPort` reads it, with
/// the port kept as written.
fn stun_server(server: &str) -> Result<RealmStunServer, String> {
    let (host, port_text) = go_split_host_port(server)?;
    let digits = port_text.strip_prefix('+').unwrap_or(port_text);
    let port = (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| digits.parse::<u64>().ok())
        .flatten()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|&port| port != 0)
        .ok_or_else(|| format!("STUN server port {port_text:?} is not a port from 1 to 65535"))?;
    Ok(RealmStunServer {
        host: host.to_owned(),
        port_text: port_text.to_owned(),
        port,
    })
}

/// Go's `net.SplitHostPort`: a host and a port, the host bracketed when it
/// is IPv6.
fn go_split_host_port(text: &str) -> Result<(&str, &str), String> {
    if let Some(rest) = text.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| "missing ']' in address".to_owned())?;
        let port = after
            .strip_prefix(':')
            .ok_or_else(|| "missing port in address".to_owned())?;
        return Ok((host, port));
    }
    let (host, port) = text
        .rsplit_once(':')
        .ok_or_else(|| "missing port in address".to_owned())?;
    if host.contains(':') {
        return Err("too many colons in address".to_owned());
    }
    Ok((host, port))
}

/// Percent-decode one URL segment, refusing bytes that are not valid UTF-8
/// once decoded.
fn unescape_url_segment(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) =
                (hex_digit(bytes[index + 1]), hex_digit(bytes[index + 2]))
            {
                out.push(high * 16 + low);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(out).ok()
}

/// The longest password Xray-core's client can send: RSA-1024 with PKCS #1
/// v1.5 carries 117 bytes, and the server's verify token takes four.
const MAX_XMC_PASSWORD: usize = 113;

/// The most random bytes one item may ask for. Xray-core allocates whatever
/// `rand` says, which a large value turns into an out-of-memory crash.
const MAX_HEADER_CUSTOM_RAND: i32 = 65_536;

/// Xray-core's `customVarNamePattern`: empty, or `[A-Za-z_][A-Za-z0-9_]*`.
fn is_custom_var_name(name: &str) -> bool {
    let mut characters = name.chars();
    match characters.next() {
        None => true,
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {
            characters.all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        Some(_) => false,
    }
}

/// Xray-core's `PraseByteSlice`: `kind` is `array` or empty (a JSON byte
/// array, or a string that Go's `[]byte` decoding reads as base64), `str`,
/// `hex` or `base64`, case-insensitive. Null is empty. Absent is empty only
/// for an array: the other kinds unmarshal nothing there, which fails.
fn xray_byte_slice(packet: Option<&Value>, kind: &str) -> Option<Vec<u8>> {
    let base64 = |text: &str| {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        STANDARD.decode(text.replace(['\r', '\n'], "")).ok()
    };
    let kind = kind.to_ascii_lowercase();
    if matches!(kind.as_str(), "" | "array") {
        return match packet.unwrap_or(&Value::Null) {
            Value::Null => Some(Vec::new()),
            Value::Array(items) => items
                .iter()
                .map(|value| value.as_u64().and_then(|byte| u8::try_from(byte).ok()))
                .collect(),
            Value::String(text) => base64(text),
            _ => None,
        };
    }
    let text = match packet? {
        Value::Null => "",
        Value::String(text) => text,
        _ => return None,
    };
    match kind.as_str() {
        "str" => Some(text.as_bytes().to_vec()),
        "base64" => base64(text),
        "hex" => {
            if text.len() % 2 != 0 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
                .collect()
        }
        _ => None,
    }
}

fn strip_inverse_prefix(mut value: &str) -> (&str, bool) {
    let mut inverse = false;
    while let Some(stripped) = value.strip_prefix('!') {
        value = stripped;
        inverse = !inverse;
    }
    (value, inverse)
}

fn dns_ip_rule_uses_geodata(value: &str) -> bool {
    let (value, _) = strip_inverse_prefix(value);
    value.starts_with("geoip:") || value.starts_with("ext:") || value.starts_with("ext-ip:")
}

fn normalize_xray_address_text(mut value: &str) -> &str {
    let original_bytes = value.as_bytes();
    if original_bytes.first() == Some(&b'[') && original_bytes.last() == Some(&b']') {
        value = &value[1..value.len() - 1];
    }

    let normalized_bytes = value.as_bytes();
    if normalized_bytes
        .first()
        .is_some_and(|byte| !byte.is_ascii_alphanumeric())
        || normalized_bytes
            .last()
            .is_some_and(|byte| !byte.is_ascii_alphanumeric())
    {
        value = value.trim();
    }

    value
}

fn parse_xray_ip_address(value: &str) -> Option<IpAddr> {
    normalize_xray_address_text(value).parse().ok()
}

fn normalize_u16_ranges(mut ranges: Vec<(u16, u16)>) -> Vec<(u16, u16)> {
    ranges.sort_unstable();
    let mut normalized: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some((_, previous_end)) = normalized.last_mut() {
            if start <= previous_end.saturating_add(1) {
                *previous_end = (*previous_end).max(end);
                continue;
            }
        }
        normalized.push((start, end));
    }
    normalized
}

/// A port as Go's `json.Unmarshal` reads a `uint32`: a JSON integer with no
/// sign, fraction, exponent or leading zero, then at most 65535.
fn json_uint_port(text: &str) -> Option<u16> {
    let well_formed = text == "0"
        || (text.starts_with(|c: char| ('1'..='9').contains(&c))
            && text.bytes().all(|byte| byte.is_ascii_digit()));
    well_formed.then(|| text.parse().ok()).flatten()
}

/// A range end as `strconv.ParseUint(s, 10, 32)` reads it: decimal digits
/// only, then at most 65535.
fn decimal_port(text: &str) -> Option<u16> {
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// XDRIVE fronting: `streamSettings.address` / `streamSettings.port` (the
/// stream surface already allows both). The drive's HTTP connections dial
/// this address instead of the API host while the TLS server name and Host
/// stay the API's. Previously the model field existed and the transport
/// honoured it, but the parser never filled it. A missing, null or blank
/// address means no fronting; a missing port is 0 (the transport then uses
/// the URL's port). Brackets around an IPv6 literal are accepted.
fn xdrive_fronting(stream_value: &Value) -> Option<(TargetAddr, u16)> {
    let address = stream_value.get("address").and_then(Value::as_str)?.trim();
    let address = address
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(address)
        .trim();
    if address.is_empty() {
        return None;
    }
    let port = stream_value
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .unwrap_or(0);
    let target = address
        .parse::<IpAddr>()
        .map_or_else(|_| TargetAddr::Domain(address.to_owned()), TargetAddr::Ip);
    Some((target, port))
}

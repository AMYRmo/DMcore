//! Outbound table, dial dispatch, routing dispatch, health and selection.
//!
//! DMcore 0.11.0 clean-room rewrite. The outbound table is built once
//! from the parsed config at core creation:
//!
//! * [`OutboundGraph`] — the immutable topology: one leaf node per
//!   configured outbound, one selector group per routing balancer.
//! * [`OutboundFactory`] — the dial handles: one [`TcpOutbound`] /
//!   [`UdpOutbound`] per leaf, plus one [`AutoselectGroup`] (with its
//!   hedged dial plan) per `autoselect` outbound. Members are resolved
//!   once, at core creation.
//! * [`OutboundRouter`] — the per-flow dispatcher: routing rules (see
//!   [`routing`]) pick a node, the node dials through the transport
//!   layer, and the proxy outbound wraps the carrier.
//!
//! The core owns dialing, transports, routing, Mux pools and DNS, and
//! hands an already-connected carrier to the proxy outbound's `wrap`.
//! `blackhole`, `loopback` and `dns` outbounds never wrap a carrier and
//! are special-cased here before any dial happens.

pub mod autoselect;
pub mod dial;
pub mod mux;
pub mod protocol_stream;
pub mod routing;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::timeout;
use xray_config::{
    AutoselectOutboundSettings, BlackholeOutboundSettings, CoreConfig, DnsOutboundSettings,
    FreedomOutboundSettings, FreedomRedirect, HysteriaOutboundSettings, HysteriaSettings,
    LoopbackOutboundSettings, MasqueOutboundSettings, MuxSettings, OutboundConfig,
    OutboundProxySettings, OutboundSettings, RouteContext, RoutingBalancerStrategy,
    RoutingConfig, RoutingDomainStrategy, RoutingRuleTarget, SocksOutboundSettings,
    StreamSettings, StreamTransport, VlessOutboundSettings, VmessOutboundSettings,
    WireguardOutboundSettings,
};
use xray_config::{OutboundProtocol, TrojanOutboundSettings, Shadowsocks2022OutboundSettings};
use xray_proxy::dns::DnsOutbound as ProxyDnsOutbound;
use xray_proxy::hysteria::{
    DialPlan, Hysteria2Outbound, HysteriaSession, HysteriaStreamLimits as ProxyHysteriaLimits,
    HysteriaUdp, UdpHop,
};
use xray_proxy::{
    blackhole::BlackholeOutbound, freedom::FreedomOutbound, http::HttpOutbound,
    loopback::LoopbackOutbound, shadowsocks::ShadowsocksOutbound, socks::SocksOutbound,
    trojan::TrojanOutbound, vless::VlessOutbound, vmess::VmessOutbound, BoxedStream,
    CarrierSecurity, Outbound, OutboundError,
};
use xray_proxy::vless::VisionStreamIo;
use xray_routing::{Network, Target, TargetAddr};
use xray_transport::{
    hysteria::{
        GeckoPacketSize, HysteriaCarrierConfig, HysteriaClient, HysteriaConfig, HysteriaError,
        HysteriaLimits, HysteriaUdpSession,
    },
    DnsResolver, H3UdpHopConfig, TlsClientConfig, TransportDialer,
};
use xray_wireguard::{
    AmneziaConfig, Client as WireguardClient, Config as WireguardConfig, PeerConfig,
};

use crate::connection::ConnectionRegistry;
use crate::{CoreError, StartupProbeOptions};

pub use autoselect::{
    AttemptPlan, AutoselectGroup, AutoselectSettings, AutoselectTcpDialer, AutoselectUdpDialer,
    Outcome, ReplayBuffer, ReplayClass,
};
pub use dial::{DialEnv, DialError};
pub use routing::{BalancerHealth, BlindHealth, RouteDecision, Router as RuleRouter};

/// Maximum loopback outbounds a flow may pass through in a row (Xray-core
/// recurses until it crashes; the rewrite caps it).
pub const MAX_LOOPBACK_CHAIN: usize = 8;
/// Maximum proxy-chain depth (same cap as loopback: a chain that long is a
/// misconfiguration, not a route).
pub const MAX_PROXY_CHAIN: usize = 8;
/// Maximum addresses an IP-on-demand lookup may return before the flow
/// is rejected: routing checks every address against the rules, and
/// an unbounded answer is a DoS vector (audit-1029 C4).
pub const MAX_IP_ON_DEMAND_ADDRESSES: usize = 256;
/// Maximum loopback hops in a session selection (same cap as the dial
/// path's [`MAX_LOOPBACK_CHAIN`]).
pub const MAX_LOOPBACK_HOPS: usize = MAX_LOOPBACK_CHAIN;

/// What the synchronous (resolver-free) selection returns: the
/// outbound tag the first routing pass picked, and the leaf itself.
/// The tag is `Some` whenever a leaf was found; the outbound is the
/// leaf to dial.
#[derive(Debug, Clone)]
pub struct TcpOutboundSelection {
    pub tag: Option<String>,
    pub outbound: TcpOutbound,
}

/// Turns a dialled carrier into a Mux.Cool parent for one protocol:
/// VLESS/VMess write their mux handshake, Trojan/Shadowsocks just
/// wrap to the mux target. Built in the factory where the concrete
/// outbound type is known — the `Outbound` trait itself carries no
/// mux-parent method, so the core keeps the closure next to the
/// pool it feeds (audit-1029 M1).
type MuxParentFn = dyn Fn(BoxedStream) -> Pin<Box<dyn Future<Output = Result<BoxedStream, CoreError>> + Send>>
    + Send
    + Sync;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn tag_of(config: &OutboundConfig, index: usize) -> String {
    config
        .tag
        .clone()
        .unwrap_or_else(|| format!("outbound-{index}"))
}

// ---------------------------------------------------------------------------
// Graph
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OutboundNodeId {
    graph_identity: u64,
    index: usize,
}

impl OutboundNodeId {
    /// The leaf/selector index, for health recording. The field stays
    /// private; other modules in the crate read it through here.
    pub(crate) fn index(&self) -> usize {
        self.index
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundNodeKind {
    Hysteria,
    Wireguard,
    Masque,
    Freedom,
    Vless,
    Trojan,
    Vmess,
    Shadowsocks2022,
    Dns,
    Blackhole,
    Loopback,
    Socks,
    Http,
    Autoselect,
    Selector,
}

impl OutboundNodeKind {
    fn of(protocol: OutboundProtocol) -> Self {
        match protocol {
            OutboundProtocol::Freedom => Self::Freedom,
            OutboundProtocol::Dns => Self::Dns,
            OutboundProtocol::Vless => Self::Vless,
            OutboundProtocol::Trojan => Self::Trojan,
            OutboundProtocol::Vmess => Self::Vmess,
            OutboundProtocol::Shadowsocks2022 => Self::Shadowsocks2022,
            OutboundProtocol::Hysteria => Self::Hysteria,
            OutboundProtocol::Wireguard => Self::Wireguard,
            OutboundProtocol::Blackhole => Self::Blackhole,
            OutboundProtocol::Loopback => Self::Loopback,
            OutboundProtocol::Socks => Self::Socks,
            OutboundProtocol::Http => Self::Http,
            OutboundProtocol::Masque => Self::Masque,
            OutboundProtocol::Autoselect => Self::Autoselect,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OutboundProxyGraphError {
    #[error("outbound {outbound:?} proxy target {target:?} was not found")]
    TargetNotFound { outbound: String, target: String },
    #[error("outbound {outbound:?} proxySettings.transportLayer must be true")]
    TransportLayerRequired { outbound: String },
    #[error("outbound proxy cycle detected: {path:?}")]
    Cycle { path: Vec<String> },
    #[error("outbound {outbound:?} cannot participate in a proxy chain: {reason}")]
    UnsupportedNode {
        outbound: String,
        reason: &'static str,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundNode {
    id: OutboundNodeId,
    tag: Option<String>,
    kind: OutboundNodeKind,
}

impl OutboundNode {
    pub fn id(&self) -> OutboundNodeId {
        self.id
    }

    pub fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    pub fn kind(&self) -> OutboundNodeKind {
        self.kind
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundSelectorGroup {
    node: OutboundNodeId,
    tag: String,
    members: Box<[OutboundNodeId]>,
    strategy: RoutingBalancerStrategy,
    fallback_tag: Option<String>,
}

impl OutboundSelectorGroup {
    pub fn node(&self) -> OutboundNodeId {
        self.node
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn members(&self) -> &[OutboundNodeId] {
        &self.members
    }

    pub fn strategy(&self) -> &RoutingBalancerStrategy {
        &self.strategy
    }

    pub fn fallback_tag(&self) -> Option<&str> {
        self.fallback_tag.as_deref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundSelectorGroupSnapshot {
    pub tag: String,
    pub candidates: Vec<String>,
    pub override_tag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundSelectionSnapshot {
    pub revision: u64,
    pub groups: Vec<OutboundSelectorGroupSnapshot>,
}

/// A snapshot of the live routing policy (revision, rule count, domain
/// strategy) — the shape the FFI's routing-policy snapshot JSON uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingPolicySnapshot {
    pub revision: u64,
    pub rule_count: usize,
    pub domain_strategy: RoutingDomainStrategy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundHealthState {
    Unknown,
    Healthy,
    Unhealthy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundHealthFailure {
    Timeout,
    Transport,
    Tls,
    Io,
    MalformedHttpResponse,
    HttpStatus(u16),
}

impl OutboundHealthFailure {
    fn encode(self) -> usize {
        match self {
            Self::Timeout => 1,
            Self::Transport => 2,
            Self::Tls => 3,
            Self::Io => 4,
            Self::MalformedHttpResponse => 5,
            Self::HttpStatus(status) => (1 << 16) + usize::from(status),
        }
    }

    fn decode(value: usize) -> Option<Self> {
        match value {
            0 => None,
            1 => Some(Self::Timeout),
            2 => Some(Self::Transport),
            3 => Some(Self::Tls),
            4 => Some(Self::Io),
            5 => Some(Self::MalformedHttpResponse),
            value if value >= (1 << 16) => {
                u16::try_from(value - (1 << 16)).ok().map(Self::HttpStatus)
            }
            _ => None,
        }
    }

    pub(crate) fn from_probe_error(err: &crate::StartupProbeError) -> Self {
        use crate::StartupProbeError;
        match err {
            StartupProbeError::UnsupportedUrl(_) | StartupProbeError::Core { .. } => {
                Self::Transport
            }
            StartupProbeError::Timeout { .. } => Self::Timeout,
            StartupProbeError::Tls { .. } => Self::Tls,
            StartupProbeError::Io { .. } => Self::Io,
            StartupProbeError::MalformedHttpResponse(_) => Self::MalformedHttpResponse,
            StartupProbeError::HttpStatus { status, .. } => Self::HttpStatus(*status),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundHealthStatusSnapshot {
    pub outbound_tag: String,
    pub state: OutboundHealthState,
    pub delay_ms: Option<u64>,
    pub last_try_unix_ms: Option<u64>,
    pub last_seen_unix_ms: Option<u64>,
    pub consecutive_failures: u64,
    pub last_failure: Option<OutboundHealthFailure>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundHealthSnapshot {
    pub revision: u64,
    pub outbounds: Vec<OutboundHealthStatusSnapshot>,
}

#[derive(Debug, Default)]
struct OutboundHealthAtomicState {
    delay_ms: AtomicU64,
    last_try_unix_ms: AtomicU64,
    last_seen_unix_ms: AtomicU64,
    consecutive_failures: AtomicU64,
    last_failure: AtomicUsize,
}

impl OutboundHealthAtomicState {
    fn record_success(&self, delay: Duration) {
        let now = now_unix_ms();
        self.delay_ms
            .store(delay.as_millis() as u64, Ordering::Release);
        self.last_try_unix_ms.store(now, Ordering::Release);
        self.last_seen_unix_ms.store(now, Ordering::Release);
        self.consecutive_failures.store(0, Ordering::Release);
        self.last_failure.store(0, Ordering::Release);
    }

    fn record_failure(&self, failure: OutboundHealthFailure) {
        self.last_try_unix_ms
            .store(now_unix_ms(), Ordering::Release);
        self.consecutive_failures.fetch_add(1, Ordering::AcqRel);
        self.last_failure.store(failure.encode(), Ordering::Release);
    }
}

/// Immutable topology and tag index for one core configuration.
#[derive(Debug)]
pub struct OutboundGraph {
    identity: u64,
    nodes: Box<[OutboundNode]>,
    leaf_count: usize,
    first_tag_node: HashMap<String, OutboundNodeId>,
    proxy_targets: Box<[Option<OutboundNodeId>]>,
    proxy_validation_error: Option<OutboundProxyGraphError>,
    selector_groups: Box<[OutboundSelectorGroup]>,
    default_tag: Option<String>,
}

static GRAPH_IDENTITY: AtomicU64 = AtomicU64::new(1);

impl OutboundGraph {
    pub fn new(config: Arc<CoreConfig>) -> Self {
        let identity = GRAPH_IDENTITY.fetch_add(1, Ordering::Relaxed);
        let mut nodes = Vec::with_capacity(config.outbounds.len());
        let mut first_tag_node: HashMap<String, OutboundNodeId> = HashMap::new();
        for (index, outbound) in config.outbounds.iter().enumerate() {
            let tag = tag_of(outbound, index);
            let id = OutboundNodeId {
                graph_identity: identity,
                index,
            };
            first_tag_node.entry(tag.clone()).or_insert(id);
            nodes.push(OutboundNode {
                id,
                tag: Some(tag),
                kind: OutboundNodeKind::of(outbound.settings.protocol()),
            });
        }
        let leaf_count = nodes.len();
        // Selector groups: one node per routing balancer, after the leaves.
        let mut selector_groups = Vec::with_capacity(config.routing.balancers.len());
        for (offset, balancer) in config.routing.balancers.iter().enumerate() {
            let index = leaf_count + offset;
            let id = OutboundNodeId {
                graph_identity: identity,
                index,
            };
            nodes.push(OutboundNode {
                id,
                tag: Some(balancer.tag.clone()),
                kind: OutboundNodeKind::Selector,
            });
            let members: Vec<OutboundNodeId> = balancer
                .selectors
                .iter()
                .flat_map(|prefix| leaf_nodes_matching_prefix(&nodes[..leaf_count], prefix))
                .collect();
            selector_groups.push(OutboundSelectorGroup {
                node: id,
                tag: balancer.tag.clone(),
                members: members.into_boxed_slice(),
                strategy: balancer.strategy.clone(),
                fallback_tag: balancer.fallback_tag.clone(),
            });
        }
        // Proxy-chain targets, validated now so a bad chain fails at core
        // creation instead of on the first flow.
        let mut proxy_targets: Vec<Option<OutboundNodeId>> =
            vec![None; config.outbounds.len()];
        let mut proxy_validation_error: Option<OutboundProxyGraphError> = None;
        for (index, outbound) in config.outbounds.iter().enumerate() {
            let Some(proxy) = &outbound.proxy_settings else {
                continue;
            };
            let tag = tag_of(outbound, index);
            if !proxy.transport_layer {
                proxy_validation_error = Some(OutboundProxyGraphError::TransportLayerRequired {
                    outbound: tag,
                });
                break;
            }
            // A loopback outbound is a routing re-dispatch, not a
            // transport: it can neither chain through another
            // outbound nor serve as one's proxy target (audit-1029
            // m25 oracle: a loopback cannot join a transport chain).
            if outbound.settings.protocol() == OutboundProtocol::Loopback {
                proxy_validation_error = Some(OutboundProxyGraphError::UnsupportedNode {
                    outbound: tag,
                    reason: "loopback outbound cannot join a proxy chain",
                });
                break;
            }
            match first_tag_node.get(&proxy.tag) {
                Some(target) => {
                    if config
                        .outbounds
                        .get(target.index)
                        .is_some_and(|target_outbound| {
                            target_outbound.settings.protocol() == OutboundProtocol::Loopback
                        })
                    {
                        proxy_validation_error =
                            Some(OutboundProxyGraphError::UnsupportedNode {
                                outbound: proxy.tag.clone(),
                                reason: "loopback outbound cannot be a proxy target",
                            });
                        break;
                    }
                    proxy_targets[index] = Some(*target)
                }
                None => {
                    proxy_validation_error = Some(OutboundProxyGraphError::TargetNotFound {
                        outbound: tag,
                        target: proxy.tag.clone(),
                    });
                    break;
                }
            }
        }
        if proxy_validation_error.is_none() {
            proxy_validation_error = validate_proxy_cycles(&config, &first_tag_node);
        }
        Self {
            identity,
            nodes: nodes.into_boxed_slice(),
            leaf_count,
            first_tag_node,
            proxy_targets: proxy_targets.into_boxed_slice(),
            proxy_validation_error,
            selector_groups: selector_groups.into_boxed_slice(),
            default_tag: config.default_outbound_tag.clone(),
        }
    }

    pub fn nodes(&self) -> &[OutboundNode] {
        &self.nodes
    }

    pub fn node(&self, id: OutboundNodeId) -> Option<&OutboundNode> {
        if id.graph_identity != self.identity {
            return None;
        }
        self.nodes.get(id.index)
    }

    pub fn node_for_tag(&self, tag: &str) -> Option<OutboundNodeId> {
        self.first_tag_node.get(tag).copied()
    }

    pub fn leaf_count(&self) -> usize {
        self.leaf_count
    }

    pub fn selector_groups(&self) -> &[OutboundSelectorGroup] {
        &self.selector_groups
    }

    pub fn selector_group(&self, id: OutboundNodeId) -> Option<&OutboundSelectorGroup> {
        self.selector_groups
            .iter()
            .find(|group| group.node == id)
    }

    pub fn selector_group_for_tag(&self, tag: &str) -> Option<&OutboundSelectorGroup> {
        self.selector_groups.iter().find(|group| group.tag == tag)
    }

    pub fn leaf_nodes_matching_prefixes(&self, prefixes: &[String]) -> Vec<OutboundNodeId> {
        let mut out = Vec::new();
        for prefix in prefixes {
            out.extend(leaf_nodes_matching_prefix(&self.nodes[..self.leaf_count], prefix));
        }
        out
    }

    pub fn default_node(&self) -> Option<OutboundNodeId> {
        self.default_tag
            .as_ref()
            .and_then(|tag| self.node_for_tag(tag))
            .or_else(|| {
                self.nodes
                    .iter()
                    .take(self.leaf_count)
                    .next()
                    .map(|node| node.id)
            })
    }

    pub fn has_unresolved_default_tag(&self) -> bool {
        match &self.default_tag {
            None => false,
            Some(tag) => !self.first_tag_node.contains_key(tag),
        }
    }

    pub fn validate_proxy_chains(&self) -> Result<(), OutboundProxyGraphError> {
        match &self.proxy_validation_error {
            Some(err) => Err(err.clone()),
            None => Ok(()),
        }
    }

    pub fn proxy_target(&self, id: OutboundNodeId) -> Option<OutboundNodeId> {
        if id.graph_identity != self.identity {
            return None;
        }
        self.proxy_targets.get(id.index).copied().flatten()
    }

    pub fn is_empty(&self) -> bool {
        self.leaf_count == 0
    }
}

fn leaf_nodes_matching_prefix(
    leaves: &[OutboundNode],
    prefix: &str,
) -> Vec<OutboundNodeId> {
    leaves
        .iter()
        .filter(|node| {
            node.tag
                .as_deref()
                .is_some_and(|tag| tag == prefix || tag.starts_with(prefix))
        })
        .map(|node| node.id)
        .collect()
}

fn validate_proxy_cycles(
    config: &CoreConfig,
    tags: &HashMap<String, OutboundNodeId>,
) -> Option<OutboundProxyGraphError> {
    for (index, outbound) in config.outbounds.iter().enumerate() {
        let mut path: Vec<String> = vec![tag_of(outbound, index)];
        let mut current = outbound.proxy_settings.as_ref().map(|p| p.tag.clone());
        let mut seen: HashSet<String> = path.iter().cloned().collect();
        while let Some(next) = current {
            if !seen.insert(next.clone()) {
                path.push(next);
                return Some(OutboundProxyGraphError::Cycle { path });
            }
            path.push(next.clone());
            let Some(node) = tags.get(&next) else {
                break;
            };
            let Some(next_outbound) = config.outbounds.get(node.index) else {
                break;
            };
            current = next_outbound
                .proxy_settings
                .as_ref()
                .map(|p| p.tag.clone());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Selection overlay: runtime overrides + health, over the immutable graph
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct OutboundSelectorGroupState {
    /// 0 = no override; otherwise the 1-based member index.
    override_member: AtomicUsize,
    round_robin_cursor: AtomicU64,
}

/// The mutable selection state: per-group overrides and per-leaf health.
/// Balancer strategies read health through [`BalancerHealth`]; the
/// observatory and the autoselect monitor write it.
#[derive(Debug)]
pub struct OutboundSelectionOverlay {
    graph: Arc<OutboundGraph>,
    groups: Box<[OutboundSelectorGroupState]>,
    health: Box<[OutboundHealthAtomicState]>,
    revision: AtomicU64,
    update_lock: Mutex<()>,
}

impl OutboundSelectionOverlay {
    fn new(graph: Arc<OutboundGraph>) -> Self {
        let groups = (0..graph.selector_groups().len())
            .map(|_| OutboundSelectorGroupState {
                override_member: AtomicUsize::new(0),
                round_robin_cursor: AtomicU64::new(0),
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let health = (0..graph.leaf_count())
            .map(|_| OutboundHealthAtomicState::default())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            graph,
            groups,
            health,
            revision: AtomicU64::new(0),
            update_lock: Mutex::new(()),
        }
    }

    fn group_for_tag(&self, group_tag: &str) -> Result<(usize, &OutboundSelectorGroup), CoreError> {
        self.graph
            .selector_groups()
            .iter()
            .enumerate()
            .find(|(_, group)| group.tag() == group_tag)
            .ok_or_else(|| CoreError::OutboundSelectorGroupNotFound(group_tag.to_owned()))
    }

    pub fn set_override(&self, group_tag: &str, outbound_tag: &str) -> Result<u64, CoreError> {
        let _update = self.lock_update();
        let (group_index, group) = self.group_for_tag(group_tag)?;
        let member_index = group
            .members()
            .iter()
            .position(|member| {
                self.graph
                    .node(*member)
                    .and_then(OutboundNode::tag)
                    .is_some_and(|tag| tag == outbound_tag)
            })
            .ok_or_else(|| CoreError::OutboundSelectorCandidateNotFound {
                group: group_tag.to_owned(),
                outbound: outbound_tag.to_owned(),
            })?;
        self.groups[group_index]
            .override_member
            .store(member_index + 1, Ordering::Release);
        Ok(self.revision.fetch_add(1, Ordering::AcqRel) + 1)
    }

    pub fn clear_override(&self, group_tag: &str) -> Result<u64, CoreError> {
        let _update = self.lock_update();
        let (group_index, _) = self.group_for_tag(group_tag)?;
        self.groups[group_index]
            .override_member
            .store(0, Ordering::Release);
        Ok(self.revision.fetch_add(1, Ordering::AcqRel) + 1)
    }

    /// The override for a group, as a member node id, if one is set.
    pub fn override_node(&self, group_tag: &str) -> Option<OutboundNodeId> {
        let (group_index, group) = self.group_for_tag(group_tag).ok()?;
        let member = self.groups[group_index]
            .override_member
            .load(Ordering::Acquire)
            .checked_sub(1)?;
        group.members().get(member).copied()
    }

    pub fn snapshot(&self) -> OutboundSelectionSnapshot {
        let _update = self.lock_update();
        let groups = self
            .graph
            .selector_groups()
            .iter()
            .enumerate()
            .map(|(index, group)| {
                let candidates = group
                    .members()
                    .iter()
                    .filter_map(|member| self.graph.node(*member)?.tag().map(ToOwned::to_owned))
                    .collect();
                let override_member = self.groups[index].override_member.load(Ordering::Acquire);
                let override_tag = override_member
                    .checked_sub(1)
                    .and_then(|member| group.members().get(member))
                    .and_then(|member| self.graph.node(*member))
                    .and_then(OutboundNode::tag)
                    .map(ToOwned::to_owned);
                OutboundSelectorGroupSnapshot {
                    tag: group.tag().to_owned(),
                    candidates,
                    override_tag,
                }
            })
            .collect();
        OutboundSelectionSnapshot {
            revision: self.revision.load(Ordering::Acquire),
            groups,
        }
    }

    pub fn health_snapshot(&self) -> OutboundHealthSnapshot {
        let _update = self.lock_update();
        let outbounds = self
            .health
            .iter()
            .enumerate()
            .filter_map(|(index, health)| {
                let node = self.graph.nodes().get(index)?;
                let outbound_tag = node.tag()?.to_owned();
                let last_try = health.last_try_unix_ms.load(Ordering::Acquire);
                let last_seen = health.last_seen_unix_ms.load(Ordering::Acquire);
                let failures = health.consecutive_failures.load(Ordering::Acquire);
                let state = if last_try == 0 {
                    OutboundHealthState::Unknown
                } else if failures == 0 {
                    OutboundHealthState::Healthy
                } else {
                    OutboundHealthState::Unhealthy
                };
                let delay = health.delay_ms.load(Ordering::Acquire);
                Some(OutboundHealthStatusSnapshot {
                    outbound_tag,
                    state,
                    delay_ms: if delay == 0 { None } else { Some(delay) },
                    last_try_unix_ms: if last_try == 0 { None } else { Some(last_try) },
                    last_seen_unix_ms: if last_seen == 0 { None } else { Some(last_seen) },
                    consecutive_failures: failures,
                    last_failure: OutboundHealthFailure::decode(
                        health.last_failure.load(Ordering::Acquire),
                    ),
                })
            })
            .collect();
        OutboundHealthSnapshot {
            revision: self.revision.load(Ordering::Acquire),
            outbounds,
        }
    }

    /// Records a probe outcome for a leaf node, by index.
    pub fn record_health_success(&self, index: usize, delay: Duration) {
        if let Some(health) = self.health.get(index) {
            health.record_success(delay);
        }
    }

    pub fn record_health_failure(&self, index: usize, failure: OutboundHealthFailure) {
        if let Some(health) = self.health.get(index) {
            health.record_failure(failure);
        }
    }

    fn lock_update(&self) -> std::sync::MutexGuard<'_, ()> {
        self.update_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl BalancerHealth for OutboundSelectionOverlay {
    fn delay_ms(&self, tag: &str) -> Option<u64> {
        let id = self.graph.node_for_tag(tag)?;
        let health = self.health.get(id.index)?;
        let delay = health.delay_ms.load(Ordering::Acquire);
        if delay == 0 {
            None
        } else {
            Some(delay)
        }
    }

    fn is_alive(&self, tag: &str) -> bool {
        let Some(id) = self.graph.node_for_tag(tag) else {
            return false;
        };
        let Some(health) = self.health.get(id.index) else {
            return false;
        };
        // Never probed: alive until proven otherwise. A member with a
        // recent success is alive; one failing repeatedly is not.
        if health.last_try_unix_ms.load(Ordering::Acquire) == 0 {
            return true;
        }
        health.consecutive_failures.load(Ordering::Acquire) < 3
    }

    fn live_connections(&self, _tag: &str) -> usize {
        // Live-connection counts are tracked by the connection registry,
        // not by the overlay; the router overlays them separately.
        0
    }
}

// ---------------------------------------------------------------------------
// DNS outbound (config-facing wrapper)
// ---------------------------------------------------------------------------

/// A configured DNS outbound: rewrites the query target, never dials.
/// Wraps the proxy crate's DNS outbound plus the compiled DNS policy the
/// config carries (rules that hijack / return / drop queries).
#[derive(Debug, Clone)]
pub struct DnsOutbound {
    inner: ProxyDnsOutbound,
    settings: DnsOutboundSettings,
}

/// What a DNS-outbound rule says to do with a query. This is the core's
/// own enum: the proxy crate's [`DnsAction`] only knows Hijack/Return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsRuleAction {
    Direct,
    Drop,
    Return,
    Hijack,
}

impl DnsOutbound {
    pub fn new(tag: impl Into<String>, settings: DnsOutboundSettings) -> Self {
        let inner = ProxyDnsOutbound::new(
            tag.into(),
            settings.rewrite_network,
            settings.rewrite_address.clone(),
            settings.rewrite_port,
            settings.user_level,
        );
        Self { inner, settings }
    }

    pub fn settings(&self) -> &DnsOutboundSettings {
        &self.settings
    }

    pub fn rewrite_target(&self, original: &Target) -> Target {
        self.inner.apply_rewrite(original)
    }

    /// The configured action for a query, by qtype and domain. `None`
    /// means "no rule matched" — the caller applies the implicit policy
    /// (A/AAAA hijacked, everything else returned).
    pub fn rule_action(&self, qtype: u16, domain: &str) -> Option<DnsRuleAction> {
        for rule in &self.settings.rules {
            if !rule.qtype_ranges.is_empty()
                && !rule
                    .qtype_ranges
                    .iter()
                    .any(|range| range.contains(qtype))
            {
                continue;
            }
            if let Some(matchers) = &rule.domain_matchers {
                if !matchers.matches(domain) {
                    continue;
                }
            }
            return Some(match rule.action {
                xray_config::DnsOutboundRuleAction::Direct => DnsRuleAction::Direct,
                xray_config::DnsOutboundRuleAction::Drop => DnsRuleAction::Drop,
                xray_config::DnsOutboundRuleAction::Return => DnsRuleAction::Return,
                xray_config::DnsOutboundRuleAction::Hijack => DnsRuleAction::Hijack,
            });
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Dial handles: one TCP + one UDP handle per leaf outbound
// ---------------------------------------------------------------------------

/// A lazily-started WireGuard client for one outbound. Starting needs an
/// async DNS resolution of the peer endpoints, so the client is built on
/// first dial, not at core creation; [`Core::rebind_wireguard`] calls
/// `rebind` on every live client.
#[derive(Debug)]
pub struct WireguardHandle {
    config: WireguardOutboundSettings,
    env: DialEnv,
    // std Mutex (not the async one): `rebind` is sync, and `client()`
    // only holds the lock to check/store the Arc, never across an await.
    client: Mutex<Option<Arc<WireguardClient>>>,
}

impl WireguardHandle {
    fn new(config: WireguardOutboundSettings, env: DialEnv) -> Self {
        Self {
            config,
            env,
            client: Mutex::new(None),
        }
    }

    pub async fn client(&self) -> Result<Arc<WireguardClient>, CoreError> {
        {
            let guard = self.client.lock().unwrap_or_else(|poison| poison.into_inner());
            if let Some(client) = guard.as_ref() {
                if client.is_live() {
                    return Ok(Arc::clone(client));
                }
            }
        }
        let mut peers = Vec::with_capacity(self.config.peers.len());
        for peer in &self.config.peers {
            let endpoint = match &peer.endpoint {
                TargetAddr::Ip(ip) => SocketAddr::new(*ip, peer.port),
                TargetAddr::Domain(domain) => self
                    .env
                    .resolver
                    .resolve(domain, peer.port)
                    .await
                    .map_err(|err| CoreError::Transport(err))?,
            };
            peers.push(PeerConfig {
                public_key: peer.public_key.clone(),
                preshared_key: peer.preshared_key.clone(),
                endpoint,
                allowed_ips: peer.allowed_ips.clone(),
                keepalive: peer.keepalive,
            });
        }
        // The WG MTU clamp is 1280..=1420 (config-compatibility doc); the
        // client validates it, so clamp here rather than failing the dial.
        // A missing MTU (0) defaults to 1280 with an active Amnezia
        // config (AmneziaWG 3.1), else 1420 — the same rule as the
        // parser and `DeviceConfig::from_settings_with_amnezia`.
        let mtu = if self.config.mtu == 0 {
            if self
                .config
                .amnezia
                .as_ref()
                .map(|a| a.is_active())
                .unwrap_or(false)
            {
                1280
            } else {
                1420
            }
        } else {
            self.config.mtu.clamp(1280, 1420)
        };
        let config = WireguardConfig {
            secret_key: self.config.secret_key.clone(),
            peers,
            addresses: self.config.addresses.clone(),
            mtu,
            amnezia: self
                .config
                .amnezia
                .as_ref()
                .map(AmneziaConfig::from),
        };
        let protector = self.env.dialer.socket_protector_arc();
        let client = WireguardClient::start(config, protector)
            .await
            .map_err(CoreError::Wireguard)?;
        let client = Arc::new(client);
        {
            let mut guard = self.client.lock().unwrap_or_else(|poison| poison.into_inner());
            *guard = Some(Arc::clone(&client));
        }
        Ok(client)
    }

    /// Rebinds the live client (fresh protected carrier sockets, sessions
    /// retained). Returns true when a client was live to rebind.
    pub fn rebind(&self) -> bool {
        let guard = self.client.lock().unwrap_or_else(|poison| poison.into_inner());
        match guard.as_ref() {
            Some(client) => client.rebind(),
            None => false,
        }
    }

    pub fn close(&self) {
        let mut guard = self.client.lock().unwrap_or_else(|poison| poison.into_inner());
        *guard = None;
    }
}

/// The core side of a Hysteria2 outbound.
///
/// Crate-graph split (see `xray-proxy/src/hysteria/outbound.rs`): the
/// proxy crate owns the `Hysteria2Outbound` (config validation, dial
/// budget, limits, the `Outbound` surface) but cannot own the QUIC
/// session — `xray-transport` already depends on `xray-proxy`, so the
/// reverse dependency would be a cycle. The core therefore implements
/// [`HysteriaSession`] over `xray_transport::hysteria::HysteriaClient`
/// and attaches it via `attach_session`.
///
/// The session is dialled lazily, on first use, with the proxy's
/// [`DialPlan`] over the resolved server addresses (10 s total budget;
/// the last address gets the remainder, capped at 8 s). The outbound's
/// `wrap()` ignores its carrier argument — Hy2's carrier is its own
/// QUIC connection, so the core must NOT pre-dial TCP for this outbound
/// (special-cased in [`TcpOutbound::dial_tcp`] like `blackhole`/`dns`).
/// [`Hysteria2Outbound::rebind`] delegates to the session (the FFI
/// `rebind_hysteria` path). Gecko obfs and port-hopping execute in the
/// transport carrier (`GeckoPacketSize` / `H3UdpHopConfig`) — the
/// outbound only validates and carries them.
#[derive(Debug)]
pub struct HysteriaHandle {
    outbound: Arc<Hysteria2Outbound>,
    settings: HysteriaSettings,
    stream: StreamSettings,
    env: DialEnv,
    limits: HysteriaLimits,
    session: AsyncMutex<Option<Arc<CoreHysteriaSession>>>,
}

impl HysteriaHandle {
    fn new(
        outbound: Arc<Hysteria2Outbound>,
        settings: HysteriaSettings,
        stream: StreamSettings,
        env: DialEnv,
        limits: HysteriaLimits,
    ) -> Self {
        Self {
            outbound,
            settings,
            stream,
            env,
            limits,
            session: AsyncMutex::new(None),
        }
    }

    pub fn outbound(&self) -> &Arc<Hysteria2Outbound> {
        &self.outbound
    }

    /// The attached live session, dialling it (with the proxy's
    /// [`DialPlan`]) when none is attached yet.
    pub async fn session(&self) -> Result<Arc<CoreHysteriaSession>, CoreError> {
        let mut guard = self.session.lock().await;
        if let Some(session) = guard.as_ref() {
            if session.is_live() {
                return Ok(Arc::clone(session));
            }
        }
        let session = self.dial_session().await?;
        self.outbound.attach_session(Arc::clone(&session) as Arc<dyn HysteriaSession>);
        *guard = Some(Arc::clone(&session));
        Ok(session)
    }

    async fn dial_session(&self) -> Result<Arc<CoreHysteriaSession>, CoreError> {
        let server = self.outbound.server_target();
        let candidates =
            dial::resolve_server(&self.env.resolver, &server.addr, server.port).await?;
        let tls = self.hysteria_tls_config(&candidates);
        let mut plan = DialPlan::new(candidates);
        let mut last_error: Option<CoreError> = None;
        while let Some((addr, budget)) = plan.next() {
            let config = self.hysteria_config(addr, &tls);
            let dialer = self.env.dialer.clone();
            let attempt = timeout(
                budget,
                HysteriaClient::connect(config, dialer.tls_connector()),
            )
            .await;
            match attempt {
                Ok(Ok(client)) => {
                    return Ok(Arc::new(CoreHysteriaSession {
                        client: Arc::new(client),
                    }));
                }
                Ok(Err(err)) => last_error = Some(CoreError::Hysteria(err)),
                Err(_) => {
                    last_error = Some(CoreError::Hysteria(HysteriaError::Timeout));
                }
            }
        }
        Err(last_error.unwrap_or_else(|| {
            CoreError::Transport(xray_transport::TransportError::NoResolvedAddress(
                "hysteria server".to_owned(),
                server.port,
            ))
        }))
    }

    fn hysteria_tls_config(&self, candidates: &[SocketAddr]) -> TlsClientConfig {
        let server_name = candidates
            .first()
            .map(|addr| addr.ip().to_string())
            .unwrap_or_default();
        match &self.stream.security {
            xray_config::StreamSecurity::Tls(tls) => {
                let mut config = dial::tls_client_config(tls, &server_name);
                config.alpn = vec!["h3".to_owned()];
                // `pinSHA256` pins the leaf directly, alongside the
                // TLS-settings pins (deduped).
                if let Some(digest) = self.settings.pin_sha256 {
                    if !config.pinned_peer_cert_sha256.contains(&digest) {
                        config.pinned_peer_cert_sha256.push(digest);
                    }
                }
                config
            }
            _ => TlsClientConfig {
                server_name,
                allow_insecure: false,
                pinned_peer_cert_sha256: self
                    .settings
                    .pin_sha256
                    .map(|digest| vec![digest])
                    .unwrap_or_default(),
                verify_peer_cert_by_name: Vec::new(),
                alpn: vec!["h3".to_owned()],
                fingerprint: None,
                ech_config_list: None,
                ech_dialer_proxy: None,
                enable_session_resumption: None,
                cipher_suites: Vec::new(),
                curve_preferences: Vec::new(),
            },
        }
    }

    fn hysteria_config(&self, remote_addr: SocketAddr, tls: &TlsClientConfig) -> HysteriaConfig {
        let mut config = HysteriaConfig::new(
            remote_addr,
            tls.clone(),
            self.settings.auth.as_str().to_owned(),
        );
        config.limits = self.limits.clone();
        // The carrier's remaining masks come from the stream's
        // `finalmask.udp` settings, converted in `dial` (the same
        // converters the QUIC carriers use). Port-hopping (`udphop`)
        // runs in the transport carrier too: its config comes from the
        // same QUIC params the proxy's `UdpHop` reads
        // (`hysteria_udp_hop_config` below). Inactive when port-hopping
        // is not configured.
        config.carrier = HysteriaCarrierConfig {
            salamander_password: self
                .settings
                .salamander_password
                .as_ref()
                .map(|password| Arc::new(password.clone())),
            gecko: self
                .settings
                .gecko_packet_size
                .as_ref()
                .and_then(|range| GeckoPacketSize::new(range.from as u16, range.to as u16)),
            udp_hop: hysteria_udp_hop_config(&self.stream),
            noise: self.stream.udp_noise.as_ref().map(dial::udp_noise_config),
            header_custom: self
                .stream
                .udp_header_custom
                .as_ref()
                .map(dial::header_custom_udp_carrier),
            sudoku: self.stream.udp_sudoku.as_ref().map(dial::sudoku_carrier),
            xdns: self.stream.udp_xdns.as_ref().map(dial::xdns_config),
            realm: self.stream.udp_realm.as_ref().map(dial::realm_config),
            xicmp: self.stream.udp_xicmp.as_ref().map(dial::xicmp_config),
        };
        config
    }

    /// Opens one TCP stream over the attached session.
    pub async fn open_tcp(&self, target: &Target) -> Result<BoxedStream, CoreError> {
        let session = self.session().await?;
        session
            .open_tcp(target)
            .await
            .map_err(|err| CoreError::Io(err))
    }

    /// Opens one UDP session over the attached session.
    pub async fn open_udp(&self) -> Result<Box<dyn HysteriaUdp>, CoreError> {
        let session = self.session().await?;
        session.open_udp().await.map_err(CoreError::Io)
    }

    /// Rebinds the live session (FFI `rebind_hysteria` path). Returns
    /// whether a live session accepted the request.
    pub fn rebind(&self) -> bool {
        self.outbound.rebind()
    }
}

/// The core's [`HysteriaSession`] over the transport's
/// [`HysteriaClient`]: the QUIC connection, HTTP/3 auth, carriers and
/// the rebind driver.
#[derive(Debug)]
pub struct CoreHysteriaSession {
    client: Arc<HysteriaClient>,
}

impl HysteriaSession for CoreHysteriaSession {
    fn open_tcp(
        &self,
        target: &Target,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<BoxedStream>> + Send + '_>> {
        let client = Arc::clone(&self.client);
        let target = target.clone();
        Box::pin(async move {
            let stream = client
                .open_tcp(&target)
                .await
                .map_err(std::io::Error::other)?;
            Ok(Box::pin(stream) as BoxedStream)
        })
    }

    fn open_udp(&self) -> Pin<Box<dyn Future<Output = std::io::Result<Box<dyn HysteriaUdp>>> + Send + '_>> {
        let client = Arc::clone(&self.client);
        Box::pin(async move {
            let session = client.open_udp().map_err(std::io::Error::other)?;
            Ok(Box::new(CoreHysteriaUdp { session }) as Box<dyn HysteriaUdp>)
        })
    }

    fn rebind(&self) -> bool {
        self.client.rebind()
    }

    fn is_live(&self) -> bool {
        self.client.is_live()
    }
}

/// One UDP session over a Hysteria2 connection, adapting the transport's
/// [`HysteriaUdpSession`] to the proxy's [`HysteriaUdp`] trait.
pub struct CoreHysteriaUdp {
    session: HysteriaUdpSession,
}

impl HysteriaUdp for CoreHysteriaUdp {
    fn session_id(&self) -> u32 {
        self.session.session_id()
    }

    fn send(
        &self,
        target: &Target,
        payload: &[u8],
    ) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + '_>> {
        let target = target.clone();
        let payload = payload.to_vec();
        Box::pin(async move {
            self.session
                .send(&target, &payload)
                .await
                .map_err(std::io::Error::other)
        })
    }

    fn recv(&self) -> Pin<Box<dyn Future<Output = std::io::Result<(Target, Vec<u8>)>> + Send + '_>> {
        Box::pin(async move {
            let datagram = self.session.recv().await.map_err(std::io::Error::other)?;
            Ok((datagram.source, datagram.payload))
        })
    }

    fn close(&self) {
        // No eager close exists on the transport session: it unregisters
        // itself from the connection when dropped (`Drop` on
        // `HysteriaUdpSession`), so closing is dropping the adapter.
    }
}

/// A UDP session through a Hysteria2 outbound, adapting the proxy's
/// [`HysteriaUdp`] to the core's [`UdpSession`] trait.
pub struct HysteriaUdpSessionAdapter {
    session: Box<dyn HysteriaUdp>,
}

#[async_trait]
impl UdpSession for HysteriaUdpSessionAdapter {
    async fn send_to(&mut self, target: &Target, payload: &[u8]) -> std::io::Result<()> {
        self.session.send(target, payload).await
    }

    async fn recv_from(&mut self) -> std::io::Result<(Vec<u8>, Target)> {
        let (target, payload) = self.session.recv().await?;
        Ok((payload, target))
    }
}

/// A UDP datagram session through one outbound: one logical flow, many
/// datagrams, each tagged with its destination.
#[async_trait]
pub trait UdpSession: Send {
    async fn send_to(&mut self, target: &Target, payload: &[u8]) -> std::io::Result<()>;
    async fn recv_from(&mut self) -> std::io::Result<(Vec<u8>, Target)>;
}

/// Direct UDP: the freedom outbound. One bound socket, protected like any
/// other carrier socket.
pub struct DirectUdpSession {
    socket: UdpSocket,
}

impl DirectUdpSession {
    async fn new(env: &DialEnv) -> std::io::Result<Self> {
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        xray_transport::protect_udp_socket(&socket, env.dialer.socket_protector())
            .map_err(std::io::Error::other)?;
        Ok(Self { socket })
    }
}

#[async_trait]
impl UdpSession for DirectUdpSession {
    async fn send_to(&mut self, target: &Target, payload: &[u8]) -> std::io::Result<()> {
        let addr = match &target.addr {
            TargetAddr::Ip(ip) => SocketAddr::new(*ip, target.port),
            TargetAddr::Domain(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "direct UDP needs a resolved address",
                ))
            }
        };
        self.socket.send_to(payload, addr).await.map(|_| ())
    }

    async fn recv_from(&mut self) -> std::io::Result<(Vec<u8>, Target)> {
        let mut buf = vec![0_u8; 65535];
        let (len, addr) = self.socket.recv_from(&mut buf).await?;
        buf.truncate(len);
        Ok((
            buf,
            Target::new(TargetAddr::Ip(addr.ip()), addr.port(), Network::Udp),
        ))
    }
}

/// Shadowsocks UDP relay: one UDP socket to the server, datagrams framed
/// by the proxy crate's `UdpSession` codec (2022 and classic AEAD).
pub struct ShadowsocksUdpSession {
    socket: UdpSocket,
    codec: xray_proxy::shadowsocks::UdpSession,
}

impl ShadowsocksUdpSession {
    async fn new(
        env: &DialEnv,
        outbound: &ShadowsocksOutbound,
    ) -> Result<Self, CoreError> {
        let server = Target::new(
            outbound.server().clone(),
            outbound.port(),
            Network::Udp,
        );
        let candidates =
            dial::resolve_server(&env.resolver, outbound.server(), outbound.port()).await?;
        let Some(addr) = candidates.into_iter().next() else {
            return Err(CoreError::Transport(
                xray_transport::TransportError::NoResolvedAddress(
                    "shadowsocks server".to_owned(),
                    outbound.port(),
                ),
            ));
        };
        let _ = server;
        let socket = UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(CoreError::Io)?;
        xray_transport::protect_udp_socket(&socket, env.dialer.socket_protector())
            .map_err(|err| CoreError::Transport(err))?;
        socket.connect(addr).await.map_err(CoreError::Io)?;
        let codec = xray_proxy::shadowsocks::UdpSession::new(outbound.method())
            .map_err(CoreError::Io)?;
        Ok(Self { socket, codec })
    }
}

#[async_trait]
impl UdpSession for ShadowsocksUdpSession {
    async fn send_to(&mut self, target: &Target, payload: &[u8]) -> std::io::Result<()> {
        let wire = self.codec.encode(target, payload)?;
        self.socket.send(&wire).await.map(|_| ())
    }

    async fn recv_from(&mut self) -> std::io::Result<(Vec<u8>, Target)> {
        let mut buf = vec![0_u8; 65535];
        let len = self.socket.recv(&mut buf).await?;
        let (target, payload) = self.codec.decode(&buf[..len])?;
        Ok((payload, target))
    }
}

/// SOCKS5 UDP associate: one TCP carrier to the server, one UDP socket to
/// the relay address it returns. The carrier is held for the life of the
/// session: closing it ends the association.
pub struct SocksUdpSession {
    socket: UdpSocket,
    relay: SocketAddr,
    // Held open: the association lasts until either side closes it.
    _carrier: BoxedStream,
}

impl SocksUdpSession {
    async fn new(
        mut carrier: BoxedStream,
        outbound: &SocksOutbound,
        server_ip: IpAddr,
    ) -> Result<Self, CoreError> {
        let local: SocketAddr = "0.0.0.0:0".parse().unwrap();
        let socket = UdpSocket::bind(local).await.map_err(CoreError::Io)?;
        let client_addr = socket.local_addr().map_err(CoreError::Io)?;
        let relay = xray_proxy::outbound::socks5_udp_associate(
            &mut carrier,
            outbound.account(),
            client_addr,
            server_ip,
        )
        .await
        .map_err(|err| CoreError::Io(std::io::Error::other(err)))?;
        Ok(Self {
            socket,
            relay,
            _carrier: carrier,
        })
    }
}

#[async_trait]
impl UdpSession for SocksUdpSession {
    async fn send_to(&mut self, target: &Target, payload: &[u8]) -> std::io::Result<()> {
        let datagram = xray_proxy::outbound::encode_socks5_udp_request(target, payload)
            .map_err(std::io::Error::other)?;
        self.socket.send_to(&datagram, self.relay).await.map(|_| ())
    }

    async fn recv_from(&mut self) -> std::io::Result<(Vec<u8>, Target)> {
        let mut buf = vec![0_u8; 65535];
        let (len, source) = self.socket.recv_from(&mut buf).await?;
        let datagram = xray_proxy::outbound::decode_socks5_udp_reply(self.relay, source, &buf[..len])
            .map_err(std::io::Error::other)?;
        Ok((datagram.payload.to_vec(), datagram.target))
    }
}

// ---------------------------------------------------------------------------
// TcpOutbound / UdpOutbound: dial handles for one leaf outbound
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct TcpOutbound {
    tag: String,
    inner: Arc<TcpOutboundInner>,
}

struct TcpOutboundInner {
    protocol: OutboundProtocol,
    outbound: Option<Arc<dyn Outbound>>,
    server: Target,
    stream: StreamSettings,
    mux: Option<MuxSettings>,
    /// The Mux.Cool pool for this leaf, built at factory time from `mux`
    /// (`mux::Runtime`). The dial path consumes it in `try_mux_tcp` /
    /// `try_mux_udp` (audit-1029 M1/M16); a leaf without a pool dials a
    /// fresh carrier per flow exactly as before.
    mux_runtime: Option<Arc<mux::Runtime>>,
    /// How to turn a dialled carrier into a Mux.Cool parent for this
    /// leaf's protocol, built in the factory where the concrete
    /// outbound type is known. `None` when the protocol has no mux
    /// parent (or the leaf has no pool).
    mux_parent: Option<Arc<MuxParentFn>>,
    proxy: Option<OutboundProxySettings>,
    env: DialEnv,
    wireguard: Option<Arc<WireguardHandle>>,
    hysteria: Option<Arc<HysteriaHandle>>,
    blackhole_response: Vec<u8>,
    loopback_inbound: Option<String>,
    freedom_redirect: Option<FreedomRedirect>,
    dns: Option<DnsOutbound>,
    // Interior mutability: the autoselect leaf's dialer is attached by
    // the factory AFTER the leaves are built (the dialer needs the leaf
    // handles), and the same Arc<TcpOutboundInner> is shared with the
    // matching UdpOutbound — `Arc::make_mut` would silently fork it.
    autoselect: RwLock<Option<Arc<AutoselectTcpDialer>>>,
}

impl std::fmt::Debug for TcpOutboundInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `outbound: Option<Arc<dyn Outbound>>` has no Debug impl.
        f.debug_struct("TcpOutboundInner")
            .field("protocol", &self.protocol)
            .field("server", &self.server)
            .field("has_outbound", &self.outbound.is_some())
            .field("stream", &self.stream)
            .field("mux", &self.mux)
            .field("proxy", &self.proxy)
            .field("wireguard", &self.wireguard.is_some())
            .field("hysteria", &self.hysteria.is_some())
            .field("loopback_inbound", &self.loopback_inbound)
            .field("dns", &self.dns.is_some())
            .finish_non_exhaustive()
    }
}

impl TcpOutbound {
    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn protocol(&self) -> OutboundProtocol {
        self.inner.protocol
    }

    pub fn protocol_name(&self) -> &'static str {
        match self.inner.protocol {
            OutboundProtocol::Freedom => "freedom",
            OutboundProtocol::Dns => "dns",
            OutboundProtocol::Vless => "vless",
            OutboundProtocol::Trojan => "trojan",
            OutboundProtocol::Vmess => "vmess",
            OutboundProtocol::Shadowsocks2022 => "shadowsocks",
            OutboundProtocol::Hysteria => "hysteria2",
            OutboundProtocol::Wireguard => "wireguard",
            OutboundProtocol::Blackhole => "blackhole",
            OutboundProtocol::Loopback => "loopback",
            OutboundProtocol::Socks => "socks",
            OutboundProtocol::Http => "http",
            OutboundProtocol::Masque => "masque",
            OutboundProtocol::Autoselect => "autoselect",
        }
    }

    pub fn server_target(&self) -> &Target {
        &self.inner.server
    }

    pub fn stream_settings(&self) -> &StreamSettings {
        &self.inner.stream
    }

    pub fn supports_mux(&self) -> bool {
        self.inner
            .outbound
            .as_ref()
            .is_some_and(|outbound| outbound.supports_mux())
    }

    pub fn supports_udp(&self) -> bool {
        self.inner
            .outbound
            .as_ref()
            .is_some_and(|outbound| outbound.supports_udp())
    }

    pub fn blackhole_response_bytes(&self) -> &[u8] {
        &self.inner.blackhole_response
    }

    pub fn loopback_inbound_tag(&self) -> Option<&str> {
        self.inner.loopback_inbound.as_deref()
    }

    pub fn dns_outbound(&self) -> Option<&DnsOutbound> {
        self.inner.dns.as_ref()
    }

    pub fn autoselect_group(&self) -> Option<Arc<AutoselectGroup>> {
        self.inner
            .autoselect
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
            .map(|dialer| Arc::clone(&dialer.state))
    }

    /// Dials one TCP stream to `target` through this outbound.
    ///
    /// `blackhole`, `loopback` and `dns` never dial: they return their
    /// sentinel errors and the router handles them. Hysteria2 never
    /// pre-dials a TCP carrier: its session opens the stream over QUIC.
    pub async fn dial_tcp(
        &self,
        router: &OutboundRouter,
        target: &Target,
    ) -> Result<BoxedStream, CoreError> {
        self.dial_tcp_depth(router, target, 0).await
    }

    async fn dial_tcp_depth(
        &self,
        router: &OutboundRouter,
        target: &Target,
        proxy_depth: usize,
    ) -> Result<BoxedStream, CoreError> {
        // Clone out of the lock first: the `std` read guard is
        // `!Send`, and holding it across the `.await` below would poison
        // every `tokio::spawn` of a dial path.
        let autoselect_dialer = self
            .inner
            .autoselect
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone();
        if let Some(dialer) = autoselect_dialer {
            // The router handle is bound to an owned local first, and
            // the dial goes through the type-erased entry point (see
            // `dial_autoselect_tcp_stream_boxed`): the direct call
            // re-enters the concrete future type and the compiler
            // cannot prove it `Send`.
            let router = router.handle();
            return dial_autoselect_tcp_stream_boxed(router, (*dialer).clone(), target.clone()).await;
        }
        match self.inner.protocol {
            OutboundProtocol::Blackhole => Err(CoreError::BlackholeOutbound),
            OutboundProtocol::Loopback => Err(CoreError::LoopbackOutbound),
            OutboundProtocol::Dns => Err(CoreError::UnsupportedOutboundNetwork),
            OutboundProtocol::Masque => Err(CoreError::UnsupportedOutboundNetwork),
            OutboundProtocol::Hysteria => {
                let handle = self
                    .inner
                    .hysteria
                    .as_ref()
                    .ok_or(CoreError::UnsupportedOutboundNetwork)?;
                handle.open_tcp(target).await
            }
            OutboundProtocol::Wireguard => {
                let handle = self
                    .inner
                    .wireguard
                    .as_ref()
                    .ok_or(CoreError::UnsupportedOutboundNetwork)?;
                let client = handle.client().await?;
                let remote = resolve_target_socket(&self.inner.env, target).await?;
                let stream = client.connect(remote).await.map_err(CoreError::Wireguard)?;
                Ok(Box::pin(stream) as BoxedStream)
            }
            OutboundProtocol::Freedom => {
                let target = self.apply_freedom_redirect(target);
                let carrier = self.dial_carrier_to_target(router, &target, proxy_depth).await?;
                self.wrap_carrier(carrier, &target).await
            }
            _ => {
                // Mux first: when the leaf has a pool for a protocol
                // that supports it, the flow rides a pooled parent
                // instead of a fresh carrier (audit-1029 M1).
                if let Some(stream) = self.try_mux_tcp(router, target, proxy_depth).await? {
                    return Ok(stream);
                }
                let carrier = self
                    .dial_carrier_to_server(router, proxy_depth)
                    .await?;
                self.wrap_carrier(carrier, target).await
            }
        }
    }

    /// Dials TCP using addresses the async routing selection already
    /// resolved, so a Freedom flow does not resolve its domain a
    /// second time. The `Target` (and its domain) is kept for
    /// SNI/Host — only the socket addresses come from the lookup.
    /// Non-Freedom leaves, and Freedom leaves behind a proxy (whose
    /// carrier dial resolves the proxy server, not the flow target),
    /// fall through to [`TcpOutbound::dial_tcp`].
    pub async fn dial_tcp_with_resolved(
        &self,
        router: &OutboundRouter,
        target: &Target,
        resolved: &[SocketAddr],
    ) -> Result<BoxedStream, CoreError> {
        if self.inner.protocol == OutboundProtocol::Freedom
            && self.inner.proxy.is_none()
            && !resolved.is_empty()
        {
            let target = self.apply_freedom_redirect(target);
            let carrier = dial::dial_carrier_with_candidates(
                &self.inner.env,
                &self.inner.stream,
                &target,
                resolved,
            )
            .await?;
            return self.wrap_carrier(into_transport(carrier), &target).await;
        }
        self.dial_tcp(router, target).await
    }

    /// Opens one flow over this leaf's Mux.Cool pool, when the leaf
    /// has one and the protocol supports mux. Returns `None` when no
    /// pool applies (no `mux` settings, `concurrency <= 0`, or the
    /// protocol has no mux parent) so the caller dials a fresh
    /// carrier. A pool error is a dial failure, not a silent
    /// fallback: falling back would hide a broken pool behind fresh
    /// carriers and defeat the point of configuring mux.
    async fn try_mux_tcp(
        &self,
        router: &OutboundRouter,
        target: &Target,
        proxy_depth: usize,
    ) -> Result<Option<BoxedStream>, CoreError> {
        let Some(runtime) = self.inner.mux_runtime.as_ref().filter(|r| r.pools_tcp()) else {
            return Ok(None);
        };
        if !self.supports_mux() {
            return Ok(None);
        }
        let Some(parent_fn) = self.inner.mux_parent.as_ref() else {
            return Ok(None);
        };
        let Some(pool) = runtime.pool(target)? else {
            return Ok(None);
        };
        let parent_fn = Arc::clone(parent_fn);
        let child = pool
            .open(target, async {
                let carrier = self.dial_carrier_to_server(router, proxy_depth).await?;
                let parent = parent_fn(Box::pin(carrier) as BoxedStream).await?;
                Ok(into_transport(parent))
            })
            .await?;
        Ok(Some(Box::pin(child) as BoxedStream))
    }

    /// Dials the carrier to this outbound's server (or, for Freedom, to
    /// the target): through the proxy chain when `proxySettings` is set,
    /// otherwise straight through the transport dialer. Returns a
    /// transport stream; the caller wraps it with the proxy outbound.
    async fn dial_carrier_to_server(
        &self,
        router: &OutboundRouter,
        proxy_depth: usize,
    ) -> Result<xray_transport::BoxedTransportStream, CoreError> {
        let server = self.inner.server.clone();
        self.dial_carrier_to_target(router, &server, proxy_depth)
            .await
    }

    async fn dial_carrier_to_target(
        &self,
        router: &OutboundRouter,
        target: &Target,
        proxy_depth: usize,
    ) -> Result<xray_transport::BoxedTransportStream, CoreError> {
        if let Some(proxy) = &self.inner.proxy {
            if proxy_depth >= MAX_PROXY_CHAIN {
                return Err(CoreError::UnsupportedOutboundProxyNetwork(
                    "proxy chain too deep",
                ));
            }
            let proxy_tcp = router
                .factory()
                .tcp_for_tag(&proxy.tag)
                .ok_or_else(|| {
                    CoreError::OutboundProxyGraph(OutboundProxyGraphError::TargetNotFound {
                        outbound: self.tag.clone(),
                        target: proxy.tag.clone(),
                    })
                })?;
            // The proxy outbound dials its own server and wraps for our
            // server: the stream it returns IS our carrier. Our own
            // transport is then applied on top of it.
            // Boxed: `dial_tcp_depth` recurses through this call
            // (`dial_carrier_to_target` -> `dial_tcp_depth`), so the
            // unboxed call makes the async future contain itself
            // (E0733). The box holds only a pointer, breaking the
            // cycle at the type level; the dial itself is unchanged.
            let carrier = Box::pin(proxy_tcp.dial_tcp_depth(router, target, proxy_depth + 1))
                .await?;
            return dial::apply_transport(
                &self.inner.env,
                &self.inner.stream,
                target,
                into_transport(carrier),
            )
            .await
            .map(into_transport);
        }
        dial::dial_carrier(&self.inner.env, &self.inner.stream, target)
            .await
            .map(into_transport)
    }

    async fn wrap_carrier(
        &self,
        carrier: xray_transport::BoxedTransportStream,
        target: &Target,
    ) -> Result<BoxedStream, CoreError> {
        let Some(outbound) = &self.inner.outbound else {
            return Ok(Box::pin(carrier) as BoxedStream);
        };
        outbound
            .wrap(Box::pin(carrier) as BoxedStream, target)
            .await
            .map_err(CoreError::Io)
    }

    fn apply_freedom_redirect(&self, target: &Target) -> Target {
        // The redirect lives in the Freedom settings the factory stored
        // on the handle; the carrier dial uses the redirected target.
        match self.freedom_redirect() {
            Some((address, port)) => Target::new(
                address.unwrap_or_else(|| target.addr.clone()),
                port.unwrap_or(target.port),
                target.network,
            ),
            None => target.clone(),
        }
    }

    fn freedom_redirect(&self) -> Option<(Option<TargetAddr>, Option<u16>)> {
        self.inner.freedom_redirect.as_ref().map(|redirect| {
            (
                redirect.address.clone(),
                redirect.port.map(|port| port.get()),
            )
        })
    }
}

/// Resolves a flow target to one socket address for the transports that
/// need an IP (WireGuard, direct UDP).
pub async fn resolve_target_socket(
    env: &DialEnv,
    target: &Target,
) -> Result<SocketAddr, CoreError> {
    let candidates = dial::resolve_server(&env.resolver, &target.addr, target.port).await?;
    candidates
        .into_iter()
        .next()
        .ok_or_else(|| {
            CoreError::Transport(xray_transport::TransportError::NoResolvedAddress(
                "target".to_owned(),
                target.port,
            ))
        })
}

/// Converts a proxy boxed stream back into a transport stream for
/// `apply_transport` (used when a proxy chain already produced a wrapped
/// carrier and this outbound's own transport still has to be applied).
/// The conversion is a plain re-box: the stream already implements the
/// transport stream traits through the proxy's `BoxedStream` type.
fn into_transport(stream: BoxedStream) -> xray_transport::BoxedTransportStream {
    Box::new(TransportStreamBox(stream))
}

/// Adapter: a proxy `BoxedStream` presented as a transport stream.
struct TransportStreamBox(BoxedStream);

impl tokio::io::AsyncRead for TransportStreamBox {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for TransportStreamBox {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl xray_transport::TransportStream for TransportStreamBox {
    fn poll_read_direct(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        output: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read_direct(cx, output)
    }

    fn poll_write_direct(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        input: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write_direct(cx, input)
    }
}

/// Type-erased entry into the autoselect TCP dial path.
///
/// The dial cycle `open_autoselect_tcp_stream` ->
/// `dial_autoselect_member` -> `TcpOutbound::dial_tcp` ->
/// `dial_tcp_depth` -> `open_autoselect_tcp_stream` (a member can
/// itself be an autoselect group) makes the concrete future type
/// re-enter itself, so the compiler cannot prove it `Send` (round
/// 12). Routing that one edge through this `dyn Future + Send`
/// boundary breaks the cycle at the type level; the member dial
/// itself is unchanged, including nested autoselect members.
///
/// The wrapper takes OWNED values (round 13): the race loser is
/// spawned into a background task inside `open_autoselect_tcp_stream`,
/// which needs a `'static` future, so nothing here may borrow from
/// the caller. `Arc` / `AutoselectTcpDialer` / `Target` are all
/// `Clone`, so callers clone at the boundary.
fn dial_autoselect_tcp_stream_boxed(
    router: Arc<OutboundRouter>,
    dialer: AutoselectTcpDialer,
    target: Target,
) -> Pin<Box<dyn Future<Output = Result<BoxedStream, CoreError>> + Send>> {
    Box::pin(open_autoselect_tcp_stream(router, dialer, target))
}

// ---------------------------------------------------------------------------
// Autoselect TCP dial path (hedged, replayable, connection-tracked)
// ---------------------------------------------------------------------------

/// Dials one TCP stream through an autoselect group, following the
/// group's [`AttemptPlan`]:
///
/// * the first member dials immediately; when the plan carries a second
///   step and [`AutoselectGroup::try_take_hedge_token`] allows, a second
///   member starts after `hedge_delay` — the race winner serves the flow
///   and the loser is recorded as [`Outcome::Slow`];
/// * each attempt runs inside the plan's `attempt_budget` — except the
///   last step, which gets no budget (upstream `launch`: "The last member
///   gets no budget"); a failed attempt is recorded as
///   [`Outcome::DialFailure`], a budget timeout as [`Outcome::Stall`],
///   and the next step is tried in sequence;
/// * client bytes are buffered in a [`ReplayBuffer`] until the first
///   response byte arrives; a stream that dies before any response may be
///   retried onto another member only when the buffer is still
///   [`ReplayBuffer::replayable`];
/// * every live connection is registered with the group
///   (`register_connection` / `note_connection_rx` /
///   `unregister_connection`); a background watcher closes connections
///   whose ids appear in `stalled_connection_ids()`.
///
/// The returned stream is the client side of a duplex pair: a relay task
/// owns the member stream, the replay buffer and the retry loop, so the
/// caller sees one ordinary stream while members change underneath.
pub async fn open_autoselect_tcp_stream(
    router: Arc<OutboundRouter>,
    dialer: AutoselectTcpDialer,
    target: Target,
) -> Result<BoxedStream, CoreError> {
    let group = Arc::clone(&dialer.state);
    let plan = group.dial_plan();
    if plan.steps.is_empty() {
        return Err(CoreError::NoSupportedOutbound);
    }
    let hedge = plan.steps.len() > 1;

    // --- race the first (and, when hedged, second) attempt -----------
    let mut tried: HashSet<usize> = HashSet::new();
    // A one-step plan is a lone member: like upstream `single()` it gets
    // no attempt budget — there is nowhere to move the connection to.
    let first_budget = if plan.steps.len() == 1 {
        None
    } else {
        Some(plan.attempt_budget)
    };
    let mut first: std::pin::Pin<
        Box<
            dyn std::future::Future<Output = (usize, Result<BoxedStream, CoreError>, bool)>
                + Send,
        >,
    > = Box::pin(dial_autoselect_member(
        Arc::clone(&router),
        dialer.clone(),
        plan.steps[0],
        target.clone(),
        first_budget,
    ));
    tried.insert(plan.steps[0]);
    let mut second: Option<
        std::pin::Pin<
            Box<
                dyn std::future::Future<Output = (usize, Result<BoxedStream, CoreError>, bool)>
                    + Send,
            >,
        >,
    > = None;
    let mut loser: Option<
        std::pin::Pin<
            Box<
                dyn std::future::Future<Output = (usize, Result<BoxedStream, CoreError>, bool)>
                    + Send,
            >,
        >,
    > = None;

    let (winner_index, winner_result, winner_timed_out) = loop {
        if let Some(second_fut) = second.as_mut() {
            tokio::select! {
                result = &mut first => {
                    loser = Some(std::mem::replace(&mut *second_fut, Box::pin(async { (usize::MAX, Err(CoreError::NoSupportedOutbound), false) })));
                    break (plan.steps[0], result.1, result.2);
                }
                result = &mut *second_fut => {
                    loser = Some(std::mem::replace(&mut first, Box::pin(async { (usize::MAX, Err(CoreError::NoSupportedOutbound), false) })));
                    break (plan.steps[1], result.1, result.2);
                }
            }
        } else {
            match tokio::time::timeout(plan.hedge_delay, &mut first).await {
                Ok(result) => break (plan.steps[0], result.1, result.2),
                Err(_) => {
                    // The hedge is gated here, where the second attempt
                    // is actually spawned — not at dial start
                    // (audit-1029 m13): a flow that never hedges must
                    // not spend the group's hedge budget. Upstream
                    // `canHedgeTo` additionally requires the hedge
                    // target to be Alive: a hedge to a Dead/Suspect/
                    // Unknown member spends the attempt on a member the
                    // plan already distrusts, so the flow keeps waiting
                    // on the first attempt instead.
                    if hedge && group.try_hedge_to(plan.steps[1]) {
                        tried.insert(plan.steps[1]);
                        // The hedge target is the last step of a
                        // two-step plan: it gets no attempt budget.
                        let hedge_budget = if plan.steps.len() == 2 {
                            None
                        } else {
                            Some(plan.attempt_budget)
                        };
                        second = Some(Box::pin(dial_autoselect_member(
                            Arc::clone(&router),
                            dialer.clone(),
                            plan.steps[1],
                            target.clone(),
                            hedge_budget,
                        )));
                        continue;
                    }
                    // No hedge: keep waiting on the first attempt.
                    let result = (&mut first).await;
                    break (plan.steps[0], result.1, result.2);
                }
            }
        }
    };

    // The race loser keeps running in the background; once it finishes it
    // is recorded as Slow (it lost the race) — as a Stall when it produced
    // nothing inside its budget (upstream `evBudget` → `outcomeStall`),
    // or as a dial failure when it never connected at all.
    if let Some(loser_fut) = loser.take() {
        let group = Arc::clone(&group);
        tokio::spawn(async move {
            let (index, result, timed_out) = loser_fut.await;
            if index == usize::MAX {
                return;
            }
            let outcome = if result.is_ok() {
                Outcome::Slow
            } else if timed_out {
                Outcome::Stall
            } else {
                Outcome::DialFailure
            };
            group.record_outcome(index, outcome, None);
        });
    }

    let mut winner = match winner_result {
        Ok(stream) => (winner_index, stream),
        Err(err) => {
            // A budget timeout is a Stall, not a DialFailure: the member
            // took the connection and produced nothing in budget
            // (upstream `evBudget` → `outcomeStall`).
            let outcome = if winner_timed_out {
                Outcome::Stall
            } else {
                Outcome::DialFailure
            };
            group.record_outcome(winner_index, outcome, Some(&short_error(&err)));
            // Sequential fallback over the remaining steps. The last
            // untried step gets no attempt budget (upstream `launch`:
            // "The last member gets no budget").
            let mut fallback: Option<(usize, BoxedStream)> = None;
            let remaining: Vec<usize> = plan
                .steps
                .iter()
                .copied()
                .filter(|index| !tried.contains(index))
                .collect();
            for (pos, index) in remaining.iter().copied().enumerate() {
                let is_last = pos + 1 == remaining.len();
                let budget = if is_last {
                    None
                } else {
                    Some(plan.attempt_budget)
                };
                tried.insert(index);
                match dial_autoselect_member(Arc::clone(&router), dialer.clone(), index, target.clone(), budget).await {
                    (i, Ok(stream), _) => {
                        fallback = Some((i, stream));
                        break;
                    }
                    (i, Err(err), timed_out) => {
                        let outcome = if timed_out {
                            Outcome::Stall
                        } else {
                            Outcome::DialFailure
                        };
                        group.record_outcome(i, outcome, Some(&short_error(&err)));
                    }
                }
            }
            match fallback {
                Some(pair) => pair,
                None => return Err(err),
            }
        }
    };

    // --- relay: duplex pair + background task owning the member stream -
    let (client_side, relay_side) = tokio::io::duplex(64 * 1024);
    let conn_id = group.register_connection(winner.0);
    let relay = AutoselectRelay {
        router,
        dialer,
        target,
        plan,
        tried,
        group: Arc::clone(&group),
        member_index: winner.0,
        conn_id,
        stream: Some(winner.1),
        relay_side,
        replay: ReplayBuffer::new(group.settings.max_replay_bytes as usize),
        received: false,
        bytes_down: 0,
    };
    tokio::spawn(relay.run());
    Ok(Box::pin(client_side) as BoxedStream)
}

/// One autoselect member attempt, inside the plan's attempt budget when
/// one is given. `budget` is `None` for the last plan step (upstream
/// `launch`: "The last member gets no budget") and for a lone member
/// (upstream `single()` dials uncapped): the dial then runs without a
/// timeout wrapper, because there is nowhere left to move the connection
/// to. The third return value reports whether the attempt died on its
/// budget, so callers record [`Outcome::Stall`] instead of
/// [`Outcome::DialFailure`] for it (upstream `evBudget`).
/// Takes OWNED values (round 13): the future it returns is boxed and
/// may be spawned into a background task (the race loser), which
/// requires `'static` — it must own `router` / `dialer` / `target`
/// rather than borrow them. Callers clone at the boundary.
async fn dial_autoselect_member(
    router: Arc<OutboundRouter>,
    dialer: AutoselectTcpDialer,
    index: usize,
    target: Target,
    budget: Option<Duration>,
) -> (usize, Result<BoxedStream, CoreError>, bool) {
    let Some(member) = dialer.member_tcp(index) else {
        return (
            index,
            Err(CoreError::RoutingPolicyOutboundNotFound(format!(
                "autoselect member {index}"
            ))),
            false,
        );
    };
    let result = match budget {
        Some(budget) => tokio::time::timeout(budget, member.dial_tcp(&router, &target)).await,
        None => Ok(member.dial_tcp(&router, &target).await),
    };
    match result {
        Ok(Ok(stream)) => (index, Ok(stream), false),
        Ok(Err(err)) => (index, Err(err), false),
        Err(_) => (index, Err(CoreError::Transport(
            xray_transport::TransportError::Tcp(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "autoselect attempt budget exceeded",
            )),
        )), true),
    }
}

/// A short, log-safe rendering of a dial error for outcome recording.
fn short_error(err: &CoreError) -> String {
    let text = err.to_string();
    if text.len() > 120 {
        text[..120].to_owned()
    } else {
        text
    }
}

/// The background task behind one autoselect TCP flow: relays bytes
/// between the caller's duplex end and the member stream, replays the
/// buffered client bytes onto a replacement member when the first stream
/// dies before any response, and closes the flow when the group reports
/// its connection id as stalled.
struct AutoselectRelay {
    router: Arc<OutboundRouter>,
    dialer: AutoselectTcpDialer,
    target: Target,
    plan: AttemptPlan,
    tried: HashSet<usize>,
    group: Arc<AutoselectGroup>,
    member_index: usize,
    conn_id: u64,
    stream: Option<BoxedStream>,
    relay_side: tokio::io::DuplexStream,
    replay: ReplayBuffer,
    received: bool,
    /// Downlink bytes served on the current member, cumulative: the
    /// traffic-as-evidence feed (`note_bytes`) needs a counter that
    /// only grows, not one read's worth (audit-1029 M12). Reset on
    /// retry, when the relay moves to another member.
    bytes_down: u64,
}

impl AutoselectRelay {
    async fn run(mut self) {
        let (stall_tx, mut stall_rx) = tokio::sync::watch::channel(false);
        // The watcher is tied to this relay's lifetime: it is aborted
        // when the relay ends, so a finished connection leaves no
        // task behind (audit-1029 m14).
        let stall_watcher = {
            let group = Arc::clone(&self.group);
            let conn_id = self.conn_id;
            tokio::spawn(async move {
                // The cut must be prompt, not poke-dependent: `notified()`
                // only fires when the group pokes (probe/outcome/traffic
                // events), so a connection going stale ≥8 s after its
                // member died could wait indefinitely for the next poke.
                // A ~1 s tick re-checks the stall list, so the cut lands
                // within ~1 s of the connection going stale.
                loop {
                    tokio::select! {
                        () = group.notified() => {}
                        () = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                    if group.stalled_connection_ids().contains(&conn_id) {
                        let _ = stall_tx.send(true);
                        return;
                    }
                }
            })
        };
        let mut client_buf = [0u8; 16 * 1024];
        let mut server_buf = [0u8; 16 * 1024];
        let mut next_step = 1usize;
        'outer: loop {
            let Some(stream) = self.stream.as_mut() else {
                break;
            };
            tokio::select! {
                changed = stall_rx.changed() => {
                    if changed.is_ok() && *stall_rx.borrow() {
                        break 'outer;
                    }
                }
                result = self.relay_side.read(&mut client_buf) => {
                    match result {
                        Ok(0) => {
                            // Client closed its write side: half-close the
                            // member stream and keep reading responses.
                            let _ = stream.shutdown().await;
                            // From here only server->client traffic remains;
                            // drain it, then finish. (Inlined: the old
                            // `drain_responses` took `&mut self` while
                            // `stream` is borrowed out of `self.stream`.)
                            let mut drain_buf = [0u8; 16 * 1024];
                            loop {
                                match stream.read(&mut drain_buf).await {
                                    Ok(0) => break 'outer,
                                    Ok(n) => {
                                        if !self.received {
                                            self.received = true;
                                            self.group.note_connection_rx(self.conn_id);
                                            self.group.record_outcome(
                                                self.member_index,
                                                Outcome::Success,
                                                None,
                                            );
                                        }
                                        if self
                                            .relay_side
                                            .write_all(&drain_buf[..n])
                                            .await
                                            .is_err()
                                        {
                                            break 'outer;
                                        }
                                    }
                                    Err(_) => break 'outer,
                                }
                            }
                        }
                        Ok(n) => {
                            if !self.received {
                                self.replay.push(&client_buf[..n]);
                            }
                            self.group.note_traffic();
                            match stream.write_all(&client_buf[..n]).await {
                                Ok(()) => {}
                                Err(_) => {
                                    if !self.received && self.replay.replayable(&self.target) {
                                        if self.retry().await {
                                            next_step += 1;
                                            let _ = next_step;
                                            continue 'outer;
                                        }
                                    }
                                    break 'outer;
                                }
                            }
                        }
                        Err(_) => break 'outer,
                    }
                }
                result = stream.read(&mut server_buf) => {
                    match result {
                        Ok(0) => {
                            // Member closed: a stream that died before any
                            // response may be retried onto another member.
                            if !self.received && self.replay.replayable(&self.target) {
                                if self.retry().await {
                                    continue 'outer;
                                }
                            }
                            break 'outer;
                        }
                        Ok(n) => {
                            if !self.received {
                                self.received = true;
                                self.group.note_connection_rx(self.conn_id);
                                self.group.record_outcome(
                                    self.member_index,
                                    Outcome::Success,
                                    None,
                                );
                                self.group.note_traffic();
                            }
                            if let Some(tag) = self.group.member_tags().get(self.member_index) {
                                self.bytes_down += n as u64;
                                self.group.note_bytes(tag, self.bytes_down);
                            }
                            if self.relay_side.write_all(&server_buf[..n]).await.is_err() {
                                break 'outer;
                            }
                        }
                        Err(_) => {
                            if !self.received && self.replay.replayable(&self.target) {
                                if self.retry().await {
                                    continue 'outer;
                                }
                            }
                            break 'outer;
                        }
                    }
                }
            }
        }
        self.group.unregister_connection(self.conn_id);
        stall_watcher.abort();
    }

    /// Replaces the dead member stream with the next plan step, replaying
    /// the buffered client bytes onto it. Returns false when no member is
    /// left (the relay must end).
    async fn retry(&mut self) -> bool {
        self.group.unregister_connection(self.conn_id);
        // The member took the connection and died before any response:
        // upstream records that as a Stall ("no response in time"), not
        // a dial failure — the dial itself succeeded.
        self.group.record_outcome(
            self.member_index,
            Outcome::Stall,
            Some("member stream died before first response"),
        );
        while self.tried.len() < self.plan.steps.len() {
            // The last untried step gets no attempt budget (upstream
            // `launch`: "The last member gets no budget").
            let is_last = self.tried.len() + 1 == self.plan.steps.len();
            let budget = if is_last {
                None
            } else {
                Some(self.plan.attempt_budget)
            };
            let index = self.plan.steps[self.tried.len()];
            self.tried.insert(index);
            match dial_autoselect_member(
                self.router.clone(),
                self.dialer.clone(),
                index,
                self.target.clone(),
                budget,
            )
            .await
            {
                (_, Ok(mut stream), _) => {
                    // Replay the buffered client bytes verbatim.
                    if !self.replay.bytes().is_empty() {
                        if stream.write_all(self.replay.bytes()).await.is_err() {
                            self.group.record_outcome(
                                index,
                                Outcome::DialFailure,
                                Some("replay write failed"),
                            );
                            continue;
                        }
                    }
                    self.member_index = index;
                    self.conn_id = self.group.register_connection(index);
                    self.bytes_down = 0;
                    self.stream = Some(stream);
                    return true;
                }
                (i, Err(err), timed_out) => {
                    let outcome = if timed_out {
                        Outcome::Stall
                    } else {
                        Outcome::DialFailure
                    };
                    self.group
                        .record_outcome(i, outcome, Some(&short_error(&err)));
                }
            }
        }
        false
    }
}

/// Type-erased entry into the UDP session path, for the autoselect
/// branch of [`UdpOutbound::open_udp_session`]. Calling that method
/// directly from itself makes the async future contain itself
/// (E0733, infinitely sized) and re-enters the same `Send` cycle as
/// the TCP dial path (round 12). Routing the recursion through this
/// `dyn Future + Send` boundary fixes both; the member dial itself
/// is unchanged, including nested autoselect members.
fn open_udp_session_boxed<'a>(
    member: &'a UdpOutbound,
    router: &'a OutboundRouter,
    target: &'a Target,
) -> Pin<Box<dyn Future<Output = Result<Box<dyn UdpSession>, CoreError>> + Send + 'a>> {
    Box::pin(member.open_udp_session(router, target))
}

// ---------------------------------------------------------------------------
// UdpOutbound
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct UdpOutbound {
    tag: String,
    inner: Arc<UdpOutboundInner>,
}

#[derive(Debug)]
struct UdpOutboundInner {
    protocol: OutboundProtocol,
    server: Target,
    stream: StreamSettings,
    env: DialEnv,
    tcp: Option<TcpOutbound>,
    wireguard: Option<Arc<WireguardHandle>>,
    hysteria: Option<Arc<HysteriaHandle>>,
    shadowsocks: Option<Arc<ShadowsocksOutbound>>,
    socks: Option<Arc<SocksOutbound>>,
    // See the note on TcpOutboundInner::autoselect.
    autoselect: RwLock<Option<Arc<AutoselectUdpDialer>>>,
}

impl UdpOutbound {
    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn protocol(&self) -> OutboundProtocol {
        self.inner.protocol
    }

    /// Opens one UDP session to `target` through this outbound.
    ///
    /// VLESS / VMess / Trojan UDP rides the Mux/XUDP pool when the
    /// leaf has one (audit-1029 M16); without a pool there is no UDP
    /// path for these protocols and the open fails as unsupported.
    pub async fn open_udp_session(
        &self,
        router: &OutboundRouter,
        target: &Target,
    ) -> Result<Box<dyn UdpSession>, CoreError> {
        // Clone out of the lock first: the `std` read guard is
        // `!Send` and must not be held across the `.await`s below.
        let autoselect_dialer = self
            .inner
            .autoselect
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone();
        if let Some(dialer) = autoselect_dialer {
            let group = Arc::clone(&dialer.state);
            group.note_traffic();
            // Walk the plan, not just the selected member: each step is
            // tried in turn and its outcome recorded, so one dead
            // member does not sink the flow (audit-1029 M16; the
            // shape of the dead `outbound/datagram.rs` Autoselect arm,
            // reimplemented against the live struct).
            let steps = group.plan();
            if steps.is_empty() {
                return Err(CoreError::NoSupportedOutbound);
            }
            let mut last_err: Option<CoreError> = None;
            for index in steps {
                let Some(member) = dialer.member_udp(index) else {
                    continue;
                };
                match open_udp_session_boxed(member, router, target).await {
                    Ok(session) => {
                        group.record_outcome(index, Outcome::Success, None);
                        return Ok(session);
                    }
                    Err(err) => {
                        group.record_outcome(
                            index,
                            Outcome::DialFailure,
                            Some(&short_error(&err)),
                        );
                        last_err = Some(err);
                    }
                }
            }
            return Err(last_err.unwrap_or(CoreError::NoSupportedOutbound));
        }
        match self.inner.protocol {
            OutboundProtocol::Freedom => {
                let _remote = resolve_target_socket(&self.inner.env, target).await?;
                Ok(Box::new(DirectUdpSession::new(&self.inner.env).await?)
                    as Box<dyn UdpSession>)
            }
            OutboundProtocol::Socks => {
                let carrier = dial::dial_carrier(&self.inner.env, &self.inner.stream, &self.inner.server).await?;
                let outbound = self
                    .inner
                    .socks
                    .clone()
                    .ok_or(CoreError::UnsupportedOutboundNetwork)?;
                let server_ip = resolve_target_socket(&self.inner.env, &self.inner.server)
                    .await?
                    .ip();
                let session = SocksUdpSession::new(carrier, &outbound, server_ip).await?;
                Ok(Box::new(session) as Box<dyn UdpSession>)
            }
            OutboundProtocol::Shadowsocks2022 => {
                let Some(codec) = &self.inner.shadowsocks else {
                    return Err(CoreError::UnsupportedOutboundNetwork);
                };
                let session = ShadowsocksUdpSession::new(&self.inner.env, codec).await?;
                Ok(Box::new(session) as Box<dyn UdpSession>)
            }
            OutboundProtocol::Hysteria => {
                let handle = self
                    .inner
                    .hysteria
                    .as_ref()
                    .ok_or(CoreError::UnsupportedOutboundNetwork)?;
                let session = handle.open_udp().await?;
                Ok(Box::new(HysteriaUdpSessionAdapter { session }) as Box<dyn UdpSession>)
            }
            OutboundProtocol::Wireguard => {
                let handle = self
                    .inner
                    .wireguard
                    .as_ref()
                    .ok_or(CoreError::UnsupportedOutboundNetwork)?;
                let client = handle.client().await?;
                let remote = resolve_target_socket(&self.inner.env, target).await?;
                let session = client
                    .open_udp(remote)
                    .await
                    .map_err(CoreError::Wireguard)?;
                Ok(Box::new(WireguardUdpSession {
                    session,
                    target: target.clone(),
                }) as Box<dyn UdpSession>)
            }
            OutboundProtocol::Vless | OutboundProtocol::Vmess | OutboundProtocol::Trojan => {
                // UDP rides the Mux/XUDP pool when the leaf has one
                // (audit-1029 M16); without a pool there is no UDP
                // path for these protocols.
                if let Some(session) = self.try_mux_udp(router, target).await? {
                    return Ok(session);
                }
                Err(CoreError::UnsupportedOutboundNetwork)
            }
            _ => Err(CoreError::UnsupportedOutboundNetwork),
        }
    }

    /// Opens one UDP session over this leaf's Mux/XUDP pool, when the
    /// leaf has one and the protocol supports mux. Returns `None`
    /// when no pool applies so the caller reports the protocol as
    /// unsupported; a pool error is a dial failure, not a silent
    /// fallback (same rule as [`TcpOutbound::try_mux_tcp`]).
    async fn try_mux_udp(
        &self,
        router: &OutboundRouter,
        target: &Target,
    ) -> Result<Option<Box<dyn UdpSession>>, CoreError> {
        let Some(tcp) = &self.inner.tcp else {
            return Ok(None);
        };
        let Some(runtime) = tcp.inner.mux_runtime.as_ref() else {
            return Ok(None);
        };
        if !tcp.supports_mux() {
            return Ok(None);
        }
        let Some(parent_fn) = tcp.inner.mux_parent.as_ref() else {
            return Ok(None);
        };
        let Some(pool) = runtime.pool(target)? else {
            return Ok(None);
        };
        let parent_fn = Arc::clone(parent_fn);
        let tcp = tcp.clone();
        let flow: [u8; 8] = rand::random();
        let child = pool
            .open_datagram(target, flow, async move {
                let carrier = tcp.dial_carrier_to_server(router, 0).await?;
                let parent = parent_fn(Box::pin(carrier) as BoxedStream).await?;
                Ok(into_transport(parent))
            })
            .await?;
        Ok(Some(Box::new(MuxUdpSessionAdapter {
            session: mux::UdpSession::new(child, target.clone()),
        }) as Box<dyn UdpSession>))
    }
}

/// A UDP session through a Mux.Cool child: datagrams ride the pooled
/// parent like any other mux child.
struct MuxUdpSessionAdapter {
    session: mux::UdpSession,
}

#[async_trait]
impl UdpSession for MuxUdpSessionAdapter {
    async fn send_to(&mut self, target: &Target, payload: &[u8]) -> std::io::Result<()> {
        self.session
            .send(target, payload)
            .await
            .map_err(std::io::Error::other)
    }

    async fn recv_from(&mut self) -> std::io::Result<(Vec<u8>, Target)> {
        let datagram = self.session.recv().await.map_err(std::io::Error::other)?;
        Ok((datagram.payload, datagram.source))
    }
}

/// A UDP session through a WireGuard client, bound to one remote.
struct WireguardUdpSession {
    session: xray_wireguard::UdpSession,
    target: Target,
}

#[async_trait]
impl UdpSession for WireguardUdpSession {
    async fn send_to(&mut self, target: &Target, payload: &[u8]) -> std::io::Result<()> {
        let _ = target;
        self.session
            .send(payload)
            .await
            .map_err(std::io::Error::other)
    }

    async fn recv_from(&mut self) -> std::io::Result<(Vec<u8>, Target)> {
        let payload = self
            .session
            .recv()
            .await
            .map_err(std::io::Error::other)?;
        Ok((payload.to_vec(), self.target.clone()))
    }
}

// ---------------------------------------------------------------------------
// OutboundFactory: builds every leaf dial handle from the parsed config
// ---------------------------------------------------------------------------

/// Builds the outbound table from a parsed config: one
/// [`TcpOutbound`]/[`UdpOutbound`] per leaf outbound, plus one
/// [`AutoselectGroup`] per `autoselect` outbound (members resolved once,
/// at core creation, from the config's outbound tags).
///
/// The factory also owns the [`OutboundSelectionOverlay`] (selector
/// overrides + health), so the router and the observatory share one view.
pub struct OutboundFactory {
    graph: Arc<OutboundGraph>,
    config: Arc<CoreConfig>,
    env: DialEnv,
    registry: Arc<ConnectionRegistry>,
    selection: Arc<OutboundSelectionOverlay>,
    tcp: Box<[TcpOutbound]>,
    udp: Box<[UdpOutbound]>,
    autoselect_groups: Vec<Arc<AutoselectGroup>>,
    hysteria_limits: ProxyHysteriaLimits,
}

impl OutboundFactory {
    /// Builds the factory for `config`. `graph` must have been built from
    /// the same config (`OutboundGraph::new(&config)`).
    pub fn new(
        graph: Arc<OutboundGraph>,
        config: Arc<CoreConfig>,
        env: DialEnv,
        registry: Arc<ConnectionRegistry>,
    ) -> Result<Self, CoreError> {
        Self::with_hysteria_stream_limits(
            graph,
            config,
            env,
            registry,
            ProxyHysteriaLimits::default(),
        )
    }

    pub fn with_hysteria_stream_limits(
        graph: Arc<OutboundGraph>,
        config: Arc<CoreConfig>,
        env: DialEnv,
        registry: Arc<ConnectionRegistry>,
        hysteria_limits: ProxyHysteriaLimits,
    ) -> Result<Self, CoreError> {
        graph.validate_proxy_chains()?;
        let selection = Arc::new(OutboundSelectionOverlay::new(Arc::clone(&graph)));
        let mut factory = Self {
            graph: Arc::clone(&graph),
            config: Arc::clone(&config),
            env: env.clone(),
            registry: Arc::clone(&registry),
            selection: Arc::clone(&selection),
            tcp: Box::new([]),
            udp: Box::new([]),
            autoselect_groups: Vec::new(),
            hysteria_limits,
        };
        factory.build_leaves()?;
        factory.build_autoselect_groups()?;
        Ok(factory)
    }

    pub fn graph(&self) -> &OutboundGraph {
        &self.graph
    }

    pub fn graph_handle(&self) -> Arc<OutboundGraph> {
        Arc::clone(&self.graph)
    }

    pub fn config(&self) -> &Arc<CoreConfig> {
        &self.config
    }

    pub fn selection(&self) -> &OutboundSelectionOverlay {
        &self.selection
    }

    pub fn selection_handle(&self) -> Arc<OutboundSelectionOverlay> {
        Arc::clone(&self.selection)
    }

    pub fn dial_env(&self) -> &DialEnv {
        &self.env
    }

    pub fn connection_registry(&self) -> &Arc<ConnectionRegistry> {
        &self.registry
    }

    pub fn tcp_outbounds(&self) -> &[TcpOutbound] {
        &self.tcp
    }

    pub fn udp_outbounds(&self) -> &[UdpOutbound] {
        &self.udp
    }

    pub fn tcp_for_tag(&self, tag: &str) -> Option<TcpOutbound> {
        self.tcp.iter().find(|tcp| tcp.tag() == tag).cloned()
    }

    pub fn udp_for_tag(&self, tag: &str) -> Option<UdpOutbound> {
        self.udp.iter().find(|udp| udp.tag() == tag).cloned()
    }

    pub fn tcp_for_node(&self, id: OutboundNodeId) -> Option<TcpOutbound> {
        let node = self.graph.node(id)?;
        self.tcp_for_tag(node.tag().unwrap_or(""))
    }

    pub fn udp_for_node(&self, id: OutboundNodeId) -> Option<UdpOutbound> {
        let node = self.graph.node(id)?;
        self.udp_for_tag(node.tag().unwrap_or(""))
    }

    pub fn autoselect_groups(&self) -> &[Arc<AutoselectGroup>] {
        &self.autoselect_groups
    }

    pub fn autoselect_group(&self, tag: &str) -> Option<Arc<AutoselectGroup>> {
        self.autoselect_groups
            .iter()
            .find(|group| group.tag == tag)
            .cloned()
    }

    /// Rebinds every live Hysteria2 session (FFI `rebind_hysteria`).
    /// Returns the number of sessions that accepted the rebind.
    pub fn rebind_hysteria(&self) -> u64 {
        let mut count = 0u64;
        for tcp in self.tcp.iter() {
            if let Some(handle) = &tcp.inner.hysteria {
                if handle.rebind() {
                    count += 1;
                }
            }
        }
        count
    }

    /// Rebinds every live WireGuard client (FFI `rebind_wireguard`).
    pub fn rebind_wireguard(&self) -> u64 {
        let mut count = 0u64;
        for tcp in self.tcp.iter() {
            if let Some(handle) = &tcp.inner.wireguard {
                if handle.rebind() {
                    count += 1;
                }
            }
        }
        count
    }

    fn build_leaves(&mut self) -> Result<(), CoreError> {
        let mut tcp = Vec::with_capacity(self.graph.leaf_count());
        let mut udp = Vec::with_capacity(self.graph.leaf_count());
        for (index, outbound) in self.config.outbounds.iter().enumerate() {
            let tag = tag_of(outbound, index);
            let (tcp_outbound, udp_outbound) = self.build_leaf(outbound, &tag)?;
            tcp.push(tcp_outbound);
            udp.push(udp_outbound);
        }
        self.tcp = tcp.into_boxed_slice();
        self.udp = udp.into_boxed_slice();
        Ok(())
    }

    fn build_leaf(
        &self,
        outbound: &OutboundConfig,
        tag: &str,
    ) -> Result<(TcpOutbound, UdpOutbound), CoreError> {
        let protocol = outbound.settings.protocol();
        let server = server_target_of(outbound);
        let stream = outbound.stream.clone();
        let mux = outbound.mux.clone();
        let proxy = outbound.proxy_settings.clone();
        let env = self.env.clone();

        let mut proxy_outbound: Option<Arc<dyn Outbound>> = None;
        let mut mux_parent: Option<Arc<MuxParentFn>> = None;
        let mut wireguard: Option<Arc<WireguardHandle>> = None;
        let mut hysteria: Option<Arc<HysteriaHandle>> = None;
        let mut blackhole_response: Vec<u8> = Vec::new();
        let mut loopback_inbound: Option<String> = None;
        let mut freedom_redirect: Option<FreedomRedirect> = None;
        let mut dns: Option<DnsOutbound> = None;
        let mut shadowsocks: Option<Arc<ShadowsocksOutbound>> = None;
        let mut socks: Option<Arc<SocksOutbound>> = None;

        match &outbound.settings {
            OutboundSettings::Freedom(settings) => {
                freedom_redirect = Some(settings.redirect.clone());
                let freedom = FreedomOutbound::new(
                    tag.to_owned(),
                    settings.redirect.clone(),
                    settings.proxy_protocol,
                    settings.user_level,
                );
                proxy_outbound = Some(Arc::new(freedom));
            }
            OutboundSettings::Dns(settings) => {
                let proxy_dns = ProxyDnsOutbound::new(
                    tag.to_owned(),
                    settings.rewrite_network,
                    settings.rewrite_address.clone(),
                    settings.rewrite_port,
                    settings.user_level,
                );
                dns = Some(DnsOutbound::new(tag.to_owned(), settings.clone()));
                proxy_outbound = Some(Arc::new(proxy_dns));
            }
            OutboundSettings::Vless(settings) => {
                let user = settings
                    .users
                    .first()
                    .ok_or_else(|| CoreError::OutboundProxyGraph(
                        OutboundProxyGraphError::UnsupportedNode {
                            outbound: tag.to_owned(),
                            reason: "vless outbound has no users",
                        },
                    ))?;
                let security = security_of(&stream.security);
                let encrypted = user.encryption.client().is_some();
                let vless = VlessOutbound::new(
                    tag.to_owned(),
                    settings.server.clone(),
                    settings.port,
                    user.id,
                    user.flow.clone(),
                    user.vision_seed,
                    user.pre_connections,
                    user.level,
                    security,
                    encrypted,
                )
                .map_err(CoreError::Outbound)?;
                let vless = Arc::new(vless);
                // The mux parent for this leaf: command Mux over the
                // carrier the pool dials (audit-1029 M1).
                mux_parent = Some(Arc::new({
                    let vless = Arc::clone(&vless);
                    move |carrier: BoxedStream| {
                        let vless = Arc::clone(&vless);
                        Box::pin(async move {
                            vless.wrap_mux(carrier).await.map_err(CoreError::Io)
                        })
                            as Pin<Box<dyn Future<Output = Result<BoxedStream, CoreError>> + Send>>
                    }
                }));
                proxy_outbound = Some(vless);
            }
            OutboundSettings::Trojan(settings) => {
                let security = security_of(&stream.security);
                let trojan = TrojanOutbound::new(
                    tag.to_owned(),
                    settings.server.clone(),
                    settings.port,
                    settings.password.as_str(),
                    settings.level,
                    security,
                )
                .map_err(CoreError::Outbound)?;
                let trojan = Arc::new(trojan);
                // Trojan has no mux handshake of its own: the parent is
                // just the wrapped carrier to the mux target (M1).
                mux_parent = Some(Arc::new({
                    let trojan = Arc::clone(&trojan);
                    move |carrier: BoxedStream| {
                        let trojan = Arc::clone(&trojan);
                        Box::pin(async move {
                            trojan
                                .wrap(carrier, &mux::target())
                                .await
                                .map_err(CoreError::Io)
                        })
                            as Pin<Box<dyn Future<Output = Result<BoxedStream, CoreError>> + Send>>
                    }
                }));
                proxy_outbound = Some(trojan);
            }
            OutboundSettings::Vmess(settings) => {
                let vmess = VmessOutbound::new(
                    tag.to_owned(),
                    settings.server.clone(),
                    settings.port,
                    *settings.user_id,
                    &settings.security,
                    settings.options.clone(),
                    settings.level,
                )
                .map_err(CoreError::Outbound)?;
                let vmess = Arc::new(vmess);
                // VMess's own mux parent (command 3, no destination);
                // the call is synchronous, so it runs inside the
                // future the pool awaits (M1).
                mux_parent = Some(Arc::new({
                    let vmess = Arc::clone(&vmess);
                    move |carrier: BoxedStream| {
                        let vmess = Arc::clone(&vmess);
                        Box::pin(async move { vmess.wrap_mux(carrier).map_err(CoreError::Io) })
                            as Pin<Box<dyn Future<Output = Result<BoxedStream, CoreError>> + Send>>
                    }
                }));
                proxy_outbound = Some(vmess);
            }
            OutboundSettings::Shadowsocks2022(settings) => {
                let ss = Arc::new(
                    ShadowsocksOutbound::new(
                        tag.to_owned(),
                        settings.server.clone(),
                        settings.port,
                        &settings.method,
                        settings.password.as_str(),
                        settings.level,
                    )
                    .map_err(CoreError::Outbound)?,
                );
                shadowsocks = Some(Arc::clone(&ss));
                // Like Trojan: the parent is the wrapped carrier to the
                // mux target (M1).
                mux_parent = Some(Arc::new({
                    let ss = Arc::clone(&ss);
                    move |carrier: BoxedStream| {
                        let ss = Arc::clone(&ss);
                        Box::pin(async move {
                            ss.wrap(carrier, &mux::target())
                                .await
                                .map_err(CoreError::Io)
                        })
                            as Pin<Box<dyn Future<Output = Result<BoxedStream, CoreError>> + Send>>
                    }
                }));
                proxy_outbound = Some(ss);
            }
            OutboundSettings::Socks(settings) => {
                let socks_outbound = Arc::new(
                    SocksOutbound::new(
                        tag.to_owned(),
                        settings.server.clone(),
                        settings.port,
                        settings.account.clone(),
                        settings.level,
                    )
                    .map_err(CoreError::Outbound)?,
                );
                socks = Some(Arc::clone(&socks_outbound));
                proxy_outbound = Some(socks_outbound);
            }
            OutboundSettings::Http(settings) => {
                let http = HttpOutbound::new(
                    tag.to_owned(),
                    settings.server.clone(),
                    settings.port,
                    settings.account.clone(),
                    settings.headers.clone(),
                    settings.level,
                )
                .map_err(CoreError::Outbound)?;
                proxy_outbound = Some(Arc::new(http));
            }
            OutboundSettings::Blackhole(settings) => {
                let blackhole = BlackholeOutbound::new(tag.to_owned(), settings.response.clone());
                blackhole_response = blackhole.response_bytes().to_vec();
                proxy_outbound = Some(Arc::new(blackhole));
            }
            OutboundSettings::Loopback(settings) => {
                loopback_inbound = Some(settings.inbound_tag.clone());
                let loopback = LoopbackOutbound::new(tag.to_owned(), settings.inbound_tag.clone());
                proxy_outbound = Some(Arc::new(loopback));
            }
            OutboundSettings::Hysteria(settings) => {
                let hy_settings = match &stream.transport {
                    xray_config::StreamTransport::Hysteria(hy) => hy.clone(),
                    _ => {
                        return Err(CoreError::InvalidHysteriaConfig(
                            "hysteria outbound without hysteria transport settings".to_owned(),
                        ));
                    }
                };
                let udp_hop = if !hy_settings_udp_hop_ports(&stream).is_empty() {
                    Some(UdpHop::new(
                        hy_settings_udp_hop_ports(&stream),
                        udp_hop_interval_ms(hy_settings_udp_hop_from(&stream)),
                        udp_hop_interval_ms(hy_settings_udp_hop_to(&stream)),
                        hy_settings_udp_hop_local(&stream),
                        hy_settings_udp_hop_remote(&stream),
                        hy_settings_udp_hop_remote_once(&stream),
                    ).map_err(|err| CoreError::InvalidHysteriaConfig(err.to_string()))?)
                } else {
                    None
                };
                let gecko = hy_settings
                    .gecko_packet_size
                    .as_ref()
                    .map(|range| (range.from, range.to));
                let outbound = Hysteria2Outbound::new(
                    tag.to_owned(),
                    settings.server.clone(),
                    settings.port,
                    2,
                    hy_settings.auth.as_str(),
                    hy_settings
                        .salamander_password
                        .as_ref()
                        .map(|password| password.as_str()),
                    gecko,
                    udp_hop,
                    self.hysteria_limits.clone(),
                )
                .map_err(|err| CoreError::InvalidHysteriaConfig(err.to_string()))?;
                let limits = HysteriaLimits {
                    max_tcp_streams: self.hysteria_limits.max_tcp_streams as usize,
                    max_udp_sessions: self.hysteria_limits.max_udp_sessions as usize,
                    ..HysteriaLimits::default()
                };
                hysteria = Some(Arc::new(HysteriaHandle::new(
                    Arc::new(outbound),
                    hy_settings,
                    stream.clone(),
                    env.clone(),
                    limits,
                )));
                proxy_outbound = None;
            }
            OutboundSettings::Wireguard(settings) => {
                wireguard = Some(Arc::new(WireguardHandle::new(
                    settings.clone(),
                    env.clone(),
                )));
            }
            OutboundSettings::Masque(_) => {
                // MASQUE needs its own carrier stack; the dial path
                // returns UnsupportedOutboundNetwork.
            }
            OutboundSettings::Autoselect(_) => {
                // Resolved in build_autoselect_groups, after all leaves
                // exist; nothing to build here.
            }
        }

        // Mux is validated at factory time and the pool built below; every
        // flow still opens a fresh carrier (correct, less efficient) until
        // the dial path consumes `mux_runtime`.
        if let Some(outbound) = &proxy_outbound {
            if let Some(mux) = &mux {
                outbound
                    .check_mux(mux.concurrency)
                    .map_err(CoreError::Outbound)?;
            }
        }

        // The Mux.Cool pool for this leaf, built only where a proxy outbound
        // exists, mirroring the `check_mux` gate above.
        let mux_runtime = if proxy_outbound.is_some() {
            crate::outbound::mux::Runtime::new(&mux, &stream.transport)?.map(Arc::new)
        } else {
            None
        };

        let tcp = TcpOutbound {
            tag: tag.to_owned(),
            inner: Arc::new(TcpOutboundInner {
                protocol,
                outbound: proxy_outbound,
                server: server.clone(),
                stream: stream.clone(),
                mux,
                mux_runtime,
                mux_parent,
                proxy,
                env: env.clone(),
                wireguard: wireguard.clone(),
                hysteria: hysteria.clone(),
                blackhole_response,
                loopback_inbound,
                freedom_redirect,
                dns,
                autoselect: RwLock::new(None),
            }),
        };
        let udp = UdpOutbound {
            tag: tag.to_owned(),
            inner: Arc::new(UdpOutboundInner {
                protocol,
                server,
                stream,
                env,
                tcp: Some(tcp.clone()),
                wireguard,
                hysteria,
                shadowsocks,
                socks,
                autoselect: RwLock::new(None),
            }),
        };
        Ok((tcp, udp))
    }

    /// Resolves the `autoselect` outbounds into groups, wiring each
    /// group's member dial handles from the leaves built above.
    /// Members come from the config's `outbounds` (exact tags) plus
    /// `selector` (tag prefixes, like a routing balancer).
    fn build_autoselect_groups(&mut self) -> Result<(), CoreError> {
        for (index, outbound) in self.config.outbounds.iter().enumerate() {
            let OutboundSettings::Autoselect(settings) = &outbound.settings else {
                continue;
            };
            let tag = tag_of(outbound, index);
            let group_settings = AutoselectSettings::from_config(settings);
            let mut member_tags: Vec<String> = settings
                .outbounds
                .iter()
                .filter(|member_tag| self.graph.node_for_tag(member_tag).is_some())
                .cloned()
                .collect();
            for id in self
                .graph
                .leaf_nodes_matching_prefixes(&settings.selector)
            {
                if let Some(node) = self.graph.node(id) {
                    if let Some(tag) = node.tag() {
                        if !member_tags.iter().any(|member| member == tag) {
                            member_tags.push(tag.to_owned());
                        }
                    }
                }
            }
            // Members whose transport the core cannot dial (KCP,
            // MASQUE, XDRIVE, Hysteria — `dial.rs` reports them
            // unsupported) are skipped here, with a note, so they do
            // not consume dial attempts (audit-1029 m15). Implementing
            // the transports themselves is out of scope.
            member_tags.retain(|member_tag| {
                let unsupported = self
                    .config
                    .outbounds
                    .iter()
                    .enumerate()
                    .find(|(index, outbound)| tag_of(outbound, *index) == *member_tag)
                    .is_some_and(|(_, outbound)| {
                        matches!(
                            outbound.stream.transport,
                            StreamTransport::Hysteria(_)
                                | StreamTransport::Masque(_)
                        )
                    });
                if unsupported {
                    eprintln!(
                        "autoselect group {tag}: skipping member {member_tag}: transport is not dialled by the core"
                    );
                }
                !unsupported
            });
            let group = AutoselectGroup::new(tag.clone(), group_settings, member_tags);
            let tcp_members = group
                .member_tags()
                .iter()
                .filter_map(|member_tag| self.tcp_for_tag(member_tag))
                .collect::<Vec<_>>();
            let udp_members = group
                .member_tags()
                .iter()
                .filter_map(|member_tag| self.udp_for_tag(member_tag))
                .collect::<Vec<_>>();
            let tcp_dialer = Arc::new(AutoselectTcpDialer {
                state: Arc::clone(&group),
                members: tcp_members,
            });
            let udp_dialer = Arc::new(AutoselectUdpDialer {
                state: Arc::clone(&group),
                members: udp_members,
            });
            // Point the autoselect leaf's handles at the group dialers
            // (interior mutability: the leaf Arcs are shared with the
            // matching UDP handles).
            if let Some(tcp) = self.tcp.iter().find(|tcp| tcp.tag() == tag) {
                let mut slot = tcp
                    .inner
                    .autoselect
                    .write()
                    .unwrap_or_else(|poison| poison.into_inner());
                *slot = Some(Arc::clone(&tcp_dialer));
            }
            if let Some(udp) = self.udp.iter().find(|udp| udp.tag() == tag) {
                let mut slot = udp
                    .inner
                    .autoselect
                    .write()
                    .unwrap_or_else(|poison| poison.into_inner());
                *slot = Some(Arc::clone(&udp_dialer));
            }
            self.autoselect_groups.push(group);
        }
        Ok(())
    }
}

/// The server address of an outbound's settings (Freedom/DNS/Blackhole/
/// Loopback/Autoselect have no server of their own).
fn server_target_of(outbound: &OutboundConfig) -> Target {
    match &outbound.settings {
        OutboundSettings::Vless(settings) => {
            Target::new(settings.server.clone(), settings.port, Network::Tcp)
        }
        OutboundSettings::Trojan(settings) => {
            Target::new(settings.server.clone(), settings.port, Network::Tcp)
        }
        OutboundSettings::Vmess(settings) => {
            Target::new(settings.server.clone(), settings.port, Network::Tcp)
        }
        OutboundSettings::Shadowsocks2022(settings) => {
            Target::new(settings.server.clone(), settings.port, Network::Tcp)
        }
        OutboundSettings::Socks(settings) => {
            Target::new(settings.server.clone(), settings.port, Network::Tcp)
        }
        OutboundSettings::Http(settings) => {
            Target::new(settings.server.clone(), settings.port, Network::Tcp)
        }
        OutboundSettings::Hysteria(settings) => {
            Target::new(settings.server.clone(), settings.port, Network::Tcp)
        }
        OutboundSettings::Wireguard(_) => Target::new(
            TargetAddr::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            0,
            Network::Tcp,
        ),
        OutboundSettings::Masque(settings) => {
            Target::new(settings.server.clone(), settings.port, Network::Tcp)
        }
        _ => Target::new(
            TargetAddr::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            0,
            Network::Tcp,
        ),
    }
}

/// The carrier security of a stream's security settings.
fn security_of(security: &xray_config::StreamSecurity) -> CarrierSecurity {
    match security {
        xray_config::StreamSecurity::None => CarrierSecurity::None,
        xray_config::StreamSecurity::Tls(_) => CarrierSecurity::Tls,
        xray_config::StreamSecurity::Reality(_) => CarrierSecurity::Reality,
    }
}

/// UDP-hop ports from the stream's QUIC params (the config source for the
/// proxy's `UdpHop`). Empty when port-hopping is not configured.
fn hy_settings_udp_hop_ports(stream: &StreamSettings) -> Vec<u16> {
    stream
        .quic_params
        .as_ref()
        .map(|params| params.udp_hop.ports.clone())
        .unwrap_or_default()
}

/// The config's hop interval is seconds; the proxy's `UdpHop`
/// takes milliseconds.
fn udp_hop_interval_ms(seconds: u64) -> u32 {
    seconds.saturating_mul(1000).min(u32::MAX as u64) as u32
}

fn hy_settings_udp_hop_from(stream: &StreamSettings) -> u64 {
    stream
        .quic_params
        .as_ref()
        .map(|params| (params.udp_hop.interval.from as i64).max(0) as u64)
        .unwrap_or(0)
}

fn hy_settings_udp_hop_to(stream: &StreamSettings) -> u64 {
    stream
        .quic_params
        .as_ref()
        .map(|params| (params.udp_hop.interval.to as i64).max(0) as u64)
        .unwrap_or(0)
}

fn hy_settings_udp_hop_local(stream: &StreamSettings) -> bool {
    stream
        .quic_params
        .as_ref()
        .map(|params| params.udp_hop.local)
        .unwrap_or(false)
}

fn hy_settings_udp_hop_remote(stream: &StreamSettings) -> bool {
    stream
        .quic_params
        .as_ref()
        .map(|params| params.udp_hop.remote)
        .unwrap_or(false)
}

fn hy_settings_udp_hop_remote_once(stream: &StreamSettings) -> bool {
    stream
        .quic_params
        .as_ref()
        .map(|params| params.udp_hop.remote_once)
        .unwrap_or(false)
}

/// The transport carrier's UDP-hop config for a Hysteria stream, from the
/// same QUIC params the proxy's `UdpHop` reads (see `hy_settings_udp_hop_*`
/// above). Inactive — empty ports, all flags false — when port-hopping is
/// not configured, which is exactly the `Default` the carrier used to run
/// with (wave-3a: the transport wave's `H3UdpHopConfig` root export makes
/// the fill possible now).
fn hysteria_udp_hop_config(stream: &StreamSettings) -> H3UdpHopConfig {
    H3UdpHopConfig {
        ports: hy_settings_udp_hop_ports(stream),
        interval_min: Duration::from_secs(hy_settings_udp_hop_from(stream)),
        interval_max: Duration::from_secs(hy_settings_udp_hop_to(stream)),
        local: hy_settings_udp_hop_local(stream),
        remote: hy_settings_udp_hop_remote(stream),
        remote_once: hy_settings_udp_hop_remote_once(stream),
        remote_ips: stream
            .quic_params
            .as_ref()
            .map(|params| {
                params
                    .udp_hop
                    .remote_ips
                    .iter()
                    .map(|cidr| (cidr.network(), cidr.prefix()))
                    .collect()
            })
            .unwrap_or_default(),
    }
}

// ---------------------------------------------------------------------------
// OutboundRouter: routing decisions + dial entry points
// ---------------------------------------------------------------------------

/// One inbound session's routing context, carried from the inbound
/// listener into the router.
#[derive(Debug, Clone, Default)]
pub struct SessionInfo {
    pub inbound_tag: Option<String>,
    pub source: Option<SocketAddr>,
    pub local: Option<SocketAddr>,
    pub user: Option<String>,
    pub protocol: Option<String>,
    pub attributes: Option<xray_config::ContentAttributes>,
    pub sniffed_domain: Option<String>,
}

/// The router: rule evaluation, balancer selection, selector overrides,
/// runtime routing-policy replacement, and the dial entry points the
/// inbounds call.
pub struct OutboundRouter {
    factory: Arc<OutboundFactory>,
    rules: RwLock<RuleRouter>,
    routing_revision: AtomicU64,
    domain_strategy: RwLock<RoutingDomainStrategy>,
    handle: std::sync::Weak<OutboundRouter>,
}

impl std::fmt::Debug for OutboundRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The factory holds the whole outbound table; Debug shows the
        // routing state only.
        f.debug_struct("OutboundRouter")
            .field("rules", &self.rules)
            .field("routing_revision", &self.routing_revision)
            .field("domain_strategy", &self.domain_strategy)
            .finish_non_exhaustive()
    }
}

/// The outcome of an async routing selection (below): the node
/// and the addresses a domain lookup produced. Empty when no
/// lookup ran, the target was an IP literal, or the lookup
/// failed/returned nothing. The dial feeds `resolved` to the
/// outbound so the lookup is not repeated.
struct NodeSelection {
    node: OutboundNodeId,
    resolved: Vec<SocketAddr>,
}

impl OutboundRouter {
    /// Builds a router (and its factory) from a parsed config.
    pub fn new(
        config: Arc<CoreConfig>,
        env: DialEnv,
        registry: Arc<ConnectionRegistry>,
    ) -> Result<Arc<Self>, CoreError> {
        let graph = Arc::new(OutboundGraph::new(Arc::clone(&config)));
        let factory = Arc::new(OutboundFactory::new(graph, config, env, registry)?);
        Ok(Self::from_factory(factory))
    }

    pub fn from_factory(factory: Arc<OutboundFactory>) -> Arc<Self> {
        let config = factory.config();
        Arc::new_cyclic(|weak| Self {
            factory: Arc::clone(&factory),
            rules: RwLock::new(RuleRouter::new(&config.routing)),
            routing_revision: AtomicU64::new(0),
            domain_strategy: RwLock::new(config.routing.domain_strategy.clone()),
            handle: weak.clone(),
        })
    }

    /// The `Arc` self-reference the hedged autoselect path needs.
    pub fn handle(&self) -> Arc<OutboundRouter> {
        self.handle
            .upgrade()
            .expect("router handle dropped while router is alive")
    }

    pub fn factory(&self) -> &OutboundFactory {
        &self.factory
    }

    pub fn factory_handle(&self) -> Arc<OutboundFactory> {
        Arc::clone(&self.factory)
    }

    pub fn graph(&self) -> &OutboundGraph {
        self.factory.graph()
    }

    pub fn selection(&self) -> &OutboundSelectionOverlay {
        self.factory.selection()
    }

    pub fn selection_handle(&self) -> Arc<OutboundSelectionOverlay> {
        self.factory.selection_handle()
    }

    pub fn connection_registry(&self) -> &Arc<ConnectionRegistry> {
        self.factory.connection_registry()
    }

    pub fn dial_env(&self) -> &DialEnv {
        self.factory.dial_env()
    }

    /// Replaces the routing policy at runtime. Balancer topology (the set
    /// of balancer tags, their selectors and fallbacks) must not change —
    /// the autoselect groups and selector overlays are built from it.
    pub fn replace_routing_policy(&self, routing: RoutingConfig) -> Result<u64, CoreError> {
        let current = self.factory.config().routing.clone();
        for balancer in &routing.balancers {
            match current.balancers.iter().find(|old| old.tag == balancer.tag) {
                Some(old) => {
                    if old.selectors != balancer.selectors
                        || old.fallback_tag != balancer.fallback_tag
                    {
                        return Err(CoreError::RoutingPolicyBalancerTopologyChanged);
                    }
                }
                None => return Err(CoreError::RoutingPolicyBalancerNotFound(balancer.tag.clone())),
            }
        }
        for balancer in &current.balancers {
            if !routing.balancers.iter().any(|new| new.tag == balancer.tag) {
                return Err(CoreError::RoutingPolicyBalancerTopologyChanged);
            }
        }
        for rule in &routing.rules {
            if let RoutingRuleTarget::Outbound(tag) = &rule.target {
                if self.graph().node_for_tag(tag).is_none() {
                    return Err(CoreError::RoutingPolicyOutboundNotFound(tag.clone()));
                }
            }
        }
        let mut rules = self.rules.write().unwrap_or_else(|poison| poison.into_inner());
        *rules = RuleRouter::new(&routing);
        *self
            .domain_strategy
            .write()
            .unwrap_or_else(|poison| poison.into_inner()) = routing.domain_strategy.clone();
        Ok(self.routing_revision.fetch_add(1, Ordering::SeqCst) + 1)
    }

    pub fn routing_policy_snapshot(&self) -> RoutingPolicySnapshot {
        let rules = self.rules.read().unwrap_or_else(|poison| poison.into_inner());
        RoutingPolicySnapshot {
            revision: self.routing_revision.load(Ordering::SeqCst),
            rule_count: rules.rules().len(),
            domain_strategy: *self.domain_strategy.read().unwrap_or_else(|poison| poison.into_inner()),
        }
    }

    /// Picks the TCP outbound for a session without dialing (used by the
    /// inbounds for the blackhole/loopback pre-checks).
    pub fn select_tcp_outbound_for_session(
        &self,
        session: &SessionInfo,
        target: &Target,
    ) -> Result<TcpOutbound, CoreError> {
        let tag = self.route_tag(session, target);
        self.factory
            .tcp_for_tag(&tag)
            .ok_or_else(|| CoreError::RoutingPolicyOutboundNotFound(tag))
    }

    /// The default TCP outbound (the config's `defaultOutbound`, or the
    /// first leaf when none is set).
    pub fn select_tcp_outbound(&self) -> Result<TcpOutbound, CoreError> {
        let Some(node) = self.graph().default_node() else {
            return Err(CoreError::NoSupportedOutbound);
        };
        self.factory
            .tcp_for_node(node)
            .ok_or(CoreError::NoSupportedOutbound)
    }

    /// Selects the configured node for a connection, resolving the
    /// (sniffed) domain when the domain strategy says the rules need
    /// an IP, and re-running the decision with the resolved addresses
    /// (audit-1029 C4). The first match wins across both passes, as
    /// the oracle fixture requires. A lookup failure or an empty
    /// answer falls back to the original IP (when one is known) or to
    /// domain-only rules; more than `MAX_IP_ON_DEMAND_ADDRESSES`
    /// addresses is an error.
    pub async fn select_configured_node_with_resolver(
        &self,
        ctx: &RouteContext<'_>,
        target: &Target,
        resolver: &dyn DnsResolver,
    ) -> Result<OutboundNodeId, CoreError> {
        let (domain, ip) = match &target.addr {
            TargetAddr::Domain(domain) => (Some(domain.as_str()), None),
            TargetAddr::Ip(ip) => (None, Some(*ip)),
        };
        Ok(self
            .select_node_async(ctx, target, domain, ip, resolver, true)
            .await?
            .node)
    }

    /// Selects the node for a session, where `target` carries the
    /// route-only (sniffed) domain and `dial_target` the address
    /// actually dialled. Loopback hops re-route from the loopback's
    /// inbound with the dial target, the sniffed domain preserved,
    /// protocol and attributes cleared (a loopback starts new
    /// content), and no further lookups; more than
    /// [`MAX_LOOPBACK_HOPS`] hops is an error (audit-1029 C4).
    pub async fn select_session_node_with_resolver(
        &self,
        route: &RouteContext<'_>,
        target: &Target,
        dial_target: &Target,
        resolver: &dyn DnsResolver,
    ) -> Result<OutboundNodeId, CoreError> {
        let mut inbound_tag: Option<String> = route.inbound_tag.map(str::to_owned);
        let mut protocol = route.protocol;
        let mut attributes = route.attributes;
        let route_domain = match &target.addr {
            TargetAddr::Domain(domain) => Some(domain.clone()),
            TargetAddr::Ip(_) => None,
        };
        let mut route_target = target.clone();
        let mut route_ip = match &dial_target.addr {
            TargetAddr::Ip(ip) => Some(*ip),
            TargetAddr::Domain(_) => None,
        };
        let mut hops = 0usize;
        loop {
            let ctx = RouteContext {
                inbound_tag: inbound_tag.as_deref(),
                source: route.source,
                local: route.local,
                user: route.user,
                protocol,
                attributes,
            };
            let selection = self
                .select_node_async(
                    &ctx,
                    &route_target,
                    route_domain.as_deref(),
                    route_ip,
                    resolver,
                    hops == 0,
                )
                .await?;
            let Some(tcp) = self.factory().tcp_for_node(selection.node) else {
                return Ok(selection.node);
            };
            let Some(inbound) = tcp.loopback_inbound_tag() else {
                return Ok(selection.node);
            };
            hops += 1;
            if hops > MAX_LOOPBACK_HOPS {
                return Err(CoreError::LoopbackChainTooLong(MAX_LOOPBACK_HOPS));
            }
            inbound_tag = Some(inbound.to_owned());
            protocol = None;
            attributes = None;
            route_target = dial_target.clone();
            route_ip = match &dial_target.addr {
                TargetAddr::Ip(ip) => Some(*ip),
                TargetAddr::Domain(_) => None,
            };
        }
    }

    /// Synchronously selects the TCP outbound for a session: the
    /// first routing pass only, with no DNS lookup. This is the
    /// resolver-free bootstrap path (and the oracle's `skipDNSResolve`
    /// cases): when the domain strategy would need a lookup, the
    /// first pass decides without it. `_skip_dns` is accepted for API
    /// compatibility and has no effect — the synchronous selection
    /// never resolves.
    pub fn select_tcp_outbound_for_session_with_tag(
        &self,
        ctx: &RouteContext<'_>,
        target: &Target,
        _skip_dns: bool,
    ) -> Result<TcpOutboundSelection, CoreError> {
        let (domain, ip) = match &target.addr {
            TargetAddr::Domain(domain) => (Some(domain.as_str()), None),
            TargetAddr::Ip(ip) => (None, Some(*ip)),
        };
        let decision = {
            let rules = self.rules.read().unwrap_or_else(|poison| poison.into_inner());
            rules.decide(ctx, target, domain, ip, self.selection())
        };
        let tag = match decision {
            RouteDecision::Outbound(tag) if !tag.is_empty() => tag,
            _ => self
                .graph()
                .default_node()
                .and_then(|node| self.graph().node(node))
                .and_then(|node| node.tag.clone())
                .unwrap_or_default(),
        };
        if tag.is_empty() {
            return Err(CoreError::NoSupportedOutbound);
        }
        let outbound = self
            .factory()
            .tcp_for_tag(&tag)
            .ok_or_else(|| CoreError::RoutingPolicyOutboundNotFound(tag.clone()))?;
        Ok(TcpOutboundSelection {
            tag: Some(tag),
            outbound,
        })
    }


    /// Async routing selection for one hop: `domain` is the (sniffed)
    /// domain when one is known, `route_ip` the target's own IP when
    /// one is known. `allow_lookup` is false after a loopback hop
    /// (a loopback skips DNS resolution) and on the resolver-free
    /// path. The routing policy (rules, balancers, strategy) is
    /// snapshotted once up front, so a replacement that lands while
    /// a lookup is in flight cannot change this flow's revision.
    async fn select_node_async(
        &self,
        ctx: &RouteContext<'_>,
        target: &Target,
        domain: Option<&str>,
        route_ip: Option<IpAddr>,
        resolver: &dyn DnsResolver,
        allow_lookup: bool,
    ) -> Result<NodeSelection, CoreError> {
        let (snap_rules, snap_balancers, strategy) = {
            let rules = self.rules.read().unwrap_or_else(|poison| poison.into_inner());
            let strategy = *self
                .domain_strategy
                .read()
                .unwrap_or_else(|poison| poison.into_inner());
            (
                rules.rules().to_vec(),
                rules.balancers().to_vec(),
                strategy,
            )
        };
        let health = self.selection();
        // Decides over the snapshot with the live router (its
        // round-robin counters are the point of keeping them live).
        let decide = |domain: Option<&str>, ip: Option<IpAddr>| {
            let rules = self.rules.read().unwrap_or_else(|poison| poison.into_inner());
            rules.decide_with_rules(&snap_rules, &snap_balancers, ctx, target, domain, ip, health)
        };
        let node_for = |decision: RouteDecision| -> Result<OutboundNodeId, CoreError> {
            match decision {
                RouteDecision::Outbound(tag) if !tag.is_empty() => self
                    .graph()
                    .node_for_tag(&tag)
                    .ok_or_else(|| CoreError::RoutingPolicyOutboundNotFound(tag)),
                _ => self
                    .graph()
                    .default_node()
                    .ok_or(CoreError::NoSupportedOutbound),
            }
        };
        // Second pass, rule-major: for each rule in order, for each
        // address, the first full match wins. A rule without IP
        // matchers matches on any address (its domain already
        // matched); an IP rule needs one of the addresses.
        let second_pass = |addresses: &[SocketAddr]| -> Option<RouteDecision> {
            let rules = self.rules.read().unwrap_or_else(|poison| poison.into_inner());
            for rule in &snap_rules {
                if !rule.matches(ctx) {
                    continue;
                }
                if !routing::rule_target_without_ip(rule, target, domain) {
                    continue;
                }
                match &rule.ip_matchers {
                    None => return Some(rules.rule_decision(&snap_balancers, rule, health)),
                    Some(ip_matchers) => {
                        if addresses.iter().any(|addr| ip_matchers.matches(addr.ip())) {
                            return Some(rules.rule_decision(&snap_balancers, rule, health));
                        }
                    }
                }
            }
            None
        };
        let default_decision = RouteDecision::Outbound(String::new());
        let Some(domain) = domain else {
            // No domain to resolve: a single pass with the known IP.
            let decision = decide(None, route_ip);
            return Ok(NodeSelection {
                node: node_for(decision)?,
                resolved: Vec::new(),
            });
        };
        if !allow_lookup {
            // Resolver-free hop: the first pass only — an IP rule has
            // nothing to match against.
            let decision = decide(Some(domain), route_ip);
            return Ok(NodeSelection {
                node: node_for(decision)?,
                resolved: Vec::new(),
            });
        }
        match strategy {
            RoutingDomainStrategy::AsIs => {
                let decision = decide(Some(domain), route_ip);
                Ok(NodeSelection {
                    node: node_for(decision)?,
                    resolved: Vec::new(),
                })
            }
            RoutingDomainStrategy::IpIfNonMatch => {
                let first = decide(Some(domain), route_ip);
                if let RouteDecision::Outbound(tag) = &first {
                    if !tag.is_empty() {
                        return Ok(NodeSelection {
                            node: node_for(first)?,
                            resolved: Vec::new(),
                        });
                    }
                }
                let lookup =
                    lookup_domain_for_routing(domain, target.port, resolver).await?;
                let mut addresses = lookup.clone();
                if addresses.is_empty() {
                    if let Some(ip) = route_ip {
                        addresses.push(SocketAddr::new(ip, target.port));
                    }
                }
                if let Some(decision) = second_pass(&addresses) {
                    return Ok(NodeSelection {
                        node: node_for(decision)?,
                        resolved: lookup,
                    });
                }
                Ok(NodeSelection {
                    node: node_for(default_decision)?,
                    resolved: Vec::new(),
                })
            }
            RoutingDomainStrategy::IpOnDemand => {
                // First pass: scan for a rule that decides on the
                // domain alone; a rule with IP matchers needs the
                // lookup, so the scan stops there (a later domain
                // rule must not decide without it).
                let mut need_lookup = false;
                let mut decided: Option<RouteDecision> = None;
                for rule in &snap_rules {
                    if !routing::rule_pre_lookup(rule, ctx, target) {
                        continue;
                    }
                    if rule.ip_matchers.is_some() {
                        need_lookup = true;
                        break;
                    }
                    if rule.matches(ctx)
                        && routing::rule_target_without_ip(rule, target, Some(domain))
                    {
                        let rules =
                            self.rules.read().unwrap_or_else(|poison| poison.into_inner());
                        decided = Some(rules.rule_decision(&snap_balancers, rule, health));
                        break;
                    }
                }
                if let Some(decision) = decided {
                    return Ok(NodeSelection {
                        node: node_for(decision)?,
                        resolved: Vec::new(),
                    });
                }
                if !need_lookup {
                    return Ok(NodeSelection {
                        node: node_for(default_decision)?,
                        resolved: Vec::new(),
                    });
                }
                let lookup =
                    lookup_domain_for_routing(domain, target.port, resolver).await?;
                let mut addresses = lookup.clone();
                if addresses.is_empty() {
                    if let Some(ip) = route_ip {
                        addresses.push(SocketAddr::new(ip, target.port));
                    }
                }
                if let Some(decision) = second_pass(&addresses) {
                    return Ok(NodeSelection {
                        node: node_for(decision)?,
                        resolved: lookup,
                    });
                }
                Ok(NodeSelection {
                    node: node_for(default_decision)?,
                    resolved: Vec::new(),
                })
            }
        }
    }

    /// Dials one TCP stream for a session: route (async, so the
    /// domain strategy may resolve), then dial, following loopback
    /// chains up to [`MAX_LOOPBACK_CHAIN`]. Returns the stream and
    /// the outbound tag that served it. The resolved addresses from
    /// the selection are fed to the outbound so the lookup is not
    /// repeated.
    pub async fn dial_tcp_for_session(
        &self,
        session: &SessionInfo,
        target: &Target,
    ) -> Result<(BoxedStream, String), CoreError> {
        let mut session = session.clone();
        let mut target = target.clone();
        let mut depth = 0usize;
        loop {
            let selection = self.select_node_for_dial(&session, &target, depth == 0).await?;
            let tag = self
                .graph()
                .node(selection.node)
                .and_then(|node| node.tag.clone())
                .unwrap_or_default();
            let tcp = self
                .factory()
                .tcp_for_node(selection.node)
                .ok_or_else(|| CoreError::RoutingPolicyOutboundNotFound(tag.clone()))?;
            match tcp
                .dial_tcp_with_resolved(self, &target, &selection.resolved)
                .await
            {
                Ok(stream) => return Ok((stream, tag)),
                Err(CoreError::LoopbackOutbound) => {
                    depth += 1;
                    if depth > MAX_LOOPBACK_CHAIN {
                        return Err(CoreError::LoopbackChainTooLong(depth));
                    }
                    let Some(inbound_tag) = tcp.loopback_inbound_tag() else {
                        return Err(CoreError::LoopbackOutbound);
                    };
                    // The loopback outbound hands the flow to another
                    // inbound: re-route as if it arrived there. The
                    // sniffed domain rides along (Xray keeps the
                    // RouteTarget across a loopback); protocol and
                    // attributes are new content and start over.
                    session.inbound_tag = Some(inbound_tag.to_owned());
                    session.protocol = None;
                    session.attributes = None;
                    target = self.loopback_target(&tcp, &target);
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Async selection for one dial hop: the (sniffed) domain and the
    /// target IP drive the domain strategy; the first hop may
    /// resolve, later (loopback) hops use the first pass only.
    async fn select_node_for_dial(
        &self,
        session: &SessionInfo,
        target: &Target,
        allow_lookup: bool,
    ) -> Result<NodeSelection, CoreError> {
        let ctx = RouteContext {
            inbound_tag: session.inbound_tag.as_deref(),
            source: session.source,
            local: session.local,
            user: session.user.as_deref(),
            protocol: session.protocol.as_deref(),
            attributes: session.attributes.as_ref(),
        };
        let (domain, ip) = match &target.addr {
            TargetAddr::Domain(domain) => (
                session.sniffed_domain.as_deref().or(Some(domain.as_str())),
                None,
            ),
            TargetAddr::Ip(ip) => (session.sniffed_domain.as_deref(), Some(*ip)),
        };
        self.select_node_async(
            &ctx,
            target,
            domain,
            ip,
            self.dial_env().resolver.as_ref(),
            allow_lookup,
        )
        .await
    }

    /// Opens one UDP session for a session (route, then delegate to
    /// the outbound's UDP path). The open is bounded by the level-0
    /// handshake policy (audit-1029 M11): a silent upstream must not
    /// hold the flow open forever; a zero timeout means unbounded,
    /// as in the dead `datagram.rs` `within_handshake`.
    pub async fn select_udp_outbound_for_session(
        &self,
        session: &SessionInfo,
        target: &Target,
    ) -> Result<Box<dyn UdpSession>, CoreError> {
        let selection = self.select_node_for_dial(session, target, true).await?;
        let tag = self
            .graph()
            .node(selection.node)
            .and_then(|node| node.tag.clone())
            .unwrap_or_default();
        let udp = self
            .factory()
            .udp_for_node(selection.node)
            .ok_or_else(|| CoreError::RoutingPolicyOutboundNotFound(tag))?;
        let handshake_timeout = crate::policy::effective_policy_for_level(
            &self.factory.config().policy,
            0,
        )
        .handshake_timeout;
        if handshake_timeout.is_zero() {
            return udp.open_udp_session(self, target).await;
        }
        match tokio::time::timeout(
            handshake_timeout,
            udp.open_udp_session(self, target),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "outbound udp open timed out",
            ))),
        }
    }

    /// Picks the DNS outbound for a session, if the routing decision
    /// points at one.
    pub fn select_dns_outbound_for_session(
        &self,
        session: &SessionInfo,
        target: &Target,
    ) -> Option<DnsOutbound> {
        let tag = self.route_tag(session, target);
        self.factory()
            .tcp_for_tag(&tag)
            .and_then(|tcp| tcp.dns_outbound().cloned())
    }

    /// The blackhole response bytes for a tag (empty when the outbound is
    /// not a blackhole or has no response configured).
    pub fn blackhole_response(&self, tag: &str) -> Vec<u8> {
        self.factory()
            .tcp_for_tag(tag)
            .map(|tcp| tcp.blackhole_response_bytes().to_vec())
            .unwrap_or_default()
    }

    /// Probes one outbound with an HTTP(S) URL (observatory). Returns the
    /// round-trip delay. Health is recorded in the selection overlay.
    pub async fn probe_outbound(
        &self,
        tag: &str,
        url: &str,
        timeout: Duration,
    ) -> Result<Duration, CoreError> {
        let parsed = crate::startup_probe::parse_probe_url(url)?;
        let node = self
            .graph()
            .node_for_tag(tag)
            .ok_or_else(|| CoreError::RoutingPolicyOutboundNotFound(tag.to_owned()))?;
        let target = Target::new(
            TargetAddr::Domain(parsed.host.clone()),
            parsed.port,
            Network::Tcp,
        );
        let tcp = self
            .factory()
            .tcp_for_node(node)
            .ok_or_else(|| CoreError::RoutingPolicyOutboundNotFound(tag.to_owned()))?;
        let stream = tokio::time::timeout(timeout, tcp.dial_tcp(self, &target))
            .await
            .map_err(|_| CoreError::OutboundProbeTimeout { url: url.to_owned(), timeout_ms: timeout.as_millis() as u64 })?
            .map_err(|err| CoreError::OutboundProbeFailed(err.to_string()))?;
        let delay = crate::startup_probe::run_probe_over_stream(stream, &parsed, timeout, crate::startup_probe::ProbeStatusPolicy::AnyResponse)
            .await
            .map_err(|err| CoreError::OutboundProbeFailed(err.to_string()))?;
        self.selection()
            .record_health_success(node.index, delay);
        Ok(delay)
    }

    /// Autoselect status JSON (the app's `autoselectStatusJson`).
    pub fn autoselect_status_json(&self) -> String {
        let groups: Vec<String> = self
            .factory
            .autoselect_groups()
            .iter()
            .map(|group| group.status_json())
            .collect();
        format!("[{}]", groups.join(","))
    }

    /// Pins one autoselect group to a member (the app's `autoselectPin`).
    pub fn autoselect_pin(&self, group_tag: &str, member_tag: &str) -> bool {
        match self.factory.autoselect_group(group_tag) {
            Some(group) => group.pin(member_tag),
            None => false,
        }
    }

    /// Fans a network change out to every autoselect group (re-measure
    /// now) and rebinds the live WireGuard/Hysteria sessions.
    pub fn autoselect_network_changed(&self) {
        for group in self.factory.autoselect_groups() {
            group.network_changed();
        }
    }

    /// Evaluates the routing rules for a session/target and returns the
    /// outbound tag that should serve it (empty = default outbound).
    fn route_tag(&self, session: &SessionInfo, target: &Target) -> String {
        let ctx = RouteContext {
            inbound_tag: session.inbound_tag.as_deref(),
            source: session.source,
            local: session.local,
            user: session.user.as_deref(),
            protocol: session.protocol.as_deref(),
            attributes: session.attributes.as_ref(),
        };
        let (domain, ip) = match &target.addr {
            TargetAddr::Domain(domain) => (session.sniffed_domain.clone().or(Some(domain.clone())), None),
            TargetAddr::Ip(ip) => (session.sniffed_domain.clone(), Some(*ip)),
        };
        let rules = self.rules.read().unwrap_or_else(|poison| poison.into_inner());
        let decision = rules.decide(
            &ctx,
            target,
            domain.as_deref(),
            ip,
            self.selection(),
        );
        match decision {
            RouteDecision::Outbound(tag) if !tag.is_empty() => tag,
            _ => self
                .graph()
                .default_node()
                .and_then(|node| self.graph().node(node))
                .and_then(|node| node.tag.clone())
                .unwrap_or_default(),
        }
    }

    /// The target a loopback outbound hands on: the loopback's inbound
    /// sees the flow as if it arrived for the original target.
    fn loopback_target(&self, _tcp: &TcpOutbound, target: &Target) -> Target {
        target.clone()
    }
}

/// Resolves a flow domain through the destination resolver for
/// IP-on-demand / IP-if-non-match selection. A failure or an empty
/// answer is not an error — the caller falls back to the original IP
/// (when one is known) or to domain-only rules. More than
/// `MAX_IP_ON_DEMAND_ADDRESSES` addresses is an error: routing
/// checks every address against the rules, and an unbounded answer
/// is a DoS vector (audit-1029 C4).
async fn lookup_domain_for_routing(
    domain: &str,
    port: u16,
    resolver: &dyn DnsResolver,
) -> Result<Vec<SocketAddr>, CoreError> {
    match resolver.resolve_all(domain, port).await {
        Ok(lookup) => {
            let addresses = lookup.socket_addrs().to_vec();
            if addresses.len() > MAX_IP_ON_DEMAND_ADDRESSES {
                return Err(CoreError::RoutingDnsAddressLimitExceeded {
                    limit: MAX_IP_ON_DEMAND_ADDRESSES,
                });
            }
            Ok(addresses)
        }
        Err(_) => Ok(Vec::new()),
    }
}

// ---------------------------------------------------------------------------
// VLESS helpers and legacy open_* free functions
// ---------------------------------------------------------------------------

/// A VLESS outbound's dial handle (kept for the FFI wave's VLESS helpers).
#[derive(Debug, Clone)]
pub struct VlessTcpOutbound {
    tag: String,
    outbound: Arc<VlessOutbound>,
    server: Target,
    stream: StreamSettings,
    env: DialEnv,
}

impl VlessTcpOutbound {
    pub fn new(tag: String, outbound: Arc<VlessOutbound>, server: Target, stream: StreamSettings, env: DialEnv) -> Self {
        Self { tag, outbound, server, stream, env }
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn server(&self) -> &Target {
        &self.server
    }

    pub fn flow(&self) -> Option<&str> {
        self.outbound.flow()
    }

    pub fn is_vision(&self) -> bool {
        self.outbound.is_vision()
    }

    pub async fn dial(&self, target: &Target) -> Result<BoxedStream, CoreError> {
        let carrier = dial::dial_carrier(&self.env, &self.stream, &self.server).await?;
        self.outbound
            .wrap(Box::pin(carrier) as BoxedStream, target)
            .await
            .map_err(CoreError::Io)
    }
}

/// UDP framing a VLESS outbound uses (kept for the FFI wave).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VlessUdpFraming {
    Vless,
    Xudp,
}

/// Opens a TCP stream through the named outbound (or the default when
/// `outbound_tag` is `None`).
pub async fn open_tcp_stream_with_resolver_and_dialer(
    router: &Arc<OutboundRouter>,
    target: &Target,
    outbound_tag: Option<&str>,
) -> Result<BoxedStream, CoreError> {
    let tcp = match outbound_tag {
        Some(tag) => router
            .factory()
            .tcp_for_tag(tag)
            .ok_or_else(|| CoreError::RoutingPolicyOutboundNotFound(tag.to_owned()))?,
        None => router.select_tcp_outbound()?,
    };
    tcp.dial_tcp(router, target).await
}

/// Opens a TCP stream through a VLESS outbound.
pub async fn open_vless_tcp_stream(
    router: &Arc<OutboundRouter>,
    target: &Target,
    outbound_tag: &str,
) -> Result<BoxedStream, CoreError> {
    open_tcp_stream_with_resolver_and_dialer(router, target, Some(outbound_tag)).await
}

pub async fn open_vless_tcp_stream_with_resolver(
    router: &Arc<OutboundRouter>,
    target: &Target,
    outbound_tag: &str,
) -> Result<BoxedStream, CoreError> {
    open_vless_tcp_stream(router, target, outbound_tag).await
}

pub async fn open_vless_tcp_stream_with_resolver_and_dialer(
    router: &Arc<OutboundRouter>,
    target: &Target,
    outbound_tag: &str,
) -> Result<BoxedStream, CoreError> {
    open_vless_tcp_stream(router, target, outbound_tag).await
}

/// Opens a UDP session through a VLESS outbound.
///
/// Deferred: VLESS UDP needs the Mux/XUDP pool (`xray_proxy::mux` is
/// frame encode/decode only, no session pool yet).
pub async fn open_vless_udp_stream_with_resolver_and_dialer(
    _router: &Arc<OutboundRouter>,
    _target: &Target,
    _outbound_tag: &str,
) -> Result<Box<dyn UdpSession>, CoreError> {
    Err(CoreError::UnsupportedOutboundNetwork)
}

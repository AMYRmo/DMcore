//! Routing-rule evaluation and balancer selection.
//!
//! DMcore 0.11.0 clean-room rewrite. Rules are evaluated in config order;
//! the first rule whose context *and* target conditions both match wins.
//! A rule whose target is a balancer delegates to the balancer strategy.
//! Domain/IP conditions are the compiled matcher sets the config crate
//! built (geosite/geoip, bounded by the matcher budgets at parse time).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use xray_config::{
    RouteContext, RoutingBalancer, RoutingBalancerStrategy, RoutingConfig, RoutingRule,
    RoutingRuleTarget,
};
use xray_routing::{Network, Target, TargetAddr};

/// What a routing decision resolves to. A "block" is not a separate
/// decision: in Xray a rule blocks by targeting the `block` (blackhole)
/// outbound, so it arrives here as an ordinary outbound tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    /// Relay through this outbound tag. An empty tag means "the config's
    /// default outbound" (the caller fills it in).
    Outbound(String),
}

/// Evaluates a routing config against one connection.
///
/// The evaluator is stateless except for balancer round-robin counters,
/// which live here so a replaced routing policy (same topology) keeps its
/// place in the rotation.
#[derive(Debug)]
pub struct Router {
    rules: Vec<RoutingRule>,
    balancers: Vec<RoutingBalancer>,
    round_robin: std::sync::Mutex<HashMap<String, AtomicUsize>>,
}

impl Router {
    pub fn new(config: &RoutingConfig) -> Self {
        Self {
            rules: config.rules.clone(),
            balancers: config.balancers.clone(),
            round_robin: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Replaces rules (and balancer *settings*) at runtime. Balancer
    /// topology — the set of balancer tags and their member selectors — must
    /// be unchanged; the caller ([`crate::outbound::OutboundRouter`])
    /// enforces that before calling here.
    pub fn replace_rules(&mut self, config: &RoutingConfig) {
        self.rules = config.rules.clone();
        self.balancers = config.balancers.clone();
    }

    pub fn balancers(&self) -> &[RoutingBalancer] {
        &self.balancers
    }

    pub fn rules(&self) -> &[RoutingRule] {
        &self.rules
    }

    /// Decides where a connection goes. `domain`/`ip` describe the target
    /// after sniffing and DNS: at most one is set (a domain target that was
    /// resolved to an IP keeps the domain for matching; the IP is used only
    /// when no domain is known).
    pub fn decide(
        &self,
        ctx: &RouteContext<'_>,
        target: &Target,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        health: &dyn BalancerHealth,
    ) -> RouteDecision {
        self.decide_with_rules(&self.rules, &self.balancers, ctx, target, domain, ip, health)
    }

    /// Decides over an explicit rule/balancer snapshot instead of the
    /// live config. A flow snapshots the policy once (see
    /// [`crate::outbound::OutboundRouter`]'s async selection), so a
    /// routing-policy replacement that lands mid-DNS-lookup cannot
    /// change the revision the in-flight flow is decided under.
    pub fn decide_with_rules(
        &self,
        rules: &[RoutingRule],
        balancers: &[RoutingBalancer],
        ctx: &RouteContext<'_>,
        target: &Target,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        health: &dyn BalancerHealth,
    ) -> RouteDecision {
        for rule in rules {
            if !rule.matches(ctx) {
                continue;
            }
            if !rule.matches_target(target.network, target.port, domain, ip) {
                continue;
            }
            return self.rule_decision(balancers, rule, health);
        }
        // No rule matched: Xray's final rule is the default outbound.
        RouteDecision::Outbound(String::new())
    }

    /// The decision one matched rule makes: its outbound tag, or its
    /// balancer's pick (empty when the balancer has no usable member
    /// and no fallback, which falls through to the default outbound).
    pub fn rule_decision(
        &self,
        balancers: &[RoutingBalancer],
        rule: &RoutingRule,
        health: &dyn BalancerHealth,
    ) -> RouteDecision {
        match &rule.target {
            RoutingRuleTarget::Outbound(tag) => RouteDecision::Outbound(tag.clone()),
            RoutingRuleTarget::Balancer(tag) => RouteDecision::Outbound(
                self.pick_balancer_with(balancers, tag, health)
                    .unwrap_or_default(),
            ),
        }
    }

    /// Picks one member of a balancer by its strategy. Returns `None` when
    /// the balancer has no usable member (all dead, or unknown tag).
    pub fn pick_balancer(
        &self,
        tag: &str,
        health: &dyn BalancerHealth,
    ) -> Option<String> {
        self.pick_balancer_with(&self.balancers, tag, health)
    }

    /// Picks one member of a balancer from an explicit balancer
    /// snapshot. Same as [`Router::pick_balancer`] but over the given
    /// slice, so a flow decided under a snapshotted policy picks from
    /// the balancer topology it was snapshotted with.
    pub fn pick_balancer_with(
        &self,
        balancers: &[RoutingBalancer],
        tag: &str,
        health: &dyn BalancerHealth,
    ) -> Option<String> {
        let balancer = balancers.iter().find(|b| b.tag == tag)?;
        let candidates: Vec<&str> = balancer
            .selectors
            .iter()
            .map(String::as_str)
            .collect();
        let fallback = balancer.fallback_tag.clone();
        let picked = match &balancer.strategy {
            RoutingBalancerStrategy::Random => {
                pick_random(&candidates, health).or_else(|| fallback.clone())
            }
            RoutingBalancerStrategy::RoundRobin => {
                pick_round_robin(self, tag, &candidates, health)
                    .or_else(|| fallback.clone())
            }
            RoutingBalancerStrategy::LeastPing => {
                pick_least_ping(&candidates, health).or_else(|| fallback.clone())
            }
            RoutingBalancerStrategy::LeastLoad(settings) => {
                pick_least_load(&candidates, health, settings)
                    .or_else(|| fallback.clone())
            }
        };
        picked
    }
}

/// Whether a rule's conditions that Xray checks BEFORE resolving the
/// destination IP hold: inbound tag, network, port, protocol, user,
/// attributes and local OS — but NOT the domain/IP matchers and NOT
/// source/local (Xray checks those after the destination IP, so they
/// cannot gate the first pass). Used by the IP-on-demand first pass
/// to decide whether a rule can match at all, and whether it needs
/// the lookup (it has IP matchers) or decides on the domain alone.
pub fn rule_pre_lookup(rule: &RoutingRule, ctx: &RouteContext<'_>, target: &Target) -> bool {
    if !rule.inbound_tags.is_empty() {
        match ctx.inbound_tag {
            Some(tag) if rule.inbound_tags.iter().any(|t| t == tag) => {}
            _ => return false,
        }
    }
    if !rule.local_os.is_empty()
        && !rule
            .local_os
            .iter()
            .any(|os| os == xray_config::LOCAL_OS)
    {
        return false;
    }
    if let Some(protocols) = &rule.protocols {
        match ctx.protocol {
            Some(protocol) if protocols.iter().any(|p| p.eq_ignore_ascii_case(protocol)) => {}
            _ => return false,
        }
    }
    if let Some(users) = &rule.origin.users {
        match ctx.user {
            Some(user) if users.matches(user) => {}
            _ => return false,
        }
    }
    if let Some(attributes) = &rule.attributes {
        if !attributes.matches(ctx.attributes) {
            return false;
        }
    }
    if let Some(networks) = &rule.networks {
        if !networks.contains(&target.network) {
            return false;
        }
    }
    if let Some(port_ranges) = &rule.port_ranges {
        if !port_ranges.iter().any(|range| range.contains(target.port)) {
            return false;
        }
    }
    true
}

/// Whether a rule matches a flow target ignoring its IP matchers:
/// network, port and (when present) domain. Used by the second pass
/// of IP-on-demand selection, where the IP part is checked per
/// resolved address instead of against a single known IP.
pub fn rule_target_without_ip(
    rule: &RoutingRule,
    target: &Target,
    domain: Option<&str>,
) -> bool {
    if let Some(networks) = &rule.networks {
        if !networks.contains(&target.network) {
            return false;
        }
    }
    if let Some(port_ranges) = &rule.port_ranges {
        if !port_ranges.iter().any(|range| range.contains(target.port)) {
            return false;
        }
    }
    if let Some(domain_matchers) = &rule.domain_matchers {
        match domain {
            Some(domain) if domain_matchers.matches(domain) => {}
            _ => return false,
        }
    }
    true
}

/// What a balancer strategy needs to know about its members' health.
/// Implemented by the outbound layer over the health snapshot state.
pub trait BalancerHealth: Send + Sync {
    /// Median probe delay in ms, if the member has ever been measured.
    fn delay_ms(&self, tag: &str) -> Option<u64>;
    /// Whether the member is currently considered alive for new flows.
    fn is_alive(&self, tag: &str) -> bool;
    /// Number of live connections through the member, if tracked.
    fn live_connections(&self, tag: &str) -> usize;
}

/// A health view that knows nothing: every member is alive, unmeasured.
#[derive(Debug, Default)]
pub struct BlindHealth;

impl BalancerHealth for BlindHealth {
    fn delay_ms(&self, _tag: &str) -> Option<u64> {
        None
    }

    fn is_alive(&self, _tag: &str) -> bool {
        true
    }

    fn live_connections(&self, _tag: &str) -> usize {
        0
    }
}

fn alive_candidates<'a>(candidates: &[&'a str], health: &dyn BalancerHealth) -> Vec<&'a str> {
    let alive: Vec<&str> = candidates
        .iter()
        .copied()
        .filter(|tag| health.is_alive(tag))
        .collect();
    if alive.is_empty() {
        candidates.to_vec()
    } else {
        alive
    }
}

fn pick_random(candidates: &[&str], health: &dyn BalancerHealth) -> Option<String> {
    let alive = alive_candidates(candidates, health);
    if alive.is_empty() {
        return None;
    }
    // One cheap pseudo-random pick: time-based, no extra dependency.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as usize)
        .unwrap_or(0);
    let index = ((now as u64).wrapping_mul(0x9E3779B97F4A7C15) % alive.len() as u64) as usize;
    Some(alive[index].to_owned())
}

fn pick_round_robin(
    router: &Router,
    balancer_tag: &str,
    candidates: &[&str],
    health: &dyn BalancerHealth,
) -> Option<String> {
    let alive = alive_candidates(candidates, health);
    if alive.is_empty() {
        return None;
    }
    let counter = {
        let mut counters = router
            .round_robin
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        counters
            .entry(balancer_tag.to_owned())
            .or_insert_with(|| AtomicUsize::new(0))
            .fetch_add(1, Ordering::Relaxed)
    };
    Some(alive[counter % alive.len()].to_owned())
}

fn pick_least_ping(candidates: &[&str], health: &dyn BalancerHealth) -> Option<String> {
    let alive = alive_candidates(candidates, health);
    if alive.is_empty() {
        return None;
    }
    alive
        .iter()
        .min_by_key(|tag| health.delay_ms(tag).unwrap_or(u64::MAX))
        .map(|tag| (*tag).to_owned())
}

fn pick_least_load(
    candidates: &[&str],
    health: &dyn BalancerHealth,
    settings: &xray_config::RoutingLeastLoadSettings,
) -> Option<String> {
    let alive = alive_candidates(candidates, health);
    if alive.is_empty() {
        return None;
    }
    // Cost = live connections + delay penalty, with the configured
    // per-tag cost table applied on top. Unmeasured members count as
    // `expected` connections so a fresh member is not starved forever.
    let expected = settings.expected as u64;
    alive
        .iter()
        .map(|tag| {
            let mut cost = health.live_connections(tag) as u64;
            if health.delay_ms(tag).is_none() {
                cost = cost.saturating_add(expected);
            }
            if let Some(max_rtt) = settings.max_rtt {
                if let Some(delay) = health.delay_ms(tag) {
                    if delay > max_rtt.as_millis() as u64 {
                        cost = cost.saturating_add(1_000_000);
                    }
                }
            }
            for extra in &settings.costs {
                if tag.contains(&extra.tag_substring) {
                    cost = cost.saturating_add(extra.value_millionths / 1_000_000);
                }
            }
            (*tag, cost)
        })
        .min_by_key(|(_, cost)| *cost)
        .map(|(tag, _)| tag.to_owned())
}

/// Resolves a domain target to an IP for routing when the routing
/// `domainStrategy` says so. `IpIfNonMatch` means: resolve only when no
/// domain rule matched; `IpOnDemand` means: resolve when a rule needs an
/// IP to decide. The caller performs the lookup and re-runs the decision
/// with the IP filled in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainStrategyNeed {
    /// The domain alone decided the route; no lookup needed.
    Decided,
    /// An IP is needed to finish the decision.
    NeedIp,
}

pub fn domain_strategy_need(
    strategy: xray_config::RoutingDomainStrategy,
    domain_matched: bool,
    ip_rule_present: bool,
) -> DomainStrategyNeed {
    match strategy {
        xray_config::RoutingDomainStrategy::AsIs => DomainStrategyNeed::Decided,
        xray_config::RoutingDomainStrategy::IpIfNonMatch => {
            if domain_matched {
                DomainStrategyNeed::Decided
            } else {
                DomainStrategyNeed::NeedIp
            }
        }
        xray_config::RoutingDomainStrategy::IpOnDemand => {
            if ip_rule_present {
                DomainStrategyNeed::NeedIp
            } else {
                DomainStrategyNeed::Decided
            }
        }
    }
}

/// The address a target resolves to for routing: a domain keeps its name
/// for domain rules; an IP literal matches IP rules directly.
pub fn target_routing_parts(target: &Target) -> (Option<&str>, Option<IpAddr>) {
    match &target.addr {
        TargetAddr::Domain(domain) => (Some(domain.as_str()), None),
        TargetAddr::Ip(ip) => (None, Some(*ip)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xray_config::{RoutingDomainStrategy, RoutingRuleTarget};

    fn rule(target: RoutingRuleTarget) -> RoutingRule {
        RoutingRule {
            target,
            ..RoutingRule::default()
        }
    }

    #[test]
    fn first_matching_rule_wins() {
        let config = RoutingConfig {
            rules: vec![
                rule(RoutingRuleTarget::Outbound("block-out".to_owned())),
                rule(RoutingRuleTarget::Outbound("proxy".to_owned())),
            ],
            balancers: vec![],
            domain_strategy: RoutingDomainStrategy::AsIs,
        };
        let router = Router::new(&config);
        let ctx = RouteContext::default();
        let target = Target::new(TargetAddr::Domain("example.com".to_owned()), 443, Network::Tcp);
        // The default-constructed rules have no conditions, so the first
        // rule matches everything.
        assert_eq!(
            router.decide(&ctx, &target, Some("example.com"), None, &BlindHealth),
            RouteDecision::Outbound("block-out".to_owned())
        );
    }

    #[test]
    fn balancer_round_robin_rotates() {
        let config = RoutingConfig {
            rules: vec![],
            balancers: vec![RoutingBalancer {
                tag: "bal".to_owned(),
                selectors: vec!["a".to_owned(), "b".to_owned()],
                strategy: RoutingBalancerStrategy::RoundRobin,
                fallback_tag: None,
            }],
            domain_strategy: RoutingDomainStrategy::AsIs,
        };
        let router = Router::new(&config);
        let first = router.pick_balancer("bal", &BlindHealth).unwrap();
        let second = router.pick_balancer("bal", &BlindHealth).unwrap();
        assert_ne!(first, second);
        assert!(router.pick_balancer("missing", &BlindHealth).is_none());
    }
}

/// The oracle test suite for async domain-strategy selection
/// (audit-1029 C4/m25): the 23 cases of
/// `tests/fixtures/routing/domain_strategy.json`, exercised against
/// the live selection API. Kept in a separate file so the oracle
/// stays readable next to its fixture.
#[cfg(test)]
#[path = "tests.rs"]
mod oracle_tests;

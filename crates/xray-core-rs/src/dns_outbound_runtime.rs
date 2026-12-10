//! DNS outbound runtime: answers DNS queries that arrive at an inbound
//! (SOCKS UDP associate, TUN) by applying, in order:
//!
//! 1. the `dns` outbound's rules (`Hijack`/`Return`/`Direct`/`Drop`);
//! 2. the `hosts` table (`dns.hosts` — IP, domain redirect, `#N` RCODE);
//! 3. the fake-IP pool (A queries only; AAAA gets an empty NOERROR);
//! 4. the core resolver (configured DNS servers, then system).
//!
//! A query that must go to the network (`Direct`, or no rule at all) is
//! resolved through the core resolver and answered from the lookup.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use xray_config::{DnsHostTarget, DomainMatcherSet};
use xray_routing::TargetAddr;
use xray_transport::{DnsLookup, DnsResolver};

use crate::dns_outbound::{
    build_dns_empty_response, build_dns_error_response, build_dns_response, parse_dns_query,
    DnsAnswer, DnsQuery, DnsWireError,
};
use crate::fake_dns::FakeDns;
use crate::outbound::{DnsOutbound, DnsRuleAction};
use crate::CoreError;

/// Maximum `dns.hosts` domain redirects followed for one query
/// before answering empty (audit-1029 m22 loop guard).
const MAX_HOSTS_REDIRECT_HOPS: usize = 5;

/// What the runtime did with a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsDecision {
    /// Answered locally (hosts, fake IP, rule, or resolver).
    Answered,
    /// Dropped silently (rule `Drop`).
    Dropped,
}

/// The runtime that answers DNS queries for one `dns` outbound (or for
/// the core's default DNS handling when no `dns` outbound is routed).
pub struct DnsOutboundRuntime {
    resolver: Arc<dyn DnsResolver>,
    fake_dns: Arc<FakeDns>,
    hosts: Arc<crate::dns::DnsRules>,
    dns_outbound: Option<DnsOutbound>,
    answer_ttl: u32,
}

impl DnsOutboundRuntime {
    pub fn new(
        resolver: Arc<dyn DnsResolver>,
        fake_dns: Arc<FakeDns>,
        hosts: Arc<crate::dns::DnsRules>,
        dns_outbound: Option<DnsOutbound>,
    ) -> Self {
        Self {
            resolver,
            fake_dns,
            hosts,
            dns_outbound,
            answer_ttl: 300,
        }
    }

    pub fn with_ttl(mut self, ttl: u32) -> Self {
        self.answer_ttl = ttl;
        self
    }

    /// Answers one raw DNS query message, returning the response bytes.
    /// `Ok(None)` means the query was dropped (rule `Drop`).
    pub async fn answer(
        &self,
        message: &[u8],
    ) -> Result<Option<Vec<u8>>, CoreError> {
        let query = match parse_dns_query(message) {
            Ok(query) => query,
            Err(_) => return Ok(None),
        };
        match self.answer_query(&query).await? {
            Some(response) => Ok(Some(response)),
            None => Ok(None),
        }
    }

    async fn answer_query(&self, query: &DnsQuery) -> Result<Option<Vec<u8>>, CoreError> {
        // 1. The dns outbound's rules.
        if let Some(outbound) = &self.dns_outbound {
            if let Some(action) = outbound.rule_action(query.qtype, &query.qname) {
                match action {
                    DnsRuleAction::Drop => return Ok(None),
                    DnsRuleAction::Return => {
                        return Ok(Some(build_dns_empty_response(query)));
                    }
                    DnsRuleAction::Hijack => {
                        return Ok(Some(self.hijack_answer(query).await?));
                    }
                    DnsRuleAction::Direct => {
                        return Ok(Some(self.resolve_answer(query).await?));
                    }
                }
            }
        }
        // 2. The hosts table.
        if let Some(target) = self.hosts.lookup(&query.qname) {
            return Ok(Some(self.hosts_answer(query, &target).await));
        }
        // 3. Fake IP (A only; AAAA gets an empty NOERROR so the client
        // does not fall back to a real AAAA that would leak the domain).
        if query.qtype == DnsQuery::TYPE_A {
            if let Some(ip) = self.fake_dns.answer(&query.qname) {
                return Ok(Some(build_dns_response(
                    query,
                    &[DnsAnswer::a(ip, self.answer_ttl)],
                    0,
                    true,
                )));
            }
        } else if query.qtype == DnsQuery::TYPE_AAAA && self.fake_dns.enabled() {
            return Ok(Some(build_dns_empty_response(query)));
        }
        // 4. The resolver.
        Ok(Some(self.resolve_answer(query).await?))
    }

    /// The `Hijack` action: answer from the resolver as if the query had
    /// gone through the dns outbound (same as Direct today; kept separate
    /// so a future hijack policy can diverge).
    async fn hijack_answer(&self, query: &DnsQuery) -> Result<Vec<u8>, CoreError> {
        self.resolve_answer(query).await
    }

    async fn resolve_answer(&self, query: &DnsQuery) -> Result<Vec<u8>, CoreError> {
        let lookup = self
            .resolver
            .resolve_all(&query.qname, 53)
            .await
            .map_err(CoreError::Transport)?;
        Ok(self.lookup_answer(query, &lookup))
    }

    fn lookup_answer(&self, query: &DnsQuery, lookup: &DnsLookup) -> Vec<u8> {
        let answers: Vec<DnsAnswer> = lookup
            .socket_addrs()
            .iter()
            .filter_map(|addr| {
                let ip = addr.ip();
                match (query.qtype, ip) {
                    (DnsQuery::TYPE_A, IpAddr::V4(ip)) => {
                        Some(DnsAnswer::a(ip, self.answer_ttl))
                    }
                    (DnsQuery::TYPE_AAAA, IpAddr::V6(ip)) => {
                        Some(DnsAnswer::aaaa(ip, self.answer_ttl))
                    }
                    _ => None,
                }
            })
            .collect();
        if answers.is_empty() {
            return build_dns_empty_response(query);
        }
        build_dns_response(query, &answers, 0, true)
    }

    async fn hosts_answer(&self, query: &DnsQuery, target: &DnsHostTarget) -> Vec<u8> {
        match target {
            DnsHostTarget::Domain(redirect) => {
                // A hosts entry pointing at another domain is
                // resolved through the normal resolver (audit-1029
                // m22): follow the redirect chain through the hosts
                // table first (a redirect may point at another
                // redirect), then resolve the final name. A loop, a
                // chain longer than the guard, or a resolver failure
                // answers empty rather than wrong.
                let mut name = redirect.clone();
                let mut visited = vec![query.qname.clone()];
                for _ in 0..MAX_HOSTS_REDIRECT_HOPS {
                    if visited.iter().any(|seen| seen == &name) {
                        return build_dns_empty_response(query);
                    }
                    visited.push(name.clone());
                    match self.hosts.lookup(&name) {
                        Some(DnsHostTarget::Domain(next)) => name = next,
                        Some(other) => return self.hosts_answer_direct(query, &other),
                        None => {
                            return match self.resolver.resolve_all(&name, 53).await {
                                Ok(lookup) => self.lookup_answer(query, &lookup),
                                Err(_) => build_dns_empty_response(query),
                            };
                        }
                    }
                }
                build_dns_empty_response(query)
            }
            other => self.hosts_answer_direct(query, other),
        }
    }

    fn hosts_answer_direct(&self, query: &DnsQuery, target: &DnsHostTarget) -> Vec<u8> {
        match target {
            DnsHostTarget::Ip(ip) => match (query.qtype, ip) {
                (DnsQuery::TYPE_A, IpAddr::V4(ip)) => build_dns_response(
                    query,
                    &[DnsAnswer::a(*ip, self.answer_ttl)],
                    0,
                    true,
                ),
                (DnsQuery::TYPE_AAAA, IpAddr::V6(ip)) => build_dns_response(
                    query,
                    &[DnsAnswer::aaaa(*ip, self.answer_ttl)],
                    0,
                    true,
                ),
                _ => build_dns_empty_response(query),
            },
            DnsHostTarget::Ips(ips) => {
                let answers: Vec<DnsAnswer> = ips
                    .iter()
                    .filter_map(|ip| match (query.qtype, ip) {
                        (DnsQuery::TYPE_A, IpAddr::V4(ip)) => {
                            Some(DnsAnswer::a(*ip, self.answer_ttl))
                        }
                        (DnsQuery::TYPE_AAAA, IpAddr::V6(ip)) => {
                            Some(DnsAnswer::aaaa(*ip, self.answer_ttl))
                        }
                        _ => None,
                    })
                    .collect();
                if answers.is_empty() {
                    build_dns_empty_response(query)
                } else {
                    build_dns_response(query, &answers, 0, true)
                }
            }
            DnsHostTarget::Domain(_) => {
                // Unreachable through `hosts_answer` (the Domain case
                // is resolved there); defensive empty answer rather
                // than a wrong one.
                build_dns_empty_response(query)
            }
            DnsHostTarget::Rcode(rcode) => build_dns_error_response(query, *rcode),
        }
    }
}

/// Resolves a domain to socket addresses with a timeout, for the TUN
/// driver's DNS anchor (the anchor answers the client's DNS queries by
/// calling [`DnsOutboundRuntime::answer`] instead).
pub async fn resolve_with_timeout(
    resolver: &Arc<dyn DnsResolver>,
    domain: &str,
    port: u16,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, CoreError> {
    let lookup = tokio::time::timeout(timeout, resolver.resolve_all(domain, port))
        .await
        .map_err(|_| {
            CoreError::Transport(xray_transport::TransportError::Dns {
                domain: domain.to_owned(),
                port,
                source: std::io::Error::new(std::io::ErrorKind::TimedOut, "dns timeout"),
            })
        })?
        .map_err(CoreError::Transport)?;
    Ok(lookup.socket_addrs().to_vec())
}

/// The target a TUN flow's fake IP resolves to, for routing.
pub fn fake_ip_target(fake_dns: &FakeDns, ip: IpAddr) -> Option<TargetAddr> {
    match ip {
        IpAddr::V4(ipv4) => fake_dns
            .resolve(ipv4)
            .map(TargetAddr::Domain),
        IpAddr::V6(_) => None,
    }
}

#[allow(dead_code)]
fn _unused(_: DomainMatcherSet, _: DnsWireError) {}

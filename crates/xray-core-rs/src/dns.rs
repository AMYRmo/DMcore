//! DNS for the core: resolvers for outbound server names.
//!
//! The wire work lives in `xray-transport` (`SystemDnsResolver`,
//! `ConfiguredDnsResolver`, `CachingDnsResolver`); this module composes
//! them from the parsed config and adds the two core-specific pieces:
//!
//! * [`DnsRules`] — the `hosts` table plus the fake-IP pool's reverse
//!   lookup, consulted before any network query;
//! * [`FailClosedResolver`] — the resolver the core hands out when DNS
//!   is not configured at all: it fails every lookup instead of silently
//!   falling back to the system resolver, so a misconfiguration is loud.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use xray_config::{DnsConfig, DnsHostTarget, DnsServerConfig, DomainHostIndex};
use xray_routing::TargetAddr;
use xray_transport::{
    CachingDnsResolver, ConfiguredDnsResolver, DnsLookup, DnsQueryStrategy, DnsResolver,
    NameServer, SocketProtector, SystemDnsResolver, TransportError,
};

/// The config and transport crates each define a `DnsQueryStrategy`
/// with the same three variants; the transport one is canonical for the
/// resolver trait, so convert at this boundary.
fn transport_query_strategy(
    strategy: xray_config::DnsQueryStrategy,
) -> xray_transport::DnsQueryStrategy {
    match strategy {
        xray_config::DnsQueryStrategy::UseIp => xray_transport::DnsQueryStrategy::UseIp,
        xray_config::DnsQueryStrategy::UseIpv4 => xray_transport::DnsQueryStrategy::UseIpv4,
        xray_config::DnsQueryStrategy::UseIpv6 => xray_transport::DnsQueryStrategy::UseIpv6,
    }
}

/// The resolver the core uses for outbound server names: hosts table,
/// then the configured DNS servers, then the system resolver.
pub struct CoreDnsResolver {
    inner: Arc<dyn DnsResolver>,
}

impl CoreDnsResolver {
    /// Builds the resolver from the config's `dns` section. With no
    /// `dns` section, the system resolver is used directly.
    pub fn from_config(dns: Option<&DnsConfig>) -> Self {
        Self::from_config_with(dns, Arc::new(SystemDnsResolver), None)
    }

    /// Builds the resolver from the config's `dns` section with an
    /// explicit fallback resolver and an optional socket protector.
    ///
    /// `fallback` is what answers when the configured servers have
    /// nothing (the platform resolver in System mode; a fail-closed
    /// resolver in StaticOnly mode — the caller picks, explicitly).
    /// `protector`, when present, is threaded into the configured
    /// servers' direct query transport so destination DNS bypasses the
    /// tunnel exactly like transport sockets do.
    pub fn from_config_with(
        dns: Option<&DnsConfig>,
        fallback: Arc<dyn DnsResolver>,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Self {
        let Some(dns) = dns else {
            return Self {
                inner: Arc::new(CachingDnsResolver::new(fallback)),
            };
        };
        let servers = dns
            .servers
            .iter()
            .filter_map(name_server_of)
            .collect::<Vec<_>>();
        let mut configured = ConfiguredDnsResolver::new(dns.hosts.clone(), servers, fallback)
            .with_query_strategy(transport_query_strategy(dns.query_strategy))
            .with_name_server_fallback_policy(dns.disable_fallback, dns.disable_fallback_if_match)
            .with_parallel_query(dns.enable_parallel_query);
        if let Some(protector) = protector {
            configured = configured.with_socket_protector(protector);
        }
        let configured = if dns.disable_cache {
            Arc::new(configured) as Arc<dyn DnsResolver>
        } else {
            Arc::new(CachingDnsResolver::new(Arc::new(configured)))
        };
        Self { inner: configured }
    }

    /// The same resolver as an `Arc<dyn DnsResolver>` for the dial env.
    pub fn as_resolver(&self) -> Arc<dyn DnsResolver> {
        Arc::clone(&self.inner)
    }
}

#[async_trait]
impl DnsResolver for CoreDnsResolver {
    async fn resolve(&self, domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
        self.inner.resolve(domain, port).await
    }

    async fn resolve_all(&self, domain: &str, port: u16) -> Result<DnsLookup, TransportError> {
        self.inner.resolve_all(domain, port).await
    }

    async fn resolve_all_with_strategy(
        &self,
        domain: &str,
        port: u16,
        strategy: DnsQueryStrategy,
    ) -> Result<DnsLookup, TransportError> {
        self.inner
            .resolve_all_with_strategy(domain, port, strategy)
            .await
    }
}

/// Converts one configured DNS server into the transport's `NameServer`.
/// Servers the transport cannot represent (e.g. an unparseable address)
/// are skipped; the system resolver remains the fallback.
fn name_server_of(server: &DnsServerConfig) -> Option<NameServer> {
    use xray_config::DnsServerEndpoint;
    match server {
        DnsServerConfig::Ip(addr) => Some(NameServer::Socket(*addr)),
        DnsServerConfig::Domain { domain, port } => Some(NameServer::Domain {
            domain: domain.clone(),
            port: *port,
        }),
        DnsServerConfig::Policy(policy) => match &policy.endpoint {
            DnsServerEndpoint::Ip(addr) => Some(NameServer::Socket(*addr)),
            DnsServerEndpoint::Domain { domain, port } => Some(NameServer::Domain {
                domain: domain.clone(),
                port: *port,
            }),
        },
    }
}

/// The `hosts` table plus the fake-IP reverse map, consulted before any
/// network query. A domain in `hosts` resolves without touching a server.
#[derive(Debug, Clone)]
pub struct DnsRules {
    hosts: DomainHostIndex<DnsHostTarget>,
}

impl DnsRules {
    pub fn new(hosts: DomainHostIndex<DnsHostTarget>) -> Self {
        Self { hosts }
    }

    /// Looks a domain up in the hosts table. Returns the mapped target
    /// (`Some`) or `None` when the domain is not listed.
    pub fn lookup(&self, domain: &str) -> Option<DnsHostTarget> {
        self.hosts.lookup(domain).cloned()
    }

    /// Whether the domain is listed in the hosts table at all.
    pub fn contains(&self, domain: &str) -> bool {
        self.lookup(domain).is_some()
    }
}

/// A resolver that fails every lookup. Used when the core has no DNS
/// configuration and the caller asked for a fail-closed resolver, so a
/// missing DNS setup surfaces as an error instead of a silent system
/// lookup.
#[derive(Debug, Default)]
pub struct FailClosedResolver;

#[async_trait]
impl DnsResolver for FailClosedResolver {
    async fn resolve(&self, domain: &str, _port: u16) -> Result<SocketAddr, TransportError> {
        Err(TransportError::NeedsDns(domain.to_owned()))
    }

    async fn resolve_all(&self, _domain: &str, _port: u16) -> Result<DnsLookup, TransportError> {
        Err(TransportError::NeedsDns(_domain.to_owned()))
    }
}

/// Resolves a flow target's address to socket addresses, preferring the
/// resolver's full lookup (happy-eyeballs gets the whole list).
pub async fn resolve_target_addresses(
    resolver: &Arc<dyn DnsResolver>,
    addr: &TargetAddr,
    port: u16,
) -> Result<Vec<SocketAddr>, TransportError> {
    match addr {
        TargetAddr::Ip(ip) => Ok(vec![SocketAddr::new(*ip, port)]),
        TargetAddr::Domain(domain) => {
            let lookup = resolver.resolve_all(domain, port).await?;
            Ok(lookup.socket_addrs().to_vec())
        }
    }
}

/// The bootstrap resolver used before the core's own DNS is up: the
/// system resolver with a short timeout, for resolving DNS server names
/// and the first outbound servers.
pub fn bootstrap_resolver() -> Arc<dyn DnsResolver> {
    Arc::new(SystemDnsResolver)
}

/// A resolver with a fixed per-lookup timeout, for the startup probe's
/// DNS step.
pub struct TimeoutResolver {
    inner: Arc<dyn DnsResolver>,
    timeout: Duration,
}

impl TimeoutResolver {
    pub fn new(inner: Arc<dyn DnsResolver>, timeout: Duration) -> Self {
        Self { inner, timeout }
    }
}

#[async_trait]
impl DnsResolver for TimeoutResolver {
    async fn resolve(&self, domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
        tokio::time::timeout(self.timeout, self.inner.resolve(domain, port))
            .await
            .map_err(|_| TransportError::Dns {
                domain: domain.to_owned(),
                port,
                source: std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "dns lookup timed out",
                ),
            })?
    }

    async fn resolve_all(&self, domain: &str, port: u16) -> Result<DnsLookup, TransportError> {
        tokio::time::timeout(self.timeout, self.inner.resolve_all(domain, port))
            .await
            .map_err(|_| TransportError::Dns {
                domain: domain.to_owned(),
                port,
                source: std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "dns lookup timed out",
                ),
            })?
    }
}

/// The address families a lookup may return (kept for the FFI wave's
/// DNS strategy plumbing).
pub fn strategy_for_ip(ip: IpAddr) -> DnsQueryStrategy {
    match ip {
        IpAddr::V4(_) => DnsQueryStrategy::UseIpv4,
        IpAddr::V6(_) => DnsQueryStrategy::UseIpv6,
    }
}

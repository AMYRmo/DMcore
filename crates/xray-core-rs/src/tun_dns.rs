//! TUN DNS anchor: the DNS server the TUN stack exposes to the host.
//!
//! The stack answers DNS queries sent to the anchor address
//! ([`TUN_DNS_ANCHOR`], 198.18.0.1) by handing them to the
//! [`DnsOutboundRuntime`]; the runtime applies the hosts table, the
//! fake-IP pool and the configured resolvers, exactly like any other
//! DNS query. The anchor exists so the host's DNS traffic goes through
//! the tunnel instead of leaking to the system resolver.
//!
//! DNS bootstrap ([`DnsBootstrapMode`]): before the core DNS is up,
//! destinations are resolved through `dns.hosts` and the configured
//! `dns.servers` (`System` falls back to the OS resolver;
//! `StaticOnly` fails closed). The bootstrap resolver never recurses
//! through the tunnel-local DNS anchor itself.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use xray_tun::DnsBootstrapMode;

use crate::dns::{bootstrap_resolver, CoreDnsResolver, FailClosedResolver};
use crate::dns_outbound_runtime::DnsOutboundRuntime;
use crate::fake_dns::FakeDns;
use crate::outbound::DnsOutbound;
use crate::CoreError;

/// The DNS anchor address (re-exported from `xray-tun`).
pub const TUN_DNS_ANCHOR: Ipv4Addr = xray_tun::TUN_DNS_ANCHOR;

/// The TUN client's own address on the link (re-exported from
/// `xray-tun`).
pub const TUN_CLIENT_IPV4: Ipv4Addr = xray_tun::TUN_CLIENT_IPV4;

/// The DNS runtime the TUN driver hands queries to.
pub struct TunDns {
    runtime: Arc<DnsOutboundRuntime>,
    anchor: SocketAddr,
}

impl TunDns {
    pub fn new(
        dns_outbound: Option<DnsOutbound>,
        fake_dns: Arc<FakeDns>,
        hosts: Arc<crate::dns::DnsRules>,
        bootstrap: DnsBootstrapMode,
        core_dns: Option<&xray_config::DnsConfig>,
    ) -> Self {
        let resolver: Arc<dyn xray_transport::DnsResolver> = match bootstrap {
            DnsBootstrapMode::System => CoreDnsResolver::from_config(core_dns).as_resolver(),
            DnsBootstrapMode::StaticOnly => {
                // Fail closed when the config has no usable servers:
                // the bootstrap resolver only knows `dns.hosts`.
                match core_dns {
                    Some(dns) if !dns.servers.is_empty() => {
                        CoreDnsResolver::from_config(Some(dns)).as_resolver()
                    }
                    _ => Arc::new(FailClosedResolver),
                }
            }
        };
        let _ = bootstrap_resolver();
        let runtime = Arc::new(DnsOutboundRuntime::new(
            resolver,
            fake_dns,
            hosts,
            dns_outbound,
        ));
        Self {
            runtime,
            anchor: SocketAddr::new(IpAddr::V4(TUN_DNS_ANCHOR), 53),
        }
    }

    /// The anchor address clients send their DNS queries to.
    pub fn anchor(&self) -> SocketAddr {
        self.anchor
    }

    /// Answers one raw DNS query message from a TUN client.
    /// `Ok(None)` means the query was dropped.
    pub async fn answer(&self, message: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
        self.runtime.answer(message).await
    }

    pub fn runtime(&self) -> &Arc<DnsOutboundRuntime> {
        &self.runtime
    }
}

/// The bootstrap resolver the core uses before its own DNS is up.
/// `StaticOnly` mode uses the hosts-only resolver; `System` uses the OS
/// resolver. Neither recurses through the tunnel DNS anchor.
pub fn tun_bootstrap_resolver(
    mode: DnsBootstrapMode,
) -> Arc<dyn xray_transport::DnsResolver> {
    match mode {
        DnsBootstrapMode::System => bootstrap_resolver(),
        DnsBootstrapMode::StaticOnly => Arc::new(FailClosedResolver),
    }
}

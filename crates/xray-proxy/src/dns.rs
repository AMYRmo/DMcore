//! Xray `dns` outbound: the handler never dials — it answers the DNS query
//! from the local resolver, applying the configured rewrites and rules.
//!
//! [`DnsOutbound::wrap`] always fails: the core must special-case the DNS
//! outbound before dialing. What the core needs from here:
//!
//! * [`DnsOutbound::apply_rewrite`] — the query's target after the
//!   `rewriteNetwork` / `rewriteAddress` / `rewritePort` overrides
//!   (`rewritePort` 0 keeps the original port).
//! * [`DnsOutbound::default_action`] — Xray's implicit policy when no rule
//!   matches: A (1) and AAAA (28) queries are hijacked, everything else
//!   returns. Rule matching itself lives in the config crate
//!   (`DnsOutboundSettings::action_for`), which this crate does not depend on.
//!
//! The config layer caps the DNS server list at 8 entries.

use std::{io, pin::Pin};

use xray_routing::{Network, Target, TargetAddr};

use crate::{BoxedStream, Outbound};
use std::future::Future;

/// Xray's cap on the DNS outbound's server list.
pub const MAX_DNS_SERVERS: usize = 8;

/// DNS query types.
pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;

/// What the DNS outbound does with a query when no configured rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsAction {
    /// Answer from the local resolver.
    Hijack,
    /// Pass the query on unchanged.
    Return,
}

/// A configured DNS outbound: rewrites the query target, never dials.
#[derive(Debug, Clone, Default)]
pub struct DnsOutbound {
    tag: String,
    /// Optional transport override; `None` preserves the original DNS flow.
    rewrite_network: Option<Network>,
    /// Optional address override; `None` preserves the original DNS target.
    rewrite_address: Option<TargetAddr>,
    /// Optional port override; zero preserves the original DNS target port.
    rewrite_port: u16,
    user_level: u32,
}

impl DnsOutbound {
    pub fn new(
        tag: impl Into<String>,
        rewrite_network: Option<Network>,
        rewrite_address: Option<TargetAddr>,
        rewrite_port: u16,
        user_level: u32,
    ) -> Self {
        Self {
            tag: tag.into(),
            rewrite_network,
            rewrite_address,
            rewrite_port,
            user_level,
        }
    }

    pub fn user_level(&self) -> u32 {
        self.user_level
    }

    /// The query's target after the configured rewrites.
    pub fn apply_rewrite(&self, target: &Target) -> Target {
        Target::new(
            self.rewrite_address
                .clone()
                .unwrap_or_else(|| target.addr.clone()),
            if self.rewrite_port == 0 {
                target.port
            } else {
                self.rewrite_port
            },
            self.rewrite_network.unwrap_or(target.network),
        )
    }

    /// Xray's implicit policy when no rule matches: A and AAAA queries are
    /// hijacked, everything else returns.
    pub fn default_action(qtype: u16) -> DnsAction {
        if matches!(qtype, QTYPE_A | QTYPE_AAAA) {
            DnsAction::Hijack
        } else {
            DnsAction::Return
        }
    }
}

impl Outbound for DnsOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &'static str {
        "dns"
    }

    fn supports_mux(&self) -> bool {
        false
    }

    fn supports_udp(&self) -> bool {
        false
    }

    fn wrap<'a>(
        &'a self,
        _carrier: BoxedStream,
        _target: &'a Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send + 'a>> {
        // There is no carrier: the core answers the DNS query from the local
        // resolver, applying `apply_rewrite` and the configured rules.
        Box::pin(async move {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "dns outbound never dials; the core answers the query directly",
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_apply_only_when_set() {
        let target = Target::new(TargetAddr::Domain("example.test".into()), 53, Network::Udp);
        let plain = DnsOutbound::new("d", None, None, 0, 0);
        assert_eq!(plain.apply_rewrite(&target), target);
        let rewritten = DnsOutbound::new(
            "d",
            Some(Network::Tcp),
            Some(TargetAddr::Ip("1.1.1.1".parse().unwrap())),
            5353,
            0,
        );
        assert_eq!(
            rewritten.apply_rewrite(&target),
            Target::new(
                TargetAddr::Ip("1.1.1.1".parse().unwrap()),
                5353,
                Network::Tcp
            )
        );
    }

    #[test]
    fn default_action_hijacks_only_a_and_aaaa() {
        assert_eq!(DnsOutbound::default_action(QTYPE_A), DnsAction::Hijack);
        assert_eq!(DnsOutbound::default_action(QTYPE_AAAA), DnsAction::Hijack);
        assert_eq!(DnsOutbound::default_action(15), DnsAction::Return);
        assert_eq!(DnsOutbound::default_action(65), DnsAction::Return);
    }
}

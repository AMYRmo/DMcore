use std::fmt;
use std::net::IpAddr;
use thiserror::Error;

pub mod domain_host_index;
pub mod domain_matcher;
pub mod domain_matcher_set;
pub mod ip_filter;
pub mod ip_range_set;

pub use domain_host_index::{DnsHostTarget, DomainHostIndex};
pub use domain_matcher::{DomainMatcher, DomainNameMode, DomainRegexError, RegexMatcher};
pub use domain_matcher_set::{DomainMatcherSet, DomainMatcherSetBuilder, DomainMatcherSetError};
pub use ip_filter::{DnsIpFilter, DnsIpFilterBuilder};
pub use ip_range_set::{
    canonicalize_ip, Cidr, InvalidCidrPrefix, IpMatcherSet, IpMatcherSetBuilder, IpRangeSet,
    IpRangeSetBuilder, PRIVATE_NETWORKS,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Network {
    #[default]
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(IpAddr),
    Domain(String),
}

impl Default for TargetAddr {
    fn default() -> Self {
        Self::Domain(String::new())
    }
}

impl TargetAddr {
    pub fn from_str_or_ip(text: &str) -> Self {
        match text.parse::<IpAddr>() {
            Ok(ip) => Self::Ip(ip),
            Err(_) => Self::Domain(text.to_owned()),
        }
    }

    pub fn domain(&self) -> Option<&str> {
        match self {
            Self::Ip(_) => None,
            Self::Domain(domain) => Some(domain),
        }
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Domain(domain) => write!(f, "{domain}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub addr: TargetAddr,
    pub port: u16,
    pub network: Network,
}

impl Target {
    pub fn new(addr: TargetAddr, port: u16, network: Network) -> Self {
        Self {
            addr,
            port,
            network,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub inbound_tag: String,
    pub target: Target,
}

impl Session {
    pub fn new(inbound_tag: impl Into<String>, target: Target) -> Self {
        Self {
            inbound_tag: inbound_tag.into(),
            target,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RoutingError {
    #[error("no outbound available")]
    NoOutbound,
}

pub trait Router: Send + Sync {
    fn pick_outbound<'a>(&'a self, session: &Session) -> Result<&'a str, RoutingError>;
}

#[derive(Debug, Clone)]
pub struct StaticRouter {
    default_outbound: String,
}

impl StaticRouter {
    pub fn new(default_outbound: impl Into<String>) -> Self {
        Self {
            default_outbound: default_outbound.into(),
        }
    }

    pub fn pick_outbound<'a>(&'a self, session: &Session) -> Result<&'a str, RoutingError> {
        <Self as Router>::pick_outbound(self, session)
    }
}

impl Router for StaticRouter {
    fn pick_outbound<'a>(&'a self, _session: &Session) -> Result<&'a str, RoutingError> {
        if self.default_outbound.is_empty() {
            Err(RoutingError::NoOutbound)
        } else {
            Ok(&self.default_outbound)
        }
    }
}

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

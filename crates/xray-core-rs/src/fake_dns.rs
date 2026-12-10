//! Fake-IP pool: hands out synthetic IPv4 addresses for DNS answers
//! and maps them back to the domain they were issued for.
//!
//! The TUN inbound answers DNS queries with a fake IP from the pool;
//! when a TCP/UDP flow later arrives for that IP, the core resolves it
//! back to the domain and routes by domain (geosite rules work). Only
//! IPv4 is pooled (the config carries one IPv4 pool); AAAA queries are
//! answered with an empty NOERROR response.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use xray_config::DnsFakeIpConfig;

/// The default fake-IP pool (Xray-core's default): 198.18.0.0/15.
pub const DEFAULT_FAKE_IP_POOL: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 0);
pub const DEFAULT_FAKE_IP_PREFIX: u8 = 15;

/// One fake-IP pool: a bump allocator over a CIDR range with a
/// domain -> IP map, an IP -> domain reverse map, and expiry.
#[derive(Debug)]
pub struct FakeDnsPool {
    network: u32,
    prefix: u8,
    capacity: u32,
    ttl: Duration,
    next: Mutex<u32>,
    by_domain: Mutex<HashMap<String, (Ipv4Addr, Instant)>>,
    by_ip: Mutex<HashMap<Ipv4Addr, (String, Instant)>>,
}

impl FakeDnsPool {
    pub fn new(config: &DnsFakeIpConfig) -> Self {
        let (network, prefix) = fake_pool_range(config);
        let capacity = config.pool_size.max(1);
        Self {
            network,
            prefix,
            capacity,
            ttl: Duration::from_secs(config.ttl.max(1) as u64),
            next: Mutex::new(0),
            by_domain: Mutex::new(HashMap::new()),
            by_ip: Mutex::new(HashMap::new()),
        }
    }

    pub fn from_defaults() -> Self {
        Self {
            network: u32::from(DEFAULT_FAKE_IP_POOL),
            prefix: DEFAULT_FAKE_IP_PREFIX,
            capacity: 65536,
            ttl: Duration::from_secs(3600),
            next: Mutex::new(0),
            by_domain: Mutex::new(HashMap::new()),
            by_ip: Mutex::new(HashMap::new()),
        }
    }

    /// The IP for a domain, allocating one when the domain has none (or
    /// its lease expired). Returns `None` when the pool is exhausted.
    pub fn ip_for_domain(&self, domain: &str) -> Option<Ipv4Addr> {
        let now = Instant::now();
        let domain = domain.trim_end_matches('.').to_lowercase();
        {
            let by_domain = self.by_domain.lock().unwrap_or_else(|poison| poison.into_inner());
            if let Some((ip, issued)) = by_domain.get(&domain) {
                if now.duration_since(*issued) < self.ttl {
                    return Some(*ip);
                }
            }
        }
        // Allocate the next free address in the pool.
        let mut next = self.next.lock().unwrap_or_else(|poison| poison.into_inner());
        let mut by_ip = self.by_ip.lock().unwrap_or_else(|poison| poison.into_inner());
        let mut by_domain = self.by_domain.lock().unwrap_or_else(|poison| poison.into_inner());
        // Drop the expired entry first, if any.
        if let Some((old_ip, _)) = by_domain.get(&domain) {
            let old_ip = *old_ip;
            by_ip.remove(&old_ip);
        }
        for _ in 0..self.capacity {
            let offset = *next;
            *next = (*next + 1) % self.capacity;
            let ip = Ipv4Addr::from(self.network.wrapping_add(offset));
            match by_ip.get(&ip) {
                Some((_, issued)) if now.duration_since(*issued) < self.ttl => continue,
                _ => {
                    by_ip.insert(ip, (domain.clone(), now));
                    by_domain.insert(domain, (ip, now));
                    return Some(ip);
                }
            }
        }
        None
    }

    /// The domain a fake IP was issued for, or `None` when the IP is not
    /// from this pool (or its lease expired).
    pub fn domain_for_ip(&self, ip: Ipv4Addr) -> Option<String> {
        if !self.contains(ip) {
            return None;
        }
        let now = Instant::now();
        let by_ip = self.by_ip.lock().unwrap_or_else(|poison| poison.into_inner());
        let (domain, issued) = by_ip.get(&ip)?;
        if now.duration_since(*issued) >= self.ttl {
            return None;
        }
        Some(domain.clone())
    }

    /// Whether an IP belongs to this pool's range.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let ip = u32::from(ip);
        let shift = 32 - self.prefix;
        (ip >> shift) == (self.network >> shift)
    }

    /// Number of live leases.
    pub fn live_leases(&self) -> usize {
        let now = Instant::now();
        let by_ip = self.by_ip.lock().unwrap_or_else(|poison| poison.into_inner());
        by_ip
            .values()
            .filter(|(_, issued)| now.duration_since(*issued) < self.ttl)
            .count()
    }
}

/// The pool's network address and prefix length, from the config's
/// `ipv4_pool` CIDR (falling back to the default when it is unusable).
fn fake_pool_range(config: &DnsFakeIpConfig) -> (u32, u8) {
    let cidr = &config.ipv4_pool;
    let (network, prefix) = (cidr.network(), cidr.prefix());
    match network {
        IpAddr::V4(ipv4) => (u32::from(ipv4), prefix),
        IpAddr::V6(_) => (
            u32::from(DEFAULT_FAKE_IP_POOL),
            DEFAULT_FAKE_IP_PREFIX,
        ),
    }
}

/// The fake-IP state the core keeps: the pool plus a reverse lookup the
/// TUN driver uses to turn a fake destination IP back into a domain.
#[derive(Debug)]
pub struct FakeDns {
    pool: FakeDnsPool,
    enabled: bool,
}

impl FakeDns {
    pub fn new(config: &DnsFakeIpConfig) -> Self {
        Self {
            pool: FakeDnsPool::new(config),
            enabled: config.enabled,
        }
    }

    pub fn disabled() -> Self {
        Self {
            pool: FakeDnsPool::from_defaults(),
            enabled: false,
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn pool(&self) -> &FakeDnsPool {
        &self.pool
    }

    /// Answers a DNS query for `domain` with a fake IP (A records only).
    pub fn answer(&self, domain: &str) -> Option<Ipv4Addr> {
        if !self.enabled {
            return None;
        }
        self.pool.ip_for_domain(domain)
    }

    /// Turns a fake destination IP back into the domain it stands for.
    pub fn resolve(&self, ip: Ipv4Addr) -> Option<String> {
        if !self.enabled {
            return None;
        }
        self.pool.domain_for_ip(ip)
    }
}

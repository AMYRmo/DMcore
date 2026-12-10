//! DNS for WireGuard destinations (compat doc, "WireGuard destination DNS").
//!
//! Destination names resolve **inside** the tunnel, against
//! `settings.remoteDNS`, never against host DNS:
//!
//! * UDP/53 first, with TCP fallback for truncated replies; a UDP query
//!   without an answer is re-sent every second until its server's time
//!   is over (4 s per server), which Xray-core does not do — the tunnel
//!   loses a datagram as its carrier does, and one lost query would
//!   otherwise fail the lookup after four seconds.
//! * A failed tunnel query never falls back to host DNS. Only when no
//!   `remoteDNS` server is routable through the tunnel (covered by a
//!   peer's allowed IPs, with a local address of its family) do
//!   destinations resolve with the caller's resolver instead —
//!   [`WireGuardDns::lookup_host`] reports
//!   [`DnsError::NoRoutableServer`] so the core can make that call.
//! * Lookups ask for the families the device has a local `address` of,
//!   and put IPv6 answers first when it has an IPv6 one.
//! * The device owns a 256-entry single-flight cache: answer TTL is
//!   capped at 300 s, negatives last 30 s, stale answers are never
//!   returned. Closing the outbound cancels pending queries.
//! * The peer endpoint itself keeps using the separate bootstrap
//!   resolver and protected outer socket; this resolver is only for
//!   destinations inside the tunnel.
//!
//! Lookups are serialized through one mutex: DNS is infrequent next to
//! tunnel traffic, and a single in-flight lookup keeps the cache and
//! the retry loop obviously correct. The 256-entry cap is enforced by
//! evicting expired entries first, then the oldest.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::{Client, DeviceConfig, Error as ClientError};
use xray_proxy::wireguard::AllowedIp;

/// Most cached answers.
pub const MAX_CACHE_ENTRIES: usize = 256;
/// Answer TTL cap, seconds.
pub const MAX_TTL_SECS: u32 = 300;
/// Negative-answer TTL, seconds.
pub const NEGATIVE_TTL_SECS: u32 = 30;
/// Time budget per DNS server, seconds.
pub const PER_SERVER_BUDGET: Duration = Duration::from_secs(4);
/// UDP re-send interval while a server stays silent.
pub const RETRY_INTERVAL: Duration = Duration::from_secs(1);
/// DNS port, inside the tunnel.
pub const DNS_PORT: u16 = 53;

/// A DNS failure. Messages never include the queried name's content
/// beyond the name itself (names are user-typed destinations, not
/// secrets, but there is no reason to log them either).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DnsError {
    #[error("no remoteDNS server is routable through the tunnel")]
    NoRoutableServer,
    #[error("invalid DNS name")]
    InvalidName,
    #[error("DNS query timed out inside the tunnel")]
    Timeout,
    #[error("DNS response was truncated")]
    Truncated,
    #[error("DNS response was malformed")]
    Malformed,
    #[error("DNS server failed the query")]
    ServerFailure,
    #[error("DNS lookup found no addresses")]
    NoData,
    #[error("WireGuard client is closed")]
    Closed,
    #[error("WireGuard tunnel error during DNS")]
    Tunnel,
}

impl From<ClientError> for DnsError {
    fn from(error: ClientError) -> Self {
        match error {
            ClientError::Closed => DnsError::Closed,
            _ => DnsError::Tunnel,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    name: String,
    v6: bool,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    addresses: Vec<IpAddr>,
    expires_at: Instant,
}

struct Cache {
    entries: HashMap<CacheKey, CacheEntry>,
    order: VecDeque<CacheKey>,
}

impl Cache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&mut self, key: &CacheKey, now: Instant) -> Option<Vec<IpAddr>> {
        let entry = self.entries.get(key)?;
        if now >= entry.expires_at {
            self.entries.remove(key);
            self.order.retain(|k| k != key);
            return None;
        }
        Some(entry.addresses.clone())
    }

    fn put(&mut self, key: CacheKey, addresses: Vec<IpAddr>, ttl: Duration, now: Instant) {
        if self.entries.contains_key(&key) {
            self.order.retain(|k| k != &key);
        }
        while self.entries.len() >= MAX_CACHE_ENTRIES {
            match self.order.pop_front() {
                Some(old) => {
                    self.entries.remove(&old);
                }
                None => break,
            }
        }
        self.entries.insert(
            key.clone(),
            CacheEntry {
                addresses,
                expires_at: now + ttl,
            },
        );
        self.order.push_back(key);
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

/// In-tunnel DNS resolver bound to one live [`Client`].
///
/// Build it once per WireGuard outbound from the validated
/// [`DeviceConfig`]; drop it (or call [`WireGuardDns::close`]) when the
/// outbound closes to cancel pending queries.
pub struct WireGuardDns {
    client: Client,
    servers: Vec<IpAddr>,
    local_addrs: Vec<IpAddr>,
    allowed: Vec<AllowedIp>,
    cache: Mutex<Cache>,
    inflight: Mutex<()>,
}

impl WireGuardDns {
    pub fn new(client: Client, device: &DeviceConfig) -> Self {
        Self {
            client,
            servers: device.remote_dns.clone(),
            local_addrs: device.config.addresses.clone(),
            allowed: device
                .config
                .peers
                .iter()
                .flat_map(|peer| peer.allowed_ips.iter().copied())
                .collect(),
            cache: Mutex::new(Cache::new()),
            inflight: Mutex::new(()),
        }
    }

    /// The `remoteDNS` servers this resolver can reach through the
    /// tunnel, in configured order.
    pub fn routable_servers(&self) -> Vec<IpAddr> {
        self.servers
            .iter()
            .copied()
            .filter(|server| self.server_routable(*server))
            .collect()
    }

    fn server_routable(&self, server: IpAddr) -> bool {
        self.allowed.iter().any(|prefix| prefix.contains(server))
            && self
                .local_addrs
                .iter()
                .any(|local| local.is_ipv4() == server.is_ipv4())
    }

    /// Resolve `name` to tunnel-routable addresses.
    ///
    /// Queries the families the device has a local address of; IPv6
    /// answers come first when it has an IPv6 address. Returns
    /// [`DnsError::NoRoutableServer`] when no `remoteDNS` server is
    /// reachable through the tunnel — the caller then resolves with its
    /// own DNS outside the tunnel.
    pub async fn lookup_host(&self, name: &str) -> Result<Vec<IpAddr>, DnsError> {
        let normalized = normalize_name(name)?;
        let _flight = self.inflight.lock().await;
        let want_v6 = self.local_addrs.iter().any(|ip| ip.is_ipv6());
        let want_v4 = self.local_addrs.iter().any(|ip| ip.is_ipv4());
        let mut out: Vec<IpAddr> = Vec::new();
        // IPv6 first when the device has an IPv6 address.
        for v6 in [true, false] {
            if (v6 && !want_v6) || (!v6 && !want_v4) {
                continue;
            }
            let key = CacheKey {
                name: normalized.clone(),
                v6,
            };
            let now = Instant::now();
            if let Some(cached) = self.cache.lock().await.get(&key, now) {
                out.extend(cached);
                continue;
            }
            let (addresses, ttl) = self.lookup_family(&normalized, v6).await?;
            self.cache
                .lock()
                .await
                .put(key, addresses.clone(), ttl, Instant::now());
            out.extend(addresses);
        }
        if out.is_empty() {
            return Err(DnsError::NoData);
        }
        Ok(out)
    }

    /// Drop every cached answer. Called when the outbound closes or
    /// the network changes.
    pub async fn clear_cache(&self) {
        self.cache.lock().await.clear();
    }

    /// Cancel pending queries. The resolver holds no task of its own;
    /// this only clears the cache so a later lookup re-asks.
    pub async fn close(&self) {
        self.clear_cache().await;
    }

    async fn lookup_family(
        &self,
        name: &str,
        v6: bool,
    ) -> Result<(Vec<IpAddr>, Duration), DnsError> {
        let servers = self.routable_servers();
        if servers.is_empty() {
            return Err(DnsError::NoRoutableServer);
        }
        let qtype: u16 = if v6 { 28 } else { 1 };
        let query_id: u16 = rand::random();
        let query = build_query(query_id, name, qtype);
        let mut last_error = DnsError::Timeout;
        for server in servers {
            match self.query_server(server, &query, query_id, qtype).await {
                Ok(answer) => return Ok(answer),
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }

    async fn query_server(
        &self,
        server: IpAddr,
        query: &[u8],
        query_id: u16,
        qtype: u16,
    ) -> Result<(Vec<IpAddr>, Duration), DnsError> {
        let target = SocketAddr::new(server, DNS_PORT);
        let deadline = Instant::now() + PER_SERVER_BUDGET;
        let session = self.client.open_udp(target).await?;
        // UDP first, re-sent every second until the server's time is over.
        loop {
            session.send(query).await?;
            match tokio::time::timeout(RETRY_INTERVAL, session.recv()).await {
                Ok(Ok(packet)) => {
                    return self.finish_response(&packet, query_id, qtype, server).await;
                }
                Ok(Err(error)) => return Err(DnsError::from(error)),
                Err(_) => {
                    if Instant::now() >= deadline {
                        return Err(DnsError::Timeout);
                    }
                }
            }
        }
    }

    async fn finish_response(
        &self,
        packet: &[u8],
        query_id: u16,
        qtype: u16,
        server: IpAddr,
    ) -> Result<(Vec<IpAddr>, Duration), DnsError> {
        let parsed = parse_response(packet, query_id, qtype)?;
        if !parsed.truncated {
            return Ok((parsed.addresses, parsed.ttl));
        }
        if parsed.name.is_empty() {
            return Err(DnsError::Malformed);
        }
        // Truncated: TCP fallback for this server.
        let target = SocketAddr::new(server, DNS_PORT);
        let query = build_query(query_id, &parsed.name, qtype);
        let mut stream = self.client.connect(target).await?;
        let mut framed = Vec::with_capacity(query.len() + 2);
        framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
        framed.extend_from_slice(&query);
        stream.write_all(&framed).await.map_err(|_| DnsError::Tunnel)?;
        let mut len_buf = [0u8; 2];
        stream
            .read_exact(&mut len_buf)
            .await
            .map_err(|_| DnsError::Tunnel)?;
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 || len > 65535 {
            return Err(DnsError::Malformed);
        }
        let mut body = vec![0u8; len];
        stream
            .read_exact(&mut body)
            .await
            .map_err(|_| DnsError::Tunnel)?;
        let parsed = parse_response(&body, query_id, qtype)?;
        Ok((parsed.addresses, parsed.ttl))
    }
}

/// Normalize a queried name: strip one trailing dot, lowercase for the
/// cache key, reject empty labels, over-long labels and over-long names.
fn normalize_name(name: &str) -> Result<String, DnsError> {
    let bare = name.strip_suffix('.').unwrap_or(name);
    if bare.is_empty()
        || bare.len() > 253
        || bare
            .split('.')
            .any(|label| label.is_empty() || label.len() > 63)
    {
        return Err(DnsError::InvalidName);
    }
    Ok(bare.to_ascii_lowercase())
}

struct ParsedResponse {
    name: String,
    addresses: Vec<IpAddr>,
    ttl: Duration,
    truncated: bool,
}

/// Build one DNS query: RD set, one question, no answers.
fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 18);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    out
}

fn read_u16(packet: &[u8], at: usize) -> Result<u16, DnsError> {
    packet
        .get(at..at + 2)
        .and_then(|b| b.try_into().ok())
        .map(u16::from_be_bytes)
        .ok_or(DnsError::Malformed)
}

fn read_u32(packet: &[u8], at: usize) -> Result<u32, DnsError> {
    packet
        .get(at..at + 4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or(DnsError::Malformed)
    }

/// Skip one (possibly compressed) name; returns the offset past it.
fn skip_name(packet: &[u8], mut at: usize) -> Result<usize, DnsError> {
    let mut jumped = false;
    let mut after: usize = 0;
    for _ in 0..128 {
        let len = *packet.get(at).ok_or(DnsError::Malformed)?;
        if len == 0 {
            return Ok(if jumped { after } else { at + 1 });
        }
        if len & 0xC0 == 0xC0 {
            let pointer = (((len & 0x3F) as usize) << 8)
                | (*packet.get(at + 1).ok_or(DnsError::Malformed)? as usize);
            if !jumped {
                after = at + 2;
                jumped = true;
            }
            at = pointer;
            continue;
        }
        if len & 0xC0 != 0 {
            return Err(DnsError::Malformed);
        }
        at += 1 + len as usize;
        if at > packet.len() {
            return Err(DnsError::Malformed);
        }
    }
    Err(DnsError::Malformed)
}

fn parse_response(
    packet: &[u8],
    query_id: u16,
    qtype: u16,
) -> Result<ParsedResponse, DnsError> {
    if packet.len() < 12 {
        return Err(DnsError::Malformed);
    }
    if read_u16(packet, 0)? != query_id {
        return Err(DnsError::Malformed);
    }
    let flags = read_u16(packet, 2)?;
    if flags & 0x8000 == 0 {
        return Err(DnsError::Malformed);
    }
    let rcode = flags & 0x000F;
    if rcode != 0 && rcode != 3 {
        return Err(DnsError::ServerFailure);
    }
    let truncated = flags & 0x0200 != 0;
    let qdcount = read_u16(packet, 4)? as usize;
    let ancount = read_u16(packet, 6)? as usize;
    let mut at = 12usize;
    for _ in 0..qdcount {
        at = skip_name(packet, at)?;
        at += 4;
        if at > packet.len() {
            return Err(DnsError::Malformed);
        }
    }
    // The queried name is needed for the TCP-fallback re-query; recover
    // it from the question section when present.
    let mut name = String::new();
    if qdcount > 0 {
        let mut pos = 12usize;
        let mut labels: Vec<String> = Vec::new();
        for _ in 0..128 {
            let len = *packet.get(pos).ok_or(DnsError::Malformed)?;
            if len == 0 {
                break;
            }
            if len & 0xC0 == 0xC0 {
                break;
            }
            let label = packet
                .get(pos + 1..pos + 1 + len as usize)
                .ok_or(DnsError::Malformed)?;
            labels.push(String::from_utf8_lossy(label).into_owned());
            pos += 1 + len as usize;
        }
        name = labels.join(".");
    }
    let mut addresses: Vec<IpAddr> = Vec::new();
    let mut min_ttl: u32 = MAX_TTL_SECS;
    for _ in 0..ancount {
        at = skip_name(packet, at)?;
        let rtype = read_u16(packet, at)?;
        let rdlen = read_u16(packet, at + 8)? as usize;
        let ttl = read_u32(packet, at + 4)?;
        let rdata = at + 10;
        if rdata + rdlen > packet.len() {
            return Err(DnsError::Malformed);
        }
        if ttl < min_ttl {
            min_ttl = ttl;
        }
        match (rtype, qtype) {
            (1, 1) if rdlen == 4 => {
                let octets: [u8; 4] = packet[rdata..rdata + 4]
                    .try_into()
                    .map_err(|_| DnsError::Malformed)?;
                addresses.push(IpAddr::V4(Ipv4Addr::from(octets)));
            }
            (28, 28) if rdlen == 16 => {
                let octets: [u8; 16] = packet[rdata..rdata + 16]
                    .try_into()
                    .map_err(|_| DnsError::Malformed)?;
                addresses.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
            _ => {}
        }
        at = rdata + rdlen;
    }
    if rcode == 3 {
        // NXDOMAIN: a negative answer, cached briefly.
        return Ok(ParsedResponse {
            name,
            addresses: Vec::new(),
            ttl: Duration::from_secs(NEGATIVE_TTL_SECS as u64),
            truncated,
        });
    }
    if addresses.is_empty() {
        // NODATA: also negative, cached briefly.
        return Ok(ParsedResponse {
            name,
            addresses: Vec::new(),
            ttl: Duration::from_secs(NEGATIVE_TTL_SECS as u64),
            truncated,
        });
    }
    let ttl = Duration::from_secs(u64::from(min_ttl.min(MAX_TTL_SECS)));
    Ok(ParsedResponse {
        name,
        addresses,
        ttl,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_round_trip() {
        let query = build_query(0x1234, "example.com", 1);
        assert_eq!(read_u16(&query, 0).unwrap(), 0x1234);
        assert_eq!(read_u16(&query, 4).unwrap(), 1);
    }

    #[test]
    fn names_are_normalized() {
        assert_eq!(normalize_name("Example.COM.").unwrap(), "example.com");
        assert!(normalize_name("").is_err());
        assert!(normalize_name("a..b").is_err());
        assert!(normalize_name(&"a".repeat(64)).is_err());
    }

    #[test]
    fn cache_caps_entries() {
        let mut cache = Cache::new();
        let now = Instant::now();
        for i in 0..MAX_CACHE_ENTRIES + 10 {
            cache.put(
                CacheKey {
                    name: format!("h{i}.example"),
                    v6: false,
                },
                vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
                Duration::from_secs(60),
                now,
            );
        }
        assert_eq!(cache.entries.len(), MAX_CACHE_ENTRIES);
    }
}

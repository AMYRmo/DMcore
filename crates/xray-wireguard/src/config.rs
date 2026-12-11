//! WireGuard device configuration for DMcore 0.11.0 (clean-room rewrite).
//!
//! This is the config-time half of the WireGuard outbound. It validates
//! everything the editor can type before the core ever builds a device:
//!
//! * the X25519 secret key and every peer (endpoint, allowed IPs,
//!   pre-shared key, persistent keepalive),
//! * the MTU, **clamped** to 1280..=1420 (the editor shows the typed value;
//!   the clamp is the core's job — see [`clamp_mtu`]),
//! * `settings.reserved` (see [`ReservedBytes`]),
//! * `settings.remoteDNS` (see [`DeviceConfig::remote_dns`]),
//! * AmneziaWG 3.1 (see [`crate::AmneziaConfig`]): validated here and
//!   honoured by the vendored gotatun engine. When an *active* Amnezia
//!   config is present and no MTU is given, the device runs at 1280
//!   (see [`AMNEZIA_DEFAULT_MTU`]); otherwise the default stays 1420.
//!
//! The crypto engine itself is gotatun (the vendored boringtun lineage:
//! `vendor/gotatun`, `gotatun::device::DeviceBuilder`); the userspace
//! TCP/IP stack lives in `stack.rs`/`io.rs`/`netstack.rs`. This file only
//! decides what configuration may reach them, and fails loudly otherwise.
//!
//! Field names in every error match the JSON the user (or the app) wrote,
//! so a rejection can be shown next to the offending editor field.

use crate::Error;
use std::net::{IpAddr, SocketAddr};
use xray_config::{WireguardOutboundSettings, WireguardPeerSettings};
use xray_proxy::wireguard::{AllowedIp, KeyMaterial};

/// Smallest WireGuard MTU the core accepts.
pub const MIN_MTU: u16 = 1280;
/// Largest WireGuard MTU the core accepts.
pub const MAX_MTU: u16 = 1420;
/// MTU used when the config carries 0 / no MTU.
pub const DEFAULT_MTU: u16 = 1420;
/// MTU used when no MTU is given *and* an active AmneziaWG config is
/// present (AmneziaWG 3.1 wants 1280). An explicit MTU is still clamped
/// to 1280..=1420, never forced down.
pub const AMNEZIA_DEFAULT_MTU: u16 = 1280;
/// Most peers one device may carry (matches the config parser).
pub const MAX_PEERS: usize = 8;
/// Most allowed-IP prefixes one device may carry in total.
pub const MAX_ALLOWED_IPS_TOTAL: usize = 256;
/// Most allowed-IP prefixes one peer may carry.
pub const MAX_ALLOWED_IPS_PER_PEER: usize = 256;
/// Most local addresses (at most one per family).
pub const MAX_ADDRESSES: usize = 2;

/// The upstream DNS servers used when `settings.remoteDNS` is missing,
/// null or empty (compat doc, "WireGuard destination DNS").
pub const DEFAULT_REMOTE_DNS: [IpAddr; 4] = [
    IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(std::net::Ipv4Addr::new(1, 0, 0, 1)),
    IpAddr::V6(std::net::Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    IpAddr::V6(std::net::Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001)),
];

/// Clamp a configured MTU into the 1280..=1420 window.
///
/// `0` (unset) means the default 1420. Values below the window rise to
/// 1280, values above it fall to 1420. The editor keeps showing the typed
/// value; this is what the device actually runs with.
pub fn clamp_mtu(mtu: u16) -> u16 {
    if mtu == 0 {
        DEFAULT_MTU
    } else if mtu < MIN_MTU {
        MIN_MTU
    } else if mtu > MAX_MTU {
        MAX_MTU
    } else {
        mtu
    }
}

/// A config-time WireGuard failure. Every variant names the JSON field
/// that must change; the message is safe to show to the user.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("settings.secretKey is not a valid 32-byte WireGuard key")]
    InvalidSecretKey,
    #[error("settings.peers must contain 1..=8 peers")]
    PeerCount,
    #[error("settings.peers[{index}].publicKey is not a valid 32-byte WireGuard key")]
    InvalidPublicKey { index: usize },
    #[error("settings.peers[{index}].publicKey is the all-zero key")]
    ZeroPublicKey { index: usize },
    #[error("settings.peers[{index}].publicKey duplicates an earlier peer")]
    DuplicatePublicKey { index: usize },
    #[error("settings.peers[{index}].publicKey equals the device secret key")]
    SelfPublicKey { index: usize },
    #[error("settings.peers[{index}].publicKey does not contribute to the X25519 exchange with settings.secretKey")]
    NonContributoryKey { index: usize },
    #[error("settings.peers[{index}] has no usable endpoint address")]
    InvalidEndpoint { index: usize },
    #[error("settings.peers[{index}].endpoint port must be nonzero")]
    EndpointPortZero { index: usize },
    #[error("settings.peers[{index}].allowedIPs must contain at least one prefix")]
    NoAllowedIps { index: usize },
    #[error("settings.peers[{index}].allowedIPs exceeds 256 prefixes")]
    TooManyAllowedIps { index: usize },
    #[error("settings.peers carry more than 256 allowed-IP prefixes in total")]
    TooManyAllowedIpsTotal,
    #[error("settings.peers[{index}].keepAlive must fit in a u16")]
    InvalidKeepalive { index: usize },
    #[error("settings.address must contain 1..=2 addresses, at most one per family")]
    Addresses,
    #[error("settings.address[{index}] is not a usable tunnel address")]
    InvalidAddress { index: usize },
    #[error("settings.reserved must be empty or exactly 3 bytes, got {len} byte(s)")]
    ReservedLength { len: usize },
    #[error("settings.reserved must be [0, 0, 0]: the engine cannot honour non-zero reserved bytes")]
    ReservedNonZero,
    #[error("AmneziaWG config is invalid: {detail}")]
    AmneziaInvalid { detail: String },
    #[error("settings.remoteDNS must contain at most 8 usable IP literals")]
    RemoteDns,
}

impl From<ConfigError> for Error {
    fn from(_: ConfigError) -> Self {
        Error::Configuration
    }
}

/// The `reserved` bytes of a WireGuard peer (`settings.reserved`).
///
/// Xray-core's parser accepts only an empty array or `[0, 0, 0]`; the
/// gotatun engine has no reserved-byte extension at all, so a non-zero
/// value cannot be honoured and is rejected at config time rather than
/// silently ignored. `present` records whether the config spelled the
/// field at all (empty array vs. absent are both "no reserved bytes").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReservedBytes {
    bytes: [u8; 3],
    present: bool,
}

impl ReservedBytes {
    /// No `reserved` field in the config.
    pub fn absent() -> Self {
        Self {
            bytes: [0; 3],
            present: false,
        }
    }

    /// Validate raw JSON bytes: empty, or exactly three zero bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, ConfigError> {
        if bytes.is_empty() {
            return Ok(Self::absent());
        }
        if bytes.len() != 3 {
            return Err(ConfigError::ReservedLength { len: bytes.len() });
        }
        if bytes.iter().any(|b| *b != 0) {
            return Err(ConfigError::ReservedNonZero);
        }
        Ok(Self {
            bytes: [0; 3],
            present: true,
        })
    }

    /// Whether the config spelled a (zero) `reserved` array.
    pub fn present(self) -> bool {
        self.present
    }

    /// The three bytes (always zero when valid).
    pub fn as_bytes(self) -> [u8; 3] {
        self.bytes
    }
}

/// One device with 1..8 peers and at most one local address per IP family.
/// PSK is optional; reserved-byte extensions are unsupported.
#[derive(Clone, Debug)]
pub struct Config {
    pub secret_key: KeyMaterial,
    pub peers: Vec<PeerConfig>,
    pub addresses: Vec<IpAddr>,
    pub mtu: u16,
    /// AmneziaWG 3.1 parameters (`None` = plain WireGuard). An
    /// inactive config (`Some` but nothing set) is also plain WG.
    pub amnezia: Option<crate::AmneziaConfig>,
}

#[derive(Clone, Debug)]
pub struct PeerConfig {
    pub public_key: KeyMaterial,
    pub preshared_key: Option<KeyMaterial>,
    pub endpoint: SocketAddr,
    pub allowed_ips: Vec<AllowedIp>,
    pub keepalive: u16,
}

impl Config {
    /// Invariant check for a device built by any path. The MTU range is
    /// enforced here as an invariant; [`clamp_mtu`] is the constructor
    /// path that fixes a typed value instead of rejecting it.
    pub fn validate(&self) -> Result<(), Error> {
        if let Some(amnezia) = &self.amnezia {
            amnezia.validate()?;
        }
        if !(MIN_MTU..=MAX_MTU).contains(&self.mtu)
            || self.addresses.is_empty()
            || self.addresses.len() > MAX_ADDRESSES
            || self.addresses.iter().any(|ip| !usable_ip(*ip))
            || self.addresses.iter().filter(|ip| ip.is_ipv4()).count() > 1
            || self.addresses.iter().filter(|ip| ip.is_ipv6()).count() > 1
            || self.peers.is_empty()
            || self.peers.len() > MAX_PEERS
            || self
                .peers
                .iter()
                .map(|p| p.allowed_ips.len())
                .sum::<usize>()
                > MAX_ALLOWED_IPS_TOTAL
        {
            return Err(Error::Configuration);
        }
        let secret = x25519_dalek::StaticSecret::from(*self.secret_key.expose_bytes());
        for (index, peer) in self.peers.iter().enumerate() {
            let public = x25519_dalek::PublicKey::from(*peer.public_key.expose_bytes());
            if peer.endpoint.port() == 0
                || !usable_ip(peer.endpoint.ip())
                || scoped(peer.endpoint)
                || peer.allowed_ips.is_empty()
                || self.peers[..index]
                    .iter()
                    .any(|p| p.public_key == peer.public_key)
                || !secret.diffie_hellman(&public).was_contributory()
                || public == x25519_dalek::PublicKey::from(&secret)
            {
                return Err(Error::Configuration);
            }
        }
        Ok(())
    }
}

/// Everything one WireGuard outbound needs, validated at config time.
///
/// `config` is what the gotatun device is built from. `reserved` and
/// `remote_dns` are kept beside it because the engine takes neither:
/// `reserved` is a parse-time gate only, and `remote_dns` drives the
/// in-tunnel resolver in [`crate::WireGuardDns`].
#[derive(Clone, Debug)]
pub struct DeviceConfig {
    pub config: Config,
    pub reserved: ReservedBytes,
    pub remote_dns: Vec<IpAddr>,
    /// The AmneziaWG 3.1 parameters, when the profile carries them
    /// (also mirrored onto [`Config::amnezia`], which is what the
    /// client hands to the engine).
    pub amnezia: Option<crate::AmneziaConfig>,
}

impl DeviceConfig {
    /// Build from parsed settings. `reserved` is the raw
    /// `settings.reserved` array (empty when the field is absent).
    /// `endpoints` are the peers' endpoints already resolved to socket
    /// addresses by the core's bootstrap DNS (`streamSettings.sockopt.
    /// domainStrategy` picks which of a domain endpoint's addresses is
    /// dialed); it must line up with `settings.peers` one-to-one.
    pub fn from_settings(
        settings: &WireguardOutboundSettings,
        reserved: &[u8],
        endpoints: &[SocketAddr],
    ) -> Result<Self, ConfigError> {
        Self::from_settings_with_amnezia(settings, reserved, endpoints, None)
    }

    /// As [`DeviceConfig::from_settings`], plus an AmneziaWG config.
    /// The config is validated here and handed to the gotatun engine;
    /// an inactive config (`Some` but nothing set) behaves as plain
    /// WireGuard. When an active Amnezia config is present and
    /// `settings.mtu` is 0, the device runs at 1280 (AmneziaWG 3.1);
    /// an explicit MTU is still clamped to 1280..=1420.
    pub fn from_settings_with_amnezia(
        settings: &WireguardOutboundSettings,
        reserved: &[u8],
        endpoints: &[SocketAddr],
        amnezia: Option<crate::AmneziaConfig>,
    ) -> Result<Self, ConfigError> {
        let amnezia = match &amnezia {
            Some(amnezia) => {
                amnezia.validate()?;
                if amnezia.is_active() {
                    Some(*amnezia)
                } else {
                    None
                }
            }
            None => None,
        };
        let reserved = ReservedBytes::parse(reserved)?;
        if settings.peers.is_empty() || settings.peers.len() > MAX_PEERS {
            return Err(ConfigError::PeerCount);
        }
        if endpoints.len() != settings.peers.len() {
            return Err(ConfigError::InvalidEndpoint { index: 0 });
        }
        if settings.addresses.is_empty()
            || settings.addresses.len() > MAX_ADDRESSES
            || settings.addresses.iter().filter(|ip| ip.is_ipv4()).count() > 1
            || settings.addresses.iter().filter(|ip| ip.is_ipv6()).count() > 1
        {
            return Err(ConfigError::Addresses);
        }
        for (index, address) in settings.addresses.iter().enumerate() {
            if !usable_ip(*address) {
                return Err(ConfigError::InvalidAddress { index });
            }
        }
        if settings.remote_dns.len() > 8 {
            return Err(ConfigError::RemoteDns);
        }
        let secret = x25519_dalek::StaticSecret::from(*settings.secret_key.expose_bytes());
        let mut peers = Vec::with_capacity(settings.peers.len());
        let mut prefix_total = 0usize;
        for (index, peer) in settings.peers.iter().enumerate() {
            if peers
                .iter()
                .any(|p: &PeerConfig| p.public_key == peer.public_key)
            {
                return Err(ConfigError::DuplicatePublicKey { index });
            }
            peers.push(Self::peer_from_settings(
                index, peer, endpoints[index], &secret,
            )?);
            prefix_total += peers[index].allowed_ips.len();
            if prefix_total > MAX_ALLOWED_IPS_TOTAL {
                return Err(ConfigError::TooManyAllowedIpsTotal);
            }
        }
        let config = Config {
            secret_key: settings.secret_key.clone(),
            peers,
            addresses: settings.addresses.clone(),
            // The clamp, not a rejection: the editor shows the typed
            // value, the device runs the clamped one. With an active
            // Amnezia config and no MTU given, the default is 1280
            // (AmneziaWG 3.1); the parser already defaults the same
            // way, so this covers callers that bypass it.
            mtu: if settings.mtu == 0 && amnezia.is_some() {
                AMNEZIA_DEFAULT_MTU
            } else {
                clamp_mtu(settings.mtu)
            },
            amnezia,
        };
        let remote_dns = if settings.remote_dns.is_empty() {
            DEFAULT_REMOTE_DNS.to_vec()
        } else {
            settings.remote_dns.clone()
        };
        Ok(Self {
            config,
            reserved,
            remote_dns,
            amnezia,
        })
    }

    fn peer_from_settings(
        index: usize,
        peer: &WireguardPeerSettings,
        endpoint: SocketAddr,
        secret: &x25519_dalek::StaticSecret,
    ) -> Result<PeerConfig, ConfigError> {
        if peer.public_key.expose_bytes().iter().all(|b| *b == 0) {
            return Err(ConfigError::ZeroPublicKey { index });
        }
        if endpoint.port() == 0 {
            return Err(ConfigError::EndpointPortZero { index });
        }
        if !usable_ip(endpoint.ip()) || scoped(endpoint) {
            return Err(ConfigError::InvalidEndpoint { index });
        }
        if peer.allowed_ips.is_empty() {
            return Err(ConfigError::NoAllowedIps { index });
        }
        if peer.allowed_ips.len() > MAX_ALLOWED_IPS_PER_PEER {
            return Err(ConfigError::TooManyAllowedIps { index });
        }
        let public = x25519_dalek::PublicKey::from(*peer.public_key.expose_bytes());
        if !secret.diffie_hellman(&public).was_contributory() {
            return Err(ConfigError::NonContributoryKey { index });
        }
        if public == x25519_dalek::PublicKey::from(secret) {
            return Err(ConfigError::SelfPublicKey { index });
        }
        Ok(PeerConfig {
            public_key: peer.public_key.clone(),
            preshared_key: peer.preshared_key.clone(),
            endpoint,
            allowed_ips: peer.allowed_ips.clone(),
            keepalive: peer.keepalive,
        })
    }

    /// Whether any `remote_dns` server is routable through the tunnel:
    /// covered by a peer's allowed IPs with a local address of the same
    /// family. When none is, destinations resolve with the caller's DNS
    /// outside the tunnel (split-tunnel behaviour, per the compat doc);
    /// the parser warns about it and the resolver reports
    /// [`crate::DnsError::NoRoutableServer`] instead of failing lookups.
    pub fn remote_dns_routable(&self) -> bool {
        self.remote_dns.iter().any(|server| {
            self.config
                .peers
                .iter()
                .any(|peer| peer.allowed_ips.iter().any(|prefix| prefix.contains(*server)))
                && self
                    .config
                    .addresses
                    .iter()
                    .any(|local| local.is_ipv4() == server.is_ipv4())
        })
    }
}

pub(crate) fn scoped(addr: SocketAddr) -> bool {
    matches!(addr, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0)
}

pub(crate) fn usable_ip(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(v4) => v4 != std::net::Ipv4Addr::BROADCAST,
            IpAddr::V6(v6) => !v6.is_unicast_link_local() && v6.to_ipv4_mapped().is_none(),
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtu_clamp() {
        assert_eq!(clamp_mtu(0), 1420);
        assert_eq!(clamp_mtu(1000), 1280);
        assert_eq!(clamp_mtu(1280), 1280);
        assert_eq!(clamp_mtu(1350), 1350);
        assert_eq!(clamp_mtu(1420), 1420);
        assert_eq!(clamp_mtu(9000), 1420);
    }

    #[test]
    fn reserved_accepts_empty_and_zero() {
        assert!(!ReservedBytes::parse(&[]).unwrap().present());
        assert!(ReservedBytes::parse(&[0, 0, 0]).unwrap().present());
        assert_eq!(
            ReservedBytes::parse(&[0, 0]).unwrap_err(),
            ConfigError::ReservedLength { len: 2 }
        );
        assert_eq!(
            ReservedBytes::parse(&[0, 0, 1]).unwrap_err(),
            ConfigError::ReservedNonZero
        );
    }

    fn test_settings(mtu: u16) -> WireguardOutboundSettings {
        let mut peer = WireguardPeerSettings::default();
        peer.public_key = KeyMaterial::parse(&"53".repeat(32)).unwrap();
        peer.allowed_ips = vec!["0.0.0.0/0".parse().unwrap()];
        WireguardOutboundSettings {
            secret_key: KeyMaterial::parse(&"42".repeat(32)).unwrap(),
            peers: vec![peer],
            addresses: vec!["10.44.0.2".parse().unwrap()],
            mtu,
            remote_dns: vec![],
            amnezia: None,
        }
    }

    fn test_amnezia() -> crate::AmneziaConfig {
        crate::AmneziaConfig {
            junk_packet_count: 3,
            junk_packet_min_size: 10,
            junk_packet_max_size: 50,
            init_packet_junk_size: 15,
            ..crate::AmneziaConfig::default()
        }
    }

    #[test]
    fn amnezia_active_defaults_mtu_1280_explicit_mtu_kept() {
        let endpoints = ["127.0.0.1:51820".parse().unwrap()];
        // No MTU + active Amnezia -> 1280, and the config is kept.
        let device = DeviceConfig::from_settings_with_amnezia(
            &test_settings(0),
            &[],
            &endpoints,
            Some(test_amnezia()),
        )
        .unwrap();
        assert_eq!(device.config.mtu, 1280);
        assert!(device.amnezia.is_some());
        assert!(device.config.amnezia.is_some());
        // Explicit MTU is clamped, never forced down.
        let device = DeviceConfig::from_settings_with_amnezia(
            &test_settings(1420),
            &[],
            &endpoints,
            Some(test_amnezia()),
        )
        .unwrap();
        assert_eq!(device.config.mtu, 1420);
        // No Amnezia at all -> the plain 1420 default.
        let device =
            DeviceConfig::from_settings_with_amnezia(&test_settings(0), &[], &endpoints, None)
                .unwrap();
        assert_eq!(device.config.mtu, 1420);
        assert!(device.amnezia.is_none());
        // Inactive Amnezia (all defaults) normalises to None.
        let device = DeviceConfig::from_settings_with_amnezia(
            &test_settings(0),
            &[],
            &endpoints,
            Some(crate::AmneziaConfig::default()),
        )
        .unwrap();
        assert_eq!(device.config.mtu, 1420);
        assert!(device.amnezia.is_none());
        // Invalid Amnezia is rejected, not silently ignored.
        let mut bad = test_amnezia();
        bad.junk_packet_count = 33;
        assert!(matches!(
            DeviceConfig::from_settings_with_amnezia(
                &test_settings(0),
                &[],
                &endpoints,
                Some(bad)
            ),
            Err(ConfigError::AmneziaInvalid { .. })
        ));
    }
}

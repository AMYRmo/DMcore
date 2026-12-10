//! TUN runtime profiles: the host resource policy for one core instance.
//!
//! A profile sizes the packet queues, the TCP bridge channels and the managed
//! DNS concurrency. `Default` follows the target: mobile on Android/iOS,
//! desktop elsewhere. The numbers below are the old core's
//! `TunRuntimeOptions::tun_queue_options` / `DnsRuntimeLimits::for_profile`
//! values, kept verbatim so a phone that worked on 0.10.1 behaves the same
//! on 0.11.0.
//!
//! This module owns only the pure TUN tuning. The core's own
//! `TunRuntimeOptions` (which also carries the DNS bootstrap mode and the
//! Hysteria stream limits) lives in `xray-core-rs` and re-exports these
//! types; `xray-ffi` maps the C `XrayTunRuntimeProfile` enum onto
//! [`TunRuntimeProfile`] here.

use std::time::Duration;

use crate::mtu::TunMtu;

/// Queue depths for the default/mobile/desktop profiles.
pub const TUN_INBOUND_QUEUE_DEPTH: usize = 1024;
pub const TUN_OUTBOUND_QUEUE_DEPTH: usize = 4096;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum TunRuntimeProfile {
    #[default]
    Default,
    Mobile,
    MobilePlus,
    Desktop,
    LowMemory,
    Throughput,
}

impl TunRuntimeProfile {
    /// Parses the names the FFI, the CLI env vars and the app accept.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "default" => Some(Self::Default),
            "mobile" => Some(Self::Mobile),
            "mobile-plus" | "mobile_plus" | "mobileplus" => Some(Self::MobilePlus),
            "desktop" => Some(Self::Desktop),
            "low-memory" | "low_memory" | "lowmemory" => Some(Self::LowMemory),
            "throughput" => Some(Self::Throughput),
            _ => None,
        }
    }

    /// The concrete profile `Default` resolves to on this target.
    pub fn resolve(self) -> Self {
        match self {
            Self::Default => DEFAULT_PROFILE,
            other => other,
        }
    }
}

/// `Default` follows the target: mobile on Android/iOS, desktop elsewhere.
/// The phone profiles keep multiplexed transports' buffers small, and the
/// desktop ones size them for throughput.
#[cfg(any(
    target_os = "android",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
const DEFAULT_PROFILE: TunRuntimeProfile = TunRuntimeProfile::Mobile;

#[cfg(not(any(
    target_os = "android",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
)))]
const DEFAULT_PROFILE: TunRuntimeProfile = TunRuntimeProfile::Desktop;

/// Packet-queue sizing for one profile at one MTU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunQueueOptions {
    pub mtu: usize,
    pub inbound_queue_depth: usize,
    pub outbound_queue_depth: usize,
}

impl TunRuntimeProfile {
    pub fn tun_queue_options(self, mtu: TunMtu) -> TunQueueOptions {
        match self.resolve() {
            TunRuntimeProfile::LowMemory => TunQueueOptions {
                mtu: mtu.get(),
                inbound_queue_depth: 256,
                outbound_queue_depth: 512,
            },
            TunRuntimeProfile::Throughput | TunRuntimeProfile::MobilePlus => TunQueueOptions {
                mtu: mtu.get(),
                inbound_queue_depth: 2048,
                outbound_queue_depth: 8192,
            },
            TunRuntimeProfile::Default | TunRuntimeProfile::Mobile | TunRuntimeProfile::Desktop => {
                TunQueueOptions {
                    mtu: mtu.get(),
                    inbound_queue_depth: TUN_INBOUND_QUEUE_DEPTH,
                    outbound_queue_depth: TUN_OUTBOUND_QUEUE_DEPTH,
                }
            }
        }
    }

    /// Depth of the per-flow TCP bridge channel (stack -> outbound).
    /// Burst-heavy UDP uses a fixed 256-deep channel; TCP scales with the
    /// profile so a slow outbound cannot pin unbounded memory per flow.
    pub fn tcp_bridge_channel_depth(self) -> usize {
        match self.resolve() {
            TunRuntimeProfile::LowMemory => 64,
            TunRuntimeProfile::Mobile => 128,
            _ => 256,
        }
    }

    /// Bytes one TCP flow may hold between smoltcp and its outbound,
    /// including the batch being written. Outbounds carry their own
    /// bandwidth-delay buffering; a deeper TUN queue only holds memory while
    /// a slow outbound drains.
    pub fn tcp_bridge_flow_max_bytes(self) -> usize {
        match self.resolve() {
            TunRuntimeProfile::LowMemory => 128 * 1024,
            TunRuntimeProfile::Mobile => 256 * 1024,
            _ => 512 * 1024,
        }
    }

    /// Largest single batch the TCP bridge writes to one outbound.
    pub fn tcp_bridge_write_batch_max_bytes(self) -> usize {
        match self.resolve() {
            TunRuntimeProfile::LowMemory => 256 * 1024,
            TunRuntimeProfile::Mobile => 1024 * 1024,
            _ => 2 * 1024 * 1024,
        }
    }

    /// Managed-DNS concurrency and idle TTL cap for this profile.
    pub fn dns_limits(self) -> DnsRuntimeLimits {
        DnsRuntimeLimits::for_profile(self)
    }
}

/// Managed runtime-DNS limits: how many lookups may run at once, and how
/// long an idle cached entry may live.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsRuntimeLimits {
    pub max_concurrent_operations: usize,
    pub idle_ttl_cap: Duration,
}

impl DnsRuntimeLimits {
    pub fn for_profile(profile: TunRuntimeProfile) -> Self {
        match profile.resolve() {
            TunRuntimeProfile::LowMemory => Self {
                max_concurrent_operations: 8,
                idle_ttl_cap: Duration::from_secs(15),
            },
            TunRuntimeProfile::Mobile => Self {
                max_concurrent_operations: 16,
                idle_ttl_cap: Duration::from_secs(30),
            },
            TunRuntimeProfile::MobilePlus => Self {
                max_concurrent_operations: 32,
                idle_ttl_cap: Duration::from_secs(45),
            },
            TunRuntimeProfile::Desktop => Self {
                max_concurrent_operations: 32,
                idle_ttl_cap: Duration::from_secs(60),
            },
            TunRuntimeProfile::Throughput => Self {
                max_concurrent_operations: 64,
                idle_ttl_cap: Duration::from_secs(60),
            },
            TunRuntimeProfile::Default => Self::for_profile(DEFAULT_PROFILE),
        }
    }
}

/// Controls bootstrap and no-configured-server fallback for managed runtime
/// DNS. Mirrors the FFI `XrayDnsBootstrapMode` (ABI 1.5): `System` is the
/// default; tunnel integrations select `StaticOnly` after completing
/// host-side bootstrap (installing the DNS anchor).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum DnsBootstrapMode {
    /// Resolve destinations through `dns.hosts` and configured `dns.servers`.
    /// With no configured servers, use the operating-system resolver.
    #[default]
    System,
    /// Resolve destinations through `dns.hosts` and configured `dns.servers`,
    /// and fail closed when neither can answer. Bootstrap itself uses only
    /// `dns.hosts`, so it cannot recurse through a tunnel-local DNS anchor.
    StaticOnly,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_options_match_old_core_numbers() {
        let mtu = TunMtu::new(1500).unwrap();
        let low = TunRuntimeProfile::LowMemory.tun_queue_options(mtu);
        assert_eq!(low.inbound_queue_depth, 256);
        assert_eq!(low.outbound_queue_depth, 512);
        let through = TunRuntimeProfile::Throughput.tun_queue_options(mtu);
        assert_eq!(through.inbound_queue_depth, 2048);
        assert_eq!(through.outbound_queue_depth, 8192);
        let mobile = TunRuntimeProfile::Mobile.tun_queue_options(mtu);
        assert_eq!(mobile.inbound_queue_depth, TUN_INBOUND_QUEUE_DEPTH);
        assert_eq!(mobile.outbound_queue_depth, TUN_OUTBOUND_QUEUE_DEPTH);
    }

    #[test]
    fn profile_names_parse() {
        assert_eq!(
            TunRuntimeProfile::parse("mobile-plus"),
            Some(TunRuntimeProfile::MobilePlus)
        );
        assert_eq!(
            TunRuntimeProfile::parse("low_memory"),
            Some(TunRuntimeProfile::LowMemory)
        );
        assert_eq!(TunRuntimeProfile::parse("nope"), None);
    }

    #[test]
    fn dns_limits_scale_with_profile() {
        assert_eq!(
            TunRuntimeProfile::LowMemory
                .dns_limits()
                .max_concurrent_operations,
            8
        );
        assert_eq!(
            TunRuntimeProfile::Throughput
                .dns_limits()
                .max_concurrent_operations,
            64
        );
    }
}

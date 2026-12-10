//! TUN packet I/O for DMcore: bounded queues, the host-fd pump, runtime
//! profiles, flow admission and the smoltcp userspace stack.
//!
//! The crate is the single home for everything the TUN inbound touches:
//!
//! * [`TunEndpoint`] — the two bounded packet queues (host <-> stack) plus
//!   every counter the FFI `XrayTunStats` struct exposes and the seven
//!   diagnostic event queues.
//! * [`TunMtu`] / [`supported_tun_mtu`] — the 1280..=9000 link MTU.
//! * [`TunRuntimeProfile`] — per-profile queue/bridge/DNS sizing.
//! * [`TunFdRuntime`] — the unix fd pump (borrowed or owned fd, RawIp or
//!   DarwinUtun framing).
//! * [`TunAdmissionPolicy`] — the host admit/deny callback engine (four
//!   workers, 64-deep queue, timeout, fail-open).
//! * [`TunStack`] — the smoltcp userspace stack (TCP through smoltcp, UDP
//!   and ICMP at the packet level).
//!
//! `xray-core-rs` owns the flow-bridging on top of this crate (dial-out,
//! routing, DNS anchor, fake IP, backpressure) and re-exports the TUN
//! types its own API used to define (`TunRuntimeProfile`, `TunMtu`,
//! `TunFdConfig`, `TunFdRuntime`, `TunAdmissionPolicy`, `TunFlow`,
//! `TunFlowAdmission`). `xray-ffi` maps its C ABI onto the same types.

pub mod admission;
pub mod endpoint;
pub mod fd;
pub mod mtu;
pub mod profile;
pub mod stack;

pub use admission::{TunAdmissionPolicy, TunFlow, TunFlowAdmission, UdpDenyCache, UdpFlowKey};
pub use endpoint::{
    TunConfig, TunEndpoint, TunError, TunStats, TunTcpBufferState, TunTcpFlowSummaryEvent,
    TunTcpOpenErrorEvent, TunTcpRemoteWriteSlowEvent, TunTcpSlowFlowEvent, TunTcpSlowFlowKind,
    TunUdpQuicBlockedEvent, TunUdpResponseGapEvent, TunUdpSlowFlowEvent,
};
pub use fd::{EncodedPacket, TunFdClosePolicy, TunFdConfig, TunFdPacketFormat, TunFdRuntime};
pub use mtu::{supported_tun_mtu, TunMtu, TunMtuError, TUN_MTU_DEFAULT, TUN_MTU_MAX, TUN_MTU_MIN};
pub use profile::{
    DnsBootstrapMode, DnsRuntimeLimits, TunQueueOptions, TunRuntimeProfile,
    TUN_INBOUND_QUEUE_DEPTH, TUN_OUTBOUND_QUEUE_DEPTH,
};
pub use stack::{
    build_udp_packet, icmp_echo_reply, icmp_packet_too_big_reply, icmp_port_unreachable_reply,
    supported_packet, valid_tun_ip_packet, PacketDevice, TunPacketOutcome, TunSocketHandle,
    TunStack, TunStackConfig, TunStackError, TunStackEvent, UdpTunPacket, TUN_CLIENT_IPV4,
    TUN_DNS_ANCHOR,
};

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

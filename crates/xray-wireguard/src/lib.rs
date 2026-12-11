//! WireGuard client transport and an independently bounded userspace IP interface.
//!
//! DMcore 0.11.0 (clean-room rewrite). The device is gotatun — the vendored
//! boringtun lineage (`vendor/gotatun`, `gotatun::device::DeviceBuilder`) —
//! over a smoltcp userspace TCP/IP stack (`stack.rs`), with protected
//! carrier sockets (`io.rs`) and a bare-stack interface (`netstack.rs`).
//!
//! # New surface (this wave)
//!
//! * [`Config`] / [`DeviceConfig`] (`config.rs`) — config-time validation:
//!   MTU clamped to 1280..=1420, `settings.reserved` gated to empty or
//!   `[0, 0, 0]`, peer/endpoint/allowed-IP checks with field-naming errors.
//! * [`AmneziaConfig`] (`amnezia.rs`) — AmneziaWG 3.1 config surface:
//!   junk packets / junk prefixes / magic headers, validated at config
//!   time and honoured by the vendored gotatun engine (see
//!   `vendor/gotatun/src/noise/amnezia.rs`).
//! * [`WireGuardDns`] (`dns.rs`) — DNS for destinations inside the tunnel
//!   (UDP/53 with TCP fallback, 1 s re-sends, 256-entry cache).
//! * [`WireguardRebindRegistry`] / [`rebind_wireguard`] (`rebind.rs`) —
//!   network-change rebind: fresh protected carrier sockets, sessions
//!   retained (FFI `xray_core_rebind_wireguard`).
//!
//! # Kept engine files
//!
//! `client.rs`, `stack.rs`, `io.rs` and `netstack.rs` are the previous
//! generation's gotatun/smoltcp machinery, carried over unchanged: the
//! rewrite in this wave covers the config/DNS/Amnezia/rebind surface
//! around them, not a from-scratch re-implementation of the packet stack
//! (52k lines of smoltcp state machine). A full stack rewrite is a
//! separate stage; these files' public API is unchanged, so the new
//! surface above composes with them as written.

mod amnezia;
mod client;
mod config;
mod dns;
mod io;
mod netstack;
mod rebind;
mod stack;

pub use amnezia::{AmneziaConfig, AmneziaError};
pub use client::{Client, Error, TcpStream, UdpSession};
/// Alias matching the crate's role in docs and in the core runtime.
pub use client::Client as WireGuardClient;
pub use config::{
    clamp_mtu, Config, ConfigError, DeviceConfig, ReservedBytes, PeerConfig,
    AMNEZIA_DEFAULT_MTU, DEFAULT_MTU, DEFAULT_REMOTE_DNS, MAX_ALLOWED_IPS_TOTAL, MAX_MTU,
    MAX_PEERS, MIN_MTU,
};
pub use dns::{DnsError, WireGuardDns, MAX_CACHE_ENTRIES, MAX_TTL_SECS, NEGATIVE_TTL_SECS};
pub use netstack::{Netstack, NetstackPackets};
pub use rebind::{rebind_wireguard, WireguardRebindRegistry};

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

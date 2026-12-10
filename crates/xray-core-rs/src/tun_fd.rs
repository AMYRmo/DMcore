//! TUN fd pump: the core-side glue for a host-owned TUN file
//! descriptor.
//!
//! The pump itself lives in `xray-tun` ([`TunFdRuntime`]): it reads
//! packets off the borrowed/owned fd and pushes them into the endpoint,
//! and writes endpoint packets back to the fd. This module re-exports
//! the `xray-tun` fd types (the CLI and FFI import them from
//! `xray-core-rs`, per the TUN wave's handoff) and provides the one
//! core-side helper: starting the pump against the core's TUN endpoint.

pub use xray_tun::{
    EncodedPacket, TunFdClosePolicy, TunFdConfig, TunFdPacketFormat, TunFdRuntime,
};

use std::sync::Arc;

use xray_tun::TunEndpoint;

/// Starts the fd pump for `config` against the core's TUN endpoint.
/// Returns the runtime, which stops the pump when dropped.
pub fn start_tun_fd_runtime(
    config: TunFdConfig,
    tun: Arc<TunEndpoint>,
) -> std::io::Result<TunFdRuntime> {
    TunFdRuntime::start(config, tun)
}

/// The packet format names the FFI/CLI accept for `TunFdConfig`.
pub fn parse_tun_fd_packet_format(name: &str) -> Option<TunFdPacketFormat> {
    TunFdPacketFormat::parse(name)
}

/// The close-policy names the FFI/CLI accept for `TunFdConfig`.
pub fn parse_tun_fd_close_policy(name: &str) -> Option<TunFdClosePolicy> {
    TunFdClosePolicy::parse(name)
}

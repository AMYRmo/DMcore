//! TUN flow admission: the core-side glue for the host admit/deny
//! callback.
//!
//! The policy engine lives in `xray-tun` ([`TunAdmissionPolicy`]): four
//! workers, a 64-deep queue, a 1..=5000 ms decision timeout, fail-open on
//! timeout/queue-full/shutdown. This module re-exports the `xray-tun`
//! admission types (the FFI imports `TunAdmissionPolicy` from
//! `xray-core-rs`, per the TUN wave's handoff) and documents the
//! contract the core's TUN driver upholds:
//!
//! * every new TCP/UDP flow is asked about exactly once, with the
//!   original application tuple (before FakeDNS restoration);
//! * a denied TCP flow is reset at once; a denied UDP flow is remembered
//!   in the deny cache for 60 s of idleness ([`UdpDenyCache`]);
//! * the callback must return promptly and must never call core
//!   lifecycle methods (it runs on the policy worker pool).

pub use xray_tun::{TunAdmissionPolicy, TunFlow, TunFlowAdmission, UdpDenyCache, UdpFlowKey};

use std::time::Duration;

/// The FFI contract for the admission timeout: 1..=5000 ms.
pub const TUN_ADMISSION_TIMEOUT_MIN: Duration = Duration::from_millis(1);
pub const TUN_ADMISSION_TIMEOUT_MAX: Duration = Duration::from_secs(5);

/// Builds an admission policy from the FFI's parameters. Returns
/// `None` when the timeout is outside the 1..=5000 ms contract.
pub fn admission_policy(
    callback: std::sync::Arc<dyn TunFlowAdmission>,
    timeout: Duration,
    fail_open: bool,
) -> Option<TunAdmissionPolicy> {
    TunAdmissionPolicy::new(callback, timeout, fail_open).ok()
}

/// Whether a flow with this protocol number goes through admission
/// (TCP 6 and UDP 17 only; ICMP and the rest are answered/dropped at the
/// packet level before admission).
pub fn admission_applies(protocol: u8) -> bool {
    matches!(protocol, 6 | 17)
}

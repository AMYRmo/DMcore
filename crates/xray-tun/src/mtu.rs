//! TUN MTU: the validated link MTU the host's interface and the core agree on.
//!
//! The range is 1280..=9000 on every profile (1280 is the IPv6 minimum link
//! MTU, RFC 8200; 9000 is the jumbo ceiling the FFI header advertises). The
//! default stays 1500. Two operations exist because the two callers need
//! different failure modes:
//!
//! * [`TunMtu::new`] rejects out-of-range values — a host must never run with
//!   an MTU other than the one it gave its interface (`VpnService.Builder`
//!   `setMtu`, `NEPacketTunnelNetworkSettings.mtu`).
//! * [`supported_tun_mtu`] clamps — the `supportedTunMtu` path the app calls
//!   before it builds the interface, where a clamped answer is more useful
//!   than an error.
//!
//! A TUN inbound's JSON `settings.mtu` is not used; the MTU comes from the
//! host through the FFI `xray_core_set_tun_mtu` call (ABI 1.16), the CLI
//! `--mtu` flag, or the `XRAY_TUN_MTU` environment variable (audit-1029
//! m33), and lands here.

use thiserror::Error;

/// The IPv6 minimum link MTU (RFC 8200).
pub const TUN_MTU_MIN: u32 = 1280;
/// The jumbo ceiling the FFI header advertises.
pub const TUN_MTU_MAX: u32 = 9000;
/// The default on every profile.
pub const TUN_MTU_DEFAULT: u32 = 1500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("TUN MTU {0} is outside {min}..={max}", min = TUN_MTU_MIN, max = TUN_MTU_MAX)]
pub struct TunMtuError(pub u32);

/// MTU of the TUN link, validated to [`TUN_MTU_MIN`]..=[`TUN_MTU_MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunMtu(u16);

impl Default for TunMtu {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl TunMtu {
    pub const MIN: u32 = TUN_MTU_MIN;
    pub const MAX: u32 = TUN_MTU_MAX;
    pub const DEFAULT: Self = Self(TUN_MTU_DEFAULT as u16);

    /// Rejects values outside `MIN..=MAX` instead of clamping them, so a
    /// host never runs with an MTU other than the one it gave its interface.
    pub fn new(mtu: u32) -> Result<Self, TunMtuError> {
        if !(Self::MIN..=Self::MAX).contains(&mtu) {
            return Err(TunMtuError(mtu));
        }
        Ok(Self(mtu as u16))
    }

    pub fn get(self) -> usize {
        usize::from(self.0)
    }
}

/// The MTU the core accepts for a requested value: the request clamped into
/// 1280..=9000. This is the `supportedTunMtu` answer the app calls before it
/// builds its interface; the core itself still validates with
/// [`TunMtu::new`] on the FFI path.
pub fn supported_tun_mtu(requested: u32) -> u32 {
    requested.clamp(TUN_MTU_MIN, TUN_MTU_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtu_validation_rejects_out_of_range() {
        assert!(TunMtu::new(1279).is_err());
        assert!(TunMtu::new(9001).is_err());
        assert_eq!(TunMtu::new(1280).unwrap().get(), 1280);
        assert_eq!(TunMtu::new(9000).unwrap().get(), 9000);
        assert_eq!(TunMtu::default().get(), 1500);
    }

    #[test]
    fn supported_mtu_clamps() {
        assert_eq!(supported_tun_mtu(0), 1280);
        assert_eq!(supported_tun_mtu(1500), 1500);
        assert_eq!(supported_tun_mtu(65535), 9000);
    }
}

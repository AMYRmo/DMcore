//! AmneziaWG 3.1 surface for DMcore 0.11.0 — **stage 2, deferred**.
//!
//! AmneziaWG is WireGuard plus header protection (magic headers on the
//! handshake init/response packets) and random junk trailers (junk
//! packets, including under-load junk). ZedSecure's Xray and sing-box
//! both ship it; DMcore's engine (vendored gotatun, the boringtun
//! lineage) has no header-protection or junk-packet support, and neither
//! does the config model — there is no Amnezia field in
//! `WireguardOutboundSettings` today.
//!
//! What this file does, so stage 2 is a wiring job and not a design job:
//!
//! * defines the config-facing shape ([`AmneziaConfig`]) with the
//!   sing-box field names and ranges, validated at config time by
//!   [`AmneziaConfig::validate`];
//! * refuses to run it, loudly, through [`AmneziaError::Unsupported`]
//!   and [`check_engine_support`].
//!
//! [`DeviceConfig::from_settings_with_amnezia`](crate::DeviceConfig::from_settings_with_amnezia)
//! calls this validation and then rejects the config, so an AmneziaWG
//! profile can never silently run as plain WireGuard against an
//! AmneziaWG server (which would fail every handshake with no useful
//! error). When the engine gains header protection, the only change is
//! `check_engine_support` plus the device wiring — the config shape,
//! the parser keys and the validation stay.

use std::fmt;

/// Why an AmneziaWG config cannot run on this core.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AmneziaError {
    /// The engine has no AmneziaWG support at all (stage 2).
    #[error(
        "AmneziaWG is not supported by this core yet: the WireGuard engine (gotatun) has no header protection or junk packets; plain WireGuard cannot speak to an AmneziaWG server"
    )]
    Unsupported,
    /// A single field is out of range; the message names it.
    #[error("AmneziaWG field `{field}` is out of range: {detail}")]
    InvalidField { field: &'static str, detail: String },
}

/// The one error [`check_engine_support`] returns. Kept as a function so
/// call sites do not have to spell the reason twice.
pub fn unsupported_error() -> AmneziaError {
    AmneziaError::Unsupported
}

/// AmneziaWG 3.1 parameters, sing-box field names.
///
/// * `junk_packet_count` (`Jc`): junk packets sent before the handshake.
/// * `junk_packet_min_size` / `junk_packet_max_size` (`Jmin`/`Jmax`):
///   junk packet size range.
/// * `init_packet_junk_size` (`S1`) / `response_packet_junk_size`
///   (`S2`): junk bytes appended to the handshake init / response.
/// * `init_packet_magic_header` /
///   `response_packet_magic_header`: magic headers the peer checks on
///   the handshake init / response; `underload_packet_magic_header` is
///   checked on under-load junk packets.
///
/// All sizes are bytes; all magic headers are 32-bit values. Zero
/// counts/sizes disable that piece, exactly as in sing-box.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AmneziaConfig {
    pub junk_packet_count: u8,
    pub junk_packet_min_size: u16,
    pub junk_packet_max_size: u16,
    pub init_packet_junk_size: u16,
    pub response_packet_junk_size: u16,
    pub init_packet_magic_header: u32,
    pub response_packet_magic_header: u32,
    pub underload_packet_junk_size: u16,
    pub underload_packet_magic_header: u32,
}

impl AmneziaConfig {
    /// Validate the field ranges. This does NOT make the config
    /// runnable — see [`check_engine_support`].
    pub fn validate(&self) -> Result<(), crate::ConfigError> {
        let bad = |field: &'static str, detail: String| crate::ConfigError::AmneziaUnsupported {
            detail: AmneziaError::InvalidField { field, detail }.to_string(),
        };
        if self.junk_packet_count > 32 {
            return Err(bad(
                "junk_packet_count",
                "must be 0..=32".to_owned(),
            ));
        }
        if self.junk_packet_min_size > self.junk_packet_max_size {
            return Err(bad(
                "junk_packet_min_size",
                "must not exceed junk_packet_max_size".to_owned(),
            ));
        }
        if self.junk_packet_max_size > 1280 {
            return Err(bad(
                "junk_packet_max_size",
                "must be 0..=1280".to_owned(),
            ));
        }
        for (field, size) in [
            ("init_packet_junk_size", self.init_packet_junk_size),
            ("response_packet_junk_size", self.response_packet_junk_size),
            ("underload_packet_junk_size", self.underload_packet_junk_size),
        ] {
            if size > 1280 {
                return Err(bad(field, "must be 0..=1280".to_owned()));
            }
        }
        Ok(())
    }

    /// Whether this config changes anything at all (any non-zero field).
    pub fn is_active(&self) -> bool {
        *self != Self::default()
    }
}

/// Whether the running engine can honour an AmneziaWG config.
///
/// Always `Err(Unsupported)` in stage 1: gotatun implements plain
/// WireGuard only. Stage 2 replaces this with the real capability check
/// when header protection lands.
pub fn check_engine_support() -> Result<(), AmneziaError> {
    Err(AmneziaError::Unsupported)
}

impl fmt::Display for AmneziaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AmneziaConfig")
            .field("junk_packet_count", &self.junk_packet_count)
            .field(
                "junk_packet_size",
                &(self.junk_packet_min_size, self.junk_packet_max_size),
            )
            .field("init_packet_junk_size", &self.init_packet_junk_size)
            .field(
                "response_packet_junk_size",
                &self.response_packet_junk_size,
            )
            .field(
                "underload_packet_junk_size",
                &self.underload_packet_junk_size,
            )
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_has_no_amnezia_support() {
        assert_eq!(
            check_engine_support().unwrap_err(),
            AmneziaError::Unsupported
        );
    }

    #[test]
    fn field_ranges_are_checked() {
        let mut config = AmneziaConfig {
            junk_packet_count: 33,
            ..AmneziaConfig::default()
        };
        assert!(config.validate().is_err());
        config = AmneziaConfig {
            junk_packet_min_size: 100,
            junk_packet_max_size: 50,
            ..AmneziaConfig::default()
        };
        assert!(config.validate().is_err());
        assert!(AmneziaConfig::default().validate().is_ok());
    }
}

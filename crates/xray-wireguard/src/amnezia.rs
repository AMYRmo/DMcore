//! AmneziaWG 3.1 surface for DMcore 0.11.3.
//!
//! AmneziaWG is WireGuard plus header protection (magic headers on the
//! handshake init/response/cookie/data packets) and random junk
//! prefixes (junk packets, including the pre-handshake junk train).
//! The engine is the vendored gotatun (`vendor/gotatun`, the boringtun
//! lineage): `gotatun::noise::amnezia::AmneziaParams` does the
//! datagram framing at the UDP boundary, and this file is the
//! config-facing shape that feeds it.
//!
//! Wire format (amnezia-vpn/amneziawg-go + docs.amnezia.org): `S1`–
//! `S4` are random-byte **prefixes** (`len(init) = 148 + S1`, ...);
//! `H1`–`H4` **replace** the 4-byte little-endian message-type field
//! and are ranges (a random value per packet, any value in the range
//! accepted on receipt). `Jc` junk packets (random sizes `Jmin..=
//! Jmax`) go out before every handshake initiation. `H3`/`S3` cover
//! the cookie reply (sing-box calls them the "underload" header/junk
//! size). Both sides configure the same values.
//!
//! Not represented here (no engine support, the parser rejects or
//! warns about them): `I1`–`I5` signature packets, the 3.1
//! `HeaderProtectionKey` ChaCha20 header protection, content padding,
//! custom timings, random trailers, `DisableCookies`.

use std::fmt;

use gotatun::noise::amnezia::{AmneziaParams as GotatunParams, MagicHeaderRange};
use xray_config::{WireguardAmneziaSettings, WireguardMagicHeader};

/// Why an AmneziaWG config is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AmneziaError {
    /// A single field is out of range; the message names it.
    #[error("AmneziaWG field `{field}` is out of range: {detail}")]
    InvalidField { field: &'static str, detail: String },
}

/// AmneziaWG 3.1 parameters, sing-box field names.
///
/// * `junk_packet_count` (`Jc`): junk packets sent before the handshake.
/// * `junk_packet_min_size` / `junk_packet_max_size` (`Jmin`/`Jmax`):
///   junk packet size range.
/// * `init_packet_junk_size` (`S1`) / `response_packet_junk_size`
///   (`S2`) / `cookie_packet_junk_size` (`S3`) /
///   `transport_packet_junk_size` (`S4`): random-byte prefixes.
/// * `init_packet_magic_header` (`H1`) /
///   `response_packet_magic_header` (`H2`) /
///   `cookie_packet_magic_header` (`H3`, "underload") /
///   `transport_packet_magic_header` (`H4`): magic header ranges the
///   peer checks on each packet type; a range is disabled when unset
///   (`0-0`) or exactly the standard type value (`H1 = 1`, ...).
///
/// All sizes are bytes. Zero counts/sizes disable that piece, exactly
/// as in sing-box.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AmneziaConfig {
    pub junk_packet_count: u8,
    pub junk_packet_min_size: u16,
    pub junk_packet_max_size: u16,
    pub init_packet_junk_size: u16,
    pub response_packet_junk_size: u16,
    pub cookie_packet_junk_size: u16,
    pub transport_packet_junk_size: u16,
    pub init_packet_magic_header: WireguardMagicHeader,
    pub response_packet_magic_header: WireguardMagicHeader,
    pub cookie_packet_magic_header: WireguardMagicHeader,
    pub transport_packet_magic_header: WireguardMagicHeader,
}

impl AmneziaConfig {
    /// Validate the field ranges.
    pub fn validate(&self) -> Result<(), crate::ConfigError> {
        let bad = |field: &'static str, detail: String| crate::ConfigError::AmneziaInvalid {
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
        if self.junk_packet_count > 0 && self.junk_packet_max_size == 0 {
            return Err(bad(
                "junk_packet_count",
                "needs junk_packet_max_size > 0".to_owned(),
            ));
        }
        for (field, size) in [
            ("init_packet_junk_size", self.init_packet_junk_size),
            ("response_packet_junk_size", self.response_packet_junk_size),
            ("cookie_packet_junk_size", self.cookie_packet_junk_size),
            (
                "transport_packet_junk_size",
                self.transport_packet_junk_size,
            ),
        ] {
            if size > 1280 {
                return Err(bad(field, "must be 0..=1280".to_owned()));
            }
        }
        // Active magic-header ranges must be pairwise disjoint and
        // must not contain another message type's standard value, or
        // the receiver could not tell the packet types apart.
        let headers = [
            (
                "init_packet_magic_header",
                self.init_packet_magic_header,
                1u32,
            ),
            (
                "response_packet_magic_header",
                self.response_packet_magic_header,
                2u32,
            ),
            (
                "cookie_packet_magic_header",
                self.cookie_packet_magic_header,
                3u32,
            ),
            (
                "transport_packet_magic_header",
                self.transport_packet_magic_header,
                4u32,
            ),
        ];
        for &(field, header, standard) in headers.iter() {
            if header.start > header.end {
                return Err(bad(field, "range start must not exceed end".to_owned()));
            }
            if header.is_disabled(standard) {
                continue;
            }
            for other in [1u32, 2, 3, 4] {
                if other != standard && header.accepts(other, standard) {
                    return Err(bad(
                        field,
                        format!("range must not contain the standard type value {other}"),
                    ));
                }
            }
        }
        for (i, (field_a, header_a, standard_a)) in headers.iter().enumerate() {
            if header_a.is_disabled(*standard_a) {
                continue;
            }
            for (field_b, header_b, standard_b) in headers.iter().skip(i + 1) {
                if header_b.is_disabled(*standard_b) {
                    continue;
                }
                if header_a.start <= header_b.end && header_b.start <= header_a.end {
                    return Err(bad(
                        field_a,
                        format!("range overlaps {field_b}; magic-header ranges must not overlap"),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Whether this config changes anything at all (any non-zero field
    /// or active header range).
    pub fn is_active(&self) -> bool {
        (self.junk_packet_count > 0 && self.junk_packet_max_size > 0)
            || self.init_packet_junk_size > 0
            || self.response_packet_junk_size > 0
            || self.cookie_packet_junk_size > 0
            || self.transport_packet_junk_size > 0
            || !self.init_packet_magic_header.is_disabled(1)
            || !self.response_packet_magic_header.is_disabled(2)
            || !self.cookie_packet_magic_header.is_disabled(3)
            || !self.transport_packet_magic_header.is_disabled(4)
    }

    /// The gotatun framing parameters for this config.
    pub fn to_gotatun_params(&self) -> GotatunParams {
        GotatunParams {
            junk_packet_count: self.junk_packet_count,
            junk_packet_min_size: self.junk_packet_min_size,
            junk_packet_max_size: self.junk_packet_max_size,
            init_packet_junk_size: self.init_packet_junk_size,
            response_packet_junk_size: self.response_packet_junk_size,
            cookie_packet_junk_size: self.cookie_packet_junk_size,
            transport_packet_junk_size: self.transport_packet_junk_size,
            init_packet_magic_header: MagicHeaderRange {
                start: self.init_packet_magic_header.start,
                end: self.init_packet_magic_header.end,
            },
            response_packet_magic_header: MagicHeaderRange {
                start: self.response_packet_magic_header.start,
                end: self.response_packet_magic_header.end,
            },
            cookie_packet_magic_header: MagicHeaderRange {
                start: self.cookie_packet_magic_header.start,
                end: self.cookie_packet_magic_header.end,
            },
            transport_packet_magic_header: MagicHeaderRange {
                start: self.transport_packet_magic_header.start,
                end: self.transport_packet_magic_header.end,
            },
        }
    }
}

impl From<&WireguardAmneziaSettings> for AmneziaConfig {
    fn from(settings: &WireguardAmneziaSettings) -> Self {
        Self {
            junk_packet_count: settings.junk_packet_count,
            junk_packet_min_size: settings.junk_packet_min_size,
            junk_packet_max_size: settings.junk_packet_max_size,
            init_packet_junk_size: settings.init_packet_junk_size,
            response_packet_junk_size: settings.response_packet_junk_size,
            cookie_packet_junk_size: settings.cookie_packet_junk_size,
            transport_packet_junk_size: settings.transport_packet_junk_size,
            init_packet_magic_header: settings.init_packet_magic_header,
            response_packet_magic_header: settings.response_packet_magic_header,
            cookie_packet_magic_header: settings.cookie_packet_magic_header,
            transport_packet_magic_header: settings.transport_packet_magic_header,
        }
    }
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
            .field("response_packet_junk_size", &self.response_packet_junk_size)
            .field("cookie_packet_junk_size", &self.cookie_packet_junk_size)
            .field(
                "transport_packet_junk_size",
                &self.transport_packet_junk_size,
            )
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn active_config() -> AmneziaConfig {
        AmneziaConfig {
            junk_packet_count: 4,
            junk_packet_min_size: 10,
            junk_packet_max_size: 50,
            init_packet_junk_size: 15,
            response_packet_junk_size: 18,
            cookie_packet_junk_size: 13,
            transport_packet_junk_size: 9,
            init_packet_magic_header: WireguardMagicHeader {
                start: 1111111,
                end: 1111119,
            },
            response_packet_magic_header: WireguardMagicHeader::single(2222222),
            cookie_packet_magic_header: WireguardMagicHeader::single(3333333),
            transport_packet_magic_header: WireguardMagicHeader::single(4444444),
        }
    }

    #[test]
    fn active_config_validates_and_converts() {
        let config = active_config();
        assert!(config.validate().is_ok());
        assert!(config.is_active());
        let params = config.to_gotatun_params();
        assert!(params.is_active());
        assert_eq!(params.junk_packet_count, 4);
        assert_eq!(params.init_packet_magic_header.start, 1111111);
        assert_eq!(params.init_packet_magic_header.end, 1111119);
        assert_eq!(params.transport_packet_junk_size, 9);
    }

    #[test]
    fn default_config_is_plain_wireguard() {
        let config = AmneziaConfig::default();
        assert!(config.validate().is_ok());
        assert!(!config.is_active());
        assert!(!config.to_gotatun_params().is_active());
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
        config = AmneziaConfig {
            junk_packet_count: 4,
            junk_packet_max_size: 0,
            ..AmneziaConfig::default()
        };
        assert!(config.validate().is_err());
        config = AmneziaConfig {
            transport_packet_junk_size: 1281,
            ..AmneziaConfig::default()
        };
        assert!(config.validate().is_err());
        assert!(AmneziaConfig::default().validate().is_ok());
    }

    #[test]
    fn header_ranges_must_not_overlap_or_cover_standards() {
        let mut config = active_config();
        config.response_packet_magic_header = WireguardMagicHeader {
            start: 1111115,
            end: 1111120,
        };
        assert!(config.validate().is_err());
        config = active_config();
        config.init_packet_magic_header = WireguardMagicHeader { start: 1, end: 100 };
        assert!(config.validate().is_err());
        // Disabled headers (standard values, or unset) are fine.
        config = active_config();
        config.init_packet_magic_header = WireguardMagicHeader::single(1);
        config.response_packet_magic_header = WireguardMagicHeader::single(2);
        config.cookie_packet_magic_header = WireguardMagicHeader::single(3);
        config.transport_packet_magic_header = WireguardMagicHeader::single(4);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn from_model_settings_round_trips() {
        let settings = WireguardAmneziaSettings {
            junk_packet_count: 4,
            junk_packet_min_size: 10,
            junk_packet_max_size: 50,
            init_packet_junk_size: 15,
            response_packet_junk_size: 18,
            cookie_packet_junk_size: 13,
            transport_packet_junk_size: 9,
            init_packet_magic_header: WireguardMagicHeader {
                start: 1111111,
                end: 1111119,
            },
            response_packet_magic_header: WireguardMagicHeader::single(2222222),
            cookie_packet_magic_header: WireguardMagicHeader::single(3333333),
            transport_packet_magic_header: WireguardMagicHeader::single(4444444),
        };
        assert_eq!(AmneziaConfig::from(&settings), active_config());
    }
}

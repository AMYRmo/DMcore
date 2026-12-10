//! Outbound protocol implementations for DMcore 0.11.0 (clean-room rewrite).
//!
//! Each protocol lives in one flat file and exposes its wire codec plus an
//! [`Outbound`] implementation. The core runtime owns dialing, transports
//! (TCP/TLS/REALITY/WS/gRPC/XHTTP), routing, Mux pools and DNS; it hands an
//! already-established carrier stream to [`Outbound::wrap`], which performs
//! only the protocol handshake/framing for one target.
//!
//! The modules `aead`, `erase` and `record_buffer` are the shared bounded
//! record helpers the codecs build on. `hysteria`, `inbound`, `mux`,
//! `reverse` and `wireguard` are not part of this wave and are re-exported
//! unchanged. `outbound` and `shadowsocks2022` are thin compatibility shims
//! over the new flat `socks`/`http`/`shadowsocks` modules so existing
//! `xray_proxy::outbound::…` and `xray_proxy::shadowsocks2022::…` paths keep
//! working.

mod aead;
mod erase;
mod record_buffer;

pub mod go_url;

pub mod hysteria;
pub mod inbound;
pub mod mux;
pub mod reverse;
pub mod wireguard;

pub mod blackhole;
pub mod dns;
pub mod freedom;
pub mod http;
pub mod loopback;
pub mod shadowsocks;
pub mod shadowsocks2022;
pub mod socks;
pub mod trojan;
pub mod vless;
pub mod vmess;

pub mod outbound;

use std::{
    future::Future,
    io,
    net::IpAddr,
    pin::Pin,
};

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use xray_routing::TargetAddr;

/// A byte stream usable as a carrier: async read + write, `Unpin` so it can
/// be pinned by value. (`Unpin` is not an auto trait, so it cannot sit in a
/// `dyn` bound list directly — this trait carries it instead.)
pub trait TransportStream: AsyncRead + AsyncWrite + Unpin {}
impl<T: AsyncRead + AsyncWrite + Unpin> TransportStream for T {}

/// A boxed carrier / protocol stream: any async byte stream the core hands
/// out or takes back.
pub type BoxedStream = Pin<Box<dyn TransportStream + Send>>;

/// What secures the carrier under a protocol outbound. The core runtime
/// supplies this from `streamSettings.security`; the proxy layer never
/// guesses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierSecurity {
    /// No TLS, no REALITY, no encryption on the carrier.
    None,
    Tls,
    Reality,
}

/// A configuration-time failure of an outbound. These are raised by the
/// `…Outbound::new` constructors — never at core start and never mid-dial —
/// and name the field that must change.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OutboundError {
    #[error(
        "{protocol} server address is public but the outbound has no TLS, REALITY or VLESS encryption; use TLS, REALITY or encryption, or a private/loopback address"
    )]
    PlaintextPublicServer { protocol: &'static str },
    #[error("unsupported {protocol} flow {flow:?}; expected empty, xtls-rprx-vision or xtls-rprx-vision-udp443")]
    InvalidFlow {
        protocol: &'static str,
        flow: String,
    },
    #[error("unsupported method {method:?}; expected one of: {accepted}")]
    InvalidMethod { method: String, accepted: &'static str },
    #[error("invalid VLESS encryption value for field `encryption`: {detail}")]
    InvalidEncryption { detail: String },
    #[error("{protocol} server address is invalid: {detail}")]
    InvalidServer {
        protocol: &'static str,
        detail: String,
    },
    #[error("{protocol} does not support mux, but mux is enabled")]
    MuxUnsupported { protocol: &'static str },
    #[error("{protocol} with xtls-rprx-vision requires mux.concurrency < 0 (TCP mux is refused for Vision)")]
    MuxVision { protocol: &'static str },
    #[error("{protocol} does not carry {what}")]
    Unsupported {
        protocol: &'static str,
        what: &'static str,
    },
}

/// The uniform outbound interface the core runtime calls.
///
/// Implementations must be cheap to construct (validation happens in `new`,
/// not here) and must never dial: `carrier` is already connected to the
/// outbound's server. `wrap` performs the protocol handshake for `target`
/// and returns the stream the relay reads/writes.
///
/// Outbounds that never wrap a carrier — `blackhole`, `loopback`, `dns` —
/// return an [`io::Error`] from `wrap`; the core must special-case them
/// before dialing, exactly as it does today.
pub trait Outbound: Send + Sync {
    /// The outbound's config tag (unique per core).
    fn tag(&self) -> &str;
    /// The Xray protocol name, e.g. `"vless"`.
    fn protocol(&self) -> &'static str;
    /// Whether the core may multiplex several sessions over one carrier
    /// connection of this outbound (Mux/XUDP pools).
    fn supports_mux(&self) -> bool {
        false
    }
    /// Whether the outbound carries UDP natively (not via Mux/XUDP).
    fn supports_udp(&self) -> bool {
        false
    }
    /// Validate the configured TCP Mux concurrency for this outbound.
    /// `concurrency` is the raw `mux.concurrency` value; a negative value
    /// disables TCP multiplexing. The default rejects mux for outbounds
    /// that do not support it and accepts it otherwise.
    fn check_mux(&self, tcp_concurrency: i16) -> Result<(), OutboundError> {
        if tcp_concurrency >= 0 && !self.supports_mux() {
            return Err(OutboundError::MuxUnsupported {
                protocol: self.protocol(),
            });
        }
        Ok(())
    }
    /// Wrap `carrier` for `target`. The returned future is boxed so the
    /// trait stays object-safe: the core dispatches through
    /// `Box<dyn Outbound>`.
    fn wrap<'a>(
        &'a self,
        carrier: BoxedStream,
        target: &'a xray_routing::Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send + 'a>>;
}

/// Whether a plaintext (unsecured) server address may be used at all.
///
/// Mirrors Xray-core v26.10.31's exemption set (see
/// `docs/config-compatibility.md`): private, loopback and link-local IPs,
/// plus the exempt domain suffixes and dotless ASCII hostnames. Anything
/// else is public and must be reached over TLS, REALITY or VLESS
/// encryption. Callers pass the *configured server* address, never the
/// destination.
pub fn plaintext_server_allowed(addr: &TargetAddr) -> bool {
    match addr {
        TargetAddr::Ip(ip) => ip_is_exempt(*ip),
        TargetAddr::Domain(domain) => domain_is_exempt(domain),
    }
}

/// Reject a plaintext VLESS/Trojan server at config time. `encrypted`
/// covers VLESS `encryption` (any non-`none` value); Trojan has no
/// encryption, so callers pass `false`.
pub fn check_plaintext_gate(
    protocol: &'static str,
    addr: &TargetAddr,
    security: CarrierSecurity,
    encrypted: bool,
) -> Result<(), OutboundError> {
    if security != CarrierSecurity::None || encrypted {
        return Ok(());
    }
    if plaintext_server_allowed(addr) {
        return Ok(());
    }
    Err(OutboundError::PlaintextPublicServer { protocol })
}

fn ip_is_exempt(ip: IpAddr) -> bool {
    // Exactly Xray-core v26.10.31's set: 10/8, 172.16/12, 192.168/16,
    // fc00::/7, 127/8, ::1, 169.254/16, fe80::/10. The shared (100.64/10),
    // benchmarking, documentation, reserved, multicast and unspecified
    // ranges that v26.10.21 also exempted are NOT exempt here.
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || (ip.segments()[0] & 0xfe00) == 0xfc00
                || (ip.segments()[0] & 0xffc0) == 0xfe80
                || ip.to_ipv4_mapped().is_some_and(|v4| {
                    v4.is_private() || v4.is_loopback() || v4.is_link_local()
                })
        }
    }
}

/// Exempt domains from the compat doc: `lan`, `localdomain`, `example`,
/// `invalid`, `localhost`, `test`, `local`, `home.arpa`, `internal`
/// (including subdomains), plus a valid dotless ASCII hostname label.
fn domain_is_exempt(domain: &str) -> bool {
    let name = domain.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        return false;
    }
    const SUFFIXES: [&str; 9] = [
        "lan",
        "localdomain",
        "example",
        "invalid",
        "localhost",
        "test",
        "local",
        "home.arpa",
        "internal",
    ];
    if SUFFIXES.iter().any(|suffix| {
        name == *suffix || name.ends_with(&format!(".{suffix}"))
    }) {
        return true;
    }
    // A dotless ASCII hostname label (letters, digits, hyphen; not empty,
    // not starting/ending with a hyphen).
    !name.contains('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// The configured server address must be an IP literal or a 1..=255 byte
/// domain without whitespace or controls. Brackets around an IPv6 literal
/// are removed before the check, matching Xray address normalization.
pub fn validate_server_address(
    protocol: &'static str,
    addr: &TargetAddr,
) -> Result<(), OutboundError> {
    match addr {
        TargetAddr::Ip(_) => Ok(()),
        TargetAddr::Domain(domain) => {
            let domain = domain.strip_prefix('[').and_then(|d| d.strip_suffix(']')).unwrap_or(domain);
            if domain.is_empty()
                || domain.len() > 255
                || domain.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(OutboundError::InvalidServer {
                    protocol,
                    detail: "domain must contain 1..=255 bytes without whitespace or controls"
                        .to_owned(),
                });
            }
            Ok(())
        }
    }
}

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

//! Hysteria2 outbound for DMcore 0.11.0 (clean-room rewrite).
//!
//! This is the proxy half of Hysteria2. It validates the config, owns
//! the dial budget and the stream limits, and implements the proxy
//! [`Outbound`] trait — but it does **not** own the QUIC connection.
//!
//! # Why the session lives outside this crate
//!
//! `xray-transport` already owns the authenticated Hysteria2 client
//! (`xray_transport::hysteria::HysteriaClient`: QUIC dial, HTTP/3 auth
//! with the `auth` credential, salamander/gecko carriers, UDP-hop,
//! brutal/BBR congestion) and `xray-transport` depends on `xray-proxy`
//! for the wire codecs in this directory — so this crate cannot depend
//! on `xray-transport` back (a dependency cycle). The session is
//! therefore supplied by the core runtime through the [`HysteriaSession`]
//! trait, which the core implements over the transport client. The
//! proxy owns everything that does not need the socket: config
//! validation, the dial budget, the limits, and the [`Outbound`]
//! surface the core dispatches through.
//!
//! # Carrier note
//!
//! Hysteria2's carrier is its own QUIC connection, not a byte stream
//! the core dials first. [`Hysteria2Outbound::wrap`] therefore ignores
//! the `carrier` argument (the core must not pre-dial TCP for this
//! outbound — special-case it like `blackhole`/`loopback`/`dns`) and
//! opens a TCP stream over the attached session instead. Use
//! [`Hysteria2Outbound::open_tcp`] / [`Hysteria2Outbound::open_udp`]
//! directly when the core already holds the outbound.
//!
//! # Config shape (from the config crate; this file takes primitives)
//!
//! * `settings`: `address` + `port`, `version` must be `2`.
//! * `streamSettings.hysteriaSettings`: `auth` — the credential field.
//!   It is `auth`, **not** `password`: the panel rejects a `password`
//!   key, and so does this constructor.
//! * `streamSettings.finalmask.udp`: one `salamander` mask (password
//!   4..=4096 bytes); its `packetSize` selects gecko when its upper
//!   bound is positive (`1 <= from <= to <= 2048`). UDP-hop
//!   (`udphop`) is carried as [`UdpHop`] when the stream carries it —
//!   the hopping itself runs in the transport carrier.
//! * TLS with ALPN `h3` is required by the config parser; this crate
//!   does not re-check the security layer.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use thiserror::Error;
use xray_routing::{Network, Target, TargetAddr};
use zeroize::Zeroizing;

use crate::{validate_server_address, BoxedStream, Outbound};

/// Total Hysteria dial budget: all server-address attempts together
/// get at most 10 s (compat doc, "Hysteria last-address dial").
pub const HYSTERIA_DIAL_BUDGET: Duration = Duration::from_secs(10);
/// Most time the last address may take: the remainder of the 10 s
/// budget, capped at 8 s.
pub const HYSTERIA_LAST_ADDRESS_MAX_BUDGET: Duration = Duration::from_secs(8);
/// Longest `hysteriaSettings.auth` value, UTF-8 bytes.
pub const MAX_AUTH_LENGTH: usize = 4096;
/// Salamander password bounds, UTF-8 bytes.
pub const SALAMANDER_PASSWORD_MIN: usize = 4;
pub const SALAMANDER_PASSWORD_MAX: usize = 4096;
/// Gecko `packetSize` bounds.
pub const GECKO_PACKET_SIZE_MIN: u32 = 1;
pub const GECKO_PACKET_SIZE_MAX: u32 = 2048;

/// A config-time Hysteria2 failure. Every variant names the field that
/// must change; the message is safe to show to the user.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HysteriaConfigError {
    #[error("settings.version must be 2 for Hysteria2, got {version}")]
    InvalidVersion { version: i64 },
    #[error("settings.address is invalid: {detail}")]
    InvalidServer { detail: String },
    #[error("settings.port must be nonzero")]
    InvalidPort,
    #[error("hysteriaSettings.auth must contain 1..=4096 UTF-8 bytes without control characters")]
    InvalidAuth,
    #[error("finalmask.udp salamander password must contain 4..=4096 UTF-8 bytes")]
    InvalidSalamander,
    #[error("finalmask.udp salamander packetSize (gecko) bounds must satisfy 1 <= from <= to <= 2048, got {from}..={to}")]
    InvalidGecko { from: u32, to: u32 },
    #[error("finalmask.udp udphop is invalid: {detail}")]
    InvalidUdpHop { detail: String },
    #[error("Hysteria stream limits require TCP 1..=256 and UDP 1..=128, got TCP {tcp} UDP {udp}")]
    InvalidLimits { tcp: u32, udp: u32 },
}

/// Stream limits for one Hysteria2 outbound (FFI
/// `xray_core_set_hysteria_stream_limits`, ABI 1.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HysteriaStreamLimits {
    pub max_tcp_streams: u32,
    pub max_udp_sessions: u32,
}

impl Default for HysteriaStreamLimits {
    fn default() -> Self {
        Self {
            max_tcp_streams: 64,
            max_udp_sessions: 32,
        }
    }
}

impl HysteriaStreamLimits {
    pub fn new(max_tcp_streams: u32, max_udp_sessions: u32) -> Result<Self, HysteriaConfigError> {
        if !(1..=256).contains(&max_tcp_streams) || !(1..=128).contains(&max_udp_sessions) {
            return Err(HysteriaConfigError::InvalidLimits {
                tcp: max_tcp_streams,
                udp: max_udp_sessions,
            });
        }
        Ok(Self {
            max_tcp_streams,
            max_udp_sessions,
        })
    }
}

/// Port-hopping (`udphop` mask) carried from `finalmask.udp`.
///
/// The transport carrier performs the hops; this struct only validates
/// the shape at config time and carries it to the session constructor.
/// `ports` preserves order and duplicate weights; `interval` is the
/// hop interval range in milliseconds. `local` / `remote` are the
/// `intervalLocal` / `intervalRemote` modes; `remote_once` is
/// `perConnRemote` (first remote address drawn once per connection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpHop {
    pub ports: Vec<u16>,
    pub interval_from_ms: u32,
    pub interval_to_ms: u32,
    pub local: bool,
    pub remote: bool,
    pub remote_once: bool,
}

impl UdpHop {
    pub fn new(
        ports: Vec<u16>,
        interval_from_ms: u32,
        interval_to_ms: u32,
        local: bool,
        remote: bool,
        remote_once: bool,
    ) -> Result<Self, HysteriaConfigError> {
        if ports.is_empty() {
            return Err(HysteriaConfigError::InvalidUdpHop {
                detail: "udphop remotePorts must not be empty".to_owned(),
            });
        }
        if interval_from_ms == 0 || interval_from_ms > interval_to_ms {
            return Err(HysteriaConfigError::InvalidUdpHop {
                detail: "udphop interval must satisfy 0 < from <= to (milliseconds)".to_owned(),
            });
        }
        if !local && !remote && !remote_once {
            return Err(HysteriaConfigError::InvalidUdpHop {
                detail: "udphop mode must select intervalLocal, intervalRemote or perConnRemote"
                    .to_owned(),
            });
        }
        Ok(Self {
            ports,
            interval_from_ms,
            interval_to_ms,
            local,
            remote,
            remote_once,
        })
    }
}

/// The budget the last server address gets: the remainder of the 10 s
/// dial budget, capped at 8 s. `elapsed` is the time the earlier
/// attempts already consumed.
pub fn last_address_budget(elapsed: Duration) -> Duration {
    HYSTERIA_DIAL_BUDGET
        .saturating_sub(elapsed)
        .min(HYSTERIA_LAST_ADDRESS_MAX_BUDGET)
}

/// A sequential dial plan over the resolved server addresses.
///
/// Earlier attempts may consume up to the whole remaining budget; the
/// plan stops when the 10 s budget is exhausted. The last address gets
/// [`last_address_budget`] — the remainder, max 8 s. The core drives
/// this when it dials the transport client: one attempt per
/// [`DialPlan::next`], in order.
#[derive(Debug, Clone)]
pub struct DialPlan {
    candidates: Vec<SocketAddr>,
    index: usize,
    started: Instant,
}

impl DialPlan {
    pub fn new(candidates: Vec<SocketAddr>) -> Self {
        Self {
            candidates,
            index: 0,
            started: Instant::now(),
        }
    }

    /// Time spent on earlier attempts.
    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    /// Whether the 10 s budget is exhausted.
    pub fn is_exhausted(&self) -> bool {
        self.elapsed() >= HYSTERIA_DIAL_BUDGET || self.index >= self.candidates.len()
    }

    /// The next candidate and its budget, or `None` when the plan is
    /// done (no candidates left, or the budget is exhausted).
    pub fn next(&mut self) -> Option<(SocketAddr, Duration)> {
        if self.index >= self.candidates.len() {
            return None;
        }
        let elapsed = self.elapsed();
        if elapsed >= HYSTERIA_DIAL_BUDGET {
            return None;
        }
        let last = self.index + 1 == self.candidates.len();
        let budget = if last {
            last_address_budget(elapsed)
        } else {
            HYSTERIA_DIAL_BUDGET.saturating_sub(elapsed)
        };
        let candidate = self.candidates[self.index];
        self.index += 1;
        Some((candidate, budget))
    }
}

/// One UDP session over a Hysteria2 connection, as the core exposes it
/// to the relay. Implemented by the core-runtime wave over
/// `xray_transport::hysteria::HysteriaUdpSession`.
pub trait HysteriaUdp: Send + Sync {
    fn session_id(&self) -> u32;
    fn send(
        &self,
        target: &Target,
        payload: &[u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>>;
    fn recv(&self) -> Pin<Box<dyn Future<Output = io::Result<(Target, Vec<u8>)>> + Send + '_>>;
    fn close(&self);
}

/// The live QUIC session one [`Hysteria2Outbound`] opens streams over.
///
/// Implemented by the core-runtime wave over
/// `xray_transport::hysteria::HysteriaClient` (which owns the QUIC
/// connection, the HTTP/3 auth handshake, the carriers and the rebind
/// driver). The proxy never dials: it only asks this trait for streams.
pub trait HysteriaSession: Send + Sync {
    /// Open one TCP stream to `target` over the authenticated
    /// connection (Hysteria TCP request/response framing included).
    fn open_tcp(
        &self,
        target: &Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send + '_>>;
    /// Open one UDP session over the authenticated connection.
    fn open_udp(&self) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn HysteriaUdp>>> + Send + '_>>;
    /// Queue a fresh protected carrier socket, retaining QUIC/TCP/UDP
    /// state and the remote address. Returns whether the live session
    /// accepted the request (the FFI `rebind_hysteria` path).
    fn rebind(&self) -> bool;
    /// Whether the session is still usable.
    fn is_live(&self) -> bool;
}

/// A Hysteria2 outbound: config-validated, session-attached by the core.
pub struct Hysteria2Outbound {
    tag: String,
    server: TargetAddr,
    port: u16,
    auth: Zeroizing<String>,
    salamander: Option<Arc<Zeroizing<String>>>,
    gecko: Option<(u16, u16)>,
    udp_hop: Option<UdpHop>,
    limits: HysteriaStreamLimits,
    session: Mutex<Option<Arc<dyn HysteriaSession>>>,
}

impl std::fmt::Debug for Hysteria2Outbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2Outbound")
            .field("tag", &self.tag)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("auth", &"<redacted>")
            .field("salamander", &self.salamander.is_some())
            .field("gecko", &self.gecko)
            .field("udp_hop", &self.udp_hop)
            .field("limits", &self.limits)
            .field("live", &self.is_live())
            .finish_non_exhaustive()
    }
}

impl Hysteria2Outbound {
    /// Build and validate at config time. `version` is
    /// `settings.version` (and `hysteriaSettings.version` — both must
    /// be 2; the config parser already checks both, this is the second
    /// gate). `auth` is `hysteriaSettings.auth`. `salamander` is the
    /// `finalmask.udp` salamander password, if any; `gecko` is its
    /// `packetSize` as `(from, to)` when its upper bound is positive.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        port: u16,
        version: i64,
        auth: &str,
        salamander: Option<&str>,
        gecko: Option<(u32, u32)>,
        udp_hop: Option<UdpHop>,
        limits: HysteriaStreamLimits,
    ) -> Result<Self, HysteriaConfigError> {
        if version != 2 {
            return Err(HysteriaConfigError::InvalidVersion { version });
        }
        validate_server_address("hysteria2", &server).map_err(|e| {
            HysteriaConfigError::InvalidServer {
                detail: e.to_string(),
            }
        })?;
        if port == 0 {
            return Err(HysteriaConfigError::InvalidPort);
        }
        if auth.is_empty()
            || auth.len() > MAX_AUTH_LENGTH
            || auth.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(HysteriaConfigError::InvalidAuth);
        }
        let salamander = match salamander {
            None => None,
            Some(password) => {
                if !(SALAMANDER_PASSWORD_MIN..=SALAMANDER_PASSWORD_MAX).contains(&password.len()) {
                    return Err(HysteriaConfigError::InvalidSalamander);
                }
                Some(Arc::new(Zeroizing::new(password.to_owned())))
            }
        };
        let gecko = match gecko {
            None => None,
            Some((from, to)) => {
                if from < GECKO_PACKET_SIZE_MIN
                    || from > to
                    || to > GECKO_PACKET_SIZE_MAX
                {
                    return Err(HysteriaConfigError::InvalidGecko { from, to });
                }
                Some((
                    u16::try_from(from).map_err(|_| HysteriaConfigError::InvalidGecko { from, to })?,
                    u16::try_from(to).map_err(|_| HysteriaConfigError::InvalidGecko { from, to })?,
                ))
            }
        };
        Ok(Self {
            tag: tag.into(),
            server,
            port,
            auth: Zeroizing::new(auth.to_owned()),
            salamander,
            gecko,
            udp_hop,
            limits,
            session: Mutex::new(None),
        })
    }

    /// The auth credential (never logged; the core passes it to the
    /// transport client, which marks the header sensitive).
    pub fn auth(&self) -> &str {
        &self.auth
    }

    /// The server as a [`Target`] (TCP network; the QUIC dial uses it).
    pub fn server_target(&self) -> Target {
        Target::new(self.server.clone(), self.port, Network::Tcp)
    }

    /// Whether a salamander mask is configured.
    pub fn has_salamander(&self) -> bool {
        self.salamander.is_some()
    }

    /// The gecko `packetSize` range, when salamander selects gecko.
    pub fn gecko_packet_size(&self) -> Option<(u16, u16)> {
        self.gecko
    }

    /// The UDP-hop config, when the stream carries one.
    pub fn udp_hop(&self) -> Option<&UdpHop> {
        self.udp_hop.as_ref()
    }

    /// The stream limits for this outbound.
    pub fn limits(&self) -> HysteriaStreamLimits {
        self.limits
    }

    /// Replace the stream limits (the core applies the FFI
    /// `xray_core_set_hysteria_stream_limits` values here before the
    /// session is built).
    pub fn set_limits(&mut self, limits: HysteriaStreamLimits) {
        self.limits = limits;
    }

    /// Attach the live QUIC session the core dialed for this outbound
    /// (using [`DialPlan`] over the resolved server addresses). Replaces
    /// any previous session; the old one is dropped by the core.
    pub fn attach_session(&self, session: Arc<dyn HysteriaSession>) {
        *self.session.lock().unwrap_or_else(|e| e.into_inner()) = Some(session);
    }

    /// Detach the session (the core calls this when it closes or
    /// re-dials the outbound).
    pub fn detach_session(&self) {
        *self.session.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Whether a live session is attached.
    pub fn is_live(&self) -> bool {
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|session| session.is_live())
    }

    /// Queue a carrier-socket rebind on the attached session: fresh
    /// protected carrier sockets, QUIC/TCP/UDP state retained (the FFI
    /// `rebind_hysteria` path). Returns whether the live session
    /// accepted the request.
    pub fn rebind(&self) -> bool {
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|session| session.rebind())
    }

    /// Open one TCP stream to `target` over the attached session.
    pub fn open_tcp<'a>(
        &'a self,
        target: &'a Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send + 'a>> {
        Box::pin(async move {
            let session = self
                .session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotConnected,
                        "Hysteria2 outbound has no live session",
                    )
                })?;
            session.open_tcp(target).await
        })
    }

    /// Open one UDP session over the attached session.
    pub fn open_udp<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn HysteriaUdp>>> + Send + 'a>> {
        Box::pin(async move {
            let session = self
                .session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotConnected,
                        "Hysteria2 outbound has no live session",
                    )
                })?;
            session.open_udp().await
        })
    }
}

impl Outbound for Hysteria2Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &'static str {
        "hysteria2"
    }

    fn supports_mux(&self) -> bool {
        false
    }

    fn supports_udp(&self) -> bool {
        true
    }

    /// Open a TCP stream over the attached session. The `carrier`
    /// argument is ignored: Hysteria2 dials its own QUIC carrier, so
    /// the core must not pre-dial a TCP carrier for this outbound. When
    /// no session is attached this returns `NotConnected` — the core
    /// must attach one (dialed with [`DialPlan`]) before relaying.
    fn wrap<'a>(
        &'a self,
        _carrier: BoxedStream,
        target: &'a xray_routing::Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send + 'a>> {
        self.open_tcp(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> TargetAddr {
        TargetAddr::Domain("example.com".into())
    }

    #[test]
    fn version_must_be_two() {
        let err = Hysteria2Outbound::new(
            "hy2",
            target(),
            443,
            1,
            "secret",
            None,
            None,
            None,
            HysteriaStreamLimits::default(),
        )
        .unwrap_err();
        assert_eq!(err, HysteriaConfigError::InvalidVersion { version: 1 });
    }

    #[test]
    fn auth_is_required_and_bounded() {
        assert!(matches!(
            Hysteria2Outbound::new(
                "hy2",
                target(),
                443,
                2,
                "",
                None,
                None,
                None,
                HysteriaStreamLimits::default(),
            )
            .unwrap_err(),
            HysteriaConfigError::InvalidAuth
        ));
        assert!(matches!(
            Hysteria2Outbound::new(
                "hy2",
                target(),
                443,
                2,
                "bad\n",
                None,
                None,
                None,
                HysteriaStreamLimits::default(),
            )
            .unwrap_err(),
            HysteriaConfigError::InvalidAuth
        ));
    }

    #[test]
    fn gecko_bounds_are_checked() {
        assert!(matches!(
            Hysteria2Outbound::new(
                "hy2",
                target(),
                443,
                2,
                "secret",
                Some("salamander-password"),
                Some((0, 100)),
                None,
                HysteriaStreamLimits::default(),
            )
            .unwrap_err(),
            HysteriaConfigError::InvalidGecko { from: 0, to: 100 }
        ));
        let outbound = Hysteria2Outbound::new(
            "hy2",
            target(),
            443,
            2,
            "secret",
            Some("salamander-password"),
            Some((64, 512)),
            None,
            HysteriaStreamLimits::default(),
        )
        .unwrap();
        assert_eq!(outbound.gecko_packet_size(), Some((64, 512)));
        assert!(outbound.has_salamander());
    }

    #[test]
    fn limits_are_checked() {
        assert!(HysteriaStreamLimits::new(0, 32).is_err());
        assert!(HysteriaStreamLimits::new(64, 129).is_err());
        assert_eq!(
            HysteriaStreamLimits::new(64, 32).unwrap(),
            HysteriaStreamLimits::default()
        );
    }

    #[test]
    fn last_address_gets_remainder_capped_at_eight_seconds() {
        assert_eq!(
            last_address_budget(Duration::from_secs(0)),
            Duration::from_secs(8)
        );
        assert_eq!(
            last_address_budget(Duration::from_secs(1)),
            Duration::from_secs(8)
        );
        assert_eq!(
            last_address_budget(Duration::from_secs(2)),
            Duration::from_secs(8)
        );
        assert_eq!(
            last_address_budget(Duration::from_secs(3)),
            Duration::from_secs(7)
        );
        assert_eq!(
            last_address_budget(Duration::from_secs(9)),
            Duration::from_secs(1)
        );
        assert_eq!(
            last_address_budget(Duration::from_secs(10)),
            Duration::ZERO
        );
        assert_eq!(
            last_address_budget(Duration::from_secs(30)),
            Duration::ZERO
        );
    }

    #[test]
    fn dial_plan_spends_the_budget() {
        let addrs: Vec<SocketAddr> = vec![
            "127.0.0.1:443".parse().unwrap(),
            "127.0.0.2:443".parse().unwrap(),
        ];
        let mut plan = DialPlan::new(addrs);
        let (first, first_budget) = plan.next().unwrap();
        assert_eq!(first.ip().to_string(), "127.0.0.1");
        assert!(first_budget <= HYSTERIA_DIAL_BUDGET);
        let (last, last_budget) = plan.next().unwrap();
        assert_eq!(last.ip().to_string(), "127.0.0.2");
        assert!(last_budget <= HYSTERIA_LAST_ADDRESS_MAX_BUDGET);
        assert!(plan.next().is_none());
    }
}

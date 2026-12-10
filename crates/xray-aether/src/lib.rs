// Aether merge — DMcore 0.11.0 (PLAN.md §11).
//
// AGPL-3.0 CONSEQUENCE, READ FIRST: this crate drives the vendored Aether
// crate (`vendor/aether`, CluvexStudio/Aether tag v2.4.0, commit d58f9d56,
// license AGPL-3.0-only). Merging Aether's code into DMcore makes the
// combined core AGPL-3.0. DMcore's own license is pending (its LICENSE file
// was deleted at Amir's order, their own license to come later) — the AGPL
// fact stands regardless, and this crate declares AGPL-3.0-only in its
// Cargo.toml for that reason.
//
// What this crate is: a thin, safe Rust wrapper over Aether's own C API
// (`aether::ffi`, 19 `aether_*` functions). It does NOT re-implement WARP.
// The app used to spawn Aether as a separate OS process (`libaether.so`)
// and drive it with CLI argv + stdout grepping; this crate drives the same
// code in-process instead:
//
// - [`Session`] — one WARP session from the app's argv-equivalent
//   [`settings::Settings`] (or from a raw argv array, exactly what the app
//   already builds in `AetherArgs.kt`), with start / poll / cancel / free.
//   One session at a time: Aether's `run_with` sets process-global env vars
//   from its argv, so a second concurrent session would fight the first.
// - [`register`] — `--register` as a non-tunnel job (all/wg/masque/
//   gool-classic/mim/gool) that verifies the identity files it was asked
//   for, in the app's layout under `<filesDir>/aether/`.
// - [`identity`] — identity open/summary without a tunnel, plus endpoint
//   scan and single-endpoint verify/tunnel as jobs.
// - [`events`] — structured [`events::AetherEvent`]s (Psiphon ready,
//   Tor/Psiphon ended, exit-location change, no-ECH-key stop) classified
//   from Aether's own log lines, replacing the app's stdout grepping.
// - Panic isolation: every call into the vendored crate goes through
//   [`bridge`], which wraps it in `catch_unwind` — a WARP panic is
//   reported as [`AetherError::Panic`], it never unwinds into the caller
//   and never kills the whole core.
//
// What stays OUT of this crate (stage 1, by decision):
// - Psiphon (`libpsiphon-tunnel-core.so`) and lyrebird are Go programs.
//   They stay sidecars, spawned by the vendored Aether core exactly as
//   before (`AETHER_PSIPHON_BIN`, `AETHER_TOR_PT`); this crate only passes
//   their paths through in the argv.
// - Zero Trust is deferred: the app exposes none of it. The vendored
//   crate's team FFI functions are re-exposed through [`bridge`] so the
//   surface is not silently lost, but nothing in this crate calls them.
//
// Identity files keep the app's layout (`aether.toml`, `masque.toml`,
// `masque-secondary.toml`, `wg.toml`, `wg-secondary.toml`,
// `masque-gool.toml` under `<filesDir>/aether/`). Losing them would
// re-register every device with Cloudflare (rate limits), so this crate
// never deletes or rewrites them — registration only adds missing ones.

pub mod bridge;
pub mod events;
pub mod identity;
pub mod register;
pub mod session;
pub mod settings;

pub use events::{drain_events, install_event_log, AetherEvent};
pub use identity::{Identity, IdentitySummary};
pub use register::{register_blocking, register_start, register_wait, IdentityFiles, RegisterKind, RegisterOutcome, RegisterRequest};
pub use session::{Job, JobState, Session};
pub use settings::{Fingerprint, IpVersion, Noize, Protocol, ScanMode, Settings, TorBridges, Carrier};

use std::fmt;

/// The Aether release this crate vendors.
pub const AETHER_VERSION: &str = "2.4.0";
/// The upstream commit the vendored tag points at.
pub const AETHER_UPSTREAM_COMMIT: &str = "d58f9d56";
/// The app's Aether SOCKS listen port (AetherArgs.kt `SOCKS_PORT`).
pub const DEFAULT_SOCKS_PORT: u16 = 10829;
/// The secondary-socks inbound is always the listen port + this offset.
pub const SECONDARY_SOCKS_OFFSET: u16 = 3;
/// MASQUE SNI default, verified in upstream (`quic.rs`, `DEFAULT_MASQUE_SNI`).
/// It is `www.cloudflare.com`, NOT `chatgpt.com` (that default lives in
/// PattNG's MASQUE *editor*, not in Aether).
pub const DEFAULT_MASQUE_SNI: &str = "www.cloudflare.com";
/// The line Aether logs (tls.rs `NO_ECH_KEY`) when ECH is on but no ECH key
/// could be fetched, so the handshake must not go ahead in the clear.
/// See [`AetherError::is_no_ech_key`].
pub const NO_ECH_KEY: &str = "ECH is on but there is no ECH key to offer";

/// What can go wrong in this crate. Messages come from the vendored core
/// where one applies, so they stay useful in the app's log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AetherError {
    /// A caller argument is missing, malformed, or out of range.
    InvalidArgument(String),
    /// A job, identity, or session id the core has never seen.
    NotFound(String),
    /// The vendored core reported a failure (message included verbatim).
    Core(String),
    /// The vendored core panicked. The panic was caught at the boundary;
    /// the rest of DMcore is unaffected.
    Panic,
}

impl AetherError {
    /// True when this error is the core refusing to handshake in the clear
    /// because no ECH key could be fetched. The app treats this as a
    /// distinct stop reason (it used to grep the same line from stdout).
    pub fn is_no_ech_key(&self) -> bool {
        match self {
            AetherError::Core(message) => message.contains(NO_ECH_KEY),
            _ => false,
        }
    }
}

impl fmt::Display for AetherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AetherError::InvalidArgument(message) => write!(f, "invalid argument: {message}"),
            AetherError::NotFound(message) => write!(f, "not found: {message}"),
            AetherError::Core(message) => write!(f, "{message}"),
            AetherError::Panic => write!(f, "the aether core panicked"),
        }
    }
}

impl std::error::Error for AetherError {}

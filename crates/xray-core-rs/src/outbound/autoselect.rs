//! DMcore: the `autoselect` outbound — a group of member outbounds that sends
//! every connection through the healthiest member, fails over without the
//! client noticing, and keeps probing the members so the next choice is ready
//! before it is needed.
//!
//! Clean-room reimplementation (v0.11.0) of CluvexStudio/Xray-core
//! `proxy/autoselect` (`group.go`, `member.go`, `monitor.go`, `status.go`,
//! `settings.go`, `conn.go`), with the policy numbers, the selection
//! hysteresis and the status JSON shape kept identical so the app can read
//! the core the way ZedSecure reads its core. DMcore 1.0.25 deltas kept:
//! `FAILOVER_DWELL` (10 s) and pin-respecting recovery.
//!
//! What v0.11.0 adds over the v1 port (the three `conn.go` pieces the old
//! port deliberately skipped):
//! - **Hedged racing:** [`AutoselectGroup::dial_plan`] derives a hedge delay
//!   from the selected member's typical delay; the dial path may start a
//!   second attempt on the next member after that delay, gated by a token
//!   bucket (4/s, burst 8, [`AutoselectGroup::try_take_hedge_token`]). The
//!   loser is recorded as [`Outcome::Slow`] — a soft penalty, never a
//!   suspect trigger.
//! - **Transparent retry with client-data replay:** [`ReplayBuffer`] holds
//!   up to `maxReplayBytes` (64 KiB) of client bytes; [`classify_first_payload`]
//!   decides whether the buffered first payload is replay-safe (empty, a TLS
//!   ClientHello, a DNS query, a QUIC long-header packet — upstream `conn.go`
//!   `classifyPayload`). Only replay-safe
//!   payloads may be retried onto another member.
//! - **Stall interrupt:** the group tracks live connections
//!   ([`AutoselectGroup::register_connection`] / `note_connection_rx` /
//!   `unregister_connection`); [`AutoselectGroup::stalled_connection_ids`]
//!   lists the connections that received nothing for [`STALLED_AFTER`] on a
//!   dead member, so the runtime can cut them when `interruptStalled` is on.
//!   Connections with recent data are left alone, and switching itself never
//!   closes a working connection.
//!
//! What this file does NOT own (other waves / existing files):
//! - The probe loop lives in `crate::health` (`run_autoselect_monitor`): it
//!   calls [`AutoselectGroup::due_probes`], runs the probe (primary URL, then
//!   the fallback URL once on failure), and folds the result back with
//!   [`AutoselectGroup::record_probe`]. `Core::start` spawns one monitor per
//!   group.
//! - The FFI surface (`autoselectStatusJson` / `autoselectPin` /
//!   `autoselectNetworkChanged`) lives in `crate::xray_ffi` via
//!   `Core::autoselect_status_json` / `autoselect_pin` /
//!   `autoselect_network_changed`, which call [`AutoselectGroup::status_json`],
//!   [`AutoselectGroup::pin`] and [`AutoselectGroup::network_changed`].
//! - The dial path (`open_autoselect_tcp_stream` in `outbound.rs`) uses
//!   [`AutoselectGroup::plan`] / [`AutoselectGroup::dial_plan`] and feeds
//!   outcomes back with [`AutoselectGroup::record_outcome`]. Wiring the
//!   hedge race, the replay buffer and the stall cut into that dial path is
//!   the runtime wave's job; this file exposes the policy for it.
//! - `connections` in the status JSON reports the live connections actually
//!   registered with this group (see above). It reads 0 until the runtime
//!   wires `register_connection` into the dial path.

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::Rng;
use tokio::sync::Notify;
use xray_config::AutoselectOutboundSettings;
use xray_routing::{Network, Target};

// Defaults, mirroring Go `settings.go`.
pub const DEFAULT_PROBE_URL: &str = "https://www.gstatic.com/generate_204";
pub const DEFAULT_FALLBACK_PROBE_URL: &str = "https://cp.cloudflare.com/generate_204";
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_ACTIVE_INTERVAL: Duration = Duration::from_secs(30);
pub const DEFAULT_STANDBY_INTERVAL: Duration = Duration::from_secs(120);
pub const DEFAULT_STANDBY_COUNT: i32 = 2;
pub const DEFAULT_SWEEP_INTERVAL: Duration = Duration::from_secs(600);
pub const DEFAULT_IDLE_AFTER: Duration = Duration::from_secs(180);
pub const DEFAULT_SWITCH_RATIO_PERMILLE: u32 = 300;
pub const DEFAULT_SWITCH_MIN_GAIN: Duration = Duration::from_millis(60);
pub const DEFAULT_MIN_DWELL: Duration = Duration::from_secs(60);
/// Formerly the cap on recovery switches. F8: recovery only replaces a
/// dead selection, so it can never churn a working one, and it is no
/// longer gated by this dwell. Kept for API/test compatibility.
pub const RECOVERY_DWELL: Duration = Duration::from_secs(3);
/// Failover switches (a live member dying) are capped at one per
/// FAILOVER_DWELL (1.0.25 failover-storm fix); startup grace is exempt.
pub const FAILOVER_DWELL: Duration = Duration::from_secs(10);
pub const DEFAULT_MAX_ATTEMPTS: i32 = 3;
pub const DEFAULT_MAX_REPLAY_BYTES: i32 = 64 * 1024;
pub const DEFAULT_CONCURRENCY: i32 = 8;
pub const STARTUP_GRACE: Duration = Duration::from_secs(20);
pub const FAILURE_WINDOW: Duration = Duration::from_secs(30);
pub const SUSPECT_RECHECK: Duration = Duration::from_millis(1500);
pub const STALE_AFTER: Duration = Duration::from_secs(15 * 60);
pub const DELAY_SAMPLES: usize = 6;
pub const OUTCOME_SAMPLES: usize = 12;
pub const OUTCOME_LIFETIME: Duration = Duration::from_secs(5 * 60);
pub const EVENTS_KEPT: usize = 16;
pub const STALLED_AFTER: Duration = Duration::from_secs(8);
pub const MONITOR_TICK: Duration = Duration::from_millis(500);
pub const DEAD_BACKOFF: [Duration; 6] = [
    Duration::from_secs(15),
    Duration::from_secs(30),
    Duration::from_secs(60),
    Duration::from_secs(120),
    Duration::from_secs(300),
    Duration::from_secs(600),
];
pub const ALL_DOWN_BACKOFF: [Duration; 4] = [
    Duration::from_secs(5),
    Duration::from_secs(10),
    Duration::from_secs(20),
    Duration::from_secs(30),
];
pub const REASON_STARTUP: &str = "startup";
pub const REASON_FAILOVER: &str = "failover";
pub const REASON_FASTER: &str = "faster";
pub const REASON_PINNED: &str = "pinned";
pub const REASON_RECOVERED: &str = "recovered";

/// Hedged racing, mirroring Go `conn.go`: at most this many hedge attempts
/// per second, sustained, with a burst allowance.
pub const HEDGE_RATE_PER_SEC: f64 = 4.0;
pub const HEDGE_BURST: f64 = 8.0;
/// Attempt budget when nothing is measured yet (Go: 5 s default).
pub const DEFAULT_ATTEMPT_BUDGET: Duration = Duration::from_secs(5);
/// Hedge delay when nothing is measured yet (Go: 1.5 s default).
pub const DEFAULT_HEDGE_DELAY: Duration = Duration::from_millis(1500);
/// Hedge delay = clamp(typical delay + 300 ms, 700 ms, 3 s); if it reaches
/// the attempt budget, half the budget is used instead.
pub const HEDGE_DELAY_MIN: Duration = Duration::from_millis(700);
pub const HEDGE_DELAY_MAX: Duration = Duration::from_secs(3);
pub const HEDGE_DELAY_EXTRA: Duration = Duration::from_millis(300);
/// Derived attempt budget = clamp(2.5 x typical delay + 1 s, 2.5 s, 8 s).
pub const ATTEMPT_BUDGET_MIN: Duration = Duration::from_millis(2500);
pub const ATTEMPT_BUDGET_MAX: Duration = Duration::from_secs(8);

/// Effective settings, every default applied — mirrors Go `newSettings`.
/// A zero/absent config value means "use the built-in default".
#[derive(Debug, Clone)]
pub struct AutoselectSettings {
    pub outbounds: Vec<String>,
    pub selector: Vec<String>,
    pub probe_url: String,
    pub fallback_probe_url: String,
    pub probe_timeout: Duration,
    pub active_interval: Duration,
    pub standby_interval: Duration,
    pub standby_count: i32,
    pub sweep_interval: Duration,
    pub idle_after: Duration,
    pub switch_ratio_permille: u32,
    pub switch_min_gain: Duration,
    pub min_dwell: Duration,
    pub retry: bool,
    pub max_attempts: i32,
    pub max_replay_bytes: i32,
    pub attempt_budget: Duration,
    pub initial: String,
    pub interrupt_stalled: bool,
    pub concurrency: i32,
}

impl AutoselectSettings {
    pub fn from_config(cfg: &AutoselectOutboundSettings) -> Self {
        let ms = |d: Duration, def: Duration| if d.is_zero() { def } else { d };
        let switch_ratio_permille =
            if cfg.switch_ratio_permille == 0 || cfg.switch_ratio_permille >= 1000 {
                DEFAULT_SWITCH_RATIO_PERMILLE
            } else {
                cfg.switch_ratio_permille
            };
        Self {
            outbounds: cfg.outbounds.clone(),
            selector: cfg.selector.clone(),
            probe_url: if cfg.probe_url.is_empty() {
                DEFAULT_PROBE_URL.to_owned()
            } else {
                cfg.probe_url.clone()
            },
            fallback_probe_url: if cfg.fallback_probe_url.is_empty() {
                DEFAULT_FALLBACK_PROBE_URL.to_owned()
            } else {
                cfg.fallback_probe_url.clone()
            },
            probe_timeout: ms(cfg.probe_timeout, DEFAULT_PROBE_TIMEOUT),
            active_interval: ms(cfg.active_interval, DEFAULT_ACTIVE_INTERVAL),
            standby_interval: ms(cfg.standby_interval, DEFAULT_STANDBY_INTERVAL),
            standby_count: if cfg.standby_count <= 0 {
                DEFAULT_STANDBY_COUNT
            } else {
                cfg.standby_count
            },
            sweep_interval: ms(cfg.sweep_interval, DEFAULT_SWEEP_INTERVAL),
            idle_after: ms(cfg.idle_after, DEFAULT_IDLE_AFTER),
            switch_ratio_permille,
            switch_min_gain: ms(cfg.switch_min_gain, DEFAULT_SWITCH_MIN_GAIN),
            min_dwell: ms(cfg.min_dwell, DEFAULT_MIN_DWELL),
            retry: cfg.retry.unwrap_or(true),
            max_attempts: if cfg.max_attempts <= 0 {
                DEFAULT_MAX_ATTEMPTS
            } else {
                cfg.max_attempts
            },
            max_replay_bytes: if cfg.max_replay_bytes <= 0 {
                DEFAULT_MAX_REPLAY_BYTES
            } else {
                cfg.max_replay_bytes
            },
            attempt_budget: cfg.attempt_budget,
            initial: cfg.initial.clone(),
            interrupt_stalled: cfg.interrupt_stalled.unwrap_or(true),
            concurrency: if cfg.concurrency <= 0 {
                DEFAULT_CONCURRENCY
            } else {
                cfg.concurrency
            },
        }
    }

    pub fn switch_ratio(&self) -> f64 {
        self.switch_ratio_permille as f64 / 1000.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberState {
    Unknown,
    Alive,
    Suspect,
    Dead,
}

impl MemberState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Alive => "alive",
            Self::Suspect => "suspect",
            Self::Dead => "dead",
            Self::Unknown => "unknown",
        }
    }
}

/// What one real connection attempt taught us about a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Success,
    /// The member never took the connection.
    DialFailure,
    /// The member took the connection but produced no response in budget.
    Stall,
    /// The member failed after taking the connection.
    Failure,
    /// The member did respond, only later than another member racing it.
    /// A soft signal: it costs score, never health.
    Slow,
}

impl Outcome {
    pub fn hard(&self) -> bool {
        matches!(self, Self::DialFailure | Self::Stall | Self::Failure)
    }

    fn weight(&self) -> f64 {
        match self {
            Self::Success => 0.0,
            Self::Slow => 0.5,
            _ => 1.0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct OutcomeRecord {
    at: Instant,
    weight: f64,
}

/// Whether the first bytes a client sent may be replayed onto another
/// member after a failed attempt (Go `conn.go` payload classification).
/// Only replay-safe payloads are retried; anything else fails the
/// connection rather than risking a half-sent stream on the wrong member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayClass {
    Safe,
    Unsafe,
}

/// Classifies the buffered start of a client stream, mirroring upstream
/// `conn.go` `classifyPayload` (`payloadKind` + `replaySafe`) term for
/// term. Safe — and only safe — are: nothing sent yet (there is nothing to
/// replay), a DNS query (port 53, idempotent whatever the bytes are), a
/// QUIC long-header packet (UDP, long-header bit set, nonzero version:
/// the handshake, which a server always answers), and a TLS ClientHello
/// (record type 0x16, handshake type 0x01 at `head[5]`).
///
/// Everything else is Unsafe — above all plaintext HTTP request lines:
/// upstream classifies ALL plaintext HTTP as Opaque, including the
/// idempotent-looking methods, because a request line may already carry a
/// non-idempotent method (POST/PUT/DELETE/PATCH/CONNECT) or a body; and
/// SOCKS greetings, which carry client state no second member may see.
/// Unsafe payloads (VMess/VLESS/Trojan handshakes and raw streams) must
/// not be replayed blindly onto another member.
pub fn classify_first_payload(data: &[u8], target: &Target) -> ReplayClass {
    if data.is_empty() {
        return ReplayClass::Safe;
    }
    // DNS queries are idempotent and always answered, whatever the bytes.
    if target.port == 53 {
        return ReplayClass::Safe;
    }
    if target.network == Network::Udp {
        // Long header bit set and a non-zero version: an Initial/0-RTT/
        // Handshake packet.
        if data.len() >= 5
            && data[0] & 0x80 != 0
            && (data[1] | data[2] | data[3] | data[4]) != 0
        {
            return ReplayClass::Safe;
        }
        return ReplayClass::Unsafe;
    }
    // TLS record header (type 22 = handshake) followed by handshake
    // type 1 = ClientHello.
    if data.len() >= 6 && data[0] == 0x16 && data[5] == 0x01 {
        return ReplayClass::Safe;
    }
    ReplayClass::Unsafe
}

/// Client bytes buffered so a failed connection can be replayed onto
/// another member. Bounded by `maxReplayBytes`: once a chunk would overflow
/// the buffer the payload stops being replayable (the connection can still
/// finish on its first member, it just cannot move).
#[derive(Debug, Clone)]
pub struct ReplayBuffer {
    cap: usize,
    data: Vec<u8>,
    overflowed: bool,
}

impl ReplayBuffer {
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            data: Vec::new(),
            overflowed: false,
        }
    }

    /// Appends a chunk. Returns false when the chunk would overflow the
    /// buffer — the payload is no longer replayable after that.
    pub fn push(&mut self, chunk: &[u8]) -> bool {
        if self.overflowed {
            return false;
        }
        if self.data.len() + chunk.len() > self.cap {
            self.overflowed = true;
            return false;
        }
        self.data.extend_from_slice(chunk);
        true
    }

    pub fn bytes(&self) -> &[u8] {
        &self.data
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// True only when everything sent so far fits in the buffer and the
    /// first payload is replay-safe for this flow's destination (DNS and
    /// QUIC safety depend on the target — see [`classify_first_payload`]).
    pub fn replayable(&self, target: &Target) -> bool {
        !self.overflowed && classify_first_payload(&self.data, target) == ReplayClass::Safe
    }
}

/// A dial plan: the members to try, in order, plus the hedged-racing
/// policy for the first attempt. Built by [`AutoselectGroup::dial_plan`].
#[derive(Debug, Clone)]
pub struct AttemptPlan {
    /// Member indices, selected first, then fallbacks; at most
    /// `maxAttempts` entries.
    pub steps: Vec<usize>,
    /// Start a second attempt on the next member after this long if the
    /// first has not answered yet.
    pub hedge_delay: Duration,
    /// First-response budget of one attempt.
    pub attempt_budget: Duration,
}

/// Token bucket for hedged attempts: 4/s sustained, burst 8 (Go `conn.go`).
#[derive(Debug)]
struct HedgeBucket {
    tokens: f64,
    last_refill: Instant,
}

impl HedgeBucket {
    fn new(now: Instant) -> Self {
        Self {
            tokens: HEDGE_BURST,
            last_refill: now,
        }
    }

    fn try_take(&mut self, now: Instant) -> bool {
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * HEDGE_RATE_PER_SEC).min(HEDGE_BURST);
        self.last_refill = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn median_ms(ds: &[Duration]) -> f64 {
    let mut v: Vec<f64> = ds.iter().map(|d| d.as_secs_f64() * 1000.0).collect();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = v.len();
    if n == 0 {
        return 0.0;
    }
    if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    }
}

fn mean_abs_dev_ms(ds: &[Duration], center: f64) -> f64 {
    if ds.is_empty() {
        return 0.0;
    }
    let sum: f64 = ds
        .iter()
        .map(|d| (d.as_secs_f64() * 1000.0 - center).abs())
        .sum();
    sum / ds.len() as f64
}

/// Jitters an interval by +/-10% so members do not probe in lockstep.
fn jittered(d: Duration) -> Duration {
    let factor = 1.0 + (rand::thread_rng().gen_range(0.0..1.0) * 0.2 - 0.1);
    d.mul_f64(factor)
}

/// Reduces an error chain to the part that names the cause, like Go's
/// `shortError`: the innermost ` > `-separated segment, package prefixes and
/// retry-helper brackets stripped, capped at 200 chars.
pub fn short_error(err: &str) -> String {
    let parts: Vec<&str> = err.split(" > ").collect();
    let mut s = parts.last().copied().unwrap_or("");
    for part in parts.iter().rev() {
        let p = part.trim();
        if p.is_empty() || p.ends_with("all retry attempts failed") {
            continue;
        }
        s = p;
        break;
    }
    if let Some(i) = s.find(": ") {
        let head = &s[..i];
        if head.contains('/') && !head.contains(' ') {
            s = &s[i + 2..];
        }
    }
    let s = s.strip_prefix('[').unwrap_or(s);
    let s = s.strip_suffix(']').unwrap_or(s);
    if s.len() > 200 {
        // Cut on a char boundary.
        let mut end = 200;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s[..end].to_owned()
    } else {
        s.to_owned()
    }
}

#[derive(Debug, Clone)]
pub struct SwitchEvent {
    pub from: String,
    pub to: String,
    pub reason: &'static str,
    pub at_ms: i64,
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// One member outbound together with everything learned about it.
#[derive(Debug)]
struct Member {
    tag: String,
    order: usize,
    state: MemberState,
    /// Recent successful probe delays, oldest first.
    delays: Vec<Duration>,
    last_delay: Duration,
    last_probe_at: Option<Instant>,
    last_probe_ok_at: Option<Instant>,
    probe_started: Option<Instant>,
    probing: bool,
    next_probe_at: Instant,
    last_success_at: Option<Instant>,
    last_passive_ok: Option<Instant>,
    /// Last sampled downlink counter value; `last_bytes_at` is when it moved.
    counter_value: u64,
    last_bytes_at: Option<Instant>,
    fail_streak: u32,
    probe_fail_streak: u32,
    recent_failures: Vec<Instant>,
    outcomes: Vec<OutcomeRecord>,
    last_error: String,
}

impl Member {
    fn new(tag: String, order: usize, now: Instant) -> Self {
        Self {
            tag,
            order,
            state: MemberState::Unknown,
            delays: Vec::new(),
            last_delay: Duration::ZERO,
            last_probe_at: None,
            last_probe_ok_at: None,
            probe_started: None,
            probing: false,
            next_probe_at: now,
            last_success_at: None,
            last_passive_ok: None,
            counter_value: 0,
            last_bytes_at: None,
            fail_streak: 0,
            probe_fail_streak: 0,
            recent_failures: Vec::new(),
            outcomes: Vec::new(),
            last_error: String::new(),
        }
    }

    fn add_delay(&mut self, d: Duration) {
        self.last_delay = d;
        self.delays.push(d);
        if self.delays.len() > DELAY_SAMPLES {
            let excess = self.delays.len() - DELAY_SAMPLES;
            self.delays.drain(..excess);
        }
    }

    fn push_outcome(&mut self, now: Instant, weight: f64) {
        self.outcomes.push(OutcomeRecord { at: now, weight });
        if self.outcomes.len() > OUTCOME_SAMPLES {
            let excess = self.outcomes.len() - OUTCOME_SAMPLES;
            self.outcomes.drain(..excess);
        }
    }

    /// Records a hard failure; returns how many happened inside the window.
    fn note_hard_failure(&mut self, now: Instant) -> usize {
        self.recent_failures
            .retain(|t| now.duration_since(*t) < FAILURE_WINDOW);
        self.recent_failures.push(now);
        self.recent_failures.len()
    }

    /// Share of recent outcomes that went wrong. Never reaches 1 on thin
    /// evidence: the denominator is at least four.
    fn fail_ratio(&self, now: Instant) -> f64 {
        let mut total: f64 = 0.0;
        let mut bad: f64 = 0.0;
        for o in &self.outcomes {
            if now.duration_since(o.at) > OUTCOME_LIFETIME {
                continue;
            }
            total += 1.0;
            bad += o.weight;
        }
        if total == 0.0 {
            return 0.0;
        }
        bad / total.max(4.0)
    }

    fn typical_delay(&self) -> Duration {
        if self.delays.is_empty() {
            return Duration::ZERO;
        }
        Duration::from_secs_f64(median_ms(&self.delays) / 1000.0)
    }

    fn jitter(&self) -> Duration {
        if self.delays.len() < 2 {
            return Duration::ZERO;
        }
        let med = median_ms(&self.delays);
        Duration::from_secs_f64(mean_abs_dev_ms(&self.delays, med) / 1000.0)
    }

    /// Expected cost, in milliseconds, of the next connection through this
    /// member. `None` when it cannot be ranked at all: dead or never measured.
    fn score(&self, now: Instant) -> Option<f64> {
        if self.state == MemberState::Dead || self.delays.is_empty() {
            return None;
        }
        let med = median_ms(&self.delays);
        let mut s = med + 0.5 * mean_abs_dev_ms(&self.delays, med);
        s += 800.0 * self.fail_ratio(now);
        if self.state == MemberState::Suspect {
            s += 1500.0;
        }
        let mut fresh = self.last_probe_ok_at;
        if let Some(passive) = self.last_passive_ok {
            if fresh.is_none_or(|f| passive > f) {
                fresh = Some(passive);
            }
        }
        if let Some(bytes) = self.last_bytes_at {
            if fresh.is_none_or(|f| bytes > f) {
                fresh = Some(bytes);
            }
        }
        if let Some(fresh) = fresh {
            if now.duration_since(fresh) > STALE_AFTER {
                s += 150.0;
            }
        }
        Some(s)
    }
}

/// One live connection through the group, for the stall interrupt: only
/// its member and the last time it received data matter here.
#[derive(Debug, Clone, Copy)]
struct LiveConnection {
    member: usize,
    last_rx: Instant,
}

struct GroupInner {
    members: Vec<Member>,
    by_tag: HashMap<String, usize>,
    selected: Option<usize>,
    pinned: String,
    grace_start: Instant,
    last_switch: Instant,
    switches: u64,
    events: Vec<SwitchEvent>,
    last_traffic: Option<Instant>,
    idle: bool,
    hedge: HedgeBucket,
    live: HashMap<u64, LiveConnection>,
    next_conn_id: u64,
}

/// The shared brain of one autoselect group: selection policy, member health
/// and status. The dial handles live in the per-network dialers
/// (`AutoselectTcpDialer` / `AutoselectUdpDialer`); this state is what they
/// share, and what the monitor and the FFI read.
pub struct AutoselectGroup {
    pub tag: String,
    pub settings: AutoselectSettings,
    inner: Mutex<GroupInner>,
    notify: Notify,
    /// Monitors sleep on this while the group is idle.
    pub started: AtomicBool,
}

impl std::fmt::Debug for AutoselectGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.lock().unwrap();
        f.debug_struct("AutoselectGroup")
            .field("tag", &self.tag)
            .field(
                "members",
                &inner
                    .members
                    .iter()
                    .map(|m| m.tag.clone())
                    .collect::<Vec<_>>(),
            )
            .field("selected", &inner.selected)
            .field("pinned", &inner.pinned)
            .finish()
    }
}

impl AutoselectGroup {
    pub fn new(tag: String, settings: AutoselectSettings, member_tags: Vec<String>) -> Arc<Self> {
        let now = Instant::now();
        let mut members = Vec::with_capacity(member_tags.len());
        let mut by_tag = HashMap::with_capacity(member_tags.len());
        for (order, tag) in member_tags.into_iter().enumerate() {
            by_tag.insert(tag.clone(), order);
            members.push(Member::new(tag, order, now));
        }
        Arc::new(Self {
            tag,
            settings,
            inner: Mutex::new(GroupInner {
                members,
                by_tag,
                selected: None,
                pinned: String::new(),
                grace_start: now,
                last_switch: now,
                switches: 0,
                events: Vec::new(),
                // Like Go's New(): last traffic is now, so the group probes
                // for idleAfter after creation and only then goes idle.
                last_traffic: Some(now),
                idle: false,
                hedge: HedgeBucket::new(now),
                live: HashMap::new(),
                next_conn_id: 0,
            }),
            notify: Notify::new(),
            started: AtomicBool::new(false),
        })
    }

    pub fn member_tags(&self) -> Vec<String> {
        self.inner
            .lock()
            .unwrap()
            .members
            .iter()
            .map(|m| m.tag.clone())
            .collect()
    }

    pub fn member_count(&self) -> usize {
        self.inner.lock().unwrap().members.len()
    }

    fn poke(&self) {
        self.notify.notify_waiters();
    }

    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    /// `plan` in Go: the selected member first, then the fallbacks, up to
    /// `maxAttempts` entries. A dial tries them in order.
    pub fn plan(&self) -> Vec<usize> {
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        let Some(sel) = inner.select_locked(now, &self.settings) else {
            return Vec::new();
        };
        // With retry off, the plan is the selection alone: one attempt.
        if !self.settings.retry {
            return vec![sel];
        }
        let mut out = vec![sel];
        for m in inner.alternatives_locked(now, sel, &self.settings) {
            if out.len() >= self.settings.max_attempts.max(1) as usize {
                break;
            }
            out.push(m);
        }
        out
    }

    /// The full dial plan: the member order plus the hedge delay and the
    /// attempt budget for the first attempt, so the dial path can race a
    /// slow first attempt without re-deriving policy numbers.
    pub fn dial_plan(&self) -> AttemptPlan {
        let steps = self.plan();
        let (hedge_delay, attempt_budget) = match steps.first().copied() {
            Some(first) => (self.hedge_delay_for(first), self.attempt_budget_for(first)),
            None => (DEFAULT_HEDGE_DELAY, DEFAULT_ATTEMPT_BUDGET),
        };
        AttemptPlan {
            steps,
            hedge_delay,
            attempt_budget,
        }
    }

    /// First-response budget of one attempt through `index`: the configured
    /// `attemptBudget` when set, else derived from the member's typical
    /// delay — clamp(2.5 x typical + 1 s, 2.5 s, 8 s) — else 5 s.
    pub fn attempt_budget_for(&self, index: usize) -> Duration {
        if !self.settings.attempt_budget.is_zero() {
            return self.settings.attempt_budget;
        }
        let inner = self.inner.lock().unwrap();
        let Some(m) = inner.members.get(index) else {
            return DEFAULT_ATTEMPT_BUDGET;
        };
        let typical = m.typical_delay();
        if typical.is_zero() {
            return DEFAULT_ATTEMPT_BUDGET;
        }
        let derived = typical.mul_f64(2.5) + Duration::from_secs(1);
        derived.clamp(ATTEMPT_BUDGET_MIN, ATTEMPT_BUDGET_MAX)
    }

    /// Hedge delay for an attempt through `index`: clamp(typical delay +
    /// 300 ms, 700 ms, 3 s); when that reaches the attempt budget, half
    /// the budget is used instead, so the hedge always lands inside it.
    pub fn hedge_delay_for(&self, index: usize) -> Duration {
        let budget = self.attempt_budget_for(index);
        let inner = self.inner.lock().unwrap();
        let typical = inner
            .members
            .get(index)
            .map(|m| m.typical_delay())
            .unwrap_or(Duration::ZERO);
        let derived = (typical + HEDGE_DELAY_EXTRA).clamp(HEDGE_DELAY_MIN, HEDGE_DELAY_MAX);
        if derived >= budget {
            budget / 2
        } else {
            derived
        }
    }

    /// Takes one hedge token from the bucket (4/s sustained, burst 8).
    /// A hedge race may only start when this returns true.
    pub fn try_take_hedge_token(&self) -> bool {
        let mut inner = self.inner.lock().unwrap();
        inner.hedge.try_take(Instant::now())
    }

    /// The state of one member, for the hedge gate (upstream `canHedgeTo`).
    pub fn member_state(&self, index: usize) -> Option<MemberState> {
        self.inner
            .lock()
            .unwrap()
            .members
            .get(index)
            .map(|m| m.state)
    }

    /// True only when the member is measured Alive.
    pub fn is_alive(&self, index: usize) -> bool {
        self.member_state(index) == Some(MemberState::Alive)
    }

    /// Upstream `canHedgeTo`: a hedge attempt may start on `index` only
    /// when the member is Alive, and only while the token bucket allows.
    /// The check and the take hold one lock, so a member dying between
    /// them cannot slip a hedge through — a hedge to a Dead/Suspect/
    /// Unknown member would spend the attempt on a member the plan
    /// already distrusts.
    pub fn try_hedge_to(&self, index: usize) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if inner.members.get(index).map(|m| m.state) != Some(MemberState::Alive) {
            return false;
        }
        inner.hedge.try_take(Instant::now())
    }

    /// The member new connections go to right now.
    pub fn select(&self) -> Option<usize> {
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        inner.select_locked(now, &self.settings)
    }

    /// The current selection, without re-running the policy (no side
    /// effects). Used where only the level of the selected member is needed.
    pub fn selected_index(&self) -> Option<usize> {
        self.inner.lock().unwrap().selected
    }

    pub fn record_outcome(&self, index: usize, outcome: Outcome, err: Option<&str>) {
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        inner.record_outcome_locked(index, outcome, err, now, &self.settings);
        drop(inner);
        self.poke();
    }

    pub fn record_probe(&self, index: usize, result: Result<Duration, String>) {
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        inner.record_probe_locked(index, result, now, &self.settings);
        drop(inner);
        self.poke();
    }

    /// Members whose probe is due now. Marks them probing so the monitor does
    /// not launch the same member twice; returns their indices.
    pub fn due_probes(&self) -> Vec<usize> {
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        // Idle while nobody uses the tunnel: probing would only spend battery
        // and data. `note_traffic` brings the probes back.
        if let Some(last) = inner.last_traffic {
            if now.duration_since(last) >= self.settings.idle_after {
                inner.idle = true;
                return Vec::new();
            }
        }
        inner.idle = false;
        let selected = inner.selected;
        let active_interval = self.settings.active_interval;
        let mut due = Vec::new();
        for (i, m) in inner.members.iter_mut().enumerate() {
            if m.probing || now < m.next_probe_at {
                continue;
            }
            let is_selected = selected == Some(i);
            if is_selected
                && m.state == MemberState::Alive
                && (m
                    .last_passive_ok
                    .is_some_and(|t| now.duration_since(t) < active_interval)
                    || m.last_bytes_at
                        .is_some_and(|t| now.duration_since(t) < active_interval))
            {
                // Real traffic already proved it works; a probe adds nothing.
                m.next_probe_at = now + active_interval;
                continue;
            }
            m.probing = true;
            m.probe_started = Some(now);
            due.push(i);
        }
        due
    }

    /// Called on every new connection through the group: traffic is alive,
    /// probes resume, and the idle timer restarts. Leaving idle re-measures
    /// the members that matter right now, so a network that changed while
    /// nobody was using it is measured immediately.
    pub fn note_traffic(&self) {
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        inner.last_traffic = Some(now);
        if inner.idle {
            inner.idle = false;
            let sel = inner.selected;
            for i in 0..inner.members.len() {
                let is_sel = Some(i) == sel;
                let is_standby = inner.is_standby_locked(i, now, &self.settings);
                let is_unknown = inner.members[i].state == MemberState::Unknown;
                if is_sel || is_standby || is_unknown {
                    inner.members[i].next_probe_at = now;
                }
            }
        }
        drop(inner);
        self.poke();
    }

    /// Mirror of Go `sampleCountersLocked`: the monitor feeds the member's
    /// current downlink counter value; only a *move* of the counter is
    /// evidence of bytes flowing.
    ///
    /// The relay passes a cumulative per-member counter (see
    /// `AutoselectRelay`), so the same value can arrive on many calls
    /// while nothing flows. Refreshing `last_bytes_at` on a repeat would
    /// keep a stalled member looking live forever — a member whose
    /// counter never moves is exactly the stalled member the interrupt
    /// must cut — so only a changed, nonzero value refreshes it.
    pub fn note_bytes(&self, tag: &str, downlink: u64) {
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        if let Some(&i) = inner.by_tag.get(tag) {
            let m = &mut inner.members[i];
            if downlink > 0 && downlink != m.counter_value {
                m.last_bytes_at = Some(now);
            }
            m.counter_value = downlink;
        }
    }

    /// The monitor could not launch a due probe (concurrency full): unmark it
    /// so a later tick launches it, like Go's semaphore default branch.
    pub fn release_probe(&self, index: usize) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(m) = inner.members.get_mut(index) {
            m.probing = false;
            m.probe_started = None;
        }
    }

    pub fn is_idle(&self) -> bool {
        self.inner.lock().unwrap().idle
    }

    /// Registers a live connection through `member` for the stall
    /// interrupt. Returns a connection id (0 when the member does not
    /// exist); the dial path must call [`Self::unregister_connection`]
    /// when the connection closes.
    pub fn register_connection(&self, member: usize) -> u64 {
        let mut inner = self.inner.lock().unwrap();
        if member >= inner.members.len() {
            return 0;
        }
        inner.next_conn_id += 1;
        let id = inner.next_conn_id;
        inner.live.insert(
            id,
            LiveConnection {
                member,
                last_rx: Instant::now(),
            },
        );
        id
    }

    /// Notes that a live connection received data: it is not stalled, and
    /// its member has bytes flowing (so it is never marked dead).
    pub fn note_connection_rx(&self, id: u64) {
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        let member = inner.live.get(&id).map(|c| c.member);
        if let Some(member) = member {
            if let Some(conn) = inner.live.get_mut(&id) {
                conn.last_rx = now;
            }
            if let Some(m) = inner.members.get_mut(member) {
                m.last_bytes_at = Some(now);
            }
        }
    }

    /// Unregisters a live connection (closed by either side).
    pub fn unregister_connection(&self, id: u64) {
        self.inner.lock().unwrap().live.remove(&id);
    }

    /// Live connections on `index`, for the status JSON.
    pub fn connection_count(&self, index: usize) -> usize {
        self.inner
            .lock()
            .unwrap()
            .live
            .values()
            .filter(|c| c.member == index)
            .count()
    }

    /// Ids of live connections to cut: on a dead member, with no data for
    /// at least [`STALLED_AFTER`], and only when `interruptStalled` is on.
    /// The group cannot close connections itself; the runtime closes these
    /// ids (via the connection registry) and unregisters them. Empty until
    /// the runtime wires `register_connection` into the dial path.
    pub fn stalled_connection_ids(&self) -> Vec<u64> {
        if !self.settings.interrupt_stalled {
            return Vec::new();
        }
        let inner = self.inner.lock().unwrap();
        let now = Instant::now();
        inner
            .live
            .iter()
            .filter(|(_, c)| {
                inner
                    .members
                    .get(c.member)
                    .is_some_and(|m| m.state == MemberState::Dead)
                    && now.duration_since(c.last_rx) >= STALLED_AFTER
            })
            .map(|(id, _)| *id)
            .collect()
    }

    /// The network changed: every member is re-measured now, dead ones
    /// included, and the next pick may be made on fresh data without waiting
    /// out min_dwell.
    pub fn kick(&self) {
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        inner.grace_start = now;
        for m in inner.members.iter_mut() {
            m.next_probe_at = now;
            if m.state == MemberState::Dead {
                m.probe_fail_streak = 0;
            }
        }
        inner.last_traffic = Some(now);
        inner.idle = false;
        drop(inner);
        self.poke();
    }

    /// Alias of [`Self::kick`] — the name the FFI network-changed path uses.
    pub fn network_changed(&self) {
        self.kick();
    }

    /// Forces every new connection onto one member; an empty tag returns to
    /// automatic selection. Reports whether the member exists. Pinning a
    /// member that is already dead is refused: a dead pin would stick the
    /// selection on a member that cannot serve.
    pub fn pin(&self, tag: &str) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if !tag.is_empty() {
            let Some(&i) = inner.by_tag.get(tag) else {
                return false;
            };
            if inner.members[i].state == MemberState::Dead {
                return false;
            }
        }
        inner.pinned = tag.to_owned();
        let now = Instant::now();
        inner.select_locked(now, &self.settings);
        true
    }

    pub fn selected_tag(&self) -> Option<String> {
        let inner = self.inner.lock().unwrap();
        inner.selected.map(|i| inner.members[i].tag.clone())
    }

    /// The status JSON, shaped exactly like Go `GroupStatus` so the app parses
    /// it with the same fields ZedSecure's `AutoSelect.Status` has.
    pub fn status_json(&self) -> String {
        let inner = self.inner.lock().unwrap();
        let now = Instant::now();
        let mut members_json = Vec::with_capacity(inner.members.len());
        for (i, m) in inner.members.iter().enumerate() {
            let mut delay_ms: i64 = -1;
            let mut last_delay_ms: i64 = -1;
            if m.typical_delay() > Duration::ZERO {
                delay_ms = m.typical_delay().as_millis() as i64;
                last_delay_ms = m.last_delay.as_millis() as i64;
            }
            let mut score: f64 = -1.0;
            if let Some(s) = m.score(now) {
                score = s.round();
            }
            let ago = |t: Option<Instant>| -> i64 {
                t.map(|t| now.duration_since(t).as_millis() as i64)
                    .unwrap_or(-1)
            };
            let connections = inner
                .live
                .values()
                .filter(|c| c.member == i)
                .count();
            let mut obj = serde_json::json!({
                "tag": m.tag,
                "state": m.state.as_str(),
                "delayMs": delay_ms,
                "lastDelayMs": last_delay_ms,
                "jitterMs": m.jitter().as_millis() as i64,
                "samples": m.delays.len(),
                "score": score,
                "failRatio": (m.fail_ratio(now) * 100.0).round() / 100.0,
                "connections": connections,
                "lastProbeAgoMs": ago(m.last_probe_at),
                "lastSuccessAgoMs": ago(m.last_success_at),
            });
            if !m.last_error.is_empty() {
                obj["lastError"] = serde_json::Value::String(m.last_error.clone());
            }
            members_json.push(obj);
        }
        let mut status = serde_json::json!({
            "tag": self.tag,
            "selected": inner.selected.map(|i| inner.members[i].tag.clone()).unwrap_or_default(),
            "state": inner.state_locked(now),
            "switches": inner.switches,
            "events": inner.events.iter().map(|e| serde_json::json!({
                "from": e.from,
                "to": e.to,
                "reason": e.reason,
                "atMs": e.at_ms,
            })).collect::<Vec<_>>(),
            "members": members_json,
        });
        if !inner.pinned.is_empty() {
            status["pinned"] = serde_json::Value::String(inner.pinned.clone());
        }
        serde_json::to_string(&status).unwrap_or_else(|_| "{}".to_owned())
    }
}

impl GroupInner {
    fn in_grace_locked(&self, now: Instant) -> bool {
        now.duration_since(self.grace_start) < STARTUP_GRACE
    }

    /// F8: whether a recovering member may take over a dead selection
    /// given the pin. A pin is a preference, not a promise to a corpse
    /// (see [`Self::select_locked`]): with no pin, with the pinned member
    /// itself recovering, or with the pinned member dead, the recovered
    /// member takes over at once. Only a live pin holds the selection.
    fn pin_allows_recovery_locked(&self, recovering: usize) -> bool {
        if self.pinned.is_empty() {
            return true;
        }
        match self.by_tag.get(&self.pinned) {
            Some(&p) => p == recovering || self.members[p].state == MemberState::Dead,
            None => true,
        }
    }

    /// Applies the selection policy; returns the member new connections go to.
    fn select_locked(&mut self, now: Instant, cfg: &AutoselectSettings) -> Option<usize> {
        if self.members.is_empty() {
            return None;
        }
        if !self.pinned.is_empty() {
            if let Some(&i) = self.by_tag.get(&self.pinned) {
                // A pin is a preference, not a promise to a corpse: while
                // the pinned member is dead, selection falls through to
                // automatic selection (and re-asserts the pin when the
                // member recovers, since this branch runs again then).
                if self.members[i].state != MemberState::Dead {
                    self.set_selected_locked(i, REASON_PINNED, now, cfg);
                    return self.selected;
                }
            }
        }
        let cur = self.selected;
        let best = self.best_alive_locked(now);
        match cur {
            None => {
                let mut pick = self
                    .by_tag
                    .get(&cfg.initial)
                    .copied()
                    .filter(|&i| self.members[i].state != MemberState::Dead);
                if pick.is_none() {
                    pick = best;
                }
                if pick.is_none() {
                    pick = self.first_usable_locked(None);
                }
                if let Some(p) = pick {
                    self.set_selected_locked(p, REASON_STARTUP, now, cfg);
                }
            }
            Some(cur) => {
                let cur_state = self.members[cur].state;
                if cur_state == MemberState::Dead || cur_state == MemberState::Suspect {
                    // 1.0.25 (failover storm): see FAILOVER_DWELL.
                    let dwell_ok = self.in_grace_locked(now)
                        || now.duration_since(self.last_switch) >= FAILOVER_DWELL;
                    if dwell_ok {
                        if let Some(b) = best {
                            if b != cur {
                                self.set_selected_locked(b, REASON_FAILOVER, now, cfg);
                            }
                        } else if cur_state == MemberState::Dead {
                            // Nothing measured alive: move to a member not
                            // known dead, if there is one. When every member
                            // is dead the selection stays put rather than
                            // rotating.
                            if let Some(alt) = self.first_usable_locked(Some(cur)) {
                                if self.members[alt].state != MemberState::Dead {
                                    self.set_selected_locked(alt, REASON_FAILOVER, now, cfg);
                                }
                            }
                        }
                    }
                } else if let Some(b) = best {
                    if b != cur && self.should_prefer_locked(cur, b, now, cfg) {
                        let reason = if self.members[cur].score(now).is_none() {
                            REASON_STARTUP
                        } else if self.members[cur].fail_streak > 0 {
                            REASON_FAILOVER
                        } else {
                            REASON_FASTER
                        };
                        self.set_selected_locked(b, reason, now, cfg);
                    }
                }
            }
        }
        self.selected
    }

    /// The hysteresis: a working selection is only replaced by a member that
    /// is faster by a real margin, and not more often than min_dwell.
    fn should_prefer_locked(
        &self,
        cur: usize,
        best: usize,
        now: Instant,
        cfg: &AutoselectSettings,
    ) -> bool {
        let Some(best_score) = self.members[best].score(now) else {
            return false;
        };
        let grace = self.in_grace_locked(now);
        match self.members[cur].score(now) {
            None => {
                // The current pick was a guess that has not been measured
                // yet. Give its own first probe the chance to answer before
                // trading it for whoever answered first.
                if self.members[cur].probing {
                    if let Some(started) = self.members[cur].probe_started {
                        if now.duration_since(started) < cfg.probe_timeout {
                            return false;
                        }
                    }
                }
                // A member real traffic just recovered carries no delay
                // sample (so its score is None) but is proven working:
                // do not trade it away for a probed member until its own
                // probe lands.
                if self.members[cur]
                    .last_passive_ok
                    .is_some_and(|t| now.duration_since(t) < cfg.active_interval)
                {
                    return false;
                }
                true
            }
            Some(cur_score) => {
                if self.members[best].delays.len() < 2 && !grace {
                    return false;
                }
                if best_score > cur_score * (1.0 - cfg.switch_ratio()) {
                    return false;
                }
                if cur_score - best_score < cfg.switch_min_gain.as_secs_f64() * 1000.0 {
                    return false;
                }
                if !grace && now.duration_since(self.last_switch) < cfg.min_dwell {
                    return false;
                }
                true
            }
        }
    }

    fn best_alive_locked(&self, now: Instant) -> Option<usize> {
        let mut best: Option<usize> = None;
        let mut best_score = f64::INFINITY;
        for (i, m) in self.members.iter().enumerate() {
            if m.state != MemberState::Alive {
                continue;
            }
            let Some(s) = m.score(now) else { continue };
            if s < best_score
                || (s == best_score && best.is_some_and(|b| m.order < self.members[b].order))
            {
                best = Some(i);
                best_score = s;
            }
        }
        best
    }

    /// Picks a member when nothing has been measured alive: the first one
    /// that is not known dead, else the dead one that worked most recently.
    fn first_usable_locked(&self, except: Option<usize>) -> Option<usize> {
        for (i, m) in self.members.iter().enumerate() {
            if Some(i) != except && m.state != MemberState::Dead {
                return Some(i);
            }
        }
        let mut pick: Option<usize> = None;
        for (i, m) in self.members.iter().enumerate() {
            if Some(i) == except {
                continue;
            }
            let better = match pick {
                None => true,
                Some(p) => match (m.last_success_at, self.members[p].last_success_at) {
                    (Some(a), Some(b)) => a > b,
                    (Some(_), None) => true,
                    _ => false,
                },
            };
            if better {
                pick = Some(i);
            }
        }
        pick
    }

    /// Orders the members a failing connection falls back to: measured alive
    /// ones by score, then never measured ones in configured order, then
    /// suspects. Dead members only when nothing else is left.
    fn alternatives_locked(
        &self,
        now: Instant,
        sel: usize,
        _cfg: &AutoselectSettings,
    ) -> Vec<usize> {
        struct Ranked {
            index: usize,
            tier: u8,
            score: f64,
        }
        let mut list: Vec<Ranked> = Vec::new();
        for (i, m) in self.members.iter().enumerate() {
            if i == sel {
                continue;
            }
            let s = m.score(now);
            match (m.state, s) {
                (MemberState::Alive, Some(s)) => list.push(Ranked {
                    index: i,
                    tier: 0,
                    score: s,
                }),
                (MemberState::Alive, None) | (MemberState::Unknown, _) => list.push(Ranked {
                    index: i,
                    tier: 1,
                    score: m.order as f64,
                }),
                (MemberState::Suspect, _) => list.push(Ranked {
                    index: i,
                    tier: 2,
                    score: s.unwrap_or(f64::INFINITY),
                }),
                (MemberState::Dead, _) => {}
            }
        }
        if list.is_empty() {
            for (i, m) in self.members.iter().enumerate() {
                if i != sel {
                    // Most recently successful first: a smaller elapsed
                    // time sorts first.
                    let score = m
                        .last_success_at
                        .map(|t| t.elapsed().as_millis() as f64)
                        .unwrap_or(f64::INFINITY);
                    list.push(Ranked {
                        index: i,
                        tier: 3,
                        score,
                    });
                }
            }
        }
        // Stable sort by (tier, score), like Go's SliceStable.
        list.sort_by(|a, b| {
            a.tier.cmp(&b.tier).then(
                a.score
                    .partial_cmp(&b.score)
                    .unwrap_or(std::cmp::Ordering::Equal),
            )
        });
        list.into_iter().map(|r| r.index).collect()
    }

    fn is_standby_locked(&self, m: usize, now: Instant, cfg: &AutoselectSettings) -> bool {
        if Some(m) == self.selected || self.members[m].state == MemberState::Dead {
            return false;
        }
        let Some(sel) = self.selected else {
            return false;
        };
        for (i, alt) in self
            .alternatives_locked(now, sel, cfg)
            .into_iter()
            .enumerate()
        {
            if i >= cfg.standby_count.max(0) as usize {
                break;
            }
            if alt == m {
                return true;
            }
        }
        false
    }

    fn set_selected_locked(
        &mut self,
        m: usize,
        reason: &'static str,
        now: Instant,
        cfg: &AutoselectSettings,
    ) {
        if Some(m) == self.selected {
            return;
        }
        let from = self
            .selected
            .map(|i| self.members[i].tag.clone())
            .unwrap_or_default();
        let reason = if reason == REASON_FAILOVER && from.is_empty() {
            REASON_STARTUP
        } else {
            reason
        };
        self.selected = Some(m);
        self.last_switch = now;
        self.switches += 1;
        self.events.push(SwitchEvent {
            from,
            to: self.members[m].tag.clone(),
            reason,
            at_ms: now_unix_ms(),
        });
        if self.events.len() > EVENTS_KEPT {
            let excess = self.events.len() - EVENTS_KEPT;
            self.events.drain(..excess);
        }
        // A change of selection changes who counts as standby, so bring the
        // new neighbours forward.
        let next = now + cfg.active_interval;
        if next < self.members[m].next_probe_at {
            self.members[m].next_probe_at = next;
        }
    }

    /// Feeds what a real connection taught about a member back into the
    /// selection.
    fn record_outcome_locked(
        &mut self,
        index: usize,
        outcome: Outcome,
        err: Option<&str>,
        now: Instant,
        cfg: &AutoselectSettings,
    ) {
        if index >= self.members.len() {
            return;
        }
        match outcome {
            Outcome::Success => {
                let (was_down, was_not_alive) = {
                    let m = &mut self.members[index];
                    m.push_outcome(now, outcome.weight());
                    m.last_success_at = Some(now);
                    m.last_passive_ok = Some(now);
                    m.fail_streak = 0;
                    let was_down = m.state == MemberState::Dead;
                    let was_not_alive = m.state != MemberState::Alive;
                    if was_not_alive {
                        // Real traffic just went through, which outranks any
                        // probe verdict. It carries no delay sample, though,
                        // so measure it again soon.
                        m.state = MemberState::Alive;
                        m.probe_fail_streak = 0;
                        m.next_probe_at = now;
                    }
                    (was_down, was_not_alive)
                };
                // 1.0.25: a live pin holds — a recovering member must not
                // drag the selection away from it (the pin/recovered fight
                // in the 1.0.23 on-device log). F8: recovery only ever
                // replaces a DEAD selection, so it cannot churn a working
                // one and takes over at once — no RECOVERY_DWELL wait
                // (traffic used to sit on a dead member for up to 3 s,
                // or 10 s via the failover path), and a dead pin no
                // longer blocks it.
                if was_not_alive
                    && was_down
                    && self.pin_allows_recovery_locked(index)
                    && self
                        .selected
                        .is_some_and(|s| self.members[s].state == MemberState::Dead)
                {
                    self.set_selected_locked(index, REASON_RECOVERED, now, cfg);
                }
                return;
            }
            Outcome::Slow => {
                // A lost race is a soft penalty only: it costs score, it
                // never moves the health state machine.
                self.members[index].push_outcome(now, outcome.weight());
                self.select_locked(now, cfg);
                return;
            }
            _ => {}
        }
        let (recent, state) = {
            let m = &mut self.members[index];
            m.push_outcome(now, outcome.weight());
            m.fail_streak += 1;
            if let Some(err) = err {
                m.last_error = short_error(err);
            }
            (m.note_hard_failure(now), m.state)
        };
        match state {
            MemberState::Alive | MemberState::Unknown => {
                let m = &mut self.members[index];
                if recent >= 2 {
                    m.state = MemberState::Suspect;
                    m.next_probe_at = now;
                } else if now < m.next_probe_at {
                    // One failure is not a verdict, but it is a reason not to
                    // wait for the schedule.
                    m.next_probe_at = now;
                }
            }
            MemberState::Suspect => {
                if recent >= 3 {
                    self.mark_dead_locked(index, now);
                }
            }
            MemberState::Dead => {}
        }
        self.select_locked(now, cfg);
    }

    /// Folds one probe result into the member.
    fn record_probe_locked(
        &mut self,
        index: usize,
        result: Result<Duration, String>,
        now: Instant,
        cfg: &AutoselectSettings,
    ) {
        if index >= self.members.len() {
            return;
        }
        let m = &mut self.members[index];
        m.probing = false;
        m.last_probe_at = Some(now);
        match result {
            Ok(d) => {
                m.add_delay(d);
                m.last_probe_ok_at = Some(now);
                m.last_success_at = Some(now);
                m.fail_streak = 0;
                m.probe_fail_streak = 0;
                m.recent_failures.clear();
                m.last_error.clear();
                let was_down = m.state == MemberState::Dead;
                m.state = MemberState::Alive;
                // See record_outcome_locked: a recovered member replaces a
                // dead selection at once unless a live pin holds it (F8).
                if was_down
                    && self.pin_allows_recovery_locked(index)
                    && self
                        .selected
                        .is_some_and(|s| self.members[s].state == MemberState::Dead)
                {
                    // Borrow of `m` ends here: `set_selected_locked` needs
                    // `&mut self`. The member update above is complete.
                    let idx = index;
                    self.set_selected_locked(idx, REASON_RECOVERED, now, cfg);
                }
            }
            Err(err) => {
                m.probe_fail_streak += 1;
                m.fail_streak += 1;
                m.last_error = short_error(&err);
                let state = m.state;
                let fresh_passive = m
                    .last_passive_ok
                    .is_some_and(|t| now.duration_since(t) < cfg.active_interval);
                match state {
                    MemberState::Alive => {
                        m.state = MemberState::Suspect;
                    }
                    MemberState::Suspect | MemberState::Unknown => {
                        // Real traffic that went through moments ago says the
                        // probe host is the problem, not the member, so stop
                        // short of declaring it dead.
                        if fresh_passive {
                            m.state = MemberState::Suspect;
                        }
                        // Otherwise the member is marked dead below, once
                        // the borrow of `m` ends.
                    }
                    MemberState::Dead => {}
                }
                if matches!(state, MemberState::Suspect | MemberState::Unknown) && !fresh_passive {
                    self.mark_dead_locked(index, now);
                }
            }
        }
        let next = self.next_probe_locked(index, now, cfg);
        self.members[index].next_probe_at = next;
        self.select_locked(now, cfg);
    }

    fn mark_dead_locked(&mut self, index: usize, now: Instant) {
        if self.members[index].state == MemberState::Dead {
            return;
        }
        // Data is still arriving through it, so whatever just failed, the
        // member is not dead.
        if self.members[index]
            .last_bytes_at
            .is_some_and(|t| now.duration_since(t) < STALLED_AFTER)
        {
            self.members[index].state = MemberState::Suspect;
            return;
        }
        self.members[index].state = MemberState::Dead;
        // The cut itself is the runtime's job: it reads
        // `stalled_connection_ids` (via AutoselectGroup) and closes those
        // connections through the connection registry. Connections with
        // recent data are not in that list and are left alone.
    }

    fn next_probe_locked(&self, index: usize, now: Instant, cfg: &AutoselectSettings) -> Instant {
        let m = &self.members[index];
        match m.state {
            MemberState::Unknown => now,
            MemberState::Suspect => now + SUSPECT_RECHECK,
            MemberState::Dead => {
                let table = if self.all_down_locked() {
                    &ALL_DOWN_BACKOFF[..]
                } else {
                    &DEAD_BACKOFF[..]
                };
                let mut i = m.probe_fail_streak.saturating_sub(1) as usize;
                if i >= table.len() {
                    i = table.len() - 1;
                }
                now + jittered(table[i])
            }
            _ => {
                if Some(index) == self.selected {
                    now + cfg.active_interval
                } else if self.is_standby_locked(index, now, cfg) {
                    now + jittered(cfg.standby_interval)
                } else {
                    now + jittered(cfg.sweep_interval)
                }
            }
        }
    }

    fn all_down_locked(&self) -> bool {
        self.members
            .iter()
            .all(|m| m.state != MemberState::Alive && m.state != MemberState::Suspect)
    }

    fn state_locked(&self, now: Instant) -> &'static str {
        if self.idle {
            return "idle";
        }
        let Some(sel) = self.selected else {
            return "starting";
        };
        if self.all_down_locked() {
            if self.in_grace_locked(now)
                && self.members.iter().any(|m| m.state == MemberState::Unknown)
            {
                return "starting";
            }
            return "down";
        }
        let sel_state = self.members[sel].state;
        if sel_state == MemberState::Suspect || sel_state == MemberState::Dead {
            return "degraded";
        }
        if self.members[sel].score(now).is_none() && self.in_grace_locked(now) {
            return "starting";
        }
        "ok"
    }
}

/// The TCP dial handles of one group, aligned with the state's member order:
/// `members[i]` dials through `state.members[i]`.
#[derive(Debug, Clone)]
pub struct AutoselectTcpDialer {
    pub state: Arc<AutoselectGroup>,
    pub members: Vec<super::TcpOutbound>,
}

/// The UDP dial handles of one group, aligned the same way.
#[derive(Debug, Clone)]
pub struct AutoselectUdpDialer {
    pub state: Arc<AutoselectGroup>,
    pub members: Vec<super::UdpOutbound>,
}

impl AutoselectTcpDialer {
    pub fn member_tcp(&self, index: usize) -> Option<&super::TcpOutbound> {
        self.members.get(index)
    }
}

impl AutoselectUdpDialer {
    pub fn member_udp(&self, index: usize) -> Option<&super::UdpOutbound> {
        self.members.get(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(members: &[&str]) -> Arc<AutoselectGroup> {
        AutoselectGroup::new(
            "proxy".to_owned(),
            AutoselectSettings::from_config(&AutoselectOutboundSettings::default()),
            members.iter().map(|tag| (*tag).to_owned()).collect(),
        )
    }

    fn status(g: &AutoselectGroup) -> serde_json::Value {
        serde_json::from_str(&g.status_json()).unwrap()
    }

    #[test]
    fn first_selection_is_first_usable_member() {
        let g = group(&["proxy@0", "proxy@1"]);
        assert_eq!(g.select(), Some(0));
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@0"));
    }

    #[test]
    fn probe_success_marks_alive_and_status_json_matches_go_shape() {
        let g = group(&["proxy@0", "proxy@1"]);
        g.record_probe(0, Ok(Duration::from_millis(120)));
        let status = status(&g);
        assert_eq!(status["tag"], "proxy");
        assert_eq!(status["selected"], "proxy@0");
        assert_eq!(status["members"][0]["state"], "alive");
        assert_eq!(status["members"][0]["delayMs"], 120);
        assert_eq!(status["members"][0]["samples"], 1);
        assert_eq!(status["members"][1]["delayMs"], -1);
        assert_eq!(status["members"][0]["connections"], 0);
        assert!(status.get("pinned").is_none());
    }

    #[test]
    fn probe_failure_kills_unknown_member_and_fails_over() {
        let g = group(&["proxy@0", "proxy@1"]);
        assert_eq!(g.select(), Some(0));
        g.record_probe(1, Ok(Duration::from_millis(200)));
        g.record_probe(0, Err("dial failed".to_owned()));
        let status = status(&g);
        assert_eq!(status["members"][0]["state"], "dead");
        assert_eq!(status["selected"], "proxy@1");
    }

    #[test]
    fn faster_member_wins_during_startup_grace() {
        let g = group(&["proxy@0", "proxy@1"]);
        g.record_probe(0, Ok(Duration::from_millis(500)));
        g.record_probe(1, Ok(Duration::from_millis(100)));
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@1"));
    }

    #[test]
    fn pin_forces_member_and_empty_tag_unpins() {
        let g = group(&["proxy@0", "proxy@1"]);
        assert!(g.pin("proxy@1"));
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@1"));
        assert!(!g.pin("proxy@9"));
        assert!(g.pin(""));
        let status = status(&g);
        assert!(status.get("pinned").is_none());
    }

    #[test]
    fn pin_is_a_preference_when_the_pinned_member_is_dead() {
        // 1.0.25: a recovering member used to drag the selection away from
        // the pinned one (the pin/recovered fight in the 1.0.23 on-device
        // log). Pin proxy@1, kill it, then revive proxy@0: while the
        // pinned member is dead the selection falls through to the
        // healthy member instead of sticking on the corpse (audit-1029
        // M15); when the pinned member recovers, the pin re-asserts.
        let g = group(&["proxy@0", "proxy@1"]);
        assert_eq!(g.select(), Some(0));
        g.record_probe(0, Err("dial failed".to_owned()));
        // proxy@0 died, so the core failed over to the only usable member.
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@1"));
        assert!(g.pin("proxy@1"));
        g.record_probe(1, Err("dial failed".to_owned()));
        // Both members are dead: nothing usable to fall through to.
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@1"));
        // Pinning a member that is already dead is refused.
        assert!(!g.pin("proxy@1"));
        g.record_probe(0, Ok(Duration::from_millis(120)));
        // The pinned member is still dead, so the revived member serves.
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@0"));
        g.record_probe(1, Ok(Duration::from_millis(90)));
        // The pinned member recovered: the pin re-asserts.
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@1"));
    }

    #[test]
    fn recovery_replaces_a_dead_pin_at_once_after_grace() {
        // F8: outside the startup grace, with the pinned member dead and
        // still selected (every other member was dead too), a member that
        // recovers takes over immediately — neither the dead pin nor a
        // recent switch keeps traffic on the corpse.
        let g = group(&["proxy@0", "proxy@1"]);
        assert_eq!(g.select(), Some(0));
        assert!(g.pin("proxy@0"));
        {
            let mut inner = g.inner.lock().unwrap();
            inner.grace_start = Instant::now() - STARTUP_GRACE - Duration::from_secs(1);
        }
        for _ in 0..3 {
            g.record_probe(1, Err("dial failed".to_owned()));
            g.record_probe(0, Err("dial failed".to_owned()));
        }
        assert_eq!(status(&g)["members"][0]["state"], "dead");
        assert_eq!(status(&g)["members"][1]["state"], "dead");
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@0"));
        {
            let mut inner = g.inner.lock().unwrap();
            inner.last_switch = Instant::now();
        }
        g.record_probe(1, Ok(Duration::from_millis(80)));
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@1"));
        // The pinned member recovers: the pin re-asserts.
        g.record_probe(0, Ok(Duration::from_millis(90)));
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@0"));
    }

    #[test]
    fn failover_dwell_blocks_second_failover_within_10s() {
        let g = group(&["proxy@0", "proxy@1", "proxy@2"]);
        assert_eq!(g.select(), Some(0));
        g.record_probe(0, Err("dial failed".to_owned()));
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@1"));
        // Leave the startup grace: inside it, failover is exempt from the
        // dwell by design (finding the first working member must stay fast).
        {
            let mut inner = g.inner.lock().unwrap();
            inner.grace_start = Instant::now() - STARTUP_GRACE - Duration::from_secs(1);
        }
        // proxy@1 dies immediately after taking over. The 10 s failover
        // dwell has not elapsed, so the selection must stay on proxy@1
        // even though it is dead — no churn.
        g.record_probe(1, Err("dial failed".to_owned()));
        assert_eq!(status(&g)["members"][1]["state"], "dead");
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@1"));
        // Once the dwell has passed, the next failure may fail over.
        {
            let mut inner = g.inner.lock().unwrap();
            inner.last_switch = Instant::now() - FAILOVER_DWELL - Duration::from_secs(1);
        }
        g.record_probe(1, Err("dial failed".to_owned()));
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@2"));
        // Recovery switches go through their own dwell (RECOVERY_DWELL,
        // 3 s — not the 10 s failover dwell): proxy@2 dies right after
        // taking over, and proxy@1 recovers inside the recovery dwell,
        // so the selection must stay on proxy@2 for now.
        g.record_probe(2, Err("dial failed".to_owned()));
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@2"));
        g.record_probe(1, Ok(Duration::from_millis(100)));
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@2"));
        // proxy@1 dies again, then the last switch ages past the
        // recovery dwell (but not the failover dwell): reviving it now
        // recovers the selection onto proxy@1.
        g.record_probe(1, Err("dial failed".to_owned()));
        g.record_probe(1, Err("dial failed".to_owned()));
        assert_eq!(status(&g)["members"][1]["state"], "dead");
        {
            let mut inner = g.inner.lock().unwrap();
            inner.last_switch = Instant::now() - RECOVERY_DWELL - Duration::from_secs(1);
        }
        g.record_probe(1, Ok(Duration::from_millis(100)));
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@1"));
    }

    #[test]
    fn all_dead_selection_stays_put() {
        let g = group(&["proxy@0", "proxy@1"]);
        assert_eq!(g.select(), Some(0));
        g.record_probe(0, Err("dial failed".to_owned()));
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@1"));
        {
            let mut inner = g.inner.lock().unwrap();
            inner.last_switch = Instant::now() - FAILOVER_DWELL - Duration::from_secs(1);
        }
        g.record_probe(1, Err("dial failed".to_owned()));
        // Every member is dead: the selection stays on proxy@1 rather than
        // rotating among dead members.
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@1"));
        assert_eq!(status(&g)["state"], "down");
    }

    #[test]
    fn score_orders_by_delay_and_suspect_penalty() {
        let g = group(&["proxy@0", "proxy@1"]);
        for _ in 0..3 {
            g.record_probe(0, Ok(Duration::from_millis(500)));
            g.record_probe(1, Ok(Duration::from_millis(100)));
        }
        let s = status(&g);
        let score0 = s["members"][0]["score"].as_f64().unwrap();
        let score1 = s["members"][1]["score"].as_f64().unwrap();
        assert!(score1 < score0, "100 ms member must score below 500 ms member");
        // Two hard failures make the fast member suspect: the +1500 penalty
        // must outweigh its delay advantage.
        g.record_outcome(1, Outcome::DialFailure, Some("reset by peer"));
        g.record_outcome(1, Outcome::DialFailure, Some("reset by peer"));
        let s = status(&g);
        assert_eq!(s["members"][1]["state"], "suspect");
        assert!(
            s["members"][1]["score"].as_f64().unwrap() > score0,
            "suspect penalty must push the fast member above the slow one"
        );
    }

    #[test]
    fn slow_outcome_is_a_soft_penalty_only() {
        let g = group(&["proxy@0"]);
        g.record_probe(0, Ok(Duration::from_millis(100)));
        for _ in 0..6 {
            g.record_outcome(0, Outcome::Slow, None);
        }
        let s = status(&g);
        // A lost race costs score (0.5 weight per outcome) but never moves
        // the health state machine.
        assert_eq!(s["members"][0]["state"], "alive");
        assert!(s["members"][0]["failRatio"].as_f64().unwrap() > 0.0);
    }

    #[test]
    fn hedge_delay_and_budget_derive_from_typical_delay() {
        let g = group(&["proxy@0"]);
        // Unmeasured: defaults.
        assert_eq!(g.hedge_delay_for(0), DEFAULT_HEDGE_DELAY);
        assert_eq!(g.attempt_budget_for(0), DEFAULT_ATTEMPT_BUDGET);
        g.record_probe(0, Ok(Duration::from_millis(100)));
        // hedge = clamp(100 + 300, 700, 3000) = 700 ms;
        // budget = clamp(2.5 * 100 + 1000, 2500, 8000) = 2500 ms.
        assert_eq!(g.hedge_delay_for(0), Duration::from_millis(700));
        assert_eq!(g.attempt_budget_for(0), Duration::from_millis(2500));
        let plan = g.dial_plan();
        assert_eq!(plan.steps, vec![0]);
        assert_eq!(plan.hedge_delay, Duration::from_millis(700));
        assert_eq!(plan.attempt_budget, Duration::from_millis(2500));
    }

    #[test]
    fn hedge_token_bucket_bursts_at_eight() {
        let g = group(&["proxy@0"]);
        for _ in 0..8 {
            assert!(g.try_take_hedge_token());
        }
        assert!(!g.try_take_hedge_token());
    }

    #[test]
    fn replay_classifier_marks_handshakes_safe_and_opaque_unsafe() {
        let tcp = Target::new(
            xray_routing::TargetAddr::Domain("example.com".to_owned()),
            443,
            Network::Tcp,
        );
        let dns = Target::new(
            xray_routing::TargetAddr::Domain("example.com".to_owned()),
            53,
            Network::Udp,
        );
        let udp = Target::new(
            xray_routing::TargetAddr::Domain("example.com".to_owned()),
            443,
            Network::Udp,
        );
        // Nothing sent yet: nothing to replay.
        assert_eq!(classify_first_payload(&[], &tcp), ReplayClass::Safe);
        // TLS ClientHello: record 0x16, handshake type 0x01 at head[5].
        assert_eq!(
            classify_first_payload(&[0x16, 0x03, 0x01, 0x00, 0x00, 0x01], &tcp),
            ReplayClass::Safe
        );
        // Same record, handshake type 0x02 (ServerHello): not a ClientHello.
        assert_eq!(
            classify_first_payload(&[0x16, 0x03, 0x01, 0x00, 0x00, 0x02], &tcp),
            ReplayClass::Unsafe
        );
        // Short TLS-looking prefix (under 6 bytes) is not a ClientHello.
        assert_eq!(
            classify_first_payload(&[0x16, 0x03, 0x01, 0x00], &tcp),
            ReplayClass::Unsafe
        );
        // Plaintext HTTP is Opaque upstream — every method, idempotent or not.
        assert_eq!(
            classify_first_payload(b"GET / HTTP/1.1\r\n", &tcp),
            ReplayClass::Unsafe
        );
        assert_eq!(
            classify_first_payload(b"POST /submit HTTP/1.1\r\n", &tcp),
            ReplayClass::Unsafe
        );
        // SOCKS greetings are not replay-safe.
        assert_eq!(
            classify_first_payload(&[0x05, 0x01, 0x00], &tcp),
            ReplayClass::Unsafe
        );
        // Opaque bytes stay opaque.
        assert_eq!(
            classify_first_payload(&[0xde, 0xad, 0xbe, 0xef], &tcp),
            ReplayClass::Unsafe
        );
        // DNS (port 53) is safe whatever the bytes are.
        assert_eq!(
            classify_first_payload(&[0xde, 0xad, 0xbe, 0xef], &dns),
            ReplayClass::Safe
        );
        // QUIC long-header packet on UDP: long-header bit + nonzero version.
        assert_eq!(
            classify_first_payload(&[0xc0, 0x00, 0x00, 0x00, 0x01, 0x00], &udp),
            ReplayClass::Safe
        );
        // Short-header UDP packet, and a long-header packet with a zero
        // version, are opaque.
        assert_eq!(
            classify_first_payload(&[0x40, 0x00, 0x00, 0x00, 0x01], &udp),
            ReplayClass::Unsafe
        );
        assert_eq!(
            classify_first_payload(&[0xc0, 0x00, 0x00, 0x00, 0x00], &udp),
            ReplayClass::Unsafe
        );
    }

    #[test]
    fn replay_buffer_refuses_overflow() {
        let tcp = Target::new(
            xray_routing::TargetAddr::Domain("example.com".to_owned()),
            443,
            Network::Tcp,
        );
        // A TLS ClientHello is replay-safe; "GET " no longer is (F3).
        let mut buf = ReplayBuffer::new(6);
        assert!(buf.push(&[0x16, 0x03, 0x01, 0x00, 0x00, 0x01]));
        assert!(buf.replayable(&tcp));
        assert!(!buf.push(b"xx")); // would exceed the 6-byte cap
        assert!(!buf.replayable(&tcp));
        assert_eq!(buf.len(), 6);
    }

    #[test]
    fn stall_interrupt_cuts_only_idle_connections_on_a_dead_member() {
        let g = group(&["proxy@0", "proxy@1"]);
        let idle_id = g.register_connection(0);
        let live_id = g.register_connection(0);
        {
            let mut inner = g.inner.lock().unwrap();
            inner.live.get_mut(&idle_id).unwrap().last_rx =
                Instant::now() - STALLED_AFTER - Duration::from_secs(1);
            // live_id keeps last_rx = now.
        }
        assert_eq!(g.connection_count(0), 2);
        g.record_probe(0, Err("dial failed".to_owned()));
        assert_eq!(status(&g)["members"][0]["state"], "dead");
        let stalled = g.stalled_connection_ids();
        assert_eq!(stalled, vec![idle_id]);
        assert!(!stalled.contains(&live_id));
        g.unregister_connection(idle_id);
        assert!(g.stalled_connection_ids().is_empty());
        assert_eq!(g.connection_count(0), 1);
    }

    #[test]
    fn stall_interrupt_is_off_when_config_disables_it() {
        let cfg = AutoselectSettings::from_config(&AutoselectOutboundSettings {
            interrupt_stalled: Some(false),
            ..Default::default()
        });
        let g = AutoselectGroup::new(
            "proxy".to_owned(),
            cfg,
            vec!["proxy@0".to_owned()],
        );
        let id = g.register_connection(0);
        {
            let mut inner = g.inner.lock().unwrap();
            inner.live.get_mut(&id).unwrap().last_rx =
                Instant::now() - Duration::from_secs(30);
        }
        g.record_probe(0, Err("dial failed".to_owned()));
        assert!(g.stalled_connection_ids().is_empty());
    }

    #[test]
    fn real_traffic_marks_member_alive_and_blocks_death() {
        let g = group(&["proxy@0", "proxy@1"]);
        g.record_probe(0, Err("dial failed".to_owned()));
        assert_eq!(status(&g)["members"][0]["state"], "dead");
        g.record_outcome(0, Outcome::Success, None);
        assert_eq!(status(&g)["members"][0]["state"], "alive");
    }

    #[test]
    fn due_probes_mark_and_release_unmarks() {
        let g = group(&["proxy@0", "proxy@1"]);
        let due = g.due_probes();
        assert_eq!(due, vec![0, 1]);
        assert!(g.due_probes().is_empty());
        g.release_probe(0);
        assert_eq!(g.due_probes(), vec![0]);
    }

    #[test]
    fn plan_is_bounded_by_max_attempts() {
        let g = group(&["proxy@0", "proxy@1", "proxy@2", "proxy@3", "proxy@4"]);
        assert_eq!(g.plan().len(), DEFAULT_MAX_ATTEMPTS as usize);
    }

    #[test]
    fn short_error_keeps_innermost_cause() {
        assert_eq!(
            short_error("transport/internet/websocket: failed to dial > connection reset by peer"),
            "connection reset by peer"
        );
    }
}

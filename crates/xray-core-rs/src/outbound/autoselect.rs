//! DMcore: the `autoselect` outbound — a group of member outbounds that sends
//! every connection through the healthiest member, fails over without the
//! client noticing, and keeps probing the members so the next choice is ready
//! before it is needed.
//!
//! Faithful port of CluvexStudio/Xray-core `proxy/autoselect` at
//! `7b4c3ceb1534` (`group.go`, `member.go`, `monitor.go`, `status.go`,
//! `settings.go`), with the policy numbers, the selection hysteresis and the
//! status JSON shape kept identical so the app can read the core the way
//! ZedSecure reads its core.
//!
//! v1 deltas vs the Go handler (all deliberate, all recorded):
//! - No `conn.go` attempt tracking: no hedge races, no first-byte attempt
//!   budget, no replay of buffered bytes onto another member. A dial that
//!   fails is retried on the next member of the plan (nothing was sent yet,
//!   so there is nothing to replay); a stall after connect is caught by the
//!   probe loop and by the member's own timeout, not by a racing attempt.
//! - No cutting of stalled connections on a dead member (`interruptStalled`
//!   is parsed and stored but the cut is not performed): the Rust core has
//!   no per-connection last-activity in its snapshots, so a stalled flow
//!   waits for its own timeout. Same limitation the app-side port had.
//! - A recovery never overrides a pin (1.0.25): a member that comes back
//!   used to drag the selection away from the pinned one, so the speed-drop
//!   pin and the core fought each other every probe round.
//! - Failover switches are capped at one per FAILOVER_DWELL (1.0.25): the
//!   failover arm had no dwell at all, so while an operator resets the
//!   probes the core flipped members on every probe result and the tunnel
//!   never settled.
//! - `connections` in the status is 0: the group does not track live flows
//!   yet (the app-side port did not either).
//! - Members are resolved once, at core creation, from the config. The Go
//!   handler re-resolves them every 10 s because handlers can be added
//!   after the group is created; a Rust core's outbound set is fixed.
//! - The monitor (probe loop) lives outside this file: `Core::start` spawns
//!   one per group, like the observatory runtime. This file owns the state
//!   machine and the status; the monitor drives `due_probes` / `record_probe`.

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::Rng;
use tokio::sync::Notify;
use xray_config::AutoselectOutboundSettings;

// Defaults, mirroring `settings.go`.
pub const DEFAULT_PROBE_URL: &str = "https://www.gstatic.com/generate_204";
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_ACTIVE_INTERVAL: Duration = Duration::from_secs(30);
pub const DEFAULT_STANDBY_INTERVAL: Duration = Duration::from_secs(120);
pub const DEFAULT_STANDBY_COUNT: i32 = 2;
pub const DEFAULT_SWEEP_INTERVAL: Duration = Duration::from_secs(600);
pub const DEFAULT_IDLE_AFTER: Duration = Duration::from_secs(180);
pub const DEFAULT_SWITCH_RATIO_PERMILLE: u32 = 300;
pub const DEFAULT_SWITCH_MIN_GAIN: Duration = Duration::from_millis(60);
pub const DEFAULT_MIN_DWELL: Duration = Duration::from_secs(60);
/// Failover switches are capped at one per FAILOVER_DWELL (1.0.25): without
/// it the core flips members on every probe result while an operator resets
/// the probes, so the tunnel never settles on one member. The dial plan
/// still retries the alternatives on every connection, so traffic keeps
/// flowing through the fallbacks meanwhile. Startup grace is exempt —
/// finding the first working member must stay fast.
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

/// Effective settings, every default applied — mirrors Go `newSettings`.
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
            fallback_probe_url: cfg.fallback_probe_url.clone(),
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

fn median_ms(ds: &[Duration]) -> f64 {
    let mut v: Vec<f64> = ds.iter().map(|d| d.as_secs_f64() * 1000.0).collect();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = v.len();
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
    /// Last sampled group-level downlink counter (accounting is per selected
    /// outbound node, and the group is that node).
    group_counter_value: u64,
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
                group_counter_value: 0,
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
    /// current downlink counter value; any move means bytes arrived.
    pub fn note_bytes(&self, tag: &str, downlink: u64) {
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        if let Some(&i) = inner.by_tag.get(tag) {
            let m = &mut inner.members[i];
            if downlink != m.counter_value {
                if downlink > 0 {
                    m.last_bytes_at = Some(now);
                }
                m.counter_value = downlink;
            }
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

    /// Group-level downlink accounting: the registry counts bytes under the
    /// group tag, not the member's, so a moving counter is credited to the
    /// member currently selected.
    pub fn note_group_bytes(&self, downlink: u64) {
        let mut inner = self.inner.lock().unwrap();
        if downlink != inner.group_counter_value {
            if downlink > 0 {
                if let Some(sel) = inner.selected {
                    inner.members[sel].last_bytes_at = Some(Instant::now());
                }
            }
            inner.group_counter_value = downlink;
        }
    }

    pub fn is_idle(&self) -> bool {
        self.inner.lock().unwrap().idle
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

    /// Forces every new connection onto one member; an empty tag returns to
    /// automatic selection. Reports whether the member exists.
    pub fn pin(&self, tag: &str) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if !tag.is_empty() && !inner.by_tag.contains_key(tag) {
            return false;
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
        for m in &inner.members {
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
            let mut obj = serde_json::json!({
                "tag": m.tag,
                "state": m.state.as_str(),
                "delayMs": delay_ms,
                "lastDelayMs": last_delay_ms,
                "jitterMs": m.jitter().as_millis() as i64,
                "samples": m.delays.len(),
                "score": score,
                "failRatio": (m.fail_ratio(now) * 100.0).round() / 100.0,
                "connections": 0,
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

    /// Applies the selection policy; returns the member new connections go to.
    fn select_locked(&mut self, now: Instant, cfg: &AutoselectSettings) -> Option<usize> {
        if self.members.is_empty() {
            return None;
        }
        if !self.pinned.is_empty() {
            if let Some(&i) = self.by_tag.get(&self.pinned) {
                self.set_selected_locked(i, REASON_PINNED, now, cfg);
                return self.selected;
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
                // 1.0.25: a pin is a promise — a recovering member must not
                // drag the selection away from the pinned one (the
                // pin/recovered fight in the 1.0.23 on-device log).
                if was_not_alive
                    && was_down
                    && self.pinned.is_empty()
                    && self
                        .selected
                        .is_some_and(|s| self.members[s].state == MemberState::Dead)
                {
                    self.set_selected_locked(index, REASON_RECOVERED, now, cfg);
                }
                return;
            }
            Outcome::Slow => {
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
                // 1.0.25: a pin is a promise — see record_outcome_locked.
                if was_down
                    && self.pinned.is_empty()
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
        // v1: stalled connections are NOT cut (see the module docs).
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
        let status: serde_json::Value = serde_json::from_str(&g.status_json()).unwrap();
        assert_eq!(status["tag"], "proxy");
        assert_eq!(status["selected"], "proxy@0");
        assert_eq!(status["members"][0]["state"], "alive");
        assert_eq!(status["members"][0]["delayMs"], 120);
        assert_eq!(status["members"][0]["samples"], 1);
        assert_eq!(status["members"][1]["delayMs"], -1);
        assert!(status.get("pinned").is_none());
    }

    #[test]
    fn probe_failure_kills_unknown_member_and_fails_over() {
        let g = group(&["proxy@0", "proxy@1"]);
        assert_eq!(g.select(), Some(0));
        g.record_probe(1, Ok(Duration::from_millis(200)));
        g.record_probe(0, Err("dial failed".to_owned()));
        let status: serde_json::Value = serde_json::from_str(&g.status_json()).unwrap();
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
        let status: serde_json::Value = serde_json::from_str(&g.status_json()).unwrap();
        assert!(status.get("pinned").is_none());
    }

    #[test]
    fn pin_survives_member_recovery() {
        // 1.0.25: a recovering member used to drag the selection away from
        // the pinned one (the pin/recovered fight in the 1.0.23 on-device
        // log). Pin proxy@1, kill it, then revive proxy@0: the selection
        // must stay on proxy@1.
        let g = group(&["proxy@0", "proxy@1"]);
        assert_eq!(g.select(), Some(0));
        g.record_probe(0, Err("dial failed".to_owned()));
        // proxy@0 died, so the core failed over to the only usable member.
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@1"));
        assert!(g.pin("proxy@1"));
        g.record_probe(1, Err("dial failed".to_owned()));
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@1"));
        g.record_probe(0, Ok(Duration::from_millis(120)));
        assert_eq!(g.selected_tag().as_deref(), Some("proxy@1"));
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

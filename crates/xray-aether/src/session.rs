// Jobs and sessions: the in-process replacement for the spawned core.
//
// The app used to start `libaether.so` as an OS process, wait up to 15 s
// for the old core to die, watch its stdout, probe its SOCKS listener,
// and SIGTERM/SIGKILL it on stop. All of that is dead code after the
// merge. What replaces it:
// - [`Job`] — one vendored-core job (`aether_core_start`, scan, verify,
//   tunnel, register, identity-open), polled with [`Job::poll`] and ended
//   with [`Job::cancel`]. A scan can be cancelled mid-scan, which is the
//   in-process form of killing the old core mid-scan.
// - [`Session`] — one WARP session: a `core_start` job plus the
//   single-session guard. Readiness is "the job is running and the
//   in-core SOCKS listener is bound", not a SOCKS greeting probe plus a
//   `/proc` parentage check — the app dials `127.0.0.1:<listen_port>` and
//   the core answers, or the job has already failed and [`Session::poll`]
//   says why.
// - Panic isolation lives in [`crate::bridge`]: a WARP panic ends the job
//   with an error, it never kills the whole core or the VPN service.
//
// One session at a time. Aether's `run_with` turns its argv into
// process-global env vars (`AETHER_CONFIG`, `AETHER_SOCKS`, …), so two
// concurrent sessions would fight over the same globals — and the app
// itself is a singleton (`AetherEngine`). [`Session::start`] therefore
// fails while another session is live; a `--register` job takes the same
// guard ([`register::register_start`]), because it too runs `parse_args`
// → `run_with` on the same process-global env and would otherwise
// rewrite a live session's vars mid-run. Scan/identity jobs do not take
// the guard: they run without listeners and, since audit-1029, every
// job-starting bridge function clears all `AETHER_*` vars first.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::Value;

use crate::bridge::{self, JobPoll};
use crate::{AetherError, AetherEvent, Settings};

/// A finished job's state, from the vendored core's own words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    /// Still running.
    Running,
    /// The job ended on its own (`{"state": "closed"}`): the tunnel
    /// closed, the scan found its endpoint, the registration wrote its
    /// identities.
    Closed,
    /// The job was cancelled (`{"state": "stopped"}`).
    Stopped,
}

/// One vendored-core job, named by the id `aether_*_start` returned.
#[derive(Debug)]
pub struct Job {
    id: u64,
    /// True when this job holds the single-session guard (a `--register`
    /// job started through [`crate::register::register_start`]). The
    /// guard is released when the job is freed or dropped, so a register
    /// job can never wedge it; a session job never sets this, because
    /// [`Session`] owns the guard itself.
    holds_session_guard: bool,
}

impl Job {
    /// Wraps a job id the vendored core returned.
    pub fn new(id: u64) -> Self {
        Job {
            id,
            holds_session_guard: false,
        }
    }

    /// Wraps a job id for a job that took the single-session guard.
    pub(crate) fn new_with_session_guard(id: u64) -> Self {
        Job {
            id,
            holds_session_guard: true,
        }
    }

    /// The vendored core's job id.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Polls the job once. A done job's inner reply is checked: an
    /// `{"ok": false}` result becomes an error here, so a failed scan or
    /// a failed registration surfaces at the poll, not later.
    pub fn poll(&self) -> Result<JobState, AetherError> {
        match bridge::job_poll(self.id)? {
            JobPoll::Running => Ok(JobState::Running),
            JobPoll::Done(result) => {
                let ok = result
                    .get("ok")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if !ok {
                    let message = result
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("the aether job failed without a message")
                        .to_string();
                    return Err(AetherError::Core(message));
                }
                match result.get("state").and_then(Value::as_str) {
                    Some("closed") => Ok(JobState::Closed),
                    Some("stopped") => Ok(JobState::Stopped),
                    _ => Ok(JobState::Closed),
                }
            }
        }
    }

    /// Polls until the job finishes or `timeout` passes, sleeping
    /// `interval` between polls. Times out with a core error, leaving the
    /// job running — call [`Job::cancel`] to end it then.
    pub fn wait(&self, timeout: Duration, interval: Duration) -> Result<JobState, AetherError> {
        let start = std::time::Instant::now();
        loop {
            match self.poll()? {
                JobState::Running => {
                    if start.elapsed() >= timeout {
                        return Err(AetherError::Core(format!(
                            "the aether job {} did not finish within {timeout:?}",
                            self.id
                        )));
                    }
                    std::thread::sleep(interval);
                }
                state => return Ok(state),
            }
        }
    }

    /// Asks the job to stop. The poll then reports `Stopped`.
    pub fn cancel(&self) -> Result<(), AetherError> {
        bridge::job_cancel(self.id)
    }

    /// Frees a job's registry slot (cancelling it first, as the
    /// vendored core does). Consumes the job.
    pub fn free(self) -> Result<(), AetherError> {
        bridge::job_free(self.id)
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        // A register job holds the single-session guard for its lifetime;
        // releasing it here (as well as on the free path, which consumes
        // the job and drops it right after) keeps a dropped handle from
        // wedging every later session. Session jobs never set the flag.
        if self.holds_session_guard {
            self.holds_session_guard = false;
            SESSION_ACTIVE.store(false, Ordering::SeqCst);
        }
    }
}

/// True while a [`Session`] is live. Guarding this way, rather than by
/// holding a lock across the session, keeps a crashed session from
/// wedging the guard forever: [`Session::drop`] always releases it.
static SESSION_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Tries to take the single-session guard for a `--register` job. A
/// register job rewrites the same process-global `AETHER_*` vars a live
/// session runs on, so it must never run beside one. Returns false while
/// a session is live; the caller must not start the job then.
pub(crate) fn try_take_register_guard() -> bool {
    SESSION_ACTIVE
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
}

/// Releases the single-session guard taken by
/// [`try_take_register_guard`], for the paths where the job never
/// started (bad argv, failed start). A started job's guard is released
/// by [`Job::free`] / `Job`'s `Drop` instead.
pub(crate) fn release_register_guard() {
    SESSION_ACTIVE.store(false, Ordering::SeqCst);
}

/// One WARP session: a `core_start` job plus the single-session guard.
///
/// Start with [`Session::start`] (raw argv, exactly what the app builds
/// today) or [`Session::start_from_settings`] (built from
/// [`Settings`]). Stop with [`Session::stop`], which cancels the job and
/// frees its slot; dropping the session does the same best-effort. A
/// session that ends on its own (the listener breaks, Tor/Psiphon inside
/// the tunnel ends) reports through [`Session::poll`], and the reason is
/// in the error or in [`Session::drain_events`].
pub struct Session {
    job: Job,
    listen_port: u16,
    released: AtomicBool,
}

impl Session {
    /// Starts a session from the core's argv — the exact CLI the app
    /// already builds (`AetherArgs.kt`). Fails while another session is
    /// live, and fails fast on invalid settings-shaped argv only in the
    /// sense that the core fails the job; poll the session to learn why.
    pub fn start(argv: Vec<String>) -> Result<Session, AetherError> {
        if SESSION_ACTIVE
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(AetherError::InvalidArgument(
                "an aether session is already running".to_string(),
            ));
        }
        let job = match bridge::core_start(&argv) {
            Ok(id) => Job::new(id),
            Err(err) => {
                SESSION_ACTIVE.store(false, Ordering::SeqCst);
                return Err(err);
            }
        };
        let listen_port = listen_port_of(&argv);
        Ok(Session {
            job,
            listen_port,
            released: AtomicBool::new(false),
        })
    }

    /// Starts a session from structured settings. Validates first (port
    /// range, fragment ranges, endpoints), then builds the argv and
    /// starts it.
    pub fn start_from_settings(settings: &Settings) -> Result<Session, AetherError> {
        settings.validate()?;
        Session::start(settings.argv())
    }

    /// The job behind this session.
    pub fn job_id(&self) -> u64 {
        self.job.id()
    }

    /// The SOCKS5 listen port the app dials (`--bind`).
    pub fn listen_port(&self) -> u16 {
        self.listen_port
    }

    /// The secondary-socks port Xray listens on for this session's
    /// upstream dial-out (listen port + 3).
    pub fn secondary_socks_port(&self) -> u16 {
        self.listen_port
            .saturating_add(crate::SECONDARY_SOCKS_OFFSET)
    }

    /// Polls the session once: running, closed on its own, or stopped.
    /// A core failure is an error; use [`AetherError::is_no_ech_key`] to
    /// tell the no-ECH-key stop apart.
    pub fn poll(&self) -> Result<JobState, AetherError> {
        self.job.poll()
    }

    /// Polls until the session ends or `timeout` passes.
    pub fn wait(&self, timeout: Duration, interval: Duration) -> Result<JobState, AetherError> {
        self.job.wait(timeout, interval)
    }

    /// Asks the session to stop (the in-process form of SIGTERM). The
    /// job ends promptly; there is no 15 s wait and no SIGKILL, because
    /// there is no process left to kill.
    pub fn cancel(&self) -> Result<(), AetherError> {
        self.job.cancel()
    }

    /// Takes all buffered [`AetherEvent`]s, oldest first.
    pub fn drain_events(&self) -> Vec<AetherEvent> {
        crate::events::drain_events()
    }

    /// Cancels the session and frees its job slot, then releases the
    /// single-session guard. Consumes the session; `mem::forget` keeps
    /// `Drop` from running a second release on the same job.
    pub fn stop(self) -> Result<(), AetherError> {
        let _ = self.job.cancel();
        let result = bridge::job_free(self.job.id());
        self.release_guard();
        std::mem::forget(self);
        result
    }

    fn release_guard(&self) {
        if !self.released.swap(true, Ordering::SeqCst) {
            SESSION_ACTIVE.store(false, Ordering::SeqCst);
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Best effort: a session must never wedge the guard, and a drop
        // must never panic. The job slot is freed by the core's own
        // registry when the process ends; cancelling here is a courtesy.
        if !self.released.swap(true, Ordering::SeqCst) {
            let _ = bridge::job_cancel(self.job.id());
            let _ = bridge::job_free(self.job.id());
            SESSION_ACTIVE.store(false, Ordering::SeqCst);
        }
    }
}

/// Reads the `--bind` port out of an argv, defaulting to 10829. The app
/// always sets `--bind` explicitly; the default only covers hand-written
/// argv that does not.
fn listen_port_of(argv: &[String]) -> u16 {
    let mut index = 0;
    while index < argv.len() {
        if argv[index] == "--bind" {
            if let Some(value) = argv.get(index + 1) {
                if let Some((_, port)) = value.rsplit_once(':') {
                    if let Ok(port) = port.parse::<u16>() {
                        return port;
                    }
                }
            }
        }
        index += 1;
    }
    crate::DEFAULT_SOCKS_PORT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listen_port_is_read_from_bind() {
        assert_eq!(
            listen_port_of(&["--masque".to_string(), "--bind".to_string(), "127.0.0.1:10829".to_string()]),
            10829
        );
        assert_eq!(listen_port_of(&["--masque".to_string()]), 10829);
        assert_eq!(
            listen_port_of(&["--bind".to_string(), "127.0.0.1:99999".to_string()]),
            10829
        );
    }
}

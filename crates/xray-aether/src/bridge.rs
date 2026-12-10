// Raw bridge over the vendored Aether crate's own C API (`aether::ffi`).
//
// Every function here is a thin, safe wrapper: it takes Rust values, hands
// JSON/C strings to one `aether_*` function, takes the JSON reply back, and
// frees it with `aether_string_free`. Two boundaries are guarded:
//
// 1. The vendored FFI already catches panics inside `respond`/`spawn_job`
//    and reports them as `{"ok":false,"error":"the core panicked"}`.
// 2. This module wraps each call in `catch_unwind` as well, so a panic in
//    the shim itself (a bad pointer, a poisoned lock) is reported as
//    [`AetherError::Panic`] instead of unwinding into DMcore.
//
// The reply protocol (from `aether/src/ffi.rs`, tag v2.4.0) is JSON in /
// JSON out, polled, with no callbacks:
// - every reply carries `"ok": true` or `{"ok": false, "error": "..."}`;
// - `aether_core_start` / scan / verify / tunnel / identity-open return
//   `{"job": <id>}`; the work is polled with `aether_job_poll`, which
//   answers `{"state": "running"}` or `{"state": "done", "result": {...}}`
//   where `result` is itself an ok/error reply;
// - a job that finishes normally reports `{"state": "closed"}`; one ended
//   by `aether_job_cancel` reports `{"state": "stopped"}`;
// - `aether_identity_open`'s done result carries `{"identity": <id>,
//   "summary": {...}, "path": "...", "lastconn_path": "..."}`;
// - `aether_scan_start`'s done result carries `{"endpoint": "ip:port"}`;
// - `aether_verify_start`'s done result carries `{"reachable": bool}`.

use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};

use serde_json::Value;

use crate::AetherError;

/// What `aether_job_poll` answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobPoll {
    /// The job is still running.
    Running,
    /// The job finished; the value is the job's own ok/error reply.
    Done(Value),
}

/// Reads a reply string out of the vendored core and frees it.
///
/// A null reply is a bug in the vendored core, not a normal failure, and
/// is reported as such.
fn take_reply(raw: *mut c_char) -> Result<String, AetherError> {
    if raw.is_null() {
        return Err(AetherError::Core(
            "the aether core returned a null reply".to_string(),
        ));
    }
    let text = unsafe {
        match CStr::from_ptr(raw).to_str() {
            Ok(text) => text.to_string(),
            Err(_) => {
                let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                    aether::ffi::aether_string_free(raw);
                }));
                return Err(AetherError::Core(
                    "the aether core returned a reply that is not utf-8".to_string(),
                ));
            }
        }
    };
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        aether::ffi::aether_string_free(raw);
    }));
    Ok(text)
}

/// Turns a reply JSON value into a result: `"ok": true` passes the value
/// through, `"ok": false` becomes an error. "there is no …" errors become
/// [`AetherError::NotFound`] so callers can tell a stale handle from a
/// core failure.
fn check_ok(value: Value) -> Result<Value, AetherError> {
    let ok = value
        .get("ok")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if ok {
        return Ok(value);
    }
    let message = value
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("the aether core failed without a message")
        .to_string();
    if message.starts_with("there is no job ")
        || message.starts_with("there is no identity ")
        || message.starts_with("there is no sign-in session ")
    {
        return Err(AetherError::NotFound(message));
    }
    Err(AetherError::Core(message))
}

/// Calls one vendored FFI function that returns a JSON reply string.
fn call<F>(work: F) -> Result<Value, AetherError>
where
    F: FnOnce() -> *mut c_char,
{
    let raw = match catch_unwind(AssertUnwindSafe(work)) {
        Ok(raw) => raw,
        Err(_) => return Err(AetherError::Panic),
    };
    let text = take_reply(raw)?;
    let value: Value = serde_json::from_str(&text).map_err(|err| {
        AetherError::Core(format!("the aether core returned unusable json: {err}"))
    })?;
    check_ok(value)
}

/// Calls one vendored FFI function that takes a JSON payload string.
fn call_json<F>(payload: &str, work: F) -> Result<Value, AetherError>
where
    F: FnOnce(*const c_char) -> *mut c_char,
{
    let arg = CString::new(payload).map_err(|_| {
        AetherError::InvalidArgument("the payload holds a null byte".to_string())
    })?;
    call(|| work(arg.as_ptr()))
}

/// The vendored core's version, e.g. `"2.4.0"`.
pub fn version() -> Result<String, AetherError> {
    let reply = call(|| unsafe { aether::ffi::aether_version() })?;
    reply
        .get("version")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| {
            AetherError::Core("the aether version reply has no version".to_string())
        })
}

/// Polls a job: running, or done with the job's own ok/error reply.
pub fn job_poll(id: u64) -> Result<JobPoll, AetherError> {
    let reply = call(|| unsafe { aether::ffi::aether_job_poll(id) })?;
    match reply.get("state").and_then(Value::as_str) {
        Some("running") => Ok(JobPoll::Running),
        Some("done") => match reply.get("result") {
            Some(result) => Ok(JobPoll::Done(result.clone())),
            None => Err(AetherError::Core(format!(
                "the aether job {id} finished without a result"
            ))),
        },
        _ => Err(AetherError::Core(format!(
            "the aether job {id} poll reply has no state"
        ))),
    }
}

/// Asks a running job to stop. The job's poll result then reports
/// `{"state": "stopped"}`. Cancelling a finished job is a no-op.
pub fn job_cancel(id: u64) -> Result<(), AetherError> {
    call(|| unsafe { aether::ffi::aether_job_cancel(id) })?;
    Ok(())
}

/// Frees a job's registry slot. Also cancels it first (the vendored core
/// does that itself in `aether_job_free`). Freeing an unknown id is a
/// no-op; the reply carries `"freed": null` then.
pub fn job_free(id: u64) -> Result<(), AetherError> {
    call(|| unsafe { aether::ffi::aether_job_free(id) })?;
    Ok(())
}

/// Removes every `AETHER_*` environment variable from this process.
///
/// The vendored Aether core configures itself through process-global env
/// vars, and its `cli::parse_args` only ever sets (or appends to) them —
/// it never clears one. Without a reset here, a previous run's DNS,
/// ECH, fragment, peer, Psiphon/Tor and TLS-fingerprint settings leak
/// into the next run, and the two append vars (`AETHER_TOR_BRIDGES`,
/// `AETHER_TOR_PT`) accumulate across runs. Every job-starting function
/// in this module calls this first, so each job — session, register,
/// scan, verify, tunnel, team sign-in — starts from a clean slate, and
/// the mid-run mutations the vendored core itself makes (e.g.
/// `AETHER_UPSTREAM` / `AETHER_MASQUE_HTTP2` for reverse carriers) stay
/// contained to that run. Vars the caller set through
/// `aetherSetEnvironmentVariable` are re-applied by the argv this job
/// was started with; nothing outside the argv is meant to survive.
fn clear_aether_env() {
    let stale: Vec<String> = std::env::vars_os()
        .filter_map(|(key, _)| key.into_string().ok())
        .filter(|key| key.starts_with("AETHER_"))
        .collect();
    for key in stale {
        std::env::remove_var(key);
    }
}

/// Runs the whole Aether pipeline from a JSON array of CLI-arg strings —
/// the exact CLI the app already builds (`AetherArgs.kt`). Returns the job
/// id; poll it for `{"state": "closed"}` / `{"state": "stopped"}` or an
/// error. The argv is validated by the core itself (`cli::parse_args`);
/// a bad flag fails the job, not this call. Every `AETHER_*` env var is
/// removed first (see [`clear_aether_env`]), so no setting leaks in from
/// a previous run.
pub fn core_start(argv: &[String]) -> Result<u64, AetherError> {
    clear_aether_env();
    let text = serde_json::to_string(argv).map_err(|err| {
        AetherError::InvalidArgument(format!("the argv is not usable json: {err}"))
    })?;
    let reply = call_json(&text, |arg| unsafe {
        aether::ffi::aether_core_start(arg)
    })?;
    reply
        .get("job")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            AetherError::Core("the aether core start reply has no job".to_string())
        })
}

/// Opens (provisions if needed) the identity at `payload["path"]` as a job.
/// The done result carries `{"identity": <id>, "summary": {...}}`.
/// Payload: `{"path", "transport"? ("masque"|"wireguard"), "model"?,
/// "locale"?, "team"?}`. Transport names follow
/// `aether::api::Transport::parse`: `wg`/`wireguard`/`warp` mean WireGuard,
/// anything else means MASQUE.
/// Every `AETHER_*` env var is removed first (see [`clear_aether_env`]).
pub fn identity_open(payload: &str) -> Result<u64, AetherError> {
    clear_aether_env();
    let reply = call_json(payload, |arg| unsafe {
        aether::ffi::aether_identity_open(arg)
    })?;
    reply
        .get("job")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            AetherError::Core("the aether identity open reply has no job".to_string())
        })
}

/// The summary of a live identity handle: device id, assigned addresses,
/// MASQUE certificate state. See `aether::api::IdentitySummary`.
pub fn identity_summary(id: u64) -> Result<Value, AetherError> {
    let reply = call(|| unsafe { aether::ffi::aether_identity_summary(id) })?;
    reply.get("summary").cloned().ok_or_else(|| {
        AetherError::Core(format!("the aether identity {id} summary reply has no summary"))
    })
}

/// Frees an identity handle. Unknown ids are a no-op.
pub fn identity_free(id: u64) -> Result<(), AetherError> {
    call(|| unsafe { aether::ffi::aether_identity_free(id) })?;
    Ok(())
}

/// Starts an endpoint scan as a job. The done result carries
/// `{"endpoint": "ip:port"}`. Payload: `{"transport"?, "mode"?, "ip"?,
/// "profile"?, "ports"?, "excluded"?, "ech"?}`. Cancellable mid-scan.
/// Every `AETHER_*` env var is removed first (see [`clear_aether_env`]).
pub fn scan_start(identity: u64, payload: &str) -> Result<u64, AetherError> {
    clear_aether_env();
    let reply = call_json(payload, |arg| unsafe {
        aether::ffi::aether_scan_start(identity, arg)
    })?;
    reply
        .get("job")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            AetherError::Core("the aether scan start reply has no job".to_string())
        })
}

/// Verifies one endpoint as a job. The done result carries
/// `{"reachable": bool}`. Payload: `{"peer", "transport"?, "socks"?,
/// "http"?, "profile"?, "keepalive"?, "ech"?}`.
/// Every `AETHER_*` env var is removed first (see [`clear_aether_env`]).
pub fn verify_start(identity: u64, payload: &str) -> Result<u64, AetherError> {
    clear_aether_env();
    let reply = call_json(payload, |arg| unsafe {
        aether::ffi::aether_verify_start(identity, arg)
    })?;
    reply
        .get("job")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            AetherError::Core("the aether verify start reply has no job".to_string())
        })
}

/// Opens one tunnel to a pinned peer as a job. The done result carries
/// `{"state": "closed"}` (the tunnel ended on its own) or
/// `{"state": "stopped"}` (cancelled). Same payload shape as verify.
/// Every `AETHER_*` env var is removed first (see [`clear_aether_env`]).
pub fn tunnel_start(identity: u64, payload: &str) -> Result<u64, AetherError> {
    clear_aether_env();
    let reply = call_json(payload, |arg| unsafe {
        aether::ffi::aether_tunnel_start(identity, arg)
    })?;
    reply
        .get("job")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            AetherError::Core("the aether tunnel start reply has no job".to_string())
        })
}

// --- Zero Trust (deferred by the app, but not lost) ----------------------
// The app exposes none of this today. These are thin pass-throughs to the
// vendored crate's team FFI functions so the surface survives the merge;
// nothing in this crate calls them.

/// Starts a Zero Trust email sign-in as a job; the done result carries
/// `{"token": "..."}`. Payload: `{"team", "client_id"?, "client_secret"?,
/// "token"?, "email"?}`. Every `AETHER_*` env var is removed first
/// (see [`clear_aether_env`]); the payload carries the team details.
pub fn team_sign_in(payload: &str) -> Result<u64, AetherError> {
    clear_aether_env();
    let reply = call_json(payload, |arg| unsafe {
        aether::ffi::aether_team_sign_in(arg)
    })?;
    reply
        .get("job")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            AetherError::Core("the aether team sign-in reply has no job".to_string())
        })
}

/// Requests a Zero Trust login code by email as a job; the done result
/// carries `{"session": <id>, "email": "..."}`. Every `AETHER_*` env var
/// is removed first (see [`clear_aether_env`]).
pub fn team_code_request(payload: &str) -> Result<u64, AetherError> {
    clear_aether_env();
    let reply = call_json(payload, |arg| unsafe {
        aether::ffi::aether_team_code_request(arg)
    })?;
    reply
        .get("job")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            AetherError::Core("the aether team code request reply has no job".to_string())
        })
}

/// Re-sends the login code for a sign-in session, as a job.
pub fn team_code_resend(session: u64) -> Result<u64, AetherError> {
    let reply = call(|| unsafe { aether::ffi::aether_team_code_resend(session) })?;
    reply
        .get("job")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            AetherError::Core("the aether team code resend reply has no job".to_string())
        })
}

/// Submits a login code as a job; the done result carries
/// `{"signed_in": bool, "token"?: "..."}`.
pub fn team_code_submit(session: u64, code: &str) -> Result<u64, AetherError> {
    let arg = CString::new(code).map_err(|_| {
        AetherError::InvalidArgument("the login code holds a null byte".to_string())
    })?;
    let reply = call(|| unsafe { aether::ffi::aether_team_code_submit(session, arg.as_ptr()) })?;
    reply
        .get("job")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            AetherError::Core("the aether team code submit reply has no job".to_string())
        })
}

/// Frees a Zero Trust sign-in session.
pub fn team_session_free(id: u64) -> Result<(), AetherError> {
    call(|| unsafe { aether::ffi::aether_team_session_free(id) })?;
    Ok(())
}

/// Stores a Zero Trust token for later use (blocking call).
pub fn team_token_set(token: &str) -> Result<(), AetherError> {
    let arg = CString::new(token).map_err(|_| {
        AetherError::InvalidArgument("the token holds a null byte".to_string())
    })?;
    call(|| unsafe { aether::ffi::aether_team_token_set(arg.as_ptr()) })?;
    Ok(())
}

/// Clears the stored Zero Trust token (blocking call).
pub fn team_token_clear() -> Result<(), AetherError> {
    call(|| unsafe { aether::ffi::aether_team_token_clear() })?;
    Ok(())
}

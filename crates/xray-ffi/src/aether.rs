// Aether FFI (ABI 1.19, additive only).
//
// The vendored Aether core, driven in-process through `xray-aether`.
// All 1.18 symbols keep their signatures; these are new.
//
// Naming: the vendored crate already exports its own `aether_*` symbols
// (`aether_core_start`, `aether_job_poll`, …) into this library, so
// DMcore's surface is prefixed `xray_aether_*` to avoid a duplicate
// symbol. The app must call the `xray_aether_*` names.
//
// Capability signalling: the 32 bits of `xray_ffi_capabilities()` were
// all used (0–31), so Aether is bit 32,
// `XRAY_FFI_CAPABILITY_AETHER = 1 << 32`, declared in `lib.rs` and
// included in `XRAY_FFI_CAPABILITIES` — the existing doc on
// `xray_ffi_capabilities()` already says unknown bits are reserved for
// future additive revisions, so an older consumer that masks the bits it
// knows is unaffected. [`xray_ffi_capabilities_ex`] returns the same
// extended mask and is the forward-compatible query for bits >= 32.
//
// Conventions follow `lib.rs`: every function returns [`XrayStatus`],
// reports through the `*mut *mut XrayError` out-parameter, is wrapped
// in `ffi_status` (a panic anywhere becomes `XrayStatus::Panic`), and
// JSON answers use the buffer/`written` snapshot pattern
// (`write_utf8_output`: `*written` is always the JSON length, a null
// buffer is a size query, a short buffer is `BufferTooSmall`).
// Job ids and identity ids are the vendored core's own `u64` handles.
// A job poll answers `{"state":"running"}` or
// `{"state":"done","result":{...}}`; the inner `result` is the job's own
// ok/error reply — read its `"ok"` field, a failed scan or registration
// is reported there, not as an FFI status. `core_start` takes a JSON
// array of CLI-arg strings (the exact CLI the app already builds) or a
// null pointer for an empty argv.

use libc::c_char;

use super::{
    clear_error, ffi_status, required_utf8_argument, set_error, write_utf8_output,
    XrayError, XrayStatus, XRAY_FFI_ABI_MINOR, XRAY_FFI_CAPABILITIES,
};
use xray_aether::bridge::JobPoll;
use xray_aether::{AetherError, Fingerprint, RegisterKind, RegisterRequest};

/// Maps an [`AetherError`] onto the FFI status + error out-parameter.
fn aether_error_status(error: *mut *mut XrayError, source: AetherError) -> XrayStatus {
    let status = match &source {
        AetherError::InvalidArgument(_) => XrayStatus::InvalidArgument,
        // No dedicated status exists for a stale handle; the message
        // carries the detail, as it does for a bad argument.
        AetherError::NotFound(_) => XrayStatus::InvalidArgument,
        AetherError::Core(_) => XrayStatus::RuntimeError,
        AetherError::Panic => XrayStatus::Panic,
    };
    unsafe {
        set_error(error, status, source.to_string());
    }
    status
}

/// Checks a `*mut u64` job/identity id out-parameter.
unsafe fn required_id_output(
    output: *mut u64,
    name: &str,
    error: *mut *mut XrayError,
) -> Result<(), XrayStatus> {
    if output.is_null() {
        unsafe {
            set_error(
                error,
                XrayStatus::NullArgument,
                format!("{name} output is null"),
            );
        }
        return Err(XrayStatus::NullArgument);
    }
    Ok(())
}

/// Parses a fingerprint name (`chrome`, `chrome-120`, `firefox`,
/// `semi-python`, `go`) the way the app spells it.
fn fingerprint_from_str(value: &str) -> Option<Fingerprint> {
    match value {
        "chrome" => Some(Fingerprint::Chrome),
        "chrome-120" => Some(Fingerprint::Chrome120),
        "firefox" => Some(Fingerprint::Firefox),
        "semi-python" => Some(Fingerprint::SemiPython),
        "go" => Some(Fingerprint::Go),
        _ => None,
    }
}

/// Returns the extended capability mask, including bit 32 (`AETHER`).
/// Same value as `xray_ffi_capabilities()`; this is the
/// forward-compatible query for capability bits >= 32.
#[no_mangle]
pub extern "C" fn xray_ffi_capabilities_ex() -> u64 {
    XRAY_FFI_CAPABILITIES
}

/// Reports the vendored Aether release behind this ABI as JSON:
/// `{"aether_version":"2.4.0","aether_upstream_commit":"d58f9d56",
/// "abi_minor":19}`.
///
/// # Safety
///
/// `buffer`/`written` follow the snapshot contract in `lib.rs`: `written`
/// must point to a writable `usize`, `buffer` must be null or point to
/// `buffer_len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_version(
    buffer: *mut c_char,
    buffer_len: usize,
    written: *mut usize,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_version_inner(buffer, buffer_len, written, error)
        })
    }
}

unsafe fn xray_aether_version_inner(
    buffer: *mut c_char,
    buffer_len: usize,
    written: *mut usize,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    let json = serde_json::json!({
        "aether_version": xray_aether::AETHER_VERSION,
        "aether_upstream_commit": xray_aether::AETHER_UPSTREAM_COMMIT,
        "abi_minor": XRAY_FFI_ABI_MINOR,
    })
    .to_string();
    unsafe {
        write_utf8_output(&json, "aether version", buffer, buffer_len, written, error)
    }
}

/// Starts the whole Aether pipeline from a JSON array of CLI-arg strings
/// (the exact CLI the app already builds) and returns the job id in
/// `job_id`. A null `arguments` means an empty argv. Poll the job with
/// [`xray_aether_job_poll`]: `{"state":"closed"}` on a clean exit,
/// `{"state":"stopped"}` on cancel, an error result on failure (use
/// `AetherError::is_no_ech_key` on the message for the no-ECH-key stop).
/// One session at a time; starting a second fails with
/// `InvalidArgument`.
///
/// # Safety
///
/// `arguments` must be null or point to a valid NUL-terminated UTF-8
/// string. `job_id` must point to a writable `u64`.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_core_start(
    arguments: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_core_start_inner(arguments, job_id, error)
        })
    }
}

unsafe fn xray_aether_core_start_inner(
    arguments: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    if let Err(status) = unsafe { required_id_output(job_id, "aether job id", error) } {
        return status;
    }
    let argv: Vec<String> = if arguments.is_null() {
        Vec::new()
    } else {
        let text = match unsafe { required_utf8_argument(arguments, "arguments json", error) } {
            Ok(text) => text,
            Err(status) => return status,
        };
        match serde_json::from_str::<Vec<String>>(text) {
            Ok(argv) => argv,
            Err(source) => {
                unsafe {
                    set_error(
                        error,
                        XrayStatus::InvalidArgument,
                        format!("arguments json is not an array of strings: {source}"),
                    );
                }
                return XrayStatus::InvalidArgument;
            }
        }
    };
    match xray_aether::bridge::core_start(&argv) {
        Ok(id) => {
            unsafe {
                *job_id = id;
            }
            XrayStatus::Ok
        }
        Err(source) => aether_error_status(error, source),
    }
}

/// Polls an Aether job once, writing
/// `{"state":"running"}` or `{"state":"done","result":{...}}` as JSON.
/// The inner `result` is the job's own ok/error reply.
///
/// # Safety
///
/// `buffer`/`written` follow the snapshot contract in `lib.rs`.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_job_poll(
    job_id: u64,
    buffer: *mut c_char,
    buffer_len: usize,
    written: *mut usize,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_job_poll_inner(job_id, buffer, buffer_len, written, error)
        })
    }
}

unsafe fn xray_aether_job_poll_inner(
    job_id: u64,
    buffer: *mut c_char,
    buffer_len: usize,
    written: *mut usize,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    let json = match xray_aether::bridge::job_poll(job_id) {
        Ok(JobPoll::Running) => r#"{"state":"running"}"#.to_string(),
        Ok(JobPoll::Done(result)) => {
            serde_json::json!({"state": "done", "result": result}).to_string()
        }
        Err(source) => return aether_error_status(error, source),
    };
    unsafe {
        write_utf8_output(&json, "aether job poll", buffer, buffer_len, written, error)
    }
}

/// Asks a running Aether job to stop. The poll then reports
/// `{"state":"stopped"}`. Cancelling a finished job is a no-op.
///
/// # Safety
///
/// `error` must follow the error out-parameter contract in `lib.rs`.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_job_cancel(
    job_id: u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_job_cancel_inner(job_id, error)
        })
    }
}

unsafe fn xray_aether_job_cancel_inner(
    job_id: u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    match xray_aether::bridge::job_cancel(job_id) {
        Ok(()) => XrayStatus::Ok,
        Err(source) => aether_error_status(error, source),
    }
}

/// Frees an Aether job's registry slot (cancelling it first). Freeing an
/// unknown id is a no-op.
///
/// # Safety
///
/// `error` must follow the error out-parameter contract in `lib.rs`.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_job_free(
    job_id: u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_job_free_inner(job_id, error)
        })
    }
}

unsafe fn xray_aether_job_free_inner(
    job_id: u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    match xray_aether::bridge::job_free(job_id) {
        Ok(()) => XrayStatus::Ok,
        Err(source) => aether_error_status(error, source),
    }
}

/// Opens (provisioning if needed) the identity at `payload["path"]` as a
/// job and returns the job id in `job_id`. Payload JSON:
/// `{"path", "transport"? ("masque"|"wireguard"), "model"?, "locale"?,
/// "team"?}`. The done result carries
/// `{"identity": <id>, "summary": {...}, "path": "..."}`.
///
/// # Safety
///
/// `payload` must point to a valid NUL-terminated UTF-8 string.
/// `job_id` must point to a writable `u64`.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_identity_open(
    payload: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_identity_open_inner(payload, job_id, error)
        })
    }
}

unsafe fn xray_aether_identity_open_inner(
    payload: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    if let Err(status) = unsafe { required_id_output(job_id, "aether job id", error) } {
        return status;
    }
    let text = match unsafe { required_utf8_argument(payload, "identity payload json", error) } {
        Ok(text) => text,
        Err(status) => return status,
    };
    match xray_aether::bridge::identity_open(text) {
        Ok(id) => {
            unsafe {
                *job_id = id;
            }
            XrayStatus::Ok
        }
        Err(source) => aether_error_status(error, source),
    }
}

/// Writes the summary of a live identity handle as JSON
/// (`device_id`, `ipv4`, `ipv6`, `organization`, `gateway_proxy`,
/// `assigned_endpoint`, `has_masque_cert`, `cert_issued_at`,
/// `cert_usable`).
///
/// # Safety
///
/// `buffer`/`written` follow the snapshot contract in `lib.rs`.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_identity_summary(
    identity_id: u64,
    buffer: *mut c_char,
    buffer_len: usize,
    written: *mut usize,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_identity_summary_inner(identity_id, buffer, buffer_len, written, error)
        })
    }
}

unsafe fn xray_aether_identity_summary_inner(
    identity_id: u64,
    buffer: *mut c_char,
    buffer_len: usize,
    written: *mut usize,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    let json = match xray_aether::bridge::identity_summary(identity_id) {
        Ok(summary) => summary.to_string(),
        Err(source) => return aether_error_status(error, source),
    };
    unsafe {
        write_utf8_output(
            &json,
            "aether identity summary",
            buffer,
            buffer_len,
            written,
            error,
        )
    }
}

/// Frees an identity handle. Unknown ids are a no-op.
///
/// # Safety
///
/// `error` must follow the error out-parameter contract in `lib.rs`.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_identity_free(
    identity_id: u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_identity_free_inner(identity_id, error)
        })
    }
}

unsafe fn xray_aether_identity_free_inner(
    identity_id: u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    match xray_aether::bridge::identity_free(identity_id) {
        Ok(()) => XrayStatus::Ok,
        Err(source) => aether_error_status(error, source),
    }
}

/// Starts an endpoint scan as a job and returns the job id in `job_id`.
/// Payload JSON: `{"transport"?, "mode"?, "ip"?, "profile"?, "ports"?,
/// "excluded"?, "ech"?}`. The done result carries
/// `{"endpoint": "ip:port"}`. Cancellable mid-scan.
///
/// # Safety
///
/// `payload` must point to a valid NUL-terminated UTF-8 string.
/// `job_id` must point to a writable `u64`.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_scan_start(
    identity_id: u64,
    payload: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_scan_start_inner(identity_id, payload, job_id, error)
        })
    }
}

unsafe fn xray_aether_scan_start_inner(
    identity_id: u64,
    payload: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    if let Err(status) = unsafe { required_id_output(job_id, "aether job id", error) } {
        return status;
    }
    let text = match unsafe { required_utf8_argument(payload, "scan payload json", error) } {
        Ok(text) => text,
        Err(status) => return status,
    };
    match xray_aether::bridge::scan_start(identity_id, text) {
        Ok(id) => {
            unsafe {
                *job_id = id;
            }
            XrayStatus::Ok
        }
        Err(source) => aether_error_status(error, source),
    }
}

/// Starts a single-endpoint verification as a job and returns the job id
/// in `job_id`. Payload JSON: `{"peer", "transport"?, "socks"?,
/// "http"?, "profile"?, "keepalive"?, "ech"?}`. The done result carries
/// `{"reachable": bool}`.
///
/// # Safety
///
/// `payload` must point to a valid NUL-terminated UTF-8 string.
/// `job_id` must point to a writable `u64`.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_verify_start(
    identity_id: u64,
    payload: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_verify_start_inner(identity_id, payload, job_id, error)
        })
    }
}

unsafe fn xray_aether_verify_start_inner(
    identity_id: u64,
    payload: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    if let Err(status) = unsafe { required_id_output(job_id, "aether job id", error) } {
        return status;
    }
    let text = match unsafe { required_utf8_argument(payload, "verify payload json", error) } {
        Ok(text) => text,
        Err(status) => return status,
    };
    match xray_aether::bridge::verify_start(identity_id, text) {
        Ok(id) => {
            unsafe {
                *job_id = id;
            }
            XrayStatus::Ok
        }
        Err(source) => aether_error_status(error, source),
    }
}

/// Opens one tunnel to a pinned peer as a job and returns the job id in
/// `job_id`. Same payload shape as [`xray_aether_verify_start`]. The
/// done result carries `{"state": "closed"}` or `{"state": "stopped"}`.
///
/// # Safety
///
/// `payload` must point to a valid NUL-terminated UTF-8 string.
/// `job_id` must point to a writable `u64`.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_tunnel_start(
    identity_id: u64,
    payload: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_tunnel_start_inner(identity_id, payload, job_id, error)
        })
    }
}

unsafe fn xray_aether_tunnel_start_inner(
    identity_id: u64,
    payload: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    if let Err(status) = unsafe { required_id_output(job_id, "aether job id", error) } {
        return status;
    }
    let text = match unsafe { required_utf8_argument(payload, "tunnel payload json", error) } {
        Ok(text) => text,
        Err(status) => return status,
    };
    match xray_aether::bridge::tunnel_start(identity_id, text) {
        Ok(id) => {
            unsafe {
                *job_id = id;
            }
            XrayStatus::Ok
        }
        Err(source) => aether_error_status(error, source),
    }
}

/// Builds a [`RegisterRequest`] from the register payload JSON:
/// `{"kind" ("all"|"wg"|"masque"|"gool-classic"|"mim"|"gool"),
/// "files_dir" (required), "upstream"?, "tor_reverse"?, "psiphon_reverse"?,
/// "api_address"?, "api_sni"?, "api_host"?, "fragment"?, "fragment_size"?,
/// "fragment_delay"?, "ech"?, "ech_dns"?, "ech_domain"?, "fingerprint"?}`.
fn register_request_from_json(
    value: &serde_json::Value,
) -> Result<RegisterRequest, String> {
    let kind = value
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("all");
    let kind = match kind {
        "all" => RegisterKind::All,
        "wg" | "wireguard" | "warp" => RegisterKind::Wg,
        "masque" => RegisterKind::Masque,
        "gool-classic" => RegisterKind::GoolClassic,
        "mim" => RegisterKind::Mim,
        "gool" => RegisterKind::Gool,
        other => return Err(format!("unknown register kind {other:?}")),
    };
    let files_dir = value
        .get("files_dir")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "register payload has no files_dir".to_string())?;
    let mut request = RegisterRequest::new(kind, std::path::Path::new(files_dir));
    let string_field = |name: &str| value.get(name).and_then(serde_json::Value::as_str);
    request.upstream = string_field("upstream").map(str::to_string);
    request.tor_reverse = value
        .get("tor_reverse")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    request.psiphon_reverse = value
        .get("psiphon_reverse")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    request.api_address = string_field("api_address").map(str::to_string);
    request.api_sni = string_field("api_sni").map(str::to_string);
    request.api_host = string_field("api_host").map(str::to_string);
    request.fragment = value
        .get("fragment")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    request.fragment_size = string_field("fragment_size").map(str::to_string);
    request.fragment_delay = string_field("fragment_delay").map(str::to_string);
    request.ech = string_field("ech").map(str::to_string);
    request.ech_dns = string_field("ech_dns").map(str::to_string);
    request.ech_domain = string_field("ech_domain").map(str::to_string);
    if let Some(name) = string_field("fingerprint") {
        request.fingerprint = Some(fingerprint_from_str(name).ok_or_else(|| {
            format!("unknown fingerprint {name:?}")
        })?);
    }
    Ok(request)
}

/// Starts a `--register` run as a job and returns the job id in `job_id`.
/// The job exits when every requested identity is saved; the caller must
/// still verify the files (the Rust `register_blocking` does that — this
/// FFI entry point only starts the job, matching the other `*_start`
/// functions). See [`register_request_from_json`] for the payload.
///
/// # Safety
///
/// `payload` must point to a valid NUL-terminated UTF-8 string.
/// `job_id` must point to a writable `u64`.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_register_start(
    payload: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_register_start_inner(payload, job_id, error)
        })
    }
}

unsafe fn xray_aether_register_start_inner(
    payload: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    if let Err(status) = unsafe { required_id_output(job_id, "aether job id", error) } {
        return status;
    }
    let text = match unsafe { required_utf8_argument(payload, "register payload json", error) } {
        Ok(text) => text,
        Err(status) => return status,
    };
    let value: serde_json::Value = match serde_json::from_str(text) {
        Ok(value) => value,
        Err(source) => {
            unsafe {
                set_error(
                    error,
                    XrayStatus::InvalidArgument,
                    format!("register payload json is not usable: {source}"),
                );
            }
            return XrayStatus::InvalidArgument;
        }
    };
    let request = match register_request_from_json(&value) {
        Ok(request) => request,
        Err(message) => {
            unsafe {
                set_error(error, XrayStatus::InvalidArgument, message);
            }
            return XrayStatus::InvalidArgument;
        }
    };
    match xray_aether::register_start(&request) {
        Ok(job) => {
            // The job slot is owned by the vendored core's registry now;
            // the Rust handle carries no Drop, so dropping it here only
            // forgets the id on this side. The FFI caller owns the slot
            // through xray_aether_job_poll / xray_aether_job_free.
            let id = job.id();
            unsafe {
                *job_id = id;
            }
            XrayStatus::Ok
        }
        Err(source) => aether_error_status(error, source),
    }
}

// --- Zero Trust (deferred by the app, but not lost) ----------------------
// Thin pass-throughs to the vendored crate's team FFI functions. The app
// exposes none of this today; these exist so the merge does not silently
// drop the surface. Payloads follow the vendored FFI: `{"team",
// "client_id"?, "client_secret"?, "token"?, "email"?}`.

/// Starts a Zero Trust email sign-in as a job; returns the job id in
/// `job_id`. The done result carries `{"token": "..."}`.
///
/// # Safety
///
/// `payload` must point to a valid NUL-terminated UTF-8 string.
/// `job_id` must point to a writable `u64`.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_team_sign_in(
    payload: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_team_sign_in_inner(payload, job_id, error)
        })
    }
}

unsafe fn xray_aether_team_sign_in_inner(
    payload: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    if let Err(status) = unsafe { required_id_output(job_id, "aether job id", error) } {
        return status;
    }
    let text = match unsafe { required_utf8_argument(payload, "team payload json", error) } {
        Ok(text) => text,
        Err(status) => return status,
    };
    match xray_aether::bridge::team_sign_in(text) {
        Ok(id) => {
            unsafe {
                *job_id = id;
            }
            XrayStatus::Ok
        }
        Err(source) => aether_error_status(error, source),
    }
}

/// Requests a Zero Trust login code by email as a job; returns the job id
/// in `job_id`. The done result carries
/// `{"session": <id>, "email": "..."}`.
///
/// # Safety
///
/// `payload` must point to a valid NUL-terminated UTF-8 string.
/// `job_id` must point to a writable `u64`.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_team_code_request(
    payload: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_team_code_request_inner(payload, job_id, error)
        })
    }
}

unsafe fn xray_aether_team_code_request_inner(
    payload: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    if let Err(status) = unsafe { required_id_output(job_id, "aether job id", error) } {
        return status;
    }
    let text = match unsafe { required_utf8_argument(payload, "team payload json", error) } {
        Ok(text) => text,
        Err(status) => return status,
    };
    match xray_aether::bridge::team_code_request(text) {
        Ok(id) => {
            unsafe {
                *job_id = id;
            }
            XrayStatus::Ok
        }
        Err(source) => aether_error_status(error, source),
    }
}

/// Re-sends the login code for a sign-in session as a job; returns the
/// job id in `job_id`.
///
/// # Safety
///
/// `job_id` must point to a writable `u64`.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_team_code_resend(
    session_id: u64,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_team_code_resend_inner(session_id, job_id, error)
        })
    }
}

unsafe fn xray_aether_team_code_resend_inner(
    session_id: u64,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    if let Err(status) = unsafe { required_id_output(job_id, "aether job id", error) } {
        return status;
    }
    match xray_aether::bridge::team_code_resend(session_id) {
        Ok(id) => {
            unsafe {
                *job_id = id;
            }
            XrayStatus::Ok
        }
        Err(source) => aether_error_status(error, source),
    }
}

/// Submits a Zero Trust login code as a job; returns the job id in
/// `job_id`. The done result carries
/// `{"signed_in": bool, "token"?: "..."}`.
///
/// # Safety
///
/// `code` must point to a valid NUL-terminated UTF-8 string. `job_id`
/// must point to a writable `u64`.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_team_code_submit(
    session_id: u64,
    code: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_team_code_submit_inner(session_id, code, job_id, error)
        })
    }
}

unsafe fn xray_aether_team_code_submit_inner(
    session_id: u64,
    code: *const c_char,
    job_id: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    if let Err(status) = unsafe { required_id_output(job_id, "aether job id", error) } {
        return status;
    }
    let code = match unsafe { required_utf8_argument(code, "login code", error) } {
        Ok(code) => code,
        Err(status) => return status,
    };
    match xray_aether::bridge::team_code_submit(session_id, code) {
        Ok(id) => {
            unsafe {
                *job_id = id;
            }
            XrayStatus::Ok
        }
        Err(source) => aether_error_status(error, source),
    }
}

/// Frees a Zero Trust sign-in session.
///
/// # Safety
///
/// `error` must follow the error out-parameter contract in `lib.rs`.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_team_session_free(
    session_id: u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_team_session_free_inner(session_id, error)
        })
    }
}

unsafe fn xray_aether_team_session_free_inner(
    session_id: u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    match xray_aether::bridge::team_session_free(session_id) {
        Ok(()) => XrayStatus::Ok,
        Err(source) => aether_error_status(error, source),
    }
}

/// Stores a Zero Trust token for later use (blocking call).
///
/// # Safety
///
/// `token` must point to a valid NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_team_token_set(
    token: *const c_char,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_team_token_set_inner(token, error)
        })
    }
}

unsafe fn xray_aether_team_token_set_inner(
    token: *const c_char,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    let token = match unsafe { required_utf8_argument(token, "token", error) } {
        Ok(token) => token,
        Err(status) => return status,
    };
    match xray_aether::bridge::team_token_set(token) {
        Ok(()) => XrayStatus::Ok,
        Err(source) => aether_error_status(error, source),
    }
}

/// Clears the stored Zero Trust token (blocking call).
///
/// # Safety
///
/// `error` must follow the error out-parameter contract in `lib.rs`.
#[no_mangle]
pub unsafe extern "C" fn xray_aether_team_token_clear(error: *mut *mut XrayError) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            xray_aether_team_token_clear_inner(error)
        })
    }
}

unsafe fn xray_aether_team_token_clear_inner(error: *mut *mut XrayError) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    match xray_aether::bridge::team_token_clear() {
        Ok(()) => XrayStatus::Ok,
        Err(source) => aether_error_status(error, source),
    }
}

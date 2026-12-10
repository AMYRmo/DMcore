//! Offline, bounded profile import: turns one link (or pasted profile
//! text) into a validated Xray JSON document. No runtime is created, no
//! network or file access happens here, and the request is size-bounded
//! before any of it is read.
//!
//! Link kinds are gated by capability + ABI: SOCKS 1.13, HTTP/HTTPS
//! 1.14, VLESS 1.17 (see the header).

use super::*;
use xray_config::profile_import::{import_request, MAX_REQUEST_BYTES};

/// Imports one profile from a JSON request and writes the result JSON
/// to the caller's buffer.
///
/// Request (UTF-8, at most 256 KiB):
/// `{"format":"vless"|"http"|"socks"|"trojan"|"shadowsocks2022"|"vmess"|"hysteria2"|"wireguard",
/// "text":"...","name":"...","dnsServers":["IP",...]}`; `name` and
/// `dnsServers` are optional, source text at most 64 KiB.
///
/// Result (at most 256 KiB):
/// `{"schemaVersion":1,"name":"...","serverAddress":"...","configJSON":"..."}`.
/// The result contains credentials: the caller owns it and must wipe it.
///
/// Buffer semantics match the snapshot calls: `*written` is the result
/// length excluding the trailing NUL, a null buffer is a size query, a
/// short buffer reports `BufferTooSmall` and leaves the buffer
/// untouched, other errors set `*written` to 0 and leave the buffer
/// untouched. `request_json` is a readable byte span, not a
/// NUL-terminated string.
///
/// # Safety
///
/// `request_json` must point to `request_len` readable bytes,
/// `buffer` must be null or point to `buffer_len` writable bytes, and
/// `written` must point to a writable `usize`.
#[no_mangle]
pub unsafe extern "C" fn xray_profile_import_json(
    request_json: *const u8,
    request_len: usize,
    buffer: *mut c_char,
    buffer_len: usize,
    written: *mut usize,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            import_inner(
                request_json,
                request_len,
                buffer,
                buffer_len,
                written,
                error,
            )
        })
    }
}

unsafe fn import_inner(
    request_json: *const u8,
    request_len: usize,
    buffer: *mut c_char,
    buffer_len: usize,
    written: *mut usize,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        clear_error(error);
    }
    if !written.is_null() {
        unsafe {
            *written = 0;
        }
    }
    if written.is_null() || request_json.is_null() || (buffer.is_null() && buffer_len != 0) {
        unsafe {
            set_error(
                error,
                XrayStatus::NullArgument,
                "profile import pointer is null",
            );
        }
        return XrayStatus::NullArgument;
    }
    // Check the declared span limit before constructing a slice or
    // reading it.
    if request_len > MAX_REQUEST_BYTES {
        unsafe {
            set_error(
                error,
                XrayStatus::InvalidArgument,
                "profile import request exceeds 256 KiB",
            );
        }
        return XrayStatus::InvalidArgument;
    }
    let input = unsafe { slice::from_raw_parts(request_json, request_len) };
    let Ok(input) = std::str::from_utf8(input) else {
        unsafe {
            set_error(
                error,
                XrayStatus::InvalidUtf8,
                "profile import request must be UTF-8",
            );
        }
        return XrayStatus::InvalidUtf8;
    };
    let profile = match import_request(input) {
        Ok(profile) => profile,
        Err(e) => {
            unsafe {
                set_error(error, XrayStatus::ConfigError, e.to_string());
            }
            return XrayStatus::ConfigError;
        }
    };
    // Core construction validates crypto identities and typed outbound
    // policy. It does not start workers, listeners, DNS queries or
    // protocol connections.
    let valid = parse_xray_json(&profile.config_json)
        .ok()
        .is_some_and(|parsed| Core::new(parsed.config).is_ok());
    if !valid {
        unsafe {
            set_error(
                error,
                XrayStatus::ConfigError,
                "imported profile failed runtime configuration validation",
            );
        }
        return XrayStatus::ConfigError;
    }
    match profile.to_json() {
        Ok(json) => unsafe {
            write_utf8_output(&json, "imported profile", buffer, buffer_len, written, error)
        },
        Err(e) => {
            unsafe {
                set_error(error, XrayStatus::ConfigError, e.to_string());
            }
            XrayStatus::ConfigError
        }
    }
}

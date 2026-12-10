// Identities without a tunnel: open/summary, scan, verify, tunnel-to-peer.
//
// These are the vendored core's `aether_identity_*` / `aether_scan_start` /
// `aether_verify_start` / `aether_tunnel_start` jobs, wrapped in safe Rust.
// The app uses them for the delay tester (a throwaway in-core session that
// GETs the test URL through the SOCKS listener) and for the keys page
// (identity summary without connecting).

use std::time::Duration;

use serde::Deserialize;

use crate::bridge::{self, JobPoll};
use crate::session::{Job, JobState};
use crate::AetherError;

/// The summary of a WARP device identity, from
/// `aether::api::IdentitySummary::of`. Field-for-field the same shape the
/// vendored FFI returns.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct IdentitySummary {
    /// The WARP device id.
    pub device_id: String,
    /// The IPv4 address WARP assigned the device.
    pub ipv4: String,
    /// The IPv6 address WARP assigned the device.
    pub ipv6: String,
    /// The Zero Trust organization, empty for a consumer identity.
    pub organization: String,
    /// The gateway proxy, empty for a consumer identity.
    pub gateway_proxy: String,
    /// The endpoint the identity was assigned, if any.
    pub assigned_endpoint: String,
    /// Whether a MASQUE certificate is present.
    pub has_masque_cert: bool,
    /// When the MASQUE certificate was issued (unix seconds, 0 if none).
    pub cert_issued_at: u64,
    /// Whether the MASQUE certificate is still usable.
    pub cert_usable: bool,
}

/// A live identity handle in the vendored core's registry.
pub struct Identity {
    id: u64,
}

impl Identity {
    /// Opens the identity at `path` as a job and returns the job, so the
    /// caller can poll it or cancel it. `transport` is `"masque"` or
    /// `"wireguard"` (see `aether::api::Transport::parse`: `wg` /
    /// `wireguard` / `warp` mean WireGuard, anything else means MASQUE).
    /// The identity file is provisioned (registered) if it does not exist
    /// yet; an existing file is kept, never replaced.
    pub fn open(path: &str, transport: &str) -> Result<Job, AetherError> {
        let payload = serde_json::json!({
            "path": path,
            "transport": transport,
        })
        .to_string();
        let id = bridge::identity_open(&payload)?;
        Ok(Job::new(id))
    }

    /// Opens the identity, waiting up to `timeout` for the job to finish.
    /// The done result carries the identity id and its summary; the id is
    /// kept in this handle, the summary is returned alongside it.
    pub fn open_blocking(
        path: &str,
        transport: &str,
        timeout: Duration,
    ) -> Result<(Identity, IdentitySummary), AetherError> {
        let job = Identity::open(path, transport)?;
        let start = std::time::Instant::now();
        loop {
            match bridge::job_poll(job.id())? {
                JobPoll::Running => {
                    if start.elapsed() >= timeout {
                        let _ = job.cancel();
                        let _ = job.free();
                        return Err(AetherError::Core(format!(
                            "opening the identity at {path} did not finish within {timeout:?}"
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
                JobPoll::Done(result) => {
                    let ok = result
                        .get("ok")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    if !ok {
                        let message = result
                            .get("error")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("opening the identity failed without a message")
                            .to_string();
                        let _ = job.free();
                        return Err(AetherError::Core(message));
                    }
                    let id = result
                        .get("identity")
                        .and_then(serde_json::Value::as_u64)
                        .ok_or_else(|| {
                            AetherError::Core(
                                "the identity open result has no identity".to_string(),
                            )
                        })?;
                    let summary: IdentitySummary =
                        serde_json::from_value(result.get("summary").cloned().ok_or_else(
                            || {
                                AetherError::Core(
                                    "the identity open result has no summary".to_string(),
                                )
                            },
                        )?)
                        .map_err(|err| {
                            AetherError::Core(format!(
                                "the identity summary is not usable json: {err}"
                            ))
                        })?;
                    // The job slot is done; free it, keep the identity.
                    let _ = job.free();
                    return Ok((Identity { id }, summary));
                }
            }
        }
    }

    /// The vendored core's identity handle id.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The summary of this identity, re-read from the core.
    pub fn summary(&self) -> Result<IdentitySummary, AetherError> {
        let value = bridge::identity_summary(self.id)?;
        serde_json::from_value(value).map_err(|err| {
            AetherError::Core(format!("the identity summary is not usable json: {err}"))
        })
    }

    /// Frees the identity handle. Consumes the handle.
    pub fn free(self) -> Result<(), AetherError> {
        bridge::identity_free(self.id)
    }
}

/// The endpoint-scan request, mirroring the vendored FFI's `ScanPayload`
/// (`aether/src/ffi.rs`). `None` means the core default for that field.
#[derive(Debug, Clone, Default)]
pub struct ScanRequest {
    /// `"masque"` or `"wireguard"` (default MASQUE).
    pub transport: Option<String>,
    /// Scan mode: `turbo`/`balanced`/`thorough`/`verified`/`ironclad`.
    pub mode: Option<String>,
    /// IP version to scan for (`4`/`6`/`both`).
    pub ip: Option<String>,
    /// Scan profile name, if the caller uses one.
    pub profile: Option<String>,
    /// Ports to try (default: the QUIC sweep 443, 500, 1701, 4500, 4443,
    /// 8443, 8095).
    pub ports: Option<Vec<u16>>,
    /// Endpoints to skip, as `ip:port` strings.
    pub excluded: Option<Vec<String>>,
    /// Fetch the ECH config before scanning (MASQUE only).
    pub ech: Option<bool>,
}

impl ScanRequest {
    /// Starts the scan as a job. The done result carries
    /// `{"endpoint": "ip:port"}`. Cancellable mid-scan.
    pub fn start(&self, identity: &Identity) -> Result<Job, AetherError> {
        let payload = serde_json::json!({
            "transport": self.transport,
            "mode": self.mode,
            "ip": self.ip,
            "profile": self.profile,
            "ports": self.ports,
            "excluded": self.excluded,
            "ech": self.ech,
        })
        .to_string();
        let id = bridge::scan_start(identity.id(), &payload)?;
        Ok(Job::new(id))
    }

    /// Runs the scan, waiting up to `timeout`, and returns the endpoint
    /// the scan kept, as `ip:port`.
    pub fn run(&self, identity: &Identity, timeout: Duration) -> Result<String, AetherError> {
        let job = self.start(identity)?;
        let state = match job.wait(timeout, Duration::from_millis(250)) {
            Ok(state) => state,
            Err(err) => {
                // A timed-out scan keeps running in the core; end it and
                // free its slot instead of leaking both.
                let _ = job.cancel();
                let _ = job.free();
                return Err(err);
            }
        };
        match state {
            JobState::Closed => {}
            JobState::Stopped => {
                let _ = job.free();
                return Err(AetherError::Core(
                    "the endpoint scan was cancelled".to_string(),
                ));
            }
            JobState::Running => {
                let _ = job.free();
                return Err(AetherError::Core(
                    "the endpoint scan did not finish".to_string(),
                ));
            }
        }
        // `wait` only returns Closed when the poll already checked the
        // inner reply, but the endpoint itself needs one more poll to
        // read: poll once more and take the result. The job is done, so
        // this poll answers at once.
        match bridge::job_poll(job.id())? {
            JobPoll::Done(result) => {
                let _ = job.free();
                result
                    .get("endpoint")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string)
                    .ok_or_else(|| {
                        AetherError::Core(
                            "the scan result has no endpoint".to_string(),
                        )
                    })
            }
            JobPoll::Running => {
                let _ = job.free();
                Err(AetherError::Core(
                    "the endpoint scan did not finish".to_string(),
                ))
            }
        }
    }
}

/// The single-endpoint request for verify and tunnel-to-peer, mirroring
/// the vendored FFI's `TunnelPayload`.
#[derive(Debug, Clone)]
pub struct TunnelRequest {
    /// The peer to check or connect to, `ip:port`.
    pub peer: String,
    /// `"masque"` or `"wireguard"` (default MASQUE).
    pub transport: Option<String>,
    /// Local SOCKS5 listener to serve, `127.0.0.1:port`.
    pub socks: Option<String>,
    /// Local HTTP proxy listener to serve, `127.0.0.1:port`.
    pub http: Option<String>,
    /// Scan profile name, if the caller uses one.
    pub profile: Option<String>,
    /// Keepalive seconds.
    pub keepalive: Option<u16>,
    /// Fetch the ECH config first (MASQUE only).
    pub ech: Option<bool>,
}

impl TunnelRequest {
    /// The request for one peer, with everything else default.
    pub fn to_peer(peer: &str) -> Self {
        TunnelRequest {
            peer: peer.to_string(),
            transport: None,
            socks: None,
            http: None,
            profile: None,
            keepalive: None,
            ech: None,
        }
    }

    fn payload(&self) -> String {
        serde_json::json!({
            "peer": self.peer,
            "transport": self.transport,
            "socks": self.socks,
            "http": self.http,
            "profile": self.profile,
            "keepalive": self.keepalive,
            "ech": self.ech,
        })
        .to_string()
    }

    /// Verifies the endpoint as a job. The done result carries
    /// `{"reachable": bool}` (an end-to-end check, not a handshake alone).
    pub fn verify_start(&self, identity: &Identity) -> Result<Job, AetherError> {
        let id = bridge::verify_start(identity.id(), &self.payload())?;
        Ok(Job::new(id))
    }

    /// Opens one tunnel to the pinned peer as a job. The done result
    /// carries `{"state": "closed"}` (the tunnel ended on its own) or
    /// `{"state": "stopped"}` (cancelled). The tunnel serves the SOCKS
    /// listener in `socks` while it runs.
    pub fn tunnel_start(&self, identity: &Identity) -> Result<Job, AetherError> {
        let id = bridge::tunnel_start(identity.id(), &self.payload())?;
        Ok(Job::new(id))
    }
}

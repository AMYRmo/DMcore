// Key enrolment / renewal (`--register`) as a non-tunnel job.
//
// The app's keys page renews WARP device identities by running the core
// as a one-shot process with `--register <kind>` and matching the
// `identities ready:` line (`AetherKeys.kt`). In-process that becomes a
// `core_start` job whose argv is `--register <kind>` plus the identity
// paths, the API settings, and the carrier the registration dials
// through. The job prints `identities ready: …` and exits; this module
// then verifies the identity files it was asked for exist and are
// non-empty, and reports them.
//
// What the core does with `--register` (vendored `aether/src/lib.rs`,
// `register_identities`): for each identity the kind wants, it loads the
// file if it is there — an identity file already there is kept, never
// replaced — or registers a fresh device with the WARP API and saves it,
// only once WARP is enabled on it. With `--tor-reverse` or
// `--psiphon-reverse` the registrations go through that carrier. The
// renewal state machine (renewal dir, `ready` marker, atomic settle,
// 4/10 min timeouts, refusal while connected) stays app-side Kotlin;
// this module is the one-shot operation it drives.
//
// Identity files keep the app's layout under `<filesDir>/aether/`:
// `aether.toml` is the base; the core derives the siblings from the
// explicit `--config` / `--masque-config` / `--wg-config` paths, so the
// expected files are exactly the app's six (see [`IdentityFiles`]).

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::bridge;
use crate::session::{Job, JobState};
use crate::settings::Fingerprint;
use crate::AetherError;

/// Which identities `--register` makes sure exist. The CLI values are
/// the core's own (`RegisterSet::parse`): `all`, `wg`, `masque`,
/// `gool-classic`, `mim`, `gool`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterKind {
    /// All five identities (both WireGuard hops, both MASQUE hops, gool).
    All,
    /// The WireGuard identity (`wg.toml`).
    Wg,
    /// The MASQUE identity (`masque.toml`).
    Masque,
    /// Both WireGuard hops (`wg.toml`, `wg-secondary.toml`).
    GoolClassic,
    /// Both MASQUE hops (`masque.toml`, `masque-secondary.toml`).
    Mim,
    /// The MASQUE identity plus the WireGuard identity gool carries
    /// inside it (`masque.toml`, `masque-gool.toml`).
    Gool,
}

impl RegisterKind {
    /// The `--register` value.
    pub fn cli_value(self) -> &'static str {
        match self {
            RegisterKind::All => "all",
            RegisterKind::Wg => "wg",
            RegisterKind::Masque => "masque",
            RegisterKind::GoolClassic => "gool-classic",
            RegisterKind::Mim => "mim",
            RegisterKind::Gool => "gool",
        }
    }

    /// The labels the core prints for this kind
    /// (`[+] identities ready: …`).
    pub fn ready_labels(self) -> &'static [&'static str] {
        match self {
            RegisterKind::All => &[
                "wireguard",
                "wireguard inner",
                "masque",
                "masque inner",
                "gool",
            ],
            RegisterKind::Wg => &["wireguard"],
            RegisterKind::Masque => &["masque"],
            RegisterKind::GoolClassic => &["wireguard", "wireguard inner"],
            RegisterKind::Mim => &["masque", "masque inner"],
            RegisterKind::Gool => &["gool"],
        }
    }

    /// The identity files this kind must leave behind, in the app's
    /// layout. The core also reports them in the `identities ready:`
    /// line; this module checks the files themselves.
    pub fn expected_files(self, files: &IdentityFiles) -> Vec<PathBuf> {
        match self {
            RegisterKind::All => vec![
                files.wg(),
                files.wg_secondary(),
                files.masque(),
                files.masque_secondary(),
                files.masque_gool(),
            ],
            RegisterKind::Wg => vec![files.wg()],
            RegisterKind::Masque => vec![files.masque()],
            RegisterKind::GoolClassic => vec![files.wg(), files.wg_secondary()],
            RegisterKind::Mim => vec![files.masque(), files.masque_secondary()],
            RegisterKind::Gool => vec![files.masque(), files.masque_gool()],
        }
    }
}

/// The app's identity files under one directory (`<filesDir>/aether/`).
/// The names are the app's (`AetherKeys.kt:248-261`), not upstream's
/// defaults (`aether-masque.toml`, …): the app passes explicit
/// `--config` / `--masque-config` / `--wg-config` paths, and the core
/// derives the `-secondary` / `-gool` siblings from those.
#[derive(Debug, Clone)]
pub struct IdentityFiles {
    /// `<filesDir>/aether/`.
    pub dir: PathBuf,
}

impl IdentityFiles {
    /// The base WireGuard identity path (`aether.toml`).
    pub fn base(&self) -> PathBuf {
        self.dir.join("aether.toml")
    }

    /// The WireGuard identity (`wg.toml`).
    pub fn wg(&self) -> PathBuf {
        self.dir.join("wg.toml")
    }

    /// The inner WireGuard identity for warp-in-warp
    /// (`wg-secondary.toml`).
    pub fn wg_secondary(&self) -> PathBuf {
        self.dir.join("wg-secondary.toml")
    }

    /// The MASQUE identity (`masque.toml`).
    pub fn masque(&self) -> PathBuf {
        self.dir.join("masque.toml")
    }

    /// The inner MASQUE identity for MASQUE-in-MASQUE
    /// (`masque-secondary.toml`).
    pub fn masque_secondary(&self) -> PathBuf {
        self.dir.join("masque-secondary.toml")
    }

    /// The WireGuard identity gool carries inside its MASQUE tunnel
    /// (`masque-gool.toml`).
    pub fn masque_gool(&self) -> PathBuf {
        self.dir.join("masque-gool.toml")
    }
}

/// One `--register` run: the kind, the identity files, and the settings
/// of the WARP API calls that perform it.
#[derive(Debug, Clone)]
pub struct RegisterRequest {
    /// Which identities to make sure exist.
    pub kind: RegisterKind,
    /// The identity files (the app's `<filesDir>/aether/` layout).
    pub files: IdentityFiles,
    /// Upstream proxy the API calls dial through (`--upstream`), the
    /// renewal exit Xray on port 10825 in the app's flow.
    pub upstream: Option<String>,
    /// Register through Tor (`--tor-reverse`).
    pub tor_reverse: bool,
    /// Register through Psiphon (`--psiphon-reverse`). Refused together
    /// with `tor_reverse` (the core wants one carrier, not two).
    pub psiphon_reverse: bool,
    /// Where the WARP API calls go (`--api-address`).
    pub api_address: Option<String>,
    /// SNI of the WARP API calls (`--api-sni`).
    pub api_sni: Option<String>,
    /// Host of the WARP API calls (`--api-host`).
    pub api_host: Option<String>,
    /// Split the WARP-API ClientHello (`--fragment`).
    pub fragment: bool,
    /// Fragment size, `n` or `a-b` (`--fragment-size`).
    pub fragment_size: Option<String>,
    /// Fragment delay in ms, `n` or `a-b` (`--fragment-delay`).
    pub fragment_delay: Option<String>,
    /// ECH mode for the API calls (`--ech`, e.g. `auto`).
    pub ech: Option<String>,
    /// DNS used for the ECH key lookup (`--ech-dns`).
    pub ech_dns: Option<String>,
    /// Domain the ECH key is fetched for (`--ech-domain`).
    pub ech_domain: Option<String>,
    /// TLS ClientHello fingerprint for the API calls.
    pub fingerprint: Option<Fingerprint>,
}

impl RegisterRequest {
    /// The request for one kind in the app's files dir, with everything
    /// else default.
    pub fn new(kind: RegisterKind, files_dir: &Path) -> Self {
        RegisterRequest {
            kind,
            files: IdentityFiles {
                dir: files_dir.to_path_buf(),
            },
            upstream: None,
            tor_reverse: false,
            psiphon_reverse: false,
            api_address: None,
            api_sni: None,
            api_host: None,
            fragment: false,
            fragment_size: None,
            fragment_delay: None,
            ech: None,
            ech_dns: None,
            ech_domain: None,
            fingerprint: None,
        }
    }

    /// The core's argv for this registration.
    pub fn argv(&self) -> Result<Vec<String>, AetherError> {
        if self.tor_reverse && self.psiphon_reverse {
            return Err(AetherError::InvalidArgument(
                "--tor-reverse and --psiphon-reverse both want to carry the registration; pick one".to_string(),
            ));
        }
        let mut argv: Vec<String> = Vec::new();
        argv.push("--register".to_string());
        argv.push(self.kind.cli_value().to_string());
        argv.push("--config".to_string());
        argv.push(self.files.base().to_string_lossy().into_owned());
        argv.push("--masque-config".to_string());
        argv.push(self.files.masque().to_string_lossy().into_owned());
        argv.push("--wg-config".to_string());
        argv.push(self.files.wg().to_string_lossy().into_owned());
        if self.tor_reverse {
            argv.push("--tor-reverse".to_string());
        }
        if self.psiphon_reverse {
            argv.push("--psiphon-reverse".to_string());
        }
        if let Some(upstream) = &self.upstream {
            argv.push("--upstream".to_string());
            argv.push(upstream.clone());
        }
        if let Some(address) = &self.api_address {
            argv.push("--api-address".to_string());
            argv.push(address.clone());
        }
        if let Some(sni) = &self.api_sni {
            argv.push("--api-sni".to_string());
            argv.push(sni.clone());
        }
        if let Some(host) = &self.api_host {
            argv.push("--api-host".to_string());
            argv.push(host.clone());
        }
        if self.fragment {
            argv.push("--fragment".to_string());
            if let Some(size) = &self.fragment_size {
                argv.push("--fragment-size".to_string());
                argv.push(size.clone());
            }
            if let Some(delay) = &self.fragment_delay {
                argv.push("--fragment-delay".to_string());
                argv.push(delay.clone());
            }
        }
        if let Some(ech) = &self.ech {
            argv.push("--ech".to_string());
            argv.push(ech.clone());
        }
        if let Some(dns) = &self.ech_dns {
            argv.push("--ech-dns".to_string());
            argv.push(dns.clone());
        }
        if let Some(domain) = &self.ech_domain {
            argv.push("--ech-domain".to_string());
            argv.push(domain.clone());
        }
        if let Some(fingerprint) = self.fingerprint {
            argv.extend(fingerprint.argv());
        }
        Ok(argv)
    }
}

/// What a finished registration leaves behind.
#[derive(Debug, Clone)]
pub struct RegisterOutcome {
    /// The labels the core reported ready (`wireguard`, `masque`, …).
    pub ready: Vec<String>,
    /// The identity files verified present and non-empty.
    pub files: Vec<PathBuf>,
}

/// Starts a registration as a job. The caller polls it (or uses
/// [`register_wait`] / [`register_blocking`]). Takes the single-session
/// guard first: a `--register` run rewrites the same process-global
/// `AETHER_*` vars a live session runs on, so it refuses while a session
/// is live. The returned [`Job`] holds the guard until it is freed or
/// dropped — except through the FFI, where the Rust handle is dropped
/// right after the job id is taken, so there the guard is a start-time
/// check and the caller (the app's `oneShotActive` serialisation) owns
/// the exclusion for the job's lifetime.
pub fn register_start(request: &RegisterRequest) -> Result<Job, AetherError> {
    if !crate::session::try_take_register_guard() {
        return Err(AetherError::InvalidArgument(
            "an aether session is already running; a register job cannot run beside it"
                .to_string(),
        ));
    }
    let argv = match request.argv() {
        Ok(argv) => argv,
        Err(err) => {
            crate::session::release_register_guard();
            return Err(err);
        }
    };
    match bridge::core_start(&argv) {
        Ok(id) => Ok(Job::new_with_session_guard(id)),
        Err(err) => {
            crate::session::release_register_guard();
            Err(err)
        }
    }
}

/// Waits for a registration job, up to `timeout`. The job must be in the
/// `Closed` state; `Stopped` (cancelled) is an error here. Borrows the
/// job so the caller still owns its slot and can free it.
pub fn register_wait(job: &Job, timeout: Duration) -> Result<JobState, AetherError> {
    let state = job.wait(timeout, Duration::from_millis(250))?;
    match state {
        JobState::Closed => Ok(state),
        JobState::Stopped => Err(AetherError::Core(
            "the registration was cancelled".to_string(),
        )),
        JobState::Running => Err(AetherError::Core(
            "the registration did not finish".to_string(),
        )),
    }
}

/// Runs a registration to completion (default timeout 4 minutes, 10
/// minutes when dialling through Tor/Psiphon — the app's `AetherKeys`
/// timeouts) and verifies the identity files. Returns the ready labels
/// and the verified files. The job slot is freed whatever the outcome.
pub fn register_blocking(
    request: &RegisterRequest,
    timeout: Duration,
) -> Result<RegisterOutcome, AetherError> {
    let job = register_start(request)?;
    let waited = register_wait(&job, timeout);
    let _ = job.free();
    waited?;
    verify_files(request)
}

/// Verifies the expected identity files exist and are non-empty after a
/// registration finished. The core itself refuses to save a broken
/// identity, so this is a presence check, not a re-parse.
fn verify_files(request: &RegisterRequest) -> Result<RegisterOutcome, AetherError> {
    let mut files = Vec::new();
    for path in request.kind.expected_files(&request.files) {
        match std::fs::metadata(&path) {
            Ok(metadata) if metadata.len() > 0 => files.push(path),
            Ok(_) => {
                return Err(AetherError::Core(format!(
                    "the identity file {} is empty after registration",
                    path.display()
                )));
            }
            Err(_) => {
                return Err(AetherError::Core(format!(
                    "the identity file {} is missing after registration",
                    path.display()
                )));
            }
        }
    }
    Ok(RegisterOutcome {
        ready: request
            .kind
            .ready_labels()
            .iter()
            .map(|label| label.to_string())
            .collect(),
        files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_argv_names_the_app_files() {
        let request = RegisterRequest::new(
            RegisterKind::Gool,
            Path::new("/data/data/app/files/aether"),
        );
        let argv = request.argv().unwrap();
        assert_eq!(argv[0], "--register");
        assert_eq!(argv[1], "gool");
        assert!(argv.contains(&"/data/data/app/files/aether/aether.toml".to_string()));
        assert!(argv.contains(&"/data/data/app/files/aether/masque.toml".to_string()));
        assert!(argv.contains(&"/data/data/app/files/aether/wg.toml".to_string()));
        assert_eq!(
            RegisterKind::Gool.expected_files(&request.files),
            vec![request.files.masque_gool()]
        );
        assert_eq!(
            RegisterKind::All.expected_files(&request.files).len(),
            5
        );
    }

    #[test]
    fn two_reverse_carriers_are_refused() {
        let mut request =
            RegisterRequest::new(RegisterKind::All, Path::new("/tmp"));
        request.tor_reverse = true;
        request.psiphon_reverse = true;
        assert!(request.argv().is_err());
    }
}

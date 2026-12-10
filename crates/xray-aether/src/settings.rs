// The app's Aether settings as an argv builder.
//
// This mirrors what `AetherArgs.kt` builds today (`buildArguments`), so the
// Phase-3 app migration can keep its settings model and hand the resulting
// argv to [`crate::Session::start_from_settings`] — or keep building the
// argv in Kotlin and pass it to [`crate::Session::start`] unchanged. Both
// seams stay open; nothing here re-parses what the app already parses.
//
// Defaults follow the vendored core and the app:
// - protocol MASQUE, transport HTTP/3, scan unset (core default
//   `balanced`), quick-reconnect on, QUIC-v2 opener on, MASQUE SNI
//   `www.cloudflare.com` (see [`crate::DEFAULT_MASQUE_SNI`]), listen port
//   10829, in-tunnel DNS `1.1.1.1,1.0.0.1` when set.
// - Fragment is only emitted for MASQUE-over-HTTP/2, as the app does
//   today: it splits the H2 ClientHello and the WARP-API calls.
// - The fingerprint expansions are reproduced verbatim from the app's
//   `AetherFingerprint` (`AetherOption.kt`); the values are BoringSSL
//   spellings the core takes from Aether 2.3.8/2.3.10 on.
// - `command`, when set, replaces the whole built argv (the app's
//   hand-written command lines run verbatim).

use crate::AetherError;
use crate::{DEFAULT_MASQUE_SNI, DEFAULT_SOCKS_PORT};

/// The WARP protocol: which tunnel, and how many hops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Protocol {
    /// MASQUE over HTTP/3 or HTTP/2 (the default).
    #[default]
    Masque,
    /// Plain WireGuard (`--wg`).
    WireGuard,
    /// WireGuard over MASQUE (`--gool`).
    Gool,
    /// WARP-in-WARP, WireGuard inside WireGuard (`--gool-classic`).
    GoolClassic,
    /// MASQUE inside MASQUE (`--mim`).
    Mim,
}

impl Protocol {
    /// True for the protocols that carry a MASQUE hop (and therefore a
    /// MASQUE SNI, ECH, and H2 fragment).
    pub fn over_masque(self) -> bool {
        matches!(self, Protocol::Masque | Protocol::Gool | Protocol::Mim)
    }

    /// The CLI flag for this protocol.
    pub fn flag(self) -> &'static str {
        match self {
            Protocol::Masque => "--masque",
            Protocol::WireGuard => "--wg",
            Protocol::Gool => "--gool",
            Protocol::GoolClassic => "--gool-classic",
            Protocol::Mim => "--mim",
        }
    }
}

/// The MASQUE carrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Transport {
    /// HTTP/3 over QUIC (the default).
    #[default]
    H3,
    /// HTTP/2 over TCP 443 (`--h2`).
    H2,
}

/// Endpoint scan mode (`--scan`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    /// First answer wins.
    Turbo,
    /// Collect a few, keep the fastest (the core default).
    Balanced,
    /// Sweep the whole ranges.
    Thorough,
    /// Few probes in flight (renamed from `stealth` in 2.1).
    Verified,
    /// Full tunnel + real HTTP request per candidate.
    Ironclad,
}

impl ScanMode {
    pub fn cli_value(self) -> &'static str {
        match self {
            ScanMode::Turbo => "turbo",
            ScanMode::Balanced => "balanced",
            ScanMode::Thorough => "thorough",
            ScanMode::Verified => "verified",
            ScanMode::Ironclad => "ironclad",
        }
    }
}

/// UDP obfuscation (`--noize`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Noize {
    Auto,
    Off,
    Light,
    Firewall,
    Balanced,
    Gfw,
    Aggressive,
}

impl Noize {
    pub fn cli_value(self) -> &'static str {
        match self {
            Noize::Auto => "auto",
            Noize::Off => "off",
            Noize::Light => "light",
            Noize::Firewall => "firewall",
            Noize::Balanced => "balanced",
            Noize::Gfw => "gfw",
            Noize::Aggressive => "aggressive",
        }
    }
}

/// Which IP version the scan and the tunnel use (`--ip`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpVersion {
    V4,
    V6,
    /// Both (`--dual`).
    Both,
}

impl IpVersion {
    pub fn cli_value(self) -> &'static str {
        match self {
            IpVersion::V4 => "4",
            IpVersion::V6 => "6",
            IpVersion::Both => "both",
        }
    }
}

/// Where a carrier (Tor / Psiphon) sits relative to the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Carrier {
    /// Not used.
    #[default]
    Off,
    /// Inside the tunnel: the app dials the carrier, which leaves through
    /// WARP (the network never sees the carrier).
    Chain,
    /// Around the tunnel: WARP is reached through the carrier.
    Reverse,
    /// No WARP at all: the app dials the carrier itself.
    Only,
}

/// How Tor bridges are obtained (`--tor-bridges` / `--no-tor-bridges` /
/// `--tor-bridge`), mirroring `AetherArgs.kt`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum TorBridges {
    /// Told nothing: plain Tor first, fetched bridges where Tor is blocked.
    #[default]
    Auto,
    /// Fetch bridges before dialling (`--tor-bridges`).
    First,
    /// Never fetch bridges (`--no-tor-bridges`).
    Never,
    /// The profile's own bridge lines, one `--tor-bridge` flag each.
    Own(Vec<String>),
}

/// A canned TLS ClientHello fingerprint (`--tls-*` flags), reproduced
/// verbatim from the app's `AetherFingerprint` (`AetherOption.kt`).
/// Chrome is the default both in the app and in the core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Fingerprint {
    #[default]
    Chrome,
    Chrome120,
    Firefox,
    SemiPython,
    Go,
}

/// Chrome's eight signature algorithms, which Chrome 120 sends alone and
/// Chrome of today sends after ML-DSA.
const CHROME_EIGHT_SIGALGS: &str = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:\
ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512";

/// The trust anchors Chrome's ClientHello of October 2026 asks for, the 28
/// IDs of its trust_anchors (0xca34) in dotted decimal, in its order.
const CHROME_TRUST_ANCHORS: &str = "44947.2.1:44947.2.6:44947.2.13:44947.2.14:44947.2.15:44947.2.18:44947.2.19:\
44947.2.20:52580.200109.1.7:52580.200109.1.8:52580.200109.1.9:52580.200109.1.10:52580.200109.1.11:\
52580.200109.1.12:52580.200109.1.13:52580.200109.1.18:52580.200109.1.19:11129.9.1:11129.9.4:11129.9.5:\
11129.9.6:11129.9.7:11129.9.8:11129.9.10:11129.9.11:11129.9.12:11129.9.13:11129.9.15";

/// One fingerprint's `--tls-*` expansion. `None` means "leave the core's
/// default alone" for that option, exactly as the app's `arguments` does.
struct FingerprintArgs {
    ciphers: &'static str,
    tls13_ciphers: Option<&'static str>,
    groups: &'static str,
    key_shares: Option<&'static str>,
    sigalgs: String,
    cert_compression: Option<&'static str>,
    alps: Option<&'static str>,
    trust_anchors: Option<&'static str>,
    server_padding: Option<u32>,
    grease: bool,
    grease_sigalgs: bool,
    ech_grease: bool,
    ocsp_stapling: bool,
    sct: bool,
    session_ticket: bool,
    permute_extensions: bool,
}

impl Fingerprint {
    fn args(self) -> FingerprintArgs {
        match self {
            Fingerprint::Chrome => FingerprintArgs {
                // Chrome's own rule, not a list: BoringSSL orders the TLS
                // 1.2 suites as Chrome does, by the phone's AES
                // instructions.
                ciphers: "ALL:!aPSK:!ECDSA+SHA1:!3DES",
                tls13_ciphers: None,
                groups: "X25519MLKEM768:X25519:P-256:P-384",
                key_shares: None,
                sigalgs: format!("mldsa44:mldsa65:mldsa87:{CHROME_EIGHT_SIGALGS}"),
                cert_compression: Some("brotli"),
                alps: Some("new"),
                trust_anchors: Some(CHROME_TRUST_ANCHORS),
                server_padding: Some(6000),
                grease: true,
                grease_sigalgs: true,
                ech_grease: true,
                ocsp_stapling: true,
                sct: true,
                session_ticket: true,
                permute_extensions: true,
            },
            Fingerprint::Chrome120 => FingerprintArgs {
                ciphers: "ALL:!aPSK:!ECDSA+SHA1:!3DES",
                tls13_ciphers: None,
                groups: "X25519:P-256:P-384",
                key_shares: None,
                sigalgs: CHROME_EIGHT_SIGALGS.to_string(),
                cert_compression: Some("brotli"),
                alps: Some("old"),
                trust_anchors: None,
                server_padding: None,
                grease: true,
                grease_sigalgs: false,
                ech_grease: true,
                ocsp_stapling: true,
                sct: true,
                session_ticket: true,
                permute_extensions: true,
            },
            Fingerprint::Firefox => FingerprintArgs {
                ciphers: "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:\
ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:\
AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
                tls13_ciphers: Some(
                    "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384",
                ),
                groups: "X25519MLKEM768:X25519:P-256:P-384:P-521",
                key_shares: Some("X25519MLKEM768:X25519:P-256"),
                sigalgs: "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha256:\
rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:ecdsa_sha1:\
rsa_pkcs1_sha1"
                    .to_string(),
                cert_compression: Some("zlib:brotli:zstd"),
                alps: None,
                trust_anchors: None,
                server_padding: None,
                grease: false,
                grease_sigalgs: false,
                ech_grease: true,
                ocsp_stapling: true,
                sct: true,
                session_ticket: false,
                permute_extensions: false,
            },
            Fingerprint::SemiPython => FingerprintArgs {
                ciphers: "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:\
ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:\
ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256",
                tls13_ciphers: Some(
                    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
                ),
                groups: "X25519MLKEM768:X25519:P-256:P-384:P-521",
                key_shares: None,
                sigalgs: "mldsa65:mldsa87:mldsa44:ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:\
ed25519:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:\
rsa_pkcs1_sha512"
                    .to_string(),
                cert_compression: None,
                alps: None,
                trust_anchors: None,
                server_padding: None,
                grease: false,
                grease_sigalgs: false,
                ech_grease: false,
                ocsp_stapling: false,
                sct: false,
                session_ticket: true,
                permute_extensions: false,
            },
            Fingerprint::Go => FingerprintArgs {
                ciphers: "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:\
ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA",
                tls13_ciphers: None,
                groups: "X25519MLKEM768:X25519:P-256:P-384:P-521",
                key_shares: None,
                sigalgs: "mldsa44:mldsa65:mldsa87:rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256:ed25519:rsa_pss_rsae_sha384:\
rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:ecdsa_secp384r1_sha384:\
ecdsa_secp521r1_sha512"
                    .to_string(),
                cert_compression: None,
                alps: None,
                trust_anchors: None,
                server_padding: None,
                grease: false,
                grease_sigalgs: false,
                ech_grease: false,
                ocsp_stapling: true,
                sct: true,
                session_ticket: false,
                permute_extensions: false,
            },
        }
    }

    /// The `--tls-*` argv for this fingerprint, in the app's order.
    pub fn argv(self) -> Vec<String> {
        let a = self.args();
        let mut argv = vec![
            "--tls-ciphers".to_string(),
            a.ciphers.to_string(),
        ];
        if let Some(tls13) = a.tls13_ciphers {
            argv.push("--tls13-ciphers".to_string());
            argv.push(tls13.to_string());
        }
        argv.push("--tls-groups".to_string());
        argv.push(a.groups.to_string());
        if let Some(shares) = a.key_shares {
            argv.push("--tls-key-shares".to_string());
            argv.push(shares.to_string());
        }
        argv.push("--tls-sigalgs".to_string());
        argv.push(a.sigalgs);
        if let Some(compression) = a.cert_compression {
            argv.push("--tls-cert-compression".to_string());
            argv.push(compression.to_string());
        }
        if let Some(alps) = a.alps {
            argv.push("--tls-alps".to_string());
            argv.push(alps.to_string());
        }
        if let Some(anchors) = a.trust_anchors {
            argv.push("--tls-trust-anchors".to_string());
            argv.push(anchors.to_string());
        }
        if let Some(padding) = a.server_padding {
            argv.push("--tls-server-padding".to_string());
            argv.push(padding.to_string());
        }
        if !a.grease {
            argv.push("--disable-grease".to_string());
        }
        if a.grease_sigalgs {
            argv.push("--enable-grease-sigalgs".to_string());
        }
        if a.ech_grease {
            argv.push("--enable-ech-grease".to_string());
        }
        if !a.ocsp_stapling {
            argv.push("--disable-ocsp-stapling".to_string());
        }
        if !a.sct {
            argv.push("--disable-sct".to_string());
        }
        if !a.session_ticket {
            argv.push("--disable-session-ticket".to_string());
        }
        if !a.permute_extensions {
            argv.push("--disable-extension-permutation".to_string());
        }
        argv
    }
}

/// One profile's Aether settings: the 35 fields the app stores as JSON on
/// `Profile.aetherJson`, plus the runtime values the app supplies at
/// connect time (ports, upstream, files dir). `None` means "core default"
/// for that option, exactly as a missing JSON field does in the app.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    /// Base identity path (`--config`, default `aether.toml`).
    pub config: Option<String>,
    /// MASQUE identity path (`--masque-config`).
    pub masque_config: Option<String>,
    /// WireGuard identity path (`--wg-config`).
    pub wg_config: Option<String>,
    /// The WARP protocol (default MASQUE).
    pub protocol: Protocol,
    /// The MASQUE carrier (default HTTP/3).
    pub transport: Transport,
    /// Pinned endpoint (`--peer`, `host:port`).
    pub peer: Option<String>,
    /// Pinned inner endpoint for gool (`--gool-peer`).
    pub gool_peer: Option<String>,
    /// Outer endpoint for warp-in-warp (`--wiw-outer`).
    pub wiw_outer: Option<String>,
    /// Inner endpoint for warp-in-warp (`--wiw-inner`).
    pub wiw_inner: Option<String>,
    /// Outer endpoint for MASQUE-in-MASQUE (`--mim-outer`).
    pub mim_outer: Option<String>,
    /// Inner endpoint for MASQUE-in-MASQUE (`--mim-inner`).
    pub mim_inner: Option<String>,
    /// Endpoint scan mode (`--scan`).
    pub scan: Option<ScanMode>,
    /// Quick-reconnect from the last working endpoint. `None` leaves the
    /// core default (on) alone.
    pub quick_reconnect: Option<bool>,
    /// QUIC-v2 opener (default on; off adds `--no-quic-v2`).
    pub quic_v2: bool,
    /// Local SOCKS5 listen port (default 10829). The `--bind` flag is
    /// always emitted as `127.0.0.1:<listen_port>`.
    pub listen_port: u16,
    /// Where the Tor proxy listens when Tor runs (`--tor-bind`).
    pub tor_bind: Option<String>,
    /// Where the Psiphon proxy listens when Psiphon runs
    /// (`--psiphon-bind`).
    pub psiphon_bind: Option<String>,
    /// Upstream proxy the core dials out through (`--upstream`), the seam
    /// to Xray's secondary-socks: `socks5://127.0.0.1:<listen_port + 3>`.
    pub upstream: Option<String>,
    /// In-tunnel DNS resolvers (`--dns`, default `1.1.1.1,1.0.0.1`).
    pub dns: Option<String>,
    /// MASQUE SNI (`--masque-sni`). When the protocol runs over MASQUE
    /// and this is unset, [`crate::DEFAULT_MASQUE_SNI`] is emitted.
    pub masque_sni: Option<String>,
    /// ECH mode (`--ech`, e.g. `auto`).
    pub ech: Option<String>,
    /// DNS used for the ECH key lookup (`--ech-dns`).
    pub ech_dns: Option<String>,
    /// Domain the ECH key is fetched for (`--ech-domain`).
    pub ech_domain: Option<String>,
    /// Split the ClientHello (`--fragment`; H2 MASQUE only, see below).
    pub fragment: bool,
    /// Fragment size, `n` or `a-b` (`--fragment-size`, default `8-16`).
    pub fragment_size: Option<String>,
    /// Fragment delay in ms, `n` or `a-b` (`--fragment-delay`, default
    /// `2-10`).
    pub fragment_delay: Option<String>,
    /// UDP obfuscation (`--noize`). None for MASQUE-over-H2 (obfuscation
    /// shapes UDP only, which H2 does not use).
    pub noize: Option<Noize>,
    /// Exit-location policy (`--exit-loc`, e.g. `US`, `!IR`).
    pub exit_loc: Option<String>,
    /// IP version (`--ip`).
    pub ip: Option<IpVersion>,
    /// TLS ClientHello fingerprint. `None` leaves the core default
    /// (Chrome) alone; `Some` expands to the full `--tls-*` set.
    pub fingerprint: Option<Fingerprint>,
    /// Where Tor sits relative to the tunnel.
    pub tor: Carrier,
    /// How Tor bridges are obtained (only when Tor runs).
    pub tor_bridges: TorBridges,
    /// Where fetched Tor bridges come from (`--tor-relays`, only when
    /// bridges are `Auto` or `First`).
    pub tor_relays: Option<String>,
    /// Where Psiphon sits relative to the tunnel.
    pub psiphon: Carrier,
    /// Psiphon mode (`--psiphon-mode`: `auto`/`cdn`/`direct`).
    pub psiphon_mode: Option<String>,
    /// Psiphon region (`--psiphon-region`).
    pub psiphon_region: Option<String>,
    /// Psiphon fronting IPs (`--psiphon-cdn-ips`; never with `direct`).
    pub psiphon_cdn_ips: Option<String>,
    /// Psiphon fronting SNI (`--psiphon-cdn-sni`; only beside CDN IPs).
    pub psiphon_cdn_sni: Option<String>,
    /// Psiphon edge lists (`--psiphon-cdn-sets`; never with `direct`).
    pub psiphon_cdn_sets: Option<String>,
    /// Bundled signed server list (`--psiphon-server-entries`).
    pub psiphon_server_entries: Option<String>,
    /// Where the WARP API calls go (`--api-address`).
    pub api_address: Option<String>,
    /// SNI of the WARP API calls (`--api-sni`).
    pub api_sni: Option<String>,
    /// Host of the WARP API calls (`--api-host`).
    pub api_host: Option<String>,
    /// Core log level (`--log-level`).
    pub log_level: Option<String>,
    /// Hand-written command line: when set, it replaces the whole built
    /// argv (split on whitespace; no quoting — complex lines should go
    /// through [`crate::Session::start`] with a pre-split argv instead).
    pub command: Option<String>,
    /// Extra argv appended last, for options this struct does not model
    /// (`--route-block`, `--mark`, `--keepalive`, …).
    pub extra_args: Vec<String>,
}

impl Settings {
    /// Settings with the core's defaults: MASQUE over HTTP/3, QUIC-v2
    /// opener on, listen port 10829.
    pub fn new() -> Self {
        Settings {
            quic_v2: true,
            listen_port: DEFAULT_SOCKS_PORT,
            ..Default::default()
        }
    }

    /// Points the three identity paths at the app's layout under
    /// `files_dir` (`<filesDir>/aether/`): `aether.toml`, `masque.toml`,
    /// `wg.toml`. The sibling files (`masque-secondary.toml`,
    /// `wg-secondary.toml`, `masque-gool.toml`) are derived by the core.
    pub fn with_files_dir(mut self, files_dir: &std::path::Path) -> Self {
        self.config = Some(files_dir.join("aether.toml").to_string_lossy().into_owned());
        self.masque_config =
            Some(files_dir.join("masque.toml").to_string_lossy().into_owned());
        self.wg_config = Some(files_dir.join("wg.toml").to_string_lossy().into_owned());
        self
    }

    /// The secondary-socks port Xray listens on for this session's
    /// upstream dial-out: always the listen port + 3.
    pub fn secondary_socks_port(&self) -> u16 {
        self.listen_port.saturating_add(crate::SECONDARY_SOCKS_OFFSET)
    }

    /// The `--upstream` URL for the secondary-socks seam, when the caller
    /// has not supplied its own.
    pub fn default_upstream(&self) -> String {
        format!("socks5://127.0.0.1:{}", self.secondary_socks_port())
    }

    /// Checks the bounds the app enforces in its editor
    /// (`AetherRange.kt`, port range, SNI shape). The core re-checks
    /// everything at start; this fails fast with a readable error.
    pub fn validate(&self) -> Result<(), AetherError> {
        if !(1024..=65535).contains(&self.listen_port) {
            return Err(AetherError::InvalidArgument(format!(
                "listen port {} is out of range 1024..=65535",
                self.listen_port
            )));
        }
        if let Some(size) = &self.fragment_size {
            check_range(size, 1, 4096, "--fragment-size")?;
        }
        if let Some(delay) = &self.fragment_delay {
            check_range(delay, 0, 1000, "--fragment-delay")?;
        }
        if let Some(sni) = &self.masque_sni {
            if sni.trim().is_empty() {
                return Err(AetherError::InvalidArgument(
                    "the masque sni is empty".to_string(),
                ));
            }
        }
        for (name, endpoint) in [
            ("--peer", &self.peer),
            ("--gool-peer", &self.gool_peer),
            ("--wiw-outer", &self.wiw_outer),
            ("--wiw-inner", &self.wiw_inner),
            ("--mim-outer", &self.mim_outer),
            ("--mim-inner", &self.mim_inner),
        ] {
            if let Some(endpoint) = endpoint {
                check_host_port(endpoint, name)?;
            }
        }
        if let Some(upstream) = &self.upstream {
            if !upstream.starts_with("socks5://") && !upstream.starts_with("http://") {
                return Err(AetherError::InvalidArgument(format!(
                    "--upstream {upstream:?} must start with socks5:// or http://"
                )));
            }
        }
        Ok(())
    }

    /// Builds the core's argv from these settings. With `command` set,
    /// the command is split and returned instead (see the field docs).
    pub fn argv(&self) -> Vec<String> {
        if let Some(command) = &self.command {
            return command
                .split_whitespace()
                .map(str::to_string)
                .collect();
        }
        let mut argv: Vec<String> = Vec::new();
        let flag = |argv: &mut Vec<String>, name: &str, value: &str| {
            argv.push(name.to_string());
            argv.push(value.to_string());
        };
        if let Some(config) = &self.config {
            flag(&mut argv, "--config", config);
        }
        if let Some(config) = &self.masque_config {
            flag(&mut argv, "--masque-config", config);
        }
        if let Some(config) = &self.wg_config {
            flag(&mut argv, "--wg-config", config);
        }
        argv.push(self.protocol.flag().to_string());
        if self.transport == Transport::H2 {
            argv.push("--h2".to_string());
        }
        if let Some(peer) = &self.peer {
            flag(&mut argv, "--peer", peer);
        }
        if let Some(peer) = &self.gool_peer {
            flag(&mut argv, "--gool-peer", peer);
        }
        if let Some(peer) = &self.wiw_outer {
            flag(&mut argv, "--wiw-outer", peer);
        }
        if let Some(peer) = &self.wiw_inner {
            flag(&mut argv, "--wiw-inner", peer);
        }
        if let Some(peer) = &self.mim_outer {
            flag(&mut argv, "--mim-outer", peer);
        }
        if let Some(peer) = &self.mim_inner {
            flag(&mut argv, "--mim-inner", peer);
        }
        if let Some(scan) = self.scan {
            flag(&mut argv, "--scan", scan.cli_value());
        }
        match self.quick_reconnect {
            Some(true) => argv.push("--quick-reconnect".to_string()),
            Some(false) => argv.push("--no-quick-reconnect".to_string()),
            None => {}
        }
        if !self.quic_v2 {
            argv.push("--no-quic-v2".to_string());
        }
        flag(
            &mut argv,
            "--bind",
            &format!("127.0.0.1:{}", self.listen_port),
        );
        if let Some(bind) = &self.tor_bind {
            flag(&mut argv, "--tor-bind", bind);
        }
        if let Some(bind) = &self.psiphon_bind {
            flag(&mut argv, "--psiphon-bind", bind);
        }
        if let Some(upstream) = &self.upstream {
            flag(&mut argv, "--upstream", upstream);
        }
        if let Some(dns) = &self.dns {
            flag(&mut argv, "--dns", dns);
        }
        if self.protocol.over_masque() {
            let sni = self
                .masque_sni
                .clone()
                .unwrap_or_else(|| DEFAULT_MASQUE_SNI.to_string());
            flag(&mut argv, "--masque-sni", &sni);
        }
        if let Some(ech) = &self.ech {
            flag(&mut argv, "--ech", ech);
        }
        if let Some(dns) = &self.ech_dns {
            flag(&mut argv, "--ech-dns", dns);
        }
        if let Some(domain) = &self.ech_domain {
            flag(&mut argv, "--ech-domain", domain);
        }
        // Fragment, as the app does it: only for MASQUE-over-HTTP/2, where
        // it splits the H2 ClientHello (and the WARP-API calls).
        if self.fragment && self.protocol.over_masque() && self.transport == Transport::H2 {
            argv.push("--fragment".to_string());
            if let Some(size) = &self.fragment_size {
                flag(&mut argv, "--fragment-size", size);
            }
            if let Some(delay) = &self.fragment_delay {
                flag(&mut argv, "--fragment-delay", delay);
            }
        }
        if let Some(noize) = self.noize {
            if self.transport != Transport::H2 {
                flag(&mut argv, "--noize", noize.cli_value());
            }
        }
        if let Some(exit_loc) = &self.exit_loc {
            flag(&mut argv, "--exit-loc", exit_loc);
        }
        if let Some(ip) = self.ip {
            flag(&mut argv, "--ip", ip.cli_value());
        }
        if let Some(fingerprint) = self.fingerprint {
            argv.extend(fingerprint.argv());
        }
        match self.tor {
            Carrier::Off => {}
            Carrier::Chain => argv.push("--tor".to_string()),
            Carrier::Reverse => argv.push("--tor-reverse".to_string()),
            Carrier::Only => argv.push("--tor-only".to_string()),
        }
        if self.tor != Carrier::Off {
            match &self.tor_bridges {
                TorBridges::Auto => {}
                TorBridges::First => argv.push("--tor-bridges".to_string()),
                TorBridges::Never => argv.push("--no-tor-bridges".to_string()),
                TorBridges::Own(lines) => {
                    for line in lines {
                        flag(&mut argv, "--tor-bridge", line);
                    }
                }
            }
            if matches!(self.tor_bridges, TorBridges::Auto | TorBridges::First) {
                if let Some(relays) = &self.tor_relays {
                    flag(&mut argv, "--tor-relays", relays);
                }
            }
        }
        match self.psiphon {
            Carrier::Off => {}
            Carrier::Chain => argv.push("--psiphon".to_string()),
            Carrier::Reverse => argv.push("--psiphon-reverse".to_string()),
            Carrier::Only => argv.push("--psiphon-only".to_string()),
        }
        if self.psiphon != Carrier::Off {
            let direct = self.psiphon_mode.as_deref() == Some("direct");
            if let Some(mode) = &self.psiphon_mode {
                flag(&mut argv, "--psiphon-mode", mode);
            }
            if !direct {
                if let Some(ips) = &self.psiphon_cdn_ips {
                    flag(&mut argv, "--psiphon-cdn-ips", ips);
                    if let Some(sni) = &self.psiphon_cdn_sni {
                        flag(&mut argv, "--psiphon-cdn-sni", sni);
                    }
                }
                if let Some(sets) = &self.psiphon_cdn_sets {
                    flag(&mut argv, "--psiphon-cdn-sets", sets);
                }
            }
            if let Some(region) = &self.psiphon_region {
                flag(&mut argv, "--psiphon-region", region);
            }
            if let Some(entries) = &self.psiphon_server_entries {
                flag(&mut argv, "--psiphon-server-entries", entries);
            }
        }
        if let Some(address) = &self.api_address {
            flag(&mut argv, "--api-address", address);
        }
        if let Some(sni) = &self.api_sni {
            flag(&mut argv, "--api-sni", sni);
        }
        if let Some(host) = &self.api_host {
            flag(&mut argv, "--api-host", host);
        }
        if let Some(level) = &self.log_level {
            flag(&mut argv, "--log-level", level);
        }
        argv.extend(self.extra_args.iter().cloned());
        argv
    }
}

/// Checks a `n` or `a-b` range value against an inclusive bound, the way
/// the app's `AetherRange` does (fragment size 1..=4096, delay 0..=1000).
fn check_range(value: &str, min: u32, max: u32, name: &str) -> Result<(), AetherError> {
    let mut parts = value.split('-');
    let first = parts.next().unwrap_or("");
    let second = parts.next();
    if parts.next().is_some() {
        return Err(AetherError::InvalidArgument(format!(
            "{name} {value:?} is not a number or a range"
        )));
    }
    let parse = |text: &str| -> Result<u32, AetherError> {
        text.parse::<u32>().map_err(|_| {
            AetherError::InvalidArgument(format!("{name} {value:?} is not a number or a range"))
        })
    };
    let low = parse(first)?;
    let high = match second {
        Some(text) => parse(text)?,
        None => low,
    };
    if low > high || low < min || high > max {
        return Err(AetherError::InvalidArgument(format!(
            "{name} {value:?} is out of range {min}..={max}"
        )));
    }
    Ok(())
}

/// Checks a `host:port` value: an IP literal must parse as a socket
/// address; anything else must end in a numeric port.
fn check_host_port(value: &str, name: &str) -> Result<(), AetherError> {
    if value.parse::<std::net::SocketAddr>().is_ok() {
        return Ok(());
    }
    match value.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.parse::<u16>().is_ok() => Ok(()),
        _ => Err(AetherError::InvalidArgument(format!(
            "{name} {value:?} is not a host:port"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argv_matches_the_app_shape() {
        let mut settings = Settings::new()
            .with_files_dir(std::path::Path::new("/data/data/app/files/aether"));
        settings.protocol = Protocol::Masque;
        settings.transport = Transport::H2;
        settings.fragment = true;
        settings.fragment_size = Some("8-16".to_string());
        settings.fragment_delay = Some("2-10".to_string());
        settings.fingerprint = Some(Fingerprint::Chrome);
        settings.upstream = Some(settings.default_upstream());
        let argv = settings.argv();
        assert!(argv.contains(&"--config".to_string()));
        assert!(argv.contains(&"/data/data/app/files/aether/aether.toml".to_string()));
        assert!(argv.contains(&"--masque".to_string()));
        assert!(argv.contains(&"--h2".to_string()));
        assert!(argv.contains(&"--fragment".to_string()));
        assert!(argv.contains(&"--bind".to_string()));
        assert!(argv.contains(&"127.0.0.1:10829".to_string()));
        assert!(argv.contains(&"--upstream".to_string()));
        assert!(argv.contains(&"socks5://127.0.0.1:10832".to_string()));
        assert!(argv.contains(&"--masque-sni".to_string()));
        assert!(argv.contains(&"www.cloudflare.com".to_string()));
        assert!(argv.contains(&"--tls-ciphers".to_string()));
        assert!(argv.contains(&"--tls-trust-anchors".to_string()));
        assert_eq!(settings.secondary_socks_port(), 10832);
    }

    #[test]
    fn fragment_is_h2_only_and_ranges_are_checked() {
        let mut settings = Settings::new();
        settings.fragment = true;
        settings.transport = Transport::H3;
        assert!(!settings.argv().contains(&"--fragment".to_string()));
        settings.fragment_size = Some("0".to_string());
        assert!(settings.validate().is_err());
        settings.fragment_size = Some("8-16".to_string());
        settings.fragment_delay = Some("1001".to_string());
        assert!(settings.validate().is_err());
        settings.fragment_delay = Some("2-10".to_string());
        assert!(settings.validate().is_ok());
        assert!(Settings::new().validate().is_ok());
    }

    #[test]
    fn command_replaces_the_built_argv() {
        let mut settings = Settings::new();
        settings.command = Some("--masque --bind 127.0.0.1:10829".to_string());
        assert_eq!(
            settings.argv(),
            vec!["--masque", "--bind", "127.0.0.1:10829"]
        );
    }
}

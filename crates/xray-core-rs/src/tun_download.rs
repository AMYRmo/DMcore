//! Geodata download helper: fetches `geosite.dat` / `geoip.dat` over
//! HTTPS for the config's geodata search directories.
//!
//! The core downloads geodata on demand (first use, or when the cached
//! file is stale); the files are validated by the config crate's
//! `GeodataLoader` before use (the 200k-domains-per-entry cap is
//! enforced there, not here). Downloads run through the *direct*
//! transport (no outbound, no proxy) with a hard size cap, so a bad URL
//! can never fill the disk.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::CoreError;

/// Maximum geodata file size accepted (256 MiB — the real files are
/// a few MiB; anything larger is a misconfiguration or an attack).
pub const MAX_GEODATA_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// Default download timeout.
pub const GEODATA_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Where a downloaded geodata file lands.
#[derive(Debug, Clone)]
pub struct GeodataDownload {
    /// The URL to fetch.
    pub url: String,
    /// The destination path (inside a geodata search directory).
    pub destination: PathBuf,
}

impl GeodataDownload {
    pub fn new(url: impl Into<String>, destination: impl Into<PathBuf>) -> Self {
        Self {
            url: url.into(),
            destination: destination.into(),
        }
    }
}

/// Downloads one geodata file to a temporary path next to the
/// destination, then atomically renames it into place. Returns the
/// number of bytes written. The download goes through the direct
/// transport dialer (no outbound), so it works before any subscription
/// is configured.
pub async fn download_geodata(
    dialer: &std::sync::Arc<xray_transport::TransportDialer>,
    download: &GeodataDownload,
) -> Result<u64, CoreError> {
    use tokio::io::AsyncWriteExt;
    let parsed = crate::startup_probe::parse_probe_url(&download.url)
        .map_err(|_| CoreError::InvalidProbeUrl(download.url.clone()))?;
    if !parsed.tls {
        return Err(CoreError::InvalidProbeUrl(
            "geodata downloads require https".to_owned(),
        ));
    }
    let target = xray_routing::Target::new(
        xray_routing::TargetAddr::Domain(parsed.host.clone()),
        parsed.port,
        xray_routing::Network::Tcp,
    );
    let config = xray_transport::ConnectorConfig::Tls(xray_transport::TlsClientConfig {
        server_name: parsed.host.clone(),
        allow_insecure: false,
        pinned_peer_cert_sha256: Vec::new(),
        verify_peer_cert_by_name: Vec::new(),
        alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
        fingerprint: None,
        ech_config_list: None,
        ech_dialer_proxy: None,
        enable_session_resumption: None,
        cipher_suites: Vec::new(),
        curve_preferences: Vec::new(),
    });
    let mut stream = tokio::time::timeout(
        GEODATA_DOWNLOAD_TIMEOUT,
        dialer.connect(&config, &target),
    )
    .await
    .map_err(|_| CoreError::OutboundProbeTimeout {
        url: download.url.clone(),
        timeout_ms: GEODATA_DOWNLOAD_TIMEOUT.as_millis() as u64,
    })?
    .map_err(CoreError::Transport)?;
    use tokio::io::AsyncReadExt;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: DMcore/0.11\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        parsed.path, parsed.host_header
    );
    stream.write_all(request.as_bytes()).await.map_err(CoreError::Io)?;
    stream.flush().await.map_err(CoreError::Io)?;
    // Read the head, then the body up to the cap.
    let mut head = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let body_start;
    loop {
        let n = stream.read(&mut chunk).await.map_err(CoreError::Io)?;
        if n == 0 {
            return Err(CoreError::OutboundProbeFailed(
                "geodata download: empty response".to_owned(),
            ));
        }
        head.extend_from_slice(&chunk[..n]);
        if let Some(index) = find_subslice(&head, b"\r\n\r\n") {
            body_start = index + 4;
            break;
        }
        if head.len() > 64 * 1024 {
            return Err(CoreError::OutboundProbeFailed(
                "geodata download: response head too large".to_owned(),
            ));
        }
    }
    let head_text = String::from_utf8_lossy(&head[..body_start]);
    let status: u16 = head_text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status) {
        return Err(CoreError::OutboundProbeFailed(format!(
            "geodata download: http status {status}"
        )));
    }
    if let Some(parent) = download.destination.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(CoreError::Io)?;
    }
    let temp_path = download.destination.with_extension("tmp");
    let mut file = tokio::fs::File::create(&temp_path)
        .await
        .map_err(CoreError::Io)?;
    let mut written: u64 = 0;
    let mut body = head[body_start..].to_vec();
    loop {
        if !body.is_empty() {
            written += body.len() as u64;
            if written > MAX_GEODATA_DOWNLOAD_BYTES {
                let _ = tokio::fs::remove_file(&temp_path).await;
                return Err(CoreError::OutboundProbeFailed(
                    "geodata download: file too large".to_owned(),
                ));
            }
            file.write_all(&body).await.map_err(CoreError::Io)?;
            body.clear();
        }
        let n = tokio::time::timeout(GEODATA_DOWNLOAD_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| CoreError::OutboundProbeTimeout {
                url: download.url.clone(),
                timeout_ms: GEODATA_DOWNLOAD_TIMEOUT.as_millis() as u64,
            })?
            .map_err(CoreError::Io)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    file.flush().await.map_err(CoreError::Io)?;
    drop(file);
    tokio::fs::rename(&temp_path, &download.destination)
        .await
        .map_err(CoreError::Io)?;
    Ok(written)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The default geodata file names the core downloads.
pub fn geodata_file_names() -> [&'static str; 2] {
    ["geosite.dat", "geoip.dat"]
}

/// The path of a geodata file inside a search directory.
pub fn geodata_path(dir: &Path, file_name: &str) -> PathBuf {
    dir.join(file_name)
}

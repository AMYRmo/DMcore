//! Startup probe / preflight and on-demand outbound URL probing.
//!
//! The startup probe checks, before the core reports itself healthy,
//! that a configured URL is reachable through a chosen outbound. The
//! on-demand probe (`probe_outbound_url`) does the same check at runtime
//! — used by the observatory and by the app's probe button. Both run an
//! HTTP/1.1 exchange over a stream the outbound dialler already opened;
//! TLS is applied by the dialler, not here.
//!
//! Cancellation: every probe holds a [`tokio::sync::watch`] shutdown
//! receiver plus a per-probe cancellation token. `cancel_outbound_probes`
//! cancels the current batch; `cancel_inflight_outbound_probes` also
//! aborts probes that are already mid-exchange.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::timeout;
use xray_proxy::BoxedStream;
use xray_routing::{Network, Target, TargetAddr};

use crate::{CoreError, OutboundRouter};

/// Maximum probe timeout the API accepts (60 s; the old core's cap).
pub const MAX_OUTBOUND_PROBE_TIMEOUT: Duration = Duration::from_secs(60);

/// Default probe URL for the observatory.
pub const DEFAULT_OBSERVATORY_PROBE_URL: &str = "https://www.google.com/generate_204";

/// What counts as a successful probe response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeStatusPolicy {
    /// Any parseable HTTP response counts (observatory health probing).
    AnyResponse,
    /// Only 2xx/3xx counts (startup probe and on-demand probes).
    Success,
}

/// Options for the one-shot startup probe.
#[derive(Debug, Clone)]
pub struct StartupProbeOptions {
    /// URL to fetch (`http://` or `https://`).
    pub url: String,
    /// How long the whole probe may take.
    pub timeout: Duration,
    /// Outbound to probe through; `None` = the default outbound.
    pub outbound_tag: Option<String>,
}

impl Default for StartupProbeOptions {
    fn default() -> Self {
        Self {
            url: DEFAULT_OBSERVATORY_PROBE_URL.to_owned(),
            timeout: Duration::from_secs(5),
            outbound_tag: None,
        }
    }
}

/// The result of one outbound probe.
#[derive(Debug, Clone)]
pub enum OutboundProbeOutcome {
    Reachable { delay: Duration },
    Failed(crate::OutboundHealthFailure),
}

/// Errors from the probe API.
#[derive(Debug, thiserror::Error)]
pub enum OutboundProbeError {
    #[error("core is not running")]
    NotRunning,
    #[error("probe cancelled")]
    Cancelled,
    #[error("in-flight probe cancelled")]
    CancelledInFlight,
    #[error("unsupported probe url: {0}")]
    UnsupportedUrl(String),
    #[error("probe timed out: {0}")]
    Timeout(String),
    #[error("{0}")]
    Core(#[from] CoreError),
}

impl OutboundProbeError {
    /// The health failure the observatory records for this error.
    pub fn health_failure(&self) -> crate::OutboundHealthFailure {
        use crate::OutboundHealthFailure as Failure;
        match self {
            OutboundProbeError::Timeout(_) => Failure::Timeout,
            OutboundProbeError::UnsupportedUrl(_) => Failure::MalformedHttpResponse,
            OutboundProbeError::Core(err) => match err {
                CoreError::Transport(_) => Failure::Transport,
                CoreError::Tls(_) => Failure::Tls,
                CoreError::Io(_) => Failure::Io,
                _ => Failure::Transport,
            },
            _ => Failure::Transport,
        }
    }
}

/// The startup probe's own error type (kept separate from
/// [`OutboundProbeError`] because the FFI layer matches on it).
#[derive(Debug, thiserror::Error)]
pub enum StartupProbeError {
    #[error("unsupported probe url: {0}")]
    UnsupportedUrl(String),
    #[error("probe timed out after {timeout_ms} ms: {url}")]
    Timeout { url: String, timeout_ms: u64 },
    #[error("probe failed for {url}: {source}")]
    Core {
        url: String,
        #[source]
        source: Box<CoreError>,
    },
    #[error("probe failed for {url}: tls error: {source}")]
    Tls {
        url: String,
        #[source]
        source: xray_transport::TransportError,
    },
    #[error("probe failed for {url}: io error: {source}")]
    Io {
        url: String,
        #[source]
        source: std::io::Error,
    },
    #[error("malformed http response: {0}")]
    MalformedHttpResponse(String),
    #[error("http status {status} for {url}")]
    HttpStatus { url: String, status: u16 },
}

impl StartupProbeError {
    pub fn health_failure(&self) -> crate::OutboundHealthFailure {
        use crate::OutboundHealthFailure as Failure;
        match self {
            StartupProbeError::Timeout { .. } => Failure::Timeout,
            StartupProbeError::Tls { .. } => Failure::Tls,
            StartupProbeError::Io { .. } => Failure::Io,
            StartupProbeError::HttpStatus { status, .. } => Failure::HttpStatus(*status),
            StartupProbeError::MalformedHttpResponse(_) => Failure::MalformedHttpResponse,
            StartupProbeError::UnsupportedUrl(_) => Failure::MalformedHttpResponse,
            StartupProbeError::Core { source, .. } => match source.as_ref() {
                CoreError::Transport(_) => Failure::Transport,
                CoreError::Tls(_) => Failure::Tls,
                CoreError::Io(_) => Failure::Io,
                _ => Failure::Transport,
            },
        }
    }
}

/// A parsed probe URL.
#[derive(Debug, Clone)]
pub struct ParsedProbeUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
    /// The value to send as the `Host` header (with port when non-default).
    pub host_header: String,
}

/// Parses an `http(s)://host[:port][/path]` URL. Rejects anything else.
pub fn parse_probe_url(url: &str) -> Result<ParsedProbeUrl, CoreError> {
    let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(CoreError::InvalidProbeUrl(url.to_owned()));
    };
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], rest[index..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    if authority.is_empty() {
        return Err(CoreError::InvalidProbeUrl(url.to_owned()));
    }
    // Bracketed IPv6 literals first (audit-1029 m35): `https://[::1]/`
    // must not be split at the colons inside the brackets, and the
    // brackets must not survive into the host (they would be used as a
    // DNS name). `[::1]:443` still takes the explicit port.
    let default_port = if tls { 443 } else { 80 };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some(end) = bracketed.find(']') else {
            return Err(CoreError::InvalidProbeUrl(url.to_owned()));
        };
        let host = &bracketed[..end];
        let rest = &bracketed[end + 1..];
        if rest.is_empty() {
            (host.to_owned(), default_port)
        } else if let Some(port_str) = rest.strip_prefix(':') {
            let port: u16 = port_str
                .parse()
                .map_err(|_| CoreError::InvalidProbeUrl(url.to_owned()))?;
            (host.to_owned(), port)
        } else {
            return Err(CoreError::InvalidProbeUrl(url.to_owned()));
        }
    } else {
        match authority.rfind(':') {
            Some(index) if !authority[index + 1..].contains(']') => {
                let host = &authority[..index];
                let port: u16 = authority[index + 1..]
                    .parse()
                    .map_err(|_| CoreError::InvalidProbeUrl(url.to_owned()))?;
                (host.to_owned(), port)
            }
            _ => (authority.to_owned(), default_port),
        }
    };
    if host.is_empty() {
        return Err(CoreError::InvalidProbeUrl(url.to_owned()));
    }
    // The Host header of an IPv6 literal keeps its brackets (RFC 2732);
    // a bare `::1` is not a valid Host header.
    let host_header = if host.contains(':') {
        let bracketed = format!("[{host}]");
        if port == default_port {
            bracketed
        } else {
            format!("{bracketed}:{port}")
        }
    } else if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    Ok(ParsedProbeUrl {
        tls,
        host,
        port,
        path,
        host_header,
    })
}

/// Runs the HTTP exchange over an already-open stream and returns the
/// round-trip delay. The stream is dropped afterwards.
pub async fn run_probe_over_stream(
    mut stream: BoxedStream,
    parsed: &ParsedProbeUrl,
    timeout: Duration,
    policy: ProbeStatusPolicy,
) -> Result<Duration, StartupProbeError> {
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: DMcore/0.11\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        parsed.path, parsed.host_header
    );
    let started = Instant::now();
    let exchange = async {
        stream.write_all(request.as_bytes()).await.map_err(|err| {
            StartupProbeError::Io {
                url: String::new(),
                source: err,
            }
        })?;
        stream.flush().await.map_err(|err| StartupProbeError::Io {
            url: String::new(),
            source: err,
        })?;
        read_probe_response(&mut stream, policy).await
    };
    // `timeout` is the parameter name here, so the function is named
    // in full (E0618).
    match tokio::time::timeout(timeout, exchange).await {
        Ok(Ok(())) => Ok(started.elapsed()),
        Ok(Err(err)) => Err(err),
        Err(_) => Err(StartupProbeError::Timeout {
            url: format!("{}://{}{}", if parsed.tls { "https" } else { "http" }, parsed.host_header, parsed.path),
            timeout_ms: timeout.as_millis() as u64,
        }),
    }
}

/// Reads one HTTP response head and checks its status line.
async fn read_probe_response(
    stream: &mut BoxedStream,
    policy: ProbeStatusPolicy,
) -> Result<(), StartupProbeError> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    loop {
        let n = stream.read(&mut chunk).await.map_err(|err| {
            StartupProbeError::Io {
                url: String::new(),
                source: err,
            }
        })?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 64 * 1024 {
            return Err(StartupProbeError::MalformedHttpResponse(
                "response head too large".to_owned(),
            ));
        }
        if buf.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let status_line = head.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| {
            StartupProbeError::MalformedHttpResponse(format!(
                "unparseable status line: {status_line}"
            ))
        })?;
    match policy {
        ProbeStatusPolicy::AnyResponse => Ok(()),
        ProbeStatusPolicy::Success => {
            if (200..400).contains(&status) {
                Ok(())
            } else {
                Err(StartupProbeError::HttpStatus {
                    url: String::new(),
                    status,
                })
            }
        }
    }
}

/// The probe runner the core owns: one token cancels the current batch,
/// a second token cancels probes already mid-exchange.
#[derive(Debug)]
pub struct ProbeRunner {
    cancel: watch::Sender<bool>,
    cancel_inflight: watch::Sender<bool>,
}

impl Default for ProbeRunner {
    fn default() -> Self {
        Self {
            cancel: watch::channel(false).0,
            cancel_inflight: watch::channel(false).0,
        }
    }
}

impl ProbeRunner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancels probes that have not started yet (and the current batch).
    pub fn cancel_probes(&self) {
        let _ = self.cancel.send(true);
    }

    /// Cancels probes mid-exchange as well.
    pub fn cancel_inflight_probes(&self) {
        let _ = self.cancel.send(true);
        let _ = self.cancel_inflight.send(true);
    }

    /// Resets the cancellation flags for the next batch.
    pub fn reset(&self) {
        let _ = self.cancel.send(false);
        let _ = self.cancel_inflight.send(false);
    }

    fn cancelled(&self) -> bool {
        *self.cancel.borrow()
    }

    fn inflight_cancelled(&self) -> bool {
        *self.cancel_inflight.borrow()
    }

    /// Probes `options.url` through the router (default outbound when
    /// `outbound_tag` is `None`). Returns the delay on success.
    pub async fn probe_outbound_url(
        &self,
        router: &Arc<OutboundRouter>,
        options: &StartupProbeOptions,
    ) -> Result<Duration, OutboundProbeError> {
        if self.cancelled() {
            return Err(OutboundProbeError::Cancelled);
        }
        let parsed = parse_probe_url(&options.url)
            .map_err(|_| OutboundProbeError::UnsupportedUrl(options.url.clone()))?;
        // An IP literal (e.g. `[::1]` from `parse_probe_url`) is dialled
        // as an IP, not resolved as a DNS name (audit-1029 m35).
        let target_addr = match parsed.host.parse::<std::net::IpAddr>() {
            Ok(ip) => TargetAddr::Ip(ip),
            Err(_) => TargetAddr::Domain(parsed.host.clone()),
        };
        let target = Target::new(target_addr, parsed.port, Network::Tcp);
        let tcp = match &options.outbound_tag {
            Some(tag) => router
                .factory()
                .tcp_for_tag(tag)
                .ok_or_else(|| {
                    OutboundProbeError::Core(CoreError::RoutingPolicyOutboundNotFound(
                        tag.clone(),
                    ))
                })?,
            None => router
                .select_tcp_outbound()
                .map_err(OutboundProbeError::Core)?,
        };
        if self.cancelled() {
            return Err(OutboundProbeError::Cancelled);
        }
        // One deadline covers dial + exchange (audit-1029 m34): the
        // probe used to wrap each half in the full timeout, so a 5 s
        // probe could run for 10 s.
        let timeout_duration = options.timeout.min(MAX_OUTBOUND_PROBE_TIMEOUT);
        let deadline = Instant::now() + timeout_duration;
        let stream = match timeout(
            deadline.saturating_duration_since(Instant::now()),
            tcp.dial_tcp(router, &target),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => return Err(OutboundProbeError::Core(err)),
            Err(_) => {
                return Err(OutboundProbeError::Timeout(options.url.clone()));
            }
        };
        if self.inflight_cancelled() {
            return Err(OutboundProbeError::CancelledInFlight);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(OutboundProbeError::Timeout(options.url.clone()));
        }
        // The probe exchange itself is also bounded by the timeout, and
        // aborts early when the in-flight cancellation fires.
        let probe = run_probe_over_stream(
            stream,
            &parsed,
            remaining,
            ProbeStatusPolicy::Success,
        );
        let mut cancel_rx = self.cancel_inflight.subscribe();
        tokio::select! {
            result = probe => match result {
                Ok(delay) => Ok(delay),
                Err(StartupProbeError::Timeout { url, .. }) => {
                    Err(OutboundProbeError::Timeout(url))
                }
                Err(StartupProbeError::HttpStatus { status, .. }) => {
                    Err(OutboundProbeError::Core(CoreError::OutboundProbeFailed(
                        format!("http status {status}"),
                    )))
                }
                Err(err) => Err(OutboundProbeError::Core(CoreError::OutboundProbeFailed(
                    err.to_string(),
                ))),
            },
            changed = cancel_rx.changed() => {
                let _ = changed;
                if *cancel_rx.borrow() {
                    Err(OutboundProbeError::CancelledInFlight)
                } else {
                    // Spurious wakeup: the probe future was dropped by the
                    // select; treat it as cancelled rather than hanging.
                    Err(OutboundProbeError::CancelledInFlight)
                }
            }
        }
    }
}

impl fmt::Display for ParsedProbeUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}://{}{}",
            if self.tls { "https" } else { "http" },
            self.host_header,
            self.path
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_url_ipv6_literal_without_port() {
        // Audit-1029 m35: `https://[::1]/` used to keep the brackets
        // and dial the literal string "[::1]" as a DNS name.
        let parsed = parse_probe_url("https://[::1]/").unwrap();
        assert!(parsed.tls);
        assert_eq!(parsed.host, "::1");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.host_header, "[::1]");
        assert_eq!(parsed.path, "/");
    }

    #[test]
    fn probe_url_ipv6_literal_with_port_and_path() {
        let parsed = parse_probe_url("https://[2001:db8::1]:8443/generate_204").unwrap();
        assert_eq!(parsed.host, "2001:db8::1");
        assert_eq!(parsed.port, 8443);
        assert_eq!(parsed.host_header, "[2001:db8::1]:8443");
        assert_eq!(parsed.path, "/generate_204");
    }

    #[test]
    fn probe_url_ipv4_and_domain_unchanged() {
        let parsed = parse_probe_url("https://127.0.0.1:8080/x").unwrap();
        assert_eq!(parsed.host, "127.0.0.1");
        assert_eq!(parsed.port, 8080);
        assert_eq!(parsed.host_header, "127.0.0.1:8080");
        let parsed = parse_probe_url("http://example.com/").unwrap();
        assert!(!parsed.tls);
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.port, 80);
        assert_eq!(parsed.host_header, "example.com");
    }

    #[test]
    fn probe_url_unclosed_bracket_is_rejected() {
        assert!(parse_probe_url("https://[::1/").is_err());
        assert!(parse_probe_url("https://[::1]junk/").is_err());
    }
}

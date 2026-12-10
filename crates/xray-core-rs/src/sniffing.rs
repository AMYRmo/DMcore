//! Traffic sniffing: reads the destination out of the first bytes of a
//! flow (TLS SNI, HTTP Host) so routing can use the domain even when the
//! inbound only saw an IP (TUN, TPROXY, dokodemo-door).
//!
//! Only the first bytes are inspected; the peeked bytes are returned to
//! the caller so the flow continues verbatim. Sniffing never blocks on a
//! slow client: it gives up after `SNIFF_TIMEOUT` and the flow routes by
//! IP.

use std::time::Duration;

use tokio::io::AsyncReadExt;
use xray_config::{InboundSniffingConfig, SniffingDestination};

/// How long sniffing waits for the first bytes before giving up.
pub const SNIFF_TIMEOUT: Duration = Duration::from_millis(500);
/// Maximum bytes sniffing reads (a TLS ClientHello rarely exceeds this).
pub const SNIFF_MAX_BYTES: usize = 4096;

/// What sniffing found (if anything).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniffedDestination {
    /// A TLS ClientHello's SNI.
    TlsSni(String),
    /// An HTTP request's Host header.
    HttpHost(String),
    /// Nothing recognizable in the first bytes.
    None,
}

impl SniffedDestination {
    pub fn domain(&self) -> Option<&str> {
        match self {
            SniffedDestination::TlsSni(domain) | SniffedDestination::HttpHost(domain) => {
                Some(domain)
            }
            SniffedDestination::None => None,
        }
    }

    pub fn is_some(&self) -> bool {
        !matches!(self, SniffedDestination::None)
    }
}

/// Classifies the first bytes of a flow without consuming them.
pub fn classify_first_payload(payload: &[u8]) -> SniffedDestination {
    if payload.len() >= 6 && payload[0] == 0x16 && payload[1] == 0x03 {
        if let Some(sni) = parse_tls_sni(payload) {
            return SniffedDestination::TlsSni(sni);
        }
    }
    if let Some(host) = parse_http_host(payload) {
        return SniffedDestination::HttpHost(host);
    }
    SniffedDestination::None
}

/// Sniffs one stream: reads up to `SNIFF_MAX_BYTES` (with a timeout),
/// classifies them, and returns the bytes alongside the result so the
/// caller can replay them into the flow.
///
/// Reads loop until the buffered bytes settle the classification or the
/// timeout fires (audit-1029 m26): a ClientHello split across TCP
/// segments, or an HTTP head split across reads, used to yield no SNI /
/// no Host because only the first read was inspected. Opaque traffic
/// still returns after the first read — see
/// [`sniffing_buffer_complete`].
pub async fn sniff_stream<S>(
    stream: &mut S,
    config: &InboundSniffingConfig,
) -> (Vec<u8>, SniffedDestination)
where
    S: AsyncReadExt + Unpin,
{
    if !config.enabled {
        return (Vec::new(), SniffedDestination::None);
    }
    let deadline = std::time::Instant::now() + SNIFF_TIMEOUT;
    let mut buf = Vec::new();
    loop {
        if buf.len() >= SNIFF_MAX_BYTES || sniffing_buffer_complete(&buf) {
            break;
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let mut chunk = vec![0u8; (SNIFF_MAX_BYTES - buf.len()).min(2048)];
        let read = tokio::time::timeout(remaining, stream.read(&mut chunk)).await;
        match read {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    let mut destination = classify_first_payload(&buf);
    // Respect the exclusion lists: an excluded domain/IP sniffs to
    // nothing, so the flow routes by its original target.
    if let Some(domain) = destination.domain() {
        if config.domains_excluded.matches(domain) {
            destination = SniffedDestination::None;
        }
    }
    (buf, destination)
}

/// Whether the bytes buffered so far settle sniffing: either they hold
/// a complete TLS record / HTTP head, or they can no longer be either
/// (so an opaque first read returns at once instead of waiting out the
/// whole sniff timeout). Shared with the TUN bridge, which peeks the
/// same way over its stack -> bridge channel.
pub fn sniffing_buffer_complete(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return false;
    }
    if buf.len() >= 5 && buf[0] == 0x16 && buf[1] == 0x03 {
        // TLS record: complete once the whole record arrived.
        let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        return buf.len() >= 5 + record_len;
    }
    if buf.windows(4).any(|window| window == b"\r\n\r\n") {
        // HTTP head: complete once the header terminator arrived.
        return true;
    }
    // Not TLS (first bytes rule it out) and not HTTP yet: give up once
    // the buffered prefix can no longer grow into a known HTTP method.
    const HTTP_METHODS: [&[u8]; 8] = [
        b"GET", b"POST", b"PUT", b"DELETE", b"HEAD", b"OPTIONS", b"PATCH", b"CONNECT",
    ];
    if buf.len() >= 2 && (buf[0] != 0x16 || buf[1] != 0x03) {
        let could_be_http = HTTP_METHODS.iter().any(|method| {
            // Still a prefix of a method, or a whole method followed by
            // the request-line space ("GETX" is not HTTP: the byte after
            // the method must be a space).
            (buf.len() <= method.len() && method.starts_with(buf))
                || (buf.len() > method.len()
                    && buf.starts_with(*method)
                    && buf[method.len()] == b' ')
        });
        if !could_be_http {
            return true;
        }
    }
    false
}

/// Whether the sniffed destination is one the config wants to override
/// routing with (`destOverride`).
pub fn should_override(
    config: &InboundSniffingConfig,
    destination: &SniffedDestination,
) -> bool {
    if !config.enabled || !destination.is_some() {
        return false;
    }
    if config.route_only {
        return false;
    }
    let kind = match destination {
        SniffedDestination::TlsSni(_) => SniffingDestination::Tls,
        SniffedDestination::HttpHost(_) => SniffingDestination::Http,
        SniffedDestination::None => return false,
    };
    config.dest_override.contains(&kind)
}

/// Parses the SNI out of a TLS ClientHello. Returns `None` when the
/// record is not a ClientHello or carries no SNI.
pub fn parse_tls_sni(payload: &[u8]) -> Option<String> {
    // TLS record: type(1) version(2) length(2); handshake: type(1)
    // length(3) version(2) random(32) session-id length(1)...
    if payload.len() < 6 || payload[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if payload.len() < 5 + record_len {
        return None;
    }
    let handshake = &payload[5..5 + record_len];
    if handshake.is_empty() || handshake[0] != 0x01 {
        return None;
    }
    let mut offset = 4 + 2 + 32; // handshake header + version + random
    if offset >= handshake.len() {
        return None;
    }
    let session_len = handshake[offset] as usize;
    offset += 1 + session_len;
    if offset + 2 > handshake.len() {
        return None;
    }
    let cipher_len = u16::from_be_bytes([handshake[offset], handshake[offset + 1]]) as usize;
    offset += 2 + cipher_len;
    if offset + 1 > handshake.len() {
        return None;
    }
    let compression_len = handshake[offset] as usize;
    offset += 1 + compression_len;
    if offset + 2 > handshake.len() {
        return None;
    }
    let extensions_len = u16::from_be_bytes([handshake[offset], handshake[offset + 1]]) as usize;
    offset += 2;
    let extensions_end = (offset + extensions_len).min(handshake.len());
    while offset + 4 <= extensions_end {
        let ext_type = u16::from_be_bytes([handshake[offset], handshake[offset + 1]]);
        let ext_len = u16::from_be_bytes([handshake[offset + 2], handshake[offset + 3]]) as usize;
        offset += 4;
        if offset + ext_len > extensions_end {
            return None;
        }
        if ext_type == 0 {
            // server_name extension: list length(2), name type(1),
            // name length(2), name bytes.
            let body = &handshake[offset..offset + ext_len];
            if body.len() < 5 {
                return None;
            }
            let name_len = u16::from_be_bytes([body[3], body[4]]) as usize;
            if body.len() < 5 + name_len {
                return None;
            }
            let name = std::str::from_utf8(&body[5..5 + name_len]).ok()?;
            if name.is_empty() {
                return None;
            }
            return Some(name.to_owned());
        }
        offset += ext_len;
    }
    None
}

/// Parses the Host header out of an HTTP request head.
pub fn parse_http_host(payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?;
    // Must look like a request line: METHOD SP ... HTTP/x.
    let first_line = text.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    if !matches!(
        method,
        "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "OPTIONS" | "PATCH" | "CONNECT"
    ) {
        return None;
    }
    for line in text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        // Header names are case-insensitive (audit-1029 m26): "HOST:",
        // "HoSt:" and "Host:" are the same header.
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("host") {
            let host = value.trim();
            let host = host.split(':').next().unwrap_or(host);
            if !host.is_empty() {
                return Some(host.to_owned());
            }
        }
    }
    None
}

/// Parses the SNI out of a QUIC Initial packet's ClientHello (fuzzing
/// entry point). Best effort: scans for a TLS ClientHello record
/// inside the packet and returns its SNI, if any.
#[doc(hidden)]
pub fn sniff_quic_initial_sni_for_fuzzing(payload: &[u8]) -> Option<String> {
    // A QUIC Initial carries the ClientHello in CRYPTO frames; the
    // record itself starts with 0x16 0x03. Scan for it and parse the
    // SNI out of the record tail.
    for offset in 0..payload.len().saturating_sub(6) {
        if payload[offset] == 0x16 && payload[offset + 1] == 0x03 {
            if let Some(sni) = parse_tls_sni(&payload[offset..]) {
                return Some(sni);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_host_is_parsed() {
        let payload = b"GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n";
        assert_eq!(
            classify_first_payload(payload),
            SniffedDestination::HttpHost("example.com".to_owned())
        );
    }

    #[test]
    fn http_host_header_is_case_insensitive() {
        // Header names are case-insensitive (audit-1029 m26).
        for header in ["HOST:", "HoSt:", "host:"] {
            let payload = format!("GET / HTTP/1.1\r\n{header} example.com\r\n\r\n");
            assert_eq!(
                classify_first_payload(payload.as_bytes()),
                SniffedDestination::HttpHost("example.com".to_owned()),
                "header {header} was not recognised"
            );
        }
    }

    #[test]
    fn split_tls_record_is_not_complete_until_whole() {
        // A ClientHello split across reads must not count as complete
        // until the full record arrived (audit-1029 m26).
        let partial = [0x16u8, 0x03, 0x03, 0x00, 0x10, 0x01];
        assert!(!sniffing_buffer_complete(&partial));
        let mut whole = partial.to_vec();
        whole.resize(5 + 0x10, 0);
        assert!(sniffing_buffer_complete(&whole));
        // Opaque traffic settles after the first read.
        assert!(sniffing_buffer_complete(b"\x00\x01\x02\x03"));
        // A partial HTTP method keeps reading; a non-method gives up.
        assert!(!sniffing_buffer_complete(b"GE"));
        assert!(sniffing_buffer_complete(b"SSH-2.0-OpenSSH"));
    }

    #[test]
    fn garbage_is_not_a_destination() {
        assert_eq!(
            classify_first_payload(b"\x00\x01\x02\x03"),
            SniffedDestination::None
        );
    }
}

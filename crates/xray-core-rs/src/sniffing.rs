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
    let mut buf = vec![0u8; SNIFF_MAX_BYTES];
    let read = tokio::time::timeout(SNIFF_TIMEOUT, stream.read(&mut buf)).await;
    let n = match read {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    buf.truncate(n);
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
        if let Some(value) = line.strip_prefix("Host:").or_else(|| line.strip_prefix("host:")) {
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
    fn garbage_is_not_a_destination() {
        assert_eq!(
            classify_first_payload(b"\x00\x01\x02\x03"),
            SniffedDestination::None
        );
    }
}

//! DNS wire format for the `dns` outbound path: parse queries, build
//! responses. Minimal and strict: one question per message, A/AAAA
//! answers only, no EDNS, no compression in requests (responses use a
//! compression pointer to the question name, as Xray-core does).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A parsed DNS query (first question only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    pub id: u16,
    pub recursion_desired: bool,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
}

impl DnsQuery {
    /// Query type 1 (A).
    pub const TYPE_A: u16 = 1;
    /// Query type 28 (AAAA).
    pub const TYPE_AAAA: u16 = 28;
    /// Query type 65 (HTTPS).
    pub const TYPE_HTTPS: u16 = 65;
}

/// One answer record for a response.
#[derive(Debug, Clone)]
pub struct DnsAnswer {
    pub qtype: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

impl DnsAnswer {
    pub fn a(ip: Ipv4Addr, ttl: u32) -> Self {
        Self {
            qtype: DnsQuery::TYPE_A,
            ttl,
            rdata: ip.octets().to_vec(),
        }
    }

    pub fn aaaa(ip: Ipv6Addr, ttl: u32) -> Self {
        Self {
            qtype: DnsQuery::TYPE_AAAA,
            ttl,
            rdata: ip.octets().to_vec(),
        }
    }

    pub fn from_ip(ip: IpAddr, ttl: u32) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::a(ip, ttl),
            IpAddr::V6(ip) => Self::aaaa(ip, ttl),
        }
    }
}

/// Errors parsing a DNS query.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DnsWireError {
    #[error("message too short")]
    TooShort,
    #[error("truncated question")]
    Truncated,
    #[error("bad label in qname")]
    BadLabel,
    #[error("unsupported opcode or question count")]
    Unsupported,
}

/// Parses the first question of a DNS query message.
pub fn parse_dns_query(message: &[u8]) -> Result<DnsQuery, DnsWireError> {
    if message.len() < 12 {
        return Err(DnsWireError::TooShort);
    }
    let id = u16::from_be_bytes([message[0], message[1]]);
    let flags = u16::from_be_bytes([message[2], message[3]]);
    let opcode = (flags >> 11) & 0xF;
    let qdcount = u16::from_be_bytes([message[4], message[5]]);
    if opcode != 0 || qdcount != 1 {
        return Err(DnsWireError::Unsupported);
    }
    let recursion_desired = flags & 0x0100 != 0;
    let (qname, offset) = read_qname(message, 12)?;
    if offset + 4 > message.len() {
        return Err(DnsWireError::Truncated);
    }
    let qtype = u16::from_be_bytes([message[offset], message[offset + 1]]);
    let qclass = u16::from_be_bytes([message[offset + 2], message[offset + 3]]);
    Ok(DnsQuery {
        id,
        recursion_desired,
        qname,
        qtype,
        qclass,
    })
}

/// Reads a (possibly compressed) domain name starting at `offset`.
/// Returns the name and the offset just past it.
fn read_qname(message: &[u8], mut offset: usize) -> Result<(String, usize), DnsWireError> {
    let mut labels: Vec<String> = Vec::new();
    let mut next_offset = None;
    let mut jumps = 0usize;
    loop {
        if offset >= message.len() {
            return Err(DnsWireError::Truncated);
        }
        let len = message[offset] as usize;
        if len == 0 {
            offset += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            if offset + 1 >= message.len() {
                return Err(DnsWireError::Truncated);
            }
            if jumps > 8 {
                return Err(DnsWireError::BadLabel);
            }
            jumps += 1;
            let target =
                (((len & 0x3F) as usize) << 8) | message[offset + 1] as usize;
            if next_offset.is_none() {
                next_offset = Some(offset + 2);
            }
            offset = target;
            continue;
        }
        if len & 0xC0 != 0 {
            return Err(DnsWireError::BadLabel);
        }
        if offset + 1 + len > message.len() {
            return Err(DnsWireError::Truncated);
        }
        let label = std::str::from_utf8(&message[offset + 1..offset + 1 + len])
            .map_err(|_| DnsWireError::BadLabel)?;
        labels.push(label.to_owned());
        offset += 1 + len;
    }
    Ok((
        labels.join("."),
        next_offset.unwrap_or(offset),
    ))
}

/// Builds a response for `query`: the question echoed, `answers` as
/// answer records, `rcode` in the header. `authoritative` sets AA.
pub fn build_dns_response(
    query: &DnsQuery,
    answers: &[DnsAnswer],
    rcode: u8,
    authoritative: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + 64 + answers.len() * 32);
    out.extend_from_slice(&query.id.to_be_bytes());
    let mut flags: u16 = 0x8000; // QR
    if query.recursion_desired {
        flags |= 0x0100;
    }
    flags |= 0x0080; // RA
    if authoritative {
        flags |= 0x0400;
    }
    flags |= u16::from(rcode & 0xF);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    // Question, echoed verbatim.
    write_qname(&mut out, &query.qname);
    out.extend_from_slice(&query.qtype.to_be_bytes());
    out.extend_from_slice(&query.qclass.to_be_bytes());
    // Answers, with a compression pointer (0xC00C) to the question name.
    for answer in answers {
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&answer.qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        out.extend_from_slice(&answer.ttl.to_be_bytes());
        out.extend_from_slice(&(answer.rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&answer.rdata);
    }
    out
}

/// Builds an error response (no answers) with the given RCODE.
pub fn build_dns_error_response(query: &DnsQuery, rcode: u8) -> Vec<u8> {
    build_dns_response(query, &[], rcode, false)
}

/// Builds a response whose answer section is empty but RCODE is NOERROR
/// (`#0` in `dns.hosts`, or an AAAA answer for a fake-IP-only domain).
pub fn build_dns_empty_response(query: &DnsQuery) -> Vec<u8> {
    build_dns_response(query, &[], 0, true)
}

fn write_qname(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

/// Extracts the question section bytes (for echoing) — the raw question
/// as it appeared in the request, so the response matches byte-for-byte.
pub fn question_bytes(message: &[u8]) -> Option<&[u8]> {
    if message.len() < 12 {
        return None;
    }
    let (_, offset) = read_qname(message, 12).ok()?;
    if offset + 4 > message.len() {
        return None;
    }
    Some(&message[12..offset + 4])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query_bytes() -> Vec<u8> {
        // Header: id 0x1234, RD set, QDCOUNT 1; QNAME example.com, A, IN.
        let mut message = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        write_qname(&mut message, "example.com");
        message.extend_from_slice(&1u16.to_be_bytes());
        message.extend_from_slice(&1u16.to_be_bytes());
        message
    }

    #[test]
    fn parses_a_query() {
        let query = parse_dns_query(&query_bytes()).unwrap();
        assert_eq!(query.id, 0x1234);
        assert_eq!(query.qname, "example.com");
        assert_eq!(query.qtype, DnsQuery::TYPE_A);
        assert!(query.recursion_desired);
    }

    #[test]
    fn round_trips_a_response() {
        let query = parse_dns_query(&query_bytes()).unwrap();
        let response = build_dns_response(
            &query,
            &[DnsAnswer::a(Ipv4Addr::new(93, 184, 216, 34), 300)],
            0,
            true,
        );
        assert_eq!(&response[0..2], &[0x12, 0x34]);
        assert_eq!(&response[6..8], &[0, 1]); // ANCOUNT
        assert!(response.windows(4).any(|w| w == [93, 184, 216, 34]));
    }
}

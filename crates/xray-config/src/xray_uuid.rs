//! User ids as Xray-core's `uuid.ParseString` reads them.
//!
//! Lengths count bytes:
//!
//! - 32 to 36 bytes are hex digits in groups of 8, 4, 4, 4 and 12, any of
//!   which may be preceded by one `-`; whatever follows the last group is
//!   ignored.
//! - 1 to 30 bytes of any text name the UUID made of the first 16 bytes of
//!   SHA-1 over 16 zero bytes and the text, with version 5 and the RFC 4122
//!   variant, so a custom id needs no UUID.
//! - Anything else is no id.

use sha1::{Digest, Sha1};
use uuid::Uuid;

/// The groups of hex digits a UUID is written in.
const GROUPS: [usize; 5] = [8, 4, 4, 4, 12];

/// Reads `text` as Xray-core's `uuid.ParseString` does.
pub(crate) fn parse(text: &str) -> Option<Uuid> {
    let bytes = text.as_bytes();
    match bytes.len() {
        1..=30 => {
            let mut hash = Sha1::new();
            hash.update([0_u8; 16]);
            hash.update(bytes);
            let digest = hash.finalize();
            let mut id = [0_u8; 16];
            id.copy_from_slice(&digest[..16]);
            id[6] = (id[6] & 0x0f) | (5 << 4);
            id[8] = (id[8] & 0x3f) | 0x80;
            Some(Uuid::from_bytes(id))
        }
        32..=36 => {
            let mut id = [0_u8; 16];
            let mut rest = bytes;
            let mut offset = 0;
            for group in GROUPS {
                if let [b'-', after @ ..] = rest {
                    rest = after;
                }
                let digits = rest.get(..group)?;
                for (index, pair) in digits.chunks_exact(2).enumerate() {
                    id[offset + index] = hex(pair[0])? << 4 | hex(pair[1])?;
                }
                rest = &rest[group..];
                offset += group / 2;
            }
            Some(Uuid::from_bytes(id))
        }
        _ => None,
    }
}

/// Reads `text` as `github.com/google/uuid` v1.6.0's `Parse` does, which
/// Xray-core's `xmc` profiles use. By length in bytes:
///
/// - 36: hex digits in groups of 8, 4, 4, 4 and 12, joined by `-`;
/// - 45: the same after `urn:uuid:`, in any case;
/// - 38: the same after any first byte, with any last byte, which `Parse`
///   never checks for braces;
/// - 32: 32 hex digits.
pub(crate) fn parse_google(text: &str) -> Option<Uuid> {
    let bytes = text.as_bytes();
    let digits: &[u8] = match bytes.len() {
        36 => bytes,
        45 => {
            if !bytes[..9].eq_ignore_ascii_case(b"urn:uuid:") {
                return None;
            }
            &bytes[9..]
        }
        38 => &bytes[1..37],
        32 => bytes,
        _ => return None,
    };
    let mut id = [0_u8; 16];
    let mut offset = 0;
    let mut rest = digits;
    for (group_index, group) in GROUPS.iter().enumerate() {
        let chunk = rest.get(..*group)?;
        if !chunk.iter().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        for (index, pair) in chunk.chunks_exact(2).enumerate() {
            id[offset + index] = hex(pair[0])? << 4 | hex(pair[1])?;
        }
        rest = &rest[*group..];
        offset += group / 2;
        if group_index < GROUPS.len() - 1 {
            if bytes.len() == 32 {
                // No separators in the 32-digit form.
            } else {
                match rest {
                    [b'-', after @ ..] => rest = after,
                    _ => return None,
                }
            }
        }
    }
    if !rest.is_empty() {
        return None;
    }
    Some(Uuid::from_bytes(id))
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

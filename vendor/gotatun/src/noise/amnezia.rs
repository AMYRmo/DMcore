//! AmneziaWG 3.1 packet framing for gotatun (DMcore 0.11.3).
//!
//! Wire format, implemented against the upstream reference
//! (`amnezia-vpn/amneziawg-go`, `device/send.go` / `device/receive.go`,
//! `DeterminePacketTypeAndPadding`) and the protocol description at
//! `docs.amnezia.org/documentation/amnezia-wg/`:
//!
//! * `S1`–`S4` are random-byte **prefixes**: `len(init) = 148 + S1`,
//!   `len(resp) = 92 + S2`, `len(cookie) = 64 + S3`,
//!   `len(data) = payload + S4` (the `S4` prefix sits in front of the
//!   whole transport packet, header included).
//! * `H1`–`H4` **replace** the 4-byte little-endian message-type field
//!   (values `1`–`4` in plain WireGuard). Each header is a range
//!   (`start`–`end`); the sender picks a uniform random value from the
//!   range for every packet (`PickOne`), the receiver accepts any value
//!   in the range (`Validate`). A header is disabled when it is unset
//!   (`0-0`) or exactly the standard type value (`H1 = 1`, `H2 = 2`,
//!   `H3 = 3`, `H4 = 4`).
//! * `Jc`/`Jmin`/`Jmax`: before **every** handshake initiation the
//!   initiator sends `Jc` junk packets of random bytes with sizes
//!   uniform in `Jmin..=Jmax`. They carry no data and the peer drops
//!   them.
//! * The cookie reply is `H3`/`S3` — sing-box calls these the
//!   "underload" header/junk size, because the cookie reply is what a
//!   peer sends while under load.
//! * The Noise cryptographic core is untouched: the transform only
//!   re-frames datagrams at the UDP boundary, and the receiver
//!   normalises a datagram back to a plain WireGuard packet (prefix
//!   stripped, standard type restored, truncated to the known message
//!   length) before any parsing or MAC verification runs.
//!
//! Deliberately NOT implemented here (no config fields exist for them
//! upstream of this module): `I1`–`I5` signature packets, the 3.1
//! `HeaderProtectionKey` ChaCha20 header protection (needs `S1`–`S4`
//! ≥ 12 plus a key), content padding, custom timings, random trailers
//! and `DisableCookies`. Incoming packets with random trailers are
//! tolerated: decoding truncates handshake packets to their known
//! length and ignores trailing bytes.

use bytes::BytesMut;
use rand::Rng;
use std::borrow::Cow;

use crate::packet::Packet;

/// Length of a plain handshake initiation packet.
pub const HANDSHAKE_INIT_LEN: usize = 148;
/// Length of a plain handshake response packet.
pub const HANDSHAKE_RESP_LEN: usize = 92;
/// Length of a plain cookie reply packet.
pub const COOKIE_REPLY_LEN: usize = 64;
/// Minimum length of a plain transport data packet (16-byte header +
/// 16-byte AEAD tag).
pub const DATA_MIN_LEN: usize = 32;

/// One AmneziaWG magic header: an inclusive `u32` range.
///
/// A single value is `start == end`. `(0, 0)` means "unset".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MagicHeaderRange {
    pub start: u32,
    pub end: u32,
}

impl MagicHeaderRange {
    /// A fixed single-value header.
    pub const fn single(value: u32) -> Self {
        Self {
            start: value,
            end: value,
        }
    }

    /// Whether this header is disabled for its message type: unset, or
    /// exactly the standard WireGuard type value (`1`–`4`).
    pub fn is_disabled(&self, standard: u32) -> bool {
        (self.start == 0 && self.end == 0) || (self.start == standard && self.end == standard)
    }

    /// Whether `value` is accepted for this header: any value in the
    /// range when active, exactly the standard type when disabled.
    pub fn accepts(&self, value: u32, standard: u32) -> bool {
        if self.is_disabled(standard) {
            value == standard
        } else {
            value >= self.start && value <= self.end
        }
    }

    /// Pick the header value for one outgoing packet: uniform random
    /// in the range when active, the standard type when disabled.
    pub fn pick(&self, rng: &mut impl Rng, standard: u32) -> u32 {
        if self.is_disabled(standard) {
            standard
        } else if self.start == self.end {
            self.start
        } else {
            rng.random_range(self.start..=self.end)
        }
    }
}

/// AmneziaWG 3.1 framing parameters for one device.
///
/// The parameters are device-wide (not per peer): both sides of a
/// tunnel configure the same values, so the receiver can strip the
/// prefixes and recognise the headers without knowing the peer first.
/// All-zero is plain WireGuard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AmneziaParams {
    /// `Jc`: junk packets sent before every handshake initiation.
    pub junk_packet_count: u8,
    /// `Jmin`: smallest junk packet, in bytes.
    pub junk_packet_min_size: u16,
    /// `Jmax`: largest junk packet, in bytes.
    pub junk_packet_max_size: u16,
    /// `S1`: random-byte prefix on handshake initiation packets.
    pub init_packet_junk_size: u16,
    /// `S2`: random-byte prefix on handshake response packets.
    pub response_packet_junk_size: u16,
    /// `S3` ("underload" junk size): random-byte prefix on cookie
    /// reply packets.
    pub cookie_packet_junk_size: u16,
    /// `S4`: random-byte prefix on transport data packets.
    pub transport_packet_junk_size: u16,
    /// `H1`: magic header range for handshake initiation packets.
    pub init_packet_magic_header: MagicHeaderRange,
    /// `H2`: magic header range for handshake response packets.
    pub response_packet_magic_header: MagicHeaderRange,
    /// `H3` ("underload" magic header): magic header range for
    /// cookie reply packets.
    pub cookie_packet_magic_header: MagicHeaderRange,
    /// `H4`: magic header range for transport data packets.
    pub transport_packet_magic_header: MagicHeaderRange,
}

impl AmneziaParams {
    /// All-zero parameters: plain WireGuard. `const` so
    /// `DeviceBuilder::new` (a `const fn`) can use it.
    pub const fn new() -> Self {
        Self {
            junk_packet_count: 0,
            junk_packet_min_size: 0,
            junk_packet_max_size: 0,
            init_packet_junk_size: 0,
            response_packet_junk_size: 0,
            cookie_packet_junk_size: 0,
            transport_packet_junk_size: 0,
            init_packet_magic_header: MagicHeaderRange { start: 0, end: 0 },
            response_packet_magic_header: MagicHeaderRange { start: 0, end: 0 },
            cookie_packet_magic_header: MagicHeaderRange { start: 0, end: 0 },
            transport_packet_magic_header: MagicHeaderRange { start: 0, end: 0 },
        }
    }

    /// Whether any framing is configured at all. When false, packets
    /// pass through byte-identical.
    pub fn is_active(&self) -> bool {
        (self.junk_packet_count > 0 && self.junk_packet_max_size > 0)
            || self.init_packet_junk_size > 0
            || self.response_packet_junk_size > 0
            || self.cookie_packet_junk_size > 0
            || self.transport_packet_junk_size > 0
            || !self.init_packet_magic_header.is_disabled(1)
            || !self.response_packet_magic_header.is_disabled(2)
            || !self.cookie_packet_magic_header.is_disabled(3)
            || !self.transport_packet_magic_header.is_disabled(4)
    }

    /// Whether `plain` (a serialised plain WireGuard packet) is a
    /// handshake initiation: first four bytes are the type `1`.
    pub fn is_handshake_init(plain: &[u8]) -> bool {
        plain.len() >= 4 && u32::from_le_bytes(plain[..4].try_into().unwrap()) == 1
    }

    /// The junk train for one handshake initiation: `Jc` packets of
    /// random bytes, sizes uniform in `Jmin..=Jmax`. Empty when no
    /// junk train is configured.
    pub fn junk_train(&self, rng: &mut impl Rng) -> Vec<Vec<u8>> {
        if self.junk_packet_count == 0 || self.junk_packet_max_size == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(self.junk_packet_count as usize);
        for _ in 0..self.junk_packet_count {
            // A zero-length datagram carries nothing; clamp the floor
            // to one byte (typical configs use Jmin >= 10 anyway).
            let size = if self.junk_packet_min_size >= self.junk_packet_max_size {
                self.junk_packet_max_size.max(1)
            } else {
                rng.random_range(self.junk_packet_min_size..=self.junk_packet_max_size)
                    .max(1)
            } as usize;
            let mut junk = vec![0u8; size];
            rng.fill_bytes(&mut junk);
            out.push(junk);
        }
        out
    }

    /// Frame one outgoing plain WireGuard packet: prepend the
    /// per-type `S` random-byte prefix and write the per-type `H`
    /// magic header over the 4-byte type field.
    ///
    /// Returns the input borrowed when nothing is configured for
    /// this packet type, so the plain path costs no allocation.
    pub fn encode_packet<'a>(&self, plain: &'a [u8], rng: &mut impl Rng) -> Cow<'a, [u8]> {
        if !self.is_active() || plain.len() < 4 {
            return Cow::Borrowed(plain);
        }
        let packet_type = u32::from_le_bytes(plain[..4].try_into().unwrap());
        let (junk_size, header, standard, fixed_len) = match packet_type {
            1 => (
                self.init_packet_junk_size,
                self.init_packet_magic_header,
                1u32,
                Some(HANDSHAKE_INIT_LEN),
            ),
            2 => (
                self.response_packet_junk_size,
                self.response_packet_magic_header,
                2u32,
                Some(HANDSHAKE_RESP_LEN),
            ),
            3 => (
                self.cookie_packet_junk_size,
                self.cookie_packet_magic_header,
                3u32,
                Some(COOKIE_REPLY_LEN),
            ),
            4 => (
                self.transport_packet_junk_size,
                self.transport_packet_magic_header,
                4u32,
                None,
            ),
            _ => return Cow::Borrowed(plain),
        };
        let body_len = match fixed_len {
            Some(len) if plain.len() < len => return Cow::Borrowed(plain),
            Some(len) => len,
            // Transport packets are variable-length; frame all of it.
            None if plain.len() < DATA_MIN_LEN => return Cow::Borrowed(plain),
            None => plain.len(),
        };
        if junk_size == 0 && header.is_disabled(standard) {
            return Cow::Borrowed(plain);
        }
        let mut out = Vec::with_capacity(junk_size as usize + body_len);
        if junk_size > 0 {
            let mut prefix = vec![0u8; junk_size as usize];
            rng.fill_bytes(&mut prefix);
            out.extend_from_slice(&prefix);
        }
        out.extend_from_slice(&header.pick(rng, standard).to_le_bytes());
        // Skip the plain 4-byte type field: the magic header replaces
        // it, and the rest of the message is byte-identical.
        out.extend_from_slice(&plain[4..body_len]);
        Cow::Owned(out)
    }

    /// Decode one incoming UDP datagram into a plain WireGuard packet.
    ///
    /// Returns `None` for junk packets and anything unrecognised
    /// (dropped silently — a junk train and stray internet noise both
    /// land here). Handshake packets are truncated to their known
    /// length, so trailing bytes from a peer's random trailers are
    /// ignored. Data packets are returned as-is when they carry no
    /// `S4`/`H4` framing.
    pub fn decode_packet(&self, packet: Packet) -> Option<Packet> {
        if !self.is_active() {
            return Some(packet);
        }
        let buf = packet.as_ref();
        // Handshake packets first: the header is read at the
        // per-type prefix offset, so a data packet's ciphertext can
        // only collide by a 2^-32 accident (and would then fail its
        // MAC check anyway).
        for (junk_size, header, standard, len) in [
            (
                self.init_packet_junk_size,
                self.init_packet_magic_header,
                1u32,
                HANDSHAKE_INIT_LEN,
            ),
            (
                self.response_packet_junk_size,
                self.response_packet_magic_header,
                2u32,
                HANDSHAKE_RESP_LEN,
            ),
            (
                self.cookie_packet_junk_size,
                self.cookie_packet_magic_header,
                3u32,
                COOKIE_REPLY_LEN,
            ),
        ] {
            if let Some(normalised) = self.strip_handshake(buf, junk_size, header, standard, len) {
                return Some(Packet::from_bytes(BytesMut::from(normalised.as_slice())));
            }
        }
        // Transport data: with S4/H4 framing, strip the prefix and
        // restore the type; without it, the packet must be plain.
        if self.transport_packet_junk_size > 0 || !self.transport_packet_magic_header.is_disabled(4)
        {
            let offset = self.transport_packet_junk_size as usize;
            if buf.len() >= offset + DATA_MIN_LEN {
                let value = read_u32(buf, offset)?;
                if self.transport_packet_magic_header.accepts(value, 4) {
                    let mut normalised = Vec::with_capacity(buf.len() - offset);
                    normalised.extend_from_slice(&4u32.to_le_bytes());
                    normalised.extend_from_slice(&buf[offset + 4..]);
                    return Some(Packet::from_bytes(BytesMut::from(normalised.as_slice())));
                }
            }
            return None;
        }
        if buf.len() >= DATA_MIN_LEN && read_u32(buf, 0) == Some(4) {
            return Some(packet);
        }
        None
    }

    /// Try to read one handshake packet out of `buf`: the magic
    /// header at the prefix offset must match, then the first
    /// `len` bytes (prefix stripped, standard type restored) are the
    /// plain packet.
    fn strip_handshake(
        &self,
        buf: &[u8],
        junk_size: u16,
        header: MagicHeaderRange,
        standard: u32,
        len: usize,
    ) -> Option<Vec<u8>> {
        let offset = junk_size as usize;
        if buf.len() < offset + len {
            return None;
        }
        let value = read_u32(buf, offset)?;
        if !header.accepts(value, standard) {
            return None;
        }
        let mut normalised = Vec::with_capacity(len);
        normalised.extend_from_slice(&standard.to_le_bytes());
        normalised.extend_from_slice(&buf[offset + 4..offset + len]);
        Some(normalised)
    }
}

fn read_u32(buf: &[u8], offset: usize) -> Option<u32> {
    buf.get(offset..offset + 4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng, rngs::StdRng};

    fn rng() -> StdRng {
        StdRng::seed_from_u64(0xA6E21A)
    }

    fn params() -> AmneziaParams {
        AmneziaParams {
            junk_packet_count: 4,
            junk_packet_min_size: 10,
            junk_packet_max_size: 50,
            init_packet_junk_size: 15,
            response_packet_junk_size: 18,
            cookie_packet_junk_size: 13,
            transport_packet_junk_size: 9,
            init_packet_magic_header: MagicHeaderRange {
                start: 1111111,
                end: 1111119,
            },
            response_packet_magic_header: MagicHeaderRange {
                start: 2222222,
                end: 2222222,
            },
            cookie_packet_magic_header: MagicHeaderRange {
                start: 3333333,
                end: 3333333,
            },
            transport_packet_magic_header: MagicHeaderRange {
                start: 4444444,
                end: 4444444,
            },
        }
    }

    fn plain_packet(packet_type: u32, len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[..4].copy_from_slice(&packet_type.to_le_bytes());
        for (i, b) in p.iter_mut().enumerate().skip(4) {
            *b = (i % 251) as u8;
        }
        p
    }

    #[test]
    fn inactive_passes_through() {
        let p = AmneziaParams::default();
        assert!(!p.is_active());
        let plain = plain_packet(1, HANDSHAKE_INIT_LEN);
        assert_eq!(
            p.encode_packet(&plain, &mut rng()).as_ref(),
            plain.as_slice()
        );
        let packet = Packet::from_bytes(BytesMut::from(plain.as_slice()));
        assert!(p.decode_packet(packet).is_some());
    }

    #[test]
    fn handshake_round_trip() {
        let p = params();
        let mut r = rng();
        for (packet_type, len) in [
            (1u32, HANDSHAKE_INIT_LEN),
            (2, HANDSHAKE_RESP_LEN),
            (3, COOKIE_REPLY_LEN),
        ] {
            let plain = plain_packet(packet_type, len);
            let encoded = p.encode_packet(&plain, &mut r).into_owned();
            assert_eq!(
                encoded.len(),
                len + match packet_type {
                    1 => 15,
                    2 => 18,
                    _ => 13,
                }
            );
            let packet = Packet::from_bytes(BytesMut::from(encoded.as_slice()));
            let decoded = p.decode_packet(packet).expect("decodable");
            assert_eq!(decoded.as_ref(), plain.as_slice());
        }
    }

    #[test]
    fn data_round_trip_with_s4_h4() {
        let p = params();
        let plain = plain_packet(4, 100);
        let encoded = p.encode_packet(&plain, &mut rng()).into_owned();
        assert_eq!(encoded.len(), 100 + 9);
        let packet = Packet::from_bytes(BytesMut::from(encoded.as_slice()));
        assert_eq!(
            p.decode_packet(packet).expect("decodable").as_ref(),
            plain.as_slice()
        );
    }

    #[test]
    fn plain_data_passes_without_s4_h4() {
        let mut p = params();
        p.transport_packet_junk_size = 0;
        p.transport_packet_magic_header = MagicHeaderRange::single(4);
        let plain = plain_packet(4, 64);
        assert_eq!(
            p.encode_packet(&plain, &mut rng()).as_ref(),
            plain.as_slice()
        );
        let packet = Packet::from_bytes(BytesMut::from(plain.as_slice()));
        assert_eq!(
            p.decode_packet(packet).expect("decodable").as_ref(),
            plain.as_slice()
        );
    }

    #[test]
    fn junk_packets_are_dropped() {
        let p = params();
        let mut r = rng();
        for junk in p.junk_train(&mut r) {
            let packet = Packet::from_bytes(BytesMut::from(junk.as_slice()));
            assert!(p.decode_packet(packet).is_none(), "junk must be dropped");
        }
        // Random internet noise is dropped too.
        let noise = vec![0xAAu8; 60];
        let packet = Packet::from_bytes(BytesMut::from(noise.as_slice()));
        assert!(p.decode_packet(packet).is_none());
    }

    #[test]
    fn junk_train_sizes_and_count() {
        let p = params();
        let train = p.junk_train(&mut rng());
        assert_eq!(train.len(), 4);
        for junk in &train {
            assert!((10..=50).contains(&junk.len()));
        }
        assert!(AmneziaParams::default().junk_train(&mut rng()).is_empty());
    }

    #[test]
    fn magic_header_range_pick_and_accepts() {
        let range = MagicHeaderRange {
            start: 100,
            end: 200,
        };
        assert!(!range.is_disabled(1));
        assert!(range.accepts(150, 1));
        assert!(!range.accepts(99, 1));
        assert!(!range.accepts(201, 1));
        for _ in 0..32 {
            let v = range.pick(&mut rng(), 1);
            assert!((100..=200).contains(&v));
        }
        assert!(MagicHeaderRange::single(1).is_disabled(1));
        assert!(MagicHeaderRange::default().is_disabled(1));
        assert_eq!(MagicHeaderRange::single(1).pick(&mut rng(), 1), 1);
    }

    #[test]
    fn trailing_bytes_are_ignored() {
        // A peer with 3.1 random trailers sends extra bytes after the
        // message; decoding truncates to the known length.
        let p = params();
        let plain = plain_packet(1, HANDSHAKE_INIT_LEN);
        let mut encoded = p.encode_packet(&plain, &mut rng()).into_owned();
        encoded.extend_from_slice(&[0x77u8; 20]);
        let packet = Packet::from_bytes(BytesMut::from(encoded.as_slice()));
        assert_eq!(
            p.decode_packet(packet).expect("decodable").as_ref(),
            plain.as_slice()
        );
    }
}

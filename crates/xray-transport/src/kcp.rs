//! mKCP, the reliable stream over UDP of Xray-core v26.10.31, client side.
//!
//! A connection owns one unconnected UDP socket, as Xray's system dialer
//! opens one for UDP, and accepts datagrams from any address on it. A task
//! drives it the way Xray's two updaters do: every `tti` milliseconds while
//! data or acks are pending, every five seconds regardless, and at once when
//! a write, a read or an arriving segment wakes it.
//!
//! With the `xdns` mask there is no socket to the server: the datagrams go
//! out in DNS queries to the resolvers and come back in their answers. With
//! the `realm` mask the socket is introduced to the server first, and the
//! datagrams go to the address that answered its punch. With `xicmp` they
//! travel in ICMP echo messages instead of a socket.
//!
//! Behaviour (compat doc, "mKCP"): `kcpSettings` with Xray's defaults
//! (`mtu` 1350, `tti` 50, `uplinkCapacity` 5, `downlinkCapacity` 20,
//! `cwndMultiplier` 1, `maxSendingWindow` 2 MiB); `header` and `seed` are
//! read and ignored (they live on as `mkcp-legacy` masks); REALITY is
//! refused and Vision works under TLS because the dialer hands the TLS
//! connection itself. Segments are retransmitted once their
//! retransmission timeout passes (RFC 6298 estimation), sooner when a
//! later segment is acknowledged first. Thirty seconds without a datagram
//! from the server close the connection. Closing sends what is left,
//! marked as closing, then a terminate command until the server answers
//! or eight seconds pass. mKCP has no half close.
//!
//! A connection on its own UDP socket, plain or introduced by `realm`, is
//! put to the test when the host reports that the OS network changed:
//! Xray-core's server tells sessions apart by the client's address, port
//! and conversation, so from a new address the connection reaches it as a
//! stranger and the session is lost. The connection asks the system which
//! address a datagram to its peer leaves from now; if that is another than
//! at the dial, it fails with `NetworkDown` at once, otherwise it waits a
//! short while for a segment only its own session's peer sends.

use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, SocketAddr, UdpSocket as StdUdpSocket},
    ops::Range,
    pin::Pin,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use aes_gcm::{
    aead::{AeadInOut, KeyInit},
    Aes128Gcm, Nonce, Tag,
};
use rand::{Rng, RngCore};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UdpSocket,
    sync::{watch, Notify},
    time::Instant,
};

use crate::{
    header_custom::udp::{UdpHeader, Write},
    sudoku::datagram::DatagramMask,
    udp_noise::UdpNoiseConfig,
    SocketProtector, TransportError, TransportStream,
};

/// `kcpSettings` with the stream's UDP masks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KcpConfig {
    pub mtu: u32,
    pub tti: u32,
    pub uplink_capacity: u32,
    pub downlink_capacity: u32,
    pub cwnd_multiplier: u32,
    pub max_sending_window: u32,
    /// The `finalmask.udp` masks in array order.
    pub masks: Vec<KcpMask>,
    /// The settings of the noise mask in `masks`, if there is one.
    pub noise: Option<UdpNoiseConfig>,
    /// The `xdns` mask, which carries the datagrams instead of a socket.
    pub xdns: Option<Arc<crate::xdns::XdnsConfig>>,
    /// The `realm` mask, which introduces the socket to the server.
    pub realm: Option<Arc<crate::realm::RealmConfig>>,
    /// The `xicmp` mask, which carries the datagrams in ICMP echoes instead
    /// of a socket.
    pub xicmp: Option<Arc<crate::xicmp::XicmpConfig>>,
}

/// A `finalmask.udp` mask on an mKCP stream.
#[derive(Clone, PartialEq, Eq)]
pub enum KcpMask {
    /// `mkcp-legacy` without header or value.
    Original,
    /// `mkcp-legacy` with a value and no header.
    Aes128Gcm(zeroize::Zeroizing<String>),
    /// `mkcp-legacy` with a header.
    Header(KcpHeader),
    /// The noise mask, whose settings are `KcpConfig::noise`.
    Noise,
    /// A custom UDP prefix or standalone handshake.
    HeaderCustom(Arc<crate::header_custom::HeaderCustomUdpConfig>),
    /// The sudoku transform of every datagram.
    Sudoku(Arc<crate::sudoku::SudokuConfig>),
    /// Salamander: a random salt and the datagram XORed with a key the
    /// password and salt derive; a header mask, as `mkcp-legacy`'s are.
    Salamander(zeroize::Zeroizing<String>),
}

impl std::fmt::Debug for KcpMask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Original => f.write_str("Original"),
            Self::Aes128Gcm(_) => f.write_str("Aes128Gcm(<redacted>)"),
            Self::Header(header) => f.debug_tuple("Header").field(header).finish(),
            Self::Noise => f.write_str("Noise"),
            Self::HeaderCustom(config) => f.debug_tuple("HeaderCustom").field(config).finish(),
            Self::Sudoku(config) => f.debug_tuple("Sudoku").field(config).finish(),
            Self::Salamander(_) => f.write_str("Salamander(<redacted>)"),
        }
    }
}

/// An `mkcp-legacy` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KcpHeader {
    /// A DNS query for this domain.
    Dns(String),
    Dtls,
    Srtp,
    Utp,
    Wechat,
    Wireguard,
}

impl KcpConfig {
    fn engine_config(&self) -> io::Result<EngineConfig> {
        let invalid = |message: &str| io::Error::new(io::ErrorKind::InvalidInput, message);
        if !(21..=8192).contains(&self.mtu) {
            return Err(invalid("mKCP mtu must be between 21 and 8192"));
        }
        if !(10..=1000).contains(&self.tti) {
            return Err(invalid("mKCP tti must be between 10 and 1000"));
        }
        if self.cwnd_multiplier == 0 {
            return Err(invalid("mKCP cwndMultiplier must be at least 1"));
        }
        if self.max_sending_window < self.mtu {
            return Err(invalid("mKCP maxSendingWindow must be at least mtu"));
        }
        Ok(EngineConfig {
            mtu: self.mtu,
            tti: self.tti,
            uplink_capacity: self.uplink_capacity,
            downlink_capacity: self.downlink_capacity,
            cwnd_multiplier: self.cwnd_multiplier,
            max_sending_window: self.max_sending_window,
        })
    }
}

/// The conversation of the next connection. Xray counts up from a random
/// number drawn when the process starts.
fn next_conversation() -> u16 {
    static NEXT: OnceLock<AtomicU32> = OnceLock::new();
    NEXT.get_or_init(|| AtomicU32::new(u32::from(rand::random::<u16>())))
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1) as u16
}

// ---- Segments -------------------------------------------------------------
//
// mKCP segments as Xray-core v26.10.31 encodes them: every field
// big-endian after a conversation, a command and an option byte.

const CMD_ACK: u8 = 0;
const CMD_DATA: u8 = 1;
const CMD_TERMINATE: u8 = 2;
const CMD_PING: u8 = 3;

/// The option bit a side sets while it closes.
const OPTION_CLOSE: u8 = 1;

/// Bytes a data segment adds to its payload.
const DATA_OVERHEAD: u32 = 18;

/// The most numbers an ack segment carries.
const ACK_NUMBER_LIMIT: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
struct DataSegment {
    conv: u16,
    option: u8,
    timestamp: u32,
    number: u32,
    sending_next: u32,
    payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AckSegment {
    conv: u16,
    option: u8,
    receiving_window: u32,
    receiving_next: u32,
    timestamp: u32,
    numbers: Vec<u32>,
    /// How many numbers fit, as `NewAckSegment` bounds it.
    limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CmdSegment {
    conv: u16,
    cmd: u8,
    option: u8,
    sending_next: u32,
    receiving_next: u32,
    peer_rto: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Data(DataSegment),
    Ack(AckSegment),
    Cmd(CmdSegment),
}

impl Segment {
    fn conv(&self) -> u16 {
        match self {
            Self::Data(segment) => segment.conv,
            Self::Ack(segment) => segment.conv,
            Self::Cmd(segment) => segment.conv,
        }
    }
}

struct DataHeader {
    conv: u16,
    option: u8,
    timestamp: u32,
    number: u32,
    sending_next: u32,
}

/// Appends a data segment carrying `payload`, at most 8192 bytes.
fn encode_data(out: &mut Vec<u8>, header: DataHeader, payload: &[u8]) {
    out.extend_from_slice(&header.conv.to_be_bytes());
    out.push(CMD_DATA);
    out.push(header.option);
    out.extend_from_slice(&header.timestamp.to_be_bytes());
    out.extend_from_slice(&header.number.to_be_bytes());
    out.extend_from_slice(&header.sending_next.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

impl AckSegment {
    /// An empty ack holding up to `limit` numbers, bounded to 1..=128.
    fn new(limit: i64) -> Self {
        Self {
            conv: 0,
            option: 0,
            receiving_window: 0,
            receiving_next: 0,
            timestamp: 0,
            numbers: Vec::new(),
            limit: limit.clamp(1, ACK_NUMBER_LIMIT as i64) as usize,
        }
    }

    /// Keeps the later of the two timestamps.
    fn put_timestamp(&mut self, timestamp: u32) {
        if timestamp.wrapping_sub(self.timestamp) < 0x7FFF_FFFF {
            self.timestamp = timestamp;
        }
    }

    fn is_full(&self) -> bool {
        self.numbers.len() == self.limit
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.conv.to_be_bytes());
        out.push(CMD_ACK);
        out.push(self.option);
        out.extend_from_slice(&self.receiving_window.to_be_bytes());
        out.extend_from_slice(&self.receiving_next.to_be_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.push(self.numbers.len() as u8);
        for number in &self.numbers {
            out.extend_from_slice(&number.to_be_bytes());
        }
    }
}

impl CmdSegment {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.conv.to_be_bytes());
        out.push(self.cmd);
        out.push(self.option);
        out.extend_from_slice(&self.sending_next.to_be_bytes());
        out.extend_from_slice(&self.receiving_next.to_be_bytes());
        out.extend_from_slice(&self.peer_rto.to_be_bytes());
    }
}

fn u32_at(buf: &[u8]) -> u32 {
    u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]])
}

/// Every segment in a datagram, up to the first that does not parse, as
/// `KCPPacketReader` reads them.
fn read_segments(mut buf: &[u8]) -> Vec<Segment> {
    let mut segments = Vec::new();
    while !buf.is_empty() {
        let Some((segment, rest)) = read_segment(buf) else {
            break;
        };
        segments.push(segment);
        buf = rest;
    }
    segments
}

fn read_segment(buf: &[u8]) -> Option<(Segment, &[u8])> {
    if buf.len() < 4 {
        return None;
    }
    let conv = u16::from_be_bytes([buf[0], buf[1]]);
    let cmd = buf[2];
    let option = buf[3];
    let buf = &buf[4..];
    match cmd {
        CMD_DATA => {
            // Xray wants a byte past the 14-byte header, so an empty data
            // segment that ends the datagram does not parse.
            if buf.len() < 15 {
                return None;
            }
            let length = usize::from(u16::from_be_bytes([buf[12], buf[13]]));
            let rest = &buf[14..];
            if rest.len() < length {
                return None;
            }
            Some((
                Segment::Data(DataSegment {
                    conv,
                    option,
                    timestamp: u32_at(buf),
                    number: u32_at(&buf[4..]),
                    sending_next: u32_at(&buf[8..]),
                    payload: rest[..length].to_vec(),
                }),
                &rest[length..],
            ))
        }
        CMD_ACK => {
            if buf.len() < 13 {
                return None;
            }
            let count = usize::from(buf[12]);
            let rest = &buf[13..];
            if rest.len() < count * 4 {
                return None;
            }
            let mut segment = AckSegment::new(ACK_NUMBER_LIMIT as i64);
            segment.conv = conv;
            segment.option = option;
            segment.receiving_window = u32_at(buf);
            segment.receiving_next = u32_at(&buf[4..]);
            segment.timestamp = u32_at(&buf[8..]);
            segment.numbers = rest[..count * 4].chunks_exact(4).map(u32_at).collect();
            Some((Segment::Ack(segment), &rest[count * 4..]))
        }
        _ => {
            if buf.len() < 12 {
                return None;
            }
            Some((
                Segment::Cmd(CmdSegment {
                    conv,
                    cmd,
                    option,
                    sending_next: u32_at(buf),
                    receiving_next: u32_at(&buf[4..]),
                    peer_rto: u32_at(&buf[8..]),
                }),
                &buf[12..],
            ))
        }
    }
}

// ---- Engine ---------------------------------------------------------------
//
// The mKCP connection, Xray-core v26.10.31's `Connection` with its sending
// and receiving workers, without I/O or clocks: the driver hands it the
// segments it receives and the milliseconds since the connection opened,
// and sends the datagrams it leaves in `out`.
//
// Time and sequence numbers are `u32` and compared as Xray compares them,
// wrapping where Xray wraps and not where it does not.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Active,
    /// Closed here; draining what is left to send.
    ReadyToClose,
    /// Closed by the peer.
    PeerClosed,
    /// Sending terminate commands before going away.
    Terminating,
    /// The peer is terminating.
    PeerTerminating,
    Terminated,
}

impl State {
    fn terminating(self) -> bool {
        matches!(self, Self::Terminating | Self::Terminated)
    }
}

/// `kcpSettings`, already checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EngineConfig {
    mtu: u32,
    tti: u32,
    uplink_capacity: u32,
    downlink_capacity: u32,
    cwnd_multiplier: u32,
    max_sending_window: u32,
}

impl EngineConfig {
    /// Segments per flush that `capacity` megabytes a second allow, at least 8.
    fn in_flight_size(&self, capacity: u32) -> u32 {
        (capacity.wrapping_mul(1024 * 1024) / self.mtu / (1000 / self.tti)).max(8)
    }

    fn sending_in_flight_size(&self) -> u32 {
        self.in_flight_size(self.uplink_capacity)
    }

    fn receiving_in_flight_size(&self) -> u32 {
        self.in_flight_size(self.downlink_capacity)
    }

    fn sending_buffer_size(&self) -> u32 {
        self.max_sending_window / self.mtu
    }
}

/// RFC 6298 round-trip estimation as `RoundTripInfo` does it.
#[derive(Debug)]
struct RoundTrip {
    variation: u32,
    srtt: u32,
    rto: u32,
    min_rtt: u32,
    updated_timestamp: u32,
}

impl RoundTrip {
    fn update_peer_rto(&mut self, rto: u32, current: u32) {
        if current.wrapping_sub(self.updated_timestamp) < 3000 {
            return;
        }
        self.updated_timestamp = current;
        self.rto = rto;
    }

    fn update(&mut self, rtt: u32, current: u32) {
        if rtt > 0x7FFF_FFFF {
            return;
        }
        if self.srtt == 0 {
            self.srtt = rtt;
            self.variation = rtt / 2;
        } else {
            let delta = self.srtt.abs_diff(rtt);
            self.variation = 3u32.wrapping_mul(self.variation).wrapping_add(delta) / 4;
            self.srtt = 7u32.wrapping_mul(self.srtt).wrapping_add(rtt) / 8;
            if self.srtt < self.min_rtt {
                self.srtt = self.min_rtt;
            }
        }
        let four = 4u32.wrapping_mul(self.variation);
        let rto = if self.min_rtt < four {
            self.srtt.wrapping_add(four)
        } else {
            self.srtt.wrapping_add(self.variation)
        };
        self.rto = rto.min(10_000) * 5 / 4;
        self.updated_timestamp = current;
    }
}

/// A data segment waiting for its ack.
#[derive(Debug)]
struct Unacked {
    number: u32,
    timestamp: u32,
    payload: Vec<u8>,
    timeout: u32,
    transmit: u32,
}

#[derive(Debug)]
struct SendingWorker {
    window: VecDeque<Unacked>,
    total_in_flight_size: u32,
    first_unacknowledged: u32,
    next_number: u32,
    remote_next_number: u32,
    control_window: u32,
    window_size: u32,
    first_unacknowledged_updated: bool,
    closed: bool,
}

impl SendingWorker {
    fn new(config: &EngineConfig) -> Self {
        Self {
            window: VecDeque::new(),
            total_in_flight_size: 0,
            first_unacknowledged: 0,
            next_number: 0,
            remote_next_number: 32,
            control_window: config.sending_in_flight_size(),
            window_size: config.sending_buffer_size(),
            first_unacknowledged_updated: false,
            closed: false,
        }
    }

    fn release(&mut self) {
        self.window.clear();
        self.closed = true;
    }

    /// Drops every segment numbered below `una`.
    fn clear(&mut self, una: u32) {
        while self
            .window
            .front()
            .is_some_and(|segment| segment.number < una)
        {
            self.window.pop_front();
        }
    }

    fn find_first_unacknowledged(&mut self) {
        let first = self.first_unacknowledged;
        self.first_unacknowledged = match self.window.front() {
            Some(segment) => segment.number,
            None => self.next_number,
        };
        if first != self.first_unacknowledged {
            self.first_unacknowledged_updated = true;
        }
    }

    fn process_receiving_next(&mut self, next_number: u32) {
        self.clear(next_number);
        self.find_first_unacknowledged();
    }

    fn remove(&mut self, number: u32) -> bool {
        for (index, segment) in self.window.iter().enumerate() {
            if segment.number > number {
                return false;
            }
            if segment.number == number {
                if self.total_in_flight_size > 0 {
                    self.total_in_flight_size -= 1;
                }
                self.window.remove(index);
                return true;
            }
        }
        false
    }

    fn process_ack(&mut self, number: u32) -> bool {
        // number < first_unacknowledged || number >= next_number
        if number.wrapping_sub(self.first_unacknowledged) > 0x7FFF_FFFF
            || number.wrapping_sub(self.next_number) < 0x7FFF_FFFF
        {
            return false;
        }
        let removed = self.remove(number);
        if removed {
            self.find_first_unacknowledged();
        }
        removed
    }

    fn handle_fast_ack(&mut self, number: u32, rto: u32) {
        for segment in &mut self.window {
            if number == segment.number || number.wrapping_sub(segment.number) > 0x7FFF_FFFF {
                break;
            }
            if segment.transmit > 0 && segment.timeout > rto / 3 {
                segment.timeout -= rto / 3;
            }
        }
    }

    fn process_segment(
        &mut self,
        current: u32,
        segment: &AckSegment,
        rto: u32,
        round_trip: &mut RoundTrip,
    ) {
        if self.closed {
            return;
        }
        if self.remote_next_number < segment.receiving_window {
            self.remote_next_number = segment.receiving_window;
        }
        self.process_receiving_next(segment.receiving_next);
        if segment.numbers.is_empty() {
            return;
        }
        let mut max_ack = 0;
        let mut max_ack_removed = false;
        for &number in &segment.numbers {
            let removed = self.process_ack(number);
            if max_ack < number {
                max_ack = number;
                max_ack_removed = removed;
            }
        }
        if max_ack_removed {
            self.handle_fast_ack(max_ack, rto);
            let rtt = current.wrapping_sub(segment.timestamp);
            if rtt < 10_000 {
                round_trip.update(rtt, current);
            }
        }
    }

    fn push(&mut self, payload: Vec<u8>) -> bool {
        if self.closed || self.window.len() as u32 > self.window_size {
            return false;
        }
        self.window.push_back(Unacked {
            number: self.next_number,
            timestamp: 0,
            payload,
            timeout: 0,
            transmit: 0,
        });
        self.next_number = self.next_number.wrapping_add(1);
        true
    }

    fn on_packet_loss(&mut self, loss_rate: u32, rto: u32, config: &EngineConfig) {
        if rto == 0 {
            return;
        }
        if loss_rate >= 15 {
            self.control_window = 3u32.wrapping_mul(self.control_window) / 4;
        }
        if loss_rate <= 5 {
            self.control_window = self.control_window.wrapping_add(self.control_window / 4);
        }
        if self.control_window < 16 {
            self.control_window = 16;
        }
        self.control_window = self.control_window.min(config.sending_in_flight_size());
    }

    fn close_write(&mut self) {
        self.clear(0xFFFF_FFFF);
    }
}

#[derive(Debug)]
struct AckList {
    timestamps: Vec<u32>,
    numbers: Vec<u32>,
    next_flush: Vec<u32>,
    flush_candidates: Vec<u32>,
    dirty: bool,
    /// Xray names it mss; it is the segment size, header included.
    mtu: u32,
}

/// The most not-yet-due numbers an ack repeats.
const FLUSH_CANDIDATES: usize = 128;

impl AckList {
    /// A number already listed is acknowledged again at once, in its place:
    /// Xray lists it a second time, so a peer that repeats one segment grows
    /// the list, and every flush, without bound.
    fn add(&mut self, number: u32, timestamp: u32) {
        if let Some(listed) = self.numbers.iter().position(|&n| n == number) {
            self.timestamps[listed] = timestamp;
            self.next_flush[listed] = 0;
        } else {
            self.timestamps.push(timestamp);
            self.numbers.push(number);
            self.next_flush.push(0);
        }
        self.dirty = true;
    }

    fn clear(&mut self, una: u32) {
        let mut count = 0;
        for i in 0..self.numbers.len() {
            if self.numbers[i] < una {
                continue;
            }
            self.numbers[count] = self.numbers[i];
            self.timestamps[count] = self.timestamps[i];
            self.next_flush[count] = self.next_flush[i];
            count += 1;
        }
        if count < self.numbers.len() {
            self.numbers.truncate(count);
            self.timestamps.truncate(count);
            self.next_flush.truncate(count);
            self.dirty = true;
        }
    }

    fn new_segment(&self) -> AckSegment {
        AckSegment::new((i64::from(self.mtu) - 17) / 4)
    }

    /// The ack segments due at `current`, each as `write` sends it.
    fn flush(&mut self, current: u32, rto: u32, mut write: impl FnMut(AckSegment)) {
        self.flush_candidates.clear();
        let mut segment = self.new_segment();
        for i in 0..self.numbers.len() {
            if self.next_flush[i] > current {
                if self.flush_candidates.len() < FLUSH_CANDIDATES {
                    self.flush_candidates.push(self.numbers[i]);
                }
                continue;
            }
            segment.numbers.push(self.numbers[i]);
            segment.put_timestamp(self.timestamps[i]);
            self.next_flush[i] = current.wrapping_add((rto / 2).max(20));
            if segment.is_full() {
                write(std::mem::replace(&mut segment, self.new_segment()));
                self.dirty = false;
            }
        }
        if self.dirty || !segment.numbers.is_empty() {
            for &number in &self.flush_candidates {
                if segment.is_full() {
                    break;
                }
                segment.numbers.push(number);
            }
            write(segment);
            self.dirty = false;
        }
    }
}

#[derive(Debug)]
struct ReceivingWorker {
    /// Bytes handed over from the window and not read yet.
    left_over: VecDeque<u8>,
    window: HashMap<u32, Vec<u8>>,
    acks: AckList,
    next_number: u32,
    window_size: u32,
}

impl ReceivingWorker {
    fn new(config: &EngineConfig) -> Self {
        Self {
            left_over: VecDeque::new(),
            window: HashMap::new(),
            acks: AckList {
                timestamps: Vec::new(),
                numbers: Vec::new(),
                next_flush: Vec::new(),
                flush_candidates: Vec::with_capacity(FLUSH_CANDIDATES),
                dirty: false,
                mtu: config.mtu,
            },
            next_number: 0,
            window_size: config.receiving_in_flight_size(),
        }
    }

    fn release(&mut self) {
        self.left_over = VecDeque::new();
    }

    fn process_segment(&mut self, segment: DataSegment) {
        if segment.number.wrapping_sub(self.next_number) >= self.window_size {
            return;
        }
        self.acks.clear(segment.sending_next);
        self.acks.add(segment.number, segment.timestamp);
        self.window.entry(segment.number).or_insert(segment.payload);
    }

    fn is_data_available(&self) -> bool {
        self.window.contains_key(&self.next_number)
    }

    /// Copies what is in order into `out`; zero when nothing is.
    fn read(&mut self, out: &mut [u8]) -> usize {
        if self.left_over.is_empty() {
            while let Some(payload) = self.window.remove(&self.next_number) {
                self.next_number = self.next_number.wrapping_add(1);
                self.left_over.extend(payload);
            }
        }
        let count = out.len().min(self.left_over.len());
        for (slot, byte) in out.iter_mut().zip(self.left_over.drain(..count)) {
            *slot = byte;
        }
        count
    }

    fn update_necessary(&self) -> bool {
        !self.acks.numbers.is_empty()
    }
}

/// The largest payload a data segment carries: Xray reads one into an
/// 8192-byte buffer.
const MAX_SEGMENT_PAYLOAD: usize = 8192;

#[derive(Debug)]
struct Engine {
    conv: u16,
    config: EngineConfig,
    state: State,
    state_begin_time: u32,
    last_incoming_time: u32,
    last_ping_time: u32,
    mss: u32,
    round_trip: RoundTrip,
    receiving: ReceivingWorker,
    sending: SendingWorker,
    /// Encoded segments to send, one datagram each.
    out: Vec<Vec<u8>>,
    /// Xray's `dataInput` signal: a reader should look again.
    input_ready: bool,
    /// Xray's `dataOutput` signal: a writer should look again.
    output_ready: bool,
    /// Xray's `dataUpdater.WakeUp()`.
    wake_data: bool,
    /// The peer that holds this session was heard: see
    /// [`Engine::holds_the_session`]. The driver clears it to ask anew.
    peer_heard: bool,
}

/// Why a write took nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteBlocked {
    /// Not active: closed on either side.
    Closed,
    /// The sending window is full.
    Full,
}

impl Engine {
    fn new(conv: u16, config: EngineConfig) -> Self {
        Self {
            conv,
            config,
            state: State::Active,
            state_begin_time: 0,
            last_incoming_time: 0,
            last_ping_time: 0,
            mss: config.mtu - DATA_OVERHEAD,
            round_trip: RoundTrip {
                variation: 0,
                srtt: 0,
                rto: 100,
                min_rtt: config.tti,
                updated_timestamp: 0,
            },
            receiving: ReceivingWorker::new(&config),
            sending: SendingWorker::new(&config),
            out: Vec::new(),
            input_ready: false,
            output_ready: false,
            wake_data: false,
            peer_heard: false,
        }
    }

    /// Whether segments are out that the peer has yet to acknowledge, so an
    /// acknowledgement is due within a round trip.
    fn awaits_acknowledgement(&self) -> bool {
        !self.sending.window.is_empty()
    }

    /// Whether a segment naming `receiving_next` as the next number its
    /// sender reads comes from the peer that holds this session. Xray-core's
    /// listener opens a session of its own, numbered from zero, for a
    /// conversation it meets from a new address, and such a stranger reads
    /// nothing while segment zero does not reach it again. Until the peer
    /// has acknowledged anything, a stranger is as good as the peer.
    fn holds_the_session(&self, receiving_next: u32) -> bool {
        receiving_next != 0 || self.sending.first_unacknowledged == 0
    }

    fn state(&self) -> State {
        self.state
    }

    fn tti(&self) -> u32 {
        self.config.tti
    }

    /// Whether Xray's data updater keeps running.
    fn data_update_necessary(&self) -> bool {
        !self.state.terminating()
            && (!self.sending.window.is_empty() || self.receiving.update_necessary())
    }

    /// Whether Xray's data updater stays stopped on a wake-up.
    fn data_update_terminated(&self) -> bool {
        self.state.terminating()
    }

    fn set_state(&mut self, state: State, current: u32) {
        self.state = state;
        self.state_begin_time = current;
        match state {
            State::Active | State::ReadyToClose => {}
            State::PeerClosed | State::Terminating | State::PeerTerminating => {
                self.sending.close_write();
            }
            State::Terminated => {
                self.sending.close_write();
                self.wake_data = true;
                // `Terminate`: the driver closes the socket once it has sent
                // what is queued.
                self.input_ready = true;
                self.output_ready = true;
                self.sending.release();
                self.receiving.release();
            }
        }
    }

    /// Stops a carrier that can no longer finish its pending write.
    fn abort(&mut self, current: u32) {
        self.out.clear();
        self.set_state(State::Terminated, current);
    }

    /// `Close`: false when the connection was closed already.
    fn close(&mut self, current: u32) -> bool {
        self.input_ready = true;
        self.output_ready = true;
        match self.state {
            State::ReadyToClose | State::Terminating | State::Terminated => return false,
            State::Active => self.set_state(State::ReadyToClose, current),
            State::PeerClosed => self.set_state(State::Terminating, current),
            State::PeerTerminating => self.set_state(State::Terminated, current),
        }
        true
    }

    /// Reads what has arrived in order. `None` at the end of the stream,
    /// zero when nothing is there yet.
    fn read(&mut self, out: &mut [u8]) -> Option<usize> {
        if matches!(
            self.state,
            State::ReadyToClose | State::Terminating | State::Terminated
        ) {
            return None;
        }
        let count = self.receiving.read(out);
        if count > 0 {
            self.wake_data = true;
            return Some(count);
        }
        // Xray's `ReadMultiBuffer` ends the stream here once it is drained.
        if self.state == State::PeerTerminating {
            return None;
        }
        Some(0)
    }

    /// Queues as much of `data` as the sending window takes, in segments of
    /// at most the MSS.
    fn write(&mut self, data: &[u8]) -> Result<usize, WriteBlocked> {
        let chunk = (self.mss as usize).min(MAX_SEGMENT_PAYLOAD);
        let mut written = 0;
        for piece in data.chunks(chunk) {
            if self.state != State::Active {
                break;
            }
            if !self.sending.push(piece.to_vec()) {
                break;
            }
            written += piece.len();
        }
        if written > 0 {
            self.wake_data = true;
            return Ok(written);
        }
        Err(if self.state == State::Active {
            WriteBlocked::Full
        } else {
            WriteBlocked::Closed
        })
    }

    fn on_peer_closed(&mut self, current: u32) {
        match self.state {
            State::ReadyToClose => self.set_state(State::Terminating, current),
            State::Active => self.set_state(State::PeerClosed, current),
            _ => {}
        }
    }

    fn handle_option(&mut self, option: u8, current: u32) {
        if option & OPTION_CLOSE == OPTION_CLOSE {
            self.on_peer_closed(current);
        }
    }

    /// `Input`: the segments of one datagram.
    fn input(&mut self, segments: Vec<Segment>, current: u32) {
        self.last_incoming_time = current;
        for segment in segments {
            if segment.conv() != self.conv {
                break;
            }
            match segment {
                Segment::Data(segment) => {
                    self.handle_option(segment.option, current);
                    self.receiving.process_segment(segment);
                    if self.receiving.is_data_available() {
                        self.input_ready = true;
                    }
                    self.wake_data = true;
                }
                Segment::Ack(segment) => {
                    self.peer_heard |= self.holds_the_session(segment.receiving_next);
                    self.handle_option(segment.option, current);
                    let rto = self.round_trip.rto;
                    self.sending
                        .process_segment(current, &segment, rto, &mut self.round_trip);
                    self.output_ready = true;
                    self.wake_data = true;
                }
                Segment::Cmd(segment) => {
                    self.peer_heard |= self.holds_the_session(segment.receiving_next);
                    self.handle_option(segment.option, current);
                    if segment.cmd == CMD_TERMINATE {
                        match self.state {
                            State::Active | State::PeerClosed => {
                                self.set_state(State::PeerTerminating, current)
                            }
                            State::ReadyToClose => self.set_state(State::Terminating, current),
                            State::Terminating => self.set_state(State::Terminated, current),
                            State::PeerTerminating | State::Terminated => {}
                        }
                    }
                    if segment.option == OPTION_CLOSE || segment.cmd == CMD_TERMINATE {
                        self.input_ready = true;
                        self.output_ready = true;
                    }
                    self.sending.process_receiving_next(segment.receiving_next);
                    self.receiving.acks.clear(segment.sending_next);
                    self.round_trip.update_peer_rto(segment.peer_rto, current);
                }
            }
        }
    }

    fn close_option(&self) -> u8 {
        if self.state == State::ReadyToClose {
            OPTION_CLOSE
        } else {
            0
        }
    }

    fn ping(&mut self, current: u32, cmd: u8) {
        let segment = CmdSegment {
            conv: self.conv,
            cmd,
            option: self.close_option(),
            sending_next: self.sending.first_unacknowledged,
            receiving_next: self.receiving.next_number,
            peer_rto: self.round_trip.rto,
        };
        let mut datagram = Vec::with_capacity(16);
        segment.encode(&mut datagram);
        self.out.push(datagram);
        self.last_ping_time = current;
    }

    fn flush_acks(&mut self, current: u32) {
        let option = self.close_option();
        let Self {
            conv,
            receiving,
            out,
            round_trip,
            ..
        } = self;
        let receiving_next = receiving.next_number;
        let receiving_window = receiving.next_number.wrapping_add(receiving.window_size);
        receiving
            .acks
            .flush(current, round_trip.rto, |mut segment| {
                segment.conv = *conv;
                segment.receiving_next = receiving_next;
                segment.receiving_window = receiving_window;
                segment.option = option;
                let mut datagram = Vec::with_capacity(17 + 4 * segment.numbers.len());
                segment.encode(&mut datagram);
                out.push(datagram);
            });
    }

    fn flush_data(&mut self, current: u32) {
        if self.sending.closed {
            return;
        }
        let option = self.close_option();
        let config = self.config;
        let sending = &mut self.sending;
        let mut cwnd = config.sending_in_flight_size();
        let remote = sending
            .remote_next_number
            .wrapping_sub(sending.first_unacknowledged);
        if cwnd > remote {
            cwnd = remote;
        }
        if cwnd > sending.control_window {
            cwnd = sending.control_window;
        }
        let cwnd = cwnd.wrapping_mul(config.cwnd_multiplier);
        if !sending.window.is_empty() {
            let rto = self.round_trip.rto;
            let mut lost = 0u32;
            let mut in_flight = 0u32;
            for segment in &mut sending.window {
                if current.wrapping_sub(segment.timeout) >= 0x7FFF_FFFF {
                    continue;
                }
                if segment.transmit == 0 {
                    sending.total_in_flight_size = sending.total_in_flight_size.wrapping_add(1);
                } else {
                    lost = lost.wrapping_add(1);
                }
                segment.timeout = current.wrapping_add(rto);
                segment.timestamp = current;
                segment.transmit = segment.transmit.wrapping_add(1);
                let mut datagram =
                    Vec::with_capacity(DATA_OVERHEAD as usize + segment.payload.len());
                encode_data(
                    &mut datagram,
                    DataHeader {
                        conv: self.conv,
                        option,
                        timestamp: segment.timestamp,
                        number: segment.number,
                        sending_next: sending.first_unacknowledged,
                    },
                    &segment.payload,
                );
                self.out.push(datagram);
                in_flight += 1;
                if in_flight >= cwnd {
                    break;
                }
            }
            if in_flight > 0 && sending.total_in_flight_size != 0 {
                let rate = lost.wrapping_mul(100) / sending.total_in_flight_size;
                sending.on_packet_loss(rate, rto, &config);
            }
            sending.first_unacknowledged_updated = false;
        }
        let updated = sending.first_unacknowledged_updated;
        sending.first_unacknowledged_updated = false;
        if updated {
            self.ping(current, CMD_PING);
        }
    }

    /// `flush`, the work of both of Xray's updaters.
    fn flush(&mut self, current: u32) {
        if self.state == State::Terminated {
            return;
        }
        if self.state == State::Active && current.wrapping_sub(self.last_incoming_time) >= 30_000 {
            self.close(current);
        }
        if self.state == State::ReadyToClose && self.sending.window.is_empty() {
            self.set_state(State::Terminating, current);
        }
        if self.state == State::Terminating {
            self.ping(current, CMD_TERMINATE);
            if current.wrapping_sub(self.state_begin_time) > 8000 {
                self.set_state(State::Terminated, current);
            }
            return;
        }
        if self.state == State::PeerTerminating
            && current.wrapping_sub(self.state_begin_time) > 4000
        {
            self.set_state(State::Terminating, current);
        }
        if self.state == State::ReadyToClose && current.wrapping_sub(self.state_begin_time) > 15_000
        {
            self.set_state(State::Terminating, current);
        }
        self.flush_acks(current);
        self.flush_data(current);
        if current.wrapping_sub(self.last_ping_time) >= 3000 {
            self.ping(current, CMD_PING);
        }
    }
}

// ---- Masks ----------------------------------------------------------------
//
// mKCP's `finalmask.udp` masks as Xray-core v26.10.31 applies them: the
// `mkcp-legacy`, Salamander, noise and `header-custom` masks.
//
// Xray applies masks in array order on the way out, so the last one is
// outermost on the wire. Consecutive header masks, `mkcp-legacy`'s and
// Salamander, share one `headerManagerConn`, which drops a datagram over
// 4096 bytes. Noise sends its packets through the masks after it. Noise
// and custom headers split the header masks into separate groups.

/// Xray's `finalmask.UDPSize`.
const UDP_SIZE: usize = 4096;
const NONCE: usize = 12;
const TAG: usize = 16;
/// The checksum and length the original mask puts first.
const ORIGINAL: usize = 6;
/// Salamander's salt.
const SALT: usize = crate::hysteria::carrier::SALT_LEN;

/// One header mask: an `mkcp-legacy` mask or Salamander.
enum Legacy {
    Original,
    Aes(Box<Aes128Gcm>),
    /// The DNS query; its transaction ID is redrawn for every datagram.
    Dns(Vec<u8>),
    Dtls {
        epoch: u16,
        length: u16,
        sequence: u32,
    },
    Srtp {
        number: u16,
    },
    Utp,
    Wechat {
        sn: u32,
    },
    Wireguard,
    Salamander(zeroize::Zeroizing<String>),
}

impl Legacy {
    fn new(mask: &KcpMask) -> io::Result<Option<Self>> {
        Ok(Some(match mask {
            KcpMask::Noise | KcpMask::HeaderCustom(_) | KcpMask::Sudoku(_) => return Ok(None),
            KcpMask::Salamander(password) => {
                if !(4..=4096).contains(&password.len()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Salamander password must contain 4..=4096 bytes",
                    ));
                }
                Self::Salamander(password.clone())
            }
            KcpMask::Original => Self::Original,
            KcpMask::Aes128Gcm(password) => {
                let key = Sha256::digest(password.as_bytes());
                Self::Aes(Box::new(Aes128Gcm::new_from_slice(&key[..16]).map_err(
                    |_| io::Error::new(io::ErrorKind::InvalidInput, "AES-128 key length"),
                )?))
            }
            KcpMask::Header(KcpHeader::Dns(domain)) => Self::Dns(dns_header(domain)?),
            KcpMask::Header(KcpHeader::Dtls) => Self::Dtls {
                epoch: 0,
                length: 0,
                sequence: 0,
            },
            KcpMask::Header(KcpHeader::Srtp) => Self::Srtp { number: 0 },
            KcpMask::Header(KcpHeader::Utp) => Self::Utp,
            KcpMask::Header(KcpHeader::Wechat) => Self::Wechat { sn: 0 },
            KcpMask::Header(KcpHeader::Wireguard) => Self::Wireguard,
        }))
    }

    /// Bytes reserved ahead of what this mask wraps.
    fn size(&self) -> usize {
        match self {
            Self::Original => ORIGINAL,
            Self::Aes(_) => NONCE,
            Self::Dns(header) => header.len(),
            Self::Dtls { .. } | Self::Wechat { .. } => 13,
            Self::Srtp { .. } | Self::Utp | Self::Wireguard => 4,
            Self::Salamander(_) => SALT,
        }
    }

    /// Wraps `buf[start..]`, whose first `size()` bytes are this mask's.
    fn seal(&mut self, buf: &mut Vec<u8>, start: usize) {
        let size = self.size();
        match self {
            Self::Original => {
                let region = &mut buf[start..];
                let length = (region.len() - ORIGINAL) as u16;
                region[4..6].copy_from_slice(&length.to_be_bytes());
                let hash = fnv1a(&region[4..]);
                region[..4].copy_from_slice(&hash.to_be_bytes());
                for i in 4..region.len() {
                    region[i] ^= region[i - 4];
                }
            }
            Self::Aes(cipher) => {
                let mut nonce = [0; NONCE];
                rand::thread_rng().fill_bytes(&mut nonce);
                buf[start..start + NONCE].copy_from_slice(&nonce);
                // Encrypting a datagram-sized buffer cannot fail.
                if let Ok(tag) = cipher.encrypt_inout_detached(
                    (&nonce).into(),
                    b"",
                    (&mut buf[start + NONCE..]).into(),
                ) {
                    buf.extend_from_slice(&tag);
                }
            }
            Self::Dns(header) => {
                buf[start..start + size].copy_from_slice(header);
                let id: u16 = rand::thread_rng().gen();
                buf[start..start + 2].copy_from_slice(&id.to_be_bytes());
            }
            Self::Dtls {
                epoch,
                length,
                sequence,
            } => {
                let b = &mut buf[start..start + size];
                b[..3].copy_from_slice(&[23, 254, 253]);
                b[3..5].copy_from_slice(&epoch.to_be_bytes());
                b[5..7].copy_from_slice(&[0, 0]);
                b[7..11].copy_from_slice(&sequence.to_be_bytes());
                *sequence = sequence.wrapping_add(1);
                b[11..13].copy_from_slice(&length.to_be_bytes());
                *length = length.wrapping_add(17);
                if *length > 100 {
                    *length -= 50;
                }
            }
            Self::Srtp { number } => {
                *number = number.wrapping_add(1);
                let b = &mut buf[start..start + size];
                b[..2].copy_from_slice(&[0, 0]);
                b[2..4].copy_from_slice(&number.to_be_bytes());
            }
            Self::Utp => buf[start..start + size].copy_from_slice(&[0, 0, 0, 0]),
            Self::Wechat { sn } => {
                *sn = sn.wrapping_add(1);
                let b = &mut buf[start..start + size];
                b[..2].copy_from_slice(&[0xa1, 0x08]);
                b[2..6].copy_from_slice(&sn.to_be_bytes());
                b[6..].copy_from_slice(&[0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
            }
            Self::Wireguard => buf[start..start + size].copy_from_slice(&[4, 0, 0, 0]),
            Self::Salamander(password) => {
                let mut salt = [0; SALT];
                rand::thread_rng().fill_bytes(&mut salt);
                buf[start..start + SALT].copy_from_slice(&salt);
                salamander_xor(password, &mut buf[start..]);
            }
        }
    }

    /// Unwraps `region` in place: what this mask wrapped, relative to it, or
    /// `None` to drop the datagram. Only the original and AES masks check.
    fn open(&self, region: &mut [u8]) -> Option<Range<usize>> {
        match self {
            Self::Original => {
                for i in (4..region.len()).rev() {
                    region[i] ^= region[i - 4];
                }
                let hash = u32::from_be_bytes([region[0], region[1], region[2], region[3]]);
                if hash != fnv1a(&region[4..]) {
                    return None;
                }
                let length = usize::from(u16::from_be_bytes([region[4], region[5]]));
                (region.len() - ORIGINAL == length).then_some(ORIGINAL..region.len())
            }
            Self::Aes(cipher) => {
                if region.len() < NONCE + TAG {
                    return None;
                }
                let (nonce, rest) = region.split_at_mut(NONCE);
                let (text, tag) = rest.split_at_mut(rest.len() - TAG);
                let nonce = <&Nonce<_>>::try_from(&*nonce).ok()?;
                let tag = <&Tag>::try_from(&*tag).ok()?;
                cipher
                    .decrypt_inout_detached(nonce, b"", text.into(), tag)
                    .ok()?;
                Some(NONCE..region.len() - TAG)
            }
            // Xray's Deobfuscate leaves a bare salt alone; the group has
            // already dropped anything shorter.
            Self::Salamander(password) => {
                if region.len() > SALT {
                    salamander_xor(password, region);
                }
                Some(SALT..region.len())
            }
            _ => Some(self.size()..region.len()),
        }
    }
}

/// XORs what follows `region`'s salt with the key the password and salt
/// derive, both ways.
fn salamander_xor(password: &str, region: &mut [u8]) {
    let (salt, data) = region.split_at_mut(SALT);
    let mut key = crate::hysteria::carrier::key(password, salt);
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= key[i % key.len()];
    }
    zeroize::Zeroize::zeroize(&mut key);
}

/// Consecutive legacy masks in array order, as one `headerManagerConn`.
#[derive(Default)]
struct Group(Vec<Legacy>);

impl Group {
    fn size(&self) -> usize {
        self.0.iter().map(Legacy::size).sum()
    }

    /// `payload` wrapped by every mask, the first innermost; `None` when it
    /// is too large, which Xray drops.
    fn seal(&mut self, payload: Vec<u8>) -> Option<Vec<u8>> {
        if self.0.is_empty() {
            return Some(payload);
        }
        let size = self.size();
        if size + payload.len() > UDP_SIZE {
            return None;
        }
        let mut buf = Vec::with_capacity(size + payload.len() + TAG * self.0.len());
        buf.resize(size, 0);
        buf.extend_from_slice(&payload);
        let mut start = size;
        for mask in &mut self.0 {
            start -= mask.size();
            mask.seal(&mut buf, start);
        }
        (buf.len() <= UDP_SIZE).then_some(buf)
    }

    /// Unwraps `range` of `buf`, the outermost mask first.
    fn open(&self, buf: &mut [u8], mut range: Range<usize>) -> Option<Range<usize>> {
        if self.0.is_empty() {
            return Some(range);
        }
        // What the masks still to open reserve, checked before each of them:
        // an AES mask takes its tag as well, so the length of the whole says
        // nothing about what it leaves for the masks inside it.
        let mut reserved = self.size();
        for mask in self.0.iter().rev() {
            if range.len() < reserved {
                return None;
            }
            reserved -= mask.size();
            let inner = mask.open(&mut buf[range.clone()])?;
            range = range.start + inner.start..range.start + inner.end;
        }
        Some(range)
    }
}

/// The noise mask: its packets go out before the first datagram and again
/// after the connection idles past its reset interval.
struct Noise {
    config: UdpNoiseConfig,
    /// When the next datagram sends noise again; `None` before the first.
    reset_at: Option<Instant>,
    /// The `<c>` segments this connection has sent.
    counter: u32,
}

/// Consecutive legacy masks share a size limit; other masks split groups.
enum Layer {
    Legacy(Group),
    Noise(Noise),
    Header(Box<UdpHeader>),
    Sudoku(DatagramMask),
}

enum Pending {
    Packet(Vec<u8>, usize),
    Pause(Duration),
    /// A noise item of the layer, built only when its turn comes, as
    /// Xray-core builds each just before sending it.
    NoiseItem(usize, usize),
    NoiseSent(usize),
    Handshake(Vec<u8>, usize),
}

enum Action {
    Send(Vec<u8>),
    Pause(Duration),
    Wait,
}

/// Writes resume after each wire operation, so a standalone handshake can
/// receive its answer before the original packet advances to the next mask.
struct Masks {
    layers: Vec<Layer>,
    pending: VecDeque<Pending>,
}

impl Masks {
    fn new(masks: &[KcpMask], noise: Option<&UdpNoiseConfig>) -> io::Result<Self> {
        let mut layers = Vec::new();
        let mut seen_noise = false;
        let mut seen_header = false;
        for mask in masks {
            if let Some(legacy) = Legacy::new(mask)? {
                if let Some(Layer::Legacy(group)) = layers.last_mut() {
                    group.0.push(legacy);
                } else {
                    layers.push(Layer::Legacy(Group(vec![legacy])));
                }
                continue;
            }
            match mask {
                KcpMask::Noise => {
                    let Some(config) = noise else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "an mKCP noise mask without noise settings",
                        ));
                    };
                    if seen_noise {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "mKCP takes one noise mask",
                        ));
                    }
                    config.validate()?;
                    seen_noise = true;
                    layers.push(Layer::Noise(Noise {
                        config: config.clone(),
                        reset_at: None,
                        counter: 0,
                    }));
                }
                KcpMask::HeaderCustom(config) => {
                    if seen_header {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "mKCP takes one header-custom mask",
                        ));
                    }
                    seen_header = true;
                    layers.push(Layer::Header(Box::new(UdpHeader::new(config.clone())?)));
                }
                KcpMask::Sudoku(config) => layers.push(Layer::Sudoku(DatagramMask::new(config)?)),
                _ => unreachable!("legacy masks handled above"),
            }
        }
        Ok(Self {
            layers,
            pending: VecDeque::new(),
        })
    }

    fn start(&mut self, datagram: Vec<u8>) {
        self.pending.push_back(Pending::Packet(datagram, 0));
    }

    /// The awaited standalone reply has not come: the datagram goes back to
    /// the custom header, which sends its request again.
    fn resend(&mut self) {
        let index = match self.pending.pop_front() {
            Some(Pending::Handshake(data, index) | Pending::Packet(data, index)) => {
                self.pending.push_front(Pending::Packet(data, index));
                index
            }
            Some(other) => {
                self.pending.push_front(other);
                return;
            }
            None => return,
        };
        if let Some(Layer::Header(header)) = self.layers.get_mut(index) {
            header.abandon();
        }
    }

    fn next(
        &mut self,
        now: Instant,
        local: Option<SocketAddr>,
        peer: SocketAddr,
    ) -> Option<Action> {
        while let Some(pending) = self.pending.pop_front() {
            match pending {
                Pending::Pause(pause) => return Some(Action::Pause(pause)),
                Pending::NoiseItem(index, item) => {
                    if let Layer::Noise(noise) = &mut self.layers[index] {
                        let packet = noise.config.items[item].build(&mut noise.counter);
                        self.pending.push_front(Pending::Packet(packet, index + 1));
                    }
                }
                Pending::NoiseSent(index) => {
                    if let Layer::Noise(noise) = &mut self.layers[index] {
                        noise.reset_at = Some(
                            now + Duration::from_secs(noise.config.reset_secs.sample().into()),
                        );
                    }
                }
                Pending::Handshake(data, index) => {
                    if let Layer::Header(header) = &self.layers[index] {
                        if header.waiting() {
                            self.pending.push_front(Pending::Handshake(data, index));
                            return Some(Action::Wait);
                        }
                    }
                    self.pending.push_front(Pending::Packet(data, index + 1));
                }
                Pending::Packet(data, index) => {
                    let Some(layer) = self.layers.get_mut(index) else {
                        return Some(Action::Send(data));
                    };
                    match layer {
                        Layer::Legacy(group) => {
                            if let Some(data) = group.seal(data) {
                                self.pending.push_front(Pending::Packet(data, index + 1));
                            }
                        }
                        Layer::Noise(noise) => {
                            self.pending.push_front(Pending::Packet(data, index + 1));
                            self.pending.push_front(Pending::NoiseSent(index));
                            if noise
                                .reset_at
                                .is_none_or(|reset| noise.config.reset_secs.to > 0 && now > reset)
                            {
                                // Expand in reverse to send items in configuration order.
                                for (item, config) in noise.config.items.iter().enumerate().rev() {
                                    let pause =
                                        Duration::from_millis(config.delay_ms.sample().into());
                                    self.pending.push_front(Pending::Pause(pause));
                                    self.pending.push_front(Pending::NoiseItem(index, item));
                                }
                            }
                        }
                        Layer::Sudoku(sudoku) => {
                            let data = sudoku.encode(&data);
                            self.pending.push_front(Pending::Packet(data, index + 1));
                        }
                        Layer::Header(header) => match header.write(&data, local, peer, now) {
                            Write::Packet(data) => {
                                self.pending.push_front(Pending::Packet(data, index + 1))
                            }
                            Write::Handshake(request) => {
                                self.pending.push_front(Pending::Handshake(data, index));
                                self.pending.push_front(Pending::Packet(request, index + 1));
                            }
                            Write::Waiting => {
                                self.pending.push_front(Pending::Packet(data, index));
                                return Some(Action::Wait);
                            }
                            Write::Drop => {}
                        },
                    }
                }
            }
        }
        None
    }

    fn open(
        &mut self,
        buf: &mut [u8],
        peer: SocketAddr,
        now: Instant,
    ) -> Option<Range<usize>> {
        let mut range = 0..buf.len();
        for layer in self.layers.iter_mut().rev() {
            match layer {
                Layer::Legacy(group) => range = group.open(buf, range)?,
                Layer::Noise(_) => {}
                Layer::Sudoku(sudoku) => range = sudoku.decode(buf, range)?,
                Layer::Header(header) => {
                    range.end = range
                        .end
                        .min(range.start.saturating_add(header.receive_limit()));
                    range.start += header.read(&buf[range.clone()], peer, now)?;
                }
            }
        }
        Some(range)
    }
}

fn fnv1a(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c_9dc5, |hash: u32, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(0x0100_0193)
    })
}

/// A DNS query for `domain`, as `NewHeaderDNS` builds it.
fn dns_header(domain: &str) -> io::Result<Vec<u8>> {
    let mut header = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    let mut name = [0; 256];
    let length = pack_domain_name(format!("{domain}.").as_bytes(), &mut name)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    header.extend_from_slice(&name[..length]);
    header.extend_from_slice(&[0, 1, 0, 1]);
    Ok(header)
}

/// miekg/dns's `packDomainName` as Xray copies it: dots end labels, a
/// backslash escapes the next byte, and a label is at most 63 bytes.
fn pack_domain_name(name: &[u8], msg: &mut [u8]) -> Result<usize, &'static str> {
    let mut name = name.to_vec();
    let mut end = name.len();
    let mut offset = 0;
    let mut begin = 0;
    let mut i = 0;
    while i < end {
        match name[i] {
            b'\\' => {
                if offset + 1 > msg.len() {
                    return Err("buffer size too small");
                }
                name.copy_within(i + 1..end, i);
                end -= 1;
            }
            b'.' => {
                let label = i - begin;
                if label >= 64 {
                    return Err("bad rdata");
                }
                if offset + 1 + label > msg.len() {
                    return Err("buffer size too small");
                }
                msg[offset] = label as u8;
                msg[offset + 1..offset + 1 + label].copy_from_slice(&name[begin..i]);
                offset += 1 + label;
                begin = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    // Xray slices one byte past its buffer here, and panics.
    if offset >= msg.len() {
        return Err("buffer size too small");
    }
    msg[offset] = 0;
    Ok(offset + 1)
}

// ---- Socket, stream and driver --------------------------------------------

/// Opens an mKCP connection to the first of `candidates` a socket opens
/// for. Nothing is sent until the stream is written to, unless a `realm`
/// mask introduces the socket first, with what `realm` lends. A connection
/// on its own UDP socket fails after one of `network_changes` if its
/// datagrams leave from another address than before, or if its peer is not
/// heard again in time.
pub async fn connect(
    candidates: &[SocketAddr],
    protector: Option<Arc<dyn SocketProtector>>,
    config: &KcpConfig,
    realm: Option<&crate::realm::RealmEnv>,
    network_changes: Option<&crate::NetworkChanges>,
) -> Result<KcpStream, TransportError> {
    let follow = || network_changes.map(crate::NetworkChanges::follow);
    let watch = |changes: Option<watch::Receiver<u64>>| {
        changes.map(|changes| NetworkWatch {
            changes,
            source: system_source(protector.clone()),
        })
    };
    let engine_config = config.engine_config().map_err(TransportError::Kcp)?;
    let masks = Masks::new(&config.masks, config.noise.as_ref()).map_err(TransportError::Kcp)?;
    if let (Some(realm), Some(env)) = (&config.realm, realm) {
        // Deliberately NOT looped over candidates: the peer is not one
        // of them. `realm::establish` introduces the socket to the
        // server through STUN/rendezvous and returns the address that
        // answered the punch; `candidates` is only an emptiness guard
        // here, so a second address would never be tried.
        if candidates.is_empty() {
            return Err(TransportError::Kcp(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no mKCP server address",
            )));
        }
        let udp = crate::realm::RealmUdp::open(realm.family, protector.as_deref())?;
        // Followed from here, so a change during the introduction puts the
        // connection to the test as soon as it starts.
        let changes = follow();
        // Boxed: the introduction would otherwise grow every dial's future.
        let peer = Box::pin(crate::realm::establish(&udp, realm, env))
            .await
            .map_err(|error| TransportError::Kcp(io::Error::other(error)))?;
        return Ok(KcpStream::start(
            KcpSocket::Realm(udp),
            peer,
            masks,
            next_conversation(),
            engine_config,
            watch(changes),
        ));
    }
    if let Some(xicmp) = &config.xicmp {
        // `xicmp` takes a destination IP per candidate, so a dead first
        // address used to end the whole dial. Loop like the plain tail
        // below, keeping the last error.
        let mut last_error = None;
        for &peer in candidates {
            match crate::xicmp::XicmpClient::connect(xicmp, peer.ip(), protector.clone())
                .await
            {
                Ok(client) => {
                    return Ok(KcpStream::start(
                        KcpSocket::Xicmp(Box::new(client)),
                        crate::canonicalize_socket_addr(peer),
                        masks,
                        next_conversation(),
                        engine_config,
                        None,
                    ));
                }
                Err(error) => last_error = Some(error),
            }
        }
        return Err(last_error.map_or_else(
            || {
                TransportError::Kcp(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "no mKCP server address",
                ))
            },
            |error| TransportError::Kcp(io::Error::other(error)),
        ));
    }
    if let Some(xdns) = &config.xdns {
        // Deliberately NOT looped over candidates: the xdns client
        // talks to its configured DNS resolvers, not to the KCP peer,
        // so a candidate only labels the peer. A second address would
        // dial the same resolvers and fail the same way.
        let peer = candidates.first().copied().ok_or_else(|| {
            TransportError::Kcp(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no mKCP server address",
            ))
        })?;
        let client = crate::xdns::XdnsClient::connect(xdns, protector)
            .await
            .map_err(|error| TransportError::Kcp(io::Error::other(error)))?;
        return Ok(KcpStream::start(
            KcpSocket::Xdns(Box::new(client)),
            crate::canonicalize_socket_addr(peer),
            masks,
            next_conversation(),
            engine_config,
            None,
        ));
    }
    let mut last = None;
    for &candidate in candidates {
        let peer = crate::canonicalize_socket_addr(candidate);
        match open_socket(peer, protector.as_deref()) {
            Ok(socket) => {
                return Ok(KcpStream::start(
                    KcpSocket::Udp(socket),
                    peer,
                    masks,
                    next_conversation(),
                    engine_config,
                    watch(follow()),
                ))
            }
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| {
        TransportError::Kcp(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no mKCP server address",
        ))
    }))
}

/// Finds the address a datagram to a peer leaves from now, if the system
/// can tell.
type SourceLookup = Box<dyn Fn(SocketAddr) -> Option<IpAddr> + Send + Sync>;

/// What a connection on its own socket needs to follow the host's network.
struct NetworkWatch {
    changes: watch::Receiver<u64>,
    source: SourceLookup,
}

/// Asks the system through a socket made for the question and protected as
/// the connection's own is, so that it is routed alike. Connecting a UDP
/// socket picks its route and sends nothing.
fn system_source(protector: Option<Arc<dyn SocketProtector>>) -> SourceLookup {
    Box::new(move |peer| {
        let peer = crate::canonicalize_socket_addr(peer);
        let socket = bind_wildcard(peer, protector.as_deref()).ok()?;
        socket.connect(peer).ok()?;
        Some(socket.local_addr().ok()?.ip().to_canonical())
    })
}

/// A wildcard socket of `peer`'s family, protected before it is used.
fn bind_wildcard(
    peer: SocketAddr,
    protector: Option<&dyn SocketProtector>,
) -> Result<StdUdpSocket, TransportError> {
    let bind: SocketAddr = if peer.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = StdUdpSocket::bind(bind).map_err(TransportError::Kcp)?;
    crate::protect_std_udp_socket(&socket, protector)?;
    Ok(socket)
}

/// A wildcard socket of `peer`'s family, protected before it is used.
fn open_socket(
    peer: SocketAddr,
    protector: Option<&dyn SocketProtector>,
) -> Result<UdpSocket, TransportError> {
    let socket = bind_wildcard(peer, protector)?;
    socket.set_nonblocking(true).map_err(TransportError::Kcp)?;
    UdpSocket::from_std(socket).map_err(TransportError::Kcp)
}

/// What carries the connection's datagrams.
enum KcpSocket {
    Udp(UdpSocket),
    Xdns(Box<crate::xdns::XdnsClient>),
    /// A socket the realm mask introduced, which may be dual-stack.
    Realm(crate::realm::RealmUdp),
    Xicmp(Box<crate::xicmp::XicmpClient>),
}

impl KcpSocket {
    /// A datagram and where it came from: for xdns, the resolver.
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Udp(socket) => socket.recv_from(buf).await,
            Self::Xdns(client) => {
                let packet = client.recv().await.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::ConnectionAborted, "the xdns client stopped")
                })?;
                let length = packet.data.len().min(buf.len());
                buf[..length].copy_from_slice(&packet.data[..length]);
                Ok((length, packet.from))
            }
            Self::Realm(socket) => socket.recv_from(buf).await,
            Self::Xicmp(client) => {
                let packet = client.recv().await.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::ConnectionAborted, "the xicmp client stopped")
                })?;
                let length = packet.data.len().min(buf.len());
                buf[..length].copy_from_slice(&packet.data[..length]);
                Ok((length, packet.from))
            }
        }
    }

    async fn send_to(&self, datagram: &[u8], peer: SocketAddr) -> io::Result<()> {
        match self {
            Self::Udp(socket) => socket.send_to(datagram, peer).await.map(drop),
            Self::Xdns(client) => client.send(datagram),
            Self::Realm(socket) => socket.send_to(datagram, peer).await.map(drop),
            Self::Xicmp(client) => client.send(datagram),
        }
    }

    /// Xray's xdns client reports the IPv4 wildcard.
    fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Udp(socket) => socket.local_addr(),
            Self::Xdns(_) => Ok((std::net::Ipv4Addr::UNSPECIFIED, 0).into()),
            Self::Realm(socket) => socket.local_addr(),
            // Xray's xicmp client reports the IPv4 wildcard.
            Self::Xicmp(_) => Ok((std::net::Ipv4Addr::UNSPECIFIED, 0).into()),
        }
    }
}

/// Milliseconds since `since`, as Xray's `Elapsed` counts them.
fn elapsed(since: Instant) -> u32 {
    Instant::now().saturating_duration_since(since).as_millis() as u32
}

struct Inner {
    engine: Engine,
    reader: Option<Waker>,
    writer: Option<Waker>,
    /// Why the driver gave the connection up, which reads and writes report.
    failure: Option<Failure>,
}

/// Why a connection was given up after a change of network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// Its datagrams leave from another address than at the dial.
    SourceChanged,
    /// Its peer was not heard in the time a live one takes.
    PeerSilent,
}

impl Failure {
    fn error(self) -> io::Error {
        let message = match self {
            Self::SourceChanged => "mKCP: the source address changed with the OS network",
            Self::PeerSilent => "mKCP: the peer was not heard after the OS network changed",
        };
        io::Error::new(io::ErrorKind::NetworkDown, message)
    }
}

impl Inner {
    /// The wakers Xray's signals release.
    fn take_wakers(&mut self) -> [Option<Waker>; 2] {
        let reader = std::mem::take(&mut self.engine.input_ready)
            .then(|| self.reader.take())
            .flatten();
        let writer = std::mem::take(&mut self.engine.output_ready)
            .then(|| self.writer.take())
            .flatten();
        [reader, writer]
    }
}

struct Shared {
    since: Instant,
    inner: Mutex<Inner>,
    /// Wakes the driver's data updater.
    wake: Notify,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wakes whom the engine signalled, and the driver if the engine asked.
    fn signal(&self, mut inner: MutexGuard<'_, Inner>) {
        let wakers = inner.take_wakers();
        let wake = std::mem::take(&mut inner.engine.wake_data);
        drop(inner);
        for waker in wakers.into_iter().flatten() {
            waker.wake();
        }
        if wake {
            self.wake.notify_one();
        }
    }

    /// Wakes the stream's reader and writer as the engine signalled. The
    /// driver handles its own data updater.
    fn signal_from_driver(&self, mut inner: MutexGuard<'_, Inner>) {
        let wakers = inner.take_wakers();
        inner.engine.wake_data = false;
        drop(inner);
        for waker in wakers.into_iter().flatten() {
            waker.wake();
        }
    }
}

/// One mKCP connection. Dropping it closes the connection, which then
/// terminates as Xray's does, in the background.
pub struct KcpStream {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for KcpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KcpStream").finish_non_exhaustive()
    }
}

impl KcpStream {
    fn start(
        socket: KcpSocket,
        peer: SocketAddr,
        masks: Masks,
        conv: u16,
        config: EngineConfig,
        network: Option<NetworkWatch>,
    ) -> Self {
        let shared = Arc::new(Shared {
            since: Instant::now(),
            inner: Mutex::new(Inner {
                engine: Engine::new(conv, config),
                reader: None,
                writer: None,
                failure: None,
            }),
            wake: Notify::new(),
        });
        let driver = Driver::new(Arc::clone(&shared), socket, peer, masks, network);
        tokio::spawn(driver.run());
        Self { shared }
    }
}

impl Drop for KcpStream {
    fn drop(&mut self) {
        let mut inner = self.shared.lock();
        let current = elapsed(self.shared.since);
        inner.engine.close(current);
        self.shared.signal(inner);
        // The driver may be waiting inside a standalone UDP handshake.
        self.shared.wake.notify_one();
    }
}

impl AsyncRead for KcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut inner = self.shared.lock();
        if let Some(failure) = inner.failure {
            return Poll::Ready(Err(failure.error()));
        }
        match inner.engine.read(buf.initialize_unfilled()) {
            None => Poll::Ready(Ok(())),
            Some(0) => {
                inner.reader = Some(cx.waker().clone());
                Poll::Pending
            }
            Some(count) => {
                buf.advance(count);
                self.shared.signal(inner);
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for KcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut inner = self.shared.lock();
        match inner.engine.write(data) {
            Ok(count) => {
                self.shared.signal(inner);
                Poll::Ready(Ok(count))
            }
            Err(WriteBlocked::Full) => {
                inner.writer = Some(cx.waker().clone());
                Poll::Pending
            }
            Err(WriteBlocked::Closed) => Poll::Ready(Err(inner
                .failure
                .map_or_else(|| io::ErrorKind::BrokenPipe.into(), Failure::error))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// mKCP has no half close: Xray's connection closes both ways at once,
    /// and the peer stops sending when it sees that. Shutting the write side
    /// down leaves the connection open until the stream is dropped.
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl TransportStream for KcpStream {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

/// The ping updater's period.
const PING_INTERVAL: Duration = Duration::from_secs(5);
/// Xray reads a datagram into an 8192-byte buffer.
const RECEIVE_BUFFER: usize = 8192;

/// Xray's data updater: running while data or acks are pending.
struct DataUpdater {
    running: bool,
    next: Instant,
    interval: Duration,
}

/// A standalone request unanswered this long goes out again. Xray-core's data
/// updater waits for its reply for good.
const STANDALONE_RESEND: Duration = Duration::from_secs(1);

/// How long a connection with segments out waits for its peer after a change
/// of network. Xray-core acknowledges a data segment within a round trip and
/// its `tti`, and each one is resent after its timeout, so three seconds, the
/// span Xray-core lets pass between its pings, take several attempts.
#[cfg(not(test))]
const PROBE_AWAITING_ACK: Duration = Duration::from_secs(3);
/// How long an idle connection waits for its peer after a change of network.
/// Xray-core does not answer a ping. Its ping updater runs every five
/// seconds and skips a run less than three seconds after a ping its data
/// updater sent, so a live peer is silent for under eight seconds. Fourteen
/// hold two of its pings, so that one lost on the new network, as datagrams
/// often are right after a handover, does not fail a live connection; a dead
/// one still fails in under half the 30-second dead-link timeout.
#[cfg(not(test))]
const PROBE_IDLE: Duration = Duration::from_secs(14);
/// The same waits, short enough to sit out in a test.
#[cfg(test)]
const PROBE_AWAITING_ACK: Duration = Duration::from_millis(600);
#[cfg(test)]
const PROBE_IDLE: Duration = Duration::from_millis(1500);

/// Where the connection's datagrams left from at the dial, and how to ask
/// again.
struct Source {
    lookup: SourceLookup,
    dialed_from: Option<IpAddr>,
}

impl Source {
    /// Whether datagrams to `peer` verifiably leave from another address
    /// than at the dial. An answer the system does not give, then or now,
    /// verifies nothing: there may be no route for a moment between two
    /// networks, and the address may be the same once there is one.
    fn changed(&self, peer: SocketAddr) -> bool {
        matches!(
            (self.dialed_from, (self.lookup)(peer)),
            (Some(dialed), Some(now)) if dialed != now
        )
    }
}

/// How the wait for a standalone reply ended.
enum Awaited {
    /// A datagram arrived; the reply may be among them.
    Received,
    /// The request is due to go out again.
    Resend,
    /// The stream is closing.
    Closed,
}

struct Driver {
    shared: Arc<Shared>,
    socket: KcpSocket,
    peer: SocketAddr,
    masks: Masks,
    /// The local address a `header-custom` mask writes with. Go listens on
    /// the IPv6 wildcard for either family, so Xray-core's has a port and
    /// no IPv4 address.
    local: Option<SocketAddr>,
    data: DataUpdater,
    ping_next: Instant,
    /// Xray stops reading for good after a receive error.
    receiving: bool,
    /// The host's network changes, each of which puts a connection on its
    /// own socket to the test.
    network_changes: Option<watch::Receiver<u64>>,
    /// The address the datagrams left from at the dial, to compare with on
    /// a change of network. With a `realm` mask the dial ends with the
    /// introduction, so a change during it is left to the wait for the peer.
    source: Option<Source>,
    /// Until when the peer has to be heard after the last change of network.
    probe: Option<Instant>,
}

impl Driver {
    fn new(
        shared: Arc<Shared>,
        socket: KcpSocket,
        peer: SocketAddr,
        masks: Masks,
        network: Option<NetworkWatch>,
    ) -> Self {
        let (network_changes, source) = match network {
            Some(NetworkWatch { changes, source }) => {
                let dialed_from = source(peer);
                (
                    Some(changes),
                    Some(Source {
                        lookup: source,
                        dialed_from,
                    }),
                )
            }
            None => (None, None),
        };
        let since = shared.since;
        let interval = Duration::from_millis(shared.lock().engine.tti().into());
        let local = socket
            .local_addr()
            .ok()
            .map(|local| SocketAddr::new(std::net::Ipv6Addr::UNSPECIFIED.into(), local.port()));
        Self {
            shared,
            socket,
            peer,
            masks,
            local,
            data: DataUpdater {
                running: false,
                next: since,
                interval,
            },
            ping_next: since,
            receiving: true,
            network_changes,
            source,
            probe: None,
        }
    }

    async fn run(mut self) {
        let mut buf = vec![0; RECEIVE_BUFFER];
        loop {
            let deadline = if self.data.running {
                self.data.next.min(self.ping_next)
            } else {
                self.ping_next
            };
            tokio::select! {
                biased;
                // Ahead of the traffic, which could hold both off.
                changed = network_changed(&mut self.network_changes) => {
                    if !self.network_change(changed) {
                        return;
                    }
                }
                () = probe_expired(self.probe) => {
                    self.fail(Failure::PeerSilent);
                    return;
                }
                () = self.shared.wake.notified() => self.wake_data(),
                received = self.socket.recv_from(&mut buf), if self.receiving => {
                    match received {
                        Ok((length, from)) => self.receive(&mut buf[..length], from),
                        Err(_) => self.receiving = false,
                    }
                }
                () = tokio::time::sleep_until(deadline) => {}
            }
            // The timers run whichever branch woke the loop, so datagrams
            // that keep arriving cannot hold them off.
            self.tick();
            if !self.send().await {
                return;
            }
        }
    }

    /// `dataUpdater.WakeUp()`: starts the data updater unless it runs.
    fn wake_data(&mut self) {
        if self.data.running {
            return;
        }
        let mut inner = self.shared.lock();
        if inner.engine.data_update_terminated() {
            return;
        }
        let now = Instant::now();
        self.data.running = inner.engine.data_update_necessary();
        if self.data.running {
            inner.engine.flush(elapsed(self.shared.since));
            self.data.next = now + self.data.interval;
        }
        self.shared.signal_from_driver(inner);
    }

    fn tick(&mut self) {
        let now = Instant::now();
        let mut inner = self.shared.lock();
        let current = elapsed(self.shared.since);
        if self.data.running && now >= self.data.next {
            if inner.engine.data_update_necessary() {
                inner.engine.flush(current);
                self.data.next += self.data.interval;
                if self.data.next <= now {
                    self.data.next = now;
                }
            } else {
                self.data.running = false;
            }
        }
        if now >= self.ping_next {
            if inner.engine.state() != State::Terminated {
                inner.engine.flush(current);
            }
            self.ping_next += PING_INTERVAL;
            if self.ping_next <= now {
                self.ping_next = now + PING_INTERVAL;
            }
        }
        self.shared.signal_from_driver(inner);
    }

    fn receive(&mut self, datagram: &mut [u8], from: SocketAddr) {
        let Some(range) = self.masks.open(datagram, from, Instant::now()) else {
            return;
        };
        let segments = read_segments(&datagram[range]);
        if segments.is_empty() {
            return;
        }
        let mut inner = self.shared.lock();
        inner.engine.input(segments, elapsed(self.shared.since));
        if inner.engine.peer_heard {
            self.probe = None;
        }
        let wake = std::mem::take(&mut inner.engine.wake_data);
        self.shared.signal_from_driver(inner);
        if wake {
            self.wake_data();
        }
    }

    /// Sends what the engine queued. False once the connection terminated.
    async fn send(&mut self) -> bool {
        let (datagrams, terminated) = {
            let mut inner = self.shared.lock();
            (
                std::mem::take(&mut inner.engine.out),
                inner.engine.state() == State::Terminated,
            )
        };
        // When the standalone request being awaited went out.
        let mut requested = None;
        for datagram in datagrams {
            self.masks.start(datagram);
            while let Some(action) = self.masks.next(Instant::now(), self.local, self.peer) {
                match action {
                    Action::Send(datagram) => {
                        requested = None;
                        // A datagram the system refuses is lost, and resent as lost.
                        let _ = self.socket.send_to(&datagram, self.peer).await;
                    }
                    Action::Pause(pause) => {
                        requested = None;
                        if !pause.is_zero() {
                            tokio::time::sleep(pause).await;
                        }
                    }
                    Action::Wait => {
                        let since = *requested.get_or_insert_with(Instant::now);
                        match self.receive_handshake(since + STANDALONE_RESEND).await {
                            Awaited::Received => {}
                            Awaited::Resend => {
                                requested = None;
                                self.masks.resend();
                            }
                            Awaited::Closed => return false,
                        }
                    }
                }
            }
        }
        !terminated
    }

    /// A standalone write waits for the matching reply, receiving ordinary
    /// packets meanwhile and honoring the stream's cancellation and the
    /// changes of network.
    async fn receive_handshake(&mut self, resend: Instant) -> Awaited {
        let mut buf = vec![0; RECEIVE_BUFFER];
        loop {
            let closing = matches!(
                self.shared.lock().engine.state(),
                State::ReadyToClose | State::Terminating | State::Terminated
            );
            if !self.receiving || closing {
                self.abort();
                return Awaited::Closed;
            }
            tokio::select! {
                biased;
                changed = network_changed(&mut self.network_changes) => {
                    if !self.network_change(changed) {
                        return Awaited::Closed;
                    }
                }
                () = probe_expired(self.probe) => {
                    self.fail(Failure::PeerSilent);
                    return Awaited::Closed;
                }
                () = self.shared.wake.notified() => {}
                () = tokio::time::sleep_until(resend) => return Awaited::Resend,
                received = self.socket.recv_from(&mut buf) => {
                    match received {
                        Ok((length, from)) => {
                            self.receive(&mut buf[..length], from);
                            return Awaited::Received;
                        }
                        Err(_) => self.receiving = false,
                    }
                }
            }
        }
    }

    fn abort(&self) {
        let mut inner = self.shared.lock();
        inner.engine.abort(elapsed(self.shared.since));
        self.shared.signal_from_driver(inner);
    }

    /// The host reported a change of network, or `changed` is false and
    /// nobody reports them any more. False once the connection failed: its
    /// datagrams leave from another address now, which the server takes for
    /// a stranger's. Otherwise the peer has to be heard anew from now: a
    /// change during a wait starts the wait over, as what the peer sent
    /// meanwhile may have gone to a network that is no more. Nothing is sent
    /// to ask, as Xray-core answers no ping.
    fn network_change(&mut self, changed: bool) -> bool {
        if !changed {
            self.network_changes = None;
            return true;
        }
        if self
            .source
            .as_ref()
            .is_some_and(|source| source.changed(self.peer))
        {
            self.fail(Failure::SourceChanged);
            return false;
        }
        let mut inner = self.shared.lock();
        inner.engine.peer_heard = false;
        let wait = if inner.engine.awaits_acknowledgement() {
            PROBE_AWAITING_ACK
        } else {
            PROBE_IDLE
        };
        drop(inner);
        self.probe = Some(Instant::now() + wait);
        true
    }

    /// Gives the connection up with `failure`, which its reader and writer
    /// get, and wakes them. Nothing more goes out: the server would not know
    /// the socket a new network gives.
    fn fail(&self, failure: Failure) {
        let mut inner = self.shared.lock();
        inner.failure = Some(failure);
        inner.engine.abort(elapsed(self.shared.since));
        self.shared.signal_from_driver(inner);
    }
}

/// True when the network changed, false when nobody reports changes any
/// more; pending for good without a follower.
async fn network_changed(changes: &mut Option<watch::Receiver<u64>>) -> bool {
    match changes {
        Some(changes) => changes.changed().await.is_ok(),
        None => std::future::pending().await,
    }
}

/// Done when the wait for the peer is over; pending for good without one.
async fn probe_expired(probe: Option<Instant>) {
    match probe {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

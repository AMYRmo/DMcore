//! VLESS client, pinned to Xray-core v26.7.28 / v26.10.31.
//!
//! One file holds the whole client side:
//!
//! * request wire format ([`VlessRequest`], [`encode_request_header`]),
//! * `xtls-rprx-vision` padding and stream ([`VisionPadding`],
//!   [`VisionStream`], [`VisionStreamIo`]),
//! * UDP datagram and XUDP framing ([`encode_udp_packet`],
//!   [`UdpResponseReader`], [`encode_xudp_new_packet`]),
//! * the 2-byte response header ([`VlessResponseStream`]),
//! * [`VlessOutbound`], the uniform [`Outbound`](crate::Outbound)
//!   implementation the core runtime calls.
//!
//! VLESS encryption (`encryption: mlkem768x25519plus.…`) lives in the
//! `xray-vless-encryption` crate and is applied by the core *around* this
//! stream, exactly as today: the carrier is wrapped in an
//! `EncryptedStream` before the request header is written. This module only
//! validates the `flow` value and the plaintext gate (a public server with
//! `encryption: "none"` and no TLS/REALITY is rejected at construction).
//!
//! Wire notes (compat doc "Outbounds and streams"):
//! - Vision switches each direction to direct mode on its own; after the
//!   peer's `Direct` command the downlink is read from the connection
//!   beneath TLS/REALITY while the uplink stays inside the session until
//!   this side sends its own `Direct`.
//! - A Vision account's Mux connection is UDP children only; TCP Mux with
//!   a Vision flow is refused up front by [`VlessOutbound::check_mux`].
//! - UDP follows the handler's order: `xudpProxyUDP443` first, then the
//!   XUDP pool, then the TCP pool; only a flow no pool takes uses the VLESS
//!   UDP command, and only that flow is subject to Vision's UDP/443 refusal.

use std::{
    cmp,
    fmt,
    future::Future,
    io,
    net::IpAddr,
    pin::Pin,
    task::{ready, Context, Poll},
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use prost::Message;
use rand::Rng;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;
use xray_routing::{Network, Target, TargetAddr};
use zeroize::Zeroizing;

use crate::{
    check_plaintext_gate, validate_server_address, BoxedStream, CarrierSecurity, Outbound,
    OutboundError,
};

// ---------------------------------------------------------------------------
// Request wire format
// ---------------------------------------------------------------------------

const VLESS_VERSION: u8 = 0;
const ADDR_IPV4: u8 = 1;
const ADDR_DOMAIN: u8 = 2;
const ADDR_IPV6: u8 = 3;

/// The only accepted `flow` values (plus empty / absent).
pub const VISION_FLOW: &str = "xtls-rprx-vision";
pub const VISION_UDP443_FLOW: &str = "xtls-rprx-vision-udp443";
/// The Mux parent target, as in Xray-core's VLESS outbound handler.
pub const MUX_TARGET_DOMAIN: &str = "v1.mux.cool";
pub const MUX_TARGET_PORT: u16 = 9527;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VlessCommand {
    Tcp = 0x01,
    Udp = 0x02,
    Mux = 0x03,
    Reverse = 0x04,
}

#[derive(Clone, PartialEq, Eq)]
pub struct VlessRequest {
    pub user_id: Uuid,
    pub command: VlessCommand,
    pub target: Target,
    pub flow: Option<String>,
}

impl fmt::Debug for VlessRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessRequest")
            .field("user_id", &"<redacted>")
            .field("command", &self.command)
            .field("target", &self.target)
            .field("flow", &self.flow)
            .finish()
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("domain length {0} exceeds vless single-byte domain limit")]
    DomainTooLong(usize),
    #[error("addons length {0} exceeds vless single-byte addons limit")]
    AddonsTooLong(usize),
    #[error("packet length {0} exceeds vless two-byte packet limit")]
    PacketTooLong(usize),
}

#[derive(Clone, PartialEq, Message)]
struct Addons {
    #[prost(string, tag = "1")]
    flow: String,
}

/// `version | uuid | addons-len | addons | command | [port | address]`.
///
/// The addons carry the flow only for a Vision flow; otherwise the addons
/// length is zero. Mux and Reverse commands carry no destination.
pub fn encode_request_header(request: &VlessRequest) -> Result<Vec<u8>, WireError> {
    let mut encoded = Vec::with_capacity(64);
    encoded.push(VLESS_VERSION);
    encoded.extend_from_slice(request.user_id.as_bytes());
    encode_addons(request, &mut encoded)?;
    encoded.push(request.command as u8);

    match request.command {
        VlessCommand::Tcp | VlessCommand::Udp => {
            encoded.extend_from_slice(&request.target.port.to_be_bytes());
            encode_addr(&request.target.addr, &mut encoded)?;
        }
        VlessCommand::Mux | VlessCommand::Reverse => {}
    }

    Ok(encoded)
}

fn encode_addons(request: &VlessRequest, encoded: &mut Vec<u8>) -> Result<(), WireError> {
    if !is_vision_flow(request.flow.as_deref()) {
        encoded.push(0);
        return Ok(());
    }

    let addons = Addons {
        flow: VISION_FLOW.to_owned(),
    };
    let addons_bytes = addons.encode_to_vec();
    let addons_len = u8::try_from(addons_bytes.len())
        .map_err(|_| WireError::AddonsTooLong(addons_bytes.len()))?;
    encoded.push(addons_len);
    encoded.extend_from_slice(&addons_bytes);

    Ok(())
}

/// True for `xtls-rprx-vision` and `xtls-rprx-vision-udp443`.
pub fn is_vision_flow(flow: Option<&str>) -> bool {
    matches!(flow, Some(VISION_FLOW | VISION_UDP443_FLOW))
}

fn encode_addr(addr: &TargetAddr, encoded: &mut Vec<u8>) -> Result<(), WireError> {
    match addr {
        TargetAddr::Ip(ip) => match ip {
            std::net::IpAddr::V4(ip) => {
                encoded.push(ADDR_IPV4);
                encoded.extend_from_slice(&ip.octets());
            }
            std::net::IpAddr::V6(ip) => {
                encoded.push(ADDR_IPV6);
                encoded.extend_from_slice(&ip.octets());
            }
        },
        TargetAddr::Domain(domain) => {
            let len = domain.len();
            let len = u8::try_from(len).map_err(|_| WireError::DomainTooLong(len))?;

            encoded.push(ADDR_DOMAIN);
            encoded.push(len);
            encoded.extend_from_slice(domain.as_bytes());
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Vision padding (xtls-rprx-vision)
// ---------------------------------------------------------------------------

const HEADER_LEN: usize = 5;
const USER_ID_LEN: usize = 16;
const MAX_CONTENT_LEN: usize = u16::MAX as usize;
/// Xray-core's default `testseed`: `[900, 500, 900, 256]`.
pub const DEFAULT_VISION_SEED: [u32; 4] = [900, 500, 900, 256];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisionCommand {
    Continue = 0,
    End = 1,
    Direct = 2,
}

impl TryFrom<u8> for VisionCommand {
    type Error = VisionError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Continue),
            1 => Ok(Self::End),
            2 => Ok(Self::Direct),
            command => Err(VisionError::UnknownCommand(command)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpaddedVisionBlock {
    pub command: VisionCommand,
    pub payload: BytesMut,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VisionError {
    #[error("vision block is shorter than header")]
    ShortBlock,
    #[error("vision user id mismatch")]
    UserMismatch,
    #[error("unknown vision command {0}")]
    UnknownCommand(u8),
    #[error("vision block length is inconsistent")]
    LengthMismatch,
    #[error("vision payload length {len} exceeds u16 content length limit")]
    PayloadTooLarge { len: usize },
}

/// Pads Vision frames. The user id prefixes only the first frame.
pub struct VisionPadding {
    user_id: [u8; USER_ID_LEN],
    /// The full planned seed shape; this deterministic slice currently uses
    /// indices 0 and 2.
    seed: [u32; 4],
    user_id_emitted: bool,
}

impl VisionPadding {
    pub fn new(user_id: [u8; USER_ID_LEN], seed: [u32; 4]) -> Self {
        Self {
            user_id,
            seed,
            user_id_emitted: false,
        }
    }

    pub fn pad(
        &mut self,
        payload: BytesMut,
        command: VisionCommand,
        deterministic_extra_padding: u16,
    ) -> Result<BytesMut, VisionError> {
        let mut padded = BytesMut::new();
        self.pad_into(&payload, command, deterministic_extra_padding, &mut padded)?;
        Ok(padded)
    }

    /// Appends one padded frame directly to `output`, avoiding the per-write
    /// temporary buffers `pad` needs on the hot relay path.
    pub fn pad_into(
        &mut self,
        payload: &[u8],
        command: VisionCommand,
        deterministic_extra_padding: u16,
        output: &mut BytesMut,
    ) -> Result<(), VisionError> {
        self.pad_into_with_long_padding(payload, command, true, deterministic_extra_padding, output)
    }

    pub fn pad_into_with_long_padding(
        &mut self,
        payload: &[u8],
        command: VisionCommand,
        long_padding: bool,
        deterministic_extra_padding: u16,
        output: &mut BytesMut,
    ) -> Result<(), VisionError> {
        let content_len = payload.len();
        if content_len > MAX_CONTENT_LEN {
            return Err(VisionError::PayloadTooLarge { len: content_len });
        }

        let padding_len = self.padding_len(content_len, long_padding, deterministic_extra_padding);
        let user_prefix_len = if self.user_id_emitted { 0 } else { USER_ID_LEN };
        output.reserve(user_prefix_len + HEADER_LEN + content_len + padding_len);

        if !self.user_id_emitted {
            output.extend_from_slice(&self.user_id);
            self.user_id_emitted = true;
        }

        output.put_u8(command as u8);
        output.put_u16(content_len as u16);
        output.put_u16(padding_len as u16);
        output.extend_from_slice(payload);
        output.resize(output.len() + padding_len, 0);

        Ok(())
    }

    fn padding_len(
        &self,
        content_len: usize,
        long_padding: bool,
        deterministic_extra_padding: u16,
    ) -> usize {
        if deterministic_extra_padding != 0 {
            return deterministic_extra_padding as usize;
        }

        if long_padding && content_len < self.seed[0] as usize {
            let padding_len = (self.seed[2] as usize)
                .saturating_sub(content_len)
                .saturating_add(random_padding_len(self.seed[1]));
            padding_len.min(MAX_CONTENT_LEN)
        } else {
            random_padding_len(self.seed[3]).min(MAX_CONTENT_LEN)
        }
    }
}

fn random_padding_len(upper_bound: u32) -> usize {
    if upper_bound == 0 {
        return 0;
    }

    rand::thread_rng().gen_range(0..upper_bound) as usize
}

/// Strip one Vision frame: `[user-id?] | command | content-len | padding-len
/// | content | padding`. The user id, when present, must match.
pub fn unpad_vision_block(
    padded: &[u8],
    expected_user_id: &[u8; USER_ID_LEN],
) -> Result<UnpaddedVisionBlock, VisionError> {
    if padded.len() < HEADER_LEN {
        return Err(VisionError::ShortBlock);
    }

    let offset = match padded.get(..USER_ID_LEN) {
        Some(user_id) if user_id == expected_user_id => USER_ID_LEN,
        _ => match parse_header(padded, 0) {
            Ok(header) if header.total_len == padded.len() => 0,
            Err(VisionError::UnknownCommand(command)) => {
                return Err(VisionError::UnknownCommand(command));
            }
            _ if padded.len() >= USER_ID_LEN + HEADER_LEN => {
                return Err(VisionError::UserMismatch);
            }
            Ok(_) => return Err(VisionError::LengthMismatch),
            Err(err) => return Err(err),
        },
    };

    let header = match parse_header(padded, offset) {
        Ok(header) if header.total_len == padded.len() - offset => header,
        Ok(_) => return Err(VisionError::LengthMismatch),
        Err(err) => return Err(err),
    };

    let payload_start = offset + HEADER_LEN;
    let payload_end = payload_start + header.content_len;
    Ok(UnpaddedVisionBlock {
        command: header.command,
        payload: BytesMut::from(&padded[payload_start..payload_end]),
    })
}

#[derive(Debug, Clone, Copy)]
struct VisionHeader {
    command: VisionCommand,
    content_len: usize,
    total_len: usize,
}

fn parse_header(padded: &[u8], offset: usize) -> Result<VisionHeader, VisionError> {
    if padded.len() < offset + HEADER_LEN {
        return Err(VisionError::ShortBlock);
    }

    let command = VisionCommand::try_from(padded[offset])?;
    let content_len = u16::from_be_bytes([padded[offset + 1], padded[offset + 2]]) as usize;
    let padding_len = u16::from_be_bytes([padded[offset + 3], padded[offset + 4]]) as usize;
    let total_len = HEADER_LEN + content_len + padding_len;

    Ok(VisionHeader {
        command,
        content_len,
        total_len,
    })
}

// ---------------------------------------------------------------------------
// UDP datagram and XUDP framing
// ---------------------------------------------------------------------------

const XUDP_CMD_NEW: u8 = 1;
const XUDP_CMD_KEEP: u8 = 2;
const XUDP_CMD_DISCARD: u8 = 4;
const XUDP_OPT_DATA: u8 = 1;
const XUDP_NETWORK_UDP: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XudpPacket {
    pub source: Option<Target>,
    pub payload: Bytes,
}

/// One VLESS UDP datagram: `length BE | payload`.
pub fn encode_udp_packet(payload: &[u8]) -> Result<Vec<u8>, WireError> {
    let len = u16::try_from(payload.len()).map_err(|_| WireError::PacketTooLong(payload.len()))?;
    let mut encoded = Vec::with_capacity(2 + payload.len());
    encoded.extend_from_slice(&len.to_be_bytes());
    encoded.extend_from_slice(payload);
    Ok(encoded)
}

/// Read one length-prefixed UDP datagram. Loses the frame's head if the
/// future is dropped halfway; use [`UdpResponseReader`] under `select!`.
pub async fn read_udp_packet<R>(reader: &mut R) -> io::Result<Bytes>
where
    R: AsyncRead + Unpin,
{
    let len = reader.read_u16().await?;
    let mut payload = vec![0; usize::from(len)];
    reader.read_exact(&mut payload).await?;
    Ok(Bytes::from(payload))
}

/// Reads VLESS UDP responses so that a `select!` may drop a read halfway:
/// the bytes a read took stay here, and only whole frames leave.
#[derive(Debug, Default)]
pub struct UdpResponseReader {
    buffer: BytesMut,
}

/// How much one read from the stream makes room for.
const RESPONSE_READ_CHUNK: usize = 16 * 1024;

impl UdpResponseReader {
    /// The next length-prefixed packet, as [`read_udp_packet`] reads it.
    pub async fn read_udp_packet<R>(&mut self, reader: &mut R) -> io::Result<Bytes>
    where
        R: AsyncRead + Unpin,
    {
        loop {
            if let Some((payload, used)) = decode_udp_packet(&self.buffer) {
                self.buffer.advance(used);
                return Ok(payload);
            }
            self.fill(reader).await?;
        }
    }

    /// The next XUDP packet with data, as [`read_xudp_packet`] reads it.
    pub async fn read_xudp_packet<R>(&mut self, reader: &mut R) -> io::Result<XudpPacket>
    where
        R: AsyncRead + Unpin,
    {
        loop {
            while let Some((packet, used)) = decode_xudp_frame(&self.buffer)? {
                self.buffer.advance(used);
                if let Some(packet) = packet {
                    return Ok(packet);
                }
            }
            self.fill(reader).await?;
        }
    }

    /// One read into the buffer. `read_buf` reads nothing unless it
    /// completes, so dropping this loses no byte.
    async fn fill<R>(&mut self, reader: &mut R) -> io::Result<()>
    where
        R: AsyncRead + Unpin,
    {
        self.buffer.reserve(RESPONSE_READ_CHUNK);
        if reader.read_buf(&mut self.buffer).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(())
    }
}

/// A length-prefixed packet at the start of `input` and its length, or
/// `None` until it is whole.
fn decode_udp_packet(input: &[u8]) -> Option<(Bytes, usize)> {
    let head = input.get(..2)?;
    let len = usize::from(u16::from_be_bytes([head[0], head[1]]));
    let payload = input.get(2..2 + len)?;
    Some((Bytes::copy_from_slice(payload), 2 + len))
}

/// One XUDP frame at the start of `input` and its length, or `None` until
/// it is whole. The packet is `None` for a frame [`read_xudp_packet`]
/// skips: one without data, with empty data, or a discard.
fn decode_xudp_frame(input: &[u8]) -> io::Result<Option<(Option<XudpPacket>, usize)>> {
    let Some(head) = input.get(..2) else {
        return Ok(None);
    };
    let metadata_len = usize::from(u16::from_be_bytes([head[0], head[1]]));
    if metadata_len < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "xudp metadata is shorter than mux header",
        ));
    }
    let Some(metadata) = input.get(2..2 + metadata_len) else {
        return Ok(None);
    };
    let command = metadata[2];
    if !matches!(command, XUDP_CMD_NEW | XUDP_CMD_KEEP | XUDP_CMD_DISCARD) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported xudp command {command}"),
        ));
    }
    let source = if metadata.len() > 4 && metadata[4] == XUDP_NETWORK_UDP {
        Some(decode_addr_port(&metadata[5..])?)
    } else {
        None
    };
    let header = 2 + metadata_len;
    if metadata[3] != XUDP_OPT_DATA {
        return Ok(Some((None, header)));
    }
    let Some((payload, used)) = decode_udp_packet(&input[header..]) else {
        return Ok(None);
    };
    let packet = (!payload.is_empty() && command != XUDP_CMD_DISCARD)
        .then_some(XudpPacket { source, payload });
    Ok(Some((packet, header + used)))
}

/// An XUDP `NEW` frame for a fresh flow: metadata carries the destination
/// and the Mux global id, then the length-prefixed payload.
pub fn encode_xudp_new_packet(
    target: &Target,
    payload: &[u8],
    global_id: [u8; 8],
) -> Result<Vec<u8>, WireError> {
    let mut metadata = Vec::with_capacity(32);
    metadata.extend_from_slice(&[0, 0]);
    metadata.push(XUDP_CMD_NEW);
    metadata.push(XUDP_OPT_DATA);
    metadata.push(XUDP_NETWORK_UDP);
    encode_addr_port(target, &mut metadata)?;
    metadata.extend_from_slice(&global_id);
    encode_xudp_frame(metadata, payload)
}

/// An XUDP `KEEP` frame for an established flow, optionally restating the
/// source the reply came from.
pub fn encode_xudp_keep_packet(
    source: Option<&Target>,
    payload: &[u8],
) -> Result<Vec<u8>, WireError> {
    let mut metadata = Vec::with_capacity(24);
    metadata.extend_from_slice(&[0, 0]);
    metadata.push(XUDP_CMD_KEEP);
    metadata.push(XUDP_OPT_DATA);
    if let Some(source) = source {
        metadata.push(XUDP_NETWORK_UDP);
        encode_addr_port(source, &mut metadata)?;
    }
    encode_xudp_frame(metadata, payload)
}

pub async fn read_xudp_packet<R>(reader: &mut R) -> io::Result<XudpPacket>
where
    R: AsyncRead + Unpin,
{
    loop {
        let metadata_len = reader.read_u16().await?;
        if metadata_len < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "xudp metadata is shorter than mux header",
            ));
        }

        let mut metadata = vec![0; usize::from(metadata_len)];
        reader.read_exact(&mut metadata).await?;
        let command = metadata[2];
        let discard = command == XUDP_CMD_DISCARD;
        if !matches!(command, XUDP_CMD_NEW | XUDP_CMD_KEEP | XUDP_CMD_DISCARD) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported xudp command {command}"),
            ));
        }

        let source = if metadata.len() > 4 && metadata[4] == XUDP_NETWORK_UDP {
            Some(decode_addr_port(&metadata[5..])?)
        } else {
            None
        };

        if metadata[3] != XUDP_OPT_DATA {
            continue;
        }

        let payload = read_udp_packet(reader).await?;
        if payload.is_empty() || discard {
            continue;
        }

        return Ok(XudpPacket { source, payload });
    }
}

fn encode_xudp_frame(metadata: Vec<u8>, payload: &[u8]) -> Result<Vec<u8>, WireError> {
    let metadata_len =
        u16::try_from(metadata.len()).map_err(|_| WireError::PacketTooLong(metadata.len()))?;
    let payload_len =
        u16::try_from(payload.len()).map_err(|_| WireError::PacketTooLong(payload.len()))?;
    let mut encoded = Vec::with_capacity(2 + metadata.len() + 2 + payload.len());
    encoded.extend_from_slice(&metadata_len.to_be_bytes());
    encoded.extend_from_slice(&metadata);
    encoded.extend_from_slice(&payload_len.to_be_bytes());
    encoded.extend_from_slice(payload);
    Ok(encoded)
}

fn encode_addr_port(target: &Target, encoded: &mut Vec<u8>) -> Result<(), WireError> {
    encoded.extend_from_slice(&target.port.to_be_bytes());
    match &target.addr {
        TargetAddr::Ip(IpAddr::V4(ip)) => {
            encoded.push(ADDR_IPV4);
            encoded.extend_from_slice(&ip.octets());
        }
        TargetAddr::Ip(IpAddr::V6(ip)) => {
            encoded.push(ADDR_IPV6);
            encoded.extend_from_slice(&ip.octets());
        }
        TargetAddr::Domain(domain) => {
            let len =
                u8::try_from(domain.len()).map_err(|_| WireError::DomainTooLong(domain.len()))?;
            encoded.push(ADDR_DOMAIN);
            encoded.push(len);
            encoded.extend_from_slice(domain.as_bytes());
        }
    }
    Ok(())
}

fn decode_addr_port(input: &[u8]) -> io::Result<Target> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidData, msg);
    if input.len() < 3 {
        return Err(invalid("xudp address metadata is too short"));
    }
    let port = u16::from_be_bytes([input[0], input[1]]);
    let addr = match input[2] {
        ADDR_IPV4 => {
            if input.len() < 7 {
                return Err(invalid("xudp ipv4 metadata is too short"));
            }
            TargetAddr::Ip(IpAddr::V4(Ipv4Addr::from([
                input[3], input[4], input[5], input[6],
            ])))
        }
        ADDR_IPV6 => {
            if input.len() < 19 {
                return Err(invalid("xudp ipv6 metadata is too short"));
            }
            let octets: [u8; 16] = input[3..19].try_into().unwrap();
            TargetAddr::Ip(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        ADDR_DOMAIN => {
            if input.len() < 4 {
                return Err(invalid("xudp domain metadata is too short"));
            }
            let len = usize::from(input[3]);
            if input.len() < 4 + len {
                return Err(invalid("xudp domain metadata is too short"));
            }
            let domain = std::str::from_utf8(&input[4..4 + len])
                .map_err(|_| invalid("invalid xudp domain"))?;
            TargetAddr::Domain(domain.to_owned())
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported xudp address type {other}"),
            ));
        }
    };
    Ok(Target::new(addr, port, Network::Udp))
}

// ---------------------------------------------------------------------------
// Response header stream
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseHeaderState {
    Version,
    AddonsLength,
    Addons,
    Done,
}

/// Strips the 2-byte VLESS response header (`version | addons-len |
/// addons`) from the first read, then passes bytes through. Writes are
/// passed through untouched.
pub struct VlessResponseStream<S> {
    inner: S,
    state: ResponseHeaderState,
    addons_remaining: usize,
}

impl<S> VlessResponseStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            state: ResponseHeaderState::Version,
            addons_remaining: 0,
        }
    }

    fn poll_read_one(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<u8>>
    where
        S: AsyncRead + Unpin,
    {
        let mut byte = [0];
        let mut buffer = ReadBuf::new(&mut byte);
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut buffer))?;

        if buffer.filled().is_empty() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "vless response header ended early",
            )));
        }

        Poll::Ready(Ok(byte[0]))
    }

    fn poll_discard_addons(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncRead + Unpin,
    {
        let mut scratch = [0; 64];
        let to_read = self.addons_remaining.min(scratch.len());
        let mut buffer = ReadBuf::new(&mut scratch[..to_read]);
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut buffer))?;
        let read = buffer.filled().len();

        if read == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "vless response addons ended early",
            )));
        }

        self.addons_remaining -= read;
        if self.addons_remaining == 0 {
            self.state = ResponseHeaderState::Done;
        }

        Poll::Ready(Ok(()))
    }

    fn poll_discard_response_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncRead + Unpin,
    {
        loop {
            match self.state {
                ResponseHeaderState::Version => {
                    let version = ready!(self.poll_read_one(cx))?;
                    if version != VLESS_VERSION {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected vless response version {version}"),
                        )));
                    }
                    self.state = ResponseHeaderState::AddonsLength;
                }
                ResponseHeaderState::AddonsLength => {
                    self.addons_remaining = usize::from(ready!(self.poll_read_one(cx))?);
                    self.state = if self.addons_remaining == 0 {
                        ResponseHeaderState::Done
                    } else {
                        ResponseHeaderState::Addons
                    };
                }
                ResponseHeaderState::Addons => ready!(self.poll_discard_addons(cx))?,
                ResponseHeaderState::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl<S> AsyncRead for VlessResponseStream<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_discard_response_header(cx))?;
        Pin::new(&mut this.inner).poll_read(cx, output)
    }
}

impl<S> AsyncWrite for VlessResponseStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S> VisionStreamIo for VlessResponseStream<S>
where
    S: VisionStreamIo,
{
    fn release_record_alignment(&mut self) {
        self.inner.release_record_alignment();
    }

    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_discard_response_header(cx))?;
        Pin::new(&mut this.inner).poll_read_direct(cx, output)
    }

    #[cfg(target_os = "linux")]
    fn raw_read_direct(&mut self) -> RawRead<'_> {
        if self.state != ResponseHeaderState::Done {
            return RawRead::NotYet;
        }
        self.inner.raw_read_direct()
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_direct(cx, input)
    }

    fn poll_flush_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush_direct(cx)
    }

    fn poll_shutdown_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown_direct(cx)
    }
}

// ---------------------------------------------------------------------------
// Vision stream (xtls-rprx-vision)
// ---------------------------------------------------------------------------

const READ_CHUNK_LEN: usize = 8 * 1024;
const TLS_CLIENT_HANDSHAKE_START: [u8; 2] = [0x16, 0x03];
const TLS_SERVER_HANDSHAKE_START: [u8; 3] = [0x16, 0x03, 0x03];
const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
const TLS_13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
const TLS_HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;
const TLS_HANDSHAKE_TYPE_SERVER_HELLO: u8 = 0x02;
const TLS_AES_128_CCM_8_SHA256: u16 = 0x1305;

/// Whether the bytes a stream has yet to return are a TCP socket's, unchanged.
///
/// A relay asks before each read. Once a stream answers [`RawRead::Socket`]
/// the relay may stop reading the stream and move the socket's bytes itself,
/// which on Linux it does in the kernel with `splice(2)`. The answer is
/// therefore a promise: nothing is buffered above the socket, and every later
/// read would have done nothing but hand the socket's bytes over.
#[cfg(target_os = "linux")]
pub enum RawRead<'a> {
    /// The stream decodes what it reads, and always will.
    Never,
    /// Bytes are still buffered above the socket, or the stream has not
    /// switched to it yet. Read once more, then ask again.
    NotYet,
    /// Everything left to read is still in this socket.
    Socket(&'a tokio::net::TcpStream),
}

/// A carrier stream Vision can unwrap to direct mode underneath.
///
/// `poll_read_direct` / `poll_write_direct` read/write the connection
/// beneath TLS or REALITY — the socket, or the chained carrier under
/// `proxySettings`. `release_record_alignment` tells the transport that
/// direct mode can never engage, so any record-boundary read alignment
/// kept for a lossless direct-mode unwrap can be dropped.
pub trait VisionStreamIo: AsyncRead + AsyncWrite + Unpin {
    fn release_record_alignment(&mut self) {}

    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>>;

    /// What [`poll_read_direct`](Self::poll_read_direct) reads from, when
    /// that is a bare TCP socket. Asking commits the stream to direct reads,
    /// as the first `poll_read_direct` does.
    #[cfg(target_os = "linux")]
    fn raw_read_direct(&mut self) -> RawRead<'_> {
        RawRead::Never
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>>;

    fn poll_flush_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(self, cx)
    }

    fn poll_shutdown_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(self, cx)
    }
}

impl VisionStreamIo for tokio::io::DuplexStream {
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

impl<T> VisionStreamIo for std::io::Cursor<T>
where
    std::io::Cursor<T>: AsyncRead + AsyncWrite + Unpin,
{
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

/// The boxed stream type the [`Outbound`] trait hands out also supports
/// direct mode as a plain passthrough. Transports with real direct-mode
/// support (TLS record alignment, socket splice) implement
/// [`VisionStreamIo`] on their own stream type and construct
/// [`VisionStream`] over it directly; this impl only covers the boxed
/// passthrough path.
impl VisionStreamIo for BoxedStream {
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

/// `xtls-rprx-vision`: Vision padding on the wire, direct mode once the
/// peer (or this side, for complete TLS application-data records) decides
/// the padding is done.
///
/// Each direction switches on its own. Until a direction switches, reads
/// stop at TLS record boundaries so the outer session never consumes the
/// cleartext that follows its last record; a flow without Vision, or one
/// that resolves to `End`, drops that alignment.
pub struct VisionStream<S> {
    inner: S,
    user_id: [u8; USER_ID_LEN],
    padding: VisionPadding,
    pending_write: BytesMut,
    pending_write_len: usize,
    pending_direct_write_mode: bool,
    pending_end_write_mode: bool,
    raw_read: BytesMut,
    decoded_read: BytesMut,
    inbound_user_id_seen: bool,
    padding_write_mode: bool,
    direct_write_mode: bool,
    padding_read_mode: bool,
    direct_read_mode: bool,
    inner_eof: bool,
    packets_to_filter: usize,
    enable_xtls: bool,
    is_tls12_or_above: bool,
    is_tls: bool,
    cipher: u16,
    remaining_server_hello: i32,
}

impl<S> VisionStream<S> {
    pub fn new(inner: S, user_id: [u8; USER_ID_LEN], seed: [u32; 4]) -> Self {
        Self {
            inner,
            user_id,
            padding: VisionPadding::new(user_id, seed),
            pending_write: BytesMut::new(),
            pending_write_len: 0,
            pending_direct_write_mode: false,
            pending_end_write_mode: false,
            raw_read: BytesMut::new(),
            decoded_read: BytesMut::new(),
            inbound_user_id_seen: false,
            padding_write_mode: true,
            direct_write_mode: false,
            padding_read_mode: true,
            direct_read_mode: false,
            inner_eof: false,
            packets_to_filter: 8,
            enable_xtls: false,
            is_tls12_or_above: false,
            is_tls: false,
            cipher: 0,
            remaining_server_hello: -1,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn queue_empty_padding_frame(&mut self) -> io::Result<()> {
        self.queue_padded_write(&[], VisionCommand::Continue, true)
    }

    fn fill_output(&mut self, output: &mut ReadBuf<'_>) -> bool {
        let len = cmp::min(output.remaining(), self.decoded_read.len());
        if len == 0 {
            return false;
        }

        output.put_slice(&self.decoded_read.split_to(len));
        true
    }

    fn queue_padded_write(
        &mut self,
        input: &[u8],
        command: VisionCommand,
        long_padding: bool,
    ) -> io::Result<()> {
        self.padding
            .pad_into_with_long_padding(input, command, long_padding, 0, &mut self.pending_write)
            .map_err(vision_to_io)
    }

    fn next_frame_len(&self) -> io::Result<Option<usize>> {
        let Some(offset) = self.next_frame_offset() else {
            return Ok(None);
        };

        if self.raw_read.len() < offset + HEADER_LEN {
            return Ok(None);
        }

        VisionCommand::try_from(self.raw_read[offset]).map_err(vision_to_io)?;
        let content_len =
            u16::from_be_bytes([self.raw_read[offset + 1], self.raw_read[offset + 2]]) as usize;
        let padding_len =
            u16::from_be_bytes([self.raw_read[offset + 3], self.raw_read[offset + 4]]) as usize;
        let frame_len = offset + HEADER_LEN + content_len + padding_len;

        if self.raw_read.len() < frame_len {
            return Ok(None);
        }

        Ok(Some(frame_len))
    }

    fn next_frame_offset(&self) -> Option<usize> {
        if self.raw_read.is_empty() {
            return None;
        }

        if self.inbound_user_id_seen {
            return Some(0);
        }

        if self.raw_read.len() < USER_ID_LEN {
            if self.user_id.starts_with(&self.raw_read) {
                return None;
            }

            return Some(0);
        }

        if self.raw_read[..USER_ID_LEN] == self.user_id {
            Some(USER_ID_LEN)
        } else {
            Some(0)
        }
    }

    /// Sniff the first packets for TLS: a ServerHello with a TLS 1.3
    /// supported_versions extension and a non-CCM8 cipher enables XTLS
    /// direct mode for later application-data records.
    fn filter_tls_packet(&mut self, packet: &[u8]) {
        if self.packets_to_filter == 0 || packet.is_empty() {
            return;
        }

        self.packets_to_filter -= 1;
        if packet.len() >= 6 {
            if packet[..TLS_SERVER_HANDSHAKE_START.len()] == TLS_SERVER_HANDSHAKE_START
                && packet[5] == TLS_HANDSHAKE_TYPE_SERVER_HELLO
            {
                self.remaining_server_hello =
                    (i32::from(packet[3]) << 8 | i32::from(packet[4])) + HEADER_LEN as i32;
                self.is_tls12_or_above = true;
                self.is_tls = true;
                if packet.len() >= 79 && self.remaining_server_hello >= 79 {
                    let session_id_len = packet[43] as usize;
                    let cipher_offset = 43 + session_id_len + 1;
                    if packet.len() >= cipher_offset + 2 {
                        self.cipher =
                            u16::from_be_bytes([packet[cipher_offset], packet[cipher_offset + 1]]);
                    }
                }
            } else if packet[..TLS_CLIENT_HANDSHAKE_START.len()] == TLS_CLIENT_HANDSHAKE_START
                && packet[5] == TLS_HANDSHAKE_TYPE_CLIENT_HELLO
            {
                self.is_tls = true;
            }
        }

        if self.remaining_server_hello > 0 {
            let end = cmp::min(self.remaining_server_hello as usize, packet.len());
            self.remaining_server_hello -= packet.len() as i32;
            if packet[..end]
                .windows(TLS_13_SUPPORTED_VERSIONS.len())
                .any(|window| window == TLS_13_SUPPORTED_VERSIONS)
            {
                if self.cipher != 0 && self.cipher != TLS_AES_128_CCM_8_SHA256 {
                    self.enable_xtls = true;
                }
                self.packets_to_filter = 0;
            } else if self.remaining_server_hello <= 0 {
                self.packets_to_filter = 0;
            }
        }
    }
}

impl<S> VisionStream<S>
where
    S: VisionStreamIo,
{
    fn decode_next_frame(&mut self) -> io::Result<bool> {
        let Some(frame_len) = self.next_frame_len()? else {
            return Ok(false);
        };

        let frame = self.raw_read.split_to(frame_len);
        let unpadded = unpad_vision_block(&frame, &self.user_id).map_err(vision_to_io)?;
        self.inbound_user_id_seen = true;
        let command = unpadded.command;
        self.filter_tls_packet(&unpadded.payload);
        self.decoded_read.extend_from_slice(&unpadded.payload);
        if matches!(command, VisionCommand::End | VisionCommand::Direct) {
            self.padding_read_mode = false;
            self.direct_read_mode = command == VisionCommand::Direct;
            self.decoded_read.extend_from_slice(&self.raw_read.split());
            if command == VisionCommand::End {
                // The peer will never switch this stream to direct mode; the
                // transport can stop aligning reads to TLS record boundaries.
                self.inner.release_record_alignment();
            }
        }

        Ok(true)
    }

    /// Whether the rest of the download is the carrier's socket: true once
    /// the peer sent `Direct` and everything decoded before it was read.
    #[cfg(target_os = "linux")]
    pub fn raw_read(&mut self) -> RawRead<'_> {
        if !self.decoded_read.is_empty() {
            return RawRead::NotYet;
        }
        if self.direct_read_mode {
            return self.inner.raw_read_direct();
        }
        if self.padding_read_mode {
            RawRead::NotYet
        } else {
            // `End`: the carrier's own session keeps decoding to the last byte.
            RawRead::Never
        }
    }

    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending_write.is_empty() {
            let written =
                ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending_write))?;
            if written == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write vision frame",
                )));
            }

            self.pending_write.advance(written);
        }

        if self.pending_direct_write_mode {
            ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
            self.padding_write_mode = false;
            self.direct_write_mode = true;
            self.pending_direct_write_mode = false;
        } else if self.pending_end_write_mode {
            self.padding_write_mode = false;
            self.pending_end_write_mode = false;
        }

        Poll::Ready(Ok(()))
    }
}

impl<S> AsyncRead for VisionStream<S>
where
    S: VisionStreamIo,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.fill_output(output) || output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.direct_read_mode {
            return Pin::new(&mut this.inner).poll_read_direct(cx, output);
        }
        if !this.padding_read_mode {
            return Pin::new(&mut this.inner).poll_read(cx, output);
        }

        loop {
            if this.decode_next_frame()? {
                if this.fill_output(output) || output.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                if this.direct_read_mode {
                    return Pin::new(&mut this.inner).poll_read_direct(cx, output);
                }
                if !this.padding_read_mode {
                    return Pin::new(&mut this.inner).poll_read(cx, output);
                }
                continue;
            }

            if this.inner_eof {
                return Poll::Ready(Ok(()));
            }

            let mut bytes = [0; READ_CHUNK_LEN];
            let mut read_buf = ReadBuf::new(&mut bytes);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        this.inner_eof = true;
                        if this.raw_read.is_empty() {
                            return Poll::Ready(Ok(()));
                        }

                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "incomplete vision frame",
                        )));
                    }

                    this.raw_read.extend_from_slice(filled);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S> AsyncWrite for VisionStream<S>
where
    S: VisionStreamIo,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if !this.pending_write.is_empty()
            || this.pending_direct_write_mode
            || this.pending_end_write_mode
        {
            ready!(this.poll_drain_pending(cx))?;
        }

        if this.pending_write_len != 0 {
            let accepted_len = this.pending_write_len;
            this.pending_write_len = 0;
            return Poll::Ready(Ok(accepted_len));
        }

        if this.direct_write_mode {
            return Pin::new(&mut this.inner).poll_write_direct(cx, input);
        }
        if !this.padding_write_mode {
            return Pin::new(&mut this.inner).poll_write(cx, input);
        }

        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let accepted_len = cmp::min(input.len(), MAX_CONTENT_LEN);
        let input = &input[..accepted_len];
        this.filter_tls_packet(input);
        if this.is_tls && is_complete_tls_application_data_records(input) {
            if this.enable_xtls {
                this.queue_padded_write(input, VisionCommand::Direct, true)?;
                this.pending_direct_write_mode = true;
            } else {
                this.queue_padded_write(input, VisionCommand::End, true)?;
                this.pending_end_write_mode = true;
            }
        } else if !this.is_tls12_or_above && this.packets_to_filter <= 1 {
            this.queue_padded_write(input, VisionCommand::End, this.is_tls)?;
            this.pending_end_write_mode = true;
        } else {
            this.queue_padded_write(input, VisionCommand::Continue, this.is_tls)?;
        }
        this.pending_write_len = accepted_len;

        ready!(this.poll_drain_pending(cx))?;

        let accepted_len = this.pending_write_len;
        this.pending_write_len = 0;
        Poll::Ready(Ok(accepted_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_pending(cx))?;
        if this.direct_write_mode {
            Pin::new(&mut this.inner).poll_flush_direct(cx)
        } else {
            Pin::new(&mut this.inner).poll_flush(cx)
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_pending(cx))?;
        if this.direct_write_mode {
            Pin::new(&mut this.inner).poll_shutdown_direct(cx)
        } else {
            Pin::new(&mut this.inner).poll_shutdown(cx)
        }
    }
}

fn vision_to_io(error: VisionError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn is_complete_tls_application_data_records(input: &[u8]) -> bool {
    let mut offset = 0;
    while offset < input.len() {
        if input.len() - offset < HEADER_LEN {
            return false;
        }
        if input[offset..offset + TLS_APPLICATION_DATA_START.len()] != TLS_APPLICATION_DATA_START {
            return false;
        }

        let record_len = u16::from_be_bytes([input[offset + 3], input[offset + 4]]) as usize;
        offset += HEADER_LEN;
        if input.len() - offset < record_len {
            return false;
        }
        offset += record_len;
    }

    !input.is_empty()
}

// ---------------------------------------------------------------------------
// Outbound
// ---------------------------------------------------------------------------

/// A configured VLESS outbound: one server, one user.
///
/// Construction validates the `flow` value, the server address and the
/// plaintext gate, so a bad profile fails at config time. `encrypted` says
/// whether the user's `encryption` field is anything but `none`/absent —
/// the encryption itself is applied by the core around this stream (see the
/// module docs), it is only the gate input here.
///
/// `testpre` (pre-connections) is recorded but owned by the core's
/// preconnect wave: it dials carrier connections ahead of requests.
pub struct VlessOutbound {
    tag: String,
    server: TargetAddr,
    port: u16,
    user_id: Uuid,
    flow: Option<String>,
    vision_seed: [u32; 4],
    pre_connections: u32,
    level: u32,
}

impl std::fmt::Debug for VlessOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The user id is a credential: never print it.
        f.debug_struct("VlessOutbound")
            .field("tag", &self.tag)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("flow", &self.flow)
            .field("vision_seed", &self.vision_seed)
            .field("pre_connections", &self.pre_connections)
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

impl VlessOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        port: u16,
        user_id: Uuid,
        flow: Option<String>,
        vision_seed: [u32; 4],
        pre_connections: u32,
        level: u32,
        security: CarrierSecurity,
        encrypted: bool,
    ) -> Result<Self, OutboundError> {
        validate_server_address("vless", &server)?;
        if port == 0 {
            return Err(OutboundError::InvalidServer {
                protocol: "vless",
                detail: "port must be nonzero".to_owned(),
            });
        }
        if let Some(flow) = flow.as_deref() {
            if !flow.is_empty() && !is_vision_flow(Some(flow)) {
                return Err(OutboundError::InvalidFlow {
                    protocol: "vless",
                    flow: flow.to_owned(),
                });
            }
        }
        check_plaintext_gate("vless", &server, security, encrypted)?;
        if pre_connections > 64 {
            return Err(OutboundError::InvalidServer {
                protocol: "vless",
                detail: "`testpre` holds at most 64 pre-connections".to_owned(),
            });
        }
        Ok(Self {
            tag: tag.into(),
            server,
            port,
            user_id,
            flow: flow.filter(|f| !f.is_empty()),
            vision_seed,
            pre_connections,
            level,
        })
    }

    pub fn server(&self) -> &TargetAddr {
        &self.server
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn user_id(&self) -> Uuid {
        self.user_id
    }

    pub fn flow(&self) -> Option<&str> {
        self.flow.as_deref()
    }

    pub fn is_vision(&self) -> bool {
        is_vision_flow(self.flow.as_deref())
    }

    pub fn vision_seed(&self) -> [u32; 4] {
        self.vision_seed
    }

    pub fn pre_connections(&self) -> u32 {
        self.pre_connections
    }

    pub fn level(&self) -> u32 {
        self.level
    }

    /// The Mux parent request: command Mux to `v1.mux.cool:9527`, carrying
    /// the user's flow. The core's Mux pool calls this, not [`Outbound::wrap`].
    pub fn mux_request(&self) -> VlessRequest {
        VlessRequest {
            user_id: self.user_id,
            command: VlessCommand::Mux,
            target: Target::new(
                TargetAddr::Domain(MUX_TARGET_DOMAIN.to_owned()),
                MUX_TARGET_PORT,
                Network::Tcp,
            ),
            flow: self.flow.clone(),
        }
    }

    /// Opens the Mux.Cool parent over an already-dialled carrier: the
    /// request carries command Mux to `v1.mux.cool:9527` and no
    /// destination — Mux frames carry each child's target. The core's
    /// Mux pool calls this, not [`Outbound::wrap`]. Mirrors
    /// [`Outbound::wrap`] except for the request: a Vision flow still
    /// gets its Vision stream (TCP mux on Vision is rejected at
    /// factory time by `check_mux`, but the UDP parent may be Vision).
    pub fn wrap_mux<'a>(
        &'a self,
        mut carrier: BoxedStream,
    ) -> Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send + 'a>> {
        Box::pin(async move {
            let request = self.mux_request();
            let header = Zeroizing::new(
                encode_request_header(&request)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
            );
            carrier.write_all(&header).await?;
            carrier.flush().await?;
            let response = VlessResponseStream::new(carrier);
            if self.is_vision() {
                let user_id = *self.user_id.as_bytes();
                let vision = VisionStream::new(response, user_id, self.vision_seed);
                Ok(Box::pin(vision) as BoxedStream)
            } else {
                Ok(Box::pin(response) as BoxedStream)
            }
        })
    }
}

impl Outbound for VlessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &'static str {
        "vless"
    }

    fn supports_mux(&self) -> bool {
        true
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn check_mux(&self, tcp_concurrency: i16) -> Result<(), OutboundError> {
        // The pinned VLESS inbound restricts a Vision account's Mux
        // connection to UDP children and drops the whole connection on the
        // first TCP child: with a Vision flow, TCP mux must be off.
        if self.is_vision() && tcp_concurrency >= 0 {
            return Err(OutboundError::MuxVision {
                protocol: "vless",
            });
        }
        Ok(())
    }

    fn wrap<'a>(
        &'a self,
        mut carrier: BoxedStream,
        target: &'a Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send + 'a>> {
        Box::pin(async move {
            let command = match target.network {
                Network::Tcp => VlessCommand::Tcp,
                Network::Udp => VlessCommand::Udp,
            };
            let request = VlessRequest {
                user_id: self.user_id,
                command,
                target: target.clone(),
                flow: self.flow.clone(),
            };
            let header = Zeroizing::new(
                encode_request_header(&request)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
            );
            carrier.write_all(&header).await?;
            carrier.flush().await?;
            let response = VlessResponseStream::new(carrier);
            if self.is_vision() {
                let user_id = *self.user_id.as_bytes();
                let vision = VisionStream::new(response, user_id, self.vision_seed);
                Ok(Box::pin(vision) as BoxedStream)
            } else {
                Ok(Box::pin(response) as BoxedStream)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn request_header_round_trips_for_tcp_and_mux() {
        let target = Target::new(TargetAddr::Domain("example.test".into()), 443, Network::Tcp);
        let header = encode_request_header(&VlessRequest {
            user_id: Uuid::nil(),
            command: VlessCommand::Tcp,
            target: target.clone(),
            flow: None,
        })
        .unwrap();
        // version | 16-byte id | zero addons | command | port | addr-type |
        // domain-len | domain
        assert_eq!(header[0], 0);
        assert_eq!(header[17], 0);
        assert_eq!(header[18], 1);
        assert_eq!(header[19..21], [0x01, 0xbb]);
        assert_eq!(header[21], 2);
        let mux = encode_request_header(&VlessRequest {
            user_id: Uuid::nil(),
            command: VlessCommand::Mux,
            target,
            flow: Some(VISION_FLOW.to_owned()),
        })
        .unwrap();
        assert_eq!(mux.len(), 1 + 16 + 1 + 18 + 1);
        assert_eq!(mux[18], 0x0a); // protobuf field 1, length-delimited
    }

    #[test]
    fn plaintext_public_server_is_rejected_at_construction() {
        let err = VlessOutbound::new(
            "v",
            TargetAddr::Domain("example.com".into()),
            443,
            Uuid::nil(),
            None,
            DEFAULT_VISION_SEED,
            0,
            0,
            CarrierSecurity::None,
            false,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            OutboundError::PlaintextPublicServer { protocol: "vless" }
        ));
        // Encryption lifts the gate; so does TLS.
        assert!(VlessOutbound::new(
            "v",
            TargetAddr::Domain("example.com".into()),
            443,
            Uuid::nil(),
            None,
            DEFAULT_VISION_SEED,
            0,
            0,
            CarrierSecurity::None,
            true,
        )
        .is_ok());
        // An unknown flow is rejected with its value.
        assert!(matches!(
            VlessOutbound::new(
                "v",
                TargetAddr::Domain("example.com".into()),
                443,
                Uuid::nil(),
                Some("xtls-rprx-something".into()),
                DEFAULT_VISION_SEED,
                0,
                0,
                CarrierSecurity::Tls,
                false,
            )
            .unwrap_err(),
            OutboundError::InvalidFlow { .. }
        ));
    }

    #[tokio::test]
    async fn reads_raw_bytes_after_direct_block() {
        let user_id = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f];
        let mut padding = VisionPadding::new(user_id, [0, 0, 0, 0]);
        let direct = padding
            .pad(BytesMut::from(&b"padded"[..]), VisionCommand::Direct, 0)
            .unwrap();
        let mut stream = VisionStream::new(
            std::io::Cursor::new([direct.to_vec(), b"raw".to_vec()].concat()),
            user_id,
            [0, 0, 0, 0],
        );
        let mut output = Vec::new();
        stream.read_to_end(&mut output).await.unwrap();
        assert_eq!(output, b"paddedraw");
    }

    #[tokio::test]
    async fn udp_packets_round_trip_through_the_reader() {
        let frame = encode_udp_packet(b"payload").unwrap();
        let mut reader = UdpResponseReader::default();
        let mut slice = frame.as_slice();
        let packet = reader.read_udp_packet(&mut slice).await.unwrap();
        assert_eq!(&packet[..], b"payload");
    }
}

//! Runtime data-path tests: flows through the live inbounds/outbounds.
//!
//! Restored by audit-1029 M11 (the old `runtime_data_path_tests.rs`
//! target was deleted and its coverage never replaced). Each area
//! lives in its own file under `runtime_data_path_tests/` and is
//! pulled in with `#[path]` includes, in the style of
//! `http_runtime_tests.rs`. The helpers below are shared by the
//! children (they reach them with `use super::*;`).
//!
//! Current coverage: UDP opens against a silent upstream give up
//! after the outbound level's `handshake` policy
//! (`udp_open_deadline.rs`).

use bytes::Bytes;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream, UdpSocket},
    time::{sleep, timeout, Instant as TokioInstant},
};
use xray_config::parse_xray_json;
use xray_core_rs::Core;
use xray_proxy::inbound::encode_socks5_udp_datagram;
use xray_routing::{Network as RoutingNetwork, Target, TargetAddr as RoutingTargetAddr};

#[path = "runtime_data_path_tests/udp_open_deadline.rs"]
mod udp_open_deadline;

/// No-auth SOCKS5 UDP ASSOCIATE to the core's inbound; returns the
/// relay address the association listens on.
async fn socks5_udp_associate(control: &mut TcpStream) -> SocketAddr {
    let local = control.local_addr().unwrap();
    let peer = control.peer_addr().unwrap().ip();
    xray_proxy::outbound::socks5_udp_associate(control, None, local, peer)
        .await
        .unwrap()
}

/// Builds one IPv4 UDP packet (IPv4 header + UDP header, with
/// internet checksums) carrying `payload`.
fn ipv4_udp_packet(
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut chunks = data.chunks_exact(2);
        for chunk in &mut chunks {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        if let Some(&last) = chunks.remainder().first() {
            sum += (last as u32) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }
    let total_len = 20 + 8 + payload.len();
    let mut packet = vec![0u8; total_len];
    // IPv4 header.
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[8] = 64; // TTL
    packet[9] = 17; // UDP
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    let ip_checksum = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    // UDP header.
    packet[20..22].copy_from_slice(&src_port.to_be_bytes());
    packet[22..24].copy_from_slice(&dst_port.to_be_bytes());
    packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    // UDP checksum over the pseudo-header + UDP header + payload.
    let mut pseudo = Vec::with_capacity(12 + 8 + payload.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    pseudo.extend_from_slice(&packet[20..28]);
    pseudo.extend_from_slice(payload);
    let udp_checksum = checksum(&pseudo);
    packet[26..28].copy_from_slice(&udp_checksum.to_be_bytes());
    packet[28..].copy_from_slice(payload);
    packet
}

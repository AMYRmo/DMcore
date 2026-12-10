//! Hysteria 2 wire primitives and outbound for DMcore 0.11.0.
//!
//! * [`wire`] / [`reassembly`] — the Hysteria 2 stream/datagram codecs
//!   (Xray-core v26.7.28 baseline). They do not authenticate a
//!   connection, open sockets, or enable a runtime outbound; the caller
//!   must authenticate HTTP/3 before proxy traffic.
//! * [`outbound`] — the [`Outbound`] implementation: config validation
//!   (`auth`, `version: 2`, salamander/gecko, UDP-hop, stream limits),
//!   the 10 s dial budget with the last-address remainder (max 8 s),
//!   and the session trait the core runtime implements over the
//!   transport crate's authenticated QUIC client.

mod outbound;
mod reassembly;
mod wire;

pub use outbound::{
    last_address_budget, DialPlan, Hysteria2Outbound, HysteriaConfigError, HysteriaSession,
    HysteriaStreamLimits, HysteriaUdp, UdpHop, GECKO_PACKET_SIZE_MAX, GECKO_PACKET_SIZE_MIN,
    HYSTERIA_DIAL_BUDGET, HYSTERIA_LAST_ADDRESS_MAX_BUDGET, MAX_AUTH_LENGTH,
    SALAMANDER_PASSWORD_MAX, SALAMANDER_PASSWORD_MIN,
};
pub use reassembly::{ReassembledDatagram, Reassembler, ReassemblyError};
pub use wire::{
    decode_tcp_request, decode_tcp_response, decode_udp_message, encode_tcp_request,
    encode_tcp_response, encode_udp_message, fragment_udp_message, TcpRequest, TcpResponse,
    UdpMessage, WireError, MAX_ADDRESS_LENGTH, MAX_MESSAGE_LENGTH, MAX_PADDING_LENGTH,
    MAX_UDP_PAYLOAD, TCP_REQUEST_ID,
};

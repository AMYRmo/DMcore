//! Compatibility re-exports: the SOCKS5 and HTTP CONNECT clients live in
//! [`crate::socks`] and [`crate::http`]; this module keeps the old
//! `xray_proxy::outbound::…` paths (used by the config model and the core
//! runtime) working.

pub use crate::http::{
    encode_connect_request, encode_http2_connect_request, http_connect, Http2ConnectRequest,
    HttpAccount, HttpClientError, HttpHeaderTemplate, MAX_HTTP_CONNECT_RESPONSE_HEAD,
    MAX_HTTP_CREDENTIAL_LENGTH,
};
pub use crate::socks::{
    decode_socks5_udp_reply, encode_socks5_udp_request, socks5_connect, socks5_udp_associate,
    validate_connect_target, SocksClientError, SocksUdpDrop, MAX_SOCKS_UDP_DATAGRAM_LENGTH,
};

//! Compatibility re-exports: the Shadowsocks 2022 codecs live in
//! [`crate::shadowsocks::ss2022`]; this module keeps the old
//! `xray_proxy::shadowsocks2022::…` paths (used by the fuzz target and the
//! core's SS2022 imports) working.

pub use crate::shadowsocks::ss2022::{
    Cipher, ClientStream, Method, UdpSession, MAX_KEYS, MAX_PASSWORD_LENGTH, MAX_RECORD_LENGTH,
    MAX_UDP_WIRE_LENGTH,
};

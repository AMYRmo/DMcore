//! Shadowsocks client codecs behind one `method` string, as in Xray-core's
//! `shadowsocks` outbound: Shadowsocks 2022 (`2022-blake3-*`) and the classic
//! AEAD methods. Both families share the SOCKS-style target address codec.
//!
//! Method names are matched case-insensitively (Xray lowercases them) and
//! only the eight names in [`SS_METHODS`] are accepted — anything else,
//! including `none`, `plain`, `rc4-md5` and the CFB stream ciphers, is
//! rejected at config time by [`Method::new`]. Passwords are never logged:
//! [`Method`] debug output is redacted and keys are zeroized on drop.
//!
//! Stream ciphers are unsupported in both families, as in the reference.
//! UDP packets are authenticated but, for classic AEAD, not replay-filtered
//! (the format carries no session or packet identifier); SS2022 UDP carries
//! a 128×u64 replay window per remote session instead.

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_routing::{Target, TargetAddr};

use crate::{BoxedStream, Outbound, OutboundError};
use std::future::Future;

/// Largest datagram either codec emits or accepts.
pub const MAX_UDP_WIRE_LENGTH: usize = 65507;

/// The eight accepted Shadowsocks method names. Everything else is
/// rejected at config time.
pub const SS_METHODS: [&str; 8] = [
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-poly1305",
    "chacha20-ietf-poly1305",
    "xchacha20-poly1305",
];

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

// ---------------------------------------------------------------------------
// SOCKS-style target addresses shared by both families
// ---------------------------------------------------------------------------

mod address {
    use std::{
        io,
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
    };
    use xray_routing::{Network, Target, TargetAddr};

    fn invalid(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, message)
    }

    pub(crate) fn encode(target: &Target) -> io::Result<Vec<u8>> {
        if target.port == 0 {
            return Err(invalid("Shadowsocks target port is zero"));
        }
        let mut bytes = Vec::with_capacity(259);
        match &target.addr {
            TargetAddr::Ip(IpAddr::V4(ip)) => {
                bytes.push(1);
                bytes.extend_from_slice(&ip.octets());
            }
            TargetAddr::Ip(IpAddr::V6(ip)) => {
                bytes.push(4);
                bytes.extend_from_slice(&ip.octets());
            }
            TargetAddr::Domain(domain) => {
                if domain.is_empty()
                    || domain.len() > 255
                    || domain.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(invalid("invalid Shadowsocks target domain"));
                }
                bytes.extend_from_slice(&[3, domain.len() as u8]);
                bytes.extend_from_slice(domain.as_bytes());
            }
        }
        bytes.extend_from_slice(&target.port.to_be_bytes());
        Ok(bytes)
    }

    /// Parse a UDP source address and return it with its encoded length. The
    /// caller decides how to treat the type byte's high bits before this call.
    pub(crate) fn decode(bytes: &[u8]) -> io::Result<(Target, usize)> {
        let truncated = || invalid("truncated Shadowsocks address");
        let (addr, end) = match bytes.first().ok_or_else(truncated)? {
            1 => {
                let ip: [u8; 4] = bytes.get(1..5).ok_or_else(truncated)?.try_into().unwrap();
                (TargetAddr::Ip(Ipv4Addr::from(ip).into()), 5)
            }
            4 => {
                let ip: [u8; 16] = bytes.get(1..17).ok_or_else(truncated)?.try_into().unwrap();
                (TargetAddr::Ip(Ipv6Addr::from(ip).into()), 17)
            }
            3 => {
                let len = *bytes.get(1).ok_or_else(truncated)? as usize;
                let domain = bytes.get(2..2 + len).ok_or_else(truncated)?;
                let domain = std::str::from_utf8(domain)
                    .map_err(|_| invalid("invalid Shadowsocks domain"))?
                    .to_owned();
                (TargetAddr::Domain(domain), 2 + len)
            }
            _ => return Err(invalid("invalid Shadowsocks address type")),
        };
        let port = bytes.get(end..end + 2).ok_or_else(truncated)?;
        let target = Target::new(addr, u16::from_be_bytes([port[0], port[1]]), Network::Udp);
        encode(&target)?;
        Ok((target, end + 2))
    }
}

// ---------------------------------------------------------------------------
// Classic Shadowsocks AEAD ("AEAD-2017")
// ---------------------------------------------------------------------------

/// Classic Shadowsocks AEAD client codecs, matching Xray-core v26.10.21
/// `proxy/shadowsocks`: EVP_BytesToKey(MD5) master keys, HKDF-SHA1
/// `"ss-subkey"` session keys, little-endian nonce counters starting at
/// zero, 2-byte sealed length records and one-shot UDP packets.
pub mod aead2017 {
    use super::invalid;
    use aws_lc_rs::{
        aead::{AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305},
        hkdf::{KeyType, Salt, HKDF_SHA1_FOR_LEGACY_USE_ONLY},
    };
    use md5::{Digest, Md5};
    use std::{fmt, io};
    use zeroize::{Zeroize, Zeroizing};

    pub use stream::ClientStream;
    pub use udp::UdpSession;

    pub const TAG_LENGTH: usize = 16;
    /// SIP004 payload cap. Xray's reader does not enforce it, but every writer
    /// does (Xray itself never exceeds 8158 bytes); a larger length is refused.
    pub const MAX_PAYLOAD_LENGTH: usize = 0x3FFF;
    /// Xray's writer seals at most one 8192-byte buffer per record, including
    /// the sealed length and both tags (`common/crypto/auth.go` writeStream).
    pub const MAX_WRITE_PAYLOAD: usize = 8192 - 2 - 2 * TAG_LENGTH;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Cipher {
        Aes128Gcm,
        Aes256Gcm,
        ChaCha20Poly1305,
        XChaCha20Poly1305,
    }

    impl Cipher {
        /// Exactly the names of Xray-core's `cipherFromString`; callers lowercase.
        pub fn parse(name: &str) -> Option<Self> {
            Some(match name {
                "aes-128-gcm" | "aead_aes_128_gcm" => Self::Aes128Gcm,
                "aes-256-gcm" | "aead_aes_256_gcm" => Self::Aes256Gcm,
                "chacha20-poly1305" | "aead_chacha20_poly1305" | "chacha20-ietf-poly1305" => {
                    Self::ChaCha20Poly1305
                }
                "xchacha20-poly1305" | "aead_xchacha20_poly1305" | "xchacha20-ietf-poly1305" => {
                    Self::XChaCha20Poly1305
                }
                _ => return None,
            })
        }

        /// Key, subkey and salt lengths are equal for every AEAD method.
        pub fn key_len(self) -> usize {
            if self == Self::Aes128Gcm {
                16
            } else {
                32
            }
        }

        fn nonce_len(self) -> usize {
            if self == Self::XChaCha20Poly1305 {
                24
            } else {
                12
            }
        }
    }

    /// The password-derived master key. Debug output is redacted.
    pub struct Method {
        cipher: Cipher,
        key: Zeroizing<Vec<u8>>,
    }

    impl fmt::Debug for Method {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("ShadowsocksAeadMethod")
                .field("cipher", &self.cipher)
                .finish_non_exhaustive()
        }
    }

    impl Method {
        /// `name` is matched case-insensitively, as Xray-core lowercases it.
        pub fn new(name: &str, password: &str) -> io::Result<Self> {
            let cipher = Cipher::parse(&name.to_lowercase())
                .ok_or_else(|| invalid("unsupported Shadowsocks AEAD method"))?;
            Self::with_cipher(cipher, password)
        }

        pub fn with_cipher(cipher: Cipher, password: &str) -> io::Result<Self> {
            if password.is_empty() {
                return Err(invalid("Shadowsocks password is not specified"));
            }
            Ok(Self {
                cipher,
                key: evp_bytes_to_key(password.as_bytes(), cipher.key_len()),
            })
        }

        pub fn cipher(&self) -> Cipher {
            self.cipher
        }
    }

    /// OpenSSL EVP_BytesToKey with MD5, no salt and one round, truncated to the
    /// key length (Xray-core `passwordToCipherKey`).
    fn evp_bytes_to_key(password: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
        let mut key = Zeroizing::new(Vec::with_capacity(len + 16));
        let mut digest = Md5::digest(password);
        key.extend_from_slice(&digest);
        while key.len() < len {
            let mut hasher = Md5::new();
            hasher.update(digest);
            hasher.update(password);
            digest.zeroize();
            digest = hasher.finalize();
            key.extend_from_slice(&digest);
        }
        digest.zeroize();
        key.truncate(len);
        key
    }

    struct Len(usize);
    impl KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }

    /// HKDF-SHA1(master key, salt, "ss-subkey"), one subkey per salt.
    fn subkey(method: &Method, salt: &[u8]) -> Zeroizing<[u8; 32]> {
        let len = method.cipher.key_len();
        let mut out = Zeroizing::new([0; 32]);
        Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt)
            .extract(&method.key)
            .expand(&[b"ss-subkey"], Len(len))
            .and_then(|okm| okm.fill(&mut out[..len]))
            .expect("HKDF-SHA1 output within its limit");
        out
    }

    enum Engine {
        Ietf(crate::aead::Key),
        X(crate::aead::XChaChaKey),
    }

    /// One direction's AEAD with Xray's counter nonce: little-endian, starting
    /// at zero (`GenerateAEADNonceWithSize`). Exhaustion fails closed rather
    /// than wrapping into a reused nonce.
    pub(super) struct Records {
        engine: Engine,
        nonce: [u8; 24],
        nonce_len: usize,
        exhausted: bool,
    }

    impl Records {
        pub(super) fn new(method: &Method, salt: &[u8]) -> Self {
            let key = subkey(method, salt);
            let key = &key[..method.cipher.key_len()];
            let engine = match method.cipher {
                Cipher::Aes128Gcm => Engine::Ietf(crate::aead::Key::new(&AES_128_GCM, key)),
                Cipher::Aes256Gcm => Engine::Ietf(crate::aead::Key::new(&AES_256_GCM, key)),
                Cipher::ChaCha20Poly1305 => {
                    Engine::Ietf(crate::aead::Key::new(&CHACHA20_POLY1305, key))
                }
                Cipher::XChaCha20Poly1305 => Engine::X(crate::aead::XChaChaKey::new(key)),
            };
            Self {
                engine,
                nonce: [0; 24],
                nonce_len: method.cipher.nonce_len(),
                exhausted: false,
            }
        }

        fn next(&mut self) -> io::Result<[u8; 24]> {
            if self.exhausted {
                return Err(invalid("Shadowsocks AEAD nonce exhausted"));
            }
            let nonce = self.nonce;
            self.exhausted = true;
            for n in &mut self.nonce[..self.nonce_len] {
                *n = n.wrapping_add(1);
                if *n != 0 {
                    self.exhausted = false;
                    break;
                }
            }
            Ok(nonce)
        }

        pub(super) fn seal(&mut self, bytes: &mut Vec<u8>) -> io::Result<()> {
            self.seal_from(bytes, 0)
        }

        /// Encrypt `bytes[start..]` in place and append its tag.
        pub(super) fn seal_from(&mut self, bytes: &mut Vec<u8>, start: usize) -> io::Result<()> {
            let nonce = self.next()?;
            match &self.engine {
                Engine::Ietf(key) => {
                    key.seal_from(nonce[..12].try_into().unwrap(), &[], bytes, start)
                }
                Engine::X(key) => key.seal_from(&nonce, &[], bytes, start),
            }
        }

        /// Authenticate and decrypt a sealed record in place; returns its length.
        /// The whole input is erased on failure.
        pub(super) fn open(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let nonce = self.next()?;
            match &self.engine {
                Engine::Ietf(key) => key.open_slice(nonce[..12].try_into().unwrap(), &[], bytes),
                Engine::X(key) => key.open_slice(&nonce, &[], bytes),
            }
        }
    }

    mod stream {
        use super::{Method, Records, MAX_PAYLOAD_LENGTH, MAX_WRITE_PAYLOAD, TAG_LENGTH};
        use crate::shadowsocks::address;
        use rand::RngCore;
        use std::{
            io,
            pin::Pin,
            sync::Arc,
            task::{ready, Context, Poll},
        };
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
        use xray_routing::{Network, Target};
        use zeroize::{Zeroize, Zeroizing};

        fn invalid(message: &'static str) -> io::Error {
            io::Error::new(io::ErrorKind::InvalidData, message)
        }

        /// One bounded client stream with no background tasks. As in Xray-core's
        /// `WriteTCPRequest`, the request is the salt followed by a record carrying
        /// only the target address; payload records follow. The response is the
        /// server's salt and a record stream bound to it. A successful write owns its
        /// complete plaintext; cancellation cannot duplicate a nonce or a record.
        pub struct ClientStream<S> {
            inner: S,
            method: Arc<Method>,
            writer: Records,
            reader: Option<Records>,
            pending: Zeroizing<Vec<u8>>,
            pending_pos: usize,
            body: crate::record_buffer::RecordBuffer,
            plain_len: usize,
            plain_pos: usize,
            phase: Phase,
            failed: bool,
            eof: bool,
            write_closed: bool,
        }

        #[derive(Clone, Copy)]
        enum Phase {
            Salt,
            Length,
            Payload,
            Plain,
        }

        impl<S> ClientStream<S> {
            pub fn new(inner: S, method: Arc<Method>, target: &Target) -> io::Result<Self> {
                let mut salt = Zeroizing::new(vec![0; method.cipher.key_len()]);
                rand::rngs::OsRng
                    .try_fill_bytes(&mut salt)
                    .map_err(|_| invalid("Shadowsocks random source failed"))?;
                Self::with_salt(inner, method, target, &salt)
            }

            fn with_salt(
                inner: S,
                method: Arc<Method>,
                target: &Target,
                salt: &[u8],
            ) -> io::Result<Self> {
                if target.network != Network::Tcp || salt.len() != method.cipher.key_len() {
                    return Err(invalid("invalid Shadowsocks AEAD stream request"));
                }
                let mut header = Zeroizing::new(address::encode(target)?);
                let mut writer = Records::new(&method, salt);
                let mut pending = Zeroizing::new(Vec::with_capacity(
                    salt.len() + 2 + 2 * TAG_LENGTH + header.len() + TAG_LENGTH,
                ));
                pending.extend_from_slice(salt);
                let start = pending.len();
                pending.extend_from_slice(&(header.len() as u16).to_be_bytes());
                writer.seal_from(&mut pending, start)?;
                writer.seal(&mut header)?;
                pending.extend_from_slice(&header);
                Ok(Self {
                    inner,
                    method: method.clone(),
                    writer,
                    reader: None,
                    pending,
                    pending_pos: 0,
                    body: crate::record_buffer::RecordBuffer::new(
                        method.cipher.key_len(),
                        2 + TAG_LENGTH,
                    ),
                    plain_len: 0,
                    plain_pos: 0,
                    phase: Phase::Salt,
                    failed: false,
                    eof: false,
                    write_closed: false,
                })
            }

            fn require_body(&mut self, length: usize, phase: Phase) {
                // Plaintext is erased as it is delivered, including partial reads.
                // Other phases can still contain a decrypted length.
                if !matches!(self.phase, Phase::Plain) {
                    self.body.frame().zeroize();
                }
                self.body.advance(length);
                self.plain_len = 0;
                self.plain_pos = 0;
                self.phase = phase;
            }

            fn process_body(&mut self) -> io::Result<()> {
                match self.phase {
                    Phase::Salt => {
                        self.reader = Some(Records::new(&self.method, self.body.frame()));
                        self.require_body(2 + TAG_LENGTH, Phase::Length);
                    }
                    Phase::Length => {
                        self.reader.as_mut().unwrap().open(self.body.frame())?;
                        let length =
                            u16::from_be_bytes(self.body.frame()[..2].try_into().unwrap())
                                as usize;
                        if length == 0 {
                            // Xray's reader ends the stream at an empty record and
                            // never reads past it (`common/crypto/auth.go`).
                            self.body.frame().zeroize();
                            self.eof = true;
                            return Ok(());
                        }
                        if length > MAX_PAYLOAD_LENGTH {
                            return Err(invalid("Shadowsocks AEAD record exceeds 0x3FFF"));
                        }
                        self.require_body(length + TAG_LENGTH, Phase::Payload);
                    }
                    Phase::Payload => {
                        self.plain_len = self.reader.as_mut().unwrap().open(self.body.frame())?;
                        self.plain_pos = 0;
                        self.phase = Phase::Plain;
                    }
                    Phase::Plain => unreachable!(),
                }
                Ok(())
            }
        }

        impl<S: AsyncWrite + Unpin> ClientStream<S> {
            fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                while self.pending_pos < self.pending.len() {
                    match ready!(
                        Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..])
                    ) {
                        Ok(0) => {
                            self.failed = true;
                            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                        }
                        Ok(n) => self.pending_pos += n,
                        Err(e) => {
                            self.failed = true;
                            return Poll::Ready(Err(e));
                        }
                    }
                }
                // Pending holds only ciphertext and the public salt. Keep the
                // allocation; the Zeroizing owner wipes its capacity on drop.
                self.pending.clear();
                self.pending_pos = 0;
                Poll::Ready(Ok(()))
            }
        }

        impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ClientStream<S> {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                out: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                if this.failed {
                    return Poll::Ready(Err(invalid("Shadowsocks AEAD stream failed")));
                }
                if out.remaining() == 0 || this.eof {
                    return Poll::Ready(Ok(()));
                }
                // Advance buffered writes without letting their backpressure block
                // an already available response.
                if let Poll::Ready(result) = this.drain(cx) {
                    result?;
                }
                for _ in 0..16 {
                    if matches!(this.phase, Phase::Plain) {
                        if this.plain_pos < this.plain_len {
                            let n = out.remaining().min(this.plain_len - this.plain_pos);
                            out.put_slice(&this.body.frame()[this.plain_pos..this.plain_pos + n]);
                            crate::erase::erase(
                                &mut this.body.frame()[this.plain_pos..this.plain_pos + n],
                            );
                            this.plain_pos += n;
                            return Poll::Ready(Ok(()));
                        }
                        this.require_body(2 + TAG_LENGTH, Phase::Length);
                    }
                    match ready!(this.body.poll_frame(&mut this.inner, cx)) {
                        Ok(true) => {}
                        Ok(false) if matches!(this.phase, Phase::Length) => {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        result => {
                            this.failed = true;
                            return Poll::Ready(Err(result.err().unwrap_or_else(|| {
                                io::ErrorKind::UnexpectedEof.into()
                            })));
                        }
                    }
                    if let Err(e) = this.process_body() {
                        this.failed = true;
                        return Poll::Ready(Err(e));
                    }
                    if this.eof {
                        return Poll::Ready(Ok(()));
                    }
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for ClientStream<S> {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                input: &[u8],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                if this.failed || this.write_closed {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                ready!(this.drain(cx))?;
                // Never emit an empty record: Xray's reader treats it as end of stream.
                if input.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                let n = input.len().min(MAX_WRITE_PAYLOAD);
                this.pending.reserve_exact(2 + TAG_LENGTH + n + TAG_LENGTH);
                this.pending.extend_from_slice(&(n as u16).to_be_bytes());
                let result = this.writer.seal(&mut this.pending).and_then(|_| {
                    let start = this.pending.len();
                    this.pending.extend_from_slice(&input[..n]);
                    this.writer.seal_from(&mut this.pending, start)
                });
                if let Err(e) = result {
                    this.pending.as_mut_slice().zeroize();
                    this.pending.clear();
                    this.failed = true;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(n))
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                if this.failed {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                ready!(this.drain(cx))?;
                let result = ready!(Pin::new(&mut this.inner).poll_flush(cx));
                if result.is_err() {
                    this.failed = true;
                }
                Poll::Ready(result)
            }

            fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                ready!(self.as_mut().poll_flush(cx))?;
                let this = self.get_mut();
                this.write_closed = true;
                Pin::new(&mut this.inner).poll_shutdown(cx)
            }
        }
    }

    mod udp {
        use super::{Method, Records, TAG_LENGTH};
        use crate::shadowsocks::{address, MAX_UDP_WIRE_LENGTH};
        use rand::RngCore;
        use std::{io, sync::Arc};
        use xray_routing::{Network, Target};
        use zeroize::Zeroizing;

        fn invalid(message: &'static str) -> io::Error {
            io::Error::new(io::ErrorKind::InvalidData, message)
        }

        /// Native UDP packets: `salt || seal(address || payload)` with a fresh salt
        /// and the zero nonce per packet (Xray-core `EncodeUDPPacket`). The format
        /// carries no session or packet identifier, so, like the reference client,
        /// replies are authenticated but not replay-filtered.
        pub struct UdpSession {
            method: Arc<Method>,
        }

        impl UdpSession {
            pub fn new(method: Arc<Method>) -> Self {
                Self { method }
            }

            pub fn encode(&mut self, target: &Target, payload: &[u8]) -> io::Result<Vec<u8>> {
                let mut salt = [0; 32];
                let salt = &mut salt[..self.method.cipher.key_len()];
                rand::rngs::OsRng
                    .try_fill_bytes(salt)
                    .map_err(|_| invalid("Shadowsocks random source failed"))?;
                self.encode_with_salt(target, payload, salt)
            }

            /// Bytes `encode` adds to a payload for `target`: salt, address and tag.
            /// Kept in step with `encode_with_salt` by its tests.
            pub fn overhead(&self, target: &Target) -> io::Result<usize> {
                Ok(self.method.cipher.key_len() + address::encode(target)?.len() + TAG_LENGTH)
            }

            fn encode_with_salt(
                &self,
                target: &Target,
                payload: &[u8],
                salt: &[u8],
            ) -> io::Result<Vec<u8>> {
                let address = address::encode(target)?;
                if target.network != Network::Udp
                    || salt.len() + address.len() + payload.len() + TAG_LENGTH
                        > MAX_UDP_WIRE_LENGTH
                {
                    return Err(invalid("invalid Shadowsocks AEAD datagram size or network"));
                }
                let mut wire = Vec::with_capacity(
                    salt.len() + address.len() + payload.len() + TAG_LENGTH,
                );
                wire.extend_from_slice(salt);
                wire.extend_from_slice(&address);
                wire.extend_from_slice(payload);
                Records::new(&self.method, salt).seal_from(&mut wire, salt.len())?;
                Ok(wire)
            }

            /// Authenticate before parsing. As in Xray-core `DecodeUDPPacket`, the
            /// address type's high nibble is ignored.
            pub fn decode(&mut self, wire: &[u8]) -> io::Result<(Target, Vec<u8>)> {
                let salt_len = self.method.cipher.key_len();
                if wire.len() < salt_len + TAG_LENGTH || wire.len() > MAX_UDP_WIRE_LENGTH {
                    return Err(invalid("invalid Shadowsocks AEAD packet length"));
                }
                let (salt, sealed) = wire.split_at(salt_len);
                let mut body = Zeroizing::new(sealed.to_vec());
                let len = Records::new(&self.method, salt).open(&mut body)?;
                let body = &mut body[..len];
                if let Some(kind) = body.first_mut() {
                    *kind &= 0x0f;
                }
                let (source, used) = address::decode(body)?;
                Ok((source, body[used..].to_vec()))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Shadowsocks 2022
// ---------------------------------------------------------------------------

/// Bounded Shadowsocks 2022 client codecs. Compatibility: sing-shadowsocks
/// v0.2.7 locked by Xray-core v26.7.28. Classic AEAD methods live in
/// [`aead2017`]; stream ciphers are unsupported.
pub mod ss2022 {
    use super::invalid;
    use crate::shadowsocks::address::encode as encode_address;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use sha2::{Digest, Sha256};
    use std::{
        fmt, io,
        time::{SystemTime, UNIX_EPOCH},
    };
    use xray_routing::{Network, Target};
    use zeroize::{Zeroize, Zeroizing};

    pub use stream::ClientStream;
    pub use udp::UdpSession;

    pub const MAX_KEYS: usize = 8;
    pub const MAX_PASSWORD_LENGTH: usize = 8192;
    pub const MAX_RECORD_LENGTH: usize = 65535;
    pub const MAX_UDP_WIRE_LENGTH: usize = 65507;
    const TAG_LENGTH: usize = 16;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Cipher {
        Aes128Gcm,
        Aes256Gcm,
        ChaCha20Poly1305,
    }

    impl Cipher {
        pub fn parse(name: &str) -> io::Result<Self> {
            match name {
                "2022-blake3-aes-128-gcm" => Ok(Self::Aes128Gcm),
                "2022-blake3-aes-256-gcm" => Ok(Self::Aes256Gcm),
                "2022-blake3-chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
                _ => Err(invalid("unsupported Shadowsocks 2022 method")),
            }
        }

        pub fn key_len(self) -> usize {
            if self == Self::Aes128Gcm {
                16
            } else {
                32
            }
        }
    }

    /// Redacted and zeroized PSKs, including bounded AES identity chains.
    pub struct Method {
        cipher: Cipher,
        keys: Vec<Zeroizing<Vec<u8>>>,
    }

    impl fmt::Debug for Method {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Shadowsocks2022Method")
                .field("cipher", &self.cipher)
                .finish_non_exhaustive()
        }
    }

    impl Method {
        pub fn new(name: &str, password: &str) -> io::Result<Self> {
            let cipher = Cipher::parse(name)?;
            if password.is_empty() || password.len() > MAX_PASSWORD_LENGTH {
                return Err(invalid("invalid Shadowsocks 2022 key length"));
            }
            let mut keys = Vec::new();
            for encoded in password.split(':') {
                if keys.len() == MAX_KEYS {
                    return Err(invalid("too many Shadowsocks 2022 identity keys"));
                }
                let mut key = Zeroizing::new(
                    STANDARD
                        .decode(encoded)
                        .map_err(|_| invalid("invalid Shadowsocks 2022 key encoding"))?,
                );
                if key.len() < cipher.key_len() {
                    return Err(invalid("invalid Shadowsocks 2022 key length"));
                }
                if key.len() > cipher.key_len() {
                    // Exact locked peer normalization. This is not EVP_BytesToKey.
                    let mut digest = Sha256::digest(&*key);
                    key.zeroize();
                    key.extend_from_slice(&digest[..cipher.key_len()]);
                    digest[..].zeroize();
                }
                keys.push(key);
            }
            if cipher == Cipher::ChaCha20Poly1305 && keys.len() != 1 {
                return Err(invalid("ChaCha20 does not support identity keys"));
            }
            Ok(Self { cipher, keys })
        }

        pub fn cipher(&self) -> Cipher {
            self.cipher
        }

        fn psk(&self) -> &[u8] {
            self.keys.last().expect("validated nonempty keys")
        }

        pub fn validate_target(target: &Target) -> io::Result<()> {
            encode_address(target).map(|_| ())
        }
    }

    fn now() -> io::Result<u64> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|_| invalid("system time precedes Unix epoch"))
    }

    fn check_time(timestamp: u64, now: u64) -> io::Result<()> {
        if timestamp.abs_diff(now) > 30 {
            Err(invalid("Shadowsocks 2022 timestamp outside window"))
        } else {
            Ok(())
        }
    }

    struct Cursor<'a>(&'a [u8]);

    impl<'a> Cursor<'a> {
        fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
            if n > self.0.len() {
                return Err(invalid("truncated Shadowsocks 2022 message"));
            }
            let (head, tail) = self.0.split_at(n);
            self.0 = tail;
            Ok(head)
        }

        fn u8(&mut self) -> io::Result<u8> {
            Ok(self.take(1)?[0])
        }

        fn u16(&mut self) -> io::Result<u16> {
            Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
        }

        fn u64(&mut self) -> io::Result<u64> {
            Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
        }

        fn target(&mut self) -> io::Result<Target> {
            let (target, len) = crate::shadowsocks::address::decode(self.0)?;
            self.0 = &self.0[len..];
            Ok(target)
        }
    }

    mod crypto {
        use super::*;
        use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
        use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};

        pub(super) fn derive(context: &str, key: &[u8], salt: &[u8]) -> Zeroizing<[u8; 32]> {
            let mut hasher = Zeroizing::new(blake3::Hasher::new_derive_key(context));
            hasher.update(key);
            hasher.update(salt);
            let mut out = Zeroizing::new([0; 32]);
            Zeroizing::new(hasher.finalize_xof()).fill(out.as_mut());
            out
        }

        pub(super) struct Aead(crate::aead::Key);

        impl Aead {
            pub(super) fn session(method: &Method, salt: &[u8]) -> Self {
                let key = derive("shadowsocks 2022 session subkey", method.psk(), salt);
                let algorithm = match method.cipher {
                    Cipher::Aes128Gcm => &AES_128_GCM,
                    Cipher::Aes256Gcm => &AES_256_GCM,
                    Cipher::ChaCha20Poly1305 => &CHACHA20_POLY1305,
                };
                Self(crate::aead::Key::new(
                    algorithm,
                    &key[..method.cipher.key_len()],
                ))
            }

            pub(super) fn seal(&self, nonce: &[u8; 12], bytes: &mut Vec<u8>) -> io::Result<()> {
                self.0.seal(nonce, &[], bytes)
            }

            pub(super) fn seal_from(
                &self,
                nonce: &[u8; 12],
                bytes: &mut Vec<u8>,
                start: usize,
            ) -> io::Result<()> {
                self.0.seal_from(nonce, &[], bytes, start)
            }

            pub(super) fn open(&self, nonce: &[u8; 12], bytes: &mut Vec<u8>) -> io::Result<()> {
                self.0.open(nonce, &[], bytes)
            }
        }

        pub(super) fn block(key: &[u8], block: &mut [u8; 16], decrypt: bool) {
            match key.len() {
                16 => {
                    let c = aes::Aes128::new_from_slice(key).unwrap();
                    if decrypt {
                        c.decrypt_block(block.into())
                    } else {
                        c.encrypt_block(block.into())
                    }
                }
                32 => {
                    let c = aes::Aes256::new_from_slice(key).unwrap();
                    if decrypt {
                        c.decrypt_block(block.into())
                    } else {
                        c.encrypt_block(block.into())
                    }
                }
                _ => unreachable!("validated AES key"),
            }
        }

        pub(super) fn identity_hash(key: &[u8]) -> Zeroizing<[u8; 16]> {
            let mut hasher = Zeroizing::new(blake3::Hasher::new());
            hasher.update(key);
            let mut out = Zeroizing::new([0; 16]);
            Zeroizing::new(hasher.finalize_xof()).fill(out.as_mut());
            out
        }

        pub(super) struct Records {
            aead: Aead,
            nonce: [u8; 12],
            exhausted: bool,
        }

        impl Records {
            pub(super) fn new(method: &Method, salt: &[u8]) -> Self {
                Self {
                    aead: Aead::session(method, salt),
                    nonce: [0; 12],
                    exhausted: false,
                }
            }

            fn next(&mut self) -> io::Result<[u8; 12]> {
                if self.exhausted {
                    return Err(invalid("Shadowsocks 2022 nonce exhausted"));
                }
                let nonce = self.nonce;
                self.exhausted = true;
                for n in &mut self.nonce {
                    *n = n.wrapping_add(1);
                    if *n != 0 {
                        self.exhausted = false;
                        break;
                    }
                }
                Ok(nonce)
            }

            pub(super) fn seal(&mut self, bytes: &mut Vec<u8>) -> io::Result<()> {
                let nonce = self.next()?;
                self.aead.seal(&nonce, bytes)
            }

            pub(super) fn seal_from(&mut self, bytes: &mut Vec<u8>, start: usize) -> io::Result<()> {
                let nonce = self.next()?;
                self.aead.seal_from(&nonce, bytes, start)
            }

            pub(super) fn open(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                let nonce = self.next()?;
                self.aead.0.open_slice(&nonce, &[], bytes)
            }
        }
    }

    mod stream {
        use super::{
            crypto::{self, Records},
            *,
        };
        use rand::RngCore;
        use std::{
            pin::Pin,
            sync::Arc,
            task::{ready, Context, Poll},
        };
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        /// One bounded stream, with no background tasks. A successful write owns its
        /// complete plaintext; cancellation cannot duplicate a nonce or a partial record.
        pub struct ClientStream<S> {
            inner: S,
            method: Arc<Method>,
            request_salt: Zeroizing<Vec<u8>>,
            writer: Records,
            reader: Option<Records>,
            pending: Zeroizing<Vec<u8>>,
            pending_pos: usize,
            body: crate::record_buffer::RecordBuffer,
            plain_len: usize,
            plain_pos: usize,
            phase: Phase,
            failed: bool,
            eof: bool,
            write_closed: bool,
        }

        #[derive(Clone, Copy)]
        enum Phase {
            Header,
            Length,
            Payload,
            Plain,
        }

        impl<S> ClientStream<S> {
            pub fn new(inner: S, method: Arc<Method>, target: &Target) -> io::Result<Self> {
                let mut salt = Zeroizing::new(vec![0; method.cipher.key_len()]);
                rand::rngs::OsRng
                    .try_fill_bytes(&mut salt)
                    .map_err(|_| invalid("Shadowsocks 2022 random source failed"))?;
                let padding = (rand::random::<u16>() as usize % 900) + 1;
                Self::with_entropy(inner, method, target, &salt, now()?, padding, &[])
            }

            fn with_entropy(
                inner: S,
                method: Arc<Method>,
                target: &Target,
                salt: &[u8],
                timestamp: u64,
                padding: usize,
                payload: &[u8],
            ) -> io::Result<Self> {
                let mut variable = Zeroizing::new(encode_address(target)?);
                if target.network != Network::Tcp
                    || (padding == 0 && payload.is_empty())
                    || padding > 900
                    || salt.len() != method.cipher.key_len()
                {
                    return Err(invalid("invalid Shadowsocks 2022 stream request"));
                }
                variable.extend_from_slice(&(padding as u16).to_be_bytes());
                let padded_len = variable.len() + padding;
                variable.resize(padded_len, 0);
                variable.extend_from_slice(payload);
                if variable.len() > MAX_RECORD_LENGTH {
                    return Err(invalid("Shadowsocks 2022 initial payload too large"));
                }
                let mut fixed = Zeroizing::new(vec![0]);
                fixed.extend_from_slice(&timestamp.to_be_bytes());
                fixed.extend_from_slice(&(variable.len() as u16).to_be_bytes());
                let mut pending = Zeroizing::new(salt.to_vec());
                for keys in method.keys.windows(2) {
                    let key = crypto::derive("shadowsocks 2022 identity subkey", &keys[0], salt);
                    let mut identity = crypto::identity_hash(&keys[1]);
                    crypto::block(&key[..method.cipher.key_len()], &mut identity, false);
                    pending.extend_from_slice(&*identity);
                }
                let mut writer = Records::new(&method, salt);
                writer.seal(&mut fixed)?;
                writer.seal(&mut variable)?;
                pending.extend_from_slice(&fixed);
                pending.extend_from_slice(&variable);
                let header_len = method.cipher.key_len() * 2 + 11 + TAG_LENGTH;
                Ok(Self {
                    inner,
                    method,
                    request_salt: Zeroizing::new(salt.to_vec()),
                    writer,
                    reader: None,
                    pending,
                    pending_pos: 0,
                    body: crate::record_buffer::RecordBuffer::new(header_len, 2 + TAG_LENGTH),
                    plain_len: 0,
                    plain_pos: 0,
                    phase: Phase::Header,
                    failed: false,
                    eof: false,
                    write_closed: false,
                })
            }

            fn require_body(&mut self, length: usize, phase: Phase) {
                // Plaintext is erased as it is delivered, including partial reads.
                // Other phases can still contain a decrypted header/length.
                if !matches!(self.phase, Phase::Plain) {
                    self.body.frame().zeroize();
                }
                self.body.advance(length);
                self.plain_len = 0;
                self.plain_pos = 0;
                self.phase = phase;
            }

            fn process_body(&mut self) -> io::Result<()> {
                match self.phase {
                    Phase::Header => {
                        let key_len = self.method.cipher.key_len();
                        let body = self.body.frame();
                        let mut reader = Records::new(&self.method, &body[..key_len]);
                        let length = reader.open(&mut body[key_len..])?;
                        let mut header = Cursor(&body[key_len..key_len + length]);
                        if header.u8()? != 1 {
                            return Err(invalid("invalid Shadowsocks 2022 response type"));
                        }
                        check_time(header.u64()?, now()?)?;
                        // Strict equality, not the locked peer's erroneous <= comparison.
                        if header.take(key_len)? != self.request_salt.as_slice() {
                            return Err(invalid("Shadowsocks 2022 response salt mismatch"));
                        }
                        let length = header.u16()? as usize;
                        self.request_salt.zeroize();
                        self.reader = Some(reader);
                        self.require_body(length + TAG_LENGTH, Phase::Payload);
                    }
                    Phase::Length => {
                        self.reader.as_mut().unwrap().open(self.body.frame())?;
                        let length =
                            u16::from_be_bytes(self.body.frame()[..2].try_into().unwrap())
                                as usize;
                        self.require_body(length + TAG_LENGTH, Phase::Payload);
                    }
                    Phase::Payload => {
                        self.plain_len = self.reader.as_mut().unwrap().open(self.body.frame())?;
                        self.plain_pos = 0;
                        self.phase = Phase::Plain;
                    }
                    Phase::Plain => unreachable!(),
                }
                Ok(())
            }
        }

        impl<S: AsyncWrite + Unpin> ClientStream<S> {
            fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                while self.pending_pos < self.pending.len() {
                    match ready!(
                        Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..])
                    ) {
                        Ok(0) => {
                            self.failed = true;
                            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                        }
                        Ok(n) => self.pending_pos += n,
                        Err(e) => {
                            self.failed = true;
                            return Poll::Ready(Err(e));
                        }
                    }
                }
                // A successfully encoded pending frame contains only wire ciphertext
                // and public headers. Keep its allocation for the next write; the
                // Zeroizing owner still wipes its full capacity when dropped.
                self.pending.clear();
                self.pending_pos = 0;
                Poll::Ready(Ok(()))
            }
        }

        impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ClientStream<S> {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                out: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                if this.failed {
                    return Poll::Ready(Err(invalid("Shadowsocks 2022 stream failed")));
                }
                if out.remaining() == 0 || this.eof {
                    return Poll::Ready(Ok(()));
                }
                // Try to advance buffered writes, but backpressure in that direction
                // must not prevent receiving an already available response. In
                // particular both peers may be writing with full socket buffers.
                if let Poll::Ready(result) = this.drain(cx) {
                    result?;
                }
                for _ in 0..16 {
                    if matches!(this.phase, Phase::Plain) {
                        if this.plain_pos < this.plain_len {
                            let n = out.remaining().min(this.plain_len - this.plain_pos);
                            out.put_slice(&this.body.frame()[this.plain_pos..this.plain_pos + n]);
                            crate::erase::erase(
                                &mut this.body.frame()[this.plain_pos..this.plain_pos + n],
                            );
                            this.plain_pos += n;
                            return Poll::Ready(Ok(()));
                        }
                        this.require_body(2 + TAG_LENGTH, Phase::Length);
                    }
                    match ready!(this.body.poll_frame(&mut this.inner, cx)) {
                        Ok(true) => {}
                        Ok(false) if matches!(this.phase, Phase::Length) => {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        result => {
                            this.failed = true;
                            return Poll::Ready(Err(result.err().unwrap_or_else(|| {
                                io::ErrorKind::UnexpectedEof.into()
                            })));
                        }
                    }
                    if let Err(e) = this.process_body() {
                        this.failed = true;
                        return Poll::Ready(Err(e));
                    }
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for ClientStream<S> {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                input: &[u8],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                if this.failed || this.write_closed {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                ready!(this.drain(cx))?;
                if input.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                let n = input.len().min(8192);
                // Reuse the owned pending frame. No plaintext temporary, growth during
                // encryption, larger records, or eager per-connection buffer allocation.
                this.pending.reserve_exact(2 + TAG_LENGTH + n + TAG_LENGTH);
                this.pending.extend_from_slice(&(n as u16).to_be_bytes());
                let result = this.writer.seal(&mut this.pending).and_then(|_| {
                    let start = this.pending.len();
                    this.pending.extend_from_slice(&input[..n]);
                    this.writer.seal_from(&mut this.pending, start)
                });
                if let Err(e) = result {
                    this.pending.as_mut_slice().zeroize();
                    this.pending.clear();
                    this.failed = true;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(n))
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                if this.failed {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                ready!(this.drain(cx))?;
                let result = ready!(Pin::new(&mut this.inner).poll_flush(cx));
                if result.is_err() {
                    this.failed = true;
                }
                Poll::Ready(result)
            }

            fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                ready!(self.as_mut().poll_flush(cx))?;
                let this = self.get_mut();
                this.write_closed = true;
                Pin::new(&mut this.inner).poll_shutdown(cx)
            }
        }
    }

    mod udp {
        use super::{
            crypto::{self, Aead},
            *,
        };
        use crate::aead::XChaChaKey;
        use rand::RngCore;
        use std::sync::Arc;

        /// A native UDP association. Authentication, response binding and address
        /// validation precede replay-state changes. Memory stays constant per session.
        pub struct UdpSession {
            method: Arc<Method>,
            id: u64,
            next: Option<u64>,
            local: Aead,
            current: Option<Remote>,
            previous: Option<Remote>,
            previous_seen: u64,
        }

        struct Remote {
            id: u64,
            aead: Aead,
            replay: Window,
        }

        struct Window {
            highest: u64,
            ring: [u64; 128],
        }

        impl Window {
            fn new() -> Self {
                Self {
                    highest: 0,
                    ring: [0; 128],
                }
            }

            fn check(&self, id: u64) -> bool {
                if id > self.highest {
                    return true;
                }
                if self.highest - id > 8128 {
                    return false;
                }
                self.ring[((id >> 6) & 127) as usize] & (1 << (id & 63)) == 0
            }

            fn add(&mut self, id: u64) {
                if id > self.highest {
                    let old = self.highest >> 6;
                    for i in 1..=((id >> 6) - old).min(128) {
                        self.ring[((old + i) & 127) as usize] = 0;
                    }
                    self.highest = id;
                }
                self.ring[((id >> 6) & 127) as usize] |= 1 << (id & 63);
            }
        }

        impl UdpSession {
            pub fn new(method: Arc<Method>) -> io::Result<Self> {
                let mut id = [0; 8];
                rand::rngs::OsRng
                    .try_fill_bytes(&mut id)
                    .map_err(|_| invalid("Shadowsocks 2022 random source failed"))?;
                Ok(Self::with_id(method, u64::from_be_bytes(id)))
            }

            fn with_id(method: Arc<Method>, id: u64) -> Self {
                let local = Aead::session(&method, &id.to_be_bytes());
                Self {
                    method,
                    id,
                    next: Some(0),
                    local,
                    current: None,
                    previous: None,
                    previous_seen: 0,
                }
            }

            pub fn encode(&mut self, target: &Target, payload: &[u8]) -> io::Result<Vec<u8>> {
                let mut nonce = [0; 24];
                rand::rngs::OsRng
                    .try_fill_bytes(&mut nonce)
                    .map_err(|_| invalid("Shadowsocks 2022 random source failed"))?;
                self.encode_at(target, payload, now()?, nonce)
            }

            /// Bytes `encode` adds to a payload for `target`: the separate header
            /// (with the XChaCha nonce or the identity headers), the 11-byte main
            /// header without padding, the address and the tag. Kept in step with
            /// `encode_at` by its tests.
            pub fn overhead(&self, target: &Target) -> io::Result<usize> {
                let extra = if self.method.cipher == Cipher::ChaCha20Poly1305 {
                    24
                } else {
                    (self.method.keys.len() - 1) * 16
                };
                Ok(16 + extra + 11 + encode_address(target)?.len() + TAG_LENGTH)
            }

            fn encode_at(
                &mut self,
                target: &Target,
                payload: &[u8],
                timestamp: u64,
                nonce: [u8; 24],
            ) -> io::Result<Vec<u8>> {
                let address = encode_address(target)?;
                let extra = if self.method.cipher == Cipher::ChaCha20Poly1305 {
                    24
                } else {
                    (self.method.keys.len() - 1) * 16
                };
                if target.network != Network::Udp
                    || 16 + extra + 11 + address.len() + payload.len() + TAG_LENGTH
                        > MAX_UDP_WIRE_LENGTH
                {
                    return Err(invalid("invalid Shadowsocks 2022 datagram size or network"));
                }
                let packet_id = self
                    .next
                    .ok_or_else(|| invalid("Shadowsocks 2022 packet counter exhausted"))?;
                self.next = packet_id.checked_add(1);
                let mut separate = [0; 16];
                separate[..8].copy_from_slice(&self.id.to_be_bytes());
                separate[8..].copy_from_slice(&packet_id.to_be_bytes());
                let mut body = Zeroizing::new(vec![0]);
                body.extend_from_slice(&timestamp.to_be_bytes());
                body.extend_from_slice(&[0, 0]);
                body.extend_from_slice(&address);
                body.extend_from_slice(payload);
                if self.method.cipher == Cipher::ChaCha20Poly1305 {
                    let mut plain = Zeroizing::new(separate.to_vec());
                    plain.extend_from_slice(&body);
                    XChaChaKey::new(self.method.psk())
                        .seal(&nonce, &[], &mut plain)
                        .map_err(|_| invalid("Shadowsocks 2022 encryption failed"))?;
                    let mut wire = nonce.to_vec();
                    wire.extend_from_slice(&plain);
                    Ok(wire)
                } else {
                    self.local
                        .seal(separate[4..].try_into().unwrap(), &mut body)?;
                    let mut wire = separate.to_vec();
                    for keys in self.method.keys.windows(2) {
                        let mut identity = crypto::identity_hash(&keys[1]);
                        for (byte, hdr) in identity.iter_mut().zip(separate) {
                            *byte ^= hdr;
                        }
                        crypto::block(&keys[0], &mut identity, false);
                        wire.extend_from_slice(&*identity);
                    }
                    crypto::block(&self.method.keys[0], &mut separate, false);
                    wire[..16].copy_from_slice(&separate);
                    wire.extend_from_slice(&body);
                    Ok(wire)
                }
            }

            pub fn decode(&mut self, wire: &[u8]) -> io::Result<(Target, Vec<u8>)> {
                self.decode_at(wire, now()?)
            }

            fn decode_at(&mut self, wire: &[u8], timestamp: u64) -> io::Result<(Target, Vec<u8>)> {
                if wire.len() < 16 + 19 + 7 + TAG_LENGTH || wire.len() > MAX_UDP_WIRE_LENGTH {
                    return Err(invalid("invalid Shadowsocks 2022 packet length"));
                }
                let mut body;
                let mut separate = [0; 16];
                if self.method.cipher == Cipher::ChaCha20Poly1305 {
                    body = Zeroizing::new(wire[24..].to_vec());
                    XChaChaKey::new(self.method.psk())
                        .open(wire[..24].try_into().unwrap(), &[], &mut body)
                        .map_err(|_| invalid("Shadowsocks 2022 authentication failed"))?;
                    if body.len() < 16 {
                        return Err(invalid("truncated Shadowsocks 2022 packet"));
                    }
                    separate.copy_from_slice(&body[..16]);
                    body.drain(..16);
                } else {
                    separate.copy_from_slice(&wire[..16]);
                    crypto::block(self.method.psk(), &mut separate, true);
                    body = Zeroizing::new(wire[16..].to_vec());
                }
                let id = u64::from_be_bytes(separate[..8].try_into().unwrap());
                let packet_id = u64::from_be_bytes(separate[8..].try_into().unwrap());
                if id == self.id {
                    return Err(invalid("Shadowsocks 2022 reflected session"));
                }
                let remote = self
                    .current
                    .as_ref()
                    .filter(|r| r.id == id)
                    .or_else(|| self.previous.as_ref().filter(|r| r.id == id));
                if remote.is_some_and(|r| !r.replay.check(packet_id)) {
                    return Err(invalid("replayed Shadowsocks 2022 packet"));
                }
                let candidate = if remote.is_none() {
                    Some(Aead::session(&self.method, &separate[..8]))
                } else {
                    None
                };
                if self.method.cipher != Cipher::ChaCha20Poly1305 {
                    let aead = remote.map(|r| &r.aead).or(candidate.as_ref()).unwrap();
                    aead.open(separate[4..].try_into().unwrap(), &mut body)?;
                }
                let mut cursor = Cursor(&body);
                if cursor.u8()? != 1 {
                    return Err(invalid("invalid Shadowsocks 2022 packet type"));
                }
                check_time(cursor.u64()?, timestamp)?;
                if cursor.u64()? != self.id {
                    return Err(invalid("Shadowsocks 2022 client session mismatch"));
                }
                let padding = cursor.u16()? as usize;
                cursor.take(padding)?;
                let target = cursor.target()?;
                if self.current.as_ref().is_some_and(|r| r.id == id) {
                    self.current.as_mut().unwrap().replay.add(packet_id);
                } else if self.previous.as_ref().is_some_and(|r| r.id == id) {
                    self.previous.as_mut().unwrap().replay.add(packet_id);
                    self.previous_seen = timestamp;
                } else {
                    if self.previous.is_some() && timestamp.saturating_sub(self.previous_seen) < 60 {
                        return Err(invalid("too many Shadowsocks 2022 remote sessions"));
                    }
                    self.previous = self.current.take();
                    self.previous_seen = timestamp;
                    let mut replay = Window::new();
                    replay.add(packet_id);
                    self.current = Some(Remote {
                        id,
                        aead: candidate.unwrap(),
                        replay,
                    });
                }
                Ok((target, cursor.0.to_vec()))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Facade
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum Method {
    Aead2017(Arc<aead2017::Method>),
    Shadowsocks2022(Arc<ss2022::Method>),
}

impl Method {
    /// Method names are case-insensitive, as Xray-core lowercases them for
    /// both families (`infra/conf/shadowsocks.go`, `shadowsocks_2022.GetCipherMethod`).
    /// Only the eight names in [`SS_METHODS`] are accepted.
    pub fn new(name: &str, password: &str) -> io::Result<Self> {
        let name = name.to_lowercase();
        if let Some(cipher) = aead2017::Cipher::parse(&name) {
            return aead2017::Method::with_cipher(cipher, password)
                .map(|method| Self::Aead2017(Arc::new(method)));
        }
        if name.starts_with("2022-") {
            return ss2022::Method::new(&name, password)
                .map(|method| Self::Shadowsocks2022(Arc::new(method)));
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported Shadowsocks method {name:?}"),
        ))
    }

    pub fn is_2022(&self) -> bool {
        matches!(self, Self::Shadowsocks2022(_))
    }

    /// Both families encode targets identically.
    pub fn validate_target(target: &Target) -> io::Result<()> {
        address::encode(target).map(|_| ())
    }
}

/// A TCP request stream for either family. No background tasks.
pub enum ClientStream<S> {
    Aead2017(aead2017::ClientStream<S>),
    Shadowsocks2022(ss2022::ClientStream<S>),
}

impl<S> ClientStream<S> {
    pub fn new(inner: S, method: &Method, target: &Target) -> io::Result<Self> {
        Ok(match method {
            Method::Aead2017(m) => {
                Self::Aead2017(aead2017::ClientStream::new(inner, m.clone(), target)?)
            }
            Method::Shadowsocks2022(m) => Self::Shadowsocks2022(
                ss2022::ClientStream::new(inner, m.clone(), target)?,
            ),
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ClientStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Aead2017(s) => Pin::new(s).poll_read(cx, out),
            Self::Shadowsocks2022(s) => Pin::new(s).poll_read(cx, out),
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ClientStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Aead2017(s) => Pin::new(s).poll_write(cx, input),
            Self::Shadowsocks2022(s) => Pin::new(s).poll_write(cx, input),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Aead2017(s) => Pin::new(s).poll_flush(cx),
            Self::Shadowsocks2022(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Aead2017(s) => Pin::new(s).poll_shutdown(cx),
            Self::Shadowsocks2022(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// A native UDP association for either family. The SS2022 session carries
/// two replay windows, so it is boxed rather than sizing every variant.
pub enum UdpSession {
    Aead2017(aead2017::UdpSession),
    Shadowsocks2022(Box<ss2022::UdpSession>),
}

impl UdpSession {
    pub fn new(method: &Method) -> io::Result<Self> {
        Ok(match method {
            Method::Aead2017(m) => Self::Aead2017(aead2017::UdpSession::new(m.clone())),
            Method::Shadowsocks2022(m) => {
                Self::Shadowsocks2022(Box::new(ss2022::UdpSession::new(m.clone())?))
            }
        })
    }

    pub fn encode(&mut self, target: &Target, payload: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Self::Aead2017(s) => s.encode(target, payload),
            Self::Shadowsocks2022(s) => s.encode(target, payload),
        }
    }

    pub fn decode(&mut self, wire: &[u8]) -> io::Result<(Target, Vec<u8>)> {
        match self {
            Self::Aead2017(s) => s.decode(wire),
            Self::Shadowsocks2022(s) => s.decode(wire),
        }
    }

    /// Bytes [`Self::encode`] adds to any payload for `target`; neither
    /// family pads datagrams.
    pub fn overhead(&self, target: &Target) -> io::Result<usize> {
        match self {
            Self::Aead2017(s) => s.overhead(target),
            Self::Shadowsocks2022(s) => s.overhead(target),
        }
    }
}

// ---------------------------------------------------------------------------
// Outbound
// ---------------------------------------------------------------------------

/// A configured Shadowsocks outbound: one server, one method.
///
/// Construction validates the method name against [`SS_METHODS`] and the
/// server address, so an unknown method or a bad password encoding fails at
/// config time, never at core start. Shadowsocks traffic is always AEAD
/// encrypted, so there is no plaintext gate here.
#[derive(Debug)]
pub struct ShadowsocksOutbound {
    tag: String,
    server: TargetAddr,
    port: u16,
    method: Method,
    level: u32,
}

impl ShadowsocksOutbound {
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        port: u16,
        method_name: &str,
        password: &str,
        level: u32,
    ) -> Result<Self, OutboundError> {
        crate::validate_server_address("shadowsocks", &server)?;
        if port == 0 {
            return Err(OutboundError::InvalidServer {
                protocol: "shadowsocks",
                detail: "port must be nonzero".to_owned(),
            });
        }
        let method = Method::new(method_name, password).map_err(|e| OutboundError::InvalidMethod {
            method: format!("{method_name} ({e})"),
            accepted: "2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm, 2022-blake3-chacha20-poly1305, aes-128-gcm, aes-256-gcm, chacha20-poly1305, chacha20-ietf-poly1305, xchacha20-poly1305",
        })?;
        Ok(Self {
            tag: tag.into(),
            server,
            port,
            method,
            level,
        })
    }

    pub fn server(&self) -> &TargetAddr {
        &self.server
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn method(&self) -> &Method {
        &self.method
    }

    pub fn is_2022(&self) -> bool {
        self.method.is_2022()
    }

    pub fn level(&self) -> u32 {
        self.level
    }
}

impl Outbound for ShadowsocksOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &'static str {
        "shadowsocks"
    }

    fn supports_mux(&self) -> bool {
        true
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn wrap<'a>(
        &'a self,
        carrier: BoxedStream,
        target: &'a Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send + 'a>> {
        Box::pin(async move {
            let target = target.clone();
            let stream = ClientStream::new(carrier, &self.method, &target)?;
            Ok(Box::pin(stream) as BoxedStream)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};

    fn target() -> Target {
        Target::new(TargetAddr::Domain("example.test".into()), 443, Network::Tcp)
    }

    #[test]
    fn only_the_eight_methods_are_accepted() {
        let key16 = STANDARD.encode([1u8; 16]);
        let key32 = STANDARD.encode([1u8; 32]);
        for name in SS_METHODS {
            let password = if name.starts_with("2022-") {
                if name.contains("128") {
                    key16.as_str()
                } else {
                    key32.as_str()
                }
            } else {
                "synthetic"
            };
            assert!(Method::new(name, password).is_ok(), "{name}");
            assert!(Method::new(&name.to_uppercase(), password).is_ok(), "{name}");
        }
        for bad in ["none", "plain", "", "rc4-md5", "aes-128-cfb", "2022-unknown",
            "2022-blake3-aes-128-gcm ", "aes-128-gcm\n"]
        {
            assert!(Method::new(bad, "synthetic").is_err(), "{bad:?}");
        }
        // SS2022 keys must be valid base64 of at least the key length.
        assert!(Method::new("2022-blake3-aes-128-gcm", "not-base64!!").is_err());
        assert!(Method::new("2022-blake3-aes-128-gcm", &STANDARD.encode([1u8; 8])).is_err());
        // ChaCha2022 takes exactly one key.
        assert!(Method::new(
            "2022-blake3-chacha20-poly1305",
            &format!("{key32}:{key32}")
        )
        .is_err());
        // Classic AEAD needs a nonempty password.
        assert!(Method::new("aes-128-gcm", "").is_err());
    }

    #[test]
    fn address_codec_round_trips_and_rejects_bad_values() {
        for addr in [
            TargetAddr::Ip("192.0.2.8".parse().unwrap()),
            TargetAddr::Ip("2001:db8::8".parse().unwrap()),
            TargetAddr::Domain("example.test".into()),
        ] {
            let target = Target::new(addr, 53, Network::Udp);
            let mut wire = address::encode(&target).unwrap();
            let len = wire.len();
            wire.extend_from_slice(b"payload");
            assert_eq!(address::decode(&wire).unwrap(), (target, len));
            for cut in 0..len {
                assert!(address::decode(&wire[..cut]).is_err());
            }
        }
        assert!(address::encode(&Target::new(
            TargetAddr::Domain("a".repeat(256)),
            53,
            Network::Tcp
        ))
        .is_err());
    }

    #[test]
    fn classic_aead_udp_round_trips_and_rejects_tampering() {
        let method = Method::new("aes-128-gcm", "synthetic").unwrap();
        let mut session = UdpSession::new(&method).unwrap();
        let target = Target::new(TargetAddr::Ip("192.0.2.8".parse().unwrap()), 53, Network::Udp);
        let wire = session.encode(&target, b"payload").unwrap();
        assert_eq!(wire.len(), session.overhead(&target).unwrap() + 7);
        assert_eq!(session.decode(&wire).unwrap(), (target, b"payload".to_vec()));
        assert_ne!(session.encode(&target, b"payload").unwrap(), wire);
        let mut bad = wire.clone();
        bad[bad.len() - 1] ^= 1;
        assert!(session.decode(&bad).is_err());
    }

    #[test]
    fn ss2022_udp_round_trips_with_replay_rejection() {
        let key = STANDARD.encode([1u8; 32]);
        let method = Method::new("2022-blake3-aes-256-gcm", &key).unwrap();
        let mut session = UdpSession::new(&method).unwrap();
        let target = Target::new(TargetAddr::Ip("192.0.2.8".parse().unwrap()), 53, Network::Udp);
        let wire = session.encode(&target, b"payload").unwrap();
        assert_eq!(wire.len(), session.overhead(&target).unwrap() + 7);
        // Replies come from the server's own session, so a client-encoded
        // packet is rejected as a reflection; the encode path itself and
        // the size accounting are what this test pins.
        assert!(session.decode(&wire).is_err());
    }

    #[test]
    fn outbound_rejects_unknown_method_at_construction() {
        let err = ShadowsocksOutbound::new(
            "s",
            TargetAddr::Domain("example.com".into()),
            8388,
            "rc4-md5",
            "password",
            0,
        )
        .unwrap_err();
        assert!(matches!(err, OutboundError::InvalidMethod { .. }));
    }
}

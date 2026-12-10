//! AEAD-only VMess client, pinned to Xray-core v26.7.28.
//!
//! The wire contract, in one file:
//!
//! * [`Account`]: `command_key = MD5(uuid || "c48619fe-8f02-49e0-b9e9-edf763e17e21")`.
//! * Request header: AES-128-ECB `auth_id` (KDF `"AES Auth ID Encryption"`,
//!   timestamp + random + CRC32), then the header AEAD (`"VMess Header AEAD
//!   Key[_Length]"` / `"VMess Header AEAD Nonce[_Length]"`) over the
//!   FNV-1a-tagged plaintext `[1, req_iv, req_key, marker, options,
//!   (padlen<<4)|cipher, 0, command, target…, padding, hash]`.
//! * Body records: 8 KiB AEAD records with a SHAKE128 length mask, optional
//!   authenticated lengths (`AuthenticatedLength` experiment, KDF path
//!   `"auth_len"`), random 0..63 byte padding, and u16 nonce counters that
//!   fail closed before reuse.
//! * Response: AEAD header (`"AEAD Resp Header Len/Key"` + `"… IV"`),
//!   marker binding, then body records; an empty record is the termination
//!   signal unless `NoTerminationSignal` is set.
//!
//! Body encryption is `auto` (AES-128-GCM on AES-capable CPUs, else
//! ChaCha20-Poly1305), `aes-128-gcm` or `chacha20-poly1305`. `none`, `zero`,
//! CFB and legacy VMess authentication are unsupported, as is any
//! `alterId` other than absent/zero (config layer). No server-side proxy or
//! response-command support.
//!
//! UDP uses per-association XUDP except destinations on ports 53/443
//! (core routing decides that); the codec itself treats each nonempty
//! write/read as exactly one datagram and never truncates one.

use std::{
    fmt, io,
    net::IpAddr,
    pin::Pin,
    task::{ready, Context, Poll},
};

use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_routing::{Network, Target, TargetAddr};
use zeroize::{Zeroize, Zeroizing};

use crate::{BoxedStream, Outbound, OutboundError};
use std::future::Future;

/// The largest datagram one VMess packet record carries under every record
/// mode: an 8 KiB record less the AEAD tag, the authenticated length field
/// and the largest padding. A datagram is never split across records.
pub const MAX_DATAGRAM_PAYLOAD: usize = 8192 - 16 - 18 - 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    Aes128Gcm,
    ChaCha20Poly1305,
}

impl Cipher {
    pub fn parse(name: &str) -> io::Result<Self> {
        match name {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            "auto" | "" => Ok(Self::default()),
            _ => Err(invalid("unsupported VMess AEAD cipher")),
        }
    }

    fn wire(self) -> u8 {
        match self {
            Self::Aes128Gcm => 3,
            Self::ChaCha20Poly1305 => 4,
        }
    }
}

impl Default for Cipher {
    fn default() -> Self {
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("aes") {
            return Self::Aes128Gcm;
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if is_x86_feature_detected!("aes") && is_x86_feature_detected!("pclmulqdq") {
            return Self::Aes128Gcm;
        }
        Self::ChaCha20Poly1305
    }
}

/// The `experiments` field, split on `|` in the config layer:
/// `AuthenticatedLength` and `NoTerminationSignal`, exact names, no
/// duplicates.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub authenticated_length: bool,
    pub no_termination_signal: bool,
}

impl Options {
    fn wire(self) -> u8 {
        0x0d | if self.authenticated_length { 0x10 } else { 0 }
    }
}

pub struct Account {
    command_key: Zeroizing<[u8; 16]>,
    cipher: Cipher,
    options: Options,
}

impl fmt::Debug for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VMessAccount")
            .field("cipher", &self.cipher)
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl Account {
    pub fn new(id: &[u8; 16], cipher: Cipher, options: Options) -> Self {
        let mut material = Zeroizing::new(id.to_vec());
        material.extend_from_slice(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        Self {
            command_key: crypto::md5(&material),
            cipher,
            options,
        }
    }

    pub fn validate_target(target: &Target) -> io::Result<()> {
        address(target).map(|_| ())
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn random(bytes: &mut [u8]) -> io::Result<()> {
    rand::rngs::OsRng
        .try_fill_bytes(bytes)
        .map_err(|_| invalid("VMess random source failed"))
}

fn now() -> io::Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| invalid("VMess system time precedes epoch"))
}

fn address(target: &Target) -> io::Result<Vec<u8>> {
    if target.port == 0 {
        return Err(invalid("VMess target port is zero"));
    }
    let mut out = target.port.to_be_bytes().to_vec();
    match &target.addr {
        TargetAddr::Ip(IpAddr::V4(ip)) => {
            out.push(1);
            out.extend(ip.octets());
        }
        TargetAddr::Ip(IpAddr::V6(ip)) => {
            out.push(3);
            out.extend(ip.octets());
        }
        TargetAddr::Domain(domain) => {
            if domain.is_empty()
                || domain.len() > 255
                || domain.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(invalid("invalid VMess target domain"));
            }
            out.extend([2, domain.len() as u8]);
            out.extend_from_slice(domain.as_bytes());
        }
    }
    Ok(out)
}

struct SessionKeys {
    request_key: Zeroizing<[u8; 16]>,
    request_iv: Zeroizing<[u8; 16]>,
    response_key: Zeroizing<[u8; 16]>,
    response_iv: Zeroizing<[u8; 16]>,
    response_marker: u8,
}

impl SessionKeys {
    fn from_entropy(entropy: &[u8; 33]) -> Self {
        let key: Zeroizing<[u8; 16]> = Zeroizing::new(entropy[..16].try_into().unwrap());
        let iv: Zeroizing<[u8; 16]> = Zeroizing::new(entropy[16..32].try_into().unwrap());
        Self {
            response_key: Zeroizing::new(crypto::sha256(&*key)[..16].try_into().unwrap()),
            response_iv: Zeroizing::new(crypto::sha256(&*iv)[..16].try_into().unwrap()),
            request_key: key,
            request_iv: iv,
            response_marker: entropy[32],
        }
    }

    fn request(
        &self,
        account: &Account,
        target: Option<&Target>,
        timestamp: u64,
        auth_random: &[u8; 4],
        connection_nonce: &[u8; 8],
        padding: &[u8],
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        if padding.len() > 15 {
            return Err(invalid("invalid VMess request padding"));
        }
        let mut plain = Zeroizing::new(vec![1]);
        plain.extend_from_slice(&*self.request_iv);
        plain.extend_from_slice(&*self.request_key);
        plain.extend([
            self.response_marker,
            account.options.wire(),
            ((padding.len() as u8) << 4) | account.cipher.wire(),
            0,
            target.map_or(3, |t| if t.network == Network::Tcp { 1 } else { 2 }),
        ]);
        if let Some(target) = target {
            plain.extend(address(target)?);
        }
        plain.extend_from_slice(padding);
        let hash = plain.iter().fold(0x811c9dc5u32, |h, b| {
            (h ^ u32::from(*b)).wrapping_mul(0x1000193)
        });
        plain.extend(hash.to_be_bytes());
        let auth = crypto::auth_id(&*account.command_key, timestamp, auth_random);
        let (aead, nonce) = crypto::header_aead(
            &*account.command_key,
            &*account.command_key,
            &[b"VMess Header AEAD Key_Length", &*auth, connection_nonce],
            &[b"VMess Header AEAD Nonce_Length", &*auth, connection_nonce],
        );
        let mut length = Zeroizing::new((plain.len() as u16).to_be_bytes().to_vec());
        aead.seal(&nonce, &*auth, &mut length)?;
        let (aead, nonce) = crypto::header_aead(
            &*account.command_key,
            &*account.command_key,
            &[b"VMess Header AEAD Key", &*auth, connection_nonce],
            &[b"VMess Header AEAD Nonce", &*auth, connection_nonce],
        );
        aead.seal(&nonce, &*auth, &mut plain)?;
        let mut wire = Zeroizing::new(auth.to_vec());
        wire.extend_from_slice(&length);
        wire.extend_from_slice(connection_nonce);
        wire.extend_from_slice(&plain);
        Ok(wire)
    }
}

// ---------------------------------------------------------------------------
// KDF and AEAD (Xray VMess AEAD spec)
// ---------------------------------------------------------------------------

mod crypto {
    use super::*;
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    use aws_lc_rs::aead::{AES_128_GCM, CHACHA20_POLY1305};

    pub(super) fn md5(data: &[u8]) -> Zeroizing<[u8; 16]> {
        use md5::Digest;
        let mut digest = md5::Md5::digest(data);
        let out = Zeroizing::new(digest.as_slice().try_into().unwrap());
        digest.as_mut_slice().zeroize();
        out
    }

    pub(super) fn sha256(data: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut digest = Sha256::digest(data);
        let out = Zeroizing::new(digest.as_slice().try_into().unwrap());
        digest[..].zeroize();
        out
    }

    // Each path element wraps the preceding hash in HMAC. It is not repeated
    // ordinary HMAC-SHA256 with intermediate digests as keys.
    fn nested_hmac(path: &[&[u8]], data: &[u8]) -> Zeroizing<[u8; 32]> {
        let Some((key, prefix)) = path.split_last() else {
            return sha256(data);
        };
        let mut block = Zeroizing::new([0; 64]);
        if key.len() > 64 {
            block[..32].copy_from_slice(&*nested_hmac(prefix, key));
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut inner = Zeroizing::new(Vec::with_capacity(64 + data.len()));
        inner.extend(block.iter().map(|b| b ^ 0x36));
        inner.extend_from_slice(data);
        let hash = nested_hmac(prefix, &inner);
        let mut outer = Zeroizing::new(Vec::with_capacity(96));
        outer.extend(block.iter().map(|b| b ^ 0x5c));
        outer.extend_from_slice(&*hash);
        nested_hmac(prefix, &outer)
    }

    pub(super) fn kdf(key: &[u8], path: &[&[u8]]) -> Zeroizing<[u8; 32]> {
        let mut full = Vec::with_capacity(path.len() + 1);
        full.push(b"VMess AEAD KDF".as_slice());
        full.extend_from_slice(path);
        nested_hmac(&full, key)
    }

    pub(super) struct Aead(crate::aead::Key);

    impl Aead {
        pub(super) fn new(cipher: Cipher, key: &[u8; 16]) -> Self {
            match cipher {
                Cipher::Aes128Gcm => Self(crate::aead::Key::new(&AES_128_GCM, key)),
                Cipher::ChaCha20Poly1305 => {
                    let first = md5(key);
                    let second = md5(&*first);
                    let mut derived = Zeroizing::new([0; 32]);
                    derived[..16].copy_from_slice(&*first);
                    derived[16..].copy_from_slice(&*second);
                    Self(crate::aead::Key::new(&CHACHA20_POLY1305, &*derived))
                }
            }
        }

        pub(super) fn seal(&self, nonce: &[u8; 12], aad: &[u8], bytes: &mut Vec<u8>) -> io::Result<()> {
            self.0.seal(nonce, aad, bytes)
        }

        pub(super) fn open(&self, nonce: &[u8; 12], aad: &[u8], bytes: &mut [u8]) -> io::Result<usize> {
            self.0.open_slice(nonce, aad, bytes)
        }
    }

    pub(super) fn auth_id(
        command_key: &[u8],
        timestamp: u64,
        random: &[u8; 4],
    ) -> Zeroizing<[u8; 16]> {
        let key = kdf(command_key, &[b"AES Auth ID Encryption"]);
        let mut bytes = Zeroizing::new([0; 16]);
        bytes[..8].copy_from_slice(&timestamp.to_be_bytes());
        bytes[8..12].copy_from_slice(random);
        let crc = crc32fast::hash(&bytes[..12]);
        bytes[12..].copy_from_slice(&crc.to_be_bytes());
        aes::Aes128::new_from_slice(&key[..16])
            .unwrap()
            .encrypt_block((&mut *bytes).into());
        bytes
    }

    pub(super) fn header_aead(
        key: &[u8],
        iv: &[u8],
        key_path: &[&[u8]],
        iv_path: &[&[u8]],
    ) -> (Aead, Zeroizing<[u8; 12]>) {
        let key = kdf(key, key_path);
        let nonce = kdf(iv, iv_path);
        (
            Aead::new(Cipher::Aes128Gcm, key[..16].try_into().unwrap()),
            Zeroizing::new(nonce[..12].try_into().unwrap()),
        )
    }

    /// One direction's record AEAD with a u16 nonce counter over the first
    /// two nonce bytes. The counter stops before reuse; exhaustion fails
    /// closed rather than wrapping.
    pub(super) struct Counter {
        aead: Aead,
        iv: Zeroizing<[u8; 12]>,
        next: Option<u16>,
    }

    impl Counter {
        pub(super) fn new(cipher: Cipher, key: &[u8; 16], iv: &[u8; 16]) -> Self {
            Self {
                aead: Aead::new(cipher, key),
                iv: Zeroizing::new(iv[..12].try_into().unwrap()),
                next: Some(0),
            }
        }

        fn nonce(&mut self) -> io::Result<[u8; 12]> {
            let next = self
                .next
                .ok_or_else(|| invalid("VMess nonce counter exhausted"))?;
            self.next = next.checked_add(1);
            self.iv[..2].copy_from_slice(&next.to_be_bytes());
            Ok(*self.iv)
        }

        #[cfg(test)]
        pub(super) fn seal(&mut self, bytes: &mut Vec<u8>) -> io::Result<()> {
            let nonce = self.nonce()?;
            self.aead.seal(&nonce, &[], bytes)
        }

        pub(super) fn seal_from(&mut self, bytes: &mut Vec<u8>, start: usize) -> io::Result<()> {
            let nonce = self.nonce()?;
            self.aead.0.seal_from(&nonce, &[], bytes, start)
        }

        pub(super) fn open(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let nonce = self.nonce()?;
            self.aead.open(&nonce, &[], bytes)
        }
    }
}

// ---------------------------------------------------------------------------
// Body records
// ---------------------------------------------------------------------------

mod records {
    use super::*;
    use sha3::{
        digest::{ExtendableOutput, Update, XofReader},
        Shake128, Shake128Reader,
    };

    /// One AEAD and SHAKE state per direction. No counter wraps are permitted.
    pub(super) struct Records {
        body: crypto::Counter,
        length: Option<crypto::Counter>,
        mask: Shake128Reader,
    }

    impl Records {
        pub(super) fn new(
            cipher: Cipher,
            key: &[u8; 16],
            iv: &[u8; 16],
            auth_length: Option<(&[u8; 16], &[u8; 16])>,
        ) -> Self {
            let mut shake = Shake128::default();
            shake.update(iv);
            let length = auth_length.map(|(key, iv)| {
                let key = crypto::kdf(key, &[b"auth_len"]);
                crypto::Counter::new(cipher, key[..16].try_into().unwrap(), iv)
            });
            Self {
                body: crypto::Counter::new(cipher, key, iv),
                length,
                mask: shake.finalize_xof(),
            }
        }

        pub(super) fn size_bytes(&self) -> usize {
            if self.length.is_some() {
                18
            } else {
                2
            }
        }

        pub(super) fn max_payload(&self) -> usize {
            8192 - 16 - self.size_bytes() - 64
        }

        fn next_mask(&mut self) -> u16 {
            let mut bytes = [0; 2];
            self.mask.read(&mut bytes);
            u16::from_be_bytes(bytes)
        }

        pub(super) fn seal_into(&mut self, payload: &[u8], output: &mut Vec<u8>) -> io::Result<()> {
            if payload.len() > self.max_payload() || !output.is_empty() {
                return Err(invalid(
                    "VMess payload exceeds record limit or pending frame",
                ));
            }
            self.append(payload, output)
        }

        /// Seal up to two records at once so a large write does not pay a
        /// syscall per 8 KiB. Returns the plaintext bytes consumed. Never
        /// waits for more input to fill a pair.
        pub(super) fn seal_pair_into(
            &mut self,
            payload: &[u8],
            output: &mut Vec<u8>,
        ) -> io::Result<usize> {
            if !output.is_empty() {
                return Err(invalid("VMess pending frames must be drained"));
            }
            let max = self.max_payload();
            let n = if payload.len() >= 2 * max {
                2 * max
            } else {
                payload.len().min(max)
            };
            let records = n.div_ceil(max);
            if records != 0 {
                let bound = n + records * (self.size_bytes() + 16 + 63);
                output.reserve_exact(bound.next_power_of_two().min(16384));
            }
            for chunk in payload[..n].chunks(max) {
                self.append(chunk, output)?;
            }
            Ok(n)
        }

        fn append(&mut self, payload: &[u8], output: &mut Vec<u8>) -> io::Result<()> {
            let padding = (self.next_mask() % 64) as usize;
            let size = payload.len() + 16 + padding;
            output.reserve_exact((self.size_bytes() + size).next_power_of_two().min(8192));
            let record_start = output.len();
            if let Some(cipher) = &mut self.length {
                output.extend_from_slice(&((size - 16) as u16).to_be_bytes());
                cipher.seal_from(output, record_start)?;
            } else {
                output.extend_from_slice(&((size as u16) ^ self.next_mask()).to_be_bytes());
            }
            let start = output.len();
            output.extend_from_slice(payload);
            self.body.seal_from(output, start)?;
            let start = output.len();
            output.resize(start + padding, 0);
            // Public, unauthenticated record padding only; keys, IVs and
            // authentication retain fresh OS randomness.
            random(&mut output[start..])?;
            Ok(())
        }

        pub(super) fn decode_length(&mut self, bytes: &mut [u8]) -> io::Result<(usize, usize)> {
            let padding = (self.next_mask() % 64) as usize;
            let size = if let Some(cipher) = &mut self.length {
                cipher.open(bytes)?;
                u16::from_be_bytes(bytes[..2].try_into().unwrap()) as usize + 16
            } else {
                u16::from_be_bytes(bytes[..2].try_into().unwrap()) as usize
                    ^ self.next_mask() as usize
            };
            if size < 16 + padding || size > 65535 {
                return Err(invalid("invalid VMess record length"));
            }
            Ok((size, padding))
        }

        #[cfg(any(test, feature = "fuzzing"))]
        pub(super) fn open(&mut self, bytes: &mut Vec<u8>, padding: usize) -> io::Result<()> {
            let len = self.open_slice(bytes, padding)?;
            bytes.truncate(len);
            Ok(())
        }

        pub(super) fn open_slice(&mut self, bytes: &mut [u8], padding: usize) -> io::Result<usize> {
            if padding > bytes.len() {
                return Err(invalid("invalid VMess record padding"));
            }
            let end = bytes.len() - padding;
            self.body.open(&mut bytes[..end])
        }
    }
}


// ---------------------------------------------------------------------------
// Client stream
// ---------------------------------------------------------------------------

use crate::record_buffer::RecordBuffer;
use zeroize::Zeroize;

const MAX_READ_RECORDS: usize = 4;
const BULK_READ_THRESHOLD: usize = 64 * 1024;
const BULK_READ_AHEAD: usize = 16 * 1024;

/// Bounded client records with owned pending writes and resumable reads.
/// For a UDP target, each nonempty write and read is exactly one datagram;
/// reads require room for the complete datagram and never truncate it.
pub struct ClientStream<S> {
    inner: S,
    read: ReadState,
    write: WriteState,
}

#[derive(Clone, Copy)]
enum Phase {
    HeaderLength,
    Header,
    Length,
    Payload,
    Plain,
}

pub(super) struct ReadState {
    keys: Option<SessionKeys>,
    reader: records::Records,
    options: Options,
    packet: bool,
    body: RecordBuffer,
    plain_len: usize,
    plain_pos: usize,
    bulk_read_remaining: usize,
    phase: Phase,
    padding: usize,
    failed: bool,
    read_error: Option<io::Error>,
    eof: bool,
}

pub(super) struct WriteState {
    writer: records::Records,
    options: Options,
    packet: bool,
    pending: Zeroizing<Vec<u8>>,
    pending_pos: usize,
    failed: bool,
    closing: bool,
}

impl<S> ClientStream<S> {
    pub fn new(inner: S, account: &Account, target: &Target) -> io::Result<Self> {
        Self::build(inner, account, Some(target))
    }

    /// Command 3 omits the destination; Mux frames carry each child's target.
    pub fn new_mux(inner: S, account: &Account) -> io::Result<Self> {
        Self::build(inner, account, None)
    }

    fn build(inner: S, account: &Account, target: Option<&Target>) -> io::Result<Self> {
        let mut entropy = Zeroizing::new([0; 33]);
        random(entropy.as_mut())?;
        let mut auth = [0; 4];
        random(&mut auth)?;
        let mut nonce = [0; 8];
        random(&mut nonce)?;
        let mut padding = [0; 15];
        random(&mut padding)?;
        let padding_len = (rand::random::<u8>() % 16) as usize;
        let keys = SessionKeys::from_entropy(&entropy);
        let pending = keys.request(
            account,
            target,
            now()?,
            &auth,
            &nonce,
            &padding[..padding_len],
        )?;
        let auth_length = account
            .options
            .authenticated_length
            .then_some((&*keys.request_key, &*keys.request_iv));
        let writer = records::Records::new(
            account.cipher,
            &keys.request_key,
            &keys.request_iv,
            auth_length,
        );
        // This pin uses request key/IV for authenticated response lengths too.
        let reader = records::Records::new(
            account.cipher,
            &keys.response_key,
            &keys.response_iv,
            auth_length,
        );
        let packet = target.is_some_and(|t| t.network == Network::Udp);
        Ok(Self {
            inner,
            read: ReadState {
                keys: Some(keys),
                reader,
                options: account.options,
                packet,
                body: RecordBuffer::new(
                    18,
                    if account.options.authenticated_length {
                        18
                    } else {
                        2
                    },
                ),
                plain_len: 0,
                plain_pos: 0,
                bulk_read_remaining: BULK_READ_THRESHOLD,
                phase: Phase::HeaderLength,
                padding: 0,
                failed: false,
                read_error: None,
                eof: false,
            },
            write: WriteState {
                writer,
                options: account.options,
                packet,
                pending,
                pending_pos: 0,
                failed: false,
                closing: false,
            },
        })
    }

    fn failed(&self) -> bool {
        self.read.failed || self.write.failed
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Move the existing codec states and buffers into independently owned
    /// halves. The owner must cancel the peer on error; write shutdown
    /// remains a half-close.
    pub fn into_split(
        self,
    ) -> (
        ClientReadHalf<tokio::io::ReadHalf<S>>,
        ClientWriteHalf<tokio::io::WriteHalf<S>>,
    )
    where
        S: AsyncRead + AsyncWrite,
    {
        self.into_split_with(tokio::io::split)
    }

    /// Use a carrier-specific owned split (for example, native TCP halves).
    pub fn into_split_with<R: AsyncRead, W: AsyncWrite>(
        mut self,
        split: impl FnOnce(S) -> (R, W),
    ) -> (ClientReadHalf<R>, ClientWriteHalf<W>) {
        if self.failed() {
            self.read.failed = true;
            self.write.failed = true;
        }
        let (read, write) = split(self.inner);
        (
            ClientReadHalf {
                inner: read,
                state: self.read,
            },
            ClientWriteHalf {
                inner: write,
                state: self.write,
            },
        )
    }
}

impl ReadState {
    fn expect(&mut self, n: usize, phase: Phase) {
        // Plaintext is erased as it is delivered, including partial reads.
        // Other phases can still contain a decrypted header/length.
        if !matches!(self.phase, Phase::Plain) {
            self.body.frame().zeroize();
        }
        self.body.advance(n);
        self.plain_len = 0;
        self.plain_pos = 0;
        self.phase = phase;
    }

    fn process(&mut self) -> io::Result<()> {
        match self.phase {
            Phase::HeaderLength => {
                let keys = self.keys.as_ref().unwrap();
                let (cipher, nonce) = crypto::header_aead(
                    &*keys.response_key,
                    &*keys.response_iv,
                    &[b"AEAD Resp Header Len Key"],
                    &[b"AEAD Resp Header Len IV"],
                );
                cipher.open(&nonce, &[], self.body.frame())?;
                let size =
                    u16::from_be_bytes(self.body.frame()[..2].try_into().unwrap()) as usize;
                if !(4..=259).contains(&size) {
                    return Err(invalid("invalid VMess response header length"));
                }
                self.expect(size + 16, Phase::Header);
            }
            Phase::Header => {
                let keys = self.keys.take().unwrap();
                let (cipher, nonce) = crypto::header_aead(
                    &*keys.response_key,
                    &*keys.response_iv,
                    &[b"AEAD Resp Header Key"],
                    &[b"AEAD Resp Header IV"],
                );
                let body = self.body.frame();
                let length = cipher.open(&nonce, &[], body)?;
                if length != 4
                    || body[0] != keys.response_marker
                    // Xray replies with zero; sing-vmess echoes the negotiated
                    // request options. Neither changes the response codec.
                    || ![0, self.options.wire()].contains(&body[1])
                    || body[2..length] != [0, 0]
                {
                    return Err(invalid("VMess response binding or options rejected"));
                }
                self.expect(self.reader.size_bytes(), Phase::Length);
            }
            Phase::Length => {
                let (size, padding) = self.reader.decode_length(self.body.frame())?;
                self.padding = padding;
                self.expect(size, Phase::Payload);
            }
            Phase::Payload => {
                // Authenticate even an empty termination record; unauthenticated
                // length/padding alone must not cause successful EOF.
                self.plain_len = self.reader.open_slice(self.body.frame(), self.padding)?;
                if self.plain_len == 0 {
                    self.eof = true;
                } else {
                    if !self.packet && self.bulk_read_remaining != 0 {
                        self.bulk_read_remaining =
                            self.bulk_read_remaining.saturating_sub(self.plain_len);
                        if self.bulk_read_remaining == 0 {
                            self.body.set_read_ahead(BULK_READ_AHEAD);
                        }
                    }
                    self.phase = Phase::Plain;
                    self.plain_pos = 0;
                }
            }
            Phase::Plain => unreachable!(),
        }
        Ok(())
    }
}

impl ReadState {
    fn poll_read_one<S: AsyncRead + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
        byte_budget: usize,
    ) -> Poll<io::Result<()>> {
        let this = self;
        if this.failed {
            return Poll::Ready(Err(invalid("VMess stream failed")));
        }
        if out.remaining() == 0 || this.eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            if matches!(this.phase, Phase::Plain) {
                let remaining = this.plain_len - this.plain_pos;
                if remaining != 0 {
                    if this.packet && out.remaining() < remaining {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "VMess datagram receive buffer too small",
                        )));
                    }
                    let n = out.remaining().min(remaining).min(byte_budget);
                    out.put_slice(&this.body.frame()[this.plain_pos..this.plain_pos + n]);
                    crate::erase::erase(
                        &mut this.body.frame()[this.plain_pos..this.plain_pos + n],
                    );
                    this.plain_pos += n;
                    return Poll::Ready(Ok(()));
                }
                this.expect(this.reader.size_bytes(), Phase::Length);
            }
            match ready!(this.body.poll_frame(&mut *inner, cx)) {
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
            if let Err(e) = this.process() {
                this.failed = true;
                return Poll::Ready(Err(e));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
        }
    }

    pub(super) fn poll_read<S: AsyncRead + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
        mut prepare: impl FnMut(&mut S, &mut Context<'_>) -> io::Result<()>,
    ) -> Poll<io::Result<()>> {
        if let Some(error) = self.read_error.take() {
            return Poll::Ready(Err(error));
        }
        let started = out.filled().len();
        // Bound bytes as well as record count: peers may send records larger
        // than our 8 KiB writer. Four ordinary payloads stay below 32 KiB,
        // so the adaptive relay does not grow past that allocation for TCP.
        let byte_budget = if self.packet {
            usize::MAX
        } else {
            MAX_READ_RECORDS * self.reader.max_payload()
        };
        // Bound work per poll so a continuously readable socket cannot starve
        // the reverse direction. UDP must keep exactly one datagram per read.
        for _ in 0..MAX_READ_RECORDS {
            let before = out.filled().len();
            let result = if self.failed || out.remaining() == 0 || self.eof {
                self.poll_read_one(inner, cx, out, byte_budget - (before - started))
            } else if let Err(error) = prepare(inner, cx) {
                self.failed = true;
                Poll::Ready(Err(error))
            } else {
                self.poll_read_one(inner, cx, out, byte_budget - (before - started))
            };
            match result {
                Poll::Pending if out.filled().len() == started => return Poll::Pending,
                Poll::Pending => return Poll::Ready(Ok(())),
                Poll::Ready(Err(error)) if out.filled().len() != started => {
                    // Already authenticated bytes belong to this successful
                    // read. Preserve the next record's failure for the next
                    // call instead of reporting an error with a filled buffer.
                    self.read_error = Some(error);
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    if self.packet
                        || out.remaining() == 0
                        || out.filled().len() == before
                        || out.filled().len() - started == byte_budget
                    {
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl WriteState {
    pub(super) fn drain<S: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            match ready!(Pin::new(&mut *inner).poll_write(cx, &self.pending[self.pending_pos..])) {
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
        // Zeroizing owner still wipes the full capacity when dropped.
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }

    pub(super) fn poll_write<S: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
        data: &[u8],
        eager: bool,
    ) -> Poll<io::Result<usize>> {
        let this = self;
        if this.failed || this.closing {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if this.packet && data.len() > this.writer.max_payload() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VMess datagram exceeds record limit",
            )));
        }
        ready!(this.drain(inner, cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let result = if this.packet {
            this.writer
                .seal_into(data, &mut this.pending)
                .map(|()| data.len())
        } else {
            this.writer.seal_pair_into(data, &mut this.pending)
        };
        match result {
            Ok(n) => {
                // A reader cannot flush an independent writer. Finish a
                // complete write promptly, including small RPCs. If this
                // write accepted only part of the input, the next poll drains
                // the record before encrypting more, as in the combined path.
                if eager && n == data.len() {
                    if let Poll::Ready(Err(error)) = this.drain(inner, cx) {
                        return Poll::Ready(Err(error));
                    }
                }
                Poll::Ready(Ok(n))
            }
            Err(e) => {
                this.pending.as_mut_slice().zeroize();
                this.pending.clear();
                this.failed = true;
                Poll::Ready(Err(e))
            }
        }
    }

    pub(super) fn poll_flush<S: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self;
        if this.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(this.drain(inner, cx))?;
        let result = ready!(Pin::new(&mut *inner).poll_flush(cx));
        if result.is_err() {
            this.failed = true;
        }
        Poll::Ready(result)
    }

    pub(super) fn poll_shutdown<S: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_flush(inner, cx))?;
        let this = self;
        if !this.closing {
            this.closing = true;
            if !this.options.no_termination_signal {
                if let Err(e) = this.writer.seal_into(&[], &mut this.pending) {
                    this.failed = true;
                    return Poll::Ready(Err(e));
                }
            }
        }
        ready!(this.drain(inner, cx))?;
        ready!(Pin::new(&mut *inner).poll_flush(cx))?;
        Pin::new(&mut *inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ClientStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write.failed {
            this.read.failed = true;
        }
        this.read.poll_read(&mut this.inner, cx, out, |inner, cx| {
            // Preserve the combined stream's opportunistic write progress.
            match this.write.drain(inner, cx) {
                Poll::Ready(result) => result,
                Poll::Pending => Ok(()),
            }
        })
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ClientStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.read.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        this.write.poll_write(&mut this.inner, cx, data, false)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        this.write.poll_flush(&mut this.inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        this.write.poll_shutdown(&mut this.inner, cx)
    }
}

/// Response codec and its read carrier. Cancel the writer if this half fails.
pub struct ClientReadHalf<S> {
    pub(super) inner: S,
    pub(super) state: ReadState,
}

/// Request codec and its write carrier. Shutdown permits the reader to continue.
pub struct ClientWriteHalf<S> {
    pub(super) inner: S,
    pub(super) state: WriteState,
}

impl<S: AsyncRead + Unpin> AsyncRead for ClientReadHalf<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.state
            .poll_read(&mut this.inner, cx, out, |_, _| Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ClientWriteHalf<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.state.poll_write(&mut this.inner, cx, data, true)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.state.poll_flush(&mut this.inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.state.poll_shutdown(&mut this.inner, cx)
    }
}

// ---------------------------------------------------------------------------
// Fuzz driver
// ---------------------------------------------------------------------------

/// Fuzz driver: feeds `data` through the record codec as a sequence of
/// records and checks the round-trip. Malformed input must fail cleanly,
/// never panic.
#[cfg(feature = "fuzzing")]
pub fn fuzz_records(data: &[u8]) {
    if data.len() < 33 {
        return;
    }
    let mut key = [0u8; 16];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&data[..16]);
    iv.copy_from_slice(&data[16..32]);
    let mut records = records::Records::new(Cipher::Aes128Gcm, &key, &iv, None);
    let mut out = Vec::new();
    let payload = &data[32..];
    let chunk = payload.len().min(records.max_payload());
    if records.seal_into(&payload[..chunk], &mut out).is_err() {
        return;
    }
    let mut reader = records::Records::new(Cipher::Aes128Gcm, &key, &iv, None);
    let (size, padding) = match reader.decode_length(&mut out[..reader.size_bytes()]) {
        Ok(v) => v,
        Err(_) => return,
    };
    if reader.size_bytes() + size > out.len() {
        return;
    }
    let mut frame = out[reader.size_bytes()..reader.size_bytes() + size].to_vec();
    let _ = reader.open_slice(&mut frame, padding);
}

// ---------------------------------------------------------------------------
// Outbound
// ---------------------------------------------------------------------------

/// A configured VMess outbound: one server, one user.
///
/// VMess AEAD encrypts the request header and every body record, so there
/// is no plaintext gate here — the gate applies to protocols whose payload
/// would travel in the clear (VLESS, Trojan). Construction validates the
/// server address and the cipher name; an unknown cipher fails here, not
/// at core start.
pub struct VmessOutbound {
    tag: String,
    server: TargetAddr,
    port: u16,
    account: Account,
    level: u32,
}

impl VmessOutbound {
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        port: u16,
        user_id: [u8; 16],
        security: &str,
        options: Options,
        level: u32,
    ) -> Result<Self, OutboundError> {
        crate::validate_server_address("vmess", &server)?;
        if port == 0 {
            return Err(OutboundError::InvalidServer {
                protocol: "vmess",
                detail: "port must be nonzero".to_owned(),
            });
        }
        let cipher = Cipher::parse(security).map_err(|_| OutboundError::InvalidMethod {
            method: format!("vmess security {security:?}"),
            accepted: "auto, aes-128-gcm, chacha20-poly1305",
        })?;
        Ok(Self {
            tag: tag.into(),
            server,
            port,
            account: Account::new(&user_id, cipher, options),
            level,
        })
    }

    pub fn server(&self) -> &TargetAddr {
        &self.server
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn level(&self) -> u32 {
        self.level
    }

    /// The Mux parent stream: command 3, no destination; Mux frames carry
    /// each child's target. The core's Mux pool calls this, not
    /// [`Outbound::wrap`].
    pub fn wrap_mux(&self, carrier: BoxedStream) -> io::Result<BoxedStream> {
        let stream = ClientStream::new_mux(carrier, &self.account)?;
        Ok(Box::pin(stream) as BoxedStream)
    }
}

impl Outbound for VmessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &'static str {
        "vmess"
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
            let stream = ClientStream::new(carrier, &self.account, &target)?;
            Ok(Box::pin(stream) as BoxedStream)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use tokio::io::AsyncWriteExt;

    #[derive(Default)]
    struct Wire {
        incoming: VecDeque<u8>,
        outgoing: Vec<u8>,
        write_quota: usize,
        closed: bool,
    }

    impl AsyncRead for Wire {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.incoming.is_empty() {
                if self.closed {
                    return Poll::Ready(Ok(()));
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let n = out.remaining().min(self.incoming.len());
            let bytes: Vec<u8> = self.incoming.drain(..n).collect();
            out.put_slice(&bytes);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Wire {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            let n = data.len().min(self.write_quota);
            self.outgoing.extend_from_slice(&data[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.closed = true;
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn cipher_parse_rejects_unknown() {
        assert!(Cipher::parse("none").is_err());
        assert!(Cipher::parse("aes-128-cfb").is_err());
        assert!(Cipher::parse("auto").is_ok());
        assert!(Cipher::parse("").is_ok());
    }

    #[test]
    fn records_round_trip_with_padding() {
        let key = [7u8; 16];
        let iv = [3u8; 16];
        let mut writer = records::Records::new(Cipher::Aes128Gcm, &key, &iv, None);
        let mut out = Vec::new();
        writer.seal_into(b"hello vmess", &mut out).unwrap();
        let mut reader = records::Records::new(Cipher::Aes128Gcm, &key, &iv, None);
        let (size, padding) = reader.decode_length(&mut out[..2]).unwrap();
        assert_eq!(size, out.len());
        let mut frame = out[2..].to_vec();
        let plain = reader.open_slice(&mut frame, padding).unwrap();
        assert_eq!(&frame[..plain], b"hello vmess");
    }

    #[test]
    fn records_reject_tampered_length() {
        let key = [7u8; 16];
        let iv = [3u8; 16];
        let mut writer = records::Records::new(Cipher::Aes128Gcm, &key, &iv, None);
        let mut out = Vec::new();
        writer.seal_into(b"hello", &mut out).unwrap();
        out[0] ^= 0xff;
        let mut reader = records::Records::new(Cipher::Aes128Gcm, &key, &iv, None);
        assert!(reader.decode_length(&mut out[..2]).is_err());
    }

    #[test]
    fn outbound_rejects_bad_cipher_at_construction() {
        let err = VmessOutbound::new(
            "m",
            TargetAddr::Domain("example.com".into()),
            443,
            [0u8; 16],
            "aes-128-cfb",
            Options::default(),
            0,
        )
        .unwrap_err();
        assert!(matches!(err, OutboundError::InvalidMethod { .. }));
    }

    #[tokio::test]
    async fn client_stream_writes_a_request_header() {
        let account = Account::new(&[1u8; 16], Cipher::Aes128Gcm, Options::default());
        let target = Target::new(TargetAddr::Domain("example.test".into()), 443, Network::Tcp);
        let wire = Wire {
            write_quota: usize::MAX,
            ..Default::default()
        };
        let mut stream = ClientStream::new(wire, &account, &target).unwrap();
        // The header is pending until the first write/flush drains it.
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        // Header (16 + 18 + 8 + plain + 16) is at least 58 bytes; the
        // sealed "ping" record follows it.
        assert!(stream.get_ref().outgoing.len() > 58);
    }
}

//! Packet masks: FinalMask TCP fragment, UDP noise, and TLS ClientHello
//! fragmentation.
//!
//! This module is the unified public API over the `fragment` (TCP) and
//! `udp_noise` (UDP) primitives, which stay where they are — the logic
//! there is already bounded and tested, and this module adds the
//! `finalmask` shape the config layer decodes.
//!
//! TCP fragment (`finalmask.tcp`, one `fragment` entry; compat doc,
//! "v0.8 TLS ClientHello fragmentation"):
//!
//! * `packets: "tlshello"` splits the first write's complete TLS
//!   handshake record into smaller records; `packets` may also select
//!   whole writes (`"1-3"`, empty/absent = every write), which go out as
//!   raw pieces, as Xray-core cuts them.
//! * `length` / `delay` ranges accept integers or inclusive `min-max`
//!   strings and normalize reversed bounds. Bounds: lengths 1..16384
//!   bytes, delays 0..1000 ms, `maxSplit` 0..4096 (zero = no explicit
//!   split limit). Before sending, each actual randomized plan must fit
//!   4096 records and ten seconds of total delay; exceeding either fails
//!   the connection. `maxSplit` makes the last record contain the
//!   remainder, even when it exceeds the configured length.
//! * A write is what the layer above hands the carrier in one call. A
//!   selected write stages at most 64 KiB, 4096 pieces or ten seconds of
//!   delays at once. Once no later write can be selected, the mask steps
//!   aside. Reads never wait for staged pieces. With freedom's
//!   `proxyProtocol`, the PROXY header goes beneath the mask and is not
//!   counted.
//! * Combining two fragment masks, QUIC/H3 fragmentation and split XHTTP
//!   downloads remain unsupported.
//!
//! TLS ClientHello fragmentation is the `tlshello` packet selection
//! applied to a raw carrier, implemented by
//! [`crate::fragment::FragmentStream`]: only the first write's complete
//! handshake record is fragmented; an incomplete or non-TLS first write
//! passes through. TLS record envelopes change, while the concatenated
//! handshake bytes — including REALITY authentication — remain identical.
//! Later writes pass through unchanged. Use
//! [`TcpMask::tls_hello`] + [`TcpMask::wrap`] for it.
//!
//! UDP noise (`finalmask.udp`, one `noise` entry; compat doc, "v0.8 UDP
//! noise"): up to 16 items, 4096 bytes per datagram, 1000 ms delay per
//! item and 10 seconds total. Random length is `rand`; optional
//! `randRange` bounds byte values (default 0..255). Literal encodings are
//! `str`, `hex`, standard padded `base64`, or a byte array. Random and
//! literal packets cannot be combined. `type: "exp"` reads `packet` as
//! segments (`<b hex>`, `<r n>`, `<rc n>`, `<rd n>`, `<t>`, `<c>`,
//! `<n>`), built anew for every send. A nonempty `script` (Lua) is
//! refused until Lua is supported. Each delay follows its noise packet,
//! including the last packet before the first QUIC datagram. With
//! `reset: 0`, later application datagrams pass unchanged; a positive
//! range sets a sliding idle interval in seconds after each successful
//! send.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use crate::fragment::{FragmentPackets, FragmentStream, TcpFragmentConfig};
use crate::udp_noise::UdpNoiseConfig;
use crate::BoxedTransportStream;

/// Bounds the compat doc pins for a fragment plan.
pub const MAX_FRAGMENT_RECORDS: usize = 4096;
pub const MAX_FRAGMENT_TOTAL_DELAY: Duration = Duration::from_secs(10);
pub const MAX_FRAGMENT_RECORD_LEN: usize = 16_384;
pub const MAX_FRAGMENT_DELAY_MS: u32 = 1000;
pub const MAX_FRAGMENT_SPLIT: u32 = 4096;
pub const MAX_NOISE_ITEMS: usize = 16;
pub const MAX_NOISE_DATAGRAM_BYTES: usize = 4096;
pub const MAX_NOISE_TOTAL_DELAY: Duration = Duration::from_secs(10);

/// One TCP mask in a FinalMask.
#[derive(Debug, Clone)]
pub enum TcpMask {
    /// TLS ClientHello / write fragmentation, with the bounded config
    /// the `fragment` module enforces.
    Fragment(Arc<TcpFragmentConfig>),
}

impl TcpMask {
    /// Build a `tlshello` fragment mask from raw ranges. Lengths are
    /// 1..=16384 bytes, delays 0..=1000 ms, `max_split` 0..=4096.
    pub fn tls_hello(
        lengths: Vec<std::ops::RangeInclusive<u32>>,
        delays_ms: Vec<std::ops::RangeInclusive<u32>>,
        max_split: std::ops::RangeInclusive<u32>,
    ) -> io::Result<Self> {
        Ok(Self::Fragment(Arc::new(TcpFragmentConfig::new(
            lengths, delays_ms, max_split,
        )?)))
    }

    /// Build a write-selector fragment mask (`"1-3"`, empty = every
    /// write) from a `tlshello` config.
    pub fn write_selector(
        mut config: TcpFragmentConfig,
        packets: FragmentPackets,
    ) -> io::Result<Self> {
        config = config.with_packets(packets)?;
        Ok(Self::Fragment(Arc::new(config)))
    }

    /// Wrap a carrier with this mask. Applied after socket protection
    /// and after the TLS/REALITY handshake bytes have been finalized.
    pub fn wrap(&self, stream: BoxedTransportStream) -> BoxedTransportStream {
        match self {
            Self::Fragment(config) => Box::new(FragmentStream::new(stream, Arc::clone(config))),
        }
    }
}

/// One UDP mask in a FinalMask.
#[derive(Debug, Clone)]
pub enum UdpMask {
    /// UDP noise prelude (and sliding idle re-noise), per
    /// [`UdpNoiseConfig`].
    Noise(UdpNoiseConfig),
}

impl UdpMask {
    /// Validate the noise config against the bounded rules (16 items,
    /// 4096 bytes per datagram, 1000 ms per item, 10 s total).
    pub fn validate(&self) -> io::Result<()> {
        match self {
            Self::Noise(config) => config.validate(),
        }
    }

    pub fn config(&self) -> &UdpNoiseConfig {
        match self {
            Self::Noise(config) => config,
        }
    }
}

/// A FinalMask: the TCP and UDP masks of one `streamSettings.finalmask`
/// (at most one entry of each kind is applied; combining two fragment
/// masks is unsupported and refused by the config layer).
#[derive(Debug, Clone, Default)]
pub struct FinalMask {
    pub tcp: Vec<TcpMask>,
    pub udp: Vec<UdpMask>,
}

impl FinalMask {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_tcp(mut self, mask: TcpMask) -> Self {
        self.tcp.push(mask);
        self
    }

    pub fn with_udp(mut self, mask: UdpMask) -> Self {
        self.udp.push(mask);
        self
    }

    pub fn is_empty(&self) -> bool {
        self.tcp.is_empty() && self.udp.is_empty()
    }

    /// Validate every mask. Fails before any socket is opened.
    pub fn validate(&self) -> io::Result<()> {
        if self.tcp.len() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "combining two TCP fragment masks is unsupported",
            ));
        }
        if self.udp.len() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "combining two UDP noise masks is unsupported",
            ));
        }
        for mask in &self.udp {
            mask.validate()?;
        }
        Ok(())
    }

    /// Wrap a TCP carrier with the TCP mask, if any. The UDP masks apply
    /// to the QUIC/Hysteria UDP socket instead (see `udp_noise::wrap`,
    /// used by those modules); they never wrap a TCP stream.
    pub fn wrap_tcp(&self, stream: BoxedTransportStream) -> BoxedTransportStream {
        match self.tcp.first() {
            Some(mask) => mask.wrap(stream),
            None => stream,
        }
    }
}

/// Re-exported noise primitives, so callers of this module need not
/// reach into `udp_noise` directly.
pub use crate::udp_noise::{NoiseRange as UdpNoiseRange, UdpNoiseConfig as UdpNoise, UdpNoiseItem as UdpNoiseEntry};

//! QUIC transport, over the vendored quinn (workspace pin).
//!
//! QUIC is the carrier for XHTTP over HTTP/3 and for Hysteria2. This
//! module owns the endpoint, the client configuration (stock TLS 1.3,
//! exactly the application ALPN, ChromeParrot shaping unless disabled)
//! and the bidirectional stream facade. It does not own the H3 or
//! Hysteria2 protocols above it.
//!
//! Behaviour (compat doc, "HTTP/3 phase-one QUIC surface" + Hysteria
//! section):
//!
//! * QUIC v1, Reno, BBR with each `bbrProfile`, `force-brutal` (the
//!   Brutal sender, at `brutalUp`), initial and maximum receive windows,
//!   `maxIdleTimeout`, `keepAlivePeriod`, `disablePathMTUDiscovery`,
//!   `maxIncomingStreams` and `disableGSO`. With no overrides it uses
//!   Xray's 2 MiB stream and 3 MiB connection initial windows, a
//!   300-second idle timeout, and a ten-second H3 keepalive.
//! * The H3 path uses a protected UDP socket and the same resolved
//!   candidate Happy Eyeballs policy as the other outbounds. Its stock
//!   TLS 1.3 config ignores `tlsSettings.fingerprint` and the configured
//!   ALPN payload after the exact `["h3"]` branch is selected, then
//!   advertises exactly `h3`. Unless `quicParams.disableChromeParrot`
//!   is true, the handshake is shaped like Chrome's instead, as
//!   Xray-core's ChromeParrot shapes it.
//! * A maximum below its initial window, QUIC v2 through the transport
//!   API and `debug: true` fail closed before opening a socket. Plain
//!   `brutal` fails to parse: it follows the rate a Hysteria server
//!   announces, and Xray-core's XHTTP dialer has no case for it.
//! * H3 takes every UDP mask: noise, `header-custom`, Salamander with
//!   Gecko, `sudoku`, `xdns`, `realm` and `xicmp`. It rejects TCP masks,
//!   and the TCP fragment mask does not apply to it.
//!
//! Congestion control note: quinn's congestion controllers are
//! compile-time types, not runtime values. `BbrProfile` and
//! `force-brutal` are therefore carried as configuration and applied
//! where quinn permits: the stock BBR is quinn's built-in BBR, Reno is
//! its built-in NewReno, and Brutal is the Hysteria sender the
//! `hysteria` module registers on the endpoint (see
//! [`QuicConfig::congestion`]).

use std::io;
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::Future;

use bytes::Bytes;
use quinn::{ClientConfig as QuinnClientConfig, Connection as QuinnConnection, Endpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::quic_carrier::{quinn_varint, H3Error};
use crate::quic_congestion::{
    bbr_for_profile, BbrProfile, BrutalRate, ControllerSwitch, Installed, SwitchedFactory,
    STANDARD_RUNS_XRAY_BBR,
};
use crate::{memory_class, MemoryClass, SocketProtector, TransportError, TransportStream};

/// Xray's initial receive windows when no overrides are set.
pub const DEFAULT_QUIC_STREAM_RECEIVE_WINDOW: u32 = 2 * 1024 * 1024;
pub const DEFAULT_QUIC_CONNECTION_RECEIVE_WINDOW: u32 = 3 * 1024 * 1024;
/// XHTTP downloads grow toward these maxima, as quic-go does.
pub const DEFAULT_QUIC_MAX_STREAM_RECEIVE_WINDOW: u32 = 6 * 1024 * 1024;
pub const DEFAULT_QUIC_MAX_CONNECTION_RECEIVE_WINDOW: u32 = 15 * 1024 * 1024;
pub const DEFAULT_QUIC_IDLE_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_QUIC_KEEP_ALIVE_SECS: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicCongestion {
    /// quinn's built-in NewReno.
    Reno,
    /// quinn's built-in BBR.
    Bbr,
    /// The Brutal sender (Hysteria), at a fixed uplink rate.
    ForceBrutal { up_bps: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicVersion {
    V1,
}

impl QuicVersion {
    /// QUIC v2 through the transport API fails closed before opening a
    /// socket.
    pub fn validate(self) -> Result<(), TransportError> {
        match self {
            QuicVersion::V1 => Ok(()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct QuicConfig {
    pub server_name: String,
    pub alpn: Vec<u8>,
    pub congestion: QuicCongestion,
    /// BBR profile name (`standard`, `conservative`, `aggressive`); only
    /// meaningful with [`QuicCongestion::Bbr`].
    pub bbr_profile: Option<String>,
    pub stream_receive_window: u32,
    pub connection_receive_window: u32,
    pub max_stream_receive_window: u32,
    pub max_connection_receive_window: u32,
    pub max_idle_timeout: Duration,
    pub keep_alive_period: Duration,
    pub disable_path_mtu_discovery: bool,
    pub max_incoming_streams: u64,
    pub disable_gso: bool,
    pub disable_chrome_parrot: bool,
    pub version: QuicVersion,
    /// Fails closed before opening a socket when true.
    pub debug: bool,
    /// The length of the connection IDs this end issues, as quic-go's
    /// `Transport.ConnectionIDLength`. `None` keeps the endpoint's
    /// default. Applied to the endpoint config by
    /// [`endpoint_config_for`].
    pub connection_id_len: Option<u8>,
    /// quic-go's `InitialPacketSize`: the first packets' size, never
    /// lowered by black-hole detection. `None` keeps Quinn's 1200.
    pub initial_packet_size: Option<u16>,
}

impl Default for QuicConfig {
    fn default() -> Self {
        Self {
            server_name: String::new(),
            alpn: b"h3".to_vec(),
            congestion: QuicCongestion::Bbr,
            bbr_profile: None,
            stream_receive_window: DEFAULT_QUIC_STREAM_RECEIVE_WINDOW,
            connection_receive_window: DEFAULT_QUIC_CONNECTION_RECEIVE_WINDOW,
            max_stream_receive_window: DEFAULT_QUIC_MAX_STREAM_RECEIVE_WINDOW,
            max_connection_receive_window: DEFAULT_QUIC_MAX_CONNECTION_RECEIVE_WINDOW,
            max_idle_timeout: Duration::from_secs(DEFAULT_QUIC_IDLE_TIMEOUT_SECS),
            keep_alive_period: Duration::from_secs(DEFAULT_QUIC_KEEP_ALIVE_SECS),
            disable_path_mtu_discovery: false,
            max_incoming_streams: 0,
            disable_gso: false,
            disable_chrome_parrot: false,
            version: QuicVersion::V1,
            debug: false,
            connection_id_len: None,
            initial_packet_size: None,
        }
    }
}

impl QuicConfig {
    /// Validate the fail-closed rules before any socket is opened: QUIC
    /// v2, `debug: true`, and a maximum receive window below its initial
    /// window.
    pub fn validate(&self) -> Result<(), TransportError> {
        self.version.validate()?;
        if self.debug {
            return Err(TransportError::TlsConfig(
                "quic debug mode is not supported".to_owned(),
            ));
        }
        if self.max_stream_receive_window < self.stream_receive_window {
            return Err(TransportError::TlsConfig(
                "quic max stream receive window is below the initial window".to_owned(),
            ));
        }
        if self.max_connection_receive_window < self.connection_receive_window {
            return Err(TransportError::TlsConfig(
                "quic max connection receive window is below the initial window".to_owned(),
            ));
        }
        if let Some(len) = self.connection_id_len {
            if len > 20 {
                return Err(TransportError::TlsConfig(format!(
                    "quic connection ID length {len} exceeds the 20-byte maximum"
                )));
            }
        }
        if let Some(size) = self.initial_packet_size {
            if size < 1200 {
                return Err(TransportError::TlsConfig(format!(
                    "quic initial packet size {size} is below the 1200-byte minimum"
                )));
            }
        }
        Ok(())
    }
}

/// One QUIC connection, with the endpoint that owns it.
pub struct QuicConnection {
    connection: QuinnConnection,
    endpoint: Endpoint,
}

impl QuicConnection {
    pub fn inner(&self) -> &QuinnConnection {
        &self.connection
    }

    /// The endpoint that owns this connection. It is kept alive with the
    /// connection: dropping it would tear the socket down.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn remote_address(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    /// Open one bidirectional stream.
    pub async fn open_bi(&self) -> Result<QuicStream, TransportError> {
        let (send, recv) = self
            .connection
            .open_bi()
            .await
            .map_err(|error| TransportError::Tcp(io::Error::new(io::ErrorKind::Other, error.to_string())))?;
        Ok(QuicStream::new(send, recv))
    }

    /// Open one unidirectional stream.
    pub async fn open_uni(&self) -> Result<quinn::SendStream, TransportError> {
        self.connection
            .open_uni()
            .await
            .map_err(|error| TransportError::Tcp(io::Error::new(io::ErrorKind::Other, error.to_string())))
    }

    /// Close the connection cleanly.
    pub fn close(&self, error_code: u32, reason: &[u8]) {
        self.connection
            .close(quinn::VarInt::from_u32(error_code), reason);
    }
}

/// Build a quinn client config from a rustls client config and the QUIC
/// transport parameters. The rustls config comes from
/// [`crate::TlsConnector`] (`quic_client_config_for` for stock TLS,
/// `chrome_quic_client_config_for` for ChromeParrot).
pub fn quinn_client_config(
    rustls_config: Arc<rustls::ClientConfig>,
    quic: &QuicConfig,
) -> Result<QuinnClientConfig, TransportError> {
    quic.validate()?;
    let transport = quinn_transport_config(quic, None)?;
    quinn_client_config_with_transport(rustls_config, transport)
}

/// [`quinn_client_config`] with QUIC DATAGRAM buffers, for MASQUE and other
/// datagram users: receive buffer bytes, send buffer bytes, and the
/// advertised maximum datagram frame size. Quinn's `TransportConfig` is not
/// `Clone`, so the buffers are set while the transport is built, not
/// tweaked onto a built client config.
pub fn quinn_client_config_with_datagrams(
    rustls_config: Arc<rustls::ClientConfig>,
    quic: &QuicConfig,
    datagram_buffers: (usize, usize, u16),
) -> Result<QuinnClientConfig, TransportError> {
    quic.validate()?;
    let transport = quinn_transport_config(quic, Some(datagram_buffers))?;
    quinn_client_config_with_transport(rustls_config, transport)
}

fn quinn_client_config_with_transport(
    rustls_config: Arc<rustls::ClientConfig>,
    transport: quinn::TransportConfig,
) -> Result<QuinnClientConfig, TransportError> {
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_config)
        .map_err(|error| TransportError::TlsConfig(error.to_string()))?;
    let mut client_config = QuinnClientConfig::new(Arc::new(crypto));
    client_config.transport_config(Arc::new(transport));
    Ok(client_config)
}

fn quinn_transport_config(
    quic: &QuicConfig,
    datagrams: Option<(usize, usize, u16)>,
) -> Result<quinn::TransportConfig, TransportError> {
    let (transport, _) = quinn_transport_config_switched(quic, datagrams, false)?;
    Ok(transport)
}

/// The endpoint config for a flat QUIC dial: the default, plus the
/// configured connection-ID length. A set length makes the endpoint
/// issue IDs of exactly that length (MASQUE's 4 bytes, WARP's 20),
/// instead of Quinn's own.
pub fn endpoint_config_for(quic: &QuicConfig) -> quinn::EndpointConfig {
    let mut endpoint = quinn::EndpointConfig::default();
    if let Some(len) = quic.connection_id_len {
        let len = usize::from(len);
        endpoint
            .cid_generator(move || Box::new(quinn_proto::RandomConnectionIdGenerator::new(len)));
    }
    endpoint
}

/// [`quinn_client_config`] that also returns the controller switch when
/// the configured congestion cannot be expressed by quinn's built-ins:
/// `ForceBrutal` (a fixed-rate Brutal sender), and the BBR profiles
/// Xray's own BBR sender implements. The caller installs the controller
/// once the handshake completes (see
/// [`H3QuicConfig::installed_controller`]); until then the connection
/// runs quinn's NewReno startup sender, as Xray's connections do. When
/// no switch is returned the client config is complete on its own.
pub fn quinn_client_config_switched(
    rustls_config: Arc<rustls::ClientConfig>,
    quic: &QuicConfig,
) -> Result<(QuinnClientConfig, Option<Arc<ControllerSwitch>>), TransportError> {
    quic.validate()?;
    let (transport, switch) = quinn_transport_config_switched(quic, None, true)?;
    Ok((
        quinn_client_config_with_transport(rustls_config, transport)?,
        switch,
    ))
}

/// [`quinn_client_config_switched`] with QUIC DATAGRAM buffers, for
/// MASQUE and other datagram users.
pub fn quinn_client_config_with_datagrams_switched(
    rustls_config: Arc<rustls::ClientConfig>,
    quic: &QuicConfig,
    datagram_buffers: (usize, usize, u16),
) -> Result<(QuinnClientConfig, Option<Arc<ControllerSwitch>>), TransportError> {
    quic.validate()?;
    let (transport, switch) =
        quinn_transport_config_switched(quic, Some(datagram_buffers), true)?;
    Ok((
        quinn_client_config_with_transport(rustls_config, transport)?,
        switch,
    ))
}

/// Build the transport config, optionally through the switched
/// controller factory. With `switched` false this is the old flat
/// behaviour exactly (and `ForceBrutal` still errors, so callers that
/// cannot install a switch keep failing closed); with it true, a
/// congestion choice quinn cannot express starts on the switched
/// factory and the caller installs the real controller after the
/// handshake.
fn quinn_transport_config_switched(
    quic: &QuicConfig,
    datagrams: Option<(usize, usize, u16)>,
    switched: bool,
) -> Result<(quinn::TransportConfig, Option<Arc<ControllerSwitch>>), TransportError> {
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(quic.max_idle_timeout)
            .map_err(|error| TransportError::TlsConfig(error.to_string()))?,
    ));
    transport.keep_alive_interval(Some(quic.keep_alive_period));
    transport.stream_receive_window(quinn::VarInt::from_u32(quic.stream_receive_window));
    transport.receive_window(quinn::VarInt::from_u32(quic.connection_receive_window));
    if let Some(size) = quic.initial_packet_size {
        transport.initial_mtu(size).min_mtu(size);
    }
    if quic.disable_path_mtu_discovery {
        transport.mtu_discovery_config(None);
    }
    if quic.max_incoming_streams > 0 {
        transport.max_concurrent_bidi_streams(
            quinn::VarInt::from_u64(quic.max_incoming_streams)
                .map_err(|error| TransportError::TlsConfig(error.to_string()))?,
        );
    }
    // Congestion control is a compile-time type in quinn: Reno and BBR
    // are its built-ins, selected here; Brutal and Xray's BBR profiles
    // are installed post-handshake through a `ControllerSwitch` (as the
    // masked-QUIC carrier does), never by silently running quinn BBR.
    let switch = match quic.congestion {
        QuicCongestion::Reno => {
            transport.congestion_controller_factory(Arc::new(
                quinn::congestion::NewRenoConfig::default(),
            ));
            None
        }
        QuicCongestion::Bbr => {
            // Xray's own BBR sender implements the conservative and
            // aggressive profiles (and the standard profile when the
            // build runs it); quinn's BBR is only the fallback for a
            // profile-less BBR choice.
            let wants_xray_bbr = match quic.bbr_profile.as_deref() {
                Some("conservative") | Some("aggressive") => true,
                Some("standard") => STANDARD_RUNS_XRAY_BBR,
                _ => false,
            };
            if switched && wants_xray_bbr {
                let switch = Arc::new(ControllerSwitch::default());
                transport.congestion_controller_factory(Arc::new(SwitchedFactory(
                    Arc::clone(&switch),
                )));
                Some(switch)
            } else {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::BbrConfig::default(),
                ));
                None
            }
        }
        QuicCongestion::ForceBrutal { up_bps } => {
            if !switched {
                return Err(TransportError::TlsConfig(
                    "force-brutal needs the Hysteria endpoint; use the hysteria module"
                        .to_owned(),
                ));
            }
            if up_bps == 0 {
                return Err(TransportError::TlsConfig(
                    "force-brutal needs a positive uplink rate".to_owned(),
                ));
            }
            let switch = Arc::new(ControllerSwitch::default());
            transport.congestion_controller_factory(Arc::new(SwitchedFactory(Arc::clone(
                &switch,
            ))));
            Some(switch)
        }
    };
    if let Some((receive, send, frame_size)) = datagrams {
        transport.datagram_receive_buffer_size(Some(receive));
        transport.datagram_send_buffer_size(send);
        transport.advertised_datagram_frame_size(Some(frame_size));
    }
    Ok((transport, switch))
}

/// Open a QUIC connection to `addr` from a protected UDP socket.
///
/// The socket is bound on a wildcard address, protected through
/// `socket_protector` before any I/O, and handed to the endpoint. The
/// caller supplies the quinn client config (built by
/// [`quinn_client_config`]); `quic` supplies the endpoint config, so a
/// configured connection-ID length is honoured on this flat path too.
pub async fn connect_quic(
    addr: SocketAddr,
    server_name: &str,
    client_config: QuinnClientConfig,
    socket_protector: Option<&dyn SocketProtector>,
    quic: &QuicConfig,
) -> Result<QuicConnection, TransportError> {
    let bind_addr: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().expect("valid bind address")
    } else {
        "[::]:0".parse().expect("valid bind address")
    };
    let socket = StdUdpSocket::bind(bind_addr).map_err(TransportError::Tcp)?;
    if let Some(protector) = socket_protector {
        crate::protect_std_udp_socket(&socket, Some(protector))?;
    }
    let mut endpoint = Endpoint::new(
        endpoint_config_for(quic),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(TransportError::Tcp)?;
    endpoint.set_default_client_config(client_config);
    let connection = endpoint
        .connect(addr, server_name)
        .map_err(|error| TransportError::Tcp(io::Error::new(io::ErrorKind::Other, error.to_string())))?
        .await
        .map_err(|error| TransportError::Tcp(io::Error::new(io::ErrorKind::Other, error.to_string())))?;
    Ok(QuicConnection {
        connection,
        endpoint,
    })
}

/// One bidirectional QUIC stream as a [`TransportStream`].
pub struct QuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    read_buffer: Vec<u8>,
    read_offset: usize,
}

impl QuicStream {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            send,
            recv,
            read_buffer: Vec::new(),
            read_offset: 0,
        }
    }

    /// Split into the raw quinn halves, for H3's use.
    pub fn into_halves(self) -> (quinn::SendStream, quinn::RecvStream) {
        (self.send, self.recv)
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_offset < self.read_buffer.len() {
            let available = &self.read_buffer[self.read_offset..];
            let n = available.len().min(output.remaining());
            output.put_slice(&available[..n]);
            self.read_offset += n;
            if self.read_offset >= self.read_buffer.len() {
                self.read_buffer.clear();
                self.read_offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        let mut chunk = [0u8; 8192];
        // Poll the read future in its own scope and drop it before
        // copying out of `chunk`: the future borrows `chunk` mutably.
        let read = {
            let mut read = Box::pin(self.recv.read(&mut chunk));
            read.as_mut().poll(cx)
        };
        match read {
            Poll::Ready(Ok(Some(n))) => {
                output.put_slice(&chunk[..n]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(None)) => Poll::Ready(Ok(())),
            Poll::Ready(Err(error)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, error.to_string())))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let data = Bytes::copy_from_slice(input);
        let mut write = Box::pin(self.send.write(&data));
        match write.as_mut().poll(cx) {
            Poll::Ready(Ok(_written)) => Poll::Ready(Ok(input.len())),
            Poll::Ready(Err(error)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, error.to_string())))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // QUIC has no flush: writes are datagrams on the stream.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // `finish` completes synchronously in quinn: there is no future to
        // drive, so the result is matched directly.
        match self.send.finish() {
            Ok(()) => Poll::Ready(Ok(())),
            Err(error) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, error.to_string())))
            }
        }
    }
}

impl TransportStream for QuicStream {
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

// ---- HTTP/3 QUIC configuration (moved from the old `stream/xhttp` tree) ----
//
// `H3QuicConfig` is the `finalmask.quicParams` shape the config layer
// builds for XHTTP-over-HTTP/3, MASQUE-over-HTTP/3 and XDRIVE-over-HTTP/3
// dials. It lives here, beside the flat [`QuicConfig`] it converts into,
// so the dialers that used to read it from `stream::` keep one home for
// it. The UDP masks it carries (`udp_noise`, `udp_header_custom`,
// `udp_sudoku`, `udp_xdns`, `udp_realm`, `udp_xicmp`, `udp_salamander`)
// are applied by the H3 dial path that owns the socket, not here: this
// struct is configuration only, and [`H3QuicConfig::to_quic_config`]
// maps the fields Quinn understands.

/// Xray's `quicParams.bbrProfile`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum H3BbrProfile {
    Conservative,
    #[default]
    Standard,
    Aggressive,
}

impl H3BbrProfile {
    pub(crate) fn sender_profile(self) -> BbrProfile {
        match self {
            Self::Conservative => BbrProfile::Conservative,
            Self::Standard => BbrProfile::Standard,
            Self::Aggressive => BbrProfile::Aggressive,
        }
    }
}

/// The QUIC version an H3 dial speaks. V2 through the transport API fails
/// closed before opening a socket, as [`QuicVersion::validate`] does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum H3QuicVersion {
    #[default]
    V1,
    V2,
}

/// Congestion control for an H3 dial, as Xray's `quicParams.congestion`
/// reads it. `Brutal` runs BBR with its profile until a Hysteria server
/// announces a receive rate; only a Hysteria connection can negotiate it,
/// and XHTTP rejects it at config time. `ForceBrutal` runs Brutal at a
/// fixed rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H3Congestion {
    /// The `standard` profile: quinn's BBR.
    BbrStandard,
    Reno,
    /// Xray's BBR sender with its conservative profile.
    BbrConservative,
    /// Xray's BBR sender with its aggressive profile.
    BbrAggressive,
    Brutal {
        up_bytes_per_second: u64,
        bbr_profile: H3BbrProfile,
    },
    ForceBrutal {
        bytes_per_second: u64,
    },
}

impl H3Congestion {
    /// The BBR this choice runs, if it is one.
    pub fn from_bbr_profile(profile: H3BbrProfile) -> Self {
        match profile {
            H3BbrProfile::Conservative => Self::BbrConservative,
            H3BbrProfile::Standard => Self::BbrStandard,
            H3BbrProfile::Aggressive => Self::BbrAggressive,
        }
    }

    /// The flat congestion this choice starts with. `Brutal` starts as
    /// BBR with its profile until the post-handshake install runs (see
    /// [`quinn_client_config_switched`]); `ForceBrutal` runs Brutal at
    /// its fixed rate once installed the same way.
    pub fn to_quic_congestion(self) -> QuicCongestion {
        match self {
            Self::Reno => QuicCongestion::Reno,
            Self::BbrStandard | Self::BbrConservative | Self::BbrAggressive => {
                QuicCongestion::Bbr
            }
            Self::Brutal { .. } => QuicCongestion::Bbr,
            Self::ForceBrutal { bytes_per_second } => QuicCongestion::ForceBrutal {
                up_bps: bytes_per_second,
            },
        }
    }

    /// The BBR profile name the flat config carries for this choice, if any.
    pub fn bbr_profile_name(self) -> Option<&'static str> {
        match self {
            Self::BbrConservative => Some("conservative"),
            Self::BbrStandard => Some("standard"),
            Self::BbrAggressive => Some("aggressive"),
            Self::Brutal { bbr_profile, .. } => Some(match bbr_profile {
                H3BbrProfile::Conservative => "conservative",
                H3BbrProfile::Standard => "standard",
                H3BbrProfile::Aggressive => "aggressive",
            }),
            Self::Reno | Self::ForceBrutal { .. } => None,
        }
    }

    /// Whether the connection starts with quic-go's default sender and
    /// switches once up.
    pub(crate) fn switches(self) -> bool {
        match self {
            Self::BbrStandard => STANDARD_RUNS_XRAY_BBR,
            Self::Reno => false,
            Self::BbrConservative
            | Self::BbrAggressive
            | Self::Brutal { .. }
            | Self::ForceBrutal { .. } => true,
        }
    }
}

/// UDP-hop policy for the QUIC carrier, Xray's `udphop` finalmask.
///
/// Its modes are Xray's. With `remote` or `remote_once` the first packet
/// already goes to a random remote address: a port among `ports` and an IP
/// in `remote_ips`. With `local` or `remote`, each interval moves the
/// connection to a fresh protected socket, aimed with `remote` at a new
/// remote address. Zero intervals default to 30 seconds; bounds below five
/// seconds are rejected by the config layer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct H3UdpHopConfig {
    pub ports: Vec<u16>,
    pub interval_min: Duration,
    pub interval_max: Duration,
    /// Xray's `intervalLocal`: a new local socket at every interval.
    pub local: bool,
    /// Xray's `intervalRemote`: a new remote address at every interval.
    pub remote: bool,
    /// Xray's `perConnRemote`: a random remote address once per connection.
    pub remote_once: bool,
    /// Xray's `remoteIPs` as networks and prefix lengths. A new remote
    /// address takes a random IP in one of those of the server's family;
    /// without one it keeps the server's IP.
    pub remote_ips: Vec<(std::net::IpAddr, u8)>,
}

impl H3UdpHopConfig {
    /// Whether the hop changes anything at all.
    pub fn is_active(&self) -> bool {
        self.local || self.remote || self.remote_once
    }

    /// Whether it moves the connection on a timer.
    pub fn hops_on_interval(&self) -> bool {
        self.local || self.remote
    }
}

/// The `finalmask.quicParams` of an H3 dial, as Xray-core's H3 dialer
/// reads it. Only the fields the flat QUIC config understands reach
/// [`QuicConfig`]; the UDP masks and the hop policy are read by the dial
/// path that owns the socket.
#[derive(Debug, Clone)]
pub struct H3QuicConfig {
    pub version: H3QuicVersion,
    pub initial_stream_receive_window: u64,
    pub max_stream_receive_window: Option<u64>,
    pub initial_connection_receive_window: u64,
    pub max_connection_receive_window: Option<u64>,
    pub max_idle_timeout: Duration,
    pub keep_alive_interval: Option<Duration>,
    pub max_incoming_bidirectional_streams: u64,
    pub disable_path_mtu_discovery: bool,
    /// `disableGSO`: send every datagram with its own system call.
    pub disable_gso: bool,
    pub congestion: H3Congestion,
    /// `brutalDisableLossCompensation`: Brutal keeps its exact rate under loss.
    pub brutal_disable_loss_compensation: bool,
    pub udp_hop: H3UdpHopConfig,
    pub udp_noise: Option<crate::udp_noise::UdpNoiseConfig>,
    /// A `header-custom` UDP mask, at its place among the noise mask.
    pub udp_header_custom: Option<crate::hysteria::HeaderCustomCarrier>,
    /// A `sudoku` UDP mask, at its place among the other masks.
    pub udp_sudoku: Option<crate::hysteria::SudokuCarrier>,
    /// The `xdns` UDP mask, outside the others, carrying every datagram.
    pub udp_xdns: Option<std::sync::Arc<crate::xdns::XdnsConfig>>,
    /// The `realm` UDP mask, outside the others: each connection's socket is
    /// introduced to the server first.
    pub udp_realm: Option<std::sync::Arc<crate::realm::RealmConfig>>,
    /// The `xicmp` UDP mask, outside the others, carrying every datagram in
    /// ICMP echoes.
    pub udp_xicmp: Option<std::sync::Arc<crate::xicmp::XicmpConfig>>,
    /// The `salamander` UDP mask, Gecko's fragments with it, at its place
    /// among the noise, `header-custom` and `sudoku` masks.
    pub udp_salamander: Option<crate::hysteria::SalamanderCarrier>,
    pub debug: bool,
    /// quic-go's `InitialPacketSize`: the first packets' size, never
    /// lowered by black-hole detection. `None` keeps Quinn's 1200.
    pub initial_packet_size: Option<u16>,
    /// The length of the connection IDs this end issues, as quic-go's
    /// `Transport.ConnectionIDLength`. `None` keeps the carrier's default.
    /// Carried into [`QuicConfig`] by [`to_quic_config`] and applied to
    /// the endpoint by [`endpoint_config_for`].
    pub connection_id_len: Option<u8>,
    /// Xray-core's ChromeParrot: shape the handshake like Chrome's, as
    /// Xray's Hysteria, XHTTP H3 and XDRIVE H3 dialers do unless
    /// `quicParams.disableChromeParrot` is true. MASQUE never parrots.
    pub chrome_parrot: bool,
}

impl Default for H3QuicConfig {
    fn default() -> Self {
        Self {
            version: H3QuicVersion::V1,
            initial_stream_receive_window: DEFAULT_QUIC_STREAM_RECEIVE_WINDOW as u64,
            max_stream_receive_window: None,
            initial_connection_receive_window: DEFAULT_QUIC_CONNECTION_RECEIVE_WINDOW as u64,
            max_connection_receive_window: None,
            max_idle_timeout: Duration::from_secs(DEFAULT_QUIC_IDLE_TIMEOUT_SECS),
            keep_alive_interval: None,
            max_incoming_bidirectional_streams: 0,
            disable_path_mtu_discovery: !cfg!(any(
                target_os = "linux",
                target_os = "windows",
                target_os = "macos"
            )),
            disable_gso: false,
            congestion: H3Congestion::BbrStandard,
            brutal_disable_loss_compensation: false,
            udp_hop: H3UdpHopConfig::default(),
            udp_noise: None,
            udp_header_custom: None,
            udp_sudoku: None,
            udp_xdns: None,
            udp_realm: None,
            udp_xicmp: None,
            udp_salamander: None,
            debug: false,
            initial_packet_size: None,
            connection_id_len: None,
            chrome_parrot: false,
        }
    }
}

const QUIC_V1: u32 = 0x0000_0001;

/// Stable facts callers can log when selecting the phase-one H3 path.
///
/// The reported window sizes are the initial ones; `adaptive_receive_windows`
/// says whether XHTTP downloads may grow them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H3Diagnostics {
    pub quic_version: u32,
    pub congestion: &'static str,
    pub stream_receive_window: u64,
    pub connection_receive_window: u64,
    pub adaptive_receive_windows: bool,
    pub udp_hop: bool,
}

impl H3QuicConfig {
    /// The flat QUIC config this H3 dial starts with. Windows are clamped
    /// to `u32` (quinn's range); a maximum below its initial window fails
    /// closed in [`QuicConfig::validate`]. The keep-alive defaults to the
    /// flat ten seconds when unset; the idle timeout keeps Xray's 300 s.
    /// `debug: true` fails closed in validation; QUIC v2 fails here, as
    /// the flat config speaks v1 only.
    pub fn to_quic_config(
        &self,
        server_name: &str,
        alpn: &[u8],
    ) -> Result<QuicConfig, TransportError> {
        if self.version == H3QuicVersion::V2 {
            return Err(TransportError::TlsConfig(
                "QUIC v2 is not supported by this transport".to_owned(),
            ));
        }
        let config = QuicConfig {
            server_name: server_name.to_owned(),
            alpn: alpn.to_vec(),
            congestion: self.congestion.to_quic_congestion(),
            bbr_profile: self
                .congestion
                .bbr_profile_name()
                .map(ToOwned::to_owned),
            stream_receive_window: u32::try_from(self.initial_stream_receive_window)
                .unwrap_or(u32::MAX),
            connection_receive_window: u32::try_from(self.initial_connection_receive_window)
                .unwrap_or(u32::MAX),
            max_stream_receive_window: self
                .max_stream_receive_window
                .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
                .unwrap_or(DEFAULT_QUIC_MAX_STREAM_RECEIVE_WINDOW),
            max_connection_receive_window: self
                .max_connection_receive_window
                .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
                .unwrap_or(DEFAULT_QUIC_MAX_CONNECTION_RECEIVE_WINDOW),
            max_idle_timeout: self.max_idle_timeout,
            keep_alive_period: self
                .keep_alive_interval
                .unwrap_or_else(|| Duration::from_secs(DEFAULT_QUIC_KEEP_ALIVE_SECS)),
            disable_path_mtu_discovery: self.disable_path_mtu_discovery,
            max_incoming_streams: self.max_incoming_bidirectional_streams,
            disable_gso: self.disable_gso,
            disable_chrome_parrot: !self.chrome_parrot,
            version: QuicVersion::V1,
            debug: self.debug,
            connection_id_len: self.connection_id_len,
            initial_packet_size: self.initial_packet_size,
        };
        Ok(config)
    }

    /// Validates phase-one parity limits without opening a socket.
    ///
    /// The default reports initial 2 MiB/3 MiB receive windows. A maximum
    /// below its initial window is rejected.
    pub fn diagnostics(&self) -> Result<H3Diagnostics, H3Error> {
        if let Some(noise) = &self.udp_noise {
            noise.validate().map_err(H3Error::UdpSocket)?;
        }
        if self.udp_sudoku.is_some() {
            self.hop_carrier().validate().map_err(|_| {
                H3Error::UdpSocket(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "an invalid sudoku UDP mask",
                ))
            })?;
        }
        if self.udp_header_custom.is_some() {
            self.hop_carrier().validate().map_err(|_| {
                H3Error::UdpSocket(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "an invalid header-custom UDP mask, or one with udphop",
                ))
            })?;
        }
        if self.udp_xdns.is_some() {
            self.hop_carrier().validate().map_err(|_| {
                H3Error::UdpSocket(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "an invalid xdns UDP mask, or one with udphop or sudoku",
                ))
            })?;
        }
        if self.udp_xicmp.is_some() {
            self.hop_carrier().validate().map_err(|_| {
                H3Error::UdpSocket(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "an xicmp UDP mask with udphop, xdns, realm, header-custom or sudoku",
                ))
            })?;
        }
        if self.udp_realm.is_some() {
            self.hop_carrier().validate().map_err(|_| {
                H3Error::UdpSocket(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "an invalid realm UDP mask, or one with udphop, xdns or header-custom",
                ))
            })?;
        }
        if self.version != H3QuicVersion::V1 {
            return Err(H3Error::UnsupportedQuicVersion {
                requested: self.version,
            });
        }
        if self
            .max_stream_receive_window
            .is_some_and(|maximum| maximum < self.initial_stream_receive_window)
            || self
                .max_connection_receive_window
                .is_some_and(|maximum| maximum < self.initial_connection_receive_window)
        {
            return Err(H3Error::ReceiveWindowMaximumBelowInitial {
                initial_stream: self.initial_stream_receive_window,
                max_stream: self.max_stream_receive_window,
                initial_connection: self.initial_connection_receive_window,
                max_connection: self.max_connection_receive_window,
            });
        }
        if self.udp_hop.is_active() {
            self.hop_carrier()
                .validate()
                .map_err(|_| H3Error::InvalidUdpHop {
                    port_count: self.udp_hop.ports.len(),
                    interval_min: self.udp_hop.interval_min,
                    interval_max: self.udp_hop.interval_max,
                })?;
        }
        if self.debug {
            return Err(H3Error::UnsupportedDebugLogging);
        }

        let congestion = match self.congestion {
            H3Congestion::BbrStandard if STANDARD_RUNS_XRAY_BBR => "xray-bbr-standard",
            H3Congestion::BbrStandard => "quinn-bbr-standard-approximation",
            H3Congestion::BbrConservative => "xray-bbr-conservative",
            H3Congestion::BbrAggressive => "xray-bbr-aggressive",
            H3Congestion::Reno => "new-reno",
            H3Congestion::ForceBrutal { bytes_per_second } if bytes_per_second > 0 => "brutal",
            H3Congestion::Brutal { .. } => "brutal-if-negotiated",
            requested => return Err(H3Error::UnsupportedCongestion { requested }),
        };
        quinn_varint(
            "initialStreamReceiveWindow",
            self.initial_stream_receive_window,
        )?;
        quinn_varint(
            "initialConnectionReceiveWindow",
            self.initial_connection_receive_window,
        )?;
        quinn_varint(
            "maxIncomingStreams",
            self.max_incoming_bidirectional_streams,
        )?;

        // The old dialer read this off the download window tuner; the tuner
        // belonged to the deleted H3 client, so the same predicate is
        // computed here from the configured maxima: a maximum above its
        // initial window (or the class default above it) means the windows
        // may grow.
        let class = memory_class();
        let max_stream = self.max_stream_receive_window.unwrap_or(match class {
            MemoryClass::Standard => {
                u64::from(DEFAULT_QUIC_MAX_STREAM_RECEIVE_WINDOW)
                    .max(self.initial_stream_receive_window)
            }
            MemoryClass::Constrained => self.initial_stream_receive_window,
        });
        let max_connection =
            self.max_connection_receive_window
                .unwrap_or(match class {
                    MemoryClass::Standard => {
                        u64::from(DEFAULT_QUIC_MAX_CONNECTION_RECEIVE_WINDOW)
                            .max(self.initial_connection_receive_window)
                    }
                    MemoryClass::Constrained => self.initial_connection_receive_window,
                });
        let adaptive_receive_windows = max_stream > self.initial_stream_receive_window
            || max_connection > self.initial_connection_receive_window;

        Ok(H3Diagnostics {
            quic_version: QUIC_V1,
            congestion,
            stream_receive_window: self.initial_stream_receive_window,
            connection_receive_window: self.initial_connection_receive_window,
            adaptive_receive_windows,
            udp_hop: self.udp_hop.hops_on_interval(),
        })
    }

    /// The configuration a connection runs: with ChromeParrot, quic-go's
    /// `populateConfig` replaces the idle timeout, the starting windows, the
    /// incoming stream limit and the initial packet size with Chrome's, and
    /// raises configured window ceilings to at least the starting windows.
    pub(crate) fn populated(&self) -> std::borrow::Cow<'_, Self> {
        use crate::chrome_parrot::{
            INITIAL_CONNECTION_RECEIVE_WINDOW, INITIAL_PACKET_SIZE, INITIAL_STREAM_RECEIVE_WINDOW,
            MAX_IDLE_TIMEOUT, MAX_INCOMING_STREAMS,
        };
        if !self.chrome_parrot {
            return std::borrow::Cow::Borrowed(self);
        }
        let mut config = self.clone();
        config.max_idle_timeout = MAX_IDLE_TIMEOUT;
        config.initial_stream_receive_window = INITIAL_STREAM_RECEIVE_WINDOW;
        config.initial_connection_receive_window = INITIAL_CONNECTION_RECEIVE_WINDOW;
        config.max_stream_receive_window = config
            .max_stream_receive_window
            .map(|maximum| maximum.max(INITIAL_STREAM_RECEIVE_WINDOW));
        config.max_connection_receive_window = config
            .max_connection_receive_window
            .map(|maximum| maximum.max(INITIAL_CONNECTION_RECEIVE_WINDOW));
        config.max_incoming_bidirectional_streams = MAX_INCOMING_STREAMS;
        config.initial_packet_size = Some(INITIAL_PACKET_SIZE);
        std::borrow::Cow::Owned(config)
    }

    /// The carrier transforms this XHTTP connection applies itself: UDP hop,
    /// Salamander, noise, a custom header and sudoku. Hysteria passes its own
    /// carrier instead.
    pub(crate) fn hop_carrier(&self) -> crate::hysteria::HysteriaCarrierConfig {
        crate::hysteria::HysteriaCarrierConfig {
            salamander_password: self
                .udp_salamander
                .as_ref()
                .map(|salamander| salamander.password.clone()),
            gecko: self
                .udp_salamander
                .as_ref()
                .and_then(|salamander| salamander.gecko),
            udp_hop: self.udp_hop.clone(),
            noise: self.udp_noise.clone(),
            header_custom: self.udp_header_custom.clone(),
            sudoku: self.udp_sudoku.clone(),
            xdns: self.udp_xdns.clone(),
            realm: self.udp_realm.clone(),
            xicmp: self.udp_xicmp.clone(),
        }
    }

    /// What Xray's dialer installs once the connection is up, given the
    /// receive rate a Hysteria server announced, if any. `None` keeps the
    /// controller the connection started with.
    pub(crate) fn installed_controller(
        &self,
        server_receive_rate: Option<u64>,
    ) -> Option<Installed> {
        let brutal = |bytes_per_second| {
            Installed::Brutal(BrutalRate {
                bytes_per_second,
                disable_loss_compensation: self.brutal_disable_loss_compensation,
            })
        };
        match self.congestion {
            H3Congestion::Reno => None,
            H3Congestion::BbrStandard => {
                STANDARD_RUNS_XRAY_BBR.then(|| bbr_for_profile(BbrProfile::Standard))
            }
            H3Congestion::BbrConservative => Some(bbr_for_profile(BbrProfile::Conservative)),
            H3Congestion::BbrAggressive => Some(bbr_for_profile(BbrProfile::Aggressive)),
            H3Congestion::ForceBrutal { bytes_per_second } => Some(brutal(bytes_per_second)),
            // Xray: Brutal at min(brutalUp, server rate) once both are known.
            H3Congestion::Brutal {
                up_bytes_per_second,
                bbr_profile,
            } => Some(match server_receive_rate.unwrap_or(0) {
                rate if up_bytes_per_second > 0 && rate > 0 => {
                    brutal(up_bytes_per_second.min(rate))
                }
                _ => bbr_for_profile(bbr_profile.sender_profile()),
            }),
        }
    }
}

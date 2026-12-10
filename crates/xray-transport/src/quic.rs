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

use bytes::Bytes;
use quinn::{ClientConfig as QuinnClientConfig, Connection as QuinnConnection, Endpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{SocketProtector, TransportError, TransportStream};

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
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(quic.max_idle_timeout)
            .map_err(|error| TransportError::TlsConfig(error.to_string()))?,
    ));
    transport.keep_alive_interval(Some(quic.keep_alive_period));
    transport.stream_receive_window(quinn::VarInt::from_u32(quic.stream_receive_window));
    transport.receive_window(quinn::VarInt::from_u32(quic.connection_receive_window));
    if quic.disable_path_mtu_discovery {
        transport.mtu_discovery_config(None);
    }
    if quic.max_incoming_streams > 0 {
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u64(
            quic.max_incoming_streams,
        ));
    }
    // Congestion control is a compile-time type in quinn: Reno and BBR
    // are its built-ins, selected here; Brutal is registered by the
    // Hysteria module on its own endpoint.
    match quic.congestion {
        QuicCongestion::Reno => {
            transport.congestion_controller_factory(Arc::new(
                quinn::congestion::NewRenoConfig::default(),
            ));
        }
        QuicCongestion::Bbr => {
            transport.congestion_controller_factory(Arc::new(
                quinn::congestion::BbrConfig::default(),
            ));
        }
        QuicCongestion::ForceBrutal { .. } => {
            return Err(TransportError::TlsConfig(
                "force-brutal needs the Hysteria endpoint; use the hysteria module".to_owned(),
            ));
        }
    }
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_config)
        .map_err(|error| TransportError::TlsConfig(error.to_string()))?;
    let mut client_config = QuinnClientConfig::new(Arc::new(crypto));
    client_config.transport_config(Arc::new(transport));
    Ok(client_config)
}

/// Open a QUIC connection to `addr` from a protected UDP socket.
///
/// The socket is bound on a wildcard address, protected through
/// `socket_protector` before any I/O, and handed to the endpoint. The
/// caller supplies the quinn client config (built by
/// [`quinn_client_config`]).
pub async fn connect_quic(
    addr: SocketAddr,
    server_name: &str,
    client_config: QuinnClientConfig,
    socket_protector: Option<&dyn SocketProtector>,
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
        quinn::EndpointConfig::default(),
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
        let mut read = Box::pin(self.recv.read(&mut chunk));
        match read.as_mut().poll(cx) {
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
        let mut write = Box::pin(self.send.write(data));
        match write.as_mut().poll(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(input.len())),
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

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut finish = Box::pin(self.send.finish());
        match finish.as_mut().poll(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(error)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, error.to_string())))
            }
            Poll::Pending => Poll::Pending,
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

//! Masked-QUIC carrier: one protected QUIC connection over a UDP socket
//! that may wear Xray's UDP masks.
//!
//! Ported from the old `stream/xhttp/h3.rs` dial half. The H3 *client* half
//! of that file is gone — the flat `xhttp`, `masque` and `hysteria` modules
//! build their own `h3` clients on the connection this module returns —
//! but the dial half has no flat replacement: it is the only place that
//! binds a protected UDP socket, introduces a `realm` socket to the server,
//! wraps it in the `HysteriaCarrierConfig` masks (Salamander, noise,
//! `header-custom`, `sudoku`, `xdns`, `xicmp`, UDP hop), and builds the
//! Quinn client config with Xray's congestion controllers (Xray BBR
//! profiles, Brutal via a post-handshake controller switch).
//!
//! Callers:
//! * `hysteria::client` dials through [`connect_quic_transport_with_datagrams`]
//!   with its own carrier and a [`ControllerSwitch`] it installs Brutal on
//!   after authentication.
//! * `dns` dials DNS-over-QUIC through [`connect_quic_transport`].
//! * the dialer's XHTTP-over-HTTP/3 path dials through
//!   [`connect_quic_transport_candidates`] (see `dialer.rs`).
//!
//! A connection's carrier can hop to a fresh protected socket while the
//! connection lives: [`move_udp_carrier`] starts that task, at every
//! `udphop` interval and whenever `network_changes` report that the OS
//! network changed. The task holds the connection, so its owner aborts it
//! (or lets it end with the connection: it selects on `connection.closed()`).

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint, EndpointConfig, TransportConfig, VarInt};
use thiserror::Error;
use tokio::time::{sleep_until, Instant};

use crate::quic_congestion::{
    quinn_bbr, ControllerSwitch, RenoFactory, SwitchedFactory, STANDARD_RUNS_XRAY_BBR,
};
use crate::quic::{H3Congestion, H3Diagnostics, H3QuicConfig, H3QuicVersion};
use crate::tcp::canonicalize_socket_addr;
use crate::{
    memory_class, HappyEyeballsConfig, MemoryClass, SocketHandle, SocketProtector, TransportError,
};

const QUIC_V1: u32 = 0x0000_0001;

/// Datagrams an XHTTP H3 or DoQ endpoint reads per receive call.
///
/// Every XHTTP H3 request owns a QUIC connection and its own endpoint, and
/// quinn sized each endpoint's receive buffer for 32 datagrams. With UDP GRO
/// on Linux and Android a datagram holds up to 64 segments, so the buffer
/// took 2.9 MiB, and when datagrams queue up the kernel writes up to 64 KiB
/// into each slot it fills. Thirty-two downloads from Xray-core on Linux
/// kept 43 MiB of these buffers resident, and glibc's `calloc` zeroes a
/// reused one in full. Batches of eight down to one datagram moved as many
/// bytes as 32 within run-to-run noise, with GRO and without it; with four,
/// those downloads kept 2 MiB resident, and no endpoint's buffer exceeds
/// 368 KiB.
const XHTTP_RECEIVE_BATCH: usize = 4;
/// A constrained host reads two at a time, for at most 184 KiB per endpoint.
const CONSTRAINED_XHTTP_RECEIVE_BATCH: usize = 2;

/// QUIC connection, stream, and parity failures.
#[derive(Debug, Error)]
pub enum H3Error {
    #[error("HTTP/3 requires at least one resolved UDP candidate")]
    NoResolvedCandidate,
    #[error("QUIC requires TLS ALPN to be exactly `{expected}`")]
    InvalidAlpn { expected: &'static str },
    #[error("QUIC version {requested:?} is not implemented; phase one is fail-closed on v1")]
    UnsupportedQuicVersion { requested: H3QuicVersion },
    #[error(
        "a QUIC receive window maximum is below its initial size (stream {initial_stream}/{max_stream:?}, connection {initial_connection}/{max_connection:?})"
    )]
    ReceiveWindowMaximumBelowInitial {
        initial_stream: u64,
        max_stream: Option<u64>,
        initial_connection: u64,
        max_connection: Option<u64>,
    },
    #[error("QUIC congestion mode {requested:?} is not implemented without silent fallback")]
    UnsupportedCongestion { requested: H3Congestion },
    #[error(
        "QUIC congestion `brutal` follows the receive rate a Hysteria server announces; over XHTTP H3 use bbr, reno or force-brutal"
    )]
    BrutalNeedsHysteria,
    #[error(
        "invalid QUIC UDP hop ({port_count} ports, interval {interval_min:?}-{interval_max:?}): ports must be nonzero and both bounds at least 5 seconds"
    )]
    InvalidUdpHop {
        port_count: usize,
        interval_min: Duration,
        interval_max: Duration,
    },
    #[error("QUIC debug logging requires process-global quic-go hooks and is not implemented")]
    UnsupportedDebugLogging,
    #[error("invalid QUIC transport parameter `{name}`: {value}")]
    InvalidTransportParameter { name: &'static str, value: u128 },
    #[error("could not build QUIC TLS configuration: {0}")]
    TlsConfig(String),
    #[error("could not bind HTTP/3 UDP socket {addr}: {source}")]
    UdpBind {
        addr: SocketAddr,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("could not configure HTTP/3 UDP socket: {0}")]
    UdpSocket(#[source] io::Error),
    #[error("could not create QUIC endpoint: {0}")]
    Endpoint(#[source] io::Error),
    #[error("could not start QUIC connection: {0}")]
    ConnectStart(#[source] quinn::ConnectError),
    #[error("QUIC connection failed: {0}")]
    Connect(#[source] quinn::ConnectionError),
}

/// Everything required to connect one protected HTTP/3 destination.
#[derive(Clone)]
pub struct H3ConnectConfig {
    pub remote_addr: SocketAddr,
    pub server_name: String,
    pub tls_config: Arc<rustls::ClientConfig>,
    pub socket_protector: Option<Arc<dyn SocketProtector>>,
    pub quic: H3QuicConfig,
    /// What a `realm` mask's introduction takes from the dial.
    pub realm: Option<crate::realm::RealmEnv>,
    /// The connection takes a fresh socket whenever these report that the
    /// OS network changed, for the callers that keep it for long.
    pub network_changes: Option<crate::NetworkChanges>,
}

impl fmt::Debug for H3ConnectConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("H3ConnectConfig")
            .field("remote_addr", &self.remote_addr)
            .field("server_name", &self.server_name)
            .field("alpn_protocols", &self.tls_config.alpn_protocols)
            .field("socket_protector", &self.socket_protector.is_some())
            .field("quic", &self.quic)
            .field("realm", &self.realm.is_some())
            .field("network_changes", &self.network_changes.is_some())
            .finish()
    }
}

/// Bytes a QUIC connection may hold written but not yet acknowledged. quinn's
/// default is 10 MB per connection; with one connection per XHTTP H3 request,
/// a slow uplink made that 10 MB of memory per upload.
pub(crate) const QUIC_INITIAL_SEND_WINDOW: u64 = 2 * 1024 * 1024;
/// High bandwidth-delay paths may still grow to quinn's former 10 MB.
pub(crate) const QUIC_MAX_SEND_WINDOW: u64 = 10_000_000;
/// Uploaded bytes between send-window growth samples.
pub(crate) const QUIC_SEND_WINDOW_SAMPLE_BYTES: usize = 1024 * 1024;

/// One connection's send window, grown toward twice its congestion window.
#[derive(Debug)]
pub(crate) struct QuicSendWindow(AtomicU64);

impl QuicSendWindow {
    pub(crate) fn new() -> Self {
        Self(AtomicU64::new(QUIC_INITIAL_SEND_WINDOW))
    }

    /// Called after another sample of uploaded bytes, never from an idle
    /// timer, so a quiet connection keeps its small window.
    pub(crate) fn grow(&self, connection: &quinn::Connection) {
        let current = self.0.load(Ordering::Relaxed);
        if current == QUIC_MAX_SEND_WINDOW {
            return;
        }
        let target = connection
            .stats()
            .path
            .cwnd
            .saturating_mul(2)
            .clamp(QUIC_INITIAL_SEND_WINDOW, QUIC_MAX_SEND_WINDOW);
        if target > current {
            connection.set_send_window(target);
            self.0.store(target, Ordering::Relaxed);
        }
    }
}

/// What a hopping carrier moves: streams alone, or QUIC datagrams as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CarrierSocket {
    /// Streams alone, XHTTP's: the receive batch every XHTTP endpoint has.
    Streams,
    /// QUIC datagrams as well, MASQUE's: the datagram socket buffers.
    Datagrams,
}

/// Starts the task that moves one connection's carrier to a fresh socket:
/// at every `udphop` interval, and whenever `network_changes` report that
/// the OS network changed. `None` when the connection does neither. The
/// task holds the connection, so its owner aborts it.
pub(crate) fn move_udp_carrier(
    endpoint: &Endpoint,
    connection: &quinn::Connection,
    carrier: crate::hysteria::HysteriaCarrierConfig,
    protector: Option<Arc<dyn SocketProtector>>,
    wire_peer: SocketAddr,
    socket: CarrierSocket,
    network_changes: Option<&crate::NetworkChanges>,
) -> Option<tokio::task::JoinHandle<()>> {
    // A realm socket was introduced to the server and a new one needs a new
    // introduction; xdns and xicmp carry nothing over the UDP socket. The
    // next dial takes the new network.
    let fixed = carrier.realm.is_some() || carrier.xdns.is_some() || carrier.xicmp.is_some();
    let network = network_changes
        .filter(|_| !fixed)
        .map(crate::NetworkChanges::follow);
    if carrier.next_interval().is_none() && network.is_none() {
        return None;
    }
    Some(tokio::spawn(follow_udp_carrier(
        endpoint.clone(),
        connection.clone(),
        carrier,
        protector,
        wire_peer,
        socket,
        network,
    )))
}

/// Hops one connection's carrier as Xray's `udphop` finalmask does for any
/// UDP transport, with these deliberate differences: the timer starts once
/// the connection exists rather than at dial, every remote hop changes the
/// port, a remote hop also takes a fresh local socket, Quinn keeps the
/// previous socket until a few seconds after the new path authenticates, and
/// the task ends with the connection. A failed hop keeps the current
/// protected path until the next interval, as in Xray.
///
/// A change of the OS network takes a fresh socket towards the same peer,
/// which Xray-core does not do: the old socket's network is gone, and the
/// connection would otherwise sit out its idle timeout before a redial.
/// Where the old network is still there, as cellular is under Wi-Fi, the
/// peer's datagrams already on their way arrive on the old socket, which
/// Quinn goes on reading for those few seconds.
async fn follow_udp_carrier(
    endpoint: Endpoint,
    connection: quinn::Connection,
    carrier: crate::hysteria::HysteriaCarrierConfig,
    protector: Option<Arc<dyn SocketProtector>>,
    mut wire_peer: SocketAddr,
    socket: CarrierSocket,
    mut network: Option<tokio::sync::watch::Receiver<u64>>,
) {
    let logical_peer = connection.remote_address();
    loop {
        let hop = carrier.next_interval();
        if hop.is_none() && network.is_none() {
            return;
        }
        let next = tokio::select! {
            _ = connection.closed() => return,
            () = sleep_for(hop) => carrier.next_hop_peer(logical_peer, wire_peer),
            changed = network_changed(&mut network) => {
                if !changed {
                    // The signal's owner is gone: only the hops are left.
                    network = None;
                    continue;
                }
                wire_peer
            }
        };
        if rebind_carrier(
            &endpoint,
            logical_peer,
            next,
            &carrier,
            protector.as_deref(),
            socket,
        )
        .is_ok()
        {
            wire_peer = next;
        }
    }
}

async fn sleep_for(delay: Option<std::time::Duration>) {
    match delay {
        Some(delay) => tokio::time::sleep(delay).await,
        None => std::future::pending().await,
    }
}

/// Whether the network changed; `false` once nothing can report it.
async fn network_changed(network: &mut Option<tokio::sync::watch::Receiver<u64>>) -> bool {
    match network {
        Some(network) => network.changed().await.is_ok(),
        None => std::future::pending().await,
    }
}

fn rebind_carrier(
    endpoint: &Endpoint,
    logical_peer: SocketAddr,
    wire_peer: SocketAddr,
    carrier: &crate::hysteria::HysteriaCarrierConfig,
    protector: Option<&dyn SocketProtector>,
    kind: CarrierSocket,
) -> io::Result<()> {
    let socket = StdUdpSocket::bind(unspecified_bind_addr(logical_peer))?;
    if kind == CarrierSocket::Datagrams {
        configure_quic_datagram_socket(&socket);
    }
    crate::protect_std_udp_socket(&socket, protector).map_err(io::Error::other)?;
    socket.set_nonblocking(true)?;
    let socket = if carrier.enabled() {
        crate::hysteria::carrier::wrap(
            socket,
            logical_peer,
            wire_peer,
            carrier,
            &Default::default(),
        )?
    } else {
        direct_socket(socket, logical_peer)?
    };
    endpoint.rebind_abstract(match kind {
        // Keep the receive batch every XHTTP endpoint starts with.
        CarrierSocket::Streams => {
            crate::quic_receive_batch::cap(socket, xhttp_receive_batch(memory_class()))
        }
        CarrierSocket::Datagrams => socket,
    })
}

/// The socket of a connection without a carrier, as the dial makes it.
fn direct_socket(
    socket: StdUdpSocket,
    remote: SocketAddr,
) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
    #[cfg(target_os = "macos")]
    {
        crate::connected_quic::wrap(socket, remote)
    }
    #[cfg(not(target_os = "macos"))]
    {
        use quinn::Runtime as _;
        let _ = remote;
        quinn::TokioRuntime.wrap_udp_socket(socket)
    }
}

fn unspecified_bind_addr(remote: SocketAddr) -> SocketAddr {
    match remote.ip() {
        IpAddr::V4(_) => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
        IpAddr::V6(_) => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
    }
}

/// Returns the endpoint, its connection, diagnostics and the carrier's first
/// wire peer, which differs from the remote address only under UDP hop.
pub async fn connect_quic_transport(
    config: H3ConnectConfig,
    expected_alpn: &'static [u8],
) -> Result<(Endpoint, quinn::Connection, H3Diagnostics, SocketAddr), H3Error> {
    connect_quic_transport_with_datagrams(
        config,
        expected_alpn,
        None,
        None,
        Default::default(),
        None,
    )
    .await
}

/// Optional receive/send byte budgets and advertised frame-size cap for QUIC datagrams.
/// `None` preserves the existing XHTTP/DoQ transport configuration.
///
/// A congestion choice that switches once the connection is up does so with
/// `switch` when the caller passes one, as Hysteria does after
/// authentication; otherwise right after the handshake, as Xray's XHTTP
/// dialer does after `DialEarly`. Hysteria's [`H3Congestion::Brutal`] needs
/// the caller's switch.
pub(crate) async fn connect_quic_transport_with_datagrams(
    config: H3ConnectConfig,
    expected_alpn: &'static [u8],
    datagram_buffers: Option<(usize, usize, u16)>,
    carrier: Option<&crate::hysteria::HysteriaCarrierConfig>,
    session: crate::hysteria::carrier::CarrierSession,
    switch: Option<&Arc<ControllerSwitch>>,
) -> Result<(Endpoint, quinn::Connection, H3Diagnostics, SocketAddr), H3Error> {
    drop(crate::tls::parse_tls_server_name(&config.server_name)?);
    let mut config = config;
    if config.quic.chrome_parrot {
        config.quic = config.quic.populated().into_owned();
    }
    let diagnostics = config.quic.diagnostics()?;
    if config.tls_config.alpn_protocols.len() != 1
        || config.tls_config.alpn_protocols[0].as_slice() != expected_alpn
    {
        let expected = std::str::from_utf8(expected_alpn).unwrap_or("<binary>");
        return Err(H3Error::InvalidAlpn { expected });
    }

    let own_carrier = config.quic.hop_carrier();
    let carrier = carrier.or_else(|| own_carrier.enabled().then_some(&own_carrier));
    if matches!(config.quic.congestion, H3Congestion::Brutal { .. }) && switch.is_none() {
        return Err(H3Error::BrutalNeedsHysteria);
    }
    // Without the caller's switch, this connection installs its controller
    // itself once the handshake completes.
    let own_switch = (switch.is_none() && config.quic.congestion.switches())
        .then(|| Arc::new(ControllerSwitch::default()));
    let (endpoint_config, client_config) = build_quinn_config(
        &config,
        datagram_buffers,
        carrier.map_or(0, |c| c.wire_overhead()),
        switch.or(own_switch.as_ref()),
    )?;
    let remote_addr = canonicalize_socket_addr(config.remote_addr);
    let realm = carrier.and_then(|carrier| carrier.realm.as_ref());
    let (socket, realm_peer) = match realm {
        // The realm mask introduces its own socket to the server first.
        Some(realm) => {
            let env = config.realm.as_ref().ok_or_else(|| {
                H3Error::UdpSocket(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a realm UDP mask needs the dial's resolver",
                ))
            })?;
            let udp =
                crate::realm::RealmUdp::open(realm.family, config.socket_protector.as_deref())?;
            // Boxed: the introduction would otherwise grow every dial's
            // future.
            let peer = Box::pin(crate::realm::establish(&udp, realm, env))
                .await
                .map_err(|error| H3Error::UdpSocket(io::Error::other(error)))?;
            let socket = udp.into_std().map_err(H3Error::UdpSocket)?;
            if datagram_buffers.is_some() {
                configure_quic_datagram_socket(&socket);
            }
            (socket, Some(peer))
        }
        None => {
            let bind_addr = unspecified_bind_addr(remote_addr);
            let socket = StdUdpSocket::bind(bind_addr).map_err(|source| H3Error::UdpBind {
                addr: bind_addr,
                source,
            })?;
            if datagram_buffers.is_some() {
                configure_quic_datagram_socket(&socket);
            }
            protect_quic_socket(&socket, config.socket_protector.as_deref())?;
            socket.set_nonblocking(true).map_err(H3Error::UdpSocket)?;
            (socket, None)
        }
    };

    let mut wire_peer = remote_addr;
    let mut session = session;
    let socket = if let Some(carrier) = carrier.filter(|c| c.enabled()) {
        // An xdns client opens with the connection, unless the caller's
        // session brought one.
        session
            .open_xdns(carrier, config.socket_protector.clone())
            .await
            .map_err(H3Error::UdpSocket)?;
        session
            .open_xicmp(carrier, remote_addr.ip(), config.socket_protector.clone())
            .await
            .map_err(H3Error::UdpSocket)?;
        wire_peer = realm_peer.unwrap_or_else(|| carrier.next_peer(remote_addr));
        crate::hysteria::carrier::wrap(socket, remote_addr, wire_peer, carrier, &session)
            .map_err(H3Error::UdpSocket)?
    } else {
        // Every connection owns its socket and talks to one peer, so XHTTP H3
        // takes the connected send path too: an unconnected macOS socket looks
        // up the route for every datagram, which made `sendmsg` the largest
        // cost of an XHTTP H3 upload.
        #[cfg(target_os = "macos")]
        {
            crate::connected_quic::wrap(socket, remote_addr).map_err(H3Error::UdpSocket)?
        }
        #[cfg(not(target_os = "macos"))]
        {
            use quinn::Runtime as _;
            quinn::TokioRuntime
                .wrap_udp_socket(socket)
                .map_err(H3Error::Endpoint)?
        }
    };
    // XHTTP and DoQ open an endpoint for every connection; Hysteria keeps one
    // endpoint, and quinn's batch, for all of its traffic.
    let socket = if datagram_buffers.is_none() {
        crate::quic_receive_batch::cap(socket, xhttp_receive_batch(memory_class()))
    } else {
        socket
    };
    let endpoint = Endpoint::new_with_abstract_socket(
        endpoint_config,
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(H3Error::Endpoint)?;
    let connecting = endpoint
        .connect_with(client_config, remote_addr, &config.server_name)
        .map_err(H3Error::ConnectStart)?;
    let connection = connecting.await.map_err(H3Error::Connect)?;
    if let Some(own_switch) = own_switch {
        if let Some(installed) = config.quic.installed_controller(None) {
            own_switch.install(installed);
        }
    }
    Ok((endpoint, connection, diagnostics, wire_peer))
}

/// Connects the first successful protected UDP candidate.
///
/// A missing or zero-delay Happy Eyeballs policy preserves the legacy first
/// candidate behavior. When enabled, candidates use the shared stable family
/// ordering plus the configured delay and concurrency bound. Socket
/// protection failure is fatal because trying an unprotected fallback would
/// leak QUIC outside the caller's VPN routing boundary.
pub async fn connect_quic_transport_candidates(
    config: H3ConnectConfig,
    expected_alpn: &'static [u8],
    candidates: &[SocketAddr],
    happy_eyeballs: Option<&HappyEyeballsConfig>,
) -> Result<(Endpoint, quinn::Connection, H3Diagnostics, SocketAddr), H3Error> {
    let first = candidates
        .first()
        .copied()
        .ok_or(H3Error::NoResolvedCandidate)?;
    // A realm socket goes to the punched peer whatever the address: racing
    // candidates would introduce several sockets for one connection.
    let Some(happy_eyeballs) = happy_eyeballs.filter(|policy| {
        !policy.try_delay.is_zero()
            && candidates.len() >= 2
            && config.quic.udp_realm.is_none()
            && config.quic.udp_xicmp.is_none()
    }) else {
        let mut config = config;
        config.remote_addr = first;
        return connect_quic_transport(config, expected_alpn).await;
    };

    race_h3_candidates(candidates, happy_eyeballs, move |candidate| {
        let mut config = config.clone();
        config.remote_addr = candidate;
        async move { connect_quic_transport(config, expected_alpn).await }
    })
    .await
}

async fn race_h3_candidates<T, Connect, ConnectFuture>(
    candidates: &[SocketAddr],
    policy: &HappyEyeballsConfig,
    connect: Connect,
) -> Result<T, H3Error>
where
    Connect: Fn(SocketAddr) -> ConnectFuture,
    ConnectFuture: Future<Output = Result<T, H3Error>>,
{
    let ordered = policy.order_candidates(candidates);
    let first = ordered
        .first()
        .copied()
        .ok_or(H3Error::NoResolvedCandidate)?;
    let mut attempts = FuturesUnordered::new();
    attempts.push(connect(first));

    let mut next_index = 1;
    let mut next_launch_at = Instant::now().checked_add(policy.try_delay);
    let mut last_error = None;
    loop {
        if attempts.is_empty() {
            return Err(last_error.unwrap_or(H3Error::NoResolvedCandidate));
        }

        let result = if next_index < ordered.len() && attempts.len() < policy.max_concurrent.get()
        {
            match next_launch_at {
                Some(deadline) => {
                    tokio::select! {
                        result = attempts.next() => result,
                        () = sleep_until(deadline) => {
                            attempts.push(connect(ordered[next_index]));
                            next_index += 1;
                            next_launch_at = Instant::now().checked_add(policy.try_delay);
                            continue;
                        }
                    }
                }
                None => attempts.next().await,
            }
        } else {
            attempts.next().await
        };

        let Some(result) = result else {
            return Err(last_error.unwrap_or(H3Error::NoResolvedCandidate));
        };
        match result {
            Ok(client) => return Ok(client),
            Err(error) if is_socket_protection_error(&error) => return Err(error),
            Err(error) => last_error = Some(error),
        }

        if next_index < ordered.len() {
            attempts.push(connect(ordered[next_index]));
            next_index += 1;
            next_launch_at = Instant::now().checked_add(policy.try_delay);
        }
    }
}

fn is_socket_protection_error(error: &H3Error) -> bool {
    matches!(
        error,
        H3Error::Transport(TransportError::SocketProtection(_))
    )
}

struct EmptyConnectionId;

impl quinn::ConnectionIdGenerator for EmptyConnectionId {
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        quinn::ConnectionId::new(&[])
    }

    fn cid_len(&self) -> usize {
        0
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

fn build_quinn_config(
    config: &H3ConnectConfig,
    datagram_buffers: Option<(usize, usize, u16)>,
    wire_overhead: usize,
    switch: Option<&Arc<ControllerSwitch>>,
) -> Result<(EndpointConfig, ClientConfig), H3Error> {
    let mut endpoint = EndpointConfig::default();
    endpoint.supported_versions(vec![QUIC_V1]);
    if config.quic.chrome_parrot {
        // Xray gives a ChromeParrot dial's Transport quic-go's
        // ZeroLengthConnectionIDGenerator.
        endpoint.cid_generator(|| Box::new(EmptyConnectionId));
    } else if let Some(len) = config.quic.connection_id_len {
        let len = usize::from(len);
        endpoint
            .cid_generator(move || Box::new(quinn_proto::RandomConnectionIdGenerator::new(len)));
    } else if datagram_buffers.is_some() {
        // Hysteria owns one connection per endpoint and keeps a fixed server
        // address, so incoming packets need no connection ID for demultiplexing.
        // This saves eight bytes per server packet. Local socket rebinds still
        // address the server using its nonempty CID, as in native Hysteria.
        endpoint.cid_generator(|| Box::new(EmptyConnectionId));
    }

    let stream_window = quinn_varint(
        "initialStreamReceiveWindow",
        config.quic.initial_stream_receive_window,
    )?;
    let connection_window = quinn_varint(
        "initialConnectionReceiveWindow",
        config.quic.initial_connection_receive_window,
    )?;
    let max_incoming = quinn_varint(
        "maxIncomingStreams",
        config.quic.max_incoming_bidirectional_streams,
    )?;
    let idle_timeout = config.quic.max_idle_timeout.try_into().map_err(|_| {
        H3Error::InvalidTransportParameter {
            name: "maxIdleTimeout",
            value: config.quic.max_idle_timeout.as_millis(),
        }
    })?;

    let mut transport = TransportConfig::default();
    transport
        .max_idle_timeout(Some(idle_timeout))
        .keep_alive_interval(config.quic.keep_alive_interval)
        .stream_receive_window(stream_window)
        .receive_window(connection_window)
        .max_concurrent_bidi_streams(max_incoming)
        .send_window(QUIC_INITIAL_SEND_WINDOW);
    if let Some((receive, send, frame_size)) = datagram_buffers {
        transport.datagram_receive_buffer_size(Some(receive));
        transport.datagram_send_buffer_size(send);
        transport.advertised_datagram_frame_size(Some(frame_size));
    }
    if wire_overhead > 0 {
        // Reserve Salamander's salt and a custom prefix within the normal
        // IPv6-safe wire budget, never below QUIC's 1200-byte minimum.
        let mut mtu = quinn::MtuDiscoveryConfig::default();
        let budget = 1452usize.saturating_sub(wire_overhead).max(1200);
        mtu.upper_bound(budget as u16);
        transport.mtu_discovery_config(Some(mtu));
    }
    if let Some(size) = config.quic.initial_packet_size {
        transport.initial_mtu(size).min_mtu(size);
    }
    if config.quic.disable_path_mtu_discovery {
        transport.mtu_discovery_config(None);
    }
    // quic-go's `Transport.DisableGSO`.
    transport.enable_segmentation_offload(!config.quic.disable_gso);
    if config.quic.chrome_parrot {
        transport
            .chrome_parrot(true)
            .max_concurrent_uni_streams(varint(crate::chrome_parrot::MAX_INCOMING_UNI_STREAMS));
    }
    match config.quic.congestion {
        H3Congestion::BbrStandard if !STANDARD_RUNS_XRAY_BBR => {
            transport.congestion_controller_factory(quinn_bbr());
        }
        H3Congestion::Reno => {
            transport.congestion_controller_factory(Arc::new(RenoFactory));
        }
        H3Congestion::ForceBrutal {
            bytes_per_second: 0,
        } => {
            return Err(H3Error::UnsupportedCongestion {
                requested: config.quic.congestion,
            });
        }
        H3Congestion::BbrStandard
        | H3Congestion::BbrConservative
        | H3Congestion::BbrAggressive
        | H3Congestion::Brutal { .. }
        | H3Congestion::ForceBrutal { .. } => {
            let Some(switch) = switch else {
                return Err(match config.quic.congestion {
                    H3Congestion::Brutal { .. } => H3Error::BrutalNeedsHysteria,
                    requested => H3Error::UnsupportedCongestion { requested },
                });
            };
            transport.congestion_controller_factory(Arc::new(SwitchedFactory(Arc::clone(switch))));
        }
    }

    let crypto = QuicClientConfig::try_from(Arc::clone(&config.tls_config))
        .map_err(|error| H3Error::TlsConfig(error.to_string()))?;
    let mut client = ClientConfig::new(Arc::new(crypto));
    client
        .version(QUIC_V1)
        .transport_config(Arc::new(transport));
    if config.quic.chrome_parrot {
        client.initial_dst_cid_provider(Arc::new(|| {
            quinn::ConnectionIdGenerator::generate_cid(
                &mut quinn_proto::RandomConnectionIdGenerator::new(
                    crate::chrome_parrot::INITIAL_CONNECTION_ID_LEN,
                ),
            )
        }));
    }
    Ok((endpoint, client))
}

pub(crate) fn quinn_varint(name: &'static str, value: u64) -> Result<VarInt, H3Error> {
    VarInt::from_u64(value).map_err(|_| H3Error::InvalidTransportParameter {
        name,
        value: u128::from(value),
    })
}

fn varint(value: u64) -> VarInt {
    VarInt::from_u64(value).unwrap_or(VarInt::MAX)
}

fn xhttp_receive_batch(class: MemoryClass) -> usize {
    match class {
        MemoryClass::Standard => XHTTP_RECEIVE_BATCH,
        MemoryClass::Constrained => CONSTRAINED_XHTTP_RECEIVE_BATCH,
    }
}

// Match the bounded carrier buffer request used by the Go QUIC references.
// The OS can clamp/refuse it. These are kernel queues, not process RSS.
pub(crate) fn configure_quic_datagram_socket(socket: &StdUdpSocket) {
    let socket = socket2::SockRef::from(socket);
    let _ = socket.set_recv_buffer_size(7 * 1024 * 1024);
    let _ = socket.set_send_buffer_size(7 * 1024 * 1024);
}

fn protect_quic_socket(
    socket: &StdUdpSocket,
    protector: Option<&dyn SocketProtector>,
) -> Result<(), H3Error> {
    if let Some(protector) = protector {
        protector
            .protect(SocketHandle::from_std_udp_socket(socket))
            .map_err(TransportError::SocketProtection)?;
    }
    Ok(())
}

/// A quinn connection dies with its endpoint's socket, and an H3 session
/// keeps only the connection. Hold the endpoint in a task until the
/// connection closes, so the session outlives the dial; abort the
/// in-flight hop task with it, so no task outlives the session it moves.
/// (Moved here from `dialer.rs` so the XDRIVE and MASQUE H3 dials — which
/// also keep only the connection — share it.)
pub(crate) fn keep_quic_endpoint_alive(
    endpoint: quinn::Endpoint,
    connection: &quinn::Connection,
    hop: Option<tokio::task::JoinHandle<()>>,
) {
    let watch = connection.clone();
    tokio::spawn(async move {
        let _endpoint = endpoint;
        watch.closed().await;
        if let Some(hop) = hop {
            hop.abort();
        }
    });
}

//! SOCKS inbound: SOCKS5 (with optional RFC 1929 password auth) and
//! SOCKS4, plus the UDP associate path and TPROXY.
//!
//! A SOCKS5 CONNECT is: greeting -> method selection -> request ->
//! route -> dial -> success reply -> relay. A UDP ASSOCIATE keeps the
//! TCP connection open as the control channel and relays datagrams
//! through the shared [`UdpRelayTable`]. SOCKS4 is CONNECT only.
//!
//! TPROXY (Linux only) lives in the [`tproxy`] submodule: it binds a
//! listener that receives flows the kernel redirected, reads the
//! original destination with `SO_ORIGINAL_DST`, and serves them like
//! SOCKS CONNECTs with no greeting. On non-Linux platforms the tproxy
//! listener returns [`CoreError::UnsupportedTproxyPlatform`].

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use xray_config::{InboundSniffingConfig, SocksInboundSettings};
use xray_proxy::inbound::{
    negotiate_socks5, parse_socks4_connect, parse_socks5_request_message,
    write_socks5_command_not_supported, write_socks5_failure, write_socks5_success,
    write_socks5_success_with_bind, SocksCommand, SocksRequest,
};

use crate::connection::ConnectionRegistry;
use crate::outbound::OutboundRouter;
use crate::policy::PolicyStore;
use crate::sniffing::{classify_first_payload, should_override, sniff_stream, SniffedDestination};
use crate::udp_ingress::UdpRelayTable;
use crate::{CoreError, SessionInfo};

/// Serves one accepted SOCKS connection (v5 or v4, detected by the
/// first byte: 0x05 = SOCKS5, 0x04 = SOCKS4).
pub async fn serve_socks_connection(
    mut stream: TcpStream,
    settings: SocksInboundSettings,
    inbound_tag: String,
    router: Arc<OutboundRouter>,
    udp_table: Arc<UdpRelayTable>,
    registry: Arc<ConnectionRegistry>,
    sniffing: Option<InboundSniffingConfig>,
    policy: Arc<PolicyStore>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), CoreError> {
    let mut first = [0u8; 1];
    stream
        .peek(&mut first)
        .await
        .map_err(CoreError::Io)?;
    match first[0] {
        5 => {
            serve_socks5(
                stream, settings, inbound_tag, router, udp_table, registry, sniffing, policy,
                shutdown,
            )
            .await
        }
        4 => {
            serve_socks4(
                stream, settings, inbound_tag, router, registry, sniffing, policy, shutdown,
            )
            .await
        }
        _ => Err(CoreError::Socks(
            xray_proxy::inbound::SocksParseError::UnsupportedVersion(first[0]),
        )),
    }
}

async fn serve_socks5(
    mut stream: TcpStream,
    settings: SocksInboundSettings,
    inbound_tag: String,
    router: Arc<OutboundRouter>,
    udp_table: Arc<UdpRelayTable>,
    registry: Arc<ConnectionRegistry>,
    sniffing: Option<InboundSniffingConfig>,
    policy: Arc<PolicyStore>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), CoreError> {
    let user = negotiate_socks5(&mut stream, &settings.auth)
        .await
        .map_err(CoreError::Socks)?;
    let request = parse_socks5_request_message(&mut stream)
        .await
        .map_err(CoreError::Socks)?;
    let _ = user;
    match request.command {
        SocksCommand::Connect => {
            serve_socks_connect(
                stream,
                request,
                inbound_tag,
                router,
                registry,
                sniffing,
                policy,
                shutdown,
            )
            .await
        }
        SocksCommand::UdpAssociate => {
            serve_socks_udp_associate(stream, request, settings, inbound_tag, udp_table, shutdown)
                .await
        }
    }
}

async fn serve_socks4(
    mut stream: TcpStream,
    _settings: SocksInboundSettings,
    inbound_tag: String,
    router: Arc<OutboundRouter>,
    registry: Arc<ConnectionRegistry>,
    sniffing: Option<InboundSniffingConfig>,
    policy: Arc<PolicyStore>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), CoreError> {
    let target = parse_socks4_connect(&mut stream)
        .await
        .map_err(CoreError::Socks)?;
    let request = SocksRequest {
        command: SocksCommand::Connect,
        target,
    };
    serve_socks_connect(
        stream,
        request,
        inbound_tag,
        router,
        registry,
        sniffing,
        policy,
        shutdown,
    )
    .await
}

async fn serve_socks_connect(
    mut stream: TcpStream,
    request: SocksRequest,
    inbound_tag: String,
    router: Arc<OutboundRouter>,
    registry: Arc<ConnectionRegistry>,
    sniffing: Option<InboundSniffingConfig>,
    policy: Arc<PolicyStore>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), CoreError> {
    let peer = stream.peer_addr().ok();
    let local = stream.local_addr().ok();
    let _effective = policy.effective(0);
    let session = SessionInfo {
        inbound_tag: Some(inbound_tag.clone()),
        source: peer,
        local,
        ..SessionInfo::default()
    };
    let target = request.target.clone();
    // Blackhole pre-check: the router reports the blackhole sentinel
    // instead of dialling; answer with the configured response bytes.
    let tcp = router.select_tcp_outbound_for_session(&session, &target)?;
    if tcp.protocol_name() == "blackhole" {
        let response = router.blackhole_response(tcp.tag());
        if response.is_empty() {
            write_socks5_failure(&mut stream)
                .await
                .map_err(CoreError::Socks)?;
        } else {
            stream
                .write_all(&response)
                .await
                .map_err(CoreError::Io)?;
        }
        return Ok(());
    }
    let (mut outbound, tag) = tokio::select! {
        result = router.dial_tcp_for_session(&session, &target) => result?,
        _ = shutdown.changed() => return Err(CoreError::AlreadyStopped),
    };
    write_socks5_success(&mut stream)
        .await
        .map_err(CoreError::Socks)?;
    let connection = registry.register(
        Some(inbound_tag.clone()),
        Some(tag.clone()),
        xray_routing::Network::Tcp,
        target.clone(),
    );
    let (connection_id, _traffic) = connection;
    registry.mark_active(connection_id);
    // Sniffing (when configured): the first outbound bytes are peeked
    // for a domain, and a sniffed domain that the config wants to
    // override with re-routes the flow — only before any byte has been
    // relayed, which is exactly this point (nothing relayed yet).
    // Audit-1029 C5: the old code discarded the config here (`let _ =
    // sniffing;`), so a sniffed domain never re-routed anything. Now
    // the first bytes are sniffed and, when they name a different
    // domain the config wants to override with, the flow is re-dialled
    // to that domain; the peeked bytes are replayed verbatim onto
    // whichever outbound wins. A failed re-dial falls back to the
    // original outbound instead of dropping the flow.
    let mut peeked: Vec<u8> = Vec::new();
    if let Some(cfg) = sniffing.as_ref().filter(|cfg| cfg.enabled) {
        let (bytes, destination) = sniff_stream(&mut stream, cfg).await;
        peeked = bytes;
        if should_override(cfg, &destination) {
            if let Some(domain) = destination.domain() {
                if !cfg.domains_excluded.matches(domain) {
                    let same = matches!(&target.addr, xray_routing::TargetAddr::Domain(d) if d.as_str() == domain);
                    if !same {
                        let mut sniffed_session = session.clone();
                        sniffed_session.sniffed_domain = Some(domain.to_owned());
                        let sniffed_target = xray_routing::Target::new(
                            xray_routing::TargetAddr::Domain(domain.to_owned()),
                            target.port,
                            xray_routing::Network::Tcp,
                        );
                        if let Ok((redialled, redialled_tag)) =
                            router.dial_tcp_for_session(&sniffed_session, &sniffed_target).await
                        {
                            drop(outbound);
                            outbound = redialled;
                            let _ = redialled_tag;
                        }
                    }
                }
            }
        }
    }
    let result = relay_streams_with_prefix(&mut stream, &mut outbound, &peeked).await;
    registry.finish(connection_id);
    result.map_err(CoreError::Io)?;
    Ok(())
}

async fn serve_socks_udp_associate(
    mut stream: TcpStream,
    request: SocksRequest,
    settings: SocksInboundSettings,
    inbound_tag: String,
    udp_table: Arc<UdpRelayTable>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), CoreError> {
    if !settings.udp {
        write_socks5_command_not_supported(&mut stream)
            .await
            .map_err(CoreError::Socks)?;
        return Ok(());
    }
    let bind_ip = settings.udp_address.unwrap_or(IpAddr::V4(
        std::net::Ipv4Addr::UNSPECIFIED,
    ));
    let socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
        .await
        .map_err(CoreError::Io)?;
    let bind = socket.local_addr().map_err(CoreError::Io)?;
    write_socks5_success_with_bind(&mut stream, bind)
        .await
        .map_err(CoreError::Socks)?;
    // The TCP connection is the control channel: while it is open,
    // datagrams arriving on the UDP socket are relayed; when it
    // closes (or the core stops), the association ends.
    let mut buf = vec![0u8; 65535];
    // A named buffer: a temporary `[0u8; 1]` is dropped while the
    // `select!` future still borrows it (E0716).
    let mut probe = [0u8; 1];
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return Ok(());
                }
            }
            closed = stream.read(&mut probe) => {
                match closed {
                    Ok(0) => return Ok(()),
                    Ok(_) => {}
                    Err(_) => return Ok(()),
                }
            }
            received = socket.recv_from(&mut buf) => {
                let (n, client) = received.map_err(CoreError::Io)?;
                let datagram = match xray_proxy::inbound::parse_socks5_udp_datagram(&buf[..n]) {
                    Ok(datagram) => datagram,
                    Err(_) => continue,
                };
                let session = SessionInfo {
                    inbound_tag: Some(inbound_tag.clone()),
                    source: Some(client),
                    ..SessionInfo::default()
                };
                let responses = match udp_table
                    .relay(&session, client, &datagram.target, &datagram.payload)
                    .await
                {
                    Ok(responses) => responses,
                    Err(_) => continue,
                };
                for (payload, source) in responses {
                    if let Ok(reply) =
                        xray_proxy::inbound::encode_socks5_udp_datagram(&source, &payload)
                    {
                        let _ = socket.send_to(&reply, client).await;
                    }
                }
            }
        }
    }
}

/// Serves a SOCKS listener until shutdown: accepts, spawns one task per
/// connection.
pub async fn serve_socks_listener(
    listener: TcpListener,
    settings: SocksInboundSettings,
    inbound_tag: String,
    router: Arc<OutboundRouter>,
    udp_table: Arc<UdpRelayTable>,
    registry: Arc<ConnectionRegistry>,
    sniffing: Option<InboundSniffingConfig>,
    policy: Arc<PolicyStore>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else {
                    continue;
                };
                let settings = settings.clone();
                let inbound_tag = inbound_tag.clone();
                let router = Arc::clone(&router);
                let udp_table = Arc::clone(&udp_table);
                let registry = Arc::clone(&registry);
                let sniffing = sniffing.clone();
                let policy = Arc::clone(&policy);
                let shutdown = shutdown.clone();
                tokio::spawn(async move {
                    let _ = serve_socks_connection(
                        stream, settings, inbound_tag, router, udp_table, registry, sniffing,
                        policy, shutdown,
                    )
                    .await;
                });
            }
        }
    }
}

/// Like [`relay_streams`], but writes `prefix` to `b` (the outbound)
/// first: the bytes sniffing already consumed from `a` (audit-1029 C5).
pub async fn relay_streams_with_prefix<S1, S2>(
    a: &mut S1,
    b: &mut S2,
    prefix: &[u8],
) -> std::io::Result<()>
where
    S1: AsyncReadExt + AsyncWriteExt + Unpin,
    S2: AsyncReadExt + AsyncWriteExt + Unpin,
{
    if !prefix.is_empty() {
        b.write_all(prefix).await?;
    }
    relay_streams(a, b).await
}

/// Relays two streams in both directions until either side closes or
/// errors. Returns the first error (or Ok on clean EOF).
pub async fn relay_streams<S1, S2>(a: &mut S1, b: &mut S2) -> std::io::Result<()>
where
    S1: AsyncReadExt + AsyncWriteExt + Unpin,
    S2: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut a_buf = vec![0u8; 16 * 1024];
    let mut b_buf = vec![0u8; 16 * 1024];
    loop {
        tokio::select! {
            read = a.read(&mut a_buf) => {
                match read {
                    Ok(0) => {
                        let _ = b.shutdown().await;
                        return Ok(());
                    }
                    Ok(n) => {
                        b.write_all(&a_buf[..n]).await?;
                    }
                    Err(err) => return Err(err),
                }
            }
            read = b.read(&mut b_buf) => {
                match read {
                    Ok(0) => {
                        let _ = a.shutdown().await;
                        return Ok(());
                    }
                    Ok(n) => {
                        a.write_all(&b_buf[..n]).await?;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }
}

/// TPROXY (Linux only): the kernel redirects flows to this listener and
/// the original destination is read with `SO_ORIGINAL_DST`.
pub mod tproxy {
    use std::net::SocketAddr;

    use tokio::net::TcpListener;
    use xray_config::TproxySettings;

    use crate::CoreError;

    /// Binds a TPROXY listener. On non-Linux platforms this always
    /// returns [`CoreError::UnsupportedTproxyPlatform`].
    pub async fn bind_tproxy_listener(
        settings: &TproxySettings,
        listen: SocketAddr,
    ) -> Result<TcpListener, CoreError> {
        #[cfg(target_os = "linux")]
        {
            bind_tproxy_listener_linux(settings, listen).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (settings, listen);
            Err(CoreError::UnsupportedTproxyPlatform)
        }
    }

    #[cfg(target_os = "linux")]
    async fn bind_tproxy_listener_linux(
        settings: &TproxySettings,
        listen: SocketAddr,
    ) -> Result<TcpListener, CoreError> {
        use std::os::fd::AsRawFd;

        let _ = settings.mark;
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(listen),
            socket2::Type::STREAM,
            None,
        )
        .map_err(CoreError::Io)?;
        // IP_TRANSPARENT lets the listener accept flows the kernel
        // redirected to another destination.
        socket
            .set_ip_transparent(true)
            .map_err(CoreError::Io)?;
        socket
            .set_reuse_address(true)
            .map_err(CoreError::Io)?;
        socket
            .bind(&listen.into())
            .map_err(CoreError::Io)?;
        socket.listen(1024).map_err(CoreError::Io)?;
        let std_listener: std::net::TcpListener = socket.into();
        std_listener
            .set_nonblocking(true)
            .map_err(CoreError::Io)?;
        let _ = std_listener.as_raw_fd();
        TcpListener::from_std(std_listener).map_err(CoreError::Io)
    }

    /// Reads the original destination of a TPROXY-accepted connection
    /// (`SO_ORIGINAL_DST`, Linux only).
    #[cfg(target_os = "linux")]
    pub fn original_destination(stream: &tokio::net::TcpStream) -> std::io::Result<SocketAddr> {
        use std::os::fd::AsRawFd;

        let fd = stream.as_raw_fd();
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IP,
                libc::SO_ORIGINAL_DST,
                &mut addr as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let ip = std::net::Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
        Ok(SocketAddr::new(
            std::net::IpAddr::V4(ip),
            u16::from_be(addr.sin_port),
        ))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn original_destination(
        _stream: &tokio::net::TcpStream,
    ) -> std::io::Result<SocketAddr> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "TPROXY is only supported on Linux",
        ))
    }
}

/// Classifies the first bytes of a SOCKS CONNECT's outbound stream for
/// sniffing (kept public for the TUN/TPROXY inbounds, which share it).
pub fn sniff_first_payload(payload: &[u8]) -> SniffedDestination {
    classify_first_payload(payload)
}

/// Whether a sniffed destination should override routing for this
/// inbound's sniffing config.
pub fn sniff_should_override(
    config: &InboundSniffingConfig,
    destination: &SniffedDestination,
) -> bool {
    should_override(config, destination)
}

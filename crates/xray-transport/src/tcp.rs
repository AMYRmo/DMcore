//! Plain TCP dialing: the raw carrier every other transport stacks on.
//!
//! Behaviour (compat doc, "Socket options"):
//!
//! * Every outbound TCP socket turns keepalive on after 45 s idle and
//!   probes every 45 s, as Xray-core's system dialer does; the number of
//!   probes is the system's. `tcpKeepAliveIdle` / `tcpKeepAliveInterval`
//!   override the two times; a negative value turns keepalive off; a
//!   positive value paired with a negative one fails every TCP dial of
//!   that outbound (the two are multiplied as 32-bit integers, so a
//!   product that overflows to negative fails too).
//! * `TCP_NODELAY` is always set: the relay carries many latency-sensitive
//!   small frames and Nagle would delay them behind ACKs.
//! * `tcpUserTimeout` (milliseconds) is applied on Linux/Android via
//!   `TCP_USER_TIMEOUT`.
//! * `tcpMptcp` opens a Multipath TCP socket and dials plain TCP after any
//!   failure, as Go's dialer does.
//! * IPv4-mapped IPv6 addresses are canonicalized to IPv4 before dialing.
//! * Sockets are handed to the [`SocketProtector`] (Android
//!   `VpnService.protect(fd)`) *before* `connect`, never after.
//!
//! Socket options beyond keepalive/user-timeout (mark, interface,
//! congestion, window clamp, max seg, fastopen, custom sockopts) live in
//! [`crate::SocketOptions`] and are applied by its `apply` method; this
//! module only applies the always-on subset and the user-timeout, so a
//! plain `TcpConnector` dial keeps working when no `sockopt` block was
//! configured at all.

use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;
use tokio::net::{TcpSocket, TcpStream};
use xray_routing::{Target, TargetAddr};

use crate::{SocketHandle, SocketProtector, TransportError};

/// The keepalive idle/interval Xray-core's system dialer uses when the
/// config sets neither (`SocketOptions` keeps the same default).
pub const DEFAULT_TCP_KEEPALIVE_IDLE_SECS: i32 = 45;
pub const DEFAULT_TCP_KEEPALIVE_INTERVAL_SECS: i32 = 45;

/// Dial `target` when it is already an IP literal.
///
/// A domain target cannot be dialed without resolution; that is the
/// dialer's job ([`TransportError::NeedsDns`]).
pub async fn connect_tcp_target(
    target: &Target,
    socket_protector: Option<&dyn SocketProtector>,
) -> Result<TcpStream, TransportError> {
    let addr = match &target.addr {
        TargetAddr::Ip(ip) => SocketAddr::new(*ip, target.port),
        TargetAddr::Domain(domain) => return Err(TransportError::NeedsDns(domain.clone())),
    };

    connect_tcp_stream(addr, socket_protector).await
}

/// Dial one resolved socket address, protecting the socket first and
/// applying the always-on options (no-delay, keepalive defaults).
pub async fn connect_tcp_stream(
    addr: SocketAddr,
    socket_protector: Option<&dyn SocketProtector>,
) -> Result<TcpStream, TransportError> {
    let addr = canonicalize_socket_addr(addr);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(protector) = socket_protector.filter(|protector| protector.multipath_tcp()) {
        // Go's `dialMPTCP` dials plain TCP after any Multipath TCP failure.
        if let Ok(stream) = connect_multipath_tcp_stream(addr, protector).await {
            return Ok(stream);
        }
    }
    let stream = match socket_protector {
        None => TcpStream::connect(addr)
            .await
            .map_err(TransportError::Tcp)?,
        Some(socket_protector) => {
            let socket = if addr.is_ipv4() {
                TcpSocket::new_v4()
            } else {
                TcpSocket::new_v6()
            }
            .map_err(TransportError::Tcp)?;

            socket_protector
                .protect(SocketHandle::from_tcp_socket(&socket))
                .map_err(TransportError::SocketProtection)?;

            socket.connect(addr).await.map_err(TransportError::Tcp)?
        }
    };

    apply_always_on_options(&stream)?;
    Ok(stream)
}

/// Dial one resolved address with an explicit [`crate::SocketOptions`]
/// block: the options are applied to the socket before `connect`, in
/// Xray-core's order (mark, interface, fastopen/congestion/window-clamp/
/// user-timeout/max-seg, custom sockopts, transparent).
///
/// `SocketOptions::apply` takes the raw fd, so this builds the socket
/// manually rather than going through [`connect_tcp_stream`].
pub async fn connect_tcp_stream_with_options(
    addr: SocketAddr,
    options: &crate::SocketOptions,
    socket_protector: Option<&dyn SocketProtector>,
) -> Result<TcpStream, TransportError> {
    let addr = canonicalize_socket_addr(addr);
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .map_err(TransportError::Tcp)?;

    if let Some(protector) = socket_protector {
        protector
            .protect(SocketHandle::from_tcp_socket(&socket))
            .map_err(TransportError::SocketProtection)?;
    }
    options
        .apply(SocketHandle::from_tcp_socket(&socket), None)
        .map_err(TransportError::Tcp)?;

    let stream = socket.connect(addr).await.map_err(TransportError::Tcp)?;
    apply_always_on_options(&stream)?;
    Ok(stream)
}

/// `TCP_NODELAY` plus the 45 s / 45 s keepalive Xray-core's system dialer
/// applies to every outbound TCP socket, with or without `sockopt`.
fn apply_always_on_options(stream: &TcpStream) -> Result<(), TransportError> {
    stream.set_nodelay(true).map_err(TransportError::Tcp)?;
    set_keepalive(
        stream,
        DEFAULT_TCP_KEEPALIVE_IDLE_SECS,
        DEFAULT_TCP_KEEPALIVE_INTERVAL_SECS,
    )?;
    Ok(())
}

/// Apply keepalive idle/interval to a connected stream.
///
/// Zero keeps the 45-second default, a negative value turns keepalive off.
/// A positive value paired with a negative one fails the dial, as in
/// Xray-core (the two are multiplied as 32-bit integers, so a product that
/// overflows to negative fails too). This is the shared check both this
/// module and [`crate::SocketOptions`] use.
pub fn set_keepalive(
    stream: &TcpStream,
    idle_secs: i32,
    interval_secs: i32,
) -> Result<(), TransportError> {
    let idle = if idle_secs == 0 {
        DEFAULT_TCP_KEEPALIVE_IDLE_SECS
    } else {
        idle_secs
    };
    let interval = if interval_secs == 0 {
        DEFAULT_TCP_KEEPALIVE_INTERVAL_SECS
    } else {
        interval_secs
    };
    if idle < 0 || interval < 0 {
        // Keepalive off; a mixed-sign pair is rejected by the caller
        // (SocketOptions::apply) before it gets here.
        return Ok(());
    }
    if idle
        .checked_mul(interval)
        .map(|product| product < 0)
        .unwrap_or(true)
    {
        return Err(TransportError::Tcp(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tcpKeepAliveIdle * tcpKeepAliveInterval overflows to a negative value",
        )));
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        set_tcp_keepalive_times(stream.as_raw_fd(), idle, interval)
            .map_err(TransportError::Tcp)?;
    }
    #[cfg(not(unix))]
    {
        let _ = stream;
        let _ = idle;
        let _ = interval;
    }
    Ok(())
}

#[cfg(unix)]
fn set_tcp_keepalive_times(fd: std::os::fd::RawFd, idle: i32, interval: i32) -> io::Result<()> {
    // `SockRef` has no `from_raw_fd`; borrow the fd through an owned
    // `Socket` and forget it so the caller's `TcpStream` keeps the fd.
    use std::os::fd::FromRawFd;
    let socket = unsafe { socket2::Socket::from_raw_fd(fd) };
    let result = socket.set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(
        std::time::Duration::from_secs(idle.max(0) as u64),
    ).with_interval(std::time::Duration::from_secs(
        interval.max(0) as u64,
    )));
    std::mem::forget(socket);
    result
}

/// Apply `TCP_USER_TIMEOUT` (milliseconds) to a connected stream.
/// Linux/Android only; a no-op elsewhere, as in Xray-core.
pub fn set_tcp_user_timeout(stream: &TcpStream, timeout_ms: i32) -> Result<(), TransportError> {
    if timeout_ms == 0 {
        return Ok(());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::{AsRawFd, FromRawFd};
        let socket = unsafe { socket2::Socket::from_raw_fd(stream.as_raw_fd()) };
        let result = socket
            .set_tcp_user_timeout(Some(std::time::Duration::from_millis(
                timeout_ms.max(0) as u64,
            )))
            .map_err(TransportError::Tcp);
        std::mem::forget(socket);
        result?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = stream;
    }
    Ok(())
}

/// Opens a protected Multipath TCP socket to `addr`.
#[cfg(any(target_os = "linux", target_os = "android"))]
async fn connect_multipath_tcp_stream(
    addr: SocketAddr,
    socket_protector: &dyn SocketProtector,
) -> io::Result<TcpStream> {
    const IPPROTO_MPTCP: i32 = 262;
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::from(IPPROTO_MPTCP)),
    )?;
    socket.set_nonblocking(true)?;
    let socket = TcpSocket::from_std_stream(std::net::TcpStream::from(socket));
    socket_protector.protect(SocketHandle::from_tcp_socket(&socket))?;
    let stream = socket.connect(addr).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

pub(crate) fn canonicalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    let SocketAddr::V6(ipv6) = addr else {
        return addr;
    };
    match ipv6.ip().to_ipv4_mapped() {
        Some(ipv4) => SocketAddr::V4(SocketAddrV4::new(ipv4, ipv6.port())),
        None => addr,
    }
}

/// A plain-TCP dialer with optional socket protection and socket options,
/// for callers that do not need the full [`crate::TransportDialer`].
#[derive(Clone)]
pub struct TcpDialer {
    socket_protector: Option<Arc<dyn SocketProtector>>,
    socket_options: Option<Arc<crate::SocketOptions>>,
}

impl std::fmt::Debug for TcpDialer {
    // `dyn SocketProtector` has no Debug bound, so the struct cannot derive
    // it; only the protector's presence is printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpDialer")
            .field("socket_protector", &self.socket_protector.is_some())
            .field("socket_options", &self.socket_options)
            .finish()
    }
}

impl TcpDialer {
    pub fn new() -> Self {
        Self {
            socket_protector: None,
            socket_options: None,
        }
    }

    pub fn with_socket_protector(mut self, protector: Arc<dyn SocketProtector>) -> Self {
        self.socket_protector = Some(protector);
        self
    }

    pub fn with_socket_options(mut self, options: Arc<crate::SocketOptions>) -> Self {
        self.socket_options = Some(options);
        self
    }

    pub async fn connect(&self, target: &Target) -> Result<TcpStream, TransportError> {
        let addr = match &target.addr {
            TargetAddr::Ip(ip) => SocketAddr::new(*ip, target.port),
            TargetAddr::Domain(domain) => {
                return Err(TransportError::NeedsDns(domain.clone()));
            }
        };
        match &self.socket_options {
            Some(options) => {
                connect_tcp_stream_with_options(
                    addr,
                    options,
                    self.socket_protector.as_deref(),
                )
                .await
            }
            None => connect_tcp_stream(addr, self.socket_protector.as_deref()).await,
        }
    }
}

impl Default for TcpDialer {
    fn default() -> Self {
        Self::new()
    }
}

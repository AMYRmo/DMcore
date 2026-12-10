//! `freedom`: the passthrough outbound — dial the target (or its
//! `redirect`) directly, optionally writing a PROXY protocol header first.
//!
//! The core owns dialing, so this crate exposes the pieces the core needs:
//!
//! * [`FreedomRedirect::redirect`] — the dial target after `redirect`
//!   (empty host / `0.0.0.0` / `::` keeps the address, port 0 keeps the port).
//! * [`proxy_protocol_header`] — the PROXY protocol v1/v2 header for a TCP
//!   or UDP connection, as go-proxyproto v0.16.0 builds it for Xray-core
//!   v26.10.31. Values other than 1 and 2 are ignored by Xray; this crate
//!   only ever builds the two.
//! * [`FreedomOutbound::wrap`] — a passthrough: freedom adds no codec of its
//!   own. The core writes the PROXY header (when configured) with
//!   [`write_proxy_protocol_header`] before handing the carrier here.
//!
//! `finalRules` evaluation and `noises` stay with the core wave: the rule
//! types (`FreedomFinalRule`, `IpMatcherSet`) live in the config crate,
//! which this crate does not depend on. What the core needs from here:
//! [`BLOCK_DELAY_DEFAULT`] (30–90 s, the default hold for a blocked TCP
//! connection) and [`MAX_NOISES`] (16, Xray's cap on `noises` items).
//! Unmatched flows are allowed; a blocked TCP connection is held open and
//! then closed after the rule's delay; blocked UDP datagrams are discarded
//! for the delay.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU16,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use xray_routing::{Network, Target, TargetAddr};

use crate::{BoxedStream, Outbound};
use std::future::Future;

/// The default hold for a blocked TCP connection, in seconds (Xray-core's
/// `delay` default when a block rule sets none): 30 to 90 seconds.
pub const BLOCK_DELAY_DEFAULT: (u32, u32) = (30, 90);

/// Xray's cap on freedom's `noises` items.
pub const MAX_NOISES: usize = 16;

/// The PROXY protocol version of freedom's `proxyProtocol`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProtocolVersion {
    V1,
    V2,
}

/// Who a freedom connection is for, as Xray-core's `inbound.Source` records
/// it: the client's address and the network it reached the inbound over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundSource {
    pub addr: SocketAddr,
    pub network: Network,
}

impl InboundSource {
    pub fn tcp(addr: SocketAddr) -> Self {
        Self {
            addr,
            network: Network::Tcp,
        }
    }

    pub fn udp(addr: SocketAddr) -> Self {
        Self {
            addr,
            network: Network::Udp,
        }
    }
}

const V2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";

/// The header for a `network` connection from `source` to `destination`.
///
/// A source of another network, or none, makes go-proxyproto's unspecified
/// header: `PROXY UNKNOWN` in version 1, `LOCAL` in version 2. The family is
/// IPv4 only when both ends are, IPv4-mapped addresses included; otherwise an
/// IPv4 end is written mapped into IPv6.
pub fn proxy_protocol_header(
    version: ProxyProtocolVersion,
    source: Option<InboundSource>,
    network: Network,
    destination: SocketAddr,
) -> Vec<u8> {
    let source = source
        .filter(|source| source.network == network)
        .map(|source| source.addr);
    match version {
        ProxyProtocolVersion::V1 => version_1(source, network, destination),
        ProxyProtocolVersion::V2 => version_2(source, network, destination),
    }
}

fn version_1(source: Option<SocketAddr>, network: Network, destination: SocketAddr) -> Vec<u8> {
    // Version 1 names only TCP over IPv4 and IPv6.
    let Some(source) = source.filter(|_| network == Network::Tcp) else {
        return b"PROXY UNKNOWN\r\n".to_vec();
    };
    let (protocol, source_ip, destination_ip) = match (ipv4(source.ip()), ipv4(destination.ip())) {
        (Some(source_ip), Some(destination_ip)) => {
            ("TCP4", source_ip.to_string(), destination_ip.to_string())
        }
        _ => (
            "TCP6",
            ipv6(source.ip()).to_string(),
            ipv6(destination.ip()).to_string(),
        ),
    };
    format!(
        "PROXY {protocol} {source_ip} {destination_ip} {} {}\r\n",
        source.port(),
        destination.port()
    )
    .into_bytes()
}

fn version_2(source: Option<SocketAddr>, network: Network, destination: SocketAddr) -> Vec<u8> {
    let mut header = Vec::with_capacity(V2_SIGNATURE.len() + 4 + 36);
    header.extend_from_slice(&V2_SIGNATURE);
    let Some(source) = source else {
        // LOCAL, unspecified family, no addresses.
        header.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
        return header;
    };
    let transport = match network {
        Network::Tcp => 0x1,
        Network::Udp => 0x2,
    };
    header.push(0x21);
    match (ipv4(source.ip()), ipv4(destination.ip())) {
        (Some(source_ip), Some(destination_ip)) => {
            header.push(0x10 | transport);
            header.extend_from_slice(&12_u16.to_be_bytes());
            header.extend_from_slice(&source_ip.octets());
            header.extend_from_slice(&destination_ip.octets());
        }
        _ => {
            header.push(0x20 | transport);
            header.extend_from_slice(&36_u16.to_be_bytes());
            header.extend_from_slice(&ipv6(source.ip()).octets());
            header.extend_from_slice(&ipv6(destination.ip()).octets());
        }
    }
    header.extend_from_slice(&source.port().to_be_bytes());
    header.extend_from_slice(&destination.port().to_be_bytes());
    header
}

/// Go's `IP.To4`: IPv4, or IPv6 that maps one.
fn ipv4(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(ip) => ip.to_ipv4_mapped(),
    }
}

/// Go's `IP.To16`, IPv4 mapped into IPv6.
fn ipv6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    }
}

/// Writes the PROXY protocol header for `version` to the carrier before any
/// payload. The core calls this with the resolved source and destination
/// socket addresses; [`FreedomOutbound::wrap`] does not, because it never
/// sees resolved addresses.
pub async fn write_proxy_protocol_header<S>(
    stream: &mut S,
    version: ProxyProtocolVersion,
    source: Option<InboundSource>,
    network: Network,
    destination: SocketAddr,
) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let header = proxy_protocol_header(version, source, network, destination);
    stream.write_all(&header).await?;
    stream.flush().await
}

/// Freedom's `redirect`: the destination address, port, or both that every
/// connection is sent to instead.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FreedomRedirect {
    /// Replaces the destination address. Xray-core keeps the destination for
    /// an empty host, `0.0.0.0` and `::`, which parse to `None`.
    pub address: Option<TargetAddr>,
    /// Replaces the destination port; Xray-core keeps it for port 0.
    pub port: Option<NonZeroU16>,
}

impl FreedomRedirect {
    /// Whether the redirect changes nothing.
    pub fn is_empty(&self) -> bool {
        self.address.is_none() && self.port.is_none()
    }

    /// The destination `redirect` sends a connection to instead of `target`,
    /// or `None` when the redirect is empty.
    pub fn redirect(&self, target: &Target) -> Option<Target> {
        if self.is_empty() {
            return None;
        }
        let addr = self.address.clone().unwrap_or_else(|| target.addr.clone());
        let port = self.port.map_or(target.port, NonZeroU16::get);
        Some(Target::new(addr, port, target.network))
    }
}

/// A configured freedom outbound: direct dial, optional redirect, optional
/// PROXY protocol header.
///
/// The core applies [`FreedomRedirect::redirect`] to choose the dial target
/// and writes the PROXY header (when configured) before calling
/// [`Outbound::wrap`], which passes the carrier through untouched.
pub struct FreedomOutbound {
    tag: String,
    redirect: FreedomRedirect,
    proxy_protocol: Option<ProxyProtocolVersion>,
    level: u32,
}

impl FreedomOutbound {
    pub fn new(
        tag: impl Into<String>,
        redirect: FreedomRedirect,
        proxy_protocol: Option<ProxyProtocolVersion>,
        level: u32,
    ) -> Self {
        Self {
            tag: tag.into(),
            redirect,
            proxy_protocol,
            level,
        }
    }

    pub fn redirect(&self) -> &FreedomRedirect {
        &self.redirect
    }

    pub fn proxy_protocol(&self) -> Option<ProxyProtocolVersion> {
        self.proxy_protocol
    }

    pub fn level(&self) -> u32 {
        self.level
    }
}

impl Outbound for FreedomOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &'static str {
        "freedom"
    }

    fn supports_mux(&self) -> bool {
        false
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn wrap<'a>(
        &'a self,
        carrier: BoxedStream,
        _target: &'a Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send + 'a>> {
        // Freedom adds no codec: the core already dialed (through any
        // redirect) and wrote the PROXY header (when configured).
        Box::pin(async move { Ok(carrier) })
    }
}

/// A passthrough stream, for symmetry with the other outbounds: freedom's
/// carrier is used as-is.
pub struct FreedomStream<S> {
    inner: S,
}

impl<S> FreedomStream<S> {
    pub fn new(inner: S) -> Self {
        Self { inner }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FreedomStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, out)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FreedomStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn src() -> InboundSource {
        InboundSource::tcp("192.0.2.1:1234".parse().unwrap())
    }

    fn dst() -> SocketAddr {
        "203.0.113.2:80".parse().unwrap()
    }

    #[test]
    fn proxy_protocol_v1_names_tcp4_and_tcp6() {
        assert_eq!(
            proxy_protocol_header(ProxyProtocolVersion::V1, Some(src()), Network::Tcp, dst()),
            b"PROXY TCP4 192.0.2.1 203.0.113.2 1234 80\r\n"
        );
        assert_eq!(
            proxy_protocol_header(ProxyProtocolVersion::V1, None, Network::Tcp, dst()),
            b"PROXY UNKNOWN\r\n"
        );
        // UDP has no v1 form.
        assert_eq!(
            proxy_protocol_header(
                ProxyProtocolVersion::V1,
                Some(InboundSource::udp("192.0.2.1:1234".parse().unwrap())),
                Network::Udp,
                dst()
            ),
            b"PROXY UNKNOWN\r\n"
        );
    }

    #[test]
    fn proxy_protocol_v2_local_without_source() {
        let header = proxy_protocol_header(ProxyProtocolVersion::V2, None, Network::Tcp, dst());
        assert_eq!(&header[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(&header[12..], [0x20, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn proxy_protocol_v2_ipv4_header_shape() {
        let header = proxy_protocol_header(ProxyProtocolVersion::V2, Some(src()), Network::Tcp, dst());
        assert_eq!(header.len(), 12 + 4 + 12);
        assert_eq!(header[12], 0x21);
        assert_eq!(header[13], 0x11);
        assert_eq!(&header[14..16], 12u16.to_be_bytes());
        assert_eq!(&header[16..20], [192, 0, 2, 1]);
        assert_eq!(&header[20..24], [203, 0, 113, 2]);
    }

    #[test]
    fn redirect_keeps_address_or_port_when_unset() {
        let target = Target::new(TargetAddr::Domain("example.test".into()), 443, Network::Tcp);
        let redirect = FreedomRedirect {
            address: None,
            port: NonZeroU16::new(8443),
        };
        assert_eq!(
            redirect.redirect(&target).unwrap(),
            Target::new(TargetAddr::Domain("example.test".into()), 8443, Network::Tcp)
        );
        assert!(FreedomRedirect::default().redirect(&target).is_none());
    }
}

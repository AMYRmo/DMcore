//! TUN driver: the flow-bridging layer on top of the `xray-tun` crate.
//!
//! Split of responsibilities (per the TUN wave):
//!
//! * `xray-tun` owns the host side: [`TunEndpoint`] (bounded packet
//!   queues + counters + diagnostic events), [`TunStack`] (the smoltcp
//!   userspace stack — TCP through smoltcp, UDP/ICMP at the packet
//!   level), the fd pump, profiles, MTU and admission.
//! * This module owns the bridging: each stack flow is dialled out
//!   through the router, routed by domain (with FakeDNS restoration),
//!   and relayed with backpressure.
//! * Bridge tasks talk to the driver through channels, never touch the
//!   stack directly: the driver task owns the `TunStack`; a bridge task
//!   gets a pair of bounded byte channels (stack -> bridge,
//!   bridge -> stack) and the driver pumps them around `drive()`.
//! * The stack deliberately never creates smoltcp UDP/ICMP sockets
//!   (matching the old code); UDP and ICMP are handled at the packet
//!   level here. Do not add the `socket-udp`/`socket-icmp` smoltcp
//!   features.
//!
//! The `TunRuntimeOptions` type stays in `xray-core-rs` (it also carries
//! the Hysteria stream limits and the DNS bootstrap mode); the TUN types
//! themselves are re-exported from `xray-tun` via the crate root.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use smoltcp::wire::IpEndpoint;
use tokio::sync::{mpsc, watch};
use xray_config::CoreConfig;
use xray_tun::{
    DnsBootstrapMode, TunEndpoint, TunMtu, TunPacketOutcome, TunRuntimeProfile, TunSocketHandle,
    TunStack, TunStackConfig, TunStackEvent,
};

use crate::fake_dns::FakeDns;
use crate::outbound::OutboundRouter;
use crate::{CoreError, SessionInfo};

/// Runtime options for the TUN inbound, kept in `xray-core-rs` (the
/// TUN wave's handoff: this type does NOT move to `xray-tun`).
#[derive(Debug, Clone)]
pub struct TunRuntimeOptions {
    /// Collect per-flow TCP timings for the diagnostics events.
    pub collect_tcp_timings: bool,
    /// Queue/bridge/DNS sizing profile.
    pub profile: TunRuntimeProfile,
    /// How destinations are resolved before the core DNS is up.
    pub dns_bootstrap: DnsBootstrapMode,
    /// Hysteria2 stream limits (applied to Hy2 outbounds at build time).
    pub hysteria_stream_limits: crate::HysteriaStreamLimits,
    /// The TUN link MTU.
    pub mtu: TunMtu,
}

impl Default for TunRuntimeOptions {
    fn default() -> Self {
        Self {
            collect_tcp_timings: false,
            profile: TunRuntimeProfile::Default,
            dns_bootstrap: DnsBootstrapMode::System,
            hysteria_stream_limits: crate::HysteriaStreamLimits::default(),
            mtu: TunMtu::default(),
        }
    }
}

/// The TUN inbound tag (the config's TUN inbound has no explicit tag in
/// the model; the core uses this fixed tag for routing).
pub const TUN_INBOUND_TAG: &str = "tun";

/// How long a bridge waits for the outbound dial before giving up.
pub const TUN_BRIDGE_DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// The TUN driver: endpoint + stack + bridging state for one core.
pub struct TunDriver {
    endpoint: Arc<TunEndpoint>,
    stack: TunStack,
    options: TunRuntimeOptions,
    router: Arc<OutboundRouter>,
    fake_dns: Arc<FakeDns>,
}

impl TunDriver {
    /// Builds the driver from the config's TUN inbound (if any) and the
    /// router. Returns `None` when the config has no TUN inbound.
    pub fn new(
        config: &CoreConfig,
        options: TunRuntimeOptions,
        router: Arc<OutboundRouter>,
        fake_dns: Arc<FakeDns>,
    ) -> Option<Self> {
        let has_tun = config
            .inbounds
            .iter()
            .any(|inbound| matches!(inbound.protocol, xray_config::InboundProtocol::Tun));
        if !has_tun {
            return None;
        }
        let queue = options.profile.tun_queue_options(options.mtu);
        let endpoint = Arc::new(TunEndpoint::new_with_queue_depths(
            xray_tun::TunConfig {
                mtu: options.mtu.get(),
                queue_depth: queue.inbound_queue_depth,
            },
            queue.inbound_queue_depth,
            queue.outbound_queue_depth,
        ));
        let mut stack_config = TunStackConfig::default();
        stack_config.mtu = options.mtu;
        let stack = TunStack::new(Arc::clone(&endpoint), stack_config);
        Some(Self {
            endpoint,
            stack,
            options,
            router,
            fake_dns,
        })
    }

    pub fn endpoint(&self) -> &Arc<TunEndpoint> {
        &self.endpoint
    }

    pub fn endpoint_handle(&self) -> Arc<TunEndpoint> {
        Arc::clone(&self.endpoint)
    }

    pub fn options(&self) -> &TunRuntimeOptions {
        &self.options
    }

    pub fn mtu(&self) -> TunMtu {
        self.options.mtu
    }

    /// Installs the host admission policy on the stack.
    pub fn set_admission(
        &mut self,
        policy: xray_tun::TunAdmissionPolicy,
        shutdown: watch::Receiver<bool>,
    ) {
        self.stack.set_admission(policy, shutdown);
    }

    /// Spawns the driver task (owns the stack) plus the UDP worker.
    /// The driver stops when `shutdown` fires.
    pub fn spawn(mut self, shutdown: watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move { self.run(shutdown).await })
    }

    /// The driver loop: feed host packets to the stack, drive it,
    /// drain events, pump the bridge channels.
    async fn run(&mut self, mut shutdown: watch::Receiver<bool>) {
        let (udp_tx, udp_rx) = mpsc::channel::<UdpJob>(64);
        let (reply_tx, mut reply_rx) = mpsc::channel::<UdpReply>(64);
        let udp_worker = spawn_udp_worker(
            Arc::clone(&self.router),
            Arc::clone(&self.fake_dns),
            udp_rx,
            reply_tx,
            shutdown.clone(),
        );
        let mut flows: HashMap<TunSocketHandle, TcpBridgeChannels> = HashMap::new();
        loop {
            // Wait for the next packet, a shutdown, or a poll timer.
            let wait = match self.stack.poll_delay() {
                Some(delay) => tokio::time::sleep(delay),
                None => tokio::time::sleep(Duration::from_secs(3600)),
            };
            tokio::select! {
                _ = wait => {
                    let _ = self.stack.drive().await;
                }
                changed = shutdown.changed() => {
                    let _ = changed;
                    if *shutdown.borrow() {
                        break;
                    }
                }
                packet = self.endpoint.poll_inbound() => {
                    match packet {
                        Ok(packet) => {
                            match self.stack.process_packet(packet).await {
                                TunPacketOutcome::Continue { tcp_stack_dirty } => {
                                    if tcp_stack_dirty {
                                        let _ = self.stack.drive().await;
                                    }
                                }
                                TunPacketOutcome::QueueClosed => break,
                            }
                        }
                        Err(_) => break,
                    }
                }
                reply = reply_rx.recv() => {
                    let Some(reply) = reply else { break };
                    let _ = self
                        .stack
                        .udp_reply(reply.source, reply.destination, &reply.payload)
                        .await;
                }
            }
            // Pump the bridge channels and drain stack events.
            self.pump_flows(&mut flows);
            for event in self.stack.drain_events() {
                match event {
                    TunStackEvent::TcpAccepted { handle, local, remote } => {
                        let channels = self.start_tcp_bridge(
                            handle,
                            local,
                            remote,
                            shutdown.clone(),
                        );
                        flows.insert(handle, channels);
                    }
                    TunStackEvent::TcpClosed { handle } => {
                        flows.remove(&handle);
                    }
                    TunStackEvent::UdpDatagram { source, destination, payload } => {
                        let _ = udp_tx
                            .try_send(UdpJob { source, destination, payload });
                    }
                }
            }
        }
        drop(udp_tx);
        let _ = udp_worker.await;
        for (handle, _) in flows.drain() {
            self.stack.tcp_abort(handle);
        }
    }

    /// Moves bytes between the stack and the bridge channels.
    fn pump_flows(&mut self, flows: &mut HashMap<TunSocketHandle, TcpBridgeChannels>) {
        let mut buf = vec![0u8; 16 * 1024];
        let mut closed = Vec::new();
        for (handle, channels) in flows.iter_mut() {
            // Stack -> bridge, only while the bridge channel has room
            // (backpressure: a slow outbound stalls the stack socket,
            // it does not grow memory).
            if channels.to_bridge.capacity() > 0 {
                let n = self.stack.tcp_recv(*handle, &mut buf);
                if n > 0 {
                    let _ = channels
                        .to_bridge
                        .try_send(Bytes::copy_from_slice(&buf[..n]));
                }
            }
            // Bridge -> stack.
            while let Ok(chunk) = channels.from_bridge.try_recv() {
                match self.stack.tcp_send(*handle, &chunk) {
                    Ok(_) => {}
                    Err(_) => {
                        closed.push(*handle);
                        break;
                    }
                }
            }
            if channels.from_bridge.is_closed() {
                self.stack.tcp_close(*handle);
                closed.push(*handle);
            }
        }
        for handle in closed {
            flows.remove(&handle);
        }
    }

    /// Starts a bridge task for one accepted TCP flow and returns its
    /// channels for the driver loop to pump.
    fn start_tcp_bridge(
        &self,
        _handle: TunSocketHandle,
        local: IpEndpoint,
        remote: IpEndpoint,
        shutdown: watch::Receiver<bool>,
    ) -> TcpBridgeChannels {
        let (to_bridge_tx, to_bridge_rx) = mpsc::channel::<Bytes>(32);
        let (from_bridge_tx, from_bridge_rx) = mpsc::channel::<Bytes>(32);
        let router = Arc::clone(&self.router);
        let fake_dns = Arc::clone(&self.fake_dns);
        let local = ip_endpoint_to_socket(local);
        let remote = ip_endpoint_to_socket(remote);
        tokio::spawn(async move {
            serve_tun_tcp_flow(router, fake_dns, local, remote, to_bridge_rx, from_bridge_tx, shutdown)
                .await;
        });
        TcpBridgeChannels {
            to_bridge: to_bridge_tx,
            from_bridge: from_bridge_rx,
        }
    }
}

/// The driver's side of one TCP bridge's channels.
struct TcpBridgeChannels {
    /// Bytes the stack produced, waiting for the bridge to relay out.
    to_bridge: mpsc::Sender<Bytes>,
    /// Bytes the bridge produced, waiting for the driver to tcp_send.
    from_bridge: mpsc::Receiver<Bytes>,
}

/// One UDP datagram job for the UDP worker.
struct UdpJob {
    source: IpEndpoint,
    destination: IpEndpoint,
    payload: Bytes,
}

/// One UDP reply for the driver to send back through the stack.
struct UdpReply {
    source: IpEndpoint,
    destination: IpEndpoint,
    payload: Bytes,
}

fn spawn_udp_worker(
    router: Arc<OutboundRouter>,
    fake_dns: Arc<FakeDns>,
    mut jobs: mpsc::Receiver<UdpJob>,
    replies: mpsc::Sender<UdpReply>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return;
                    }
                }
                job = jobs.recv() => {
                    let Some(job) = job else { return };
                    let router = Arc::clone(&router);
                    let fake_dns = Arc::clone(&fake_dns);
                    let replies = replies.clone();
                    tokio::spawn(async move {
                        serve_tun_udp_packet(router, fake_dns, job, replies).await;
                    });
                }
            }
        }
    })
}

/// Bridges one accepted TCP flow: dials out through the router and
/// relays between the outbound stream and the driver's channels.
async fn serve_tun_tcp_flow(
    router: Arc<OutboundRouter>,
    fake_dns: Arc<FakeDns>,
    local: SocketAddr,
    remote: SocketAddr,
    mut from_stack: mpsc::Receiver<Bytes>,
    to_stack: mpsc::Sender<Bytes>,
    mut shutdown: watch::Receiver<bool>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use xray_routing::{Network, Target, TargetAddr};
    let _ = local;
    let target = match remote.ip() {
        IpAddr::V4(ipv4) => {
            if let Some(domain) = fake_dns.resolve(ipv4) {
                Target::new(TargetAddr::Domain(domain), remote.port(), Network::Tcp)
            } else {
                Target::new(TargetAddr::Ip(IpAddr::V4(ipv4)), remote.port(), Network::Tcp)
            }
        }
        IpAddr::V6(ipv6) => Target::new(TargetAddr::Ip(IpAddr::V6(ipv6)), remote.port(), Network::Tcp),
    };
    let session = SessionInfo {
        inbound_tag: Some(TUN_INBOUND_TAG.to_owned()),
        sniffed_domain: match &target.addr {
            TargetAddr::Domain(domain) => Some(domain.clone()),
            _ => None,
        },
        ..SessionInfo::default()
    };
    let dial = tokio::time::timeout(
        TUN_BRIDGE_DIAL_TIMEOUT,
        router.dial_tcp_for_session(&session, &target),
    )
    .await;
    let Ok(Ok((mut outbound, _tag))) = dial else {
        return;
    };
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
            chunk = from_stack.recv() => {
                let Some(chunk) = chunk else { return };
                if outbound.write_all(&chunk).await.is_err() {
                    return;
                }
            }
            read = outbound.read(&mut buf) => {
                match read {
                    Ok(0) => return,
                    Ok(n) => {
                        if to_stack.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
        }
    }
}

/// Relays one TUN UDP datagram out and sends the first response back
/// through the reply channel.
async fn serve_tun_udp_packet(
    router: Arc<OutboundRouter>,
    fake_dns: Arc<FakeDns>,
    job: UdpJob,
    replies: mpsc::Sender<UdpReply>,
) {
    use xray_routing::{Network, Target, TargetAddr};
    let destination = ip_endpoint_to_socket(job.destination);
    let source = ip_endpoint_to_socket(job.source);
    let target = match destination.ip() {
        IpAddr::V4(ipv4) => {
            if let Some(domain) = fake_dns.resolve(ipv4) {
                Target::new(TargetAddr::Domain(domain), destination.port(), Network::Udp)
            } else {
                Target::new(TargetAddr::Ip(IpAddr::V4(ipv4)), destination.port(), Network::Udp)
            }
        }
        IpAddr::V6(ipv6) => Target::new(TargetAddr::Ip(IpAddr::V6(ipv6)), destination.port(), Network::Udp),
    };
    let session = SessionInfo {
        inbound_tag: Some(TUN_INBOUND_TAG.to_owned()),
        ..SessionInfo::default()
    };
    let Ok(mut udp_session) = router
        .select_udp_outbound_for_session(&session, &target)
        .await
    else {
        return;
    };
    if udp_session.send_to(&target, &job.payload).await.is_err() {
        return;
    }
    // `timeout` yields `Result<Result<_, io::Error>, Elapsed>`: unwrap
    // the timeout first, then the session result.
    let Ok(result) = tokio::time::timeout(
        Duration::from_secs(10),
        udp_session.recv_from(),
    )
    .await
    else {
        return;
    };
    let Ok((payload, _)) = result else {
        return;
    };
    // The reply swaps source/destination: it comes from the target back
    // to the host client.
    let _ = replies
        .send(UdpReply {
            source: job.destination,
            destination: job.source,
            payload: Bytes::from(payload),
        })
        .await;
    let _ = source;
}

/// Resolves a TUN flow's destination: a fake IP maps back to its domain;
/// anything else routes by IP.
pub fn tun_target(fake_dns: &FakeDns, destination: SocketAddr) -> xray_routing::Target {
    use xray_routing::{Network, Target, TargetAddr};
    match destination.ip() {
        IpAddr::V4(ipv4) => {
            if let Some(domain) = fake_dns.resolve(ipv4) {
                return Target::new(TargetAddr::Domain(domain), destination.port(), Network::Tcp);
            }
            Target::new(TargetAddr::Ip(IpAddr::V4(ipv4)), destination.port(), Network::Tcp)
        }
        IpAddr::V6(ipv6) => Target::new(
            TargetAddr::Ip(IpAddr::V6(ipv6)),
            destination.port(),
            Network::Tcp,
        ),
    }
}

/// The DNS anchor address the TUN stack answers DNS on.
pub fn tun_dns_anchor() -> Ipv4Addr {
    xray_tun::TUN_DNS_ANCHOR
}

/// Converts a smoltcp endpoint to a std socket address.
pub fn ip_endpoint_to_socket(endpoint: IpEndpoint) -> SocketAddr {
    use smoltcp::wire::IpAddress;
    let ip = match endpoint.addr {
        IpAddress::Ipv4(v4) => IpAddr::V4(Ipv4Addr::from(v4.octets())),
        IpAddress::Ipv6(v6) => IpAddr::V6(Ipv6Addr::from(v6.octets())),
    };
    SocketAddr::new(ip, endpoint.port)
}

#[allow(dead_code)]
fn _unused(_: CoreError, _: Ipv4Addr) {}

//! TUN driver: the flow-bridging layer on top of the `xray-tun` crate.
//!
//! Split of responsibilities (per the TUN wave):
//!
//! * `xray-tun` owns the host side: [`TunEndpoint`] (bounded packet
//!   queues + counters + diagnostic events), [`TunStack`] (the smoltcp
//!   userspace stack — TCP through smoltcp, UDP/ICMP at the packet
//!   level), the fd pump, profiles, MTU and admission.
//! * This module owns the bridging: each stack flow is dialled out
//!   through the router, routed by domain (with FakeDNS restoration and
//!   sniffing — see below), and relayed with backpressure.
//! * Bridge tasks talk to the driver through channels, never touch the
//!   stack directly: the driver task owns the `TunStack`; a bridge task
//!   gets a pair of bounded byte channels (stack -> bridge,
//!   bridge -> stack) and the driver pumps them around `drive()`.
//! * The stack deliberately never creates smoltcp UDP/ICMP sockets
//!   (matching the old code); UDP and ICMP are handled at the packet
//!   level here. Do not add the `socket-udp`/`socket-icmp` smoltcp
//!   features.
//!
//! Routing inputs, in order (audit-1029 C5):
//!
//! * a fake IP maps back to its domain through [`FakeDns`];
//! * otherwise, when the TUN inbound enables sniffing, the first client
//!   bytes are peeked for TLS SNI / HTTP Host and the sniffed domain
//!   re-routes the flow (the peeked bytes are replayed verbatim);
//! * otherwise the flow routes by bare IP.
//!
//! UDP is relayed one session per flow ([`UdpFlowKey`]): the session
//! stays open for the flow's lifetime and forwards every reply until
//! the flow idles out (audit-1029 M30). DNS to the anchor
//! (198.18.0.1:53) is answered locally by [`TunDns`] instead of
//! relayed (audit-1029 C5/m40).
//!
//! The `TunRuntimeOptions` type stays in `xray-core-rs` (it also carries
//! the Hysteria stream limits and the DNS bootstrap mode); the TUN types
//! themselves are re-exported from `xray-tun` via the crate root.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use smoltcp::wire::IpEndpoint;
use tokio::sync::{mpsc, watch, Notify};
use xray_config::{CoreConfig, InboundSniffingConfig};
use xray_tun::{
    DnsBootstrapMode, TunEndpoint, TunMtu, TunPacketOutcome, TunRuntimeProfile, TunSocketHandle,
    TunStack, TunStackConfig, TunStackEvent, TunTcpBufferState, UdpFlowKey, TUN_DNS_ANCHOR,
};

use crate::dns::DnsRules;
use crate::fake_dns::FakeDns;
use crate::outbound::OutboundRouter;
use crate::sniffing::{
    classify_first_payload, should_override, sniffing_buffer_complete, SNIFF_MAX_BYTES,
    SNIFF_TIMEOUT,
};
use crate::tun_dns::TunDns;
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

/// How long a bridge waits for the first byte in either direction after
/// a successful dial before reaping the flow (audit-1029 m36). A dial
/// that succeeds but never carries a byte is a hung outbound; once
/// traffic has flowed the bridge stays up until either side closes, so
/// long-idle connections (push, messaging) are not cut.
pub const TUN_TCP_BRIDGE_FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(120);

/// How long a UDP relay session lives without traffic (audit-1029 M30).
/// Matches the stack's `UDP_IDLE_TIMEOUT` (60 s) so the stack and the
/// relay drop a flow together.
pub const TUN_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// How often the driver sweeps expired UDP flows (audit-1029 C6).
pub const TUN_UDP_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Depth of one UDP relay flow's inbound datagram channel. Drops are
/// counted (`record_udp_channel_dropped_packet`, audit-1029 m37)
/// instead of silent, as the old 64-deep job channel was.
pub const TUN_UDP_RELAY_CHANNEL_DEPTH: usize = 64;

/// Reply-poll slice of a UDP relay task. A `UdpSession` cannot be
/// polled for reads and writes at once (both need `&mut self`), so the
/// relay polls `recv_from` in slices of this length and drains queued
/// datagrams between slices; a datagram arriving mid-slice waits at
/// most one slice. Same pattern as `UdpRelayTable::relay`'s 10 ms
/// response drain.
pub const TUN_UDP_RECV_SLICE: Duration = Duration::from_millis(20);

/// Largest single chunk the driver moves between stack and bridge.
pub const TUN_TCP_BRIDGE_CHUNK_BYTES: usize = 16 * 1024;

/// Grace for a blackhole TCP flow's configured response (audit-1029
/// m36): the response is queued ahead of the FIN, and client upload is
/// discarded for at most this long, as the old `tun/blackhole.rs` did
/// (its `BLACKHOLE_RESPONSE_GRACE` lived in the unmounted outbound
/// module, so the value is restated here).
pub const TUN_BLACKHOLE_RESPONSE_GRACE: Duration = Duration::from_secs(1);

/// The TUN driver: endpoint + stack + bridging state for one core.
pub struct TunDriver {
    endpoint: Arc<TunEndpoint>,
    stack: TunStack,
    options: TunRuntimeOptions,
    router: Arc<OutboundRouter>,
    fake_dns: Arc<FakeDns>,
    /// Local DNS responder for the anchor (audit-1029 C5/m40): built
    /// from the config here so the driver needs no `lib.rs` change.
    /// `dns_outbound` is `None` — the anchor answers from hosts /
    /// fake-IP / the configured resolver; `dns`-outbound rules do not
    /// apply to anchor queries.
    tun_dns: Arc<TunDns>,
    /// Sniffing config of the TUN inbound, if any (audit-1029 C5).
    sniffing: Option<InboundSniffingConfig>,
    /// Wakeup for bridge -> stack data (audit-1029 M27): bridge tasks
    /// notify after enqueueing to `from_bridge` and on exit, so the
    /// driver never sleeps through a download on an idle socket.
    bridge_notify: Arc<Notify>,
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
        let Some(tun_inbound) = config.inbounds.iter().find(|inbound| {
            matches!(inbound.protocol, xray_config::InboundProtocol::Tun)
        }) else {
            return None;
        };
        let sniffing = tun_inbound.sniffing.clone();
        let tun_dns = Arc::new(TunDns::new(
            None,
            Arc::clone(&fake_dns),
            Arc::new(DnsRules::new(config.dns.hosts.clone())),
            options.dns_bootstrap,
            Some(&config.dns),
        ));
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
            tun_dns,
            sniffing,
            bridge_notify: Arc::new(Notify::new()),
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

    /// Spawns the driver task (owns the stack) plus the UDP relay tasks.
    /// The driver stops when `shutdown` fires.
    pub fn spawn(mut self, shutdown: watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move { self.run(shutdown).await })
    }

    /// The driver loop: feed host packets to the stack, drive it,
    /// drain events, pump the bridge channels.
    async fn run(&mut self, mut shutdown: watch::Receiver<bool>) {
        let (reply_tx, mut reply_rx) = mpsc::channel::<UdpReply>(64);
        let (failed_tx, mut failed_rx) = mpsc::channel::<UdpFailed>(32);
        let mut flows: HashMap<TunSocketHandle, TcpBridgeChannels> = HashMap::new();
        let mut udp_flows: HashMap<UdpFlowKey, UdpFlowHandle> = HashMap::new();
        let mut last_sweep = Instant::now();
        loop {
            // Wait for the next packet, a shutdown, a bridge wakeup, a
            // UDP reply, or a poll timer.
            let wait = match self.stack.poll_delay() {
                Some(delay) => tokio::time::sleep(delay),
                None => tokio::time::sleep(Duration::from_secs(3600)),
            };
            // Clone the `Arc` so the notify future borrows the local,
            // not `self`: `pump_flows` below needs `&mut self`.
            let bridge_notify = Arc::clone(&self.bridge_notify);
            {
                let notified = bridge_notify.notified();
                tokio::pin!(notified);
                tokio::select! {
                    _ = wait => {
                        let _ = self.stack.drive().await;
                    }
                    () = &mut notified => {
                        // A bridge enqueued bytes or exited (M27/m36):
                        // drive the stack so the pump below moves them.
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
                    failed = failed_rx.recv() => {
                        let Some(failed) = failed else { break };
                        // A refused UDP flow gets ICMP port unreachable
                        // (m37) so the host app fails fast.
                        self.stack
                            .udp_port_unreachable_for(
                                socket_to_ip_endpoint(failed.source),
                                socket_to_ip_endpoint(failed.destination),
                                &failed.payload,
                            )
                            .await;
                    }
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
                        let src = ip_endpoint_to_socket(source);
                        let dst = ip_endpoint_to_socket(destination);
                        if dst.ip() == IpAddr::V4(TUN_DNS_ANCHOR) && dst.port() == 53 {
                            // DNS to the anchor is answered locally
                            // (C5/m40), not relayed out.
                            let tun_dns = Arc::clone(&self.tun_dns);
                            let replies = reply_tx.clone();
                            tokio::spawn(async move {
                                if let Ok(Some(response)) = tun_dns.answer(&payload).await {
                                    let _ = replies
                                        .send(UdpReply {
                                            source: destination,
                                            destination: source,
                                            payload: Bytes::from(response),
                                        })
                                        .await;
                                }
                            });
                        } else {
                            let key = UdpFlowKey {
                                source: src,
                                destination: dst,
                            };
                            let handle = udp_flows.entry(key).or_insert_with(|| {
                                spawn_udp_relay(
                                    Arc::clone(&self.router),
                                    Arc::clone(&self.fake_dns),
                                    key,
                                    reply_tx.clone(),
                                    failed_tx.clone(),
                                    shutdown.clone(),
                                )
                            });
                            if handle.tx.try_send(payload).is_err() {
                                self.endpoint.record_udp_channel_dropped_packet();
                            }
                        }
                    }
                }
            }
            // Sweep expired UDP flows (C6): the only place the stack
            // expires `udp_allowed` / `udp_flows` and updates the
            // active-flow gauges. Without this, 1,024 distinct UDP
            // tuples silently kill all new UDP, including DNS.
            if last_sweep.elapsed() >= TUN_UDP_SWEEP_INTERVAL {
                self.stack.sweep_udp_flows();
                udp_flows.retain(|_, handle| !handle.tx.is_closed());
                last_sweep = Instant::now();
            }
        }
        // Dropping the relay handles closes their channels, so the
        // relay tasks exit; the tasks also watch `shutdown`.
        udp_flows.clear();
        for (handle, _) in flows.drain() {
            self.stack.tcp_abort(handle);
        }
    }

    /// Moves bytes between the stack and the bridge channels.
    ///
    /// Bridge -> stack keeps the unwritten tail of a partially-accepted
    /// chunk (C7): `tcp_send` returns how much smoltcp's send buffer
    /// took, and the remainder is retried on the next pump before any
    /// new chunk is drained — while a tail is pending the bridge task
    /// blocks on its next send instead of the driver discarding data.
    /// Channel depth and the per-flow byte budget come from the profile
    /// (m30), and the buffer state + backpressure counters are recorded
    /// on every pump.
    fn pump_flows(&mut self, flows: &mut HashMap<TunSocketHandle, TcpBridgeChannels>) {
        let mut buf = vec![0u8; TUN_TCP_BRIDGE_CHUNK_BYTES];
        let max_bytes = self.options.profile.tcp_bridge_flow_max_bytes();
        let channel_depth = self.options.profile.tcp_bridge_channel_depth();
        let mut closed = Vec::new();
        for (handle, channels) in flows.iter_mut() {
            let mut dead = false;
            // 1. Retry the pending tail first, before draining anything
            // new.
            while let Some(chunk) = channels.pending.front().cloned() {
                match self.stack.tcp_send(*handle, &chunk) {
                    Ok(0) => break, // window still full; the tail stays
                    Ok(written) if written < chunk.len() => {
                        self.endpoint.record_tcp_partial_write();
                        channels.pending_bytes -= written;
                        *channels
                            .pending
                            .front_mut()
                            .expect("pending front just cloned") = chunk.slice(written..);
                        break;
                    }
                    Ok(written) => {
                        channels.pending_bytes -= written;
                        channels.pending.pop_front();
                    }
                    Err(_) => {
                        dead = true;
                        break;
                    }
                }
            }
            // 2. Drain the bridge -> stack channel, but only while no
            // tail is pending: a partially-accepted chunk is kept whole
            // and the bridge blocks on its next send.
            if !dead && channels.pending.is_empty() {
                while let Ok(chunk) = channels.from_bridge.try_recv() {
                    match self.stack.tcp_send(*handle, &chunk) {
                        Ok(0) => {
                            channels.pending_bytes += chunk.len();
                            channels.pending.push_back(chunk);
                            self.endpoint
                                .record_tcp_remote_to_stack_backpressure();
                            break;
                        }
                        Ok(written) if written < chunk.len() => {
                            self.endpoint.record_tcp_partial_write();
                            let rest = chunk.slice(written..);
                            channels.pending_bytes += rest.len();
                            channels.pending.push_back(rest);
                            self.endpoint
                                .record_tcp_remote_to_stack_backpressure();
                            break;
                        }
                        Ok(_) => {}
                        Err(_) => {
                            dead = true;
                            break;
                        }
                    }
                }
            }
            // 3. Stack -> bridge, only while the bridge channel has room
            // under the profile's per-flow byte budget (backpressure: a
            // slow outbound stalls the stack socket, it does not grow
            // memory). The queued estimate is an upper bound: one full
            // chunk per queued message.
            if !dead {
                let queued_msgs = channel_depth.saturating_sub(channels.to_bridge.capacity());
                let queued_bytes_est = queued_msgs * TUN_TCP_BRIDGE_CHUNK_BYTES;
                if channels.to_bridge.capacity() > 0 && queued_bytes_est < max_bytes {
                    let n = self.stack.tcp_recv(*handle, &mut buf);
                    if n > 0 {
                        let _ = channels
                            .to_bridge
                            .try_send(Bytes::copy_from_slice(&buf[..n]));
                    }
                } else {
                    self.endpoint
                        .record_tcp_stack_to_remote_backpressure();
                }
            }
            // 4. The bridge exited: abort at once when the dial never
            // succeeded (m36 — the host must not hang on a flow that
            // will never answer), close gracefully otherwise.
            if dead {
                closed.push(*handle);
            } else if channels.from_bridge.is_closed() {
                if channels.dial_failed.load(Ordering::Relaxed) {
                    self.stack.tcp_abort(*handle);
                } else {
                    self.stack.tcp_close(*handle);
                }
                closed.push(*handle);
            }
        }
        for handle in closed {
            flows.remove(&handle);
        }
        // Record the bridge buffer state for the stats snapshot (m30).
        let mut remote_bytes = 0usize;
        let mut remote_flows = 0usize;
        let mut remote_max_bytes = 0usize;
        let mut upload_bytes = 0usize;
        let mut upload_max_bytes = 0usize;
        let mut pressure_active = false;
        for channels in flows.values() {
            if channels.pending_bytes > 0 {
                remote_flows += 1;
                remote_bytes += channels.pending_bytes;
                remote_max_bytes = remote_max_bytes.max(channels.pending_bytes);
                pressure_active = true;
            }
            let queued_msgs = channel_depth.saturating_sub(channels.to_bridge.capacity());
            let est = queued_msgs * TUN_TCP_BRIDGE_CHUNK_BYTES;
            upload_bytes += est;
            upload_max_bytes = upload_max_bytes.max(est);
            if est >= max_bytes {
                pressure_active = true;
            }
        }
        self.endpoint.record_tcp_buffer_state(TunTcpBufferState {
            remote_bytes,
            remote_flows,
            remote_max_bytes,
            upload_bytes,
            upload_max_bytes,
            total_bytes: remote_bytes + upload_bytes,
            per_flow_limit_bytes: max_bytes,
            hard_limit_bytes: channel_depth * TUN_TCP_BRIDGE_CHUNK_BYTES,
            pressure_active,
        });
    }

    /// Starts a bridge task for one accepted TCP flow and returns its
    /// channels for the driver loop to pump. Channel depth comes from
    /// the profile (m30), not the old hardcoded 32.
    fn start_tcp_bridge(
        &self,
        _handle: TunSocketHandle,
        local: IpEndpoint,
        remote: IpEndpoint,
        shutdown: watch::Receiver<bool>,
    ) -> TcpBridgeChannels {
        let depth = self.options.profile.tcp_bridge_channel_depth();
        let (to_bridge_tx, to_bridge_rx) = mpsc::channel::<Bytes>(depth);
        let (from_bridge_tx, from_bridge_rx) = mpsc::channel::<Bytes>(depth);
        let dial_failed = Arc::new(AtomicBool::new(false));
        let notify = Arc::clone(&self.bridge_notify);
        let router = Arc::clone(&self.router);
        let fake_dns = Arc::clone(&self.fake_dns);
        let sniffing = self.sniffing.clone();
        let local = ip_endpoint_to_socket(local);
        let remote = ip_endpoint_to_socket(remote);
        let dial_failed_task = Arc::clone(&dial_failed);
        tokio::spawn(async move {
            serve_tun_tcp_flow(
                router,
                fake_dns,
                sniffing,
                local,
                remote,
                to_bridge_rx,
                from_bridge_tx,
                notify,
                dial_failed_task,
                shutdown,
            )
            .await;
        });
        TcpBridgeChannels {
            to_bridge: to_bridge_tx,
            from_bridge: from_bridge_rx,
            pending: VecDeque::new(),
            pending_bytes: 0,
            dial_failed,
        }
    }
}

/// The driver's side of one TCP bridge's channels.
struct TcpBridgeChannels {
    /// Bytes the stack produced, waiting for the bridge to relay out.
    to_bridge: mpsc::Sender<Bytes>,
    /// Bytes the bridge produced, waiting for the driver to tcp_send.
    from_bridge: mpsc::Receiver<Bytes>,
    /// Unwritten tails of partially-accepted chunks (C7), in order.
    /// At most one chunk is ever pending: draining stops while a tail
    /// exists, so the tail is one chunk's remainder (<= 16 KiB).
    pending: VecDeque<Bytes>,
    /// Bytes held in `pending` (kept alongside so the buffer state
    /// does not re-sum the queue on every pump).
    pending_bytes: usize,
    /// Set by the bridge task when the dial never succeeded, so the
    /// driver aborts (RST) instead of closing gracefully (m36).
    dial_failed: Arc<AtomicBool>,
}

/// The driver's handle to one UDP relay task: datagrams for the flow
/// are sent here; the task owns the outbound session.
struct UdpFlowHandle {
    tx: mpsc::Sender<Bytes>,
}

/// One UDP reply for the driver to send back through the stack.
struct UdpReply {
    source: IpEndpoint,
    destination: IpEndpoint,
    payload: Bytes,
}

/// One refused UDP datagram, for the driver's ICMP port-unreachable
/// answer (m37). Carries the first payload of the flow, so the host
/// app fails fast instead of waiting out its own timeout.
struct UdpFailed {
    source: SocketAddr,
    destination: SocketAddr,
    payload: Bytes,
}

/// Spawns one UDP relay task for a flow and returns its handle.
/// At most one task exists per `UdpFlowKey` (M30).
fn spawn_udp_relay(
    router: Arc<OutboundRouter>,
    fake_dns: Arc<FakeDns>,
    key: UdpFlowKey,
    replies: mpsc::Sender<UdpReply>,
    failed: mpsc::Sender<UdpFailed>,
    shutdown: watch::Receiver<bool>,
) -> UdpFlowHandle {
    let (tx, rx) = mpsc::channel::<Bytes>(TUN_UDP_RELAY_CHANNEL_DEPTH);
    tokio::spawn(async move {
        serve_tun_udp_flow(router, fake_dns, key, rx, replies, failed, shutdown).await;
    });
    UdpFlowHandle { tx }
}

/// Relays one TUN UDP flow through a single outbound session (M30):
/// the session is opened once, every datagram of the flow goes out
/// through it, and every reply is forwarded until the flow idles out.
/// Replies arriving after the old one-shot 10 s window, and
/// server-initiated packets, are forwarded — the one-shot relay
/// dropped them.
async fn serve_tun_udp_flow(
    router: Arc<OutboundRouter>,
    fake_dns: Arc<FakeDns>,
    key: UdpFlowKey,
    mut datagrams: mpsc::Receiver<Bytes>,
    replies: mpsc::Sender<UdpReply>,
    failed: mpsc::Sender<UdpFailed>,
    mut shutdown: watch::Receiver<bool>,
) {
    use xray_routing::{Network, Target, TargetAddr};
    let destination = key.destination;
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
    // Take the first datagram before opening the session, so a failed
    // open can still be reported for ICMP port-unreachable (m37).
    let first = tokio::select! {
        _ = shutdown.changed() => return,
        datagram = datagrams.recv() => datagram,
    };
    let Some(first) = first else {
        return;
    };
    if *shutdown.borrow() {
        return;
    }
    let mut udp_session = match router
        .select_udp_outbound_for_session(&session, &target)
        .await
    {
        Ok(session) => session,
        Err(_) => {
            let _ = failed
                .send(UdpFailed {
                    source: key.source,
                    destination: key.destination,
                    payload: first,
                })
                .await;
            return;
        }
    };
    if udp_session.send_to(&target, &first).await.is_err() {
        let _ = failed
            .send(UdpFailed {
                source: key.source,
                destination: key.destination,
                payload: first,
            })
            .await;
        return;
    }
    let mut last_activity = Instant::now();
    loop {
        if last_activity.elapsed() >= TUN_UDP_IDLE_TIMEOUT {
            return;
        }
        if *shutdown.borrow() {
            return;
        }
        // See `TUN_UDP_RECV_SLICE`: replies are polled in slices and
        // queued datagrams drained between slices.
        match tokio::time::timeout(TUN_UDP_RECV_SLICE, udp_session.recv_from()).await {
            Ok(Ok((payload, _source))) => {
                last_activity = Instant::now();
                if replies
                    .send(UdpReply {
                        source: socket_to_ip_endpoint(key.destination),
                        destination: socket_to_ip_endpoint(key.source),
                        payload: Bytes::from(payload),
                    })
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Ok(Err(_)) => return,
            Err(_) => {}
        }
        while let Ok(payload) = datagrams.try_recv() {
            if udp_session.send_to(&target, &payload).await.is_err() {
                let _ = failed
                    .send(UdpFailed {
                        source: key.source,
                        destination: key.destination,
                        payload,
                    })
                    .await;
                return;
            }
            last_activity = Instant::now();
        }
    }
}

/// Bridges one accepted TCP flow: dials out through the router and
/// relays between the outbound stream and the driver's channels.
/// Notifies the driver on exit (M27/m36) so the socket is closed or
/// aborted promptly instead of on the next inbound packet.
async fn serve_tun_tcp_flow(
    router: Arc<OutboundRouter>,
    fake_dns: Arc<FakeDns>,
    sniffing: Option<InboundSniffingConfig>,
    local: SocketAddr,
    remote: SocketAddr,
    from_stack: mpsc::Receiver<Bytes>,
    to_stack: mpsc::Sender<Bytes>,
    notify: Arc<Notify>,
    dial_failed: Arc<AtomicBool>,
    shutdown: watch::Receiver<bool>,
) {
    serve_tun_tcp_flow_inner(
        router,
        fake_dns,
        sniffing,
        local,
        remote,
        from_stack,
        to_stack,
        Arc::clone(&notify),
        dial_failed,
        shutdown,
    )
    .await;
    notify.notify_one();
}

async fn serve_tun_tcp_flow_inner(
    router: Arc<OutboundRouter>,
    fake_dns: Arc<FakeDns>,
    sniffing: Option<InboundSniffingConfig>,
    local: SocketAddr,
    remote: SocketAddr,
    mut from_stack: mpsc::Receiver<Bytes>,
    to_stack: mpsc::Sender<Bytes>,
    notify: Arc<Notify>,
    dial_failed: Arc<AtomicBool>,
    mut shutdown: watch::Receiver<bool>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use xray_routing::{Network, Target, TargetAddr};
    let _ = local;
    let mut target = match remote.ip() {
        IpAddr::V4(ipv4) => {
            if let Some(domain) = fake_dns.resolve(ipv4) {
                Target::new(TargetAddr::Domain(domain), remote.port(), Network::Tcp)
            } else {
                Target::new(TargetAddr::Ip(IpAddr::V4(ipv4)), remote.port(), Network::Tcp)
            }
        }
        IpAddr::V6(ipv6) => Target::new(TargetAddr::Ip(IpAddr::V6(ipv6)), remote.port(), Network::Tcp),
    };
    let mut session = SessionInfo {
        inbound_tag: Some(TUN_INBOUND_TAG.to_owned()),
        sniffed_domain: match &target.addr {
            TargetAddr::Domain(domain) => Some(domain.clone()),
            _ => None,
        },
        ..SessionInfo::default()
    };
    // (C5) Sniff the first client bytes before dialling, when the TUN
    // inbound enables sniffing: the peeked bytes are classified (TLS
    // SNI / HTTP Host) and a sniffed domain the config wants to
    // override with re-routes the flow. The peeked bytes are replayed
    // verbatim after the dial. A client that speaks nothing first, or
    // an unrecognised protocol, dials by IP after `SNIFF_TIMEOUT`.
    let mut peeked: Vec<Bytes> = Vec::new();
    if let Some(cfg) = sniffing.as_ref().filter(|cfg| cfg.enabled) {
        let deadline = Instant::now() + SNIFF_TIMEOUT;
        let mut buf: Vec<u8> = Vec::new();
        loop {
            if sniffing_buffer_complete(&buf) {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || buf.len() >= SNIFF_MAX_BYTES {
                break;
            }
            match tokio::time::timeout(remaining, from_stack.recv()).await {
                Ok(Some(chunk)) => {
                    buf.extend_from_slice(&chunk);
                    peeked.push(chunk);
                }
                Ok(None) => return,
                Err(_) => break,
            }
        }
        let destination = classify_first_payload(&buf);
        if should_override(cfg, &destination) {
            if let Some(domain) = destination.domain() {
                if !cfg.domains_excluded.matches(domain) {
                    let same = matches!(&target.addr, TargetAddr::Domain(d) if d.as_str() == domain);
                    if !same {
                        session.sniffed_domain = Some(domain.to_owned());
                        target = Target::new(
                            TargetAddr::Domain(domain.to_owned()),
                            remote.port(),
                            Network::Tcp,
                        );
                    }
                }
            }
        }
    }
    // Blackhole pre-check (m36; behaviour from the orphaned
    // `tun/blackhole.rs`): answer with FIN + the configured response
    // instead of dialling. With no response the flow just closes.
    let tcp = match router.select_tcp_outbound_for_session(&session, &target) {
        Ok(tcp) => tcp,
        Err(_) => {
            dial_failed.store(true, Ordering::Relaxed);
            return;
        }
    };
    if tcp.protocol_name() == "blackhole" {
        let response = router.blackhole_response(tcp.tag());
        if !response.is_empty() {
            if to_stack.send(Bytes::from(response)).await.is_err() {
                return;
            }
            notify.notify_one();
            // One-second grace: discard client upload, then return;
            // the driver closes the socket (FIN) on channel close.
            let _ = tokio::time::timeout(TUN_BLACKHOLE_RESPONSE_GRACE, async {
                loop {
                    tokio::select! {
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() {
                                break;
                            }
                        }
                        chunk = from_stack.recv() => {
                            if chunk.is_none() {
                                break;
                            }
                        }
                    }
                }
            })
            .await;
        }
        return;
    }
    let dial = tokio::time::timeout(
        TUN_BRIDGE_DIAL_TIMEOUT,
        router.dial_tcp_for_session(&session, &target),
    )
    .await;
    let Ok(Ok((mut outbound, _tag))) = dial else {
        dial_failed.store(true, Ordering::Relaxed);
        return;
    };
    // Replay the sniffed bytes verbatim, before any later chunk.
    for chunk in &peeked {
        if outbound.write_all(chunk).await.is_err() {
            return;
        }
    }
    // First-byte idle timeout (m36): a dial that succeeds but never
    // carries a byte in either direction is reaped; see the constant.
    let mut first_byte_idle = tokio::time::sleep(TUN_TCP_BRIDGE_FIRST_BYTE_TIMEOUT);
    tokio::pin!(first_byte_idle);
    let mut seen_first_byte = false;
    let mut buf = vec![0u8; TUN_TCP_BRIDGE_CHUNK_BYTES];
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
            _ = &mut first_byte_idle, if !seen_first_byte => {
                return;
            }
            chunk = from_stack.recv() => {
                let Some(chunk) = chunk else { return };
                if outbound.write_all(&chunk).await.is_err() {
                    return;
                }
                seen_first_byte = true;
            }
            read = outbound.read(&mut buf) => {
                match read {
                    Ok(0) => return,
                    Ok(n) => {
                        if to_stack.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                            return;
                        }
                        notify.notify_one();
                        seen_first_byte = true;
                    }
                    Err(_) => return,
                }
            }
        }
    }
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

/// Converts a std socket address to a smoltcp endpoint.
pub fn socket_to_ip_endpoint(addr: SocketAddr) -> IpEndpoint {
    use smoltcp::wire::IpAddress;
    let ip = match addr.ip() {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4.into()),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6.into()),
    };
    IpEndpoint::new(ip, addr.port())
}

#[allow(dead_code)]
fn _unused(_: CoreError, _: Ipv4Addr) {}

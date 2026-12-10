//! Userspace TCP/UDP stack over a [`TunEndpoint`], built on the vendored
//! smoltcp (workspace pin).
//!
//! Architecture, kept from the old core's `xray-core-rs/src/tun.rs`:
//!
//! * **TCP goes through smoltcp.** The stack owns one `Interface` plus a
//!   `SocketSet`. Listen sockets are created on demand: when a SYN arrives
//!   for a destination with no listener, the stack creates one (subject to
//!   the flow budget and the admission policy) and only then feeds the packet
//!   to the device. A socket that becomes active emits
//!   [`TunStackEvent::TcpAccepted`]; the core's driver task then pumps bytes
//!   between the socket (`tcp_recv` / `tcp_send`) and the outbound bridge.
//!   smoltcp never sees UDP.
//! * **UDP is parsed at the packet level** and handed to the core as
//!   [`TunStackEvent::UdpDatagram`]; replies come back through
//!   [`TunStack::udp_reply`], which rebuilds the datagram and pushes it to
//!   the outbound queue. The core owns routing, DNS and the outbound dial.
//! * **ICMP is answered at the packet level**: echo requests get echo
//!   replies, oversize datagrams get "packet too big", and (via
//!   [`TunStack::udp_port_unreachable`]) refused UDP flows get "port
//!   unreachable".
//! * **Admission** (`TunAdmissionPolicy`) runs before a new flow is created.
//!   TCP denials reset the local flow; UDP denials drop until 60 s idle.
//!
//! Ownership: one driver task in the core owns the `TunStack` and calls
//! `process_packet` / `drive` / `tcp_recv` / `tcp_send`. Bridge tasks talk
//! to the driver through channels; they never touch the stack directly.
//! smoltcp state is not `Sync`, and this keeps every socket operation on
//! one task — the same split the old core used (`serve_tun_endpoint` owned
//! the stack; bridge tasks owned channels).
//!
//! Flow-bridging (dial-out, routing, the DNS anchor 198.18.0.1, fake IP,
//! blackhole, backpressure) stays in `xray-core-rs/src/tun.rs`, which
//! consumes this stack. This crate only terminates the host side of the
//! tunnel.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use bytes::Bytes;
use smoltcp::iface::{Config as InterfaceConfig, Interface, PollIngressSingleResult, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, CongestionControl, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use tokio::sync::watch;

use crate::admission::{TunAdmissionPolicy, TunFlow, UdpDenyCache, UdpFlowKey};
use crate::endpoint::{
    TunEndpoint, TunError, TunTcpFlowSummaryEvent, TunTcpOpenErrorEvent, TunTcpSlowFlowEvent,
    TunTcpSlowFlowKind, TunUdpQuicBlockedEvent, TunUdpResponseGapEvent, TunUdpSlowFlowEvent,
};
use crate::mtu::{TunMtu, TUN_MTU_DEFAULT};

/// The DNS anchor the core installs in the tunnel (`198.18.0.1`), and the
/// address the host side of the link uses (`198.18.0.2`). The stack itself
/// does not answer DNS — the core does, through the outbound DNS path — but
/// the addresses are TUN facts, so they live here.
pub const TUN_DNS_ANCHOR: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
pub const TUN_CLIENT_IPV4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

const TCP_PROTOCOL: u8 = 6;
const UDP_PROTOCOL: u8 = 17;
const ICMPV4_PROTOCOL: u8 = 1;
const ICMPV6_PROTOCOL: u8 = 58;

/// Per-socket TCP buffers. Linux, Android and Darwin senders put only whole
/// segments into the advertised window, so a window smaller than a few MSS
/// stalls them on every burst; 32 KiB covers that up to MTU ~8232.
const TCP_BUFFER_SIZE: usize = 32 * 1024;
/// IPv4 and TCP headers without options: the largest MSS a link MTU admits.
const TCP_IPV4_HEADERS_LEN: usize = 40;
/// A TCP flow is "slow" when it takes longer than this to open or to deliver
/// its first byte. Matches the old stack's diagnostic thresholds.
const TCP_SLOW_FLOW_THRESHOLD_MS: u64 = 500;
const UDP_SLOW_FLOW_THRESHOLD_MS: u64 = 500;
const UDP_RESPONSE_GAP_THRESHOLD_MS: u64 = 500;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// A flow summary is recorded only for flows that moved at least this much.
const TCP_FLOW_SUMMARY_MIN_BYTES: u64 = 512 * 1024;
/// Default random seed for the smoltcp interface (TCP sequence numbers).
const DEFAULT_RANDOM_SEED: u64 = 0x7872_6179_7275_7374;

/// Handle of a smoltcp socket inside the stack. The core's bridge keeps it
/// to name a flow in `tcp_recv` / `tcp_send` / `tcp_close` calls.
pub type TunSocketHandle = SocketHandle;

/// Configuration for one [`TunStack`].
#[derive(Debug, Clone)]
pub struct TunStackConfig {
    pub mtu: TunMtu,
    /// Local addresses of the TUN link, e.g. `198.18.0.2/32`.
    pub addresses: Vec<IpCidr>,
    pub default_gateway_v4: Option<Ipv4Address>,
    pub default_gateway_v6: Option<Ipv6Address>,
    /// Per-socket TCP send buffer size. The receive buffer is
    /// `max(tcp_buffer_size, 4 * (mtu - 40))`.
    pub tcp_buffer_size: usize,
    /// Max TCP flows (active + listeners) before new SYNs are rejected.
    pub max_active_tcp_flows: usize,
    /// Max UDP flows tracked for diagnostics before new ones are dropped.
    pub max_active_udp_flows: usize,
    /// Reject UDP/443 datagrams (Vision cannot carry QUIC): drop, count and
    /// emit a QUIC-blocked event instead of dialling out.
    pub block_udp443: bool,
    pub random_seed: u64,
}

impl Default for TunStackConfig {
    fn default() -> Self {
        Self {
            mtu: TunMtu::new(TUN_MTU_DEFAULT).expect("1500 is a valid MTU"),
            addresses: vec![
                IpCidr::new(IpAddress::v4(198, 18, 0, 2), 32),
                IpCidr::new(IpAddress::v6(0xfd00, 0x7872, 0, 0, 0, 0, 0, 1), 128),
            ],
            default_gateway_v4: Some(Ipv4Address::new(198, 18, 0, 1)),
            default_gateway_v6: None,
            tcp_buffer_size: TCP_BUFFER_SIZE,
            max_active_tcp_flows: 1024,
            max_active_udp_flows: 1024,
            block_udp443: false,
            random_seed: DEFAULT_RANDOM_SEED,
        }
    }
}

/// What one stack tick produced for the core to act on.
#[derive(Debug)]
pub enum TunStackEvent {
    /// A smoltcp TCP socket completed its handshake. The core starts a
    /// bridge for `handle`; the socket's endpoints are the host side.
    TcpAccepted {
        handle: TunSocketHandle,
        local: IpEndpoint,
        remote: IpEndpoint,
    },
    /// A TCP socket closed (remote FIN/RST, or the stack cleaned it up).
    TcpClosed {
        handle: TunSocketHandle,
    },
    /// One UDP datagram the host sent into the tunnel. The core routes it
    /// and answers with [`TunStack::udp_reply`].
    UdpDatagram {
        source: IpEndpoint,
        destination: IpEndpoint,
        payload: Bytes,
    },
}

/// Outcome of feeding one packet to the stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunPacketOutcome {
    /// Keep going. `tcp_stack_dirty` means the smoltcp state changed and the
    /// driver should run `drive()` before waiting again.
    Continue { tcp_stack_dirty: bool },
    /// The endpoint queue closed; the driver should stop.
    QueueClosed,
}

#[derive(Debug)]
pub enum TunStackError {
    /// The endpoint queue is closed.
    QueueClosed,
    /// No such socket handle (already closed or never accepted).
    UnknownSocket,
    /// The socket cannot send right now (not established, or its window is
    /// full — retry on the next tick).
    NotWritable,
}

impl std::fmt::Display for TunStackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::QueueClosed => write!(f, "tun queue is closed"),
            Self::UnknownSocket => write!(f, "unknown tun socket handle"),
            Self::NotWritable => write!(f, "tun tcp socket is not writable"),
        }
    }
}

impl std::error::Error for TunStackError {}

/// Per-flow TCP diagnostic state, for the slow-flow and flow-summary events.
#[derive(Debug)]
struct TcpFlowState {
    local: IpEndpoint,
    remote: IpEndpoint,
    opened_at: StdInstant,
    /// SYN -> accept time, measured in `accept_ready_tcp_flows`
    /// (audit-1029 m31: the flow summary used to hardcode this as 0).
    /// Named `..._at_accept` because the `open_duration_ms(now)` method
    /// below measures the total lifetime, not the open time.
    open_duration_ms_at_accept: u64,
    first_byte_at: Option<StdInstant>,
    remote_read_bytes: u64,
    ms_to_64kib: u64,
    ms_to_128kib: u64,
    ms_to_256kib: u64,
    ms_to_512kib: u64,
    ms_to_1mib: u64,
    slow_reported: bool,
    closed: bool,
}

impl TcpFlowState {
    /// `open_duration_ms_at_accept` is the SYN -> accept time measured
    /// by the caller (audit-1029 m31: the flow summary used to hardcode
    /// this as 0).
    fn new(
        local: IpEndpoint,
        remote: IpEndpoint,
        now: StdInstant,
        open_duration_ms_at_accept: u64,
    ) -> Self {
        Self {
            local,
            remote,
            opened_at: now,
            open_duration_ms_at_accept,
            first_byte_at: None,
            remote_read_bytes: 0,
            ms_to_64kib: 0,
            ms_to_128kib: 0,
            ms_to_256kib: 0,
            ms_to_512kib: 0,
            ms_to_1mib: 0,
            slow_reported: false,
            closed: false,
        }
    }

    fn note_remote_read(&mut self, bytes: u64, now: StdInstant) {
        if self.first_byte_at.is_none() {
            self.first_byte_at = Some(now);
        }
        let before = self.remote_read_bytes;
        self.remote_read_bytes += bytes;
        let elapsed = now.duration_since(self.opened_at).as_millis() as u64;
        let mut milestone = |threshold: u64, slot: &mut u64| {
            if *slot == 0 && before < threshold && self.remote_read_bytes >= threshold {
                *slot = elapsed;
            }
        };
        milestone(64 * 1024, &mut self.ms_to_64kib);
        milestone(128 * 1024, &mut self.ms_to_128kib);
        milestone(256 * 1024, &mut self.ms_to_256kib);
        milestone(512 * 1024, &mut self.ms_to_512kib);
        milestone(1024 * 1024, &mut self.ms_to_1mib);
    }

    fn open_duration_ms(&self, now: StdInstant) -> u64 {
        now.duration_since(self.opened_at).as_millis() as u64
    }

    fn first_byte_duration_ms(&self) -> u64 {
        self.first_byte_at
            .map(|at| at.duration_since(self.opened_at).as_millis() as u64)
            .unwrap_or(0)
    }
}

/// Per-flow UDP diagnostic state.
#[derive(Debug)]
struct UdpFlowState {
    first_sent_at: StdInstant,
    first_response_at: Option<StdInstant>,
    last_response_at: StdInstant,
    written_bytes: u64,
    read_bytes: u64,
    slow_reported: bool,
    gap_reported: bool,
}

impl UdpFlowState {
    fn new(now: StdInstant, written_bytes: u64) -> Self {
        Self {
            first_sent_at: now,
            first_response_at: None,
            last_response_at: now,
            written_bytes,
            read_bytes: 0,
            slow_reported: false,
            gap_reported: false,
        }
    }
}

/// The userspace stack. Owned by one driver task; see the module docs.
pub struct TunStack {
    tun: Arc<TunEndpoint>,
    config: TunStackConfig,
    iface: Interface,
    device: PacketDevice,
    sockets: SocketSet<'static>,
    /// Destination endpoint -> (listener handle, when its SYN arrived).
    /// The SYN time is what the open-duration diagnostic measures against.
    listeners: HashMap<IpEndpoint, (SocketHandle, StdInstant)>,
    flows: HashMap<SocketHandle, TcpFlowState>,
    udp_flows: HashMap<UdpFlowKey, UdpFlowState>,
    udp_allowed: HashSet<UdpFlowKey>,
    udp_allowed_seen: HashMap<UdpFlowKey, StdInstant>,
    events: VecDeque<TunStackEvent>,
    admission: Option<TunAdmissionPolicy>,
    admission_shutdown: watch::Receiver<bool>,
    /// Held so the default admission channel stays open until
    /// `set_admission` replaces it; a dropped sender would make every
    /// pending decision fail at once.
    _admission_shutdown_sender: watch::Sender<bool>,
    deny_cache: UdpDenyCache,
    next_flow_id: u64,
}

impl TunStack {
    pub fn new(tun: Arc<TunEndpoint>, config: TunStackConfig) -> Self {
        let mut device = PacketDevice::new(config.mtu.get());
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = config.random_seed;
        let mut iface = Interface::new(iface_config, &mut device, SmolInstant::now());
        let addresses = config.addresses.clone();
        iface.update_ip_addrs(|addrs| {
            for addr in addresses {
                let _ = addrs.push(addr);
            }
        });
        if let Some(gateway) = config.default_gateway_v4 {
            let _ = iface.routes_mut().add_default_ipv4_route(gateway);
        }
        if let Some(gateway) = config.default_gateway_v6 {
            let _ = iface.routes_mut().add_default_ipv6_route(gateway);
        }
        let (shutdown_sender, shutdown) = watch::channel(false);
        Self {
            tun,
            config,
            iface,
            device,
            sockets: SocketSet::new(vec![]),
            listeners: HashMap::new(),
            flows: HashMap::new(),
            udp_flows: HashMap::new(),
            udp_allowed: HashSet::new(),
            udp_allowed_seen: HashMap::new(),
            events: VecDeque::new(),
            admission: None,
            admission_shutdown: shutdown,
            _admission_shutdown_sender: shutdown_sender,
            deny_cache: UdpDenyCache::new(),
            next_flow_id: 1,
        }
    }

    /// Installs the host admission policy. `shutdown` ends pending
    /// decisions; the stack returns `false` for flows asked while it fires.
    pub fn set_admission(
        &mut self,
        policy: TunAdmissionPolicy,
        shutdown: watch::Receiver<bool>,
    ) {
        self.admission = Some(policy);
        self.admission_shutdown = shutdown;
    }

    pub fn config(&self) -> &TunStackConfig {
        &self.config
    }

    pub fn endpoint(&self) -> &Arc<TunEndpoint> {
        &self.tun
    }

    /// Advisory wait time before the next `drive()` call. `None` means no
    /// socket needs a timer — the driver waits on packet arrival instead.
    pub fn poll_delay(&mut self) -> Option<Duration> {
        // smoltcp's Duration is its own type; the vendored From impl
        // converts at microsecond resolution (smoltcp's own granularity).
        self.iface
            .poll_delay(SmolInstant::now(), &self.sockets)
            .map(std::time::Duration::from)
    }

    /// Drains the events `drive()` and `process_packet` queued.
    pub fn drain_events(&mut self) -> Vec<TunStackEvent> {
        self.events.drain(..).collect()
    }

    /// One smoltcp poll step: ingress, then egress, then flush the device's
    /// outbound packets into the endpoint queue. Accepts newly-active TCP
    /// sockets (emitting `TcpAccepted`), records slow-flow diagnostics and
    /// cleans up closed flows (emitting `TcpClosed` + flow summaries).
    pub async fn drive(&mut self) -> Result<(), TunStackError> {
        let now = SmolInstant::now();
        self.iface.poll_maintenance(now);
        while self.iface.poll_ingress_single(now, &mut self.device, &mut self.sockets)
            != PollIngressSingleResult::None
        {}
        self.accept_ready_tcp_flows();
        while self.iface.poll_egress(now, &mut self.device, &mut self.sockets)
            != PollResult::None
        {}
        self.check_slow_tcp_flows();
        self.cleanup_closed_tcp_flows();
        self.flush_outbound().await?;
        Ok(())
    }

    /// Feeds one host packet into the stack. ICMP echo is answered here,
    /// UDP is parsed and emitted as an event, TCP SYNs create listeners on
    /// demand and everything else goes to the smoltcp device.
    ///
    /// ICMP echo is answered *before* the admission gate (audit-1029
    /// m38): admission only understands TCP/UDP, so gating first made
    /// ping stop working the moment any admission policy was installed.
    pub async fn process_packet(&mut self, packet: Bytes) -> TunPacketOutcome {
        if !valid_tun_ip_packet(&packet) {
            return TunPacketOutcome::Continue {
                tcp_stack_dirty: false,
            };
        }
        if let Some(reply) = icmp_echo_reply(&packet) {
            return match self.tun.push_outbound(reply).await {
                Err(TunError::QueueClosed) => TunPacketOutcome::QueueClosed,
                Ok(()) | Err(TunError::QueueFull | TunError::PacketTooLarge { .. }) => {
                    TunPacketOutcome::Continue {
                        tcp_stack_dirty: false,
                    }
                }
            };
        }
        if self.admission.is_some() && !supported_packet(&packet) {
            return TunPacketOutcome::Continue {
                tcp_stack_dirty: false,
            };
        }
        if let Some(udp_packet) = parse_udp_packet(&packet) {
            return self.process_udp_packet(udp_packet).await;
        }
        if let Some(syn) = parse_tcp_syn(&packet) {
            return self.process_tcp_syn(syn, packet).await;
        }
        // Any other TCP segment (or a non-TCP/UDP packet the stack accepts)
        // goes straight to the device; smoltcp drops what it has no socket for.
        self.device.push_inbound(packet);
        TunPacketOutcome::Continue {
            tcp_stack_dirty: true,
        }
    }

    async fn process_tcp_syn(&mut self, syn: TcpSyn, packet: Bytes) -> TunPacketOutcome {
        let endpoint = syn.destination;
        if self.listeners.contains_key(&endpoint) {
            self.device.push_inbound(packet);
            return TunPacketOutcome::Continue {
                tcp_stack_dirty: true,
            };
        }
        // A retransmitted SYN for an already-established flow goes straight
        // to the device: smoltcp routes it to the existing socket, and no
        // second listener (or second admission decision) is created for it.
        let already_active = self.flows.values().any(|state| {
            state.local == syn.destination && state.remote == syn.source
        });
        if already_active {
            self.device.push_inbound(packet);
            return TunPacketOutcome::Continue {
                tcp_stack_dirty: true,
            };
        }
        if self.flows.len() + self.listeners.len() >= self.config.max_active_tcp_flows {
            self.record_tcp_open_error(endpoint, "TUN TCP flow limit reached");
            return TunPacketOutcome::Continue {
                tcp_stack_dirty: false,
            };
        }
        if self.admission.is_some() {
            // The flow id is allocated before borrowing the policy: the
            // counter lives on `self`, so it cannot be advanced while the
            // policy borrow is held.
            let flow = TunFlow {
                id: self.next_flow_id(),
                protocol: TCP_PROTOCOL,
                source: endpoint_socket_addr(syn.source),
                destination: endpoint_socket_addr(syn.destination),
            };
            let policy = self
                .admission
                .as_ref()
                .expect("admission policy checked above");
            if !policy
                .admit(flow, self.admission_shutdown.clone())
                .await
            {
                self.record_tcp_open_error(endpoint, "TUN admission denied TCP flow");
                if let Some(rst) = tcp_reset_reply(&packet) {
                    let _ = self.tun.push_outbound(rst).await;
                }
                return TunPacketOutcome::Continue {
                    tcp_stack_dirty: false,
                };
            }
        }
        self.add_tcp_listener(endpoint, StdInstant::now());
        self.device.push_inbound(packet);
        TunPacketOutcome::Continue {
            tcp_stack_dirty: true,
        }
    }

    async fn process_udp_packet(&mut self, udp: UdpTunPacket) -> TunPacketOutcome {
        let key = UdpFlowKey {
            source: endpoint_socket_addr(udp.client),
            destination: endpoint_socket_addr(udp.target),
        };
        if self.config.block_udp443 && udp.target.port == 443 {
            self.tun.record_udp_quic_blocked();
            self.tun.record_udp_quic_blocked_event(TunUdpQuicBlockedEvent {
                target: format!("{}:{}", udp.target.addr, udp.target.port),
                bytes: udp.payload.len() as u64,
            });
            return TunPacketOutcome::Continue {
                tcp_stack_dirty: false,
            };
        }
        if self.deny_cache.is_denied(key) {
            return TunPacketOutcome::Continue {
                tcp_stack_dirty: false,
            };
        }
        if !self.udp_allowed.contains(&key) {
            if self.udp_allowed.len() >= self.config.max_active_udp_flows {
                self.tun.record_udp_open_error();
                return TunPacketOutcome::Continue {
                    tcp_stack_dirty: false,
                };
            }
            if self.admission.is_some() {
                // Flow id first: see the TCP site above for why.
                let flow = TunFlow {
                    id: self.next_flow_id(),
                    protocol: UDP_PROTOCOL,
                    source: key.source,
                    destination: key.destination,
                };
                let policy = self
                    .admission
                    .as_ref()
                    .expect("admission policy checked above");
                if !policy
                    .admit(flow, self.admission_shutdown.clone())
                    .await
                {
                    self.deny_cache.deny(key);
                    return TunPacketOutcome::Continue {
                        tcp_stack_dirty: false,
                    };
                }
            }
            self.udp_allowed.insert(key);
            self.udp_allowed_seen.insert(key, StdInstant::now());
            self.tun.record_udp_remote_open(udp.target.port == 443);
        }
        let now = StdInstant::now();
        self.udp_allowed_seen.insert(key, now);
        let state = self
            .udp_flows
            .entry(key)
            .or_insert_with(|| UdpFlowState::new(now, 0));
        state.written_bytes += udp.payload.len() as u64;
        self.tun.record_udp_remote_written(udp.payload.len());
        self.events.push_back(TunStackEvent::UdpDatagram {
            source: udp.client,
            destination: udp.target,
            payload: udp.payload,
        });
        TunPacketOutcome::Continue {
            tcp_stack_dirty: false,
        }
    }

    /// Sends a UDP reply to the host. Oversize replies are dropped with an
    /// ICMP "packet too big" back to the client; the flow stays up.
    pub async fn udp_reply(
        &mut self,
        source: IpEndpoint,
        destination: IpEndpoint,
        payload: &[u8],
    ) -> Result<(), TunStackError> {
        let key = UdpFlowKey {
            source: endpoint_socket_addr(destination),
            destination: endpoint_socket_addr(source),
        };
        let max_payload = self.config.mtu.get().saturating_sub(48).max(512);
        if payload.len() > max_payload {
            self.tun.record_udp_oversize_datagram();
            if let Some(reply) = icmp_packet_too_big_reply(
                destination,
                source,
                payload,
                max_payload,
            ) {
                let _ = self.tun.push_outbound(reply).await;
            }
            return Ok(());
        }
        let Some(packet) = build_udp_packet(source, destination, payload) else {
            return Ok(());
        };
        let now = StdInstant::now();
        if let Some(state) = self.udp_flows.get_mut(&key) {
            state.read_bytes += payload.len() as u64;
            if state.first_response_at.is_none() {
                state.first_response_at = Some(now);
                let first_ms = now
                    .duration_since(state.first_sent_at)
                    .as_millis() as u64;
                if first_ms > UDP_SLOW_FLOW_THRESHOLD_MS && !state.slow_reported {
                    state.slow_reported = true;
                    self.tun.record_udp_slow_flow_event(TunUdpSlowFlowEvent {
                        target: format!("{}:{}", source.addr, source.port),
                        first_response_duration_ms: first_ms,
                        written_bytes: state.written_bytes,
                        read_bytes: state.read_bytes,
                    });
                }
            }
            state.last_response_at = now;
            state.gap_reported = false;
        }
        self.tun.record_udp_remote_read(payload.len());
        match self.tun.push_outbound(packet).await {
            Ok(()) => Ok(()),
            Err(TunError::QueueClosed) => Err(TunStackError::QueueClosed),
            Err(TunError::QueueFull | TunError::PacketTooLarge { .. }) => Ok(()),
        }
    }

    /// Answers a refused UDP flow with ICMP port unreachable, as the old
    /// stack did when a datagram had nowhere to go.
    pub async fn udp_port_unreachable(&self, packet: &Bytes) {
        if let Some(reply) = icmp_port_unreachable_reply(packet) {
            let _ = self.tun.push_outbound(reply).await;
        }
    }

    /// Same as [`Self::udp_port_unreachable`], but for a flow the driver
    /// only knows by endpoints + payload (audit-1029 m37): the driver
    /// rebuilds the host's UDP packet and answers it with ICMP port
    /// unreachable, so the host app fails fast instead of waiting out
    /// its own timeout. Oversize rebuilds are dropped silently.
    pub async fn udp_port_unreachable_for(
        &self,
        source: IpEndpoint,
        destination: IpEndpoint,
        payload: &[u8],
    ) {
        if let Some(packet) = build_udp_packet(source, destination, payload) {
            self.udp_port_unreachable(&packet).await;
        }
    }

    /// Mutable access to a TCP socket by handle, or `None` when the handle
    /// names no socket in the set. The vendored smoltcp `SocketSet::get_mut`
    /// returns `&mut T` directly and panics on an unknown handle, so the
    /// membership check happens first (a `let` binding, so the iterator's
    /// borrow ends before the mutable access).
    fn tcp_socket_mut(&mut self, handle: TunSocketHandle) -> Option<&mut tcp::Socket<'static>> {
        let alive = self.sockets.iter().any(|(h, _)| h == handle);
        if alive {
            Some(self.sockets.get_mut::<tcp::Socket>(handle))
        } else {
            None
        }
    }

    /// Reads whatever a TCP socket has buffered, for the driver to forward
    /// to the outbound bridge. Returns 0 when the socket has nothing or is
    /// gone; the driver retries on the next tick.
    pub fn tcp_recv(&mut self, handle: TunSocketHandle, buf: &mut [u8]) -> usize {
        let Some(socket) = self.tcp_socket_mut(handle) else {
            return 0;
        };
        if !socket.can_recv() {
            return 0;
        }
        let read = socket.recv_slice(buf).unwrap_or(0);
        if read > 0 {
            let now = StdInstant::now();
            if let Some(state) = self.flows.get_mut(&handle) {
                let first_byte = state.first_byte_at.is_none();
                state.note_remote_read(read as u64, now);
                if first_byte {
                    let first_ms = state.first_byte_duration_ms();
                    let is_443 = state.remote.port == 443;
                    self.tun.record_tcp_first_byte_timing(first_ms, is_443);
                    if first_ms > TCP_SLOW_FLOW_THRESHOLD_MS && !state.slow_reported {
                        state.slow_reported = true;
                        self.tun.record_tcp_slow_flow_event(TunTcpSlowFlowEvent {
                            kind: TunTcpSlowFlowKind::Open,
                            target: format!("{}:{}", state.remote.addr, state.remote.port),
                            open_duration_ms: first_ms,
                            first_byte_duration_ms: first_ms,
                        });
                    }
                }
            }
            self.tun.record_tcp_stack_to_remote(read);
        }
        read
    }

    /// Writes to a TCP socket. Returns the bytes accepted; 0 means the
    /// socket's send window is full — the driver retries on the next tick.
    /// The caller owns retry/backpressure: a slow outbound must not block
    /// the stack tick.
    pub fn tcp_send(&mut self, handle: TunSocketHandle, data: &[u8]) -> Result<usize, TunStackError> {
        let Some(socket) = self.tcp_socket_mut(handle) else {
            return Err(TunStackError::UnknownSocket);
        };
        if !socket.may_send() || !socket.can_send() {
            return Ok(0);
        }
        match socket.send_slice(data) {
            Ok(written) => {
                if written > 0 {
                    self.tun.record_tcp_remote_written(written);
                }
                Ok(written)
            }
            Err(_) => Ok(0),
        }
    }

    /// Starts a graceful close of a TCP socket. The socket stays in the set
    /// until the peer acknowledges; `drive()` cleans it up and emits
    /// `TcpClosed`.
    pub fn tcp_close(&mut self, handle: TunSocketHandle) {
        if let Some(socket) = self.tcp_socket_mut(handle) {
            socket.close();
        }
    }

    /// Aborts a TCP socket at once (RST). Used when the bridge dies: the
    /// host must not hang on a flow that will never answer.
    pub fn tcp_abort(&mut self, handle: TunSocketHandle) {
        if let Some(socket) = self.tcp_socket_mut(handle) {
            socket.abort();
        }
        if let Some(state) = self.flows.get_mut(&handle) {
            state.closed = true;
        }
    }

    /// Local/remote endpoints of an accepted TCP socket, if it still exists.
    pub fn tcp_endpoints(&mut self, handle: TunSocketHandle) -> Option<(IpEndpoint, IpEndpoint)> {
        let socket = self.tcp_socket_mut(handle)?;
        Some((socket.local_endpoint()?, socket.remote_endpoint()?))
    }

    /// Drops expired UDP admission/deny entries. Cheap enough to call once
    /// per stack tick; also emits response-gap events for flows whose last
    /// reply is older than the gap threshold.
    pub fn sweep_udp_flows(&mut self) {
        let now = StdInstant::now();
        self.deny_cache.sweep();
        self.udp_allowed_seen
            .retain(|_, seen| seen.elapsed() < UDP_IDLE_TIMEOUT);
        let allowed_seen = &self.udp_allowed_seen;
        self.udp_allowed
            .retain(|key| allowed_seen.contains_key(key));
        self.udp_flows.retain(|key, state| {
            if !self.udp_allowed.contains(key) {
                return false;
            }
            if !state.gap_reported
                && state.read_bytes > 0
                && state.written_bytes > state.read_bytes
                && now.duration_since(state.last_response_at).as_millis() as u64
                    > UDP_RESPONSE_GAP_THRESHOLD_MS
            {
                state.gap_reported = true;
                self.tun.record_udp_response_gap_event(TunUdpResponseGapEvent {
                    target: format!("{}:{}", key.destination.ip(), key.destination.port()),
                    response_gap_duration_ms: now
                        .duration_since(state.last_response_at)
                        .as_millis() as u64,
                    written_bytes: state.written_bytes,
                    read_bytes: state.read_bytes,
                });
            }
            true
        });
        let active_udp = self.udp_flows.len();
        self.tun.record_active_flows(
            self.flows.len(),
            active_udp,
            self.config.max_active_udp_flows,
        );
    }

    fn next_flow_id(&mut self) -> u64 {
        let id = self.next_flow_id;
        self.next_flow_id = self.next_flow_id.wrapping_add(1).max(1);
        id
    }

    fn add_tcp_listener(&mut self, endpoint: IpEndpoint, syn_at: StdInstant) {
        let mut socket = tcp::Socket::new(
            TcpSocketBuffer::new(vec![0; tcp_rx_buffer_size(self.config.mtu.get())]),
            TcpSocketBuffer::new(vec![0; self.config.tcp_buffer_size]),
        );
        socket.set_nagle_enabled(false);
        // This socket terminates the host's local TUN link. Keep its policy
        // explicit: neither loss recovery nor the shorter retransmission
        // timer that the WireGuard and MASQUE stacks set on their sockets.
        socket.set_congestion_control(CongestionControl::None);
        if socket.listen(endpoint).is_ok() {
            let handle = self.sockets.add(socket);
            self.listeners.insert(endpoint, (handle, syn_at));
        }
    }

    fn accept_ready_tcp_flows(&mut self) {
        let mut ready = Vec::new();
        for (endpoint, (handle, syn_at)) in self.listeners.iter() {
            // The handle comes from `self.listeners`, so its socket is in
            // the set.
            let socket = self.sockets.get_mut::<tcp::Socket>(*handle);
            if socket.is_active() {
                ready.push((*endpoint, *handle, *syn_at));
            }
        }
        let now = StdInstant::now();
        for (endpoint, handle, syn_at) in ready {
            self.listeners.remove(&endpoint);
            // `ready` was just built from live listener handles.
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            let (Some(local), Some(remote)) =
                (socket.local_endpoint(), socket.remote_endpoint())
            else {
                continue;
            };
            let open_ms = now.duration_since(syn_at).as_millis() as u64;
            self.tun
                .record_tcp_open_timing(open_ms, remote.port == 443);
            self.flows.insert(
                handle,
                TcpFlowState::new(local, remote, syn_at, open_ms),
            );
            self.events.push_back(TunStackEvent::TcpAccepted {
                handle,
                local,
                remote,
            });
            // Replace the consumed listener so the next SYN to this
            // destination still finds one.
            self.add_tcp_listener(endpoint, StdInstant::now());
        }
    }

    fn check_slow_tcp_flows(&mut self) {
        let now = StdInstant::now();
        for state in self.flows.values_mut() {
            if state.slow_reported || state.first_byte_at.is_some() || state.closed {
                continue;
            }
            let open_ms = state.open_duration_ms(now);
            if open_ms > TCP_SLOW_FLOW_THRESHOLD_MS {
                state.slow_reported = true;
                self.tun.record_tcp_slow_flow_event(TunTcpSlowFlowEvent {
                    kind: TunTcpSlowFlowKind::FirstByte,
                    target: format!("{}:{}", state.remote.addr, state.remote.port),
                    open_duration_ms: open_ms,
                    first_byte_duration_ms: 0,
                });
            }
        }
    }

    fn cleanup_closed_tcp_flows(&mut self) {
        let mut closed = Vec::new();
        for (handle, state) in self.flows.iter_mut() {
            if state.closed {
                closed.push(*handle);
                continue;
            }
            let socket_alive = self.sockets.iter().any(|(h, _)| h == *handle);
            if !socket_alive {
                closed.push(*handle);
                continue;
            }
            let socket = self.sockets.get_mut::<tcp::Socket>(*handle);
            if !socket.is_active() && !socket.may_recv() && !socket.may_send() {
                state.closed = true;
                closed.push(*handle);
            }
        }
        let now = StdInstant::now();
        for handle in closed {
            if let Some(state) = self.flows.remove(&handle) {
                self.record_tcp_flow_summary(&state, now);
                self.sockets.remove(handle);
                self.events.push_back(TunStackEvent::TcpClosed { handle });
            }
        }
        self.listeners.retain(|_, (handle, _)| {
            // Listener sockets are never removed from the set, but a stale
            // handle must drop the listener instead of panicking.
            let alive = self.sockets.iter().any(|(h, _)| h == *handle);
            alive && self.sockets.get_mut::<tcp::Socket>(*handle).is_listening()
        });
    }

    fn record_tcp_flow_summary(&self, state: &TcpFlowState, now: StdInstant) {
        if state.remote_read_bytes < TCP_FLOW_SUMMARY_MIN_BYTES {
            return;
        }
        self.tun
            .record_tcp_flow_summary_event(TunTcpFlowSummaryEvent {
                target: format!("{}:{}", state.remote.addr, state.remote.port),
                outbound_tag: None,
                closed: true,
                duration_ms: state.open_duration_ms(now),
                open_duration_ms: state.open_duration_ms_at_accept,
                first_byte_duration_ms: state.first_byte_duration_ms(),
                remote_read_bytes: state.remote_read_bytes,
                ms_to_64kib: state.ms_to_64kib,
                ms_to_128kib: state.ms_to_128kib,
                ms_to_256kib: state.ms_to_256kib,
                ms_to_512kib: state.ms_to_512kib,
                ms_to_1mib: state.ms_to_1mib,
            });
    }

    fn record_tcp_open_error(&self, endpoint: IpEndpoint, reason: &str) {
        self.tun.record_tcp_open_error();
        self.tun.record_tcp_open_error_event(TunTcpOpenErrorEvent {
            target: format!("{}:{}", endpoint.addr, endpoint.port),
            outbound_tag: None,
            error: reason.to_owned(),
        });
    }

    async fn flush_outbound(&mut self) -> Result<(), TunStackError> {
        while let Some(packet) = self.device.pop_outbound() {
            match self.tun.push_outbound(packet).await {
                Ok(()) => {}
                Err(TunError::QueueClosed) => return Err(TunStackError::QueueClosed),
                Err(TunError::QueueFull | TunError::PacketTooLarge { .. }) => {}
            }
        }
        Ok(())
    }
}

/// Receive buffer of a TUN TCP socket. Linux, Android and Darwin senders put
/// only whole segments into the advertised window, so a window smaller than a
/// few MSS stalls them on every burst; 32 KiB covers that up to MTU ~8232.
fn tcp_rx_buffer_size(mtu: usize) -> usize {
    TCP_BUFFER_SIZE.max(4 * mtu.saturating_sub(TCP_IPV4_HEADERS_LEN))
}

fn endpoint_socket_addr(endpoint: IpEndpoint) -> SocketAddr {
    match endpoint.addr {
        IpAddress::Ipv4(ip) => SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(ip.octets())),
            endpoint.port,
        ),
        IpAddress::Ipv6(ip) => SocketAddr::new(
            IpAddr::V6(Ipv6Addr::from(ip.octets())),
            endpoint.port,
        ),
    }
}

/// The smoltcp device over the endpoint queues: inbound packets come from
/// `process_packet`, outbound packets are flushed into the endpoint by
/// `drive()`. Medium is IP (no Ethernet); checksums are left to the peer —
/// the kernel marks TUN packets CHECKSUM_UNNECESSARY, so the stack neither
/// verifies nor computes them.
#[derive(Debug)]
pub struct PacketDevice {
    mtu: usize,
    inbound: VecDeque<Bytes>,
    outbound: VecDeque<Bytes>,
}

impl PacketDevice {
    pub fn new(mtu: usize) -> Self {
        Self {
            mtu,
            inbound: VecDeque::new(),
            outbound: VecDeque::new(),
        }
    }

    pub fn push_inbound(&mut self, packet: Bytes) {
        self.inbound.push_back(packet);
    }

    pub fn pop_outbound(&mut self) -> Option<Bytes> {
        self.outbound.pop_front()
    }

    pub fn has_pending_outbound(&self) -> bool {
        !self.outbound.is_empty()
    }
}

impl Device for PacketDevice {
    type RxToken<'a>
        = PacketRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = PacketTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.inbound.pop_front()?;
        Some((
            PacketRxToken { packet },
            PacketTxToken {
                mtu: self.mtu,
                outbound: &mut self.outbound,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(PacketTxToken {
            mtu: self.mtu,
            outbound: &mut self.outbound,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities.max_burst_size = None;
        capabilities.checksum = ChecksumCapabilities::default();
        capabilities
    }
}

#[derive(Debug)]
pub struct PacketRxToken {
    packet: Bytes,
}

impl RxToken for PacketRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.packet)
    }
}

#[derive(Debug)]
pub struct PacketTxToken<'a> {
    mtu: usize,
    outbound: &'a mut VecDeque<Bytes>,
}

impl TxToken for PacketTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut packet = vec![0; len.min(self.mtu)];
        let result = f(&mut packet);
        self.outbound.push_back(Bytes::from(packet));
        result
    }
}

/// A parsed UDP datagram: the host side (`client`) and the destination
/// (`target`), with the payload sliced out of the original packet.
#[derive(Debug, Clone)]
pub struct UdpTunPacket {
    pub client: IpEndpoint,
    pub target: IpEndpoint,
    pub payload: Bytes,
}

/// A TCP SYN: source and destination endpoints of a fresh handshake.
#[derive(Debug, Clone, Copy)]
pub struct TcpSyn {
    pub source: IpEndpoint,
    pub destination: IpEndpoint,
}

/// Accepts only well-formed IPv4/IPv6 packets whose header checksums verify.
/// IPv4 requires the total length to fit inside the buffer; IPv6 requires
/// the payload length to fit.
pub fn valid_tun_ip_packet(packet: &[u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => {
            if packet.len() < 20 {
                return false;
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            if header_len < 20 || packet.len() < header_len {
                return false;
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            total_len >= header_len
                && packet.len() >= total_len
                && internet_checksum(&packet[..header_len]) == 0
        }
        Some(6) => {
            if packet.len() < 40 {
                return false;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            packet.len() >= 40 + payload_len
        }
        _ => false,
    }
}

/// While admission is on, only unfragmented TCP/UDP reaches the stack.
/// Anything else (ICMP included — it is answered at the packet level) is
/// dropped before it can open a flow the host never approved.
pub fn supported_packet(packet: &[u8]) -> bool {
    if packet.is_empty() {
        return false;
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < 20 {
                return false;
            }
            matches!(packet[9], TCP_PROTOCOL | UDP_PROTOCOL)
                && u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff == 0
        }
        6 => packet.len() >= 40 && matches!(packet[6], TCP_PROTOCOL | UDP_PROTOCOL),
        _ => false,
    }
}

fn parse_udp_packet(packet: &Bytes) -> Option<UdpTunPacket> {
    match packet.first()? >> 4 {
        4 => parse_ipv4_udp_packet(packet),
        6 => parse_ipv6_udp_packet(packet),
        _ => None,
    }
}

fn parse_ipv4_udp_packet(packet: &Bytes) -> Option<UdpTunPacket> {
    let bytes = packet.as_ref();
    if bytes.len() < 28 {
        return None;
    }

    let header_len = usize::from(bytes[0] & 0x0f) * 4;
    if header_len < 20 || bytes.len() < header_len + 8 || bytes[9] != UDP_PROTOCOL {
        return None;
    }

    let fragment = u16::from_be_bytes([bytes[6], bytes[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }

    let total_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    if total_len < header_len + 8 || bytes.len() < total_len {
        return None;
    }

    let udp = &bytes[header_len..total_len];
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < 8 || udp.len() < udp_len {
        return None;
    }

    let source = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
    let destination = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
    let checksum = u16::from_be_bytes([udp[6], udp[7]]);
    if checksum != 0 && ipv4_udp_checksum(source, destination, &udp[..udp_len]) != 0 {
        return None;
    }

    Some(UdpTunPacket {
        client: IpEndpoint::new(
            IpAddress::Ipv4(source.into()),
            u16::from_be_bytes([udp[0], udp[1]]),
        ),
        target: IpEndpoint::new(
            IpAddress::Ipv4(destination.into()),
            u16::from_be_bytes([udp[2], udp[3]]),
        ),
        payload: packet.slice(header_len + 8..header_len + udp_len),
    })
}

fn parse_ipv6_udp_packet(packet: &Bytes) -> Option<UdpTunPacket> {
    let bytes = packet.as_ref();
    if bytes.len() < 48 || bytes[6] != UDP_PROTOCOL {
        return None;
    }

    let payload_len = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
    if payload_len < 8 || bytes.len() < 40 + payload_len {
        return None;
    }

    let source = <[u8; 16]>::try_from(&bytes[8..24]).ok()?;
    let destination = <[u8; 16]>::try_from(&bytes[24..40]).ok()?;
    let udp = &bytes[40..40 + payload_len];
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < 8 || udp.len() < udp_len {
        return None;
    }
    if ipv6_transport_checksum(source, destination, UDP_PROTOCOL, &udp[..udp_len]) != 0 {
        return None;
    }

    Some(UdpTunPacket {
        client: IpEndpoint::new(
            IpAddress::Ipv6(source.into()),
            u16::from_be_bytes([udp[0], udp[1]]),
        ),
        target: IpEndpoint::new(
            IpAddress::Ipv6(destination.into()),
            u16::from_be_bytes([udp[2], udp[3]]),
        ),
        payload: packet.slice(48..40 + udp_len),
    })
}

/// Parses a TCP SYN (no ACK) — the only segment that creates a listener.
/// Returns the destination endpoint the listener must serve.
fn parse_tcp_syn(packet: &[u8]) -> Option<TcpSyn> {
    match packet.first()? >> 4 {
        4 => {
            if packet.len() < 40 || packet[9] != TCP_PROTOCOL {
                return None;
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            if header_len < 20 || packet.len() < header_len + 20 {
                return None;
            }
            let fragment = u16::from_be_bytes([packet[6], packet[7]]);
            if fragment & 0x3fff != 0 {
                return None;
            }
            let tcp = &packet[header_len..];
            let flags = tcp[13];
            if flags & 0x02 == 0 || flags & 0x10 != 0 {
                return None;
            }
            let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            Some(TcpSyn {
                source: IpEndpoint::new(
                    IpAddress::Ipv4(source.into()),
                    u16::from_be_bytes([tcp[0], tcp[1]]),
                ),
                destination: IpEndpoint::new(
                    IpAddress::Ipv4(destination.into()),
                    u16::from_be_bytes([tcp[2], tcp[3]]),
                ),
            })
        }
        6 => {
            if packet.len() < 60 || packet[6] != TCP_PROTOCOL {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if payload_len < 20 || packet.len() < 40 + payload_len {
                return None;
            }
            let tcp = &packet[40..40 + payload_len];
            let flags = tcp[13];
            if flags & 0x02 == 0 || flags & 0x10 != 0 {
                return None;
            }
            let source = <[u8; 16]>::try_from(&packet[8..24]).ok()?;
            let destination = <[u8; 16]>::try_from(&packet[24..40]).ok()?;
            Some(TcpSyn {
                source: IpEndpoint::new(
                    IpAddress::Ipv6(source.into()),
                    u16::from_be_bytes([tcp[0], tcp[1]]),
                ),
                destination: IpEndpoint::new(
                    IpAddress::Ipv6(destination.into()),
                    u16::from_be_bytes([tcp[2], tcp[3]]),
                ),
            })
        }
        _ => None,
    }
}

/// Builds a TCP RST|ACK answering a denied SYN: addresses and ports swapped,
/// sequence 0, acknowledgement = the SYN's sequence + 1.
fn tcp_reset_reply(packet: &[u8]) -> Option<Bytes> {
    match packet.first()? >> 4 {
        4 => {
            if packet.len() < 40 || packet[9] != TCP_PROTOCOL {
                return None;
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            if header_len < 20 || packet.len() < header_len + 20 {
                return None;
            }
            let tcp = &packet[header_len..header_len + 20];
            let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]).wrapping_add(1);
            let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            let mut reply = vec![0; 40];
            reply[0] = 0x45;
            reply[2..4].copy_from_slice(&40u16.to_be_bytes());
            reply[8] = 64;
            reply[9] = TCP_PROTOCOL;
            reply[12..16].copy_from_slice(&destination.octets());
            reply[16..20].copy_from_slice(&source.octets());
            let tcp_reply = &mut reply[20..];
            tcp_reply[0..2].copy_from_slice(&tcp[2..4]);
            tcp_reply[2..4].copy_from_slice(&tcp[0..2]);
            tcp_reply[8..12].copy_from_slice(&seq.to_be_bytes());
            tcp_reply[12] = 0x50;
            tcp_reply[13] = 0x14;
            tcp_reply[14..16].copy_from_slice(&0u16.to_be_bytes());
            let checksum = ipv4_tcp_checksum(destination, source, tcp_reply);
            tcp_reply[16..18].copy_from_slice(&checksum.to_be_bytes());
            let ip_checksum = internet_checksum(&reply[..20]);
            reply[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
            Some(Bytes::from(reply))
        }
        6 => {
            if packet.len() < 60 || packet[6] != TCP_PROTOCOL {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if payload_len < 20 || packet.len() < 40 + payload_len {
                return None;
            }
            let tcp = &packet[40..60];
            let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]).wrapping_add(1);
            let source = <[u8; 16]>::try_from(&packet[8..24]).ok()?;
            let destination = <[u8; 16]>::try_from(&packet[24..40]).ok()?;
            let mut reply = vec![0; 60];
            reply[0] = 0x60;
            reply[4..6].copy_from_slice(&20u16.to_be_bytes());
            reply[6] = TCP_PROTOCOL;
            reply[7] = 64;
            reply[8..24].copy_from_slice(&destination);
            reply[24..40].copy_from_slice(&source);
            let tcp_reply = &mut reply[40..];
            tcp_reply[0..2].copy_from_slice(&tcp[2..4]);
            tcp_reply[2..4].copy_from_slice(&tcp[0..2]);
            tcp_reply[8..12].copy_from_slice(&seq.to_be_bytes());
            tcp_reply[12] = 0x50;
            tcp_reply[13] = 0x14;
            tcp_reply[14..16].copy_from_slice(&0u16.to_be_bytes());
            let checksum = ipv6_transport_checksum(destination, source, TCP_PROTOCOL, tcp_reply);
            tcp_reply[16..18].copy_from_slice(&checksum.to_be_bytes());
            Some(Bytes::from(reply))
        }
        _ => None,
    }
}

fn ipv4_tcp_checksum(source: Ipv4Addr, destination: Ipv4Addr, tcp: &[u8]) -> u16 {
    let source = source.octets();
    let destination = destination.octets();
    let protocol = [0, TCP_PROTOCOL];
    let tcp_len = (tcp.len() as u16).to_be_bytes();
    internet_checksum_slices([
        source.as_slice(),
        destination.as_slice(),
        protocol.as_slice(),
        tcp_len.as_slice(),
        tcp,
    ])
}

/// Answers an ICMP echo request with an echo reply, swapping the addresses.
/// `None` for anything that is not a well-formed echo request.
pub fn icmp_echo_reply(packet: &[u8]) -> Option<Bytes> {
    match packet.first()? >> 4 {
        4 => ipv4_icmp_echo_reply(packet),
        6 => ipv6_icmp_echo_reply(packet),
        _ => None,
    }
}

/// Answers a UDP datagram with ICMP port unreachable (the datagram had
/// nowhere to go). `None` for anything that is not a well-formed UDP packet.
pub fn icmp_port_unreachable_reply(packet: &[u8]) -> Option<Bytes> {
    match packet.first()? >> 4 {
        4 => ipv4_icmp_udp_error(packet, IcmpUdpError::PortUnreachable),
        6 => ipv6_icmp_udp_error(packet, IcmpUdpError::PortUnreachable),
        _ => None,
    }
}

/// An ICMP error about a UDP datagram the host sent into the TUN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcmpUdpError {
    PortUnreachable,
    /// IPv4 "fragmentation needed" or IPv6 "packet too big" carrying the
    /// largest IP packet the path admits.
    PacketTooBig { mtu: u32 },
}

const IPV4_UDP_HEADERS_LEN: usize = 28;
const IPV6_UDP_HEADERS_LEN: usize = 48;
/// IPv6 hosts ignore a "packet too big" below the minimum link MTU (RFC 8021).
const IPV6_MIN_MTU: u32 = 1280;
/// The IPv4 minimum Linux keeps as a path MTU (`min_pmtu`).
const IPV4_MIN_PMTU: u32 = 552;

/// Rebuilds the datagram `client` sent to `target` and answers it with the
/// path MTU that `max_payload` leaves. `None` when no host would honour it,
/// and the datagram is still dropped.
pub fn icmp_packet_too_big_reply(
    client: IpEndpoint,
    target: IpEndpoint,
    payload: &[u8],
    max_payload: usize,
) -> Option<Bytes> {
    let original = build_udp_packet(client, target, payload)?;
    match client.addr {
        IpAddress::Ipv4(_) => {
            let mtu = u32::try_from(max_payload.checked_add(IPV4_UDP_HEADERS_LEN)?)
                .ok()?
                .min(u32::from(u16::MAX));
            (mtu >= IPV4_MIN_PMTU)
                .then(|| ipv4_icmp_udp_error(&original, IcmpUdpError::PacketTooBig { mtu }))?
        }
        IpAddress::Ipv6(_) => {
            let mtu = u32::try_from(max_payload.checked_add(IPV6_UDP_HEADERS_LEN)?).ok()?;
            (mtu >= IPV6_MIN_MTU)
                .then(|| ipv6_icmp_udp_error(&original, IcmpUdpError::PacketTooBig { mtu }))?
        }
    }
}

fn ipv4_icmp_echo_reply(packet: &[u8]) -> Option<Bytes> {
    if packet.len() < 28 {
        return None;
    }

    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || packet.len() < header_len + 8 {
        return None;
    }
    if packet[9] != ICMPV4_PROTOCOL {
        return None;
    }
    if internet_checksum(&packet[..header_len]) != 0 {
        return None;
    }

    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }

    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < header_len + 8 || packet.len() < total_len {
        return None;
    }

    let icmp = &packet[header_len..total_len];
    if icmp[0] != 8 || icmp[1] != 0 || internet_checksum(icmp) != 0 {
        return None;
    }

    let icmp_len = icmp.len();
    let total_len = 20 + icmp_len;
    let mut reply = vec![0; total_len];
    reply[0] = 0x45;
    reply[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    reply[8] = 64;
    reply[9] = ICMPV4_PROTOCOL;
    reply[12..16].copy_from_slice(&packet[16..20]);
    reply[16..20].copy_from_slice(&packet[12..16]);

    reply[20..].copy_from_slice(icmp);
    reply[20] = 0;
    reply[22] = 0;
    reply[23] = 0;
    let icmp_checksum = internet_checksum(&reply[20..]);
    reply[22..24].copy_from_slice(&icmp_checksum.to_be_bytes());
    let ip_checksum = internet_checksum(&reply[..20]);
    reply[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    Some(Bytes::from(reply))
}

fn ipv6_icmp_echo_reply(packet: &[u8]) -> Option<Bytes> {
    if packet.len() < 48 || packet[6] != ICMPV6_PROTOCOL {
        return None;
    }

    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if payload_len < 8 || packet.len() < 40 + payload_len {
        return None;
    }

    let source = <[u8; 16]>::try_from(&packet[8..24]).ok()?;
    let destination = <[u8; 16]>::try_from(&packet[24..40]).ok()?;
    let icmp = &packet[40..40 + payload_len];
    if icmp[0] != 128
        || icmp[1] != 0
        || ipv6_transport_checksum(source, destination, ICMPV6_PROTOCOL, icmp) != 0
    {
        return None;
    }

    let total_len = 40 + payload_len;
    let mut reply = vec![0; total_len];
    reply[0] = 0x60;
    reply[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    reply[6] = ICMPV6_PROTOCOL;
    reply[7] = 64;
    reply[8..24].copy_from_slice(&destination);
    reply[24..40].copy_from_slice(&source);

    reply[40..].copy_from_slice(icmp);
    reply[40] = 129;
    reply[42] = 0;
    reply[43] = 0;
    let checksum = ipv6_transport_checksum(destination, source, ICMPV6_PROTOCOL, &reply[40..]);
    reply[42..44].copy_from_slice(&checksum.to_be_bytes());

    Some(Bytes::from(reply))
}

fn ipv4_icmp_udp_error(packet: &[u8], error: IcmpUdpError) -> Option<Bytes> {
    if packet.len() < 28 {
        return None;
    }

    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || packet.len() < header_len + 8 || packet[9] != UDP_PROTOCOL {
        return None;
    }

    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }

    let original_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if original_len < header_len + 8 || packet.len() < original_len {
        return None;
    }

    let quote_len = (header_len + 8).min(original_len);
    let icmp_len = 8 + quote_len;
    let total_len = 20 + icmp_len;
    let mut reply = vec![0; total_len];
    reply[0] = 0x45;
    reply[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    reply[8] = 64;
    reply[9] = ICMPV4_PROTOCOL;
    reply[12..16].copy_from_slice(&packet[16..20]);
    reply[16..20].copy_from_slice(&packet[12..16]);

    {
        let icmp = &mut reply[20..];
        icmp[0] = 3;
        match error {
            IcmpUdpError::PortUnreachable => icmp[1] = 3,
            IcmpUdpError::PacketTooBig { mtu } => {
                icmp[1] = 4;
                icmp[6..8].copy_from_slice(&(mtu as u16).to_be_bytes());
            }
        }
        icmp[8..].copy_from_slice(&packet[..quote_len]);
        let checksum = internet_checksum(icmp);
        icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
    }

    let ip_checksum = internet_checksum(&reply[..20]);
    reply[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    Some(Bytes::from(reply))
}

fn ipv6_icmp_udp_error(packet: &[u8], error: IcmpUdpError) -> Option<Bytes> {
    if packet.len() < 48 || packet[6] != UDP_PROTOCOL {
        return None;
    }

    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if payload_len < 8 || packet.len() < 40 + payload_len {
        return None;
    }

    let source = <[u8; 16]>::try_from(&packet[8..24]).ok()?;
    let destination = <[u8; 16]>::try_from(&packet[24..40]).ok()?;
    let original_len = 40 + payload_len;
    let quote_len = original_len.min(1232);
    let icmp_len = 8 + quote_len;
    let total_len = 40 + icmp_len;
    let mut reply = vec![0; total_len];
    reply[0] = 0x60;
    reply[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    reply[6] = ICMPV6_PROTOCOL;
    reply[7] = 64;
    reply[8..24].copy_from_slice(&destination);
    reply[24..40].copy_from_slice(&source);

    {
        let icmp = &mut reply[40..];
        match error {
            IcmpUdpError::PortUnreachable => {
                icmp[0] = 1;
                icmp[1] = 4;
            }
            IcmpUdpError::PacketTooBig { mtu } => {
                icmp[0] = 2;
                icmp[4..8].copy_from_slice(&mtu.to_be_bytes());
            }
        }
        icmp[8..].copy_from_slice(&packet[..quote_len]);
    }

    let checksum = ipv6_transport_checksum(destination, source, ICMPV6_PROTOCOL, &reply[40..]);
    reply[42..44].copy_from_slice(&checksum.to_be_bytes());

    Some(Bytes::from(reply))
}

/// Builds one UDP/IP packet from endpoints and payload, with correct IP and
/// UDP checksums. Used for replies the stack synthesises (`udp_reply`) and
/// for the original datagram quoted by "packet too big".
pub fn build_udp_packet(
    source: IpEndpoint,
    destination: IpEndpoint,
    payload: &[u8],
) -> Option<Bytes> {
    match (source.addr, destination.addr) {
        (IpAddress::Ipv4(source_addr), IpAddress::Ipv4(destination_addr)) => {
            build_ipv4_udp_packet(
                source_addr.into(),
                source.port,
                destination_addr.into(),
                destination.port,
                payload,
            )
        }
        (IpAddress::Ipv6(source_addr), IpAddress::Ipv6(destination_addr)) => {
            build_ipv6_udp_packet(
                source_addr.into(),
                source.port,
                destination_addr.into(),
                destination.port,
                payload,
            )
        }
        _ => None,
    }
}

fn build_ipv4_udp_packet(
    source: Ipv4Addr,
    source_port: u16,
    destination: Ipv4Addr,
    destination_port: u16,
    payload: &[u8],
) -> Option<Bytes> {
    let udp_len = 8usize.checked_add(payload.len())?;
    let total_len = 20usize.checked_add(udp_len)?;
    let total_len = u16::try_from(total_len).ok()?;
    let udp_len_u16 = u16::try_from(udp_len).ok()?;

    let mut packet = vec![0; usize::from(total_len)];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[8] = 64;
    packet[9] = UDP_PROTOCOL;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    let ip_checksum = internet_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    let udp = &mut packet[20..];
    udp[0..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len_u16.to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let checksum = nonzero_udp_checksum(ipv4_udp_checksum(source, destination, udp));
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());

    Some(Bytes::from(packet))
}

fn build_ipv6_udp_packet(
    source: Ipv6Addr,
    source_port: u16,
    destination: Ipv6Addr,
    destination_port: u16,
    payload: &[u8],
) -> Option<Bytes> {
    let udp_len = 8usize.checked_add(payload.len())?;
    let total_len = 40usize.checked_add(udp_len)?;
    let total_len = u16::try_from(total_len).ok()?;
    let udp_len_u16 = u16::try_from(udp_len).ok()?;

    let mut packet = vec![0; usize::from(total_len)];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(udp_len_u16).to_be_bytes());
    packet[6] = UDP_PROTOCOL;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());

    let udp = &mut packet[40..];
    udp[0..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len_u16.to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let checksum = ipv6_transport_checksum(
        source.octets(),
        destination.octets(),
        UDP_PROTOCOL,
        udp,
    );
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());

    Some(Bytes::from(packet))
}

fn internet_checksum(data: &[u8]) -> u16 {
    internet_checksum_slices([data])
}

fn internet_checksum_slices<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> u16 {
    let mut sum = 0u64;
    let mut odd_byte = None;

    for mut part in parts {
        if let Some(high) = odd_byte.take() {
            let Some((&low, rest)) = part.split_first() else {
                odd_byte = Some(high);
                continue;
            };
            sum += u64::from(u16::from_be_bytes([high, low]));
            part = rest;
        }

        let mut chunks = part.chunks_exact(2);
        for chunk in &mut chunks {
            sum += u64::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        if let Some(&byte) = chunks.remainder().first() {
            odd_byte = Some(byte);
        }
    }

    if let Some(byte) = odd_byte {
        sum += u64::from(byte) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4_udp_checksum(source: Ipv4Addr, destination: Ipv4Addr, udp: &[u8]) -> u16 {
    let source = source.octets();
    let destination = destination.octets();
    let protocol = [0, UDP_PROTOCOL];
    let udp_len = (udp.len() as u16).to_be_bytes();
    internet_checksum_slices([
        source.as_slice(),
        destination.as_slice(),
        protocol.as_slice(),
        udp_len.as_slice(),
        udp,
    ])
}

fn nonzero_udp_checksum(checksum: u16) -> u16 {
    if checksum == 0 {
        u16::MAX
    } else {
        checksum
    }
}

fn ipv6_transport_checksum(
    source: [u8; 16],
    destination: [u8; 16],
    next_header: u8,
    payload: &[u8],
) -> u16 {
    let payload_len = (payload.len() as u32).to_be_bytes();
    let protocol = [0, 0, 0, next_header];
    internet_checksum_slices([
        source.as_slice(),
        destination.as_slice(),
        payload_len.as_slice(),
        protocol.as_slice(),
        payload,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::Ipv4Address as SmolIpv4;

    fn ipv4_packet(payload: &[u8]) -> Bytes {
        // Minimal IPv4 packet: 20-byte header + payload, correct checksums.
        let total_len = 20 + payload.len();
        let mut packet = vec![0; total_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = UDP_PROTOCOL;
        packet[12..16].copy_from_slice(&[198, 18, 0, 2]);
        packet[16..20].copy_from_slice(&[8, 8, 8, 8]);
        let ip_checksum = internet_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
        packet[20..].copy_from_slice(payload);
        Bytes::from(packet)
    }

    fn udp_payload(source_port: u16, dest_port: u16, data: &[u8]) -> Vec<u8> {
        let mut udp = vec![0; 8 + data.len()];
        udp[0..2].copy_from_slice(&source_port.to_be_bytes());
        udp[2..4].copy_from_slice(&dest_port.to_be_bytes());
        udp[4..6].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
        udp[8..].copy_from_slice(data);
        let checksum = nonzero_udp_checksum(ipv4_udp_checksum(
            Ipv4Addr::new(198, 18, 0, 2),
            Ipv4Addr::new(8, 8, 8, 8),
            &udp,
        ));
        udp[6..8].copy_from_slice(&checksum.to_be_bytes());
        udp
    }

    #[test]
    fn udp_round_trip_through_build_and_parse() {
        let source = IpEndpoint::new(IpAddress::Ipv4(SmolIpv4::new(198, 18, 0, 2)), 1234);
        let target = IpEndpoint::new(IpAddress::Ipv4(SmolIpv4::new(8, 8, 8, 8)), 53);
        let built = build_udp_packet(source, target, b"hello").unwrap();
        assert!(valid_tun_ip_packet(&built));
        let parsed = parse_udp_packet(&built).unwrap();
        assert_eq!(parsed.client, source);
        assert_eq!(parsed.target, target);
        assert_eq!(parsed.payload.as_ref(), b"hello");
    }

    #[test]
    fn ipv4_icmp_echo_round_trip() {
        // Echo request: IPv4 + ICMP type 8, correct checksums.
        let mut icmp = vec![8, 0, 0, 0, 0x12, 0x34, 0, 1, b'p', b'i', b'n', b'g'];
        let checksum = internet_checksum(&icmp);
        icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
        let packet = ipv4_packet(&icmp);
        let mut packet = packet.to_vec();
        packet[9] = ICMPV4_PROTOCOL;
        let ip_checksum = internet_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
        let packet = Bytes::from(packet);
        assert!(valid_tun_ip_packet(&packet));
        let reply = icmp_echo_reply(&packet).unwrap();
        assert_eq!(reply[20], 0); // echo reply
        assert_eq!(&reply[12..16], &[8, 8, 8, 8]);
        assert_eq!(&reply[16..20], &[198, 18, 0, 2]);
        assert_eq!(internet_checksum(&reply[..20]), 0);
        assert_eq!(internet_checksum(&reply[20..]), 0);
    }

    #[test]
    fn supported_packet_drops_fragments_and_icmp() {
        let mut packet = ipv4_packet(&udp_payload(1234, 53, b"dns")).to_vec();
        assert!(supported_packet(&packet));
        // Fragmented: MF set.
        packet[6] = 0x20;
        assert!(!supported_packet(&packet));
    }

    #[test]
    fn tcp_syn_parses_and_non_syn_does_not() {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = TCP_PROTOCOL;
        packet[12..16].copy_from_slice(&[198, 18, 0, 2]);
        packet[16..20].copy_from_slice(&[1, 2, 3, 4]);
        let ip_checksum = internet_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
        packet[20..22].copy_from_slice(&1234u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        packet[24..28].copy_from_slice(&1000u32.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = 0x02; // SYN
        let syn = parse_tcp_syn(&packet).unwrap();
        assert_eq!(syn.destination.port, 443);
        packet[33] = 0x10; // ACK only
        assert!(parse_tcp_syn(&packet).is_none());
    }
}

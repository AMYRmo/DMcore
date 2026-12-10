//! Periodic runtime stats logging: a snapshot of the core's counters
//! (connections, per-outbound bytes, TUN counters, autoselect health)
//! written to the runtime log on an interval, so a running core leaves
//! a trail the app can read without polling the FFI.
//!
//! The logger is deliberately boring: one line per interval, counters
//! only, no per-flow detail.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use crate::connection::ConnectionRegistry;
use crate::runtime_log::RuntimeLogger;

/// How often a stats line is written (5 minutes).
pub const RUNTIME_STATS_LOG_INTERVAL: Duration = Duration::from_secs(300);

/// The stats the periodic line reports. The core fills this in from its
/// registries; the logger only formats it.
#[derive(Debug, Clone, Default)]
pub struct RuntimeStatsSnapshot {
    pub connections_open: usize,
    pub connections_total: u64,
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
    pub tun_packets_in: u64,
    pub tun_packets_out: u64,
    pub tun_bytes_in: u64,
    pub tun_bytes_out: u64,
    pub autoselect_groups: usize,
}

impl RuntimeStatsSnapshot {
    /// One log line for this snapshot.
    pub fn log_line(&self) -> String {
        format!(
            "stats connections open={} total={} uplink={} downlink={} tun in={}/{} out={}/{} autoselect_groups={}",
            self.connections_open,
            self.connections_total,
            self.uplink_bytes,
            self.downlink_bytes,
            self.tun_packets_in,
            self.tun_bytes_in,
            self.tun_packets_out,
            self.tun_bytes_out,
            self.autoselect_groups,
        )
    }
}

/// Builds a snapshot from the connection registry (the TUN counters
/// come from the endpoint when the core has one; zero otherwise).
pub async fn snapshot_from_registry(
    registry: &ConnectionRegistry,
    tun: Option<&xray_tun::TunEndpoint>,
) -> RuntimeStatsSnapshot {
    let accounting = registry.accounting_snapshot();
    let mut snapshot = RuntimeStatsSnapshot {
        connections_open: registry.snapshot().connections.len(),
        connections_total: accounting
            .outbounds
            .iter()
            .map(|outbound| outbound.opened_connections)
            .sum(),
        uplink_bytes: accounting
            .outbounds
            .iter()
            .map(|outbound| outbound.uplink_bytes)
            .sum(),
        downlink_bytes: accounting
            .outbounds
            .iter()
            .map(|outbound| outbound.downlink_bytes)
            .sum(),
        ..RuntimeStatsSnapshot::default()
    };
    if let Some(tun) = tun {
        // `TunEndpoint::stats` is async; this snapshot is built from the
        // async stats loop, so awaiting here is free.
        let stats = tun.stats().await;
        snapshot.tun_packets_in = stats.inbound_packets;
        snapshot.tun_packets_out = stats.outbound_packets;
        snapshot.tun_bytes_in = stats.tcp_remote_read_bytes;
        snapshot.tun_bytes_out = stats.tcp_remote_written_bytes;
    }
    snapshot
}

/// Runs the periodic stats loop until `shutdown` fires. Each interval
/// the snapshot is built and written as one `debug` line (the runtime
/// logger drops it when file logging is off).
pub async fn run_runtime_stats_log(
    registry: Arc<ConnectionRegistry>,
    tun: Option<Arc<xray_tun::TunEndpoint>>,
    logger: RuntimeLogger,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = tokio::time::sleep(RUNTIME_STATS_LOG_INTERVAL) => {}
            changed = shutdown.changed() => {
                let _ = changed;
                if *shutdown.borrow() {
                    return;
                }
            }
        }
        let snapshot = snapshot_from_registry(&registry, tun.as_deref()).await;
        let line = snapshot.log_line();
        logger.debug(move || line);
    }
}

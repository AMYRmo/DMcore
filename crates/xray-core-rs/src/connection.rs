//! Live-connection registry and per-outbound accounting.
//!
//! DMcore 0.11.0 clean-room rewrite. Every flow the core relays (SOCKS,
//! HTTP, TUN, TPROXY) registers here when it opens and finishes here when
//! it ends, so snapshots, `close_connection` and the traffic counters all
//! read one source of truth.
//!
//! Byte counters count relayed application payload only: uplink flows from
//! the inbound client toward the target, downlink flows back. Transport
//! framing, encryption and handshake overhead are not included.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;
use tokio::sync::watch;
use xray_routing::{Network, Target};

/// A live connection's id. Zero is never a valid id (the FFI layer uses 0
/// as "no connection").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionId(u64);

impl ConnectionId {
    pub const fn from_raw(value: u64) -> Option<Self> {
        if value == 0 {
            None
        } else {
            Some(Self(value))
        }
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Opening,
    Active,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionInfo {
    pub id: ConnectionId,
    pub state: ConnectionState,
    pub inbound_tag: Option<String>,
    pub outbound_tag: Option<String>,
    pub network: Network,
    pub target: Target,
    pub started_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionSnapshot {
    pub revision: u64,
    pub connections: Vec<ConnectionInfo>,
}

/// Per-outbound connection and payload byte accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundAccounting {
    pub outbound_tag: Option<String>,
    pub opened_connections: u64,
    pub completed_connections: u64,
    pub host_closed_connections: u64,
    /// Payload bytes of completed connections only. A connection adds its
    /// bytes here once, when it leaves the active inventory.
    pub uplink_bytes: u64,
    /// Downlink counterpart of `uplink_bytes`.
    pub downlink_bytes: u64,
    /// Payload bytes relayed so far by connections that are still opening
    /// or active, read when the snapshot is taken. When such a connection
    /// completes, its bytes move from here to `uplink_bytes`, so
    /// `uplink_bytes + active_uplink_bytes` never decreases between snapshots.
    pub active_uplink_bytes: u64,
    /// Downlink counterpart of `active_uplink_bytes`.
    pub active_downlink_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundAccountingSnapshot {
    /// The registry revision shared with [`ConnectionSnapshot`]. It advances
    /// when a connection opens, becomes active, is asked to close, or
    /// completes; relayed bytes alone do not advance it, so active byte
    /// counters can differ between snapshots with the same revision.
    pub revision: u64,
    pub outbounds: Vec<OutboundAccounting>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConnectionCloseError {
    #[error("connection {0} was not found")]
    NotFound(u64),
}

/// Per-connection live byte counters, shared with the relay tasks so a
/// snapshot can read them without stopping the flow.
#[derive(Debug, Default)]
pub struct ConnectionTraffic {
    pub uplink_bytes: AtomicU64,
    pub downlink_bytes: AtomicU64,
}

impl ConnectionTraffic {
    pub fn record_uplink(&self, bytes: u64) {
        self.uplink_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_downlink(&self, bytes: u64) {
        self.downlink_bytes.fetch_add(bytes, Ordering::Relaxed);
    }
}

#[derive(Debug)]
struct ConnectionEntry {
    info: ConnectionInfo,
    close: watch::Sender<bool>,
    host_close_requested: bool,
    traffic: Arc<ConnectionTraffic>,
}

#[derive(Debug, Default)]
struct ConnectionRegistryState {
    revision: u64,
    active: BTreeMap<ConnectionId, ConnectionEntry>,
    accounting: BTreeMap<Option<String>, OutboundAccounting>,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The live-connection registry. One instance per [`crate::Core`], shared
/// by every inbound and by the outbound relay.
#[derive(Debug, Default)]
pub struct ConnectionRegistry {
    next_id: AtomicU64,
    state: Mutex<ConnectionRegistryState>,
}

impl ConnectionRegistry {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            state: Mutex::new(ConnectionRegistryState::default()),
        }
    }

    /// Registers a connection that is opening. Returns its id and the
    /// traffic counters the relay must record into.
    pub fn register(
        &self,
        inbound_tag: Option<String>,
        outbound_tag: Option<String>,
        network: Network,
        target: Target,
    ) -> (ConnectionId, Arc<ConnectionTraffic>) {
        let id = ConnectionId(self.next_id.fetch_add(1, Ordering::Relaxed));
        let traffic = Arc::new(ConnectionTraffic::default());
        let (close, _) = watch::channel(false);
        let mut state = self.lock();
        state
            .accounting
            .entry(outbound_tag.clone())
            .or_insert_with(|| OutboundAccounting {
                outbound_tag: outbound_tag.clone(),
                opened_connections: 0,
                completed_connections: 0,
                host_closed_connections: 0,
                uplink_bytes: 0,
                downlink_bytes: 0,
                active_uplink_bytes: 0,
                active_downlink_bytes: 0,
            })
            .opened_connections = state
            .accounting
            .get(&outbound_tag)
            .map(|a| a.opened_connections)
            .unwrap_or(0)
            .saturating_add(1);
        state.active.insert(
            id,
            ConnectionEntry {
                info: ConnectionInfo {
                    id,
                    state: ConnectionState::Opening,
                    inbound_tag,
                    outbound_tag,
                    network,
                    target,
                    started_unix_ms: now_unix_ms(),
                },
                close,
                host_close_requested: false,
                traffic: Arc::clone(&traffic),
            },
        );
        state.revision = state.revision.saturating_add(1);
        (id, traffic)
    }

    /// Marks a connection active (its outbound stream is open and relaying).
    /// Returns a receiver that fires when the host asks for this connection
    /// to close.
    pub fn mark_active(&self, id: ConnectionId) -> Option<watch::Receiver<bool>> {
        let mut state = self.lock();
        // Subscribe first, in its own scope: the entry borrow must end
        // before `state.revision` is touched (E0499/E0502).
        let close = {
            let entry = state.active.get_mut(&id)?;
            entry.info.state = ConnectionState::Active;
            entry.close.subscribe()
        };
        state.revision = state.revision.saturating_add(1);
        Some(close)
    }

    /// Removes a connection from the active inventory, folding its bytes
    /// into the completed totals exactly once.
    pub fn finish(&self, id: ConnectionId) {
        let mut state = self.lock();
        let Some(entry) = state.active.remove(&id) else {
            return;
        };
        let uplink = entry.traffic.uplink_bytes.load(Ordering::Acquire);
        let downlink = entry.traffic.downlink_bytes.load(Ordering::Acquire);
        if let Some(accounting) = state.accounting.get_mut(&entry.info.outbound_tag) {
            accounting.completed_connections = accounting.completed_connections.saturating_add(1);
            if entry.host_close_requested {
                accounting.host_closed_connections =
                    accounting.host_closed_connections.saturating_add(1);
            }
            accounting.uplink_bytes = accounting.uplink_bytes.saturating_add(uplink);
            accounting.downlink_bytes = accounting.downlink_bytes.saturating_add(downlink);
        }
        state.revision = state.revision.saturating_add(1);
    }

    /// Asks a connection to close. The relay watches the returned channel;
    /// the revision returned is the snapshot revision the close landed in.
    pub fn close(&self, id: ConnectionId) -> Result<u64, ConnectionCloseError> {
        let (close, revision) = {
            let mut state = self.lock();
            let Some(entry) = state.active.get_mut(&id) else {
                return Err(ConnectionCloseError::NotFound(id.get()));
            };
            entry.host_close_requested = true;
            let close = entry.close.clone();
            state.revision = state.revision.saturating_add(1);
            (close, state.revision)
        };
        let _ = close.send(true);
        Ok(revision)
    }

    pub fn snapshot(&self) -> ConnectionSnapshot {
        let state = self.lock();
        ConnectionSnapshot {
            revision: state.revision,
            connections: state.active.values().map(|e| e.info.clone()).collect(),
        }
    }

    pub fn accounting_snapshot(&self) -> OutboundAccountingSnapshot {
        let state = self.lock();
        // Completed totals and live counters are read under the same lock
        // that `finish` holds while it moves a connection's bytes into the
        // totals, so a snapshot counts every byte exactly once.
        let mut outbounds: Vec<OutboundAccounting> =
            state.accounting.values().cloned().collect();
        for entry in state.active.values() {
            let tag = entry.info.outbound_tag.as_deref();
            let Ok(index) = outbounds
                .binary_search_by(|a| a.outbound_tag.as_deref().cmp(&tag))
            else {
                continue;
            };
            let accounting = &mut outbounds[index];
            accounting.active_uplink_bytes = accounting
                .active_uplink_bytes
                .saturating_add(entry.traffic.uplink_bytes.load(Ordering::Acquire));
            accounting.active_downlink_bytes = accounting
                .active_downlink_bytes
                .saturating_add(entry.traffic.downlink_bytes.load(Ordering::Acquire));
        }
        OutboundAccountingSnapshot {
            revision: state.revision,
            outbounds,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ConnectionRegistryState> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xray_routing::TargetAddr;

    fn target() -> Target {
        Target::new(TargetAddr::Domain("example.com".to_owned()), 443, Network::Tcp)
    }

    #[test]
    fn register_finish_moves_bytes_once() {
        let registry = ConnectionRegistry::new();
        let (id, traffic) = registry.register(
            Some("socks".to_owned()),
            Some("proxy".to_owned()),
            Network::Tcp,
            target(),
        );
        traffic.record_uplink(100);
        traffic.record_downlink(250);
        assert_eq!(registry.snapshot().connections.len(), 1);
        let snap = registry.accounting_snapshot();
        assert_eq!(snap.outbounds.len(), 1);
        assert_eq!(snap.outbounds[0].active_uplink_bytes, 100);
        assert_eq!(snap.outbounds[0].active_downlink_bytes, 250);
        assert_eq!(snap.outbounds[0].uplink_bytes, 0);
        registry.finish(id);
        let snap = registry.accounting_snapshot();
        assert_eq!(snap.outbounds[0].uplink_bytes, 100);
        assert_eq!(snap.outbounds[0].downlink_bytes, 250);
        assert_eq!(snap.outbounds[0].active_uplink_bytes, 0);
        assert_eq!(snap.outbounds[0].completed_connections, 1);
        // Finishing twice must not double-count.
        registry.finish(id);
        assert_eq!(registry.accounting_snapshot().outbounds[0].uplink_bytes, 100);
    }

    #[test]
    fn close_unknown_connection_is_not_found() {
        let registry = ConnectionRegistry::new();
        assert_eq!(
            registry.close(ConnectionId::from_raw(42).unwrap()),
            Err(ConnectionCloseError::NotFound(42))
        );
    }
}

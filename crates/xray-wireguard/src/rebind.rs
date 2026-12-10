//! WireGuard rebind support (FFI `xray_core_rebind_wireguard`, ABI 1.6).
//!
//! On a network change the core asks every live WireGuard client for
//! fresh protected carrier sockets while retaining sessions, pending
//! packets, the inner stack and its flows. A bind/protection failure
//! closes that client; no old socket is reused.
//!
//! The core runtime owns this registry: it registers each client it
//! starts and calls [`WireguardRebindRegistry::rebind_all`] from the
//! FFI rebind path. The returned count is accepted coalesced requests
//! (one per live client that took the request), not successful binds,
//! path validation or surviving connections — exactly the FFI
//! contract. Closed clients are pruned on the next call.

use std::sync::{Arc, Mutex};

use crate::Client;

/// Registry of live WireGuard clients, for network-change rebind.
#[derive(Default)]
pub struct WireguardRebindRegistry {
    clients: Mutex<Vec<Arc<Client>>>,
}

impl WireguardRebindRegistry {
    pub fn new() -> Self {
        Self {
            clients: Mutex::new(Vec::new()),
        }
    }

    /// Register a client started by the core. Registration is cheap;
    /// the registry holds the client alive until it is pruned (closed)
    /// or the registry itself is dropped at core shutdown.
    pub fn register(&self, client: Arc<Client>) {
        self.clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(client);
    }

    /// Queue a rebind for every live client. Returns the number of
    /// clients that accepted the request. Closed clients are pruned.
    pub fn rebind_all(&self) -> u64 {
        let mut guard = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        let mut accepted: u64 = 0;
        guard.retain(|client| {
            if !client.is_live() {
                return false;
            }
            if client.rebind() {
                accepted += 1;
            }
            true
        });
        accepted
    }

    /// How many clients are currently registered (live or not).
    pub fn len(&self) -> usize {
        self.clients.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Whether any client is registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Queue a rebind for one live client: fresh protected carrier sockets,
/// sessions retained. Returns whether the live client accepted the
/// coalesced request. This is the entry point the core-runtime wave
/// calls for a single outbound; [`WireguardRebindRegistry::rebind_all`]
/// is the entry point for the FFI path over all outbounds.
pub fn rebind_wireguard(client: &Client) -> bool {
    client.rebind()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_registry_accepts_nothing() {
        let registry = WireguardRebindRegistry::new();
        assert_eq!(registry.rebind_all(), 0);
        assert!(registry.is_empty());
    }
}

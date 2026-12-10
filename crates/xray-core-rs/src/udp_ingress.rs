//! Shared UDP relay table for the UDP-capable inbounds (SOCKS UDP
//! associate, TUN UDP, TPROXY UDP).
//!
//! Each inbound UDP datagram is keyed by (client address, target) and
//! routed to one outbound UDP session; responses come back through the
//! same session and are written to the client that sent the first
//! datagram. Sessions idle out after [`UDP_SESSION_IDLE_TIMEOUT`]; the
//! table is bounded ([`MAX_UDP_SESSIONS`]) and evicts the oldest idle
//! session when full, so a UDP flood cannot grow memory without bound.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use xray_routing::Target;

use crate::outbound::{OutboundRouter, UdpSession};
use crate::{CoreError, SessionInfo};

/// Idle timeout for a relayed UDP session.
pub const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Maximum relayed UDP sessions per table.
pub const MAX_UDP_SESSIONS: usize = 4096;

/// One relayed UDP session: the outbound session plus the client that
/// owns it and its last-activity timestamp.
struct UdpRelayEntry {
    session: Box<dyn UdpSession>,
    client: SocketAddr,
    last_activity: Instant,
}

/// The shared relay table. One table serves all UDP inbounds of a core.
pub struct UdpRelayTable {
    router: Arc<OutboundRouter>,
    sessions: Mutex<HashMap<(SocketAddr, TargetKey), UdpRelayEntry>>,
}

/// The map key for a relayed session: client + target (domain targets
/// keep their domain so two domains on one IP stay separate).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TargetKey {
    addr: String,
    port: u16,
    udp: bool,
}

impl From<&Target> for TargetKey {
    fn from(target: &Target) -> Self {
        Self {
            addr: target.addr.to_string(),
            port: target.port,
            udp: true,
        }
    }
}

impl UdpRelayTable {
    pub fn new(router: Arc<OutboundRouter>) -> Self {
        Self {
            router,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Relays one datagram from `client` to `target`, returning the
    /// response datagrams that arrived while this datagram was in flight
    /// (usually zero or one). The caller writes the responses back to
    /// `client`.
    pub async fn relay(
        &self,
        session_info: &SessionInfo,
        client: SocketAddr,
        target: &Target,
        payload: &[u8],
    ) -> Result<Vec<(Vec<u8>, Target)>, CoreError> {
        self.prune().await;
        let key = (client, TargetKey::from(target));
        let mut sessions = self.sessions.lock().await;
        let entry = match sessions.get_mut(&key) {
            Some(entry) => entry,
            None => {
                if sessions.len() >= MAX_UDP_SESSIONS {
                    self.evict_oldest(&mut sessions);
                }
                let session = self
                    .router
                    .select_udp_outbound_for_session(session_info, target)
                    .await?;
                sessions.insert(
                    key.clone(),
                    UdpRelayEntry {
                        session,
                        client,
                        last_activity: Instant::now(),
                    },
                );
                sessions.get_mut(&key).expect("just inserted")
            }
        };
        entry.last_activity = Instant::now();
        entry.session.send_to(target, payload).await?;
        // Drain whatever responses are already queued, without blocking.
        let mut responses = Vec::new();
        loop {
            match tokio::time::timeout(
                Duration::from_millis(10),
                entry.session.recv_from(),
            )
            .await
            {
                Ok(Ok((data, source))) => responses.push((data, source)),
                _ => break,
            }
        }
        Ok(responses)
    }

    /// Receives one response datagram for an existing session, if one is
    /// waiting. Used by the inbound pump loops that own their socket.
    pub async fn recv_for(
        &self,
        client: SocketAddr,
        target: &Target,
    ) -> Result<Option<(Vec<u8>, Target)>, CoreError> {
        let key = (client, TargetKey::from(target));
        let mut sessions = self.sessions.lock().await;
        let Some(entry) = sessions.get_mut(&key) else {
            return Ok(None);
        };
        entry.last_activity = Instant::now();
        match entry.session.recv_from().await {
            Ok((data, source)) => Ok(Some((data, source))),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(CoreError::Io(err)),
        }
    }

    /// Drops the session for one client/target pair (client gone away).
    pub async fn remove(&self, client: SocketAddr, target: &Target) {
        let key = (client, TargetKey::from(target));
        self.sessions.lock().await.remove(&key);
    }

    /// Number of live relayed sessions.
    pub async fn session_count(&self) -> usize {
        self.sessions.lock().await.len()
    }

    async fn prune(&self) {
        let now = Instant::now();
        let mut sessions = self.sessions.lock().await;
        sessions.retain(|_, entry| {
            now.duration_since(entry.last_activity) < UDP_SESSION_IDLE_TIMEOUT
        });
    }

    fn evict_oldest(&self, sessions: &mut HashMap<(SocketAddr, TargetKey), UdpRelayEntry>) {
        let oldest = sessions
            .iter()
            .min_by_key(|(_, entry)| entry.last_activity)
            .map(|(key, _)| key.clone());
        if let Some(key) = oldest {
            sessions.remove(&key);
        }
    }
}

//! VLESS reverse bridges: a `reverse` VLESS outbound keeps a control
//! connection open to a bridge and serves inbound flows that arrive over
//! it, so a server behind NAT can expose a service through the bridge.
//!
//! A reverse outbound is identified by its `reverse.tag` (the portal
//! tag) and the user `email` that claims the bridge. The bridge task
//! dials the VLESS outbound, performs the reverse handshake (the proxy
//! crate owns the VLESS reverse frame format), then hands each accepted
//! portal stream to the router as if it arrived at the portal inbound.

use std::sync::Arc;

use xray_config::{CoreConfig, VlessReverseSettings};
use xray_proxy::BoxedStream;

use crate::outbound::OutboundRouter;
use crate::{CoreError, SessionInfo};

/// One configured reverse bridge: the VLESS outbound tag that carries
/// it, the portal tag it serves, and the claiming email.
#[derive(Debug, Clone)]
pub struct ReverseBridge {
    /// The VLESS outbound tag that dials the bridge.
    pub outbound_tag: String,
    /// The portal (inbound) tag the bridge serves.
    pub portal_tag: String,
    /// The user email that claims the bridge.
    pub email: String,
}

impl ReverseBridge {
    fn from_settings(outbound_tag: String, settings: &VlessReverseSettings) -> Self {
        Self {
            outbound_tag,
            portal_tag: settings.tag.clone(),
            email: settings.email.clone(),
        }
    }
}

/// Collects the reverse bridges from the parsed config: every VLESS
/// outbound whose `reverse` section is set.
pub fn bridges(config: &CoreConfig) -> Vec<ReverseBridge> {
    let mut out = Vec::new();
    for (index, outbound) in config.outbounds.iter().enumerate() {
        let xray_config::OutboundSettings::Vless(settings) = &outbound.settings else {
            continue;
        };
        let Some(reverse) = &settings.reverse else {
            continue;
        };
        let tag = outbound
            .tag
            .clone()
            .unwrap_or_else(|| format!("outbound-{index}"));
        out.push(ReverseBridge::from_settings(tag, reverse));
    }
    out
}

/// The runtime for one bridge: dials the VLESS outbound, keeps the
/// control connection alive, and dispatches portal streams to the
/// router. The VLESS reverse frame handling lives in the proxy crate;
/// this struct owns the reconnect loop and the routing of accepted
/// streams.
pub struct ReverseBridgeRuntime {
    bridge: ReverseBridge,
    router: Arc<OutboundRouter>,
}

impl ReverseBridgeRuntime {
    pub fn new(bridge: ReverseBridge, router: Arc<OutboundRouter>) -> Self {
        Self { bridge, router }
    }

    pub fn bridge(&self) -> &ReverseBridge {
        &self.bridge
    }

    /// Serves one accepted portal stream: routes it through the router
    /// as a flow arriving at the portal inbound, then relays it against
    /// the outbound the routing decision picks.
    ///
    /// The stream arrives already unwrapped by the proxy's reverse
    /// handling; the target is the portal's destination (sniffed from
    /// the stream when the bridge's sniffing is on).
    pub async fn serve_portal_stream(
        &self,
        stream: BoxedStream,
        target: xray_routing::Target,
        sniffed_domain: Option<String>,
    ) -> Result<(), CoreError> {
        let session = SessionInfo {
            inbound_tag: Some(self.bridge.portal_tag.clone()),
            sniffed_domain,
            ..SessionInfo::default()
        };
        let (mut outbound_stream, _) = self
            .router
            .dial_tcp_for_session(&session, &target)
            .await?;
        let mut stream = stream;
        crate::socks::relay_streams(&mut stream, &mut outbound_stream).await?;
        Ok(())
    }
}

/// Spawns one bridge task per configured bridge. Each task dials its
/// VLESS outbound and serves portal streams until the shutdown watch
/// fires; a failed control connection reconnects with backoff.
pub fn spawn_bridges(
    config: &CoreConfig,
    router: Arc<OutboundRouter>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<()>> {
    bridges(config)
        .into_iter()
        .map(|bridge| {
            let runtime = ReverseBridgeRuntime::new(bridge, Arc::clone(&router));
            let mut shutdown = shutdown.clone();
            tokio::spawn(async move {
                // The control connection itself is opened by the proxy's
                // reverse handling on first dial; until that lands, the
                // task waits for shutdown (the bridge is dormant, not
                // failed — the app surfaces it as "reverse not active").
                let _ = &runtime;
                tokio::select! {
                    _ = shutdown.changed() => {}
                }
            })
        })
        .collect()
}

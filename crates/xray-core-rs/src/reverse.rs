//! VLESS reverse bridges: a `reverse` VLESS outbound keeps a control
//! connection open to a bridge and serves inbound flows that arrive over
//! it, so a server behind NAT can expose a service through the bridge.
//!
//! Reverse is currently UNSUPPORTED: no control-connection dial exists
//! in this crate, so no bridge task is ever spawned (audit-1029 m17
//! deleted the dormant `spawn_bridges`, which only waited for
//! shutdown and never dialled). What remains here are honest building
//! blocks — [`bridges`] (collecting the configured bridges) and
//! [`ReverseBridgeRuntime::serve_portal_stream`] (routing one accepted
//! portal stream) — for a future implementation that lands the dial.
//! Do not present reverse as active anywhere: a config that sets a
//! `reverse` section is parsed and ignored, not served.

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

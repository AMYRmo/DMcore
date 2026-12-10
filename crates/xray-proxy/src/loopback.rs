//! Xray `loopback` outbound: the handler never dials — it routes the
//! connection again, as if it came from an inbound tagged `inbound_tag`.
//!
//! Routing again keeps the session's source address, local address and user,
//! but not its protocol or routing attributes; a loopback whose sniffing is
//! enabled is refused by the config layer. The chain is capped at
//! [`MAX_LOOPBACK_CHAIN`] hops: the 9th nested loopback is refused, so a
//! misconfigured rule cannot loop forever.
//!
//! [`LoopbackOutbound::wrap`] always fails: the core must special-case
//! loopback before dialing and re-route the session itself, passing the
//! incremented depth through [`check_loopback_depth`].

use std::{io, pin::Pin};

use xray_routing::Target;

use crate::{BoxedStream, Outbound, OutboundError};
use std::future::Future;

/// The maximum number of nested loopback hops in one session.
pub const MAX_LOOPBACK_CHAIN: usize = 8;

/// Refuses the next loopback hop when `depth` loopback hops have already
/// been taken in this session. `depth` counts hops already taken, so the
/// 8th hop is allowed and the 9th is refused.
pub fn check_loopback_depth(depth: usize) -> Result<(), OutboundError> {
    if depth >= MAX_LOOPBACK_CHAIN {
        return Err(OutboundError::Unsupported {
            protocol: "loopback",
            what: "a loopback chain longer than 8 hops",
        });
    }
    Ok(())
}

/// A configured loopback outbound: re-routes the session as if it came from
/// the named inbound. Never dials.
#[derive(Debug, Clone)]
pub struct LoopbackOutbound {
    tag: String,
    inbound_tag: String,
}

impl LoopbackOutbound {
    pub fn new(tag: impl Into<String>, inbound_tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            inbound_tag: inbound_tag.into(),
        }
    }

    /// The inbound tag the session is re-routed as.
    pub fn inbound_tag(&self) -> &str {
        &self.inbound_tag
    }
}

impl Outbound for LoopbackOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &'static str {
        "loopback"
    }

    fn supports_mux(&self) -> bool {
        false
    }

    fn supports_udp(&self) -> bool {
        false
    }

    fn wrap<'a>(
        &'a self,
        _carrier: BoxedStream,
        _target: &'a Target,
    ) -> Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send + 'a>> {
        // There is no carrier: the core re-routes the session as if it came
        // from `inbound_tag`, with the depth checked by
        // `check_loopback_depth`.
        Box::pin(async move {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "loopback outbound never dials; the core re-routes the session",
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_cap_allows_eight_and_refuses_the_ninth() {
        assert!(check_loopback_depth(0).is_ok());
        assert!(check_loopback_depth(7).is_ok());
        assert!(check_loopback_depth(8).is_err());
        assert!(check_loopback_depth(100).is_err());
    }
}

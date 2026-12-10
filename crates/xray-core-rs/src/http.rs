//! HTTP inbound: `CONNECT` tunnelling and absolute-form proxying.
//!
//! A `CONNECT host:port` request is: parse -> auth (when accounts are
//! configured) -> route -> dial -> `200 Connection Established` ->
//! relay. Any other method with an absolute-form URI is handled by the
//! forward proxy ([`http_forward`]): the request is sent to the
//! origin through the routed outbound, and the response is relayed back
//! verbatim.

use std::sync::Arc;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use xray_config::HttpInboundSettings;
use xray_proxy::inbound::{parse_http_connect_request, HttpParseError};
use xray_routing::Target;

use crate::connection::ConnectionRegistry;
use crate::outbound::OutboundRouter;
use crate::policy::PolicyStore;
use crate::{CoreError, SessionInfo};

/// Serves one accepted HTTP inbound connection.
pub async fn serve_http_connection(
    mut stream: TcpStream,
    settings: HttpInboundSettings,
    inbound_tag: String,
    router: Arc<OutboundRouter>,
    registry: Arc<ConnectionRegistry>,
    policy: Arc<PolicyStore>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), CoreError> {
    let request = parse_http_connect_request(&mut stream)
        .await
        .map_err(CoreError::Http)?;
    // Authentication, when accounts are configured.
    if !settings.accounts.is_empty() {
        let authorized = settings
            .accounts
            .basic_user(
                request
                    .proxy_authorization
                    .as_deref()
                    .map(|value| value.as_slice()),
            )
            .flatten()
            .is_some();
        if !authorized {
            stream
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"DMcore\"\r\nContent-Length: 0\r\n\r\n")
                .await
                .map_err(CoreError::Io)?;
            return Ok(());
        }
    }
    let _ = policy.effective(0);
    let Some(target) = request.target else {
        // Not a CONNECT: absolute-form forward proxying.
        return crate::http_forward::serve_http_forward(
            stream,
            inbound_tag,
            router,
            registry,
            shutdown,
        )
        .await;
    };
    serve_http_connect(stream, target, inbound_tag, router, registry, shutdown).await
}

async fn serve_http_connect(
    mut stream: TcpStream,
    target: Target,
    inbound_tag: String,
    router: Arc<OutboundRouter>,
    registry: Arc<ConnectionRegistry>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), CoreError> {
    let peer = stream.peer_addr().ok();
    let local = stream.local_addr().ok();
    let session = SessionInfo {
        inbound_tag: Some(inbound_tag.clone()),
        source: peer,
        local,
        ..SessionInfo::default()
    };
    let tcp = router.select_tcp_outbound_for_session(&session, &target)?;
    if tcp.protocol_name() == "blackhole" {
        let response = router.blackhole_response(tcp.tag());
        if response.is_empty() {
            stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await
                .map_err(CoreError::Io)?;
        } else {
            stream
                .write_all(&response)
                .await
                .map_err(CoreError::Io)?;
        }
        return Ok(());
    }
    let (mut outbound, tag) = tokio::select! {
        result = router.dial_tcp_for_session(&session, &target) => result?,
        _ = shutdown.changed() => return Err(CoreError::AlreadyStopped),
    };
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(CoreError::Io)?;
    let (connection_id, _traffic) = registry.register(
        Some(inbound_tag),
        Some(tag),
        xray_routing::Network::Tcp,
        target,
    );
    registry.mark_active(connection_id);
    let result = crate::socks::relay_streams(&mut stream, &mut outbound).await;
    registry.finish(connection_id);
    result.map_err(CoreError::Io)?;
    Ok(())
}

/// Serves an HTTP listener until shutdown: accepts, spawns one task per
/// connection.
pub async fn serve_http_listener(
    listener: TcpListener,
    settings: HttpInboundSettings,
    inbound_tag: String,
    router: Arc<OutboundRouter>,
    registry: Arc<ConnectionRegistry>,
    policy: Arc<PolicyStore>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else {
                    continue;
                };
                let settings = settings.clone();
                let inbound_tag = inbound_tag.clone();
                let router = Arc::clone(&router);
                let registry = Arc::clone(&registry);
                let policy = Arc::clone(&policy);
                let shutdown = shutdown.clone();
                tokio::spawn(async move {
                    let _ = serve_http_connection(
                        stream, settings, inbound_tag, router, registry, policy, shutdown,
                    )
                    .await;
                });
            }
        }
    }
}

/// The error type for HTTP inbound parsing (re-exported for the FFI
/// wave's error mapping).
pub use xray_proxy::inbound::HttpParseError as HttpInboundParseError;

#[allow(dead_code)]
fn _unused(_: HttpParseError) {}

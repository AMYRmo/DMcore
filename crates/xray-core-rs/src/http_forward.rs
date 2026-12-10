//! HTTP forward proxy: absolute-form requests (`GET http://host/path`)
//! that are not `CONNECT`.
//!
//! The request head is parsed with the proxy crate's HTTP message
//! reader, the target host is extracted from the absolute URI, the flow
//! is routed and dialled like any other outbound flow, and the request
//! is forwarded verbatim (with the absolute URI rewritten to
//! origin-form) while the response streams back verbatim. Hop-by-hop
//! headers (`Proxy-Connection`, `Proxy-Authorization`, `Connection`,
//! `Keep-Alive`, `TE`, `Trailer`, `Transfer-Encoding` upgrades) are
//! stripped on the way out, as a proxy must.

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use xray_proxy::inbound::{read_http_request_head, HttpRequestHead};
use xray_routing::{Network, Target, TargetAddr};

use crate::connection::ConnectionRegistry;
use crate::outbound::OutboundRouter;
use crate::{CoreError, SessionInfo};

/// Serves one non-CONNECT HTTP request on an already-accepted stream.
/// The request head has already been consumed by the CONNECT parser
/// (which is why this function re-reads it from the buffered bytes the
/// caller passes in — see [`serve_http_forward_with_head`]).
pub async fn serve_http_forward(
    stream: TcpStream,
    inbound_tag: String,
    router: Arc<OutboundRouter>,
    registry: Arc<ConnectionRegistry>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), CoreError> {
    let mut stream = stream;
    let head = read_http_request_head(&mut stream)
        .await
        .map_err(CoreError::Http)?;
    serve_http_forward_with_head(stream, head, inbound_tag, router, registry, shutdown).await
}

/// Serves one non-CONNECT request whose head was already parsed.
pub async fn serve_http_forward_with_head(
    mut stream: TcpStream,
    head: HttpRequestHead,
    inbound_tag: String,
    router: Arc<OutboundRouter>,
    registry: Arc<ConnectionRegistry>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), CoreError> {
    let Some(target) = absolute_form_target(&head) else {
        stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await
            .map_err(CoreError::Io)?;
        return Ok(());
    };
    let peer = stream.peer_addr().ok();
    let local = stream.local_addr().ok();
    let session = SessionInfo {
        inbound_tag: Some(inbound_tag.clone()),
        source: peer,
        local,
        ..SessionInfo::default()
    };
    let (mut outbound, tag) = tokio::select! {
        result = router.dial_tcp_for_session(&session, &target) => result?,
        _ = shutdown.changed() => return Err(CoreError::AlreadyStopped),
    };
    // Rewrite the request line to origin-form and strip hop-by-hop
    // headers, then forward the head verbatim.
    let forwarded = rewrite_request_head(&head);
    outbound
        .write_all(&forwarded)
        .await
        .map_err(CoreError::Io)?;
    let (connection_id, _traffic) = registry.register(
        Some(inbound_tag),
        Some(tag),
        Network::Tcp,
        target,
    );
    registry.mark_active(connection_id);
    let result = crate::socks::relay_streams(&mut stream, &mut outbound).await;
    registry.finish(connection_id);
    result.map_err(CoreError::Io)?;
    Ok(())
}

/// Extracts the target from an absolute-form request URI
/// (`http://host[:port]/path`). Returns `None` for origin-form or
/// unparseable URIs.
pub fn absolute_form_target(head: &HttpRequestHead) -> Option<Target> {
    let uri = head.target.as_str();
    let rest = uri.strip_prefix("http://").or_else(|| uri.strip_prefix("https://"))?;
    let authority = rest.split('/').next()?;
    let (host, port) = match authority.rfind(':') {
        Some(index) => {
            let port: u16 = authority[index + 1..].parse().ok()?;
            (&authority[..index], port)
        }
        None => (authority, 80),
    };
    if host.is_empty() {
        return None;
    }
    let addr = host
        .parse::<std::net::IpAddr>()
        .map(TargetAddr::Ip)
        .unwrap_or_else(|_| TargetAddr::Domain(host.to_owned()));
    Some(Target::new(addr, port, Network::Tcp))
}

/// Rewrites a request head to origin-form, stripping hop-by-hop
/// headers. The head is rebuilt from the parsed fields (the proxy
/// crate's reader preserves the original bytes for the CONNECT path;
/// this rebuild is only for the forwarded copy).
fn rewrite_request_head(head: &HttpRequestHead) -> Vec<u8> {
    let mut out = Vec::new();
    let path = head
        .target
        .as_str()
        .splitn(4, '/')
        .nth(3)
        .map(|rest| format!("/{rest}"))
        .unwrap_or_else(|| "/".to_owned());
    out.extend_from_slice(
        format!(
            "{} {} HTTP/{}.{}\r\n",
            head.method, path, head.version.0, head.version.1
        )
        .as_bytes(),
    );
    for (key, values) in head.headers.iter() {
        let lower = key.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "proxy-connection"
                | "proxy-authorization"
                | "connection"
                | "keep-alive"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
        ) {
            continue;
        }
        for value in values {
            out.extend_from_slice(key.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value);
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Reads one chunked/identity body off a stream into a buffer, up to
/// `limit` bytes (used when the forward proxy must buffer a request
/// body before dialling — currently unused; the relay streams the body).
#[allow(dead_code)]
pub async fn read_limited_body<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut chunk = [0u8; 8192];
    while body.len() < limit {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(body)
}

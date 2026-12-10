//! Xray-compatible `blackhole` outbound.
//!
//! Like the DNS outbound this is a session handler rather than a byte-stream
//! transport: selecting it never resolves, dials or allocates a socket. A TCP
//! session receives the optional configured response and is closed. A UDP
//! flow receives the response once and then absorbs its datagrams until it is
//! idle, as Xray dispatches it once.
//!
//! [`BlackholeOutbound::wrap`] always fails: the core must special-case
//! blackhole before dialing and answer the session itself with
//! [`BlackholeOutbound::finish_stream`]. Paths that need a dialable transport
//! (internal DNS clients, probes, TUN DNS upstreams, chains) fail closed
//! instead of silently succeeding.

use std::{io, pin::Pin, time::Duration};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use xray_routing::Target;

use crate::{BoxedStream, Outbound};
use std::future::Future;

/// Xray-core v26.10.31's blackhole `http` reply, byte for byte: Go's
/// `http.Response.Write` of a 403 with `Connection: close` and
/// `Cache-Control: max-age=3600, public`, which sorts the headers, adds
/// `Content-Length: 0` and ends lines with CRLF.
pub const XRAY_HTTP_403_RESPONSE: &[u8] = b"HTTP/1.1 403 Forbidden\r\nCache-Control: max-age=3600, public\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

/// Xray keeps a link open for one second after writing a response so that the
/// client can read it. DMcore half-closes right after the response and
/// spends at most this long discarding late client bytes, so unread input
/// does not turn the close into a reset that could discard the response.
pub const BLACKHOLE_RESPONSE_GRACE: Duration = Duration::from_secs(1);

const DISCARD_BUFFER_SIZE: usize = 512;

/// Xray `settings.response.type`. Matching Xray, `none` is the default when
/// `response` is absent; `http` writes Xray's fixed HTTP 403 reply first and
/// `custom` writes the decoded `customResponseData` bytes (padded standard
/// base64, at most 65,535 bytes — enforced by the config layer).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum BlackholeResponse {
    #[default]
    None,
    Http,
    Custom(Vec<u8>),
}

impl BlackholeResponse {
    /// The bytes written to a blackholed session before it is closed.
    pub fn response_bytes(&self) -> Vec<u8> {
        match self {
            Self::None => Vec::new(),
            Self::Http => XRAY_HTTP_403_RESPONSE.to_vec(),
            Self::Custom(data) => data.clone(),
        }
    }
}

/// A configured blackhole outbound: never dials, answers (optionally) and closes.
#[derive(Debug, Clone)]
pub struct BlackholeOutbound {
    tag: String,
    response: BlackholeResponse,
}

impl BlackholeOutbound {
    pub fn new(tag: impl Into<String>, response: BlackholeResponse) -> Self {
        Self {
            tag: tag.into(),
            response,
        }
    }

    /// Bytes written to a blackholed TCP session before it is closed, or sent
    /// once as a datagram to a blackholed UDP flow.
    pub fn response_bytes(&self) -> Vec<u8> {
        self.response.response_bytes()
    }

    /// Answers a client stream whose proxy handshake already succeeded, as
    /// Xray's SOCKS and HTTP inbounds acknowledge before dispatching.
    ///
    /// Without a response this returns immediately and the caller closes the
    /// stream. With one, the response is written and the write side is shut
    /// down; late client bytes are then discarded until EOF or for at most
    /// [`BLACKHOLE_RESPONSE_GRACE`]. Callers race this against host close.
    pub async fn finish_stream<S>(self, stream: &mut S)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let response = self.response_bytes();
        if response.is_empty() {
            return;
        }
        if stream.write_all(&response).await.is_err() || stream.shutdown().await.is_err() {
            return;
        }
        let mut discard = [0_u8; DISCARD_BUFFER_SIZE];
        let _ = tokio::time::timeout(BLACKHOLE_RESPONSE_GRACE, async {
            while matches!(stream.read(&mut discard).await, Ok(read) if read > 0) {}
        })
        .await;
    }
}

impl Outbound for BlackholeOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> &'static str {
        "blackhole"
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
        // There is no carrier: the core must answer the session directly
        // with `finish_stream` instead of dialing.
        Box::pin(async move {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "blackhole outbound never dials; the core answers the session directly",
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn http_response_is_xrays_exact_403() {
        assert_eq!(
            BlackholeResponse::Http.response_bytes(),
            b"HTTP/1.1 403 Forbidden\r\nCache-Control: max-age=3600, public\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        );
        assert!(BlackholeResponse::None.response_bytes().is_empty());
        assert_eq!(
            BlackholeResponse::Custom(vec![1, 2, 3]).response_bytes(),
            vec![1, 2, 3]
        );
    }

    #[tokio::test]
    async fn finish_stream_writes_response_and_half_closes() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let outbound = BlackholeOutbound::new("b", BlackholeResponse::Http);
        let run = tokio::spawn(async move { outbound.finish_stream(&mut server).await });
        let mut buf = [0; 256];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], XRAY_HTTP_403_RESPONSE);
        client.shutdown().await.unwrap();
        run.await.unwrap();
    }
}

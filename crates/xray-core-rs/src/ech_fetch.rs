//! In-core ECH config fetch (fork slice 2).
//!
//! A `tlsSettings.echConfigList` that is a DNS URL (`https://`, `h2c://`
//! or `udp://`, optionally prefixed with `<domain>+`) is resolved here,
//! at dial time, into the pinned base64 ECHConfigList the TLS config
//! build needs. The fetch asks the DoH server named by the URL for the
//! HTTPS record (type 65, RFC 9460) of the query domain and takes the
//! `ech` SvcParam.
//!
//! The fetch goes through the outbound `tlsSettings.echSockopt.dialerProxy`
//! names, or direct when there is none. It is built on the base dialer —
//! the one without this resolver attached — and its DoH TLS never carries
//! an ECH config of its own, so the fetch can never recurse into itself.
//! It never uses the configured DNS servers: those may route through the
//! very outbound being fetched for.
//!
//! Caching: one entry per full `echConfigList` URL string, with the HTTPS
//! record's TTL clamped to [60s, 24h]. A re-fetch failure serves the stale
//! entry; only a first-fetch failure fails the dial closed.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use xray_config::valid_ech_config_list_bytes;
use xray_transport::{
    build_dns_query, parse_dns_https_response, DnsQueryMetadata, DnsQueryTransport,
    DnsQueryTransportKind, DnsRecordType, DnsResolver, EchConfigResolver, NameServer,
    TransportDialer, TransportError,
};

use crate::dns::RoutedDnsQueryTransport;
use crate::dns_outbound_runtime::{DnsDirectExecutor, DnsDirectPoolConfig};
use crate::outbound::{prepare_outbound_proxy_dialer, OutboundRouter};

/// Floor for a fetched ECH config's cache TTL: a TTL of 0/1 would hammer
/// the resolver on every dial.
const ECH_CACHE_TTL_MIN: Duration = Duration::from_secs(60);
/// Ceiling for a fetched ECH config's cache TTL: bounds staleness when a
/// server answers a huge TTL.
const ECH_CACHE_TTL_MAX: Duration = Duration::from_secs(24 * 3600);

struct CachedEchConfig {
    pinned: String,
    fetched_at: Instant,
    ttl: Duration,
}

impl CachedEchConfig {
    fn is_fresh(&self) -> bool {
        self.fetched_at.elapsed() < self.ttl
    }
}

pub(crate) struct EchConfigFetcher {
    outbound_router: Arc<OutboundRouter>,
    base_dialer: Arc<TransportDialer>,
    bootstrap_resolver: Arc<dyn DnsResolver>,
    cache: Mutex<HashMap<String, CachedEchConfig>>,
    fetch_lock: tokio::sync::Mutex<()>,
}

impl EchConfigFetcher {
    pub(crate) fn new(
        outbound_router: Arc<OutboundRouter>,
        base_dialer: Arc<TransportDialer>,
        bootstrap_resolver: Arc<dyn DnsResolver>,
    ) -> Self {
        Self {
            outbound_router,
            base_dialer,
            bootstrap_resolver,
            cache: Mutex::new(HashMap::new()),
            fetch_lock: tokio::sync::Mutex::new(()),
        }
    }

    fn cached_fresh(&self, list: &str) -> Option<String> {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(list)
            .filter(|entry| entry.is_fresh())
            .map(|entry| entry.pinned.clone())
    }

    fn cached_stale(&self, list: &str) -> Option<String> {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(list)
            .map(|entry| entry.pinned.clone())
    }

    fn store(&self, list: &str, pinned: String, ttl: Duration) {
        let ttl = ttl.clamp(ECH_CACHE_TTL_MIN, ECH_CACHE_TTL_MAX);
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(
                list.to_owned(),
                CachedEchConfig {
                    pinned,
                    fetched_at: Instant::now(),
                    ttl,
                },
            );
    }

    /// Fetches one URL's ECH config and returns the pinned base64 list
    /// with the HTTPS record's TTL.
    async fn fetch(
        &self,
        list: &str,
        dialer_proxy: Option<&str>,
    ) -> Result<(String, Duration), TransportError> {
        let (target, scheme) = parse_ech_url(list)?;
        let EchScheme::Https = scheme else {
            return Err(TransportError::TlsConfig(
                "ECH config fetch over h2c:// or udp:// is not implemented yet; use https://"
                    .to_owned(),
            ));
        };

        let dialer = match dialer_proxy {
            Some(tag) => {
                let proxy = self
                    .outbound_router
                    .select_tcp_outbound_direct(Some(tag))
                    .map_err(|error| {
                        TransportError::ChainedOutbound(format!(
                            "ECH fetch proxy '{tag}' is not available: {error}"
                        ))
                    })?;
                prepare_outbound_proxy_dialer(
                    &proxy,
                    self.bootstrap_resolver.as_ref(),
                    self.base_dialer.as_ref(),
                    None,
                )
                .await
                .map_err(|error| {
                    TransportError::ChainedOutbound(format!(
                        "ECH fetch proxy '{tag}' failed: {error}"
                    ))
                })?
            }
            None => self.base_dialer.as_ref().clone(),
        };
        let dialer = Arc::new(dialer);
        let direct_executor = Arc::new(DnsDirectExecutor::with_pool_config(
            Arc::clone(&self.bootstrap_resolver),
            Arc::clone(&dialer),
            Arc::from(Vec::<SocketAddr>::new()),
            DnsDirectPoolConfig::from_runtime_limit(16, Duration::from_secs(30)),
        ));
        let transport = RoutedDnsQueryTransport::with_direct_executor(
            Arc::clone(&self.outbound_router),
            Arc::clone(&self.bootstrap_resolver),
            Arc::clone(&dialer),
            Arc::from(Vec::<SocketAddr>::new()),
            direct_executor,
            16,
        )
        // The DoH exchange verifies with the dialer's TLS connector, so it
        // trusts the same roots as the dialer carrying it.
        .with_tls_connector(Arc::new(dialer.tls_connector().clone()));

        let query =
            build_dns_query(&target.query_domain, DnsRecordType::Https, None).map_err(|error| {
                TransportError::TlsConfig(format!("ECH config fetch query failed: {error}"))
            })?;
        let mut metadata = DnsQueryMetadata::local(None);
        metadata.https_path = Some(&target.https_path);
        let response = transport
            .exchange(
                &target.server,
                DnsQueryTransportKind::Https,
                metadata,
                &query,
            )
            .await
            .map_err(|error| {
                TransportError::TlsConfig(format!("ECH config fetch failed: {error}"))
            })?;
        let (bytes, ttl) = parse_dns_https_response(&query, &response)
            .map_err(|error| {
                TransportError::TlsConfig(format!(
                    "ECH config fetch returned an invalid DNS response: {error}"
                ))
            })?
            .ok_or_else(|| {
                TransportError::TlsConfig(format!(
                    "ECH config fetch returned no ECH config for {}",
                    target.query_domain
                ))
            })?;
        if !valid_ech_config_list_bytes(&bytes) {
            return Err(TransportError::TlsConfig(
                "ECH config fetch returned an invalid ECHConfigList".to_owned(),
            ));
        }
        use base64::Engine as _;
        let pinned = base64::engine::general_purpose::STANDARD.encode(&bytes);
        Ok((pinned, ttl))
    }
}

#[async_trait]
impl EchConfigResolver for EchConfigFetcher {
    async fn resolve(
        &self,
        list: &str,
        dialer_proxy: Option<&str>,
    ) -> Result<String, TransportError> {
        if let Some(pinned) = self.cached_fresh(list) {
            return Ok(pinned);
        }
        // Single-flight: concurrent dials for one URL share one fetch;
        // the cache is re-checked after acquiring the lock.
        let _fetch_guard = self.fetch_lock.lock().await;
        if let Some(pinned) = self.cached_fresh(list) {
            return Ok(pinned);
        }
        let stale = self.cached_stale(list);
        match self.fetch(list, dialer_proxy).await {
            Ok((pinned, ttl)) => {
                self.store(list, pinned.clone(), ttl);
                Ok(pinned)
            }
            // A stale config usually still handshakes during rotation
            // grace, while a transient resolver blip must not break working
            // connections. Only a first-fetch failure fails closed.
            Err(error) => match stale {
                Some(pinned) => Ok(pinned),
                None => Err(error),
            },
        }
    }
}

enum EchScheme {
    Https,
    H2c,
    Udp,
}

struct EchFetchTarget {
    query_domain: String,
    server: NameServer,
    https_path: String,
}

/// Splits an `echConfigList` URL value into the DoH server to ask, the
/// path to ask it on, and the domain to query the HTTPS record for: the
/// `<domain>+` prefix when present, else the URL's own host.
fn parse_ech_url(list: &str) -> Result<(EchFetchTarget, EchScheme), TransportError> {
    let invalid =
        |message: &str| TransportError::TlsConfig(format!("ECH config URL is invalid: {message}"));
    let (domain_prefix, url) = match list.split_once('+') {
        Some((prefix, rest))
            if !prefix.contains("://") && !prefix.contains('/') && !rest.is_empty() =>
        {
            (Some(prefix), rest)
        }
        _ => (None, list),
    };
    let (scheme, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (EchScheme::Https, rest)
    } else if let Some(rest) = url.strip_prefix("h2c://") {
        (EchScheme::H2c, rest)
    } else if let Some(rest) = url.strip_prefix("udp://") {
        (EchScheme::Udp, rest)
    } else {
        return Err(invalid("ECH config URL must use https, h2c or udp"));
    };
    if url
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
        || url.contains('#')
    {
        return Err(invalid(
            "ECH config URL must not contain whitespace, control characters or a fragment",
        ));
    }
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid(
            "ECH config URL must include a host without userinfo",
        ));
    }
    let suffix = &rest[authority_end..];
    if !suffix.is_ascii() || suffix.contains('\\') {
        return Err(invalid("ECH config URL contains an invalid path or query"));
    }
    let https_path = match suffix {
        "" => "/".to_owned(),
        suffix if suffix.starts_with('/') => suffix.to_owned(),
        suffix if suffix.starts_with('?') => format!("/{suffix}"),
        _ => return Err(invalid("ECH config URL contains an invalid path or query")),
    };
    let default_port = match scheme {
        EchScheme::Https => 443,
        EchScheme::H2c => 80,
        EchScheme::Udp => 53,
    };
    let (host, port) = parse_ech_authority(authority, default_port)?;
    let server = match host.parse::<IpAddr>() {
        Ok(ip) => NameServer::Socket(SocketAddr::new(ip, port)),
        Err(_) => NameServer::Domain {
            domain: host.clone(),
            port,
        },
    };
    let query_domain = domain_prefix.unwrap_or(&host).to_owned();
    Ok((
        EchFetchTarget {
            query_domain,
            server,
            https_path,
        },
        scheme,
    ))
}

fn parse_ech_authority(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16), TransportError> {
    let invalid =
        |message: &str| TransportError::TlsConfig(format!("ECH config URL is invalid: {message}"));
    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((host, suffix)) = bracketed.split_once(']') else {
            return Err(invalid(
                "ECH config URL contains a malformed bracketed IPv6 host",
            ));
        };
        if host.is_empty() || host.contains(['[', ']']) {
            return Err(invalid(
                "ECH config URL contains a malformed bracketed IPv6 host",
            ));
        }
        let port = match suffix {
            "" => default_port,
            suffix => {
                let Some(port) = suffix.strip_prefix(':') else {
                    return Err(invalid("ECH config URL authority contains unexpected data"));
                };
                parse_ech_port(port)?
            }
        };
        return Ok((host.to_owned(), port));
    }
    if authority.contains(['[', ']']) {
        return Err(invalid("ECH config URL contains malformed host brackets"));
    }
    if authority.bytes().filter(|byte| *byte == b':').count() > 1 {
        return Err(invalid(
            "ECH config URL requires brackets around an IPv6 host",
        ));
    }
    match authority.split_once(':') {
        Some((host, port)) => Ok((host.to_owned(), parse_ech_port(port)?)),
        None => Ok((authority.to_owned(), default_port)),
    }
}

fn parse_ech_port(port: &str) -> Result<u16, TransportError> {
    match port.parse::<u16>() {
        Ok(port) if port != 0 => Ok(port),
        _ => Err(TransportError::TlsConfig(
            "ECH config URL contains an invalid port".to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use base64::Engine as _;
    use bytes::{Bytes, BytesMut};
    use http::{header, Method, Response};
    use rcgen::{generate_simple_self_signed, CertifiedKey};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::net::TcpListener;
    use tokio::time::timeout;
    use tokio_rustls::TlsAcceptor;
    use xray_config::{
        CoreConfig, DnsConfig, Network, OutboundConfig, OutboundSettings, PolicyConfig,
        RoutingConfig, StreamSecurity, StreamSettings, StreamTransport,
    };
    use xray_transport::{
        DnsResolver, EchConfigResolver, TlsConnector, TransportDialer, TransportError,
    };

    use super::{parse_ech_url, EchConfigFetcher, EchScheme};
    use crate::outbound::OutboundRouter;

    /// Cloudflare's published ECHConfigList for cloudflare-ech.com, fetched
    /// 2026-11-25. The keys rotate; the fetcher only checks structure, so
    /// rotation cannot break this test.
    const CLOUDFLARE_ECH: &str = "AEX+DQBBlAAgACAeUKbX0efnz7S4ardHYPaRON3+4GB2UJ6iBY4xKZo6fAAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA=";

    fn expected_pinned() -> String {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(CLOUDFLARE_ECH)
            .expect("test ECH list should decode");
        base64::engine::general_purpose::STANDARD.encode(&bytes)
    }

    /// Everything resolves to the loopback address on the requested port.
    struct LoopbackResolver;

    #[async_trait]
    impl DnsResolver for LoopbackResolver {
        async fn resolve(&self, _domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
        }
    }

    fn freedom_router(tags: &[&str]) -> Arc<OutboundRouter> {
        let outbounds = tags
            .iter()
            .map(|tag| OutboundConfig {
                mux: None,
                tag: Some((*tag).to_owned()),
                proxy_settings: None,
                stream: StreamSettings {
                    network: Network::Tcp,
                    transport: StreamTransport::Raw,
                    security: StreamSecurity::None,
                    quic_params: None,
                    tcp_fragment: None,
                    tcp_header_custom: None,
                    udp_header_custom: None,
                    tcp_sudoku: None,
                    tcp_xmc: None,
                    udp_xdns: None,
                    udp_realm: None,
                    udp_xicmp: None,
                    udp_salamander: None,
                    udp_sudoku: None,
                    udp_noise: None,
                    socket_options: None,
                },
                settings: OutboundSettings::Freedom(Default::default()),
            })
            .collect();
        Arc::new(OutboundRouter::new(Arc::new(CoreConfig {
            inbounds: Vec::new(),
            outbounds,
            default_outbound_tag: Some("direct".to_owned()),
            routing: RoutingConfig::default(),
            observatory: None,
            dns: DnsConfig::default(),
            policy: PolicyConfig::default(),
        })))
    }

    fn doh_tls_configs(
        server_name: &str,
    ) -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec![server_name.to_owned()])
                .expect("generate DoH test certificate");
        let cert_der = cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der.clone()).expect("add DoH test root");
        let mut client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring provider supports DoH test versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        client_config.alpn_protocols = vec![b"h2".to_vec()];
        let mut server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring provider supports DoH test versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("build DoH test server");
        server_config.alpn_protocols = vec![b"h2".to_vec()];
        (Arc::new(client_config), Arc::new(server_config))
    }

    /// One DNS wire message answering the query with a single HTTPS record
    /// carrying the test ECHConfigList in its `ech` parameter, TTL 300.
    fn https_response(query: &[u8]) -> Vec<u8> {
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&1_u16.to_be_bytes());
        rdata.push(0);
        rdata.extend_from_slice(&5_u16.to_be_bytes());
        rdata.extend_from_slice(&(CLOUDFLARE_ECH.len() as u16).to_be_bytes());
        rdata.extend_from_slice(CLOUDFLARE_ECH.as_bytes());
        let mut response = Vec::with_capacity(query.len() + rdata.len() + 16);
        response.extend_from_slice(&query[..2]);
        response.extend_from_slice(&0x8180_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&0_u16.to_be_bytes());
        response.extend_from_slice(&0_u16.to_be_bytes());
        response.extend_from_slice(&query[12..]);
        response.extend_from_slice(&0xC00C_u16.to_be_bytes());
        response.extend_from_slice(&65_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&300_u32.to_be_bytes());
        response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        response.extend_from_slice(&rdata);
        response
    }

    /// A minimal DoH server: one TLS + h2 request on `expected_path`, one
    /// HTTPS-record answer, then it ends.
    async fn spawn_doh_server(
        server_config: Arc<rustls::ServerConfig>,
        expected_path: &'static str,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind DoH test server");
        let address = listener.local_addr().expect("read DoH test address");
        let acceptor = TlsAcceptor::from(server_config);
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept DoH client");
            let stream = acceptor
                .accept(stream)
                .await
                .expect("accept DoH TLS stream");
            assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            let mut connection = h2::server::handshake(stream)
                .await
                .expect("accept DoH h2 connection");
            let (request, mut respond) = connection
                .accept()
                .await
                .expect("DoH client should open one request")
                .expect("DoH request should be valid");
            let connection_driver =
                tokio::spawn(async move { while connection.accept().await.is_some() {} });
            assert_eq!(request.method(), Method::POST);
            assert_eq!(
                request.uri().path_and_query().unwrap().as_str(),
                expected_path
            );
            assert_eq!(
                request.headers().get(header::CONTENT_TYPE).unwrap(),
                "application/dns-message"
            );
            let mut body = request.into_body();
            let mut query = BytesMut::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.expect("read DoH request DATA");
                query.extend_from_slice(&chunk);
                body.flow_control()
                    .release_capacity(chunk.len())
                    .expect("release DoH request capacity");
            }
            let response = https_response(&query);
            let response_headers = Response::builder()
                .status(200)
                .header(header::CONTENT_TYPE, "application/dns-message")
                .body(())
                .unwrap();
            let mut send = respond
                .send_response(response_headers, false)
                .expect("send DoH response HEADERS");
            send.send_data(Bytes::from(response), true)
                .expect("send DoH response DATA");
            connection_driver.await.unwrap();
        });
        (address, task)
    }

    fn fetcher_with_dialer(
        router: Arc<OutboundRouter>,
        dialer: Arc<TransportDialer>,
    ) -> EchConfigFetcher {
        EchConfigFetcher::new(router, dialer, Arc::new(LoopbackResolver))
    }

    fn fetcher_with_pinned_dialer(
        router: Arc<OutboundRouter>,
        client_config: Arc<rustls::ClientConfig>,
    ) -> EchConfigFetcher {
        fetcher_with_dialer(
            router,
            Arc::new(TransportDialer::with_tls_connector(
                TlsConnector::with_pinned_client_config(client_config),
            )),
        )
    }

    #[test]
    fn parse_ech_url_accepts_https_with_and_without_a_domain_prefix() {
        let (target, scheme) = parse_ech_url("cloudflare-ech.com+https://1.1.1.1/dns-query")
            .expect("valid URL should parse");
        assert!(matches!(scheme, EchScheme::Https));
        assert_eq!(target.query_domain, "cloudflare-ech.com");
        assert_eq!(target.https_path, "/dns-query");
        let (target, _) =
            parse_ech_url("https://1.1.1.1/dns-query").expect("bare URL should parse");
        assert_eq!(target.query_domain, "1.1.1.1");
        let (target, _) = parse_ech_url("https://[2001:db8::1]:8443/dns-query?x=1")
            .expect("IPv6 URL should parse");
        assert_eq!(target.query_domain, "2001:db8::1");
        assert_eq!(target.https_path, "/dns-query?x=1");
    }

    #[test]
    fn parse_ech_url_reports_h2c_and_udp_schemes() {
        let (_, scheme) = parse_ech_url("h2c://127.0.0.1/dns-query").expect("h2c URL should parse");
        assert!(matches!(scheme, EchScheme::H2c));
        let (_, scheme) = parse_ech_url("udp://127.0.0.1/dns-query").expect("udp URL should parse");
        assert!(matches!(scheme, EchScheme::Udp));
    }

    #[test]
    fn parse_ech_url_rejects_bad_urls() {
        for bad in [
            "ftp://1.1.1.1/dns-query",
            "https://",
            "https://user@1.1.1.1/dns-query",
            "https://1.1.1.1/dns-query#frag",
            "https://1.1.1.1:0/dns-query",
            "https://1.1.1.1:99999/dns-query",
            "https://1.1.1.1/dns query",
            "not-a-url",
            "https://[::1/dns-query",
        ] {
            assert!(parse_ech_url(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[tokio::test]
    async fn resolve_fetches_ech_direct() {
        let server_domain = "doh.test";
        let (client_config, server_config) = doh_tls_configs(server_domain);
        let (server_addr, server) = spawn_doh_server(server_config, "/dns-query").await;
        let fetcher = fetcher_with_pinned_dialer(freedom_router(&["direct"]), client_config);
        let list = format!(
            "{server_domain}+https://{server_domain}:{}/dns-query",
            server_addr.port()
        );
        let pinned = timeout(Duration::from_secs(5), fetcher.resolve(&list, None))
            .await
            .expect("ECH fetch should not stall")
            .expect("ECH fetch should succeed");
        assert_eq!(pinned, expected_pinned());
        server.await.expect("join DoH test server");
    }

    #[tokio::test]
    async fn resolve_fetches_ech_through_a_freedom_proxy() {
        let server_domain = "doh.test";
        let (client_config, server_config) = doh_tls_configs(server_domain);
        let (server_addr, server) = spawn_doh_server(server_config, "/dns-query").await;
        let fetcher =
            fetcher_with_pinned_dialer(freedom_router(&["direct", "proxy"]), client_config);
        let list = format!("https://{server_domain}:{}/dns-query", server_addr.port());
        let pinned = timeout(
            Duration::from_secs(5),
            fetcher.resolve(&list, Some("proxy")),
        )
        .await
        .expect("ECH fetch should not stall")
        .expect("ECH fetch should succeed");
        assert_eq!(pinned, expected_pinned());
        server.await.expect("join DoH test server");
    }

    #[tokio::test]
    async fn resolve_serves_the_cached_config_after_the_server_is_gone() {
        let server_domain = "doh.test";
        let (client_config, server_config) = doh_tls_configs(server_domain);
        let (server_addr, server) = spawn_doh_server(server_config, "/dns-query").await;
        let fetcher = fetcher_with_pinned_dialer(freedom_router(&["direct"]), client_config);
        let list = format!("https://{server_domain}:{}/dns-query", server_addr.port());
        let first = timeout(Duration::from_secs(5), fetcher.resolve(&list, None))
            .await
            .expect("ECH fetch should not stall")
            .expect("ECH fetch should succeed");
        server.await.expect("join DoH test server");
        let second = timeout(Duration::from_secs(2), fetcher.resolve(&list, None))
            .await
            .expect("cached ECH resolve should not stall")
            .expect("cached ECH resolve should succeed");
        assert_eq!(first, second);
        assert_eq!(first, expected_pinned());
    }

    #[tokio::test]
    async fn resolve_with_an_unknown_proxy_tag_fails_closed() {
        let fetcher = fetcher_with_dialer(
            freedom_router(&["direct"]),
            Arc::new(TransportDialer::system().expect("system dialer should build")),
        );
        let error = fetcher
            .resolve("https://doh.test/dns-query", Some("no-such-outbound"))
            .await
            .expect_err("unknown proxy tag should fail the fetch");
        assert!(error.to_string().contains("no-such-outbound"), "{error}");
    }

    #[tokio::test]
    async fn resolve_refuses_h2c_and_udp() {
        let fetcher = fetcher_with_dialer(
            freedom_router(&["direct"]),
            Arc::new(TransportDialer::system().expect("system dialer should build")),
        );
        for list in ["h2c://127.0.0.1/dns-query", "udp://127.0.0.1/dns-query"] {
            let error = fetcher
                .resolve(list, None)
                .await
                .expect_err("{list} should be refused");
            assert!(
                error.to_string().contains("not implemented yet"),
                "{list}: {error}"
            );
        }
    }
}

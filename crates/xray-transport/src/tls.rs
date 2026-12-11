//! TLS client: plain TLS over TCP with uTLS ClientHello shaping.
//!
//! Behaviour (compat doc, "TLS ClientHello shaping"):
//!
//! * `tlsSettings.fingerprint` selects one of the 62 names Xray accepts.
//!   Absent/empty means `chrome` (Chrome 155 since Xray-core v26.11.9).
//!   `unsafe` disables shaping and sends the stack's own ClientHello.
//!   An unknown name is rejected with
//!   [`TransportError::UnsupportedTlsFingerprint`]; `hello360_7_5` and its
//!   aliases (`360`, `hello360_auto`) are refused before the handshake with
//!   [`TransportError::UnnegotiableTlsFingerprint`], because every suite
//!   they advertise is one this client does not implement.
//! * Every shaped hello advertises the profile's whole uTLS cipher list, in
//!   uTLS order and with GREASE where uTLS puts it — including the CBC/RSA
//!   suites rustls does not implement. They are advertised only: the
//!   handshake negotiates nothing but a suite this build implements.
//! * A shaped handshake never resumes a session and runs on the aws-lc-rs
//!   provider (it plans post-quantum key shares ring does not implement).
//!   `unsafe` keeps the ring path, resumption included.
//! * ALPN follows Xray, not the configured list: uTLS takes ALPN from the
//!   fingerprint profile and overwrites the configured list, except RAW
//!   with exactly `["http/1.1"]`. With `unsafe` a non-empty configured
//!   list is sent as-is. The per-transport policy is [`TlsAlpnPolicy`].
//! * An IP-literal `serverName` elides SNI, as in uTLS.
//! * QUIC (XHTTP H3, Hysteria) deliberately bypasses uTLS shaping: stock
//!   TLS 1.3, exactly the application ALPN, no resumption, no 0-RTT.
//!   ChromeParrot shapes the QUIC hello like Chrome's instead, unless
//!   `quicParams.disableChromeParrot`.
//!
//! The shaping itself is the vendored shaped-rustls fork's
//! [`rustls::client::ClientHelloCustomizer`] API, driven by the
//! [`crate::utls_profiles`] tables (kept from the previous core — the
//! profile data is the product, not incidental) through
//! [`crate::utls_tls::UtlsClientHelloCustomizer`]. This module owns the
//! connector, the config cache, the trust policy (pins / verification
//! names / `allowInsecure`) and the QUIC variants.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use rustls::client::{ClientHelloCustomizer, Resumption};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{self, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme,
    SupportedProtocolVersion,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector as TokioTlsConnector;
use x509_parser::prelude::{FromDer, X509Certificate};
use xray_routing::{Target, TargetAddr};

use crate::penetrating_tls::{CapturedStream, PenetratingTlsStream};
use crate::tcp::connect_tcp_stream;
use crate::utls_tls::{
    shaping_profile, unshaped_alpn_protocols, UtlsClientHelloCustomizer, TlsAlpnPolicy,
};
use crate::utls_shaping::profile_offers_tls13;
use crate::{
    connect_tcp_happy_eyeballs, BoxedTransportStream, HappyEyeballsConfig, SocketProtector,
    TlsClientConfig, TransportError,
};

/// Cipher suites this build negotiates, by IANA id. A profile whose list
/// contains none of these cannot complete a handshake with any server pick,
/// and is refused before dialing (the `hello360_7_5` family).
const NEGOTIABLE_CIPHER_SUITES: &[u16] = &[
    0x1301, // TLS13_AES_128_GCM_SHA256
    0x1302, // TLS13_AES_256_GCM_SHA384
    0x1303, // TLS13_CHACHA20_POLY1305_SHA256
    0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
];

enum ConfigSource {
    Cached(Mutex<HashMap<ClientConfigKey, Arc<ClientConfig>>>),
    Pinned(Arc<ClientConfig>),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ClientConfigKey {
    allow_insecure: bool,
    pinned_peer_cert_sha256: Vec<[u8; 32]>,
    verify_peer_cert_by_name: Vec<String>,
    alpn: Vec<String>,
    fingerprint: Option<String>,
    ech_config_list: Option<String>,
    alpn_policy: TlsAlpnPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum QuicClientConfigKey {
    System {
        allow_insecure: bool,
        pinned_peer_cert_sha256: Vec<[u8; 32]>,
        verify_peer_cert_by_name: Vec<String>,
        alpn: Vec<u8>,
    },
    Chrome {
        allow_insecure: bool,
        pinned_peer_cert_sha256: Vec<[u8; 32]>,
        verify_peer_cert_by_name: Vec<String>,
        alpn: Vec<u8>,
    },
    Pinned {
        alpn: Vec<u8>,
    },
}

/// The TLS connector: builds (and caches) one `rustls::ClientConfig` per
/// (fingerprint, ALPN policy, trust policy) and dials with it.
pub struct TlsConnector {
    /// Shared with every clone of this connector, so a cached connector builds
    /// a shape once per connector family rather than once per clone.
    source: Arc<ConfigSource>,
    /// QUIC deliberately bypasses uTLS shaping and the ordinary stream config
    /// cache. Keeping its own semantic cache preserves QUIC session tickets
    /// while coalescing configs that differ only in ignored fingerprint or
    /// configured stream-ALPN fields. The QUIC application ALPN remains part
    /// of the key so HTTP/3 and DoQ can never share a config.
    quic_configs: Arc<Mutex<HashMap<QuicClientConfigKey, Arc<ClientConfig>>>>,
    socket_protector: Option<Arc<dyn SocketProtector>>,
}

pub(crate) struct PreparedTlsStream {
    client_config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
}

impl PreparedTlsStream {
    /// A second handshake attempt reuses the same client config and
    /// server name: both fields are cheap clones.
    fn cloned(&self) -> Self {
        Self {
            client_config: Arc::clone(&self.client_config),
            server_name: self.server_name.clone(),
        }
    }
}

impl std::fmt::Debug for TlsConnector {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TlsConnector")
            .field("socket_protector", &self.socket_protector.is_some())
            .finish_non_exhaustive()
    }
}

impl Clone for TlsConnector {
    fn clone(&self) -> Self {
        Self {
            source: Arc::clone(&self.source),
            quic_configs: Arc::clone(&self.quic_configs),
            socket_protector: self.socket_protector.clone(),
        }
    }
}

impl TlsConnector {
    pub fn system() -> Result<Self, TransportError> {
        Ok(Self {
            source: Arc::new(ConfigSource::Cached(Mutex::new(HashMap::new()))),
            quic_configs: Arc::new(Mutex::new(HashMap::new())),
            socket_protector: None,
        })
    }

    /// Pins one prebuilt config for every connection, for tests that supply
    /// their own roots.
    ///
    /// Such a connector has no config cache and performs no fingerprint
    /// validation: it ignores `TlsClientConfig::fingerprint` entirely, so it
    /// sends an unshaped ClientHello and returns `Ok` even for a fingerprint
    /// that `system()` would reject with `UnsupportedTlsFingerprint`.
    /// Custom certificate verification is different: silently ignoring trust
    /// policy would be unsafe, so non-empty pins or verification names are
    /// rejected. A test that means to exercise shaping or certificate pins
    /// must use `system()` — with `allow_insecure: true` if it needs to
    /// reach a self-signed local listener.
    pub fn with_pinned_client_config(client_config: Arc<ClientConfig>) -> Self {
        Self {
            source: Arc::new(ConfigSource::Pinned(client_config)),
            quic_configs: Arc::new(Mutex::new(HashMap::new())),
            socket_protector: None,
        }
    }

    pub fn with_socket_protector(mut self, protector: Arc<dyn SocketProtector>) -> Self {
        self.socket_protector = Some(protector);
        self
    }

    /// Whether cached sessions may be reused under this connector's trust and
    /// socket-protection policy. Clones retain identity; new policies do not.
    pub fn shares_session_context(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.source, &other.source)
            && match (&self.socket_protector, &other.socket_protector) {
                (None, None) => true,
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                _ => false,
            }
    }

    pub(crate) fn socket_protector_arc(&self) -> Option<Arc<dyn SocketProtector>> {
        self.socket_protector.clone()
    }

    /// Returns the config for one connection shape, building and caching it on
    /// first use.
    pub fn client_config_for(
        &self,
        config: &TlsClientConfig,
    ) -> Result<Arc<ClientConfig>, TransportError> {
        self.client_config_for_policy(config, TlsAlpnPolicy::Raw)
    }

    /// Builds the stock TLS configuration XHTTP HTTP/3 uses with
    /// `disableChromeParrot`.
    ///
    /// Xray's H3 path hands its ordinary Go TLS config directly to QUIC; its
    /// uTLS TCP dial callback is not used. Accordingly this path ignores both
    /// the fingerprint and configured ALPN, always advertises exactly `h3`,
    /// and never installs a ClientHello customizer.
    #[cfg(test)]
    pub(crate) fn http3_client_config_for(
        &self,
        config: &TlsClientConfig,
    ) -> Result<Arc<ClientConfig>, TransportError> {
        self.quic_client_config_for(config, b"h3")
    }

    /// Builds an unshaped TLS 1.3 configuration for one QUIC application
    /// protocol while preserving the connector's trust policy and cache.
    pub(crate) fn quic_client_config_for(
        &self,
        config: &TlsClientConfig,
        alpn: &[u8],
    ) -> Result<Arc<ClientConfig>, TransportError> {
        // A prebuilt config cannot carry Xray's per-outbound verification
        // policy. Reject before consulting its shape-independent QUIC cache so
        // a previously cached permissive config cannot bypass this guard.
        if matches!(&*self.source, ConfigSource::Pinned(_)) {
            reject_custom_verification_with_prebuilt_config(config)?;
        }
        let key = match &*self.source {
            ConfigSource::Cached(_) => QuicClientConfigKey::System {
                allow_insecure: config.allow_insecure,
                pinned_peer_cert_sha256: config.pinned_peer_cert_sha256.clone(),
                verify_peer_cert_by_name: config.verify_peer_cert_by_name.clone(),
                alpn: alpn.to_vec(),
            },
            ConfigSource::Pinned(_) => QuicClientConfigKey::Pinned {
                alpn: alpn.to_vec(),
            },
        };
        let mut configs = self
            .quic_configs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(cached) = configs.get(&key) {
            return Ok(Arc::clone(cached));
        }

        let mut client_config = match &*self.source {
            ConfigSource::Cached(_) => client_config_with_provider(
                Arc::new(crypto::ring::default_provider()),
                config.allow_insecure,
                &config.pinned_peer_cert_sha256,
                &config.verify_peer_cert_by_name,
                &[&rustls::version::TLS13],
            )?,
            ConfigSource::Pinned(pinned) => (**pinned).clone(),
        };
        client_config.alpn_protocols = vec![alpn.to_vec()];
        client_config.client_hello_customizer = None;
        validate_quic_client_config(&client_config)?;
        let client_config = Arc::new(client_config);
        configs.insert(key, Arc::clone(&client_config));
        Ok(client_config)
    }

    /// The QUIC TLS configuration of a Hysteria or HTTP/3 dial: Xray's
    /// ChromeParrot ClientHello when `chrome_parrot` is set, as Xray sends it
    /// unless `quicParams.disableChromeParrot`, else the unshaped one.
    pub(crate) fn h3_client_config_for(
        &self,
        config: &TlsClientConfig,
        alpn: &[u8],
        chrome_parrot: bool,
    ) -> Result<Arc<ClientConfig>, TransportError> {
        if chrome_parrot {
            self.chrome_quic_client_config_for(config, alpn)
        } else {
            self.quic_client_config_for(config, alpn)
        }
    }

    /// Builds the TLS 1.3 configuration of a ChromeParrot QUIC client for one
    /// application protocol: uTLS's Chrome QUIC ClientHello on the connector's
    /// trust policy, without resumption or 0-RTT.
    pub(crate) fn chrome_quic_client_config_for(
        &self,
        config: &TlsClientConfig,
        alpn: &[u8],
    ) -> Result<Arc<ClientConfig>, TransportError> {
        if matches!(&*self.source, ConfigSource::Pinned(_)) {
            return self.quic_client_config_for(config, alpn);
        }
        let key = QuicClientConfigKey::Chrome {
            allow_insecure: config.allow_insecure,
            pinned_peer_cert_sha256: config.pinned_peer_cert_sha256.clone(),
            verify_peer_cert_by_name: config.verify_peer_cert_by_name.clone(),
            alpn: alpn.to_vec(),
        };
        let mut configs = self
            .quic_configs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(cached) = configs.get(&key) {
            return Ok(Arc::clone(cached));
        }
        let client_config = chrome_quic_rustls_config(
            config.allow_insecure,
            &config.pinned_peer_cert_sha256,
            &config.verify_peer_cert_by_name,
            alpn,
            crate::chrome_parrot::ChromeQuicHello::default(),
        )?;
        validate_quic_client_config(&client_config)?;
        let client_config = Arc::new(client_config);
        configs.insert(key, Arc::clone(&client_config));
        Ok(client_config)
    }

    fn client_config_for_policy(
        &self,
        config: &TlsClientConfig,
        alpn_policy: TlsAlpnPolicy,
    ) -> Result<Arc<ClientConfig>, TransportError> {
        match &*self.source {
            ConfigSource::Pinned(pinned) => {
                reject_custom_verification_with_prebuilt_config(config)?;
                Ok(Arc::clone(pinned))
            }
            ConfigSource::Cached(configs) => {
                let key = ClientConfigKey {
                    allow_insecure: config.allow_insecure,
                    pinned_peer_cert_sha256: config.pinned_peer_cert_sha256.clone(),
                    verify_peer_cert_by_name: config.verify_peer_cert_by_name.clone(),
                    alpn: config.alpn.clone(),
                    fingerprint: config.fingerprint.clone(),
                    ech_config_list: config.ech_config_list.clone(),
                    alpn_policy,
                };

                let mut configs = configs
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(cached) = configs.get(&key) {
                    return Ok(Arc::clone(cached));
                }

                let client_config = Arc::new(build_client_config(config, alpn_policy)?);
                configs.insert(key, Arc::clone(&client_config));

                Ok(client_config)
            }
        }
    }

    pub async fn connect_stream(
        &self,
        stream: BoxedTransportStream,
        config: &TlsClientConfig,
    ) -> Result<BoxedTransportStream, TransportError> {
        let server_name = tls_server_name(config)?;
        self.connect_stream_with_server_name(stream, config, server_name, TlsAlpnPolicy::Raw)
            .await
    }

    pub(crate) fn prepare_stream(
        &self,
        config: &TlsClientConfig,
        alpn_policy: TlsAlpnPolicy,
    ) -> Result<PreparedTlsStream, TransportError> {
        Ok(PreparedTlsStream {
            client_config: self.client_config_for_policy(config, alpn_policy)?,
            server_name: tls_server_name(config)?,
        })
    }

    pub(crate) async fn connect_prepared_stream(
        &self,
        stream: BoxedTransportStream,
        prepared: PreparedTlsStream,
    ) -> Result<BoxedTransportStream, TransportError> {
        let stream = TokioTlsConnector::from(prepared.client_config)
            .connect(prepared.server_name, stream)
            .await
            .map_err(TransportError::Tls)?;

        Ok(Box::new(stream))
    }

    /// [`connect_prepared_stream`](Self::connect_prepared_stream) /
    /// [`connect_prepared_penetrating_stream`](Self::connect_prepared_penetrating_stream),
    /// chosen by the ALPN policy, over a borrowed prepared handshake so
    /// a caller can retry the same handshake on another candidate: the
    /// raw policy hands the session to VLESS (Vision-unwrappable), the
    /// HTTP policies take the plain TLS stream.
    pub(crate) async fn connect_prepared_with_policy(
        &self,
        stream: BoxedTransportStream,
        prepared: &PreparedTlsStream,
        alpn_policy: TlsAlpnPolicy,
    ) -> Result<BoxedTransportStream, TransportError> {
        match alpn_policy {
            TlsAlpnPolicy::Raw => {
                self.connect_prepared_penetrating_stream(stream, prepared.cloned())
                    .await
            }
            TlsAlpnPolicy::HttpClient | TlsAlpnPolicy::Http1Upgrade | TlsAlpnPolicy::Http2 => {
                self.connect_prepared_stream(stream, prepared.cloned())
                    .await
            }
        }
    }

    /// [`connect_prepared_stream`](Self::connect_prepared_stream), with the
    /// application protocol the server picked, as an HTTP client that
    /// speaks what the server chose needs it.
    pub(crate) async fn connect_prepared_stream_with_alpn(
        &self,
        stream: BoxedTransportStream,
        prepared: PreparedTlsStream,
    ) -> Result<(BoxedTransportStream, Option<Vec<u8>>), TransportError> {
        let stream = TokioTlsConnector::from(prepared.client_config)
            .connect(prepared.server_name, stream)
            .await
            .map_err(TransportError::Tls)?;
        let alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        Ok((Box::new(stream), alpn))
    }

    /// The QUIC TLS configuration for a WARP dial: the connector's own for
    /// `config` and `alpn`, with the device's certificate and the endpoint
    /// check of [`WarpTls`].
    pub(crate) fn warp_quic_client_config(
        &self,
        config: &TlsClientConfig,
        alpn: &[u8],
        warp: &WarpTls,
    ) -> Result<Arc<ClientConfig>, TransportError> {
        let mut client = (*self.quic_client_config_for(config, alpn)?).clone();
        warp.apply(&mut client, config)?;
        Ok(Arc::new(client))
    }

    /// Completes a WARP TLS handshake on a TCP carrier, shaped as `config`
    /// asks, and returns the stream with the protocol its ALPN picked.
    pub async fn connect_warp_stream(
        &self,
        stream: BoxedTransportStream,
        config: &TlsClientConfig,
        warp: &WarpTls,
    ) -> Result<(BoxedTransportStream, Option<Vec<u8>>), TransportError> {
        let mut client = (*self.client_config_for_policy(config, TlsAlpnPolicy::Raw)?).clone();
        warp.apply(&mut client, config)?;
        let stream = TokioTlsConnector::from(Arc::new(client))
            .connect(tls_server_name(config)?, stream)
            .await
            .map_err(TransportError::Tls)?;
        let alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        Ok((Box::new(stream), alpn))
    }

    /// Completes the handshake on a carrier that Vision may unwrap.
    ///
    /// Once a direction switches to direct mode, Xray-core's Vision reads and
    /// writes the connection under the TLS session (`tls.Conn.NetConn()`),
    /// for plain TLS exactly as for REALITY. The returned stream therefore
    /// wraps its carrier the way REALITY wraps its socket: reads stay aligned
    /// to TLS record boundaries, so the cleartext that follows the last
    /// downlink record never lands in the rustls deframer, until a direct
    /// read takes the carrier over or the consumer releases the alignment.
    pub(crate) async fn connect_prepared_penetrating_stream(
        &self,
        stream: BoxedTransportStream,
        prepared: PreparedTlsStream,
    ) -> Result<BoxedTransportStream, TransportError> {
        let stream = TokioTlsConnector::from(prepared.client_config)
            .connect(prepared.server_name, CapturedStream::new(stream, None))
            .await
            .map_err(TransportError::Tls)?;

        Ok(Box::new(PenetratingTlsStream::new(stream)))
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &TlsClientConfig,
    ) -> Result<BoxedTransportStream, TransportError> {
        let server_name = tls_server_name(config)?;

        let addr = match &target.addr {
            TargetAddr::Ip(ip) => SocketAddr::new(*ip, target.port),
            TargetAddr::Domain(domain) => return Err(TransportError::NeedsDns(domain.clone())),
        };

        let stream = connect_tcp_stream(addr, self.socket_protector.as_deref()).await?;
        self.connect_stream_with_server_name(
            Box::new(stream),
            config,
            server_name,
            TlsAlpnPolicy::Raw,
        )
        .await
    }

    /// Connects one resolved address without discarding IPv6 scope or flow metadata.
    pub async fn connect_socket_addr(
        &self,
        addr: SocketAddr,
        config: &TlsClientConfig,
    ) -> Result<BoxedTransportStream, TransportError> {
        let server_name = tls_server_name(config)?;
        let stream = connect_tcp_stream(addr, self.socket_protector.as_deref()).await?;
        self.connect_stream_with_server_name(
            Box::new(stream),
            config,
            server_name,
            TlsAlpnPolicy::Raw,
        )
        .await
    }

    /// Races raw TCP candidates, then performs exactly one TLS handshake on
    /// the winning stream.
    pub async fn connect_candidates(
        &self,
        candidates: &[SocketAddr],
        config: &TlsClientConfig,
        happy_eyeballs: &HappyEyeballsConfig,
    ) -> Result<BoxedTransportStream, TransportError> {
        // Validate SNI before opening any socket.
        let server_name = tls_server_name(config)?;
        let stream = connect_tcp_happy_eyeballs(
            candidates,
            self.socket_protector.as_deref(),
            happy_eyeballs,
        )
        .await?;

        self.connect_stream_with_server_name(
            Box::new(stream),
            config,
            server_name,
            TlsAlpnPolicy::Raw,
        )
        .await
    }

    async fn connect_stream_with_server_name(
        &self,
        stream: BoxedTransportStream,
        config: &TlsClientConfig,
        server_name: ServerName<'static>,
        alpn_policy: TlsAlpnPolicy,
    ) -> Result<BoxedTransportStream, TransportError> {
        let prepared = PreparedTlsStream {
            client_config: self.client_config_for_policy(config, alpn_policy)?,
            server_name,
        };
        self.connect_prepared_stream(stream, prepared).await
    }
}

fn tls_server_name(config: &TlsClientConfig) -> Result<ServerName<'static>, TransportError> {
    parse_tls_server_name(&config.server_name)
}

pub(crate) fn parse_tls_server_name(
    server_name: &str,
) -> Result<ServerName<'static>, TransportError> {
    ServerName::try_from(server_name.to_owned())
        .map_err(|_| TransportError::InvalidTlsServerName(server_name.to_owned()))
}

/// Builds one `rustls::ClientConfig` for a (fingerprint, ALPN policy, trust
/// policy) triple.
///
/// * Shaped: aws-lc-rs provider, the profile's versions (TLS-1.2-era
///   profiles are TLS 1.2-only, as uTLS caps them there), a
///   [`UtlsClientHelloCustomizer`], no session resumption, and ALPN from
///   the profile unless the policy overrides it.
/// * Unshaped (`None` / `unsafe`): ring provider, TLS 1.3 + 1.2, the
///   configured ALPN list per the policy, resumption as configured.
fn build_client_config(
    config: &TlsClientConfig,
    alpn_policy: TlsAlpnPolicy,
) -> Result<ClientConfig, TransportError> {
    let shaped = shaping_profile(config.fingerprint.as_deref())?;
    let Some((fingerprint, profile)) = shaped else {
        // Unshaped: the stack's own ClientHello on ring, resumption kept
        // unless `enableSessionResumption` says otherwise.
        let mut client_config = client_config_with_provider(
            Arc::new(unshaped_provider(
                &config.cipher_suites,
                &config.curve_preferences,
            )),
            config.allow_insecure,
            &config.pinned_peer_cert_sha256,
            &config.verify_peer_cert_by_name,
            &[&rustls::version::TLS13, &rustls::version::TLS12],
        )?;
        if config.enable_session_resumption == Some(false) {
            client_config.resumption = Resumption::disabled();
        }
        client_config.alpn_protocols =
            unshaped_alpn_protocols(&config.alpn, alpn_policy).into_iter().collect();
        return Ok(client_config);
    };

    // A profile offering no suite this build implements cannot complete a
    // handshake with any server pick. Refuse before the handshake: the TCP
    // socket is still opened by the caller, but no ClientHello is sent.
    if !profile
        .cipher_suites
        .iter()
        .any(|suite| NEGOTIABLE_CIPHER_SUITES.contains(suite))
    {
        return Err(TransportError::UnnegotiableTlsFingerprint(
            fingerprint.to_owned(),
        ));
    }

    let versions: &[&SupportedProtocolVersion] = if profile_offers_tls13(profile) {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    } else {
        // A TLS-1.2-era hello that never mentions TLS 1.3 must not offer
        // it: the server would answer TLS 1.2 with the RFC 8446 downgrade
        // sentinel and the client would have to treat that as an attack.
        &[&rustls::version::TLS12]
    };
    let mut client_config = client_config_with_provider(
        Arc::new(shaping_crypto_provider()),
        config.allow_insecure,
        &config.pinned_peer_cert_sha256,
        &config.verify_peer_cert_by_name,
        versions,
    )?;
    // The profile, not the configured list, decides the offered ALPN; the
    // policy overrides it only in the cases Xray rebuilds the hello for,
    // and the customizer applies that override to the hello itself. This
    // list is what the hello advertises in the common case, and a superset
    // of it when the policy overrides — the server can only pick from what
    // was offered — so `check_selected_alpn` stays on and a server pick
    // outside the profile is still rejected.
    client_config.alpn_protocols = profile
        .alpn_protocols
        .iter()
        .map(|protocol| protocol.to_vec())
        .collect();
    // A shaped handshake never resumes a session: a resumed ClientHello
    // would carry `pre_shared_key` outside the profile's shape. That
    // holds even when `enableSessionResumption` is true (see
    // `TlsClientConfig::enable_session_resumption`); the flag is only
    // honoured on the unshaped path above.
    client_config.resumption = Resumption::disabled();
    client_config.client_hello_customizer = Some(Arc::new(UtlsClientHelloCustomizer::new(
        profile,
        &config.alpn,
        alpn_policy,
        false,
    )));
    Ok(client_config)
}

/// The unshaped path's ring provider with `tlsSettings.cipherSuites` and
/// `tlsSettings.curvePreferences` applied (previously parsed but never
/// reached the handshake).
///
/// Semantics follow Go's crypto/tls, which Xray configures from the same
/// fields: `cipherSuites` restricts the TLS 1.2 suites only (TLS 1.3
/// suites are not configurable in Go and stay on); `curvePreferences`
/// selects and orders the key-exchange groups. Unknown names are
/// skipped; a list that matches nothing leaves the provider default, so a
/// typo can never produce a provider that cannot handshake at all.
pub(crate) fn unshaped_provider(
    cipher_suites: &[String],
    curve_preferences: &[String],
) -> CryptoProvider {
    let mut provider = crypto::ring::default_provider();
    let wanted_suites: Vec<String> = cipher_suites
        .iter()
        .map(|name| normalize_tls_name(name))
        .filter(|name| !name.is_empty())
        .collect();
    if !wanted_suites.is_empty() {
        let tls12_selected: Vec<_> = provider
            .cipher_suites
            .iter()
            .copied()
            .filter(|suite| matches!(suite, rustls::SupportedCipherSuite::Tls12(_)))
            .filter(|suite| {
                let name = normalize_tls_name(&format!("{:?}", suite.suite()));
                wanted_suites.contains(&name)
            })
            .collect();
        if !tls12_selected.is_empty() {
            provider.cipher_suites.retain(|suite| {
                matches!(suite, rustls::SupportedCipherSuite::Tls13(_))
                    || tls12_selected.contains(suite)
            });
        }
    }
    let mut groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = Vec::new();
    for name in curve_preferences {
        let Some(wanted) = named_group_for(name) else {
            continue;
        };
        if let Some(group) = provider
            .kx_groups
            .iter()
            .find(|group| group.name() == wanted)
        {
            if !groups.iter().any(|g| g.name() == wanted) {
                groups.push(*group);
            }
        }
    }
    if !groups.is_empty() {
        provider.kx_groups = groups;
    }
    provider
}

/// Upper-case, no separators: `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`,
/// `tls-ecdhe-rsa-with-aes-128-gcm-sha256` and rustls' Debug spelling
/// compare equal. TLS 1.3 names (`TLS_AES_128_GCM_SHA256` in Go,
/// `TLS13_AES_128_GCM_SHA256` in rustls) normalise to the same key.
fn normalize_tls_name(name: &str) -> String {
    let upper: String = name
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let mut key = upper.replacen("TLS13", "TLS", 1);
    // Go also spells the ChaCha suites without the trailing hash.
    if key.ends_with("POLY1305") {
        key.push_str("SHA256");
    }
    key
}

/// Go curve names (as Xray accepts them) to rustls named groups.
fn named_group_for(name: &str) -> Option<rustls::NamedGroup> {
    match normalize_tls_name(name).as_str() {
        "X25519" => Some(rustls::NamedGroup::X25519),
        "CURVEP256" | "P256" | "SECP256R1" => Some(rustls::NamedGroup::secp256r1),
        "CURVEP384" | "P384" | "SECP384R1" => Some(rustls::NamedGroup::secp384r1),
        "CURVEP521" | "P521" | "SECP521R1" => Some(rustls::NamedGroup::secp521r1),
        "X25519MLKEM768" => Some(rustls::NamedGroup::X25519MLKEM768),
        _ => None,
    }
}

fn reject_custom_verification_with_prebuilt_config(
    config: &TlsClientConfig,
) -> Result<(), TransportError> {
    if !config.pinned_peer_cert_sha256.is_empty() || !config.verify_peer_cert_by_name.is_empty() {
        return Err(TransportError::TlsConfig(
            "a prebuilt TLS config cannot carry certificate pins or verification names"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Builds a `rustls::ClientConfig` on one crypto provider with the
/// connector's trust policy: web PKI roots by default, a custom verifier
/// when pins, verification names or `allowInsecure` replace it.
fn client_config_with_provider(
    provider: Arc<CryptoProvider>,
    allow_insecure: bool,
    pinned_peer_cert_sha256: &[[u8; 32]],
    verify_peer_cert_by_name: &[String],
    versions: &[&'static SupportedProtocolVersion],
) -> Result<ClientConfig, TransportError> {
    let needs_custom_verifier =
        allow_insecure || !pinned_peer_cert_sha256.is_empty() || !verify_peer_cert_by_name.is_empty();
    if needs_custom_verifier {
        let verifier = Arc::new(PinnedVerifier::new(
            provider.clone(),
            allow_insecure,
            pinned_peer_cert_sha256.to_vec(),
            verify_peer_cert_by_name.to_vec(),
        )?);
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|error| TransportError::TlsConfig(error.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        Ok(config)
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|error| TransportError::TlsConfig(error.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(config)
    }
}

/// The provider every uTLS-shaped handshake runs on.
///
/// aws-lc-rs rather than the *ring* an unshaped hello keeps: current profiles
/// plan post-quantum key shares — X25519MLKEM768 and X25519Kyber768Draft00 —
/// that *ring* does not implement, and rustls refuses a planned key share whose
/// group its provider lacks. It is also what REALITY already uses.
///
/// The kx group list mirrors `reality_rustls::reality_crypto_provider`: every
/// key exchange group a fingerprint profile can name, post-quantum ones first.
fn shaping_crypto_provider() -> CryptoProvider {
    let mut provider = crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        crypto::aws_lc_rs::kx_group::X25519KYBER768DRAFT00,
        crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        crypto::aws_lc_rs::kx_group::X25519,
        crypto::aws_lc_rs::kx_group::SECP256R1,
        crypto::aws_lc_rs::kx_group::SECP384R1,
    ];
    provider
}

fn validate_quic_client_config(client_config: &ClientConfig) -> Result<(), TransportError> {
    let mut probe = client_config.clone();
    probe.resumption = Resumption::disabled();
    let server_name = parse_tls_server_name("quic-preflight.invalid")?;
    rustls::quic::ClientConnection::new(
        Arc::new(probe),
        rustls::quic::Version::V1,
        server_name,
        Vec::new(),
    )
    .map(|_| ())
    .map_err(|error| TransportError::TlsConfig(error.to_string()))
}

pub(crate) fn chrome_quic_rustls_config(
    allow_insecure: bool,
    pinned_peer_cert_sha256: &[[u8; 32]],
    verify_peer_cert_by_name: &[String],
    alpn: &[u8],
    hello: crate::chrome_parrot::ChromeQuicHello,
) -> Result<ClientConfig, TransportError> {
    let mut client_config = client_config_with_provider(
        Arc::new(shaping_crypto_provider()),
        allow_insecure,
        pinned_peer_cert_sha256,
        verify_peer_cert_by_name,
        &[&rustls::version::TLS13],
    )?;
    client_config.alpn_protocols = vec![alpn.to_vec()];
    client_config.resumption = Resumption::disabled();
    client_config.enable_early_data = false;
    crate::chrome_parrot::retain_brotli(&mut client_config.cert_decompressors);
    client_config.client_hello_customizer = Some(Arc::new(hello));
    Ok(client_config)
}

/// Certificate verification with Xray's trust policy on top of Web PKI.
///
/// * `allow_insecure`: accept any leaf (handshake signatures are still
///   checked by the delegated signature methods).
/// * A pinned leaf SHA-256 accepts that leaf directly.
/// * A pinned presented CA becomes the sole trust anchor: the chain is
///   re-verified against a verifier built from that CA alone, so time and
///   server name are still checked.
/// * A verification name is tried in place of the SNI name; verification
///   succeeds when any name matches.
#[derive(Debug)]
struct PinnedVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    provider: Arc<CryptoProvider>,
    allow_insecure: bool,
    pinned_peer_cert_sha256: Vec<[u8; 32]>,
    verify_peer_cert_by_name: Vec<String>,
}

impl PinnedVerifier {
    fn new(
        provider: Arc<CryptoProvider>,
        allow_insecure: bool,
        pinned_peer_cert_sha256: Vec<[u8; 32]>,
        verify_peer_cert_by_name: Vec<String>,
    ) -> Result<Self, TransportError> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let inner = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|error| TransportError::TlsConfig(error.to_string()))?;
        Ok(Self {
            inner,
            provider,
            allow_insecure,
            pinned_peer_cert_sha256,
            verify_peer_cert_by_name,
        })
    }

    fn leaf_sha256(end_entity: &CertificateDer<'_>) -> [u8; 32] {
        Sha256::digest(end_entity.as_ref()).into()
    }
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if self.allow_insecure {
            return Ok(ServerCertVerified::assertion());
        }
        if self
            .pinned_peer_cert_sha256
            .contains(&Self::leaf_sha256(end_entity))
        {
            return Ok(ServerCertVerified::assertion());
        }
        // A pinned presented CA is the sole trust anchor.
        for candidate in intermediates {
            if self
                .pinned_peer_cert_sha256
                .contains(&Self::leaf_sha256(candidate))
            {
                let mut roots = rustls::RootCertStore::empty();
                roots
                    .add(CertificateDer::from(candidate.as_ref().to_vec()))
                    .map_err(|_| RustlsError::General("pinned CA is not a valid root".into()))?;
                let verifier = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
                    .build()
                    .map_err(|_| RustlsError::General("pinned CA verifier failed".into()))?;
                return verifier.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                );
            }
        }
        // Alternative verification names, tried in place of the SNI name.
        if !self.verify_peer_cert_by_name.is_empty() {
            for name in &self.verify_peer_cert_by_name {
                if let Ok(alternate) = ServerName::try_from(name.clone()) {
                    if self
                        .inner
                        .verify_server_cert(end_entity, intermediates, &alternate, ocsp_response, now)
                        .is_ok()
                    {
                        return Ok(ServerCertVerified::assertion());
                    }
                }
            }
            return Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            ));
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// TLS that Vision never unwraps: the session under an HTTP-based stream
/// transport, where Vision requires VLESS encryption and its Direct command
/// removes only that layer, and the sessions `TlsConnector` dials for DNS and
/// probes. Direct I/O therefore stays inside the session. The raw transport's
/// TLS, which Vision does unwrap, is a `PenetratingTlsStream`.
impl crate::TransportStream for tokio_rustls::client::TlsStream<BoxedTransportStream> {
    fn poll_read_direct(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        output: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        input: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

/// Cloudflare WARP's side of one TLS handshake, as Xray-core's `useWarp`
/// sets it up: the device's certificate for any request, and the endpoint's
/// key to find in its certificate.
pub struct WarpTls {
    certified: Arc<rustls::sign::CertifiedKey>,
    endpoint_spki: Vec<u8>,
}

impl std::fmt::Debug for WarpTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarpTls").finish_non_exhaustive()
    }
}

impl WarpTls {
    pub(crate) fn new(certified: Arc<rustls::sign::CertifiedKey>, endpoint_spki: Vec<u8>) -> Self {
        Self {
            certified,
            endpoint_spki,
        }
    }

    /// Xray's `useWarp` on a TLS configuration: the certificate always
    /// goes out, and unless pins, verification names or allowInsecure
    /// already replace verification, the endpoint is checked by its key
    /// alone. A WARP session is never resumed: its client certificate is
    /// part of it.
    fn apply(&self, client: &mut ClientConfig, config: &TlsClientConfig) -> Result<(), TransportError> {
        client.client_auth_cert_resolver =
            Arc::new(WarpClientCertificate(Arc::clone(&self.certified)));
        client.resumption = Resumption::disabled();
        if !config.allow_insecure
            && config.pinned_peer_cert_sha256.is_empty()
            && config.verify_peer_cert_by_name.is_empty()
        {
            let verifier = WarpEndpointVerification::new(self.endpoint_spki.clone())?;
            client
                .dangerous()
                .set_certificate_verifier(Arc::new(verifier));
        }
        Ok(())
    }
}

#[derive(Debug)]
struct WarpClientCertificate(Arc<rustls::sign::CertifiedKey>);

impl rustls::client::ResolvesClientCert for WarpClientCertificate {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Xray's WARP `VerifyPeerCertificate`: the leaf must carry the configured
/// key; chain, name and dates are not looked at. The handshake signatures
/// are still checked against that key, through a Web PKI verifier whose
/// chain check is never consulted.
#[derive(Debug)]
struct WarpEndpointVerification {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    spki: Vec<u8>,
}

impl WarpEndpointVerification {
    fn new(spki: Vec<u8>) -> Result<Self, TransportError> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let inner = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|error| TransportError::TlsConfig(error.to_string()))?;
        Ok(Self { inner, spki })
    }
}

impl ServerCertVerifier for WarpEndpointVerification {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let (_, certificate) = X509Certificate::from_der(end_entity.as_ref())
            .map_err(|_| RustlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        // Compare the leaf's public key bytes with the endpoint key: the
        // SPKI the endpoint was configured with is the DER of the same
        // subjectPublicKeyInfo, whose key bytes are the identity.
        let public_key = certificate.public_key().subject_public_key.data.as_ref();
        if public_key == self.spki.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Captures the first ClientHello a `rustls::client::ClientConnection`
/// emits, for [`plain_tls_client_hello_bytes`].
#[derive(Debug)]
struct HelloCapture {
    captured: Mutex<Option<Vec<u8>>>,
}

impl HelloCapture {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            captured: Mutex::new(None),
        })
    }

    fn take(&self) -> Option<Vec<u8>> {
        self.captured
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }
}

impl rustls::client::CapturesClientHello for HelloCapture {
    fn capture_client_hello(&self, bytes: &[u8]) -> Result<(), RustlsError> {
        let mut slot = self
            .captured
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slot.is_none() {
            *slot = Some(bytes.to_vec());
        }
        Ok(())
    }
}

/// A [`ClientHelloCustomizer`] that adds hello capture to the shaping
/// customizer's plan (or to the stock hello when unshaped).
#[derive(Debug)]
struct CapturingCustomizer {
    inner: Option<UtlsClientHelloCustomizer>,
    capture: Arc<HelloCapture>,
}

impl ClientHelloCustomizer for CapturingCustomizer {
    fn build_client_hello_plan(
        &self,
        context: rustls::client::ClientHelloContext<'_>,
    ) -> Result<Option<rustls::client::ClientHelloPlan>, RustlsError> {
        let mut plan = match &self.inner {
            Some(inner) => inner.build_client_hello_plan(context)?,
            None => None,
        };
        // Clone the concrete Arc first, then coerce at the binding:
        // `Arc::clone` infers its type from the annotation and rejects
        // the concrete argument. `with_capture` takes the Arc by value.
        let capture: Arc<dyn rustls::client::CapturesClientHello> = self.capture.clone();
        let plan = match plan.take() {
            Some(plan) => plan.with_capture(capture),
            None => rustls::client::ClientHelloPlan::new().with_capture(capture),
        };
        Ok(Some(plan))
    }
}

/// Builds the ClientHello `config` would send, without opening a socket.
///
/// Used by the REALITY preparation path and by the shaping oracle tests:
/// the returned bytes are the TLS handshake ClientHello (no record header),
/// exactly as [`crate::reality`] parses them.
pub fn plain_tls_client_hello_bytes(config: &TlsClientConfig) -> Result<Vec<u8>, TransportError> {
    let server_name = tls_server_name(config)?;
    let capture = HelloCapture::new();
    let shaped = shaping_profile(config.fingerprint.as_deref())?;
    let inner = match shaped {
        Some((_, profile)) => Some(UtlsClientHelloCustomizer::new(
            profile,
            &config.alpn,
            TlsAlpnPolicy::Raw,
            false,
        )),
        None => None,
    };
    let mut client_config = build_client_config(config, TlsAlpnPolicy::Raw)?;
    client_config.client_hello_customizer = Some(Arc::new(CapturingCustomizer {
        inner,
        capture: Arc::clone(&capture),
    }));
    // Drive the handshake far enough to emit the first flight, then read
    // the captured hello. `ClientConnection::new` prepares the flight;
    // `write_tls` emits it.
    let mut connection = rustls::client::ClientConnection::new(Arc::new(client_config), server_name)
        .map_err(|error| TransportError::TlsConfig(error.to_string()))?;
    let mut flight = Vec::new();
    let _ = connection.write_tls(&mut flight);
    if let Some(hello) = capture.take() {
        return Ok(hello);
    }
    // No capture fired (stock path): the first TLS record of the flight is
    // the ClientHello. Strip its 5-byte record header.
    if flight.len() > 5 && flight[0] == 0x16 {
        let len = u16::from_be_bytes([flight[3], flight[4]]) as usize;
        let end = 5usize.saturating_add(len).min(flight.len());
        return Ok(flight[5..end].to_vec());
    }
    Err(TransportError::TlsConfig(
        "could not capture a ClientHello from the TLS config".to_owned(),
    ))
}

#[cfg(test)]
mod tls_knob_tests {
    use super::*;

    #[test]
    fn cipher_suites_restrict_tls12_only() {
        let p = unshaped_provider(&["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_owned()], &[]);
        let tls12: Vec<_> = p
            .cipher_suites
            .iter()
            .filter(|s| matches!(s, rustls::SupportedCipherSuite::Tls12(_)))
            .collect();
        assert_eq!(tls12.len(), 1);
        assert!(p
            .cipher_suites
            .iter()
            .any(|s| matches!(s, rustls::SupportedCipherSuite::Tls13(_))));
    }

    #[test]
    fn unknown_names_keep_defaults() {
        let base = crypto::ring::default_provider();
        let p = unshaped_provider(&["NOPE".to_owned()], &["NOPE".to_owned()]);
        assert_eq!(p.cipher_suites.len(), base.cipher_suites.len());
        assert_eq!(p.kx_groups.len(), base.kx_groups.len());
    }

    #[test]
    fn curve_preferences_select_and_order() {
        let p = unshaped_provider(&[], &["CurveP256".to_owned(), "X25519".to_owned()]);
        let names: Vec<_> = p.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            names,
            vec![rustls::NamedGroup::secp256r1, rustls::NamedGroup::X25519]
        );
    }
}

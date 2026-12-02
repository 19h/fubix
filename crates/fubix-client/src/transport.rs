//! Talking to the service.
//!
//! The client is written against a [`Transport`] trait rather than an HTTP
//! client, for three reasons that are all requirements rather than preferences:
//!
//! * §18.2 makes the network profile a first-class product state — direct HTTPS,
//!   an onion service, or an OHTTP relay — and the client must be able to say
//!   which one is in force. A transport object is where that fact lives.
//! * Tests must be able to run the whole protocol without a socket, so that a
//!   protocol regression fails in milliseconds rather than in a fixture.
//! * The hardened profile (§19.2) needs an explicit network allowlist, which is a
//!   property of the transport and not of the protocol.
//!
//! Every request body is padded to a length class before it leaves, and every
//! response is unpadded on arrival (§16.1, §20.3).

use core::fmt;
use core::future::Future;
use core::pin::Pin;

use fubix_proto::codec::{Decode, Encode};
use fubix_proto::padding::{self, Profile};
use fubix_proto::wire::{self, ResponseKind};

/// A boxed future, so that a transport can be used behind `Arc<dyn Transport>`.
///
/// `Send` is required off the web and absent on it. A browser's futures are
/// bound to one thread by construction, so demanding `Send` there would exclude
/// the only transport a browser has; demanding it everywhere else keeps the
/// native client usable from a multi-threaded runtime.
#[cfg(not(target_family = "wasm"))]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A boxed future, so that a transport can be used behind `Arc<dyn Transport>`.
#[cfg(target_family = "wasm")]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// The padding profile used for transport frames, matching the server.
pub const FRAME_PROFILE: Profile = Profile::PowerOfTwo;

/// Maximum padded response frame size accepted from the network.
#[cfg(not(target_family = "wasm"))]
const MAX_RESPONSE_BYTES: usize = fubix_proto::padding::MAX_PAYLOAD + 4;

/// Parsed and validated service origin.
#[cfg(not(target_family = "wasm"))]
struct ParsedOrigin {
    normalized: String,
    is_loopback: bool,
    is_onion: bool,
    is_plain_http: bool,
}

#[cfg(not(target_family = "wasm"))]
fn parse_and_validate_origin(raw: &str) -> Result<ParsedOrigin, TransportError> {
    let parsed = url::Url::parse(raw)
        .map_err(|_| TransportError::Config("origin must be a valid http or https URL"))?;
    let is_plain_http = match parsed.scheme() {
        "https" => false,
        "http" => true,
        _ => {
            return Err(TransportError::Config(
                "origin must be an http or https URL",
            ));
        }
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(TransportError::Config(
            "origin must not contain userinfo credentials",
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(TransportError::Config(
            "origin must not contain a query string or fragment",
        ));
    }
    if !parsed.path().is_empty() && parsed.path() != "/" {
        return Err(TransportError::Config(
            "origin must not contain a path prefix",
        ));
    }
    let host = parsed
        .host()
        .ok_or(TransportError::Config("origin must include a host"))?;
    let is_loopback = match &host {
        url::Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        url::Host::Ipv4(addr) => addr.is_loopback(),
        url::Host::Ipv6(addr) => addr.is_loopback(),
    };
    let is_onion = match &host {
        url::Host::Domain(domain) => domain
            .rsplit_once('.')
            .is_some_and(|(label, tld)| !label.is_empty() && tld.eq_ignore_ascii_case("onion")),
        url::Host::Ipv4(_) | url::Host::Ipv6(_) => false,
    };
    if is_plain_http && !is_onion && !is_loopback {
        // Plain HTTP to a clearnet host would expose every request body, and
        // request bodies carry locators. There are exactly two exceptions,
        // and both are cases where TLS would add nothing: an onion service,
        // which supplies its own authenticated encrypted transport, and the
        // loopback interface, where the traffic never reaches a network.
        return Err(TransportError::Config(
            "plain HTTP is permitted only for onion addresses and loopback",
        ));
    }
    let normalized = parsed.origin().ascii_serialization();
    Ok(ParsedOrigin {
        normalized,
        is_loopback,
        is_onion,
        is_plain_http,
    })
}

/// A transport failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// The request could not be sent, or no response arrived.
    #[error("the service could not be reached: {0}")]
    Unreachable(String),
    /// The service answered with an HTTP-level error.
    #[error("the service returned status {0}")]
    Status(u16),
    /// The response was not a well-formed protocol frame.
    #[error("the service returned a malformed response")]
    Malformed,
    /// The request exceeded a protocol limit before it was sent.
    #[error("the request exceeds a protocol limit")]
    TooLarge,
    /// The transport is configured in a way that cannot deliver the requested
    /// network profile.
    #[error("transport configuration is unusable: {0}")]
    Config(&'static str),
}

/// How the client reaches the service, as the interface must state it (§18.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetworkProfile {
    /// Direct HTTPS. The origin and its infrastructure observe the source
    /// address and the access timing. No anonymity is claimed.
    Direct,
    /// An onion service. The destination service does not receive the client's
    /// source address. The client's local network and its guard relationship
    /// remain metadata, and a sufficiently broad observer may attempt
    /// correlation — §5.2.10 requires naming *from whom* the address is hidden.
    Onion,
    /// A SOCKS proxy, typically Tor. The same statement as [`Self::Onion`]
    /// applies to the destination, plus an exit relay that sees the destination.
    Socks,
    /// An Oblivious HTTP relay. The relay sees the client's transport identity
    /// but not the request; the gateway sees the request but not the client.
    /// This holds only while relay and gateway do not collude (`R-NET-02`).
    ObliviousHttp,
    /// An in-process transport, used by tests.
    InProcess,
}

impl NetworkProfile {
    /// A one-line statement of what this profile does and does not hide.
    pub const fn statement(self) -> &'static str {
        match self {
            Self::Direct => {
                "direct connection: the service and its infrastructure see your address and timing"
            }
            Self::Onion => {
                "onion service: the service does not see your address; your local network and \
                 guard relationship remain visible to them"
            }
            Self::Socks => {
                "via a SOCKS proxy: the service does not see your address; the proxy and the \
                 exit relay see where you are going"
            }
            Self::ObliviousHttp => {
                "oblivious HTTP: the relay sees you but not the request, the gateway sees the \
                 request but not you — while they do not collude"
            }
            Self::InProcess => "in-process: no network is involved",
        }
    }

    /// Whether the destination learns the client's source address.
    pub const fn hides_source_address(self) -> bool {
        matches!(
            self,
            Self::Onion | Self::Socks | Self::ObliviousHttp | Self::InProcess
        )
    }
}

/// Something that can carry a padded request body to an endpoint and back.
#[cfg(not(target_family = "wasm"))]
pub trait Transport: Send + Sync + fmt::Debug {
    /// Sends `body` to `path` and returns the response body.
    fn send<'a>(
        &'a self,
        path: &'a str,
        body: Vec<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>>;

    /// The network profile this transport provides.
    fn profile(&self) -> NetworkProfile;

    /// The origin this transport talks to, for display.
    fn origin(&self) -> &'_ str;
}

/// Something that can carry a padded request body to an endpoint and back.
#[cfg(target_family = "wasm")]
pub trait Transport: fmt::Debug {
    /// Sends `body` to `path` and returns the response body.
    fn send<'a>(
        &'a self,
        path: &'a str,
        body: Vec<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>>;

    /// The network profile this transport provides.
    fn profile(&self) -> NetworkProfile;

    /// The origin this transport talks to, for display.
    fn origin(&self) -> &'_ str;
}

/// Encodes, pads, sends, unpads, and decodes one protocol exchange.
pub async fn exchange<Q: Encode, R: Decode>(
    transport: &dyn Transport,
    path: &str,
    request: &Q,
) -> Result<R, TransportError> {
    let framed = wire::frame(FRAME_PROFILE, request).map_err(|_| TransportError::TooLarge)?;
    let response = transport.send(path, framed).await?;
    let payload = padding::unpad(&response).map_err(|_| TransportError::Malformed)?;
    R::from_canonical(payload).map_err(|_| TransportError::Malformed)
}

/// Sends a request and decodes the standard object response.
pub async fn call<Q: Encode>(
    transport: &dyn Transport,
    path: &str,
    request: &Q,
) -> Result<ResponseKind, TransportError> {
    exchange(transport, path, request).await
}

/// Sends an already-canonical request without re-encoding it.
///
/// Crash-replayed mutations use this boundary so the bytes submitted after a
/// restart are exactly the bytes that were durably recorded before the first
/// attempt. Padding is deliberately regenerated: it is deterministic zero
/// framing and is not part of the signed/idempotency-bound request.
pub async fn call_canonical(
    transport: &dyn Transport,
    path: &str,
    request: &[u8],
) -> Result<ResponseKind, TransportError> {
    let framed = padding::pad(FRAME_PROFILE, request).map_err(|_| TransportError::TooLarge)?;
    let response = transport.send(path, framed).await?;
    let payload = padding::unpad(&response).map_err(|_| TransportError::Malformed)?;
    ResponseKind::from_canonical(payload).map_err(|_| TransportError::Malformed)
}

/// An HTTPS transport, optionally through a SOCKS proxy.
#[cfg(not(target_family = "wasm"))]
pub struct HttpTransport {
    client: reqwest::Client,
    origin: String,
    profile: NetworkProfile,
    max_retries: u32,
}

#[cfg(not(target_family = "wasm"))]
impl fmt::Debug for HttpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpTransport")
            .field("origin", &self.origin)
            .field("profile", &self.profile)
            .field("max_retries", &self.max_retries)
            .finish_non_exhaustive()
    }
}

/// How an [`HttpTransport`] is built.
#[cfg(not(target_family = "wasm"))]
#[derive(Debug, Clone)]
pub struct HttpConfig {
    /// The service origin, such as `https://drop.example`.
    pub origin: String,
    /// A SOCKS proxy to route through, such as `socks5h://127.0.0.1:9050` for Tor.
    ///
    /// The `socks5h` scheme is required rather than `socks5`: it resolves the
    /// destination name *at the proxy*, so an onion address is never leaked to a
    /// local DNS resolver.
    pub socks_proxy: Option<String>,
    /// Whole-request timeout.
    pub timeout: core::time::Duration,
    /// Connection timeout.
    pub connect_timeout: core::time::Duration,
    /// Per-read timeout for stalled response streams.
    pub read_timeout: core::time::Duration,
    /// Optional extra PEM-encoded root CA certificate for private deployments.
    pub ca_cert_pem: Option<Vec<u8>>,
    /// Maximum automatic retries for transient network errors or 429/502/503/504.
    pub max_retries: u32,
}

#[cfg(not(target_family = "wasm"))]
impl HttpConfig {
    /// A direct configuration against `origin`.
    pub fn new(origin: impl Into<String>) -> Self {
        Self {
            origin: origin.into(),
            socks_proxy: None,
            timeout: core::time::Duration::from_secs(30),
            connect_timeout: core::time::Duration::from_secs(10),
            read_timeout: core::time::Duration::from_secs(30),
            ca_cert_pem: None,
            max_retries: 2,
        }
    }

    /// Routes through a `socks5h://` proxy.
    #[must_use]
    pub fn through_socks(mut self, proxy: impl Into<String>) -> Self {
        self.socks_proxy = Some(proxy.into());
        self
    }

    /// Sets the whole-request timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: core::time::Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the connection timeout.
    #[must_use]
    pub const fn with_connect_timeout(mut self, timeout: core::time::Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Sets the read timeout.
    #[must_use]
    pub const fn with_read_timeout(mut self, timeout: core::time::Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    /// Adds a PEM-encoded root CA certificate to the trust store.
    #[must_use]
    pub fn with_ca_cert_pem(mut self, pem: Vec<u8>) -> Self {
        self.ca_cert_pem = Some(pem);
        self
    }

    /// Sets the maximum retry attempts for transient transport failures.
    #[must_use]
    pub const fn with_max_retries(mut self, retries: u32) -> Self {
        self.max_retries = retries;
        self
    }
}

#[cfg(not(target_family = "wasm"))]
impl HttpTransport {
    /// Builds a transport.
    pub fn new(config: &HttpConfig) -> Result<Self, TransportError> {
        // Ensure the ring TLS crypto provider is installed when reqwest uses
        // `rustls-no-provider`. Installing more than once is a harmless no-op.
        let _ = rustls::crypto::ring::default_provider().install_default();

        let parsed = parse_and_validate_origin(&config.origin)?;
        let _ = (parsed.is_loopback, parsed.is_plain_http);

        let mut builder = reqwest::Client::builder()
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .timeout(config.timeout)
            .connect_timeout(config.connect_timeout)
            .read_timeout(config.read_timeout)
            .redirect(reqwest::redirect::Policy::none())
            // No cookie store is enabled: cookies are ambient authority, which
            // has no role in a capability protocol, and a cookie jar is a
            // cross-request correlator the service is designed not to have.
            .user_agent(concat!("fubix/", env!("CARGO_PKG_VERSION")));

        if let Some(pem) = &config.ca_cert_pem {
            let certificate = reqwest::Certificate::from_pem(pem)
                .map_err(|_| TransportError::Config("custom CA certificate PEM is invalid"))?;
            builder = builder.add_root_certificate(certificate);
        }

        let profile = if let Some(proxy) = &config.socks_proxy {
            let proxy_url = url::Url::parse(proxy)
                .map_err(|_| TransportError::Config("SOCKS proxy address is not usable"))?;
            if proxy_url.scheme() != "socks5h" || proxy_url.host().is_none() {
                return Err(TransportError::Config(
                    "SOCKS proxy must use the socks5h:// scheme so DNS resolves at the proxy",
                ));
            }
            let proxy = reqwest::Proxy::all(proxy)
                .map_err(|_| TransportError::Config("SOCKS proxy address is not usable"))?;
            builder = builder.proxy(proxy);
            if parsed.is_onion {
                NetworkProfile::Onion
            } else {
                NetworkProfile::Socks
            }
        } else {
            if parsed.is_onion {
                return Err(TransportError::Config(
                    "an onion address requires a SOCKS proxy",
                ));
            }
            // No proxy is inherited from the environment: a transport that
            // silently picks up `HTTP_PROXY` cannot state its own profile.
            builder = builder.no_proxy();
            NetworkProfile::Direct
        };

        let client = builder
            .build()
            .map_err(|error| TransportError::Unreachable(error.to_string()))?;
        Ok(Self {
            client,
            origin: parsed.normalized,
            profile,
            max_retries: config.max_retries,
        })
    }

    /// Sends a bounded GET request against `path` on this transport's origin.
    ///
    /// Used by read-only auxiliary endpoints such as independent Merkle
    /// witness tree-head queries, reusing the same strict TLS, timeout, and
    /// `socks5h://` proxy configuration.
    pub async fn get(&self, path: &str) -> Result<Vec<u8>, TransportError> {
        let url = format!("{}{path}", self.origin);
        let response = self
            .client
            .get(&url)
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .send()
            .await
            .map_err(|error| TransportError::Unreachable(error.to_string()))?;
        read_bounded_response(response).await
    }

    async fn send_once(&self, url: &str, body: Vec<u8>) -> Result<Vec<u8>, TransportError> {
        let response = self
            .client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            // Explicitly refuse transport compression: the payload is padded
            // to a length class, and compressing it would undo that.
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .body(body)
            .send()
            .await
            .map_err(|error| TransportError::Unreachable(error.to_string()))?;
        read_bounded_response(response).await
    }
}

#[cfg(not(target_family = "wasm"))]
async fn read_bounded_response(mut response: reqwest::Response) -> Result<Vec<u8>, TransportError> {
    let status = response.status();
    if !status.is_success() {
        return Err(TransportError::Status(status.as_u16()));
    }
    if let Some(announced) = response.content_length()
        && announced > MAX_RESPONSE_BYTES as u64
    {
        return Err(TransportError::TooLarge);
    }
    let initial_cap = response
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map_or(0, |len| len.min(64 * 1024));
    let mut bytes = Vec::with_capacity(initial_cap);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| TransportError::Unreachable(error.to_string()))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(TransportError::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[cfg(not(target_family = "wasm"))]
const fn is_retryable_status(status: u16) -> bool {
    matches!(status, 429 | 502 | 503 | 504)
}

#[cfg(not(target_family = "wasm"))]
fn retry_backoff(attempt: u32) -> core::time::Duration {
    let shift = attempt.min(5);
    let base_ms = 100u64.saturating_mul(1u64 << shift);
    let mut bytes = [0u8; 2];
    let jitter_ms = if fubix_proto::crypto::random_bytes(&mut bytes).is_ok() {
        u64::from(u16::from_le_bytes(bytes)) % 100
    } else {
        0
    };
    core::time::Duration::from_millis((base_ms + jitter_ms).min(2_000))
}

#[cfg(not(target_family = "wasm"))]
impl Transport for HttpTransport {
    fn send<'a>(
        &'a self,
        path: &'a str,
        body: Vec<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        Box::pin(async move {
            let url = format!("{}{path}", self.origin);
            // Only retry purely read-only endpoints automatically. Mutating
            // endpoints (/create, /cas, /purge) surface failures directly to
            // the client's durable journal and reconciliation layer.
            let allow_retry = matches!(
                path,
                fubix_proto::wire::endpoint::FETCH | fubix_proto::wire::endpoint::QUOTA
            );
            let mut attempt = 0u32;
            loop {
                match self.send_once(&url, body.clone()).await {
                    Ok(bytes) => return Ok(bytes),
                    Err(error) => {
                        let retryable = allow_retry
                            && match &error {
                                TransportError::Status(code) => is_retryable_status(*code),
                                TransportError::Unreachable(_) => true,
                                TransportError::Malformed
                                | TransportError::TooLarge
                                | TransportError::Config(_) => false,
                            };
                        if !retryable || attempt >= self.max_retries {
                            return Err(error);
                        }
                        tokio::time::sleep(retry_backoff(attempt)).await;
                        attempt = attempt.saturating_add(1);
                    }
                }
            }
        })
    }

    fn profile(&self) -> NetworkProfile {
        self.profile
    }

    fn origin(&self) -> &str {
        &self.origin
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::*;

    #[test]
    fn network_profiles_state_what_they_hide() {
        assert!(!NetworkProfile::Direct.hides_source_address());
        assert!(NetworkProfile::Onion.hides_source_address());
        assert!(NetworkProfile::ObliviousHttp.hides_source_address());
        assert!(
            NetworkProfile::Direct
                .statement()
                .contains("see your address")
        );
        assert!(
            NetworkProfile::ObliviousHttp
                .statement()
                .contains("collude")
        );
    }

    #[test]
    fn plain_http_is_refused_except_for_onion_addresses() {
        assert!(matches!(
            HttpTransport::new(&HttpConfig::new("http://drop.example")),
            Err(TransportError::Config(_))
        ));
        assert!(matches!(
            HttpTransport::new(&HttpConfig::new("ftp://drop.example")),
            Err(TransportError::Config(_))
        ));
        HttpTransport::new(&HttpConfig::new("https://drop.example")).unwrap();
    }

    /// Loopback needs no TLS, because the traffic never reaches a network.
    #[test]
    fn plain_http_is_permitted_on_loopback() {
        for origin in [
            "http://127.0.0.1:8788",
            "http://localhost:8788",
            "http://[::1]:8788",
        ] {
            let transport = HttpTransport::new(&HttpConfig::new(origin)).unwrap();
            assert_eq!(transport.profile(), NetworkProfile::Direct);
        }
        // A host that merely mentions loopback is not loopback.
        assert!(matches!(
            HttpTransport::new(&HttpConfig::new("http://localhost.evil.example")),
            Err(TransportError::Config(_))
        ));
        assert!(matches!(
            HttpTransport::new(&HttpConfig::new("http://127.0.0.1.evil.example")),
            Err(TransportError::Config(_))
        ));
    }

    #[test]
    fn an_onion_address_requires_a_proxy_and_reports_the_onion_profile() {
        let onion = "http://exampleexampleexampleexampleexampleexampleexampleexam.onion";
        assert!(matches!(
            HttpTransport::new(&HttpConfig::new(onion)),
            Err(TransportError::Config(_))
        ));
        let transport =
            HttpTransport::new(&HttpConfig::new(onion).through_socks("socks5h://127.0.0.1:9050"))
                .unwrap();
        assert_eq!(transport.profile(), NetworkProfile::Onion);
        assert!(transport.profile().hides_source_address());
    }

    #[test]
    fn a_clearnet_proxy_reports_the_socks_profile() {
        let transport = HttpTransport::new(
            &HttpConfig::new("https://drop.example").through_socks("socks5h://127.0.0.1:9050"),
        )
        .unwrap();
        assert_eq!(transport.profile(), NetworkProfile::Socks);
    }

    #[test]
    fn an_unusable_proxy_address_is_refused() {
        assert!(matches!(
            HttpTransport::new(&HttpConfig::new("https://drop.example").through_socks("not a url")),
            Err(TransportError::Config(_))
        ));
    }

    #[test]
    fn origins_are_normalised() {
        let transport = HttpTransport::new(&HttpConfig::new("https://drop.example/")).unwrap();
        assert_eq!(transport.origin(), "https://drop.example");
    }
}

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

/// Whether an origin addresses this machine over the loopback interface.
#[cfg(not(target_family = "wasm"))]
fn is_loopback_origin(origin: &str) -> bool {
    let host = origin
        .split_once("://")
        .map_or(origin, |(_, rest)| rest)
        .split('/')
        .next()
        .unwrap_or_default();
    let host = host.rsplit_once(':').map_or(host, |(head, _)| head);
    matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1")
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
}

#[cfg(not(target_family = "wasm"))]
impl fmt::Debug for HttpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpTransport")
            .field("origin", &self.origin)
            .field("profile", &self.profile)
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
        }
    }

    /// Routes through a SOCKS proxy.
    #[must_use]
    pub fn through_socks(mut self, proxy: impl Into<String>) -> Self {
        self.socks_proxy = Some(proxy.into());
        self
    }
}

#[cfg(not(target_family = "wasm"))]
impl HttpTransport {
    /// Builds a transport.
    pub fn new(config: &HttpConfig) -> Result<Self, TransportError> {
        let origin = config.origin.trim_end_matches('/').to_owned();
        if !origin.starts_with("https://") && !origin.starts_with("http://") {
            return Err(TransportError::Config(
                "origin must be an http or https URL",
            ));
        }
        let is_onion = origin.contains(".onion");
        let is_loopback = is_loopback_origin(&origin);
        if origin.starts_with("http://") && !is_onion && !is_loopback {
            // Plain HTTP to a clearnet host would expose every request body, and
            // request bodies carry locators. There are exactly two exceptions,
            // and both are cases where TLS would add nothing: an onion service,
            // which supplies its own authenticated encrypted transport, and the
            // loopback interface, where the traffic never reaches a network.
            return Err(TransportError::Config(
                "plain HTTP is permitted only for onion addresses and loopback",
            ));
        }

        let mut builder = reqwest::Client::builder()
            .timeout(config.timeout)
            .connect_timeout(config.connect_timeout)
            .redirect(reqwest::redirect::Policy::none())
            // No cookie store is enabled: cookies are ambient authority, which
            // has no role in a capability protocol, and a cookie jar is a
            // cross-request correlator the service is designed not to have.
            .user_agent("fubix/2");

        let profile = if let Some(proxy) = &config.socks_proxy {
            let proxy = reqwest::Proxy::all(proxy)
                .map_err(|_| TransportError::Config("SOCKS proxy address is not usable"))?;
            builder = builder.proxy(proxy);
            if is_onion {
                NetworkProfile::Onion
            } else {
                NetworkProfile::Socks
            }
        } else {
            if is_onion {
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
            origin,
            profile,
        })
    }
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

            let status = response.status();
            let bytes = response
                .bytes()
                .await
                .map_err(|error| TransportError::Unreachable(error.to_string()))?;
            if !status.is_success() {
                return Err(TransportError::Status(status.as_u16()));
            }
            Ok(bytes.to_vec())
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

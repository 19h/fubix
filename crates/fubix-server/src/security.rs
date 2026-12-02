//! Response headers and the content security policy (§19.1).

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use http::HeaderValue;
use http::header::{HeaderName, HeaderValue as Value};

use crate::config::TlsConfig;

/// The content security policy for the application shell over HTTPS / loopback.
pub const SHELL_CSP: &str = "default-src 'none'; \
     script-src 'self' 'wasm-unsafe-eval'; \
     style-src 'self'; \
     img-src 'self' data:; \
     font-src 'self'; \
     connect-src 'self'; \
     manifest-src 'self'; \
     base-uri 'none'; \
     form-action 'none'; \
     frame-ancestors 'none'; \
     object-src 'none'; \
     worker-src 'self'; \
     upgrade-insecure-requests; \
     require-trusted-types-for 'script'";

/// Shell CSP for HTTP Tor v3 `.onion` services (omits `upgrade-insecure-requests`).
pub const SHELL_CSP_ONION: &str = "default-src 'none'; \
     script-src 'self' 'wasm-unsafe-eval'; \
     style-src 'self'; \
     img-src 'self' data:; \
     font-src 'self'; \
     connect-src 'self'; \
     manifest-src 'self'; \
     base-uri 'none'; \
     form-action 'none'; \
     frame-ancestors 'none'; \
     object-src 'none'; \
     worker-src 'self'; \
     require-trusted-types-for 'script'";

/// The content security policy for API responses, which must render nothing.
pub const API_CSP: &str = "default-src 'none'; frame-ancestors 'none'; sandbox";

/// Two-year HSTS value emitted when native or proxy-terminated TLS enables HSTS.
pub const HSTS_VALUE: &str = "max-age=63072000; includeSubDomains";

/// Headers applied to every response.
pub fn common_headers() -> Vec<(HeaderName, HeaderValue)> {
    vec![
        (
            http::header::REFERRER_POLICY,
            Value::from_static("no-referrer"),
        ),
        (
            http::header::X_CONTENT_TYPE_OPTIONS,
            Value::from_static("nosniff"),
        ),
        (http::header::X_FRAME_OPTIONS, Value::from_static("DENY")),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            Value::from_static("same-origin"),
        ),
        (
            HeaderName::from_static("cross-origin-embedder-policy"),
            Value::from_static("require-corp"),
        ),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            Value::from_static("same-origin"),
        ),
        (
            HeaderName::from_static("permissions-policy"),
            Value::from_static(
                "accelerometer=(), camera=(), geolocation=(), gyroscope=(), \
                 magnetometer=(), microphone=(), payment=(), usb=(), interest-cohort=()",
            ),
        ),
    ]
}

/// Headers applied to API responses.
pub fn api_headers() -> Vec<(HeaderName, HeaderValue)> {
    let mut headers = common_headers();
    headers.push((
        http::header::CONTENT_SECURITY_POLICY,
        Value::from_static(API_CSP),
    ));
    headers.push((
        http::header::CACHE_CONTROL,
        Value::from_static("no-store, no-cache, must-revalidate, private"),
    ));
    headers.push((
        http::header::CONTENT_TYPE,
        Value::from_static("application/octet-stream"),
    ));
    headers
}

/// Headers applied to shell responses (default HTTPS/loopback policy).
pub fn shell_headers() -> Vec<(HeaderName, HeaderValue)> {
    let mut headers = common_headers();
    headers.push((
        http::header::CONTENT_SECURITY_POLICY,
        Value::from_static(SHELL_CSP),
    ));
    headers
}

/// Shell headers adjusted for the active TLS / Tor onion configuration.
pub fn shell_headers_for(tls: &TlsConfig) -> Vec<(HeaderName, HeaderValue)> {
    let mut headers = common_headers();
    headers.push((
        http::header::CONTENT_SECURITY_POLICY,
        Value::from_static(if tls.onion_service {
            SHELL_CSP_ONION
        } else {
            SHELL_CSP
        }),
    ));
    if tls.should_send_hsts() {
        headers.push((
            http::header::STRICT_TRANSPORT_SECURITY,
            Value::from_static(HSTS_VALUE),
        ));
    }
    headers
}

/// Outer middleware guaranteeing security headers even on framework/layer errors
/// (`405`, `408`, `413`, `500`, `503`) that never reach a route handler.
pub async fn ensure_security_headers(tls: TlsConfig, request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    for (name, value) in common_headers() {
        headers.entry(name).or_insert(value);
    }
    headers
        .entry(http::header::CONTENT_SECURITY_POLICY)
        .or_insert_with(|| Value::from_static(API_CSP));
    headers
        .entry(http::header::CACHE_CONTROL)
        .or_insert_with(|| Value::from_static("no-store, no-cache, must-revalidate, private"));
    if tls.should_send_hsts() {
        headers
            .entry(http::header::STRICT_TRANSPORT_SECURITY)
            .or_insert_with(|| Value::from_static(HSTS_VALUE));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_policy_permits_inline_code_or_javascript_eval() {
        for policy in [SHELL_CSP, SHELL_CSP_ONION, API_CSP] {
            assert!(!policy.contains("unsafe-inline"), "{policy}");
            assert!(!policy.contains('*'), "{policy}");
            for token in policy.split_whitespace() {
                assert_ne!(token.trim_end_matches(';'), "'unsafe-eval'", "{policy}");
            }
        }
    }

    #[test]
    fn the_shell_may_compile_webassembly_and_nothing_more() {
        assert!(SHELL_CSP.contains("script-src 'self' 'wasm-unsafe-eval'"));
        assert!(SHELL_CSP_ONION.contains("script-src 'self' 'wasm-unsafe-eval'"));
        assert!(!SHELL_CSP_ONION.contains("upgrade-insecure-requests"));
        assert!(!API_CSP.contains("wasm-unsafe-eval"));
        assert!(API_CSP.contains("sandbox"));
    }

    #[test]
    fn the_shell_policy_denies_everything_it_does_not_name() {
        assert!(SHELL_CSP.starts_with("default-src 'none'"));
        for directive in [
            "script-src 'self'",
            "connect-src 'self'",
            "frame-ancestors 'none'",
        ] {
            assert!(SHELL_CSP.contains(directive), "missing {directive}");
        }
        assert!(!SHELL_CSP.contains("http"));
    }

    #[test]
    fn api_responses_are_never_cached_and_never_rendered() {
        let headers = api_headers();
        let names: Vec<_> = headers.iter().map(|(name, _)| name.as_str()).collect();
        assert!(names.contains(&"cache-control"));
        assert!(names.contains(&"content-security-policy"));
        assert!(names.contains(&"referrer-policy"));
        let cache = headers
            .iter()
            .find(|(name, _)| name == http::header::CACHE_CONTROL)
            .map(|(_, value)| value.to_str().unwrap().to_owned())
            .unwrap();
        assert!(cache.contains("no-store"));
    }

    #[test]
    fn every_response_suppresses_the_referrer() {
        for headers in [common_headers(), api_headers(), shell_headers()] {
            let referrer = headers
                .iter()
                .find(|(name, _)| name == http::header::REFERRER_POLICY)
                .map(|(_, value)| value.to_str().unwrap().to_owned());
            assert_eq!(referrer.as_deref(), Some("no-referrer"));
        }
    }

    #[test]
    fn signed_release_header_inventory_matches_the_server() {
        let mut headers = shell_headers()
            .into_iter()
            .map(|(name, value)| {
                format!(
                    "{}: {}",
                    name.as_str(),
                    value.to_str().expect("static header values are ASCII")
                )
            })
            .collect::<Vec<_>>();
        headers.push("cache-control: public, max-age=300, must-revalidate".into());
        headers.sort_unstable();
        let rendered = format!("{}\n", headers.join("\n"));
        assert_eq!(
            rendered,
            include_str!("../../../release/security-headers.txt"),
            "the release manifest must cover the exact shell security policy",
        );
    }
}

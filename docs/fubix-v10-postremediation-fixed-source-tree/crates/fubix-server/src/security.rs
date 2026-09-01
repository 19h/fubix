//! Response headers and the content security policy (§19.1).
//!
//! The controls here reduce injection and accidental supply-chain failures. They
//! do **not** make a hostile top-level origin trustworthy: §5.1.3 is explicit
//! that an origin able to serve code can serve code that exfiltrates fragments
//! and keys, and no header prevents that. What they do buy is that a *non*-hostile
//! origin cannot be turned into one by an injected script, a third-party asset,
//! or a referrer leak.
//!
//! Two decisions here look like omissions and are not:
//!
//! * **No `'unsafe-inline'`, anywhere.** §6.2.27 records a deployment whose CSP
//!   forbade inline styles while its interface emitted twenty-one of them; the
//!   interface was broken in every conforming browser. The fix is to remove
//!   inline styles, never to relax the policy.
//! * **`'wasm-unsafe-eval'`, and nothing broader.** Browsers gate WebAssembly
//!   compilation on `script-src`, so a policy without it silently refuses to
//!   start the engine — which is exactly the §6.2.27 failure in a new costume.
//!   This token permits compiling WebAssembly and nothing else; `'unsafe-eval'`
//!   would additionally re-enable `eval` for JavaScript, which §19.1 forbids.
//! * **No HTTP compression on API responses.** Objects are padded to a length
//!   class before encryption precisely so that their length reveals only that
//!   class. Compressing the response at the transport layer would undo the
//!   padding and reintroduce a length oracle over ciphertext an attacker can
//!   partially influence.

use http::HeaderValue;
use http::header::{HeaderName, HeaderValue as Value};

/// The content security policy for the application shell.
///
/// `default-src 'none'` means every resource class must be named explicitly, so
/// a class nobody thought about is denied rather than inherited.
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

/// The content security policy for API responses, which must render nothing.
pub const API_CSP: &str = "default-src 'none'; frame-ancestors 'none'; sandbox";

/// Headers applied to every response.
pub fn common_headers() -> Vec<(HeaderName, HeaderValue)> {
    vec![
        // No referrer, to anything, ever. A referrer is a URL, and a URL in this
        // system is a capability (§10).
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
        // The shell needs none of these, so none of them are available to an
        // injected script either.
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
    // An API response is a one-time answer about opaque bytes. Caching it
    // anywhere — browser, proxy, CDN — creates a copy of ciphertext at an
    // address, which is exactly the retention this design spends effort avoiding.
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

/// Headers applied to shell responses.
pub fn shell_headers() -> Vec<(HeaderName, HeaderValue)> {
    let mut headers = common_headers();
    headers.push((
        http::header::CONTENT_SECURITY_POLICY,
        Value::from_static(SHELL_CSP),
    ));
    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_policy_permits_inline_code_or_javascript_eval() {
        for policy in [SHELL_CSP, API_CSP] {
            assert!(!policy.contains("unsafe-inline"), "{policy}");
            assert!(!policy.contains('*'), "{policy}");
            // `'wasm-unsafe-eval'` is permitted and `'unsafe-eval'` is not, so
            // the check has to distinguish them rather than reject the substring.
            for token in policy.split_whitespace() {
                assert_ne!(token.trim_end_matches(';'), "'unsafe-eval'", "{policy}");
            }
        }
    }

    #[test]
    fn the_shell_may_compile_webassembly_and_nothing_more() {
        assert!(SHELL_CSP.contains("script-src 'self' 'wasm-unsafe-eval'"));
        // The API responses render nothing at all, so they need neither.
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
        // No third-party origin may appear: every source is 'self', 'none', or data:.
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

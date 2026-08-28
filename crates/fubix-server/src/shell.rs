//! Serving the application shell (§10.2, §19.1).
//!
//! The shell is one generic, immutable page. It contains no locator, no key, no
//! title, and no per-object content: everything that identifies a Drop is parsed
//! locally from the URL fragment, which the browser does not send. That is what
//! makes the initial request uninformative to the network and to the origin's own
//! access logs.
//!
//! Assets are served from a fixed directory with an explicit extension-to-type
//! map. There is no directory traversal, no content sniffing, no fallback type,
//! and no third-party origin anywhere in the policy.

use std::path::{Component, Path, PathBuf};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path as UriPath, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::{HeaderValue, StatusCode, header};

use crate::state::AppState;

/// Builds the shell router, or an empty router when no shell is configured.
pub fn router(state: &AppState) -> Router {
    if state.config().shell.directory.is_none() {
        return Router::new();
    }
    Router::new()
        .route("/", get(index))
        .route("/{*path}", get(asset))
        .with_state(state.clone())
}

async fn index(State(state): State<AppState>) -> Response {
    serve(&state, Path::new("index.html")).await
}

async fn asset(State(state): State<AppState>, UriPath(path): UriPath<String>) -> Response {
    let Some(relative) = sanitize(&path) else {
        return not_found();
    };
    serve(&state, &relative).await
}

/// Rejects anything that is not a plain relative path of ordinary components.
///
/// Written as an allowlist over parsed components rather than a scan for `..`,
/// because a scan is a blocklist and blocklists on path syntax have a long
/// history of being incomplete.
fn sanitize(path: &str) -> Option<PathBuf> {
    let candidate = Path::new(path);
    let mut clean = PathBuf::new();
    for component in candidate.components() {
        match component {
            Component::Normal(part) => {
                let text = part.to_str()?;
                if text.starts_with('.') {
                    return None;
                }
                clean.push(text);
            }
            _ => return None,
        }
    }
    (!clean.as_os_str().is_empty()).then_some(clean)
}

async fn serve(state: &AppState, relative: &Path) -> Response {
    let Some(root) = state.config().shell.directory.as_ref() else {
        return not_found();
    };
    let Some(content_type) = content_type(relative) else {
        return not_found();
    };
    let full = root.join(relative);

    match tokio::fs::read(&full).await {
        Ok(bytes) => {
            let mut response = Response::new(Body::from(bytes));
            let headers = response.headers_mut();
            for (name, value) in crate::security::shell_headers() {
                headers.insert(name, value);
            }
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
            // The shell is versioned by its build, and every asset is content-
            // addressed by the build that produced it, so a long cache is safe
            // and keeps the read path to one round trip (NFR-01).
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300, must-revalidate"),
            );
            response
        }
        Err(_) => not_found(),
    }
}

/// The extension-to-type map. An unknown extension is not served at all, so a
/// stray file in the shell directory cannot become an arbitrary-content endpoint.
fn content_type(path: &Path) -> Option<&'static str> {
    let extension = path.extension()?.to_str()?;
    Some(match extension.as_bytes() {
        b"html" => "text/html; charset=utf-8",
        b"css" => "text/css; charset=utf-8",
        b"js" => "text/javascript; charset=utf-8",
        b"wasm" => "application/wasm",
        b"svg" => "image/svg+xml",
        b"png" => "image/png",
        b"webmanifest" => "application/manifest+json",
        b"woff2" => "font/woff2",
        _ => return None,
    })
}

fn not_found() -> Response {
    let mut response = StatusCode::NOT_FOUND.into_response();
    let headers = response.headers_mut();
    for (name, value) in crate::security::shell_headers() {
        headers.insert(name, value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traversal_and_hidden_files_are_rejected() {
        for candidate in [
            "../secret",
            "a/../../etc/passwd",
            "/etc/passwd",
            ".env",
            "assets/.hidden",
            "",
            "./x",
        ] {
            assert!(sanitize(candidate).is_none(), "accepted {candidate}");
        }
    }

    #[test]
    fn ordinary_paths_are_accepted_unchanged() {
        assert_eq!(sanitize("app.js"), Some(PathBuf::from("app.js")));
        assert_eq!(
            sanitize("assets/app.css"),
            Some(PathBuf::from("assets/app.css"))
        );
    }

    #[test]
    fn only_known_extensions_are_served() {
        assert_eq!(
            content_type(Path::new("a.html")),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(content_type(Path::new("a.wasm")), Some("application/wasm"));
        assert_eq!(content_type(Path::new("a.exe")), None);
        assert_eq!(content_type(Path::new("a")), None);
    }
}

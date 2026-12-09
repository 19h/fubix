//! Serving the application shell (§10.2, §19.1).
//!
//! Assets are served from a canonicalized root directory with symlink escape
//! rejection, an explicit extension allowlist, strong SHA-256 `ETag`
//! conditional caching (`304 Not Modified`), and optional gzip compression for
//! static public shell assets (never for API ciphertext responses).

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path as UriPath, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bytes::Bytes;
use fubix_proto::crypto::hash;
use http::{HeaderMap, HeaderValue, StatusCode, header};

use crate::ops::ServerMetrics;
use crate::state::AppState;

#[derive(Debug, Clone)]
struct CachedAsset {
    modified: Option<SystemTime>,
    raw: Bytes,
    gzip: Option<Bytes>,
    etag: HeaderValue,
    content_type: &'static str,
}

#[derive(Debug, Clone)]
struct ShellState {
    app: AppState,
    canonical_root: Option<PathBuf>,
    cache: Arc<RwLock<HashMap<PathBuf, CachedAsset>>>,
}

/// Builds the shell router, or an empty router when no shell is configured.
pub fn router(state: &AppState) -> Router {
    let Some(configured_root) = state.config().shell.directory.as_ref() else {
        return Router::new();
    };
    let canonical_root = std::fs::canonicalize(configured_root).ok();
    if canonical_root.is_none() {
        tracing::warn!("configured shell directory does not exist or cannot be canonicalized");
    }
    let shell_state = ShellState {
        app: state.clone(),
        canonical_root,
        cache: Arc::new(RwLock::new(HashMap::new())),
    };
    Router::new()
        .route("/", get(index))
        .route("/{*path}", get(asset))
        .with_state(shell_state)
}

async fn index(State(state): State<ShellState>, headers: HeaderMap) -> Response {
    serve(&state, Path::new("index.html"), &headers).await
}

async fn asset(
    State(state): State<ShellState>,
    UriPath(path): UriPath<String>,
    headers: HeaderMap,
) -> Response {
    let Some(relative) = sanitize(&path) else {
        return not_found(&state.app);
    };
    serve(&state, &relative, &headers).await
}

/// Rejects anything that is not a plain relative path of ordinary components.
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

async fn load_asset(state: &ShellState, relative: &Path) -> Option<CachedAsset> {
    let root = state.canonical_root.as_ref()?;
    let content_type = content_type(relative)?;
    let full = root.join(relative);

    // Reject symlinks escaping outside the canonical shell root.
    let canonical = tokio::fs::canonicalize(&full).await.ok()?;
    if !canonical.starts_with(root) {
        return None;
    }
    let metadata = tokio::fs::metadata(&canonical).await.ok()?;
    if !metadata.is_file() {
        return None;
    }
    let modified = metadata.modified().ok();

    if let Ok(cache) = state.cache.read()
        && let Some(cached) = cache.get(relative)
        && cached.modified == modified
    {
        return Some(cached.clone());
    }

    let raw_vec = tokio::fs::read(&canonical).await.ok()?;
    let digest = hash::sha256(&[raw_vec.as_slice()]);
    let mut hex_tag = String::with_capacity(68);
    hex_tag.push('"');
    for byte in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(hex_tag, "{byte:02x}");
    }
    hex_tag.push('"');
    let etag = HeaderValue::from_str(&hex_tag).ok()?;

    // Pre-compress static public text/JS/CSS/SVG/WASM assets with gzip
    // (safe because shell assets are public, never ciphertext).
    let gzip = if is_compressible(relative) && raw_vec.len() >= 1024 {
        let compressed = gzip_bytes(&raw_vec);
        (compressed.len() < raw_vec.len()).then(|| Bytes::from(compressed))
    } else {
        None
    };

    let entry = CachedAsset {
        modified,
        raw: Bytes::from(raw_vec),
        gzip,
        etag,
        content_type,
    };
    if let Ok(mut cache) = state.cache.write()
        && cache.len() < 128
    {
        cache.insert(relative.to_path_buf(), entry.clone());
    }
    Some(entry)
}

async fn serve(state: &ShellState, relative: &Path, request_headers: &HeaderMap) -> Response {
    let Some(asset) = load_asset(state, relative).await else {
        return not_found(&state.app);
    };

    let wants_gzip = request_headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|enc| enc.split(',').any(|part| part.trim().starts_with("gzip")));

    if let Some(if_none_match) = request_headers.get(header::IF_NONE_MATCH)
        && if_none_match == asset.etag
    {
        let mut response = StatusCode::NOT_MODIFIED.into_response();
        apply_shell_response_headers(&mut response, &state.app, &asset, false);
        return response;
    }

    let (body_bytes, is_gzip) = match (wants_gzip, &asset.gzip) {
        (true, Some(compressed)) => (compressed.clone(), true),
        _ => (asset.raw.clone(), false),
    };

    if !state.app.egress().try_consume(body_bytes.len()) {
        ServerMetrics::inc(&state.app.metrics().egress_throttled);
        let mut response = StatusCode::SERVICE_UNAVAILABLE.into_response();
        for (name, value) in crate::security::shell_headers_for(&state.app.config().tls) {
            response.headers_mut().insert(name, value);
        }
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return response;
    }
    ServerMetrics::add(&state.app.metrics().egress_bytes, body_bytes.len() as u64);

    let mut response = Response::new(Body::from(body_bytes));
    apply_shell_response_headers(&mut response, &state.app, &asset, is_gzip);
    response
}

fn apply_shell_response_headers(
    response: &mut Response,
    app: &AppState,
    asset: &CachedAsset,
    is_gzip: bool,
) {
    let headers = response.headers_mut();
    for (name, value) in crate::security::shell_headers_for(&app.config().tls) {
        headers.insert(name, value);
    }
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(asset.content_type),
    );
    headers.insert(header::ETAG, asset.etag.clone());
    headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300, must-revalidate"),
    );
    if is_gzip {
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
}

/// The extension-to-type map. An unknown extension is not served at all, so a
/// stray file in the shell directory cannot become an arbitrary-content endpoint.
fn content_type(path: &Path) -> Option<&'static str> {
    let extension = path.extension()?.to_str()?;
    Some(match extension.as_bytes() {
        b"zip" if path == Path::new("source.zip") => "application/zip",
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

fn is_compressible(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("html" | "css" | "js" | "wasm" | "svg" | "webmanifest")
    )
}

/// Wraps raw DEFLATE output from `miniz_oxide` in a standard RFC 1952 gzip frame.
fn gzip_bytes(input: &[u8]) -> Vec<u8> {
    let deflated = miniz_oxide::deflate::compress_to_vec(input, 6);
    let crc = crc32_ieee(input);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "RFC 1952 ISIZE is len mod 2^32"
    )]
    let isize_le = (input.len() as u32).to_le_bytes();

    let mut out = Vec::with_capacity(10 + deflated.len() + 8);
    // Standard 10-byte gzip header (ID1, ID2, CM=8, FLG=0, MTIME=0, XFL=0, OS=255).
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff]);
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&isize_le);
    out
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn not_found(app: &AppState) -> Response {
    let mut response = StatusCode::NOT_FOUND.into_response();
    let headers = response.headers_mut();
    for (name, value) in crate::security::shell_headers_for(&app.config().tls) {
        headers.insert(name, value);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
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

    #[test]
    fn crc32_matches_standard_check_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);
    }
}

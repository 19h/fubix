# Browser Shell (`web/`)

> Back to [fubix README](../README.md).

`web/` is the zero-dependency browser client served by `fubixd` (when `[shell] directory` is configured) and bundled into the installable [browser extensions](../extension/README.md).

> **Trust boundary:** When loaded directly from a web origin, the browser trusts that origin's server on every page load. No browser header can remove that trust. For high-consequence use, prefer the verified native CLI (`fubix`) or the [installed extension](../extension/README.md).

## Architecture

| File | Role |
|---|---|
| `index.html` | Minimal entry shell; loads only same-origin `app.css` and `app.js` under strict CSP and Trusted Types. |
| `app.js` | Main-thread UI, state routing (`new` / `drop` / `shelf`), strict DOM-only CommonMark + GFM Markdown preview (no `innerHTML`, remote images blocked, O(N) linear scanning), DOM secret clearing on modal close, and AGPL `/source.zip` link. |
| `worker.js` | Dedicated Web Worker that instantiates `fubix_web.wasm`, owns cryptographic keys off the main thread, and drives HTTP requests and storage transactions. |
| `storage.js` | IndexedDB persistence with Web Locks (`fubix.writer.v10`), monotonic writer fencing (`fubix.writer-fence.v10`), and transaction-complete acknowledgements. |
| `fubix_web.wasm` | `crates/fubix-web` compiled for `wasm32-unknown-unknown` (the same `fubix-client` + `fubix-proto` Rust code as the CLI). |
| `app.css` | Dark editorial interface using local system fonts only (`font-src 'self'`, zero remote font requests). |
| `favicon.svg` | Application icon. |

## Security Headers & Hardening

`fubixd` serves the shell with:
- Strict CSP (`default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self'; frame-ancestors 'none'; require-trusted-types-for 'script'`)
- `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`, `Cross-Origin-Resource-Policy: same-origin`
- `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`
- `Strict-Transport-Security` when TLS or proxy-terminated TLS enables HSTS
- Explicit file-extension allowlist in `crates/fubix-server/src/shell.rs` (including `/source.zip` for AGPL-3.0 §13 corresponding source)

## Building & Testing

```sh
# Local development WASM build (writes web/fubix_web.wasm)
./scripts/build-web.sh

# Reproducible Docker-pinned WASM verification against checked-in web/fubix_web.wasm
./scripts/verify-web-build.sh

# Update checked-in web/fubix_web.wasm after an intentional crates/fubix-web change
./scripts/verify-web-build.sh --update

# Run the headless Chromium end-to-end browser test suite
./scripts/test-browser.py   # set FUBIX_CHROME if Chromium is not on PATH
```

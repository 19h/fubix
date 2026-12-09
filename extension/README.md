# Browser Extensions (`extension/`)

> Back to [fubix README](../README.md).

The `extension/` directory supplies the setup and launcher glue for packaging the [browser shell](../web/README.md) as an independently installed **Firefox** or **Chrome** extension.

## Why Use an Installed Extension?

Loading fubix from a hosted website means trusting the server to serve honest JavaScript and WebAssembly on every visit. Installing a locally verified extension pins the client code inside your browser profile and lets you configure:
- Your chosen fubix service HTTPS origin (or paste a capability link directly)
- Two independent witness HTTPS origins and their 64-character Ed25519 public keys obtained out of band

## Files

| File | Role |
|---|---|
| `launch.js` | Extension action handler (`background.scripts` on Firefox, `service_worker` on Chrome) that opens `connect.html`. |
| `connect.html` | Setup form for entering the service origin / capability link and two independent witness pins. |
| `connect.js` | Requests per-host permissions (`optional_host_permissions`), validates witness keys, and opens the bundled local shell (`index.html`). |

## Packaging & Verification

Extensions are built from a staged release directory (containing the verified `web/` assets) using [`scripts/package-extensions.py`](../scripts/package-extensions.py) and checked by [`scripts/verify-extension.py`](../scripts/verify-extension.py):

```sh
# Stage a release (builds binaries, exports source.zip, packages fubix-firefox.zip & fubix-chrome.zip)
./scripts/stage-release.sh dist

# Or package directly from an existing staged directory
python3 scripts/package-extensions.py dist
python3 scripts/verify-extension.py dist/fubix-firefox.zip dist/fubix-chrome.zip
```

Both `fubix-firefox.zip` and `fubix-chrome.zip` are covered by the canonical release manifest (`manifest-v2.json`). See [`docs/operations/RELEASE-CEREMONY.md`](../docs/operations/RELEASE-CEREMONY.md) for offline release signing and verification.

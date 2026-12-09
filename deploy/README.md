# Deployment Templates (`deploy/`)

> Back to [fubix README](../README.md).

`deploy/` contains production configuration templates, container definitions, hardened systemd units, reverse proxy examples, Tor v3 hidden-service configuration, and Prometheus alert rules for `fubixd` and `fubix-witnessd`.

Read the full operational guide in [`docs/operations/RUNBOOK.md`](../docs/operations/RUNBOOK.md) before exposing a public instance.

## Contents

| Path | Purpose |
|---|---|
| [`Containerfile`](Containerfile) | Rootless Debian slim runtime image (`UID/GID 10001`) packaging `fubix`, `fubixd`, `fubix-witnessd`, and `web/`. |
| [`fubixd.prod.toml.example`](fubixd.prod.toml.example) | Production `fubixd` configuration template with storage caps, free-disk headroom, PoW admission, egress rate limits, proxy TLS/HSTS, loopback ops, and JSON logs. |
| [`fubixd.service`](fubixd.service) | Hardened systemd unit for `fubixd` (`DynamicUser`, strict sandboxing, syscall filtering, `LimitNOFILE=16384`). |
| [`fubix-witnessd.service`](fubix-witnessd.service) | Hardened systemd unit for an independent `fubix-witnessd` using systemd `LoadCredential` for the Ed25519 signing key. |
| [`caddy/Caddyfile.example`](caddy/Caddyfile.example) | Reverse-proxy TLS template for Caddy with access logs discarded and `/v10/*` left uncompressed. |
| [`nginx/fubix.conf.example`](nginx/fubix.conf.example) | Reverse-proxy TLS template for nginx (`access_log off`, `gzip off`, stripped client IP headers). |
| [`tor/torrc.example`](tor/torrc.example) | Tor v3 `.onion` hidden-service configuration pointing at loopback `fubixd`. |
| [`monitoring/prometheus-alerts.yml`](monitoring/prometheus-alerts.yml) | Prometheus alert rules for store health, free disk headroom, collector errors, admission floods, and egress throttling. |

## Non-Negotiable Operator Invariants

1. **Disable proxy access logs.** `fubixd` never logs client IPs, locators, or Drop IDs. Do not re-introduce them at the reverse proxy.
2. **Never compress `/v10/*` at the proxy.** API responses are padded to power-of-two size classes (`application/octet-stream`); proxy gzip/brotli undermines length hiding.
3. **Keep `[ops]` loopback-only.** Never expose `/livez`, `/readyz`, or `/metrics` publicly.
4. **Do not back up live Drop storage.** Volume snapshots or database backups preserve ciphertext past user `remove` and `purge` requests.
5. **Never co-locate `fubix-witnessd` with `fubixd`.** Equivocation and rollback protection require independent operators, keys, and hosts.
6. **Serve `/source.zip`.** Under AGPL-3.0 §13, include the corresponding source archive at `<shell.directory>/source.zip` (generated via [`scripts/export-source.sh`](../scripts/export-source.sh)).

## Preflight Check

Validate any `fubixd.toml` before starting or reloading:

```sh
fubixd --config /etc/fubix/fubixd.toml config
```

Public or proxy-terminated listeners require explicit `admission.require_admission = true`, `storage.max_total_bytes`, `admission.max_egress_bytes_per_sec`, and TLS/proxy/onion transport declaration.

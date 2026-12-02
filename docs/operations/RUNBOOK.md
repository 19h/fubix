# fubix Operations Runbook

This runbook covers day-2 operations for `fubixd` (the sharded encrypted Drop
service) and `fubix-witnessd` (an independent append-only Merkle consistency
witness).

## 1. Security & Privacy Invariants for Operators

1. **Zero per-request access logs.** Configure reverse proxies (`deploy/caddy/Caddyfile.example`
   or `deploy/nginx/fubix.conf.example`) with access logging disabled. `fubixd`
   never logs client IP addresses, locators, Drop scopes, or request bodies; do
   not re-introduce that metadata at the proxy layer.
2. **Never compress `/v10/*` responses at the proxy.** `fubixd` pads API
   payloads to length classes before encryption and serves static public shell
   assets pre-compressed. Enabling proxy gzip on `/v10/*` undermines padding.
3. **Keep `[ops]` bound to loopback only.** `/livez`, `/readyz`, and `/metrics`
   export aggregate scalar counters only, but should never be publicly exposed.
4. **Never co-locate `fubix-witnessd` under the same administrative domain as
   `fubixd`.** Rollback and equivocation protection (`A-10`) depends on the
   witness operator being independent of the storage service operator.
5. **Backups contradict deletion semantics.** Retaining cold snapshots of
   `/var/lib/fubix/data` preserves ciphertext past user `Delete` and
   `CompactHistory` requests. Document your exact backup retention window (or
   absence of backups) transparently to users.

## 2. Preflight & Configuration Verification

Before starting or reloading `fubixd`, validate the configuration file:

```sh
fubixd --config /etc/fubix/fubixd.toml config
```

Check `fubixd` will refuse to bind a non-loopback address unless:
- `admission.require_admission = true`
- `storage.max_total_bytes` is set
- `admission.max_egress_bytes_per_sec` is set
- Either native TLS (`tls.cert_path` + `tls.key_path`), `tls.terminated_by_proxy = true`,
  or `tls.onion_service = true` is explicitly declared.

## 3. Health Checks & Monitoring

Scrape `http://127.0.0.1:9091/metrics` with Prometheus and load
`deploy/monitoring/prometheus-alerts.yml`:

| Endpoint | Expected Response | Meaning |
|---|---|---|
| `GET /livez` | `200 ok` | Process event loop is alive. |
| `GET /readyz` | `200 ready` / `503 not ready` | Storage engine shards pass health check. |
| `GET /metrics` | Prometheus text 0.0.4 | Aggregate locator-free counters and disk gauges. |

Key operational indicators:
- `fubix_store_healthy == 0`: Immediate critical alert — check disk I/O errors
  and journald logs (`journalctl -u fubixd`).
- `fubix_store_free_disk_bytes`: Keep well above `storage.min_free_disk_bytes`.
  `redb` uses copy-on-write B-trees; deleting objects or reclaiming expired
  entries requires free disk space to commit new pages.
- `fubix_collector_passes_total` / `fubix_collector_errors_total`: Confirm expiry
  and destructive tombstone reclamation runs every `collection.interval_secs`.

## 4. Handling Common Incidents

### 4.1 Disk Space Pressure (`FubixLowFreeDiskSpace` / `FubixStorageFullRejections`)

1. Do **not** kill `fubixd` with `SIGKILL`; send `SIGTERM` for graceful drain if
   maintenance is required.
2. Confirm whether `min_free_disk_bytes` is protecting CoW deletes (`fubixd`
   rejects new `Create` calls while allowing `Delete` and background collection
   to proceed).
3. Run an explicit offline compaction only after stopping `fubixd`:
   ```sh
   systemctl stop fubixd
   fubixd --config /etc/fubix/fubixd.toml collect
   fubixd --config /etc/fubix/fubixd.toml compact
   systemctl start fubixd
   ```
   `compact` rewrites `redb` shards to reclaim unused freelist pages back to the
   OS filesystem.

### 4.2 Abuse / Proof-of-Work Flood (`FubixHighAdmissionRefusalRate` / `FubixEgressThrottled`)

1. Verify system NTP clock synchronization (`timedatectl status`). Severe host
   clock drift causes valid clients to miss PoW time buckets.
2. Increase `admission.proof_of_work_difficulty` incrementally (e.g., `20` -> `22`;
   each +1 bit doubles median client solve work). Note: difficulty above `24`
   materially degrades mobile and browser clients.
3. Tune `admission.max_egress_bytes_per_sec` and `limits.max_connections` to
   protect host bandwidth without adding per-IP tracking.

### 4.3 Graceful Shutdown & Upgrades

`fubixd` handles `SIGTERM` and `SIGINT` by stopping new accepts, draining active
requests up to `limits.shutdown_timeout_secs`, flushing shard write queues, and
closing `redb` handles cleanly:

```sh
systemctl restart fubixd
curl -fsS http://127.0.0.1:9091/readyz
```

Note: Storage schema 3 uses durable per-shard Ed25519 keys for signed local node
receipts. Never downgrade a schema-3 data directory to an older binary.

### 4.4 Tor v3 Onion Service Deployment

1. Configure Tor using `deploy/tor/torrc.example`.
2. In `/etc/fubix/fubixd.toml`, bind `listen = "127.0.0.1:8788"` and set:
   ```toml
   [tls]
   onion_service = true
   terminated_by_proxy = false
   enable_hsts = false
   ```
3. Verify the shell CSP header does **not** emit `upgrade-insecure-requests`:
   ```sh
   curl -fsSI http://127.0.0.1:8788/ | grep -i content-security-policy
   ```
4. Native clients connect exclusively via `socks5h://` so `.onion` DNS never
   leaks locally:
   ```sh
   fubix --origin http://<v3-address>.onion --socks socks5h://127.0.0.1:9050 status <link>
   ```

## 5. Operating an Independent Witness (`fubix-witnessd`)

1. Generate a dedicated owner-only (`0600`) witness signing key:
   ```sh
   fubix-witnessd init-key /etc/fubix-witness/witness.key
   ```
2. Record and publish the printed 64-hex-character Ed25519 verifying key out of
   band so clients can pin it (`WitnessPolicy`).
3. Create `/etc/fubix-witness/witness.toml`:
   ```toml
   listen = "127.0.0.1:8790"
   database = "/var/lib/fubix-witness/witness.redb"
   key_file = "/etc/fubix-witness/witness.key"
   max_in_flight = 256
   request_timeout_secs = 15
   json_logs = true
   ```
4. Start behind TLS (`deploy/fubix-witnessd.service`) and verify readiness:
   ```sh
   curl -fsS http://127.0.0.1:8790/readyz
   fubix witness sth --url https://witness.example --pubkey <hex-pubkey>
   ```
5. **Never roll back `/var/lib/fubix-witness/witness.redb`.** Restoring an older
   witness database and appending new entries creates a cryptographically
   provable equivocation (`GossipComparison::Equivocation`) under the same key.
   If a witness host suffers permanent storage loss, retire the key and issue a
   signed `WitnessKeyRotation` under a fresh key and log.

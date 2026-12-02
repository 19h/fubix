#!/usr/bin/env bash
# Sign or verify the canonical manifest with an offline Ed25519 key in PEM form.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -ne 4 ]] || [[ "$1" != "sign" && "$1" != "verify" ]]; then
  printf 'usage: %s sign PRIVATE_KEY.pem DIST KEY_ID | verify PUBLIC_KEY.pem DIST KEY_ID\n' "$0" >&2
  exit 2
fi
mode="$1"
key="$2"
dist="$3"
key_id="$4"
if [[ ! "$key_id" =~ ^[A-Za-z0-9][A-Za-z0-9-]*$ ]]; then
  printf 'KEY_ID must contain only ASCII letters, digits, and hyphens\n' >&2
  exit 2
fi
manifest="$dist/release-manifest.json"
signature="$dist/release-manifest.${key_id}.sig"
if [[ "$mode" == "sign" ]]; then
  tmp="$(mktemp "$dist/.release-manifest.${key_id}.sig.XXXXXX")"
  trap 'rm -f -- "$tmp"' EXIT
  openssl pkeyutl -sign -rawin -inkey "$key" -in "$manifest" -out "$tmp"
  chmod 0644 "$tmp"
  mv -f -- "$tmp" "$signature"
  trap - EXIT
else
  openssl pkeyutl -verify -rawin -pubin -inkey "$key" -in "$manifest" -sigfile "$signature"
fi

#!/usr/bin/env python3
"""Require an offline multi-operator signature policy before accepting a release."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def fail(message: str) -> "NoReturn":
    raise SystemExit(message)


if len(sys.argv) != 4:
    fail("usage: verify-trusted-release.py DIST TRUST_POLICY.json MONOTONIC_STATE.json")

script_dir = Path(__file__).resolve().parent
dist = Path(sys.argv[1]).resolve()
policy_path = Path(sys.argv[2]).resolve()
state_path = Path(sys.argv[3]).resolve()
policy = json.loads(policy_path.read_bytes())

if policy.get("policy_version") != 1:
    fail("unsupported release trust policy")
threshold = policy.get("threshold")
keys = policy.get("keys")
if not isinstance(threshold, int) or threshold < 2 or not isinstance(keys, list):
    fail("release policy must require at least two independent signatures")
if threshold > len(keys):
    fail("release signature threshold exceeds configured keys")

identities: set[str] = set()
operators: set[str] = set()
public_keys: set[str] = set()
valid = 0
manifest_path = dist / "release-manifest.json"
for entry in keys:
    if not isinstance(entry, dict):
        fail("invalid release key entry")
    identity = entry.get("id")
    operator = entry.get("operator")
    public_key = entry.get("public_key")
    if (
        not isinstance(identity, str)
        or not identity
        or not identity.isascii()
        or not identity[0].isalnum()
        or not identity.replace("-", "").isalnum()
        or not isinstance(operator, str)
        or not operator.isascii()
        or not operator.strip()
        or not isinstance(public_key, str)
        or identity in identities
        or operator.strip().casefold() in operators
    ):
        fail("release keys require unique safe ids and distinct operators")
    identities.add(identity)
    operators.add(operator.strip().casefold())
    key_path = (policy_path.parent / public_key).resolve()
    if policy_path.parent not in key_path.parents or not key_path.is_file():
        fail(f"release public key is missing or outside the policy directory: {identity}")
    canonical_key = subprocess.run(
        [
            "openssl",
            "pkey",
            "-pubin",
            "-in",
            str(key_path),
            "-outform",
            "DER",
        ],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    if canonical_key.returncode != 0:
        fail(f"invalid release public key: {identity}")
    fingerprint = hashlib.sha256(canonical_key.stdout).hexdigest()
    if fingerprint in public_keys:
        fail("release policy assigns the same public key to multiple operators")
    public_keys.add(fingerprint)
    signature = dist / f"release-manifest.{identity}.sig"
    if not signature.is_file():
        continue
    result = subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-verify",
            "-rawin",
            "-pubin",
            "-inkey",
            str(key_path),
            "-in",
            str(manifest_path),
            "-sigfile",
            str(signature),
        ],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    valid += result.returncode == 0

if valid < threshold:
    fail(f"release signature quorum failed: {valid} valid, {threshold} required")

minimum = None
prior_digest = None
if state_path.exists():
    prior = json.loads(state_path.read_bytes())
    minimum = prior.get("package_version")
    prior_digest = prior.get("manifest_sha256")
    if not isinstance(minimum, str) or not isinstance(prior_digest, str):
        fail("monotonic release state is malformed")

verify = [str(script_dir / "verify-release.py"), str(dist)]
if minimum is not None:
    verify.append(minimum)
subprocess.run(verify, check=True)

raw_manifest = manifest_path.read_bytes()
manifest = json.loads(raw_manifest)
manifest_digest = hashlib.sha256(raw_manifest).hexdigest()
if minimum == manifest["package_version"] and prior_digest != manifest_digest:
    fail("same-version release manifest replacement rejected")
next_state = {
    "manifest_sha256": manifest_digest,
    "package_version": manifest["package_version"],
    "protocol_version": manifest["protocol_version"],
    "source_revision": manifest["source_revision"],
    "valid_signatures": valid,
}
state_path.parent.mkdir(parents=True, exist_ok=True)
with tempfile.NamedTemporaryFile(
    mode="w", encoding="ascii", dir=state_path.parent, delete=False
) as handle:
    json.dump(next_state, handle, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
    handle.write("\n")
    handle.flush()
    os.fsync(handle.fileno())
    temporary = Path(handle.name)
os.replace(temporary, state_path)
directory_fd = os.open(state_path.parent, os.O_RDONLY)
try:
    os.fsync(directory_fd)
finally:
    os.close(directory_fd)
print(f"trusted release accepted with {valid}-of-{len(keys)} valid signatures")

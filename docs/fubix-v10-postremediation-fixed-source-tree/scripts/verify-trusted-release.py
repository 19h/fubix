#!/usr/bin/env python3
"""Verify one immutable release snapshot under an offline threshold policy."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import tempfile


def fail(message: str) -> "NoReturn":
    raise SystemExit(message)


def read_fd(fd: int) -> bytes:
    chunks: list[bytes] = []
    while chunk := os.read(fd, 1024 * 1024):
        chunks.append(chunk)
    return b"".join(chunks)


def read_beneath(root_fd: int, relative: str) -> bytes:
    """Read one regular file through pinned directories, never symlinks."""
    path = PurePosixPath(relative)
    if path.is_absolute() or not path.parts or any(part in ("", ".", "..") for part in path.parts):
        fail(f"invalid release path: {relative}")
    directory = os.dup(root_fd)
    try:
        for component in path.parts[:-1]:
            child = os.open(
                component,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=directory,
            )
            os.close(directory)
            directory = child
        fd = os.open(path.parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                fail(f"release path is not a regular file: {relative}")
            return read_fd(fd)
        finally:
            os.close(fd)
    except OSError as error:
        fail(f"cannot snapshot release path {relative}: {error}")
    finally:
        os.close(directory)


def write_snapshot(root: Path, relative: str, payload: bytes) -> Path:
    destination = root.joinpath(*PurePosixPath(relative).parts)
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with destination.open("xb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    destination.chmod(0o400)
    return destination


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

try:
    dist_fd = os.open(dist, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
except OSError as error:
    fail(f"cannot open release directory: {error}")

try:
    raw_manifest = read_beneath(dist_fd, "release-manifest.json")
    try:
        manifest = json.loads(raw_manifest)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        fail(f"release manifest is malformed: {error}")
    assets = manifest.get("assets")
    if not isinstance(assets, list):
        fail("release manifest has no asset list")

    with tempfile.TemporaryDirectory(prefix="fubix-release-verify-") as temporary_name:
        owned = Path(temporary_name)
        owned.chmod(0o700)
        snapshot = owned / "release"
        trust = owned / "trust"
        snapshot.mkdir(mode=0o700)
        trust.mkdir(mode=0o700)
        manifest_path = write_snapshot(snapshot, "release-manifest.json", raw_manifest)

        declared: set[str] = set()
        for entry in assets:
            if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
                fail("invalid release asset entry")
            relative = entry["path"]
            if relative in declared:
                fail(f"duplicate release asset: {relative}")
            declared.add(relative)
            write_snapshot(snapshot, relative, read_beneath(dist_fd, relative))

        identities: set[str] = set()
        operators: set[str] = set()
        public_keys: set[str] = set()
        valid = 0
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

            key_source = (policy_path.parent / public_key).resolve()
            if policy_path.parent not in key_source.parents or not key_source.is_file():
                fail(f"release public key is missing or outside the policy directory: {identity}")
            key_path = write_snapshot(trust, f"{identity}.pem", key_source.read_bytes())
            canonical_key = subprocess.run(
                ["openssl", "pkey", "-pubin", "-in", key_path, "-outform", "DER"],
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

            signature_name = f"release-manifest.{identity}.sig"
            try:
                signature_payload = read_beneath(dist_fd, signature_name)
            except SystemExit:
                continue
            signature = write_snapshot(trust, signature_name, signature_payload)
            result = subprocess.run(
                [
                    "openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                    "-inkey", key_path, "-in", manifest_path, "-sigfile", signature,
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

        verify = [str(script_dir / "verify-release.py"), str(snapshot)]
        if minimum is not None:
            verify.append(minimum)
        subprocess.run(verify, check=True)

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
        directory_fd = os.open(state_path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        print(f"trusted release accepted with {valid}-of-{len(keys)} valid signatures")
finally:
    os.close(dist_fd)

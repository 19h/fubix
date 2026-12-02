#!/usr/bin/env python3
"""Verify one immutable release snapshot under an offline threshold policy."""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import tempfile

try:
    import fcntl
except ImportError:  # pragma: no cover - non-Unix platforms
    fcntl = None

# ASN.1 DER SubjectPublicKeyInfo prefix for Ed25519 (OID 1.3.101.112).
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def fail(message: str) -> "NoReturn":
    raise SystemExit(message)


def read_fd(fd: int) -> bytes:
    chunks: list[bytes] = []
    while chunk := os.read(fd, 1024 * 1024):
        chunks.append(chunk)
    return b"".join(chunks)


def read_beneath(root_fd: int, relative: str, *, allow_missing: bool = False) -> bytes | None:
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
        if allow_missing and error.errno == errno.ENOENT:
            return None
        fail(f"cannot snapshot release path {relative}: {error}")
    finally:
        os.close(directory)


def enumerate_beneath(root_fd: int) -> set[str]:
    """Enumerate all regular files under root_fd without following symlinks."""
    found: set[str] = set()

    def walk(dir_fd: int, prefix: str) -> None:
        dup_fd = os.dup(dir_fd)
        with os.scandir(dup_fd) as entries:
            for entry in entries:
                rel = f"{prefix}/{entry.name}" if prefix else entry.name
                try:
                    st = os.lstat(entry.name, dir_fd=dir_fd)
                except OSError as error:
                    fail(f"release directory changed during verification ({rel}): {error}")
                if stat.S_ISLNK(st.st_mode):
                    fail(f"release directory contains a symlink: {rel}")
                if stat.S_ISDIR(st.st_mode):
                    child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
                    try:
                        walk(child, rel)
                    finally:
                        os.close(child)
                elif stat.S_ISREG(st.st_mode):
                    found.add(rel)
                else:
                    fail(f"release directory contains a non-regular file: {rel}")

    walk(root_fd, "")
    return found


def write_snapshot(root: Path, relative: str, payload: bytes) -> Path:
    destination = root.joinpath(*PurePosixPath(relative).parts)
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with destination.open("xb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    destination.chmod(0o400)
    return destination


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify one immutable release snapshot under an offline threshold policy."
    )
    parser.add_argument("dist", help="Path to staged release directory")
    parser.add_argument("policy", help="Path to offline trust policy JSON")
    parser.add_argument("state", help="Path to monotonic verifier state JSON")
    parser.add_argument(
        "--output-snapshot",
        dest="output_snapshot",
        default=None,
        help="Optional non-existent directory to export the verified immutable snapshot into (avoids TOCTOU)",
    )
    return parser.parse_args(argv)


args = parse_args(sys.argv[1:])
script_dir = Path(__file__).resolve().parent
dist = Path(args.dist).resolve()
policy_path = Path(args.policy).resolve()
state_path = Path(args.state).resolve()
output_snapshot = Path(args.output_snapshot).resolve() if args.output_snapshot else None
if output_snapshot is not None and output_snapshot.exists():
    fail(f"refusing to overwrite existing output snapshot directory: {output_snapshot}")

policy = json.loads(policy_path.read_bytes())

if policy.get("policy_version") != 1:
    fail("unsupported release trust policy")
threshold = policy.get("threshold")
keys = policy.get("keys")
if type(threshold) is not int or threshold < 2 or not isinstance(keys, list):
    fail("release policy must require at least two independent signatures")
if threshold > len(keys):
    fail("release signature threshold exceeds configured keys")

try:
    dist_fd = os.open(dist, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
except OSError as error:
    fail(f"cannot open release directory: {error}")

try:
    raw_manifest = read_beneath(dist_fd, "release-manifest.json")
    assert raw_manifest is not None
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
            payload = read_beneath(dist_fd, relative)
            assert payload is not None
            write_snapshot(snapshot, relative, payload)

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
            if (
                canonical_key.returncode != 0
                or len(canonical_key.stdout) != 44
                or not canonical_key.stdout.startswith(ED25519_SPKI_PREFIX)
            ):
                fail(f"invalid or non-Ed25519 release public key: {identity}")
            fingerprint = hashlib.sha256(canonical_key.stdout).hexdigest()
            if fingerprint in public_keys:
                fail("release policy assigns the same public key to multiple operators")
            public_keys.add(fingerprint)

            signature_name = f"release-manifest.{identity}.sig"
            signature_payload = read_beneath(dist_fd, signature_name, allow_missing=True)
            if signature_payload is None:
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

        # Ensure DIST contains no extra unsigned files outside declared assets
        # and root manifest/signature files.
        dist_files = enumerate_beneath(dist_fd)
        allowed_root_files = {"release-manifest.json"} | {
            f"release-manifest.{identity}.sig" for identity in identities
        }
        unexpected = dist_files - declared - allowed_root_files
        if unexpected:
            fail(f"release directory contains unexpected unsigned files: {', '.join(sorted(unexpected))}")

        state_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = state_path.with_name(state_path.name + ".lock")
        with lock_path.open("a+b") as lock_handle:
            if fcntl is not None:
                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)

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
            temporary: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w", encoding="ascii", dir=state_path.parent, delete=False
                ) as handle:
                    temporary = Path(handle.name)
                    json.dump(next_state, handle, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
                    handle.write("\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temporary, state_path)
                temporary = None
            finally:
                if temporary is not None and temporary.exists():
                    temporary.unlink(missing_ok=True)

            directory_fd = os.open(state_path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)

        if output_snapshot is not None:
            shutil.copytree(snapshot, output_snapshot)
            print(f"verified snapshot exported to {output_snapshot}")
        print(f"trusted release accepted with {valid}-of-{len(keys)} valid signatures")
finally:
    os.close(dist_fd)

#!/usr/bin/env python3
"""Regression tests for offline threshold and monotonic release verification."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest


ROOT = Path(__file__).resolve().parent.parent
REQUIRED = (
    "fubix",
    "fubixd",
    "fubix-witnessd",
    "web/source.zip",
    "fubix-cli-sbom.json",
    "fubix-server-sbom.json",
    "fubix-witness-sbom.json",
    "fubix-web-sbom.json",
    "fubix-firefox.zip",
    "fubix-chrome.zip",
    "web/app.css",
    "web/app.js",
    "web/favicon.svg",
    "web/fubix_web.wasm",
    "web/index.html",
    "web/storage.js",
    "web/worker.js",
    "web/security-headers.txt",
)


class ReleaseVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.dist = self.directory / "dist"
        self.dist.mkdir()
        for relative in REQUIRED:
            path = self.dist / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((relative + "\n").encode())
        self.keys: list[tuple[Path, Path]] = []
        for index in range(2):
            private = self.directory / f"operator-{index}.private.pem"
            public = self.directory / f"operator-{index}.public.pem"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", private],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ["openssl", "pkey", "-in", private, "-pubout", "-out", public],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self.keys.append((private, public))
        self.policy = self.directory / "policy.json"
        self.state = self.directory / "state.json"
        self.write_policy()
        self.write_manifest()
        self.sign()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_policy(self, duplicate_key: bool = False) -> None:
        second_public = self.keys[0][1] if duplicate_key else self.keys[1][1]
        policy = {
            "policy_version": 1,
            "threshold": 2,
            "keys": [
                {
                    "id": "one",
                    "operator": "Operator One",
                    "public_key": self.keys[0][1].name,
                },
                {
                    "id": "two",
                    "operator": "Operator Two",
                    "public_key": second_public.name,
                },
            ],
        }
        self.policy.write_text(json.dumps(policy), encoding="ascii")

    def write_manifest(self, version: str = "0.10.1") -> None:
        assets = []
        for relative in REQUIRED:
            path = self.dist / relative
            if not path.is_file():
                continue
            payload = path.read_bytes()
            assets.append(
                {
                    "path": relative,
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "size": len(payload),
                }
            )
        manifest = {
            "assets": assets,
            "linker": "test-linker",
            "build_workflow_sha256": "b" * 64,
            "manifest_version": 2,
            "package_version": version,
            "protocol_version": 10,
            "rustc": "test-rustc",
            "source_date_epoch": 1_700_000_000,
            "source_revision": "a" * 40,
            "source_repository": "https://example.invalid/fubix.git",
            "source_tree": "c" * 40,
        }
        encoded = json.dumps(
            manifest, ensure_ascii=True, separators=(",", ":"), sort_keys=True
        )
        (self.dist / "release-manifest.json").write_text(
            encoded + "\n", encoding="ascii", newline="\n"
        )

    def sign(self) -> None:
        for identity, (private, _) in zip(("one", "two"), self.keys, strict=True):
            subprocess.run(
                [
                    ROOT / "scripts/sign-release.sh",
                    "sign",
                    private,
                    self.dist,
                    identity,
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

    def verify(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                ROOT / "scripts/verify-trusted-release.py",
                self.dist,
                self.policy,
                self.state,
            ],
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )

    def test_distinct_threshold_signatures_are_accepted(self) -> None:
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertTrue(self.state.is_file())

    def test_one_key_cannot_be_counted_as_two_operators(self) -> None:
        self.write_policy(duplicate_key=True)
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("same public key", result.stdout)

    def test_same_version_cannot_be_replaced_by_another_manifest(self) -> None:
        first = self.verify()
        self.assertEqual(first.returncode, 0, first.stdout)
        (self.dist / "fubix").write_bytes(b"different signed binary\n")
        self.write_manifest()
        self.sign()
        second = self.verify()
        self.assertNotEqual(second.returncode, 0)
        self.assertIn("same-version", second.stdout)

    def test_legacy_release_keeps_its_original_asset_requirements(self) -> None:
        for relative in REQUIRED:
            if relative in ("fubix-witnessd", "web/source.zip") or relative.endswith(("-sbom.json", ".zip")):
                (self.dist / relative).unlink()
        self.write_manifest("0.10.0")
        self.sign()
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.write_manifest("0.10.1")
        self.sign()
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing required assets", result.stdout)

    def test_incomplete_release_tree_is_rejected(self) -> None:
        (self.dist / "fubixd").unlink()
        self.write_manifest()
        self.sign()
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing required assets", result.stdout)

    def test_malformed_source_attestation_is_rejected(self) -> None:
        manifest_path = self.dist / "release-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="ascii"))
        manifest["source_tree"] = "caller-controlled-description"
        encoded = json.dumps(
            manifest, ensure_ascii=True, separators=(",", ":"), sort_keys=True
        )
        manifest_path.write_text(encoded + "\n", encoding="ascii", newline="\n")
        self.sign()
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid source_tree", result.stdout)

    def test_malformed_workflow_digest_is_rejected(self) -> None:
        manifest_path = self.dist / "release-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="ascii"))
        manifest["build_workflow_sha256"] = "b" * 63
        encoded = json.dumps(
            manifest, ensure_ascii=True, separators=(",", ":"), sort_keys=True
        )
        manifest_path.write_text(encoded + "\n", encoding="ascii", newline="\n")
        self.sign()
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid build_workflow_sha256", result.stdout)

    def test_manifest_swaps_cannot_mix_a_signature_quorum(self) -> None:
        manifest_path = self.dist / "release-manifest.json"
        manifest_a = manifest_path.read_bytes()
        signature_a = (self.dist / "release-manifest.one.sig").read_bytes()

        (self.dist / "fubix").write_bytes(b"release B\n")
        self.write_manifest("0.9.1")
        self.sign()
        manifest_b = manifest_path.read_bytes()
        signature_b = (self.dist / "release-manifest.two.sig").read_bytes()
        (self.dist / "release-manifest.one.sig").write_bytes(signature_a)
        (self.dist / "release-manifest.two.sig").write_bytes(signature_b)

        stop = threading.Event()

        def swap() -> None:
            index = 0
            while not stop.is_set():
                temporary = self.dist / f".manifest-swap-{index}"
                temporary.write_bytes(manifest_a if index % 2 == 0 else manifest_b)
                os.replace(temporary, manifest_path)
                index += 1

        attacker = threading.Thread(target=swap)
        attacker.start()
        try:
            result = self.verify()
        finally:
            stop.set()
            attacker.join()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("signature quorum failed", result.stdout)

    def test_symlinked_assets_are_never_followed_into_the_snapshot(self) -> None:
        outside = self.directory / "outside"
        outside.write_bytes((self.dist / "fubix").read_bytes())
        (self.dist / "fubix").unlink()
        (self.dist / "fubix").symlink_to(outside)
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot snapshot release path", result.stdout)

    def test_extra_unsigned_files_in_dist_are_rejected(self) -> None:
        (self.dist / "web/malicious.js").write_bytes(b"alert(1)\n")
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpected unsigned files", result.stdout)

    def test_nested_manifest_or_sig_filenames_are_not_exempt(self) -> None:
        (self.dist / "web/release-manifest.fake.sig").write_bytes(b"spoof\n")
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpected unsigned files", result.stdout)

    def test_output_snapshot_exports_verified_immutable_tree(self) -> None:
        exported = self.directory / "verified-snapshot"
        result = subprocess.run(
            [
                ROOT / "scripts/verify-trusted-release.py",
                self.dist,
                self.policy,
                self.state,
                "--output-snapshot",
                exported,
            ],
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertTrue((exported / "fubix").is_file())
        self.assertTrue((exported / "release-manifest.json").is_file())


if __name__ == "__main__":
    unittest.main()

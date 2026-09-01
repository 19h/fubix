#!/usr/bin/env python3
"""Protocol-level model of the protocol-v3 split-Head splicing defect.

This is not an exploit against a deployed service. It demonstrates why independently
authenticated Head cells plus an unauthenticated outer generation do not form an
authenticated state transition.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from typing import Dict

try:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
except ImportError as exc:  # pragma: no cover
    raise SystemExit("Install the 'cryptography' package to run this model") from exc

KINDS = ("content", "policy", "visibility", "expiry")
KEYS = {kind: hashlib.sha256(("cell-key:" + kind).encode()).digest() for kind in KINDS}
MANIFEST_KEY = hashlib.sha256(b"manifest-authentication-key").digest()

@dataclass(frozen=True)
class Cell:
    nonce: bytes
    ciphertext: bytes

@dataclass(frozen=True)
class Bundle:
    outer_generation: int
    cells: Dict[str, Cell]
    manifest: bytes | None = None
    manifest_tag: bytes | None = None


def seal_cell(kind: str, payload: dict) -> Cell:
    nonce = os.urandom(12)
    # Vulnerable model: AAD identifies only the cell kind. It does not bind a
    # common Head transaction, generation, or sibling-cell commitments.
    aad = b"fubix-head-cell-v3:" + kind.encode()
    plaintext = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return Cell(nonce, ChaCha20Poly1305(KEYS[kind]).encrypt(nonce, plaintext, aad))


def open_cell(kind: str, cell: Cell) -> dict:
    aad = b"fubix-head-cell-v3:" + kind.encode()
    plaintext = ChaCha20Poly1305(KEYS[kind]).decrypt(cell.nonce, cell.ciphertext, aad)
    return json.loads(plaintext)


def make_vulnerable_bundle(generation: int, *, revoked: bool, hidden: bool, expiry: int) -> Bundle:
    payloads = {
        "content": {"head": f"revision-{generation}"},
        "policy": {"delegate_A_revoked": revoked},
        "visibility": {"revision-1-hidden": hidden},
        "expiry": {"unix": expiry},
    }
    return Bundle(generation, {kind: seal_cell(kind, payloads[kind]) for kind in KINDS})


def verify_vulnerable(bundle: Bundle, checkpoint_generation: int) -> dict:
    # This mirrors the failed invariant: the outer generation is accepted as
    # freshness metadata, while each cell is authenticated independently.
    if bundle.outer_generation <= checkpoint_generation:
        raise ValueError("rollback")
    return {kind: open_cell(kind, bundle.cells[kind]) for kind in KINDS}


def canonical_manifest(generation: int, previous: bytes, cells: Dict[str, Cell]) -> bytes:
    commitments = {
        kind: hashlib.sha256(cells[kind].nonce + cells[kind].ciphertext).hexdigest()
        for kind in sorted(cells)
    }
    body = {
        "domain": "fubix-head-manifest-v3-fixed",
        "generation": generation,
        "previous": previous.hex(),
        "cells": commitments,
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def bind_bundle(generation: int, previous: bytes, cells: Dict[str, Cell]) -> Bundle:
    manifest = canonical_manifest(generation, previous, cells)
    tag = hmac.new(MANIFEST_KEY, manifest, hashlib.sha256).digest()
    return Bundle(generation, cells, manifest, tag)


def verify_bound(bundle: Bundle, checkpoint_generation: int, expected_previous: bytes) -> dict:
    if bundle.outer_generation <= checkpoint_generation:
        raise ValueError("rollback")
    if bundle.manifest is None or bundle.manifest_tag is None:
        raise ValueError("missing authenticated manifest")
    expected_manifest = canonical_manifest(bundle.outer_generation, expected_previous, bundle.cells)
    if not hmac.compare_digest(bundle.manifest, expected_manifest):
        raise ValueError("manifest/cell mismatch")
    expected_tag = hmac.new(MANIFEST_KEY, bundle.manifest, hashlib.sha256).digest()
    if not hmac.compare_digest(bundle.manifest_tag, expected_tag):
        raise ValueError("invalid manifest authentication")
    return {kind: open_cell(kind, bundle.cells[kind]) for kind in KINDS}


def main() -> None:
    old = make_vulnerable_bundle(10, revoked=False, hidden=False, expiry=2_000_000_000)
    new = make_vulnerable_bundle(11, revoked=True, hidden=True, expiry=1_900_000_000)

    # A malicious server selects valid cells from different generations and
    # labels the synthetic bundle with a fresh outer generation.
    spliced = Bundle(
        outer_generation=12,
        cells={
            "content": new.cells["content"],
            "policy": old.cells["policy"],
            "visibility": old.cells["visibility"],
            "expiry": old.cells["expiry"],
        },
    )

    accepted = verify_vulnerable(spliced, checkpoint_generation=11)
    assert accepted["content"]["head"] == "revision-11"
    assert accepted["policy"]["delegate_A_revoked"] is False
    assert accepted["visibility"]["revision-1-hidden"] is False
    assert accepted["expiry"]["unix"] == 2_000_000_000

    print("VULNERABLE VERIFIER ACCEPTED A FRANKENSTATE")
    print(json.dumps(accepted, indent=2, sort_keys=True))

    previous = hashlib.sha256(b"generation-11-manifest").digest()
    bound_new = bind_bundle(11, previous, new.cells)
    verify_bound(bound_new, checkpoint_generation=10, expected_previous=previous)

    forged = Bundle(12, spliced.cells, bound_new.manifest, bound_new.manifest_tag)
    try:
        verify_bound(forged, checkpoint_generation=11, expected_previous=hashlib.sha256(bound_new.manifest).digest())
    except ValueError as exc:
        print(f"BOUND VERIFIER REJECTED THE SPLICE: {exc}")
    else:  # pragma: no cover
        raise AssertionError("bound verifier unexpectedly accepted the splice")


if __name__ == "__main__":
    main()

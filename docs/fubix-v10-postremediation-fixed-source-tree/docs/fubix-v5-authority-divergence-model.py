#!/usr/bin/env python3
"""Abstract model of independent clear-ACL and encrypted-Grant commitments in Fubix v5."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib


def h(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


@dataclass(frozen=True)
class Manifest:
    encrypted_grants_commitment: str


@dataclass(frozen=True)
class Request:
    clear_authority_set_commitment: str


def vulnerable_server_accepts(old_grants: tuple[str, ...], new_encrypted: tuple[str, ...], new_clear: tuple[str, ...]) -> bool:
    # Mirrors the composition defect: the Head manifest commits to one encrypted
    # grant set while the signed request independently commits to a clear server
    # authority set. Each transition can be well formed without equality between them.
    manifest = Manifest(h(repr(new_encrypted)))
    request = Request(h(repr(new_clear)))
    encrypted_changed = new_encrypted != old_grants
    clear_is_monotonic_add = len(new_clear) == len(old_grants) + 1 and set(old_grants).issubset(new_clear)
    return bool(manifest.encrypted_grants_commitment and request.clear_authority_set_commitment and encrypted_changed and clear_is_monotonic_add)


def corrected_server_accepts(old_grants: tuple[str, ...], new_encrypted: tuple[str, ...], new_clear: tuple[str, ...]) -> bool:
    return vulnerable_server_accepts(old_grants, new_encrypted, new_clear) and h(repr(new_encrypted)) == h(repr(new_clear))


old = ("root",)
encrypted = ("root", "mallory-record")
clear = ("root", "bob-authority")

accepted = vulnerable_server_accepts(old, encrypted, clear)
print("v5 independently committed authority views")
print("mismatched encrypted Grant cell and clear ACL accepted:", accepted)
print("server authorizes Bob:", accepted and "bob-authority" in clear)
print("reader sees Mallory:", accepted and "mallory-record" in encrypted)
print("honest reader accepts fetched Head/ACL pair:", encrypted == clear)

print("\nshared canonical authority commitment")
print("mismatched views accepted:", corrected_server_accepts(old, encrypted, clear))
print("matching views accepted:", corrected_server_accepts(old, ("root", "bob-authority"), ("root", "bob-authority")))

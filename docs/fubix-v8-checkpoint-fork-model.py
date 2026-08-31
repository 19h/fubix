#!/usr/bin/env python3
"""Executable model of Fubix v8's higher-generation checkpoint bypass.

Mirrors Shelf::verify_checkpoint():
  * absolute maximum must match;
  * lower generation rejected;
  * same generation requires exact manifest/policy;
  * higher generation is accepted without proving ancestry.

The authorization chain can independently be valid back to the pinned genesis
while omitting the locally checkpointed manifest.
"""
from __future__ import annotations
from dataclasses import dataclass

@dataclass(frozen=True)
class Manifest:
    generation: int
    digest: str
    previous: str | None
    signed: bool = True

@dataclass(frozen=True)
class Checkpoint:
    generation: int
    manifest_digest: str
    grant_state_hash: str
    absolute_max_expiry: int


def verify_checkpoint_v8(current: Manifest, current_grants: str,
                         absolute_max_expiry: int, previous: Checkpoint) -> bool:
    if absolute_max_expiry != previous.absolute_max_expiry:
        return False
    if current.generation < previous.generation:
        return False
    if current.generation == previous.generation:
        return current.digest == previous.manifest_digest and current_grants == previous.grant_state_hash
    return True  # No ancestry check for a higher-generation Head.


def valid_chain_to_pinned_genesis(tip: Manifest, by_digest: dict[str, Manifest]) -> bool:
    cursor = tip
    while cursor.generation > 1:
        if not cursor.signed or cursor.previous not in by_digest:
            return False
        parent = by_digest[cursor.previous]
        if parent.generation + 1 != cursor.generation:
            return False
        cursor = parent
    return cursor.digest == "M1" and cursor.signed


def contains_checkpoint(tip: Manifest, by_digest: dict[str, Manifest], checkpoint: Checkpoint) -> bool:
    cursor = tip
    while cursor.generation > checkpoint.generation:
        if cursor.previous not in by_digest:
            return False
        cursor = by_digest[cursor.previous]
    return cursor.generation == checkpoint.generation and cursor.digest == checkpoint.manifest_digest

# Branch A is what the device observed.
all_manifests: dict[str, Manifest] = {"M1": Manifest(1, "M1", None)}
prev = "M1"
for generation in range(2, 11):
    digest = f"A{generation}"
    all_manifests[digest] = Manifest(generation, digest, prev)
    prev = digest
observed = all_manifests["A10"]
checkpoint = Checkpoint(10, observed.digest, "P-A10", 9999)

# A colluding authorized writer and malicious store create a different valid fork
# from generation 5 and extend it one generation beyond the local checkpoint.
prev = "A5"
for generation in range(6, 12):
    digest = f"B{generation}"
    all_manifests[digest] = Manifest(generation, digest, prev)
    prev = digest
served = all_manifests["B11"]

print("protocol-v8 higher-generation checkpoint bypass model")
print(f"local checkpoint: generation {checkpoint.generation}, manifest {checkpoint.manifest_digest}")
print(f"served alternate fork: generation {served.generation}, manifest {served.digest}")
print(f"v8 checkpoint comparison accepts: {verify_checkpoint_v8(served, 'P-B11', 9999, checkpoint)}")
print(f"alternate chain valid to pinned genesis: {valid_chain_to_pinned_genesis(served, all_manifests)}")
print(f"alternate chain contains checkpointed manifest: {contains_checkpoint(served, all_manifests, checkpoint)}")
print("history after the fork point silently excluded:", [f"A{i}" for i in range(6, 11)])
print("revocation on observed branch bypassed by alternate fork: True")

assert verify_checkpoint_v8(served, "P-B11", 9999, checkpoint)
assert valid_chain_to_pinned_genesis(served, all_manifests)
assert not contains_checkpoint(served, all_manifests, checkpoint)

# Correct rule: when the served generation is greater, the proof chain must pass
# through the exact checkpoint digest at the exact checkpoint generation.
corrected = verify_checkpoint_v8(served, "P-B11", 9999, checkpoint) and contains_checkpoint(
    served, all_manifests, checkpoint
)
print(f"corrected ancestry-aware verifier accepts: {corrected}")
assert not corrected

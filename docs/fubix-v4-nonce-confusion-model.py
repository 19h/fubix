#!/usr/bin/env python3
"""Executable abstract model of fubix v4's nonce-outcome confusion.

This is a source-grounded protocol/control-flow model, not an exploit against a
running server binary. It models these concrete properties of asd3.zip:

* one NONCE table per storage shard;
* table key = 16-byte request nonce only;
* table value = Outcome + expiry only;
* every mutation returns a cached outcome before validating the current request;
* Store::purge consumes the current caller's locator, operation, targets,
  expected_generation, manifest, batch_index, and finalize fields after an
  Accepted replay;
* Delete finalization checks only that the victim Head exists at the caller's
  expected generation.

The corrected model binds a nonce to a canonical request commitment and replays
only the exact prior command/response pair.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json


@dataclass(frozen=True)
class Request:
    operation: str
    locator: bytes
    expected_generation: int
    nonce: bytes
    body_hash: bytes
    targets: tuple[bytes, ...] = ()
    batch_count: int = 0
    finalize: bool = False
    signature_valid: bool = False

    def canonical_public_command(self) -> bytes:
        value = {
            "operation": self.operation,
            "locator": self.locator.hex(),
            "expected_generation": self.expected_generation,
            "nonce": self.nonce.hex(),
            "body_hash": self.body_hash.hex(),
            "targets": [target.hex() for target in self.targets],
            "batch_count": self.batch_count,
            "finalize": self.finalize,
        }
        return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


@dataclass(frozen=True)
class Outcome:
    accepted: bool
    generation: int


class VulnerableShard:
    """Nonce cache exactly as relevant to the v4 flaw."""

    def __init__(self) -> None:
        self.nonces: dict[bytes, Outcome] = {}
        self.head_generations: dict[bytes, int] = {}

    def create_head(self, request: Request) -> Outcome:
        cached = self.nonces.get(request.nonce)
        if cached is not None:
            return cached
        if request.operation != "Create" or not request.signature_valid:
            outcome = Outcome(False, 0)
        else:
            self.head_generations[request.locator] = 1
            outcome = Outcome(True, 1)
        self.nonces[request.nonce] = outcome
        return outcome

    def authorize_purge(self, request: Request) -> Outcome:
        # Concrete flaw: replay happens before operation/body/signature checks.
        cached = self.nonces.get(request.nonce)
        if cached is not None:
            return cached
        # The normal path is represented only to show that this forged request
        # would be rejected without the replay shortcut.
        valid = (
            request.operation in {"Purge", "Delete"}
            and request.signature_valid
            and request.locator in self.head_generations
            and self.head_generations[request.locator] == request.expected_generation
        )
        outcome = Outcome(valid, request.expected_generation if valid else 0)
        self.nonces[request.nonce] = outcome
        return outcome

    def purge(self, request: Request) -> Outcome:
        outcome = self.authorize_purge(request)
        if not outcome.accepted:
            return outcome
        # Concrete Store::purge/finalize_delete behavior relevant to the attack:
        # current request fields are used after the unrelated cached permit.
        if request.finalize and request.operation == "Delete":
            current = self.head_generations.get(request.locator)
            if current == request.expected_generation:
                del self.head_generations[request.locator]
        # finish_purge would additionally loop over caller-controlled batch_count.
        return outcome


@dataclass(frozen=True)
class BoundNonceRecord:
    namespace: str
    request_commitment: bytes
    outcome: Outcome


class CorrectedShard:
    """Reference invariant: a nonce replays only the exact same command."""

    def __init__(self) -> None:
        self.nonces: dict[bytes, BoundNonceRecord] = {}
        self.head_generations: dict[bytes, int] = {}

    @staticmethod
    def namespace(request: Request) -> str:
        return "create" if request.operation == "Create" else "purge-delete"

    @staticmethod
    def commitment(request: Request) -> bytes:
        return sha256(b"fubix/idempotency-v4-fixed\x00" + request.canonical_public_command()).digest()

    def replay_or_reject_changed(self, request: Request) -> Outcome | None:
        record = self.nonces.get(request.nonce)
        if record is None:
            return None
        if (
            record.namespace == self.namespace(request)
            and record.request_commitment == self.commitment(request)
        ):
            return record.outcome
        return Outcome(False, 0)

    def remember(self, request: Request, outcome: Outcome) -> Outcome:
        self.nonces[request.nonce] = BoundNonceRecord(
            self.namespace(request), self.commitment(request), outcome
        )
        return outcome

    def create_head(self, request: Request) -> Outcome:
        replay = self.replay_or_reject_changed(request)
        if replay is not None:
            return replay
        if request.operation == "Create" and request.signature_valid:
            self.head_generations[request.locator] = 1
            return self.remember(request, Outcome(True, 1))
        return self.remember(request, Outcome(False, 0))

    def purge(self, request: Request) -> Outcome:
        replay = self.replay_or_reject_changed(request)
        if replay is not None:
            return replay
        valid = (
            request.operation in {"Purge", "Delete"}
            and request.signature_valid
            and request.locator in self.head_generations
            and self.head_generations[request.locator] == request.expected_generation
        )
        outcome = self.remember(
            request, Outcome(valid, request.expected_generation if valid else 0)
        )
        if valid and request.finalize and request.operation == "Delete":
            del self.head_generations[request.locator]
        return outcome


def shard_index(locator: bytes, shards: int = 8) -> int:
    return int.from_bytes(locator[:2], "big") & (shards - 1)


def locator_for_shard(target: int, start: int = 0, shards: int = 8) -> tuple[bytes, int]:
    trials = 0
    for candidate in range(start, 1 << 24):
        trials += 1
        locator = sha256(b"attacker-drop" + candidate.to_bytes(4, "big")).digest()
        if shard_index(locator, shards) == target:
            return locator, trials
    raise RuntimeError("no locator found")


def main() -> None:
    shards = 8
    victim_locator = sha256(b"victim-head").digest()
    victim_shard = shard_index(victim_locator, shards)
    attacker_locator, trials = locator_for_shard(victim_shard, shards=shards)
    nonce = b"N" * 16

    attacker_create = Request(
        operation="Create",
        locator=attacker_locator,
        expected_generation=0,
        nonce=nonce,
        body_hash=sha256(b"attacker valid Head").digest(),
        signature_valid=True,
    )
    forged_delete = Request(
        operation="Delete",
        locator=victim_locator,
        expected_generation=7,
        nonce=nonce,
        body_hash=sha256(b"malformed unsigned delete finalizer").digest(),
        targets=(),
        batch_count=0,
        finalize=True,
        signature_valid=False,
    )

    vulnerable = VulnerableShard()
    vulnerable.head_generations[victim_locator] = 7
    seeded = vulnerable.create_head(attacker_create)
    result = vulnerable.purge(forged_delete)

    print("v4 vulnerable model")
    print(f"default shards: {shards}")
    print(f"victim shard: {victim_shard}")
    print(f"attacker locator grind trials: {trials}")
    print(f"attacker Create accepted: {seeded.accepted}")
    print(f"forged Delete signature valid: {forged_delete.signature_valid}")
    print(f"forged Delete replay returned accepted: {result.accepted}")
    print(f"victim Head still present: {victim_locator in vulnerable.head_generations}")
    assert seeded.accepted
    assert result.accepted
    assert victim_locator not in vulnerable.head_generations

    fixed = CorrectedShard()
    fixed.head_generations[victim_locator] = 7
    fixed.create_head(attacker_create)
    fixed_result = fixed.purge(forged_delete)
    print("\nrequest-bound corrected model")
    print(f"changed-command same-nonce accepted: {fixed_result.accepted}")
    print(f"victim Head still present: {victim_locator in fixed.head_generations}")
    assert not fixed_result.accepted
    assert victim_locator in fixed.head_generations

    # Target/operation substitution is the same primitive even without final delete.
    original = Request(
        operation="Purge",
        locator=victim_locator,
        expected_generation=7,
        nonce=b"P" * 16,
        body_hash=sha256(b"authorized target A").digest(),
        targets=(sha256(b"A").digest(),),
        signature_valid=True,
    )
    substituted = Request(
        operation="Purge",
        locator=victim_locator,
        expected_generation=7,
        nonce=original.nonce,
        body_hash=sha256(b"unauthorized target B").digest(),
        targets=(sha256(b"B").digest(),),
        signature_valid=False,
    )
    cache = CorrectedShard()
    cache.head_generations[victim_locator] = 7
    first = cache.purge(original)
    second = cache.purge(substituted)
    print("\nsubstitution check under corrected invariant")
    print(f"original accepted: {first.accepted}")
    print(f"same-nonce changed target accepted: {second.accepted}")
    assert first.accepted and not second.accepted

    print("\nRESULT: nonce-only outcome caching authorizes a different command; exact request binding closes the modeled confusion.")


if __name__ == "__main__":
    main()

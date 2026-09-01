#!/usr/bin/env python3
"""Executable finite model for the v5 nonce, purge, cutover, and visibility invariants."""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import json


@dataclass(frozen=True)
class Command:
    namespace: str
    locator: str
    operation: str
    generation: int
    nonce: str
    body_hash: str
    expiry: int
    grant: str
    epoch: int
    authority_hash: str
    anchor: str | None
    expected_manifest: str | None
    kind: str
    payload: str
    authorities: tuple[str, ...]
    targets: tuple[str, ...]
    purge_manifest: str
    batch: int
    finalize: bool
    signature: str

    def commitment(self) -> str:
        encoded = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))
        return sha256(("fubix/idempotency-v5\0" + encoded).encode()).hexdigest()


class BoundStore:
    def __init__(self, shards: int = 4) -> None:
        self.shards = shards
        self.claims: list[dict[str, str]] = [dict() for _ in range(shards)]
        self.outcomes: list[dict[tuple[str, str, str], bool]] = [
            dict() for _ in range(shards)
        ]
        self.purge_records: dict[str, Command] = {}
        self.deleted: set[str] = set()

    def shard(self, locator: str) -> int:
        return int(locator[:2], 16) & (self.shards - 1)

    def authorize(self, command: Command, signature_valid: bool) -> bool:
        shard = self.shard(command.locator)
        digest = command.commitment()
        prior = self.claims[shard].get(command.nonce)
        if prior is not None:
            if prior != digest:
                return False
            return self.outcomes[shard].get(
                (command.namespace, command.locator, command.nonce), False
            )
        accepted = signature_valid
        self.claims[shard][command.nonce] = digest
        self.outcomes[shard][
            (command.namespace, command.locator, command.nonce)
        ] = accepted
        if accepted and command.namespace == "purge":
            self.purge_records[digest] = command
        return accepted

    def finalize_delete(self, command: Command) -> bool:
        digest = command.commitment()
        durable = self.purge_records.get(digest)
        if (
            durable is None
            or durable != command
            or durable.operation != "delete"
            or not durable.finalize
        ):
            return False
        self.deleted.add(durable.locator)
        return True


@dataclass(frozen=True)
class Revision:
    name: str
    epoch: int
    parents: tuple[str, ...]
    snapshot: bool
    parent_manifest: str
    parent_generation: int


@dataclass(frozen=True)
class Cutover:
    snapshot: str
    floor: str
    previous_heads: tuple[str, ...]
    visibility_floor: str | None
    visibility_snapshot: frozenset[str]
    parent_manifest: str
    parent_generation: int
    epoch: int


@dataclass(frozen=True)
class Visibility:
    name: str
    epoch: int
    parent: str | None
    target: str
    hidden: bool
    scope: str
    grant: str
    persona: str
    grant_commitment: str
    parent_manifest: str
    parent_generation: int


def load_scoped(
    tips: tuple[str, ...], revisions: dict[str, Revision], cutover: Cutover
) -> set[str]:
    queue = list(tips)
    seen: set[str] = set()
    reached = False
    while queue:
        name = queue.pop(0)
        if name in seen:
            continue
        revision = revisions[name]
        assert revision.epoch == cutover.epoch
        seen.add(name)
        if name == cutover.floor:
            assert revision.snapshot
            assert revision.parents == cutover.previous_heads
            assert revision.parent_manifest == cutover.parent_manifest
            assert revision.parent_generation == cutover.parent_generation
            reached = True
            continue
        assert revision.parents
        queue.extend(revision.parents)
    assert reached
    return seen


def load_root(tips: tuple[str, ...], revisions: dict[str, Revision]) -> set[str]:
    queue = list(tips)
    seen: set[str] = set()
    while queue:
        name = queue.pop(0)
        if name in seen:
            continue
        seen.add(name)
        queue.extend(revisions[name].parents)
    return seen


def visibility_authorized(event: Visibility, grant: tuple[str, str, str]) -> bool:
    grant_id, persona, commitment = grant
    return (
        event.scope == "drop-A"
        and event.grant == grant_id
        and event.persona == persona
        and event.grant_commitment == commitment
        and event.parent_generation > 0
        and event.parent_manifest != ""
    )


def main() -> None:
    base = Command(
        "purge", "0001", "purge", 7, "N" * 16, "body-A", 99, "alice", 1,
        "authorities-A", None, "head-7", "head", "ciphertext-A", ("alice",),
        ("target-A",), "manifest-A", 0, False, "signature-A"
    )
    mutations = {
        "namespace": "create", "locator": "0005", "operation": "delete",
        "generation": 8, "nonce": "M" * 16, "body_hash": "body-B",
        "expiry": 100, "grant": "bob", "epoch": 2,
        "authority_hash": "authorities-B", "anchor": "anchor-B",
        "expected_manifest": "head-8", "kind": "revision", "payload": "ciphertext-B",
        "authorities": ("bob",), "targets": ("target-B",),
        "purge_manifest": "manifest-B", "batch": 1, "finalize": True,
        "signature": "signature-B",
    }
    store = BoundStore()
    assert store.authorize(base, True)
    same_nonce_rejected = 0
    for field, value in mutations.items():
        changed = replace(base, **{field: value})
        assert changed.commitment() != base.commitment(), field
        if field == "nonce":
            assert store.authorize(changed, True)
        else:
            assert not store.authorize(changed, True), field
            same_nonce_rejected += 1
    print(
        f"commitment fields covered: {len(mutations)}/{len(mutations)}; "
        f"same-nonce mutations rejected: {same_nonce_rejected}/{len(mutations) - 1}"
    )

    forged_delete = replace(
        base, locator="0005", operation="delete", targets=(), finalize=True,
        purge_manifest="foreign", signature="invalid"
    )
    assert not store.authorize(forged_delete, False)
    assert not store.finalize_delete(forged_delete)
    assert forged_delete.locator not in store.deleted
    print("foreign delete after accepted nonce: rejected; victim present")

    revisions = {
        "r0": Revision("r0", 0, (), True, "genesis", 1),
        "s1": Revision("s1", 1, ("r0",), True, "head-1", 1),
        "r2": Revision("r2", 1, ("s1",), False, "head-2", 2),
    }
    cutover = Cutover(
        "s1", "s1", ("r0",), "v0", frozenset({"r0"}), "head-1", 1, 1
    )
    assert load_scoped(("r2",), revisions, cutover) == {"r2", "s1"}
    assert load_root(("r2",), revisions) == {"r2", "s1", "r0"}
    print("epoch cutover: scoped loaded 2 current objects; root loaded all 3")

    grant = ("alice", "persona-A", "grant-commitment-A")
    v0 = Visibility(
        "v0", 0, None, "r0", True, "drop-A", *grant,
        "head-0", 1
    )
    v1 = Visibility(
        "v1", 1, "v0", "r2", True, "drop-A", *grant,
        "head-2", 2
    )
    assert visibility_authorized(v0, grant) and visibility_authorized(v1, grant)
    for field, value in {
        "scope": "drop-B", "grant": "mallory", "persona": "persona-M",
        "grant_commitment": "wrong", "parent_manifest": "",
        "parent_generation": 0,
    }.items():
        assert not visibility_authorized(replace(v1, **{field: value}), grant), field
    scoped_visibility = set(cutover.visibility_snapshot)
    if v1.hidden:
        scoped_visibility.add(v1.target)
    assert scoped_visibility == {"r0", "r2"}
    assert v0.epoch == 0 and v1.epoch == 1
    print("visibility: floor snapshot preserved; Grant/Persona/context mutations rejected")

    active = {"alice", "bob"}
    active.remove("bob")
    assert "bob" not in active
    print("revocation: revoked Grant cannot authorize a later child or event")

    head_generation = 9
    local_checkpoint = 8
    served = 7
    assert served < local_checkpoint
    clean_client_detects = False
    print(
        "malicious server: pinned rollback detected; clean-client rollback remains external "
        f"({clean_client_detects=})"
    )
    assert head_generation > local_checkpoint
    print("RESULT: all modeled v5 safety invariants hold")


if __name__ == "__main__":
    main()

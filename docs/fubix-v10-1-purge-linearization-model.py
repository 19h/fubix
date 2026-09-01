#!/usr/bin/env python3
"""Executable abstract model for protocol-v10.1 multi-batch purge linearization.

This model distinguishes the submitted per-chunk reauthorization design from a
corrected durable-operation design. It does not model cryptographic primitive
failure; all signatures and commitments are assumed valid.
"""
from dataclasses import dataclass, field
from enum import Enum, auto
from hashlib import sha256
from typing import Optional, Tuple


def H(*parts: str) -> str:
    h = sha256()
    for p in parts:
        b = p.encode()
        h.update(len(b).to_bytes(4, "big"))
        h.update(b)
    return h.hexdigest()


class OpStatus(Enum):
    PENDING = auto()
    COMPLETE = auto()


@dataclass(frozen=True)
class PurgeManifest:
    anchor: str
    predecessor: str
    targets: Tuple[str, ...]
    operation_nonce: str

    def __post_init__(self):
        if tuple(sorted(set(self.targets))) != self.targets:
            raise ValueError("targets must be sorted and unique")

    @property
    def commitment(self) -> str:
        return H("purge-manifest-v1", self.anchor, self.predecessor,
                 self.operation_nonce, *self.targets)


@dataclass
class DurablePurge:
    manifest: PurgeManifest
    next_index: int = 0
    status: OpStatus = OpStatus.PENDING
    deleted: set[str] = field(default_factory=set)


@dataclass
class VulnerableStore:
    head: str = "H0"
    objects: set[str] = field(default_factory=lambda: {"r0", "r1", "r2"})
    # No durable freeze or operation record.

    def purge_chunk(self, manifest: PurgeManifest, start: int, stop: int) -> bool:
        # Each chunk is reauthorized against mutable current state.
        if self.head != manifest.predecessor:
            return False
        for target in manifest.targets[start:stop]:
            self.objects.discard(target)
        return True

    def edit(self, new_revision: str) -> bool:
        self.objects.add(new_revision)
        self.head = H("head", self.head, new_revision)
        return True


@dataclass
class CorrectedStore:
    head: str = "H0"
    objects: set[str] = field(default_factory=lambda: {"r0", "r1", "r2"})
    purge: Optional[DurablePurge] = None

    def begin(self, manifest: PurgeManifest) -> bool:
        # Atomic linearization point: authenticate current Head, persist the
        # complete operation, and freeze all conflicting mutations before the
        # first destructive side effect.
        if self.purge is not None:
            return self.purge.manifest.commitment == manifest.commitment
        if self.head != manifest.predecessor:
            return False
        if not set(manifest.targets).issubset(self.objects):
            return False
        self.purge = DurablePurge(manifest=manifest)
        return True

    def continue_chunk(self, manifest_commitment: str, max_items: int) -> bool:
        op = self.purge
        if op is None or op.manifest.commitment != manifest_commitment:
            return False
        if op.status is OpStatus.COMPLETE:
            return True
        if max_items <= 0:
            return False
        start = op.next_index
        stop = min(len(op.manifest.targets), start + max_items)
        for target in op.manifest.targets[start:stop]:
            self.objects.discard(target)
            op.deleted.add(target)
        op.next_index = stop
        if stop == len(op.manifest.targets):
            op.status = OpStatus.COMPLETE
        return True

    def edit(self, new_revision: str) -> bool:
        # Every state-changing endpoint checks the durable per-anchor freeze.
        if self.purge is not None and self.purge.status is OpStatus.PENDING:
            return False
        self.objects.add(new_revision)
        self.head = H("head", self.head, new_revision)
        return True

    def crash_restart(self) -> "CorrectedStore":
        # Durable operation and cursor survive restart.
        return CorrectedStore(
            head=self.head,
            objects=set(self.objects),
            purge=self.purge,
        )


def vulnerable_trace() -> dict[str, object]:
    m = PurgeManifest("A", "H0", ("r0", "r1", "r2"), "N")
    s = VulnerableStore()
    first = s.purge_chunk(m, 0, 1)
    edit = s.edit("r3")
    second = s.purge_chunk(m, 1, 3)
    return {
        "first_chunk_accepted": first,
        "concurrent_edit_accepted": edit,
        "later_chunk_accepted": second,
        "objects_remaining": sorted(s.objects),
        "partial_irreversible_effect": first and not second and "r0" not in s.objects,
    }


def corrected_trace() -> dict[str, object]:
    m = PurgeManifest("A", "H0", ("r0", "r1", "r2"), "N")
    s = CorrectedStore()
    begun = s.begin(m)
    first = s.continue_chunk(m.commitment, 1)
    concurrent_edit = s.edit("r3")
    s = s.crash_restart()
    second = s.continue_chunk(m.commitment, 1)
    third = s.continue_chunk(m.commitment, 1)
    replay = s.continue_chunk(m.commitment, 1)
    after = s.edit("r4")
    return {
        "begin_accepted": begun,
        "first_chunk_accepted": first,
        "concurrent_edit_accepted_while_pending": concurrent_edit,
        "restart_preserved_cursor": second,
        "completion_accepted": third,
        "completed_replay_idempotent": replay,
        "objects_remaining": sorted(s.objects),
        "status": s.purge.status.name if s.purge else None,
        "edit_after_terminal_state": after,
    }


def main() -> None:
    v = vulnerable_trace()
    c = corrected_trace()
    print("v10.1 vulnerable multi-batch purge")
    for k, value in v.items():
        print(f"{k}: {value}")
    print("\ncorrected durable purge operation")
    for k, value in c.items():
        print(f"{k}: {value}")

    assert v["partial_irreversible_effect"] is True
    assert v["concurrent_edit_accepted"] is True
    assert v["later_chunk_accepted"] is False
    assert c["concurrent_edit_accepted_while_pending"] is False
    assert c["status"] == "COMPLETE"
    assert c["objects_remaining"] == ["r4"]


if __name__ == "__main__":
    main()

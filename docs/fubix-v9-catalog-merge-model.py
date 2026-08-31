#!/usr/bin/env python3
"""Executable abstract model of v9 catalog authority/checkpoint merge semantics."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Descriptor:
    source: str
    generation: int
    manifest: str
    rights: frozenset[str]
    created_epoch: int

CONTROL = frozenset({"read", "edit", "delete", "delegate", "rotate", "revoke"})
READ = frozenset({"read"})


def v9_record(existing: Descriptor, opened_with: Descriptor) -> Descriptor:
    # Shelf::record preserves title/created_at but unconditionally replaces authority/checkpoint.
    return Descriptor("record replacement", opened_with.generation, opened_with.manifest,
                      opened_with.rights, existing.created_epoch)


def v9_merge(existing: Descriptor, incoming: Descriptor) -> Descriptor:
    # merge_entry keeps local iff local generation >= incoming generation.
    return existing if existing.generation >= incoming.generation else incoming


def v9_absorb_in_order(candidates: list[Descriptor]) -> Descriptor:
    # absorb() is a last-writer insert by Drop scope.
    selected = candidates[0]
    for candidate in candidates[1:]:
        selected = candidate
    return selected


def main() -> None:
    control = Descriptor("local control", 20, "A20", CONTROL, 100)
    reader_same_head = Descriptor("opened read link", 20, "A20", READ, 100)
    downgraded = v9_record(control, reader_same_head)
    print("opening Read Link downgrades stored Control:", downgraded.rights == READ)

    local = Descriptor("local control", 20, "A20", CONTROL, 100)
    recovered = Descriptor("recovered read", 21, "A21", READ, 101)
    merged = v9_merge(local, recovered)
    print("higher-generation recovered Read replaces local Control:", merged.rights == READ)

    conflict = Descriptor("conflicting same generation", 20, "B20", READ, 101)
    same_gen = v9_merge(local, conflict)
    print("same-generation manifest conflict is reported:", False)
    print("same-generation conflict silently keeps:", same_gen.source)

    old_slot_control = Descriptor("older slot Control", 25, "A25", CONTROL, 100)
    later_slot_read = Descriptor("later slot Read", 18, "A18", READ, 101)
    recovered_last = v9_absorb_in_order([old_slot_control, later_slot_read])
    print("duplicate-slot recovery can select weaker stale descriptor:", recovered_last.rights == READ)

    corrected_rights = control.rights | reader_same_head.rights
    print("authority-lattice merge retains Control:", corrected_rights == CONTROL)

if __name__ == "__main__":
    main()

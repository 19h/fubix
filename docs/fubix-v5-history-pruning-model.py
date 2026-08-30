#!/usr/bin/env python3
"""Executable abstract model of Fubix v5 Head-selection authorization.

The model mirrors the server-visible v5 rule in
crates/fubix-store/src/engine.rs:747-776: a HeadEdit is accepted when a
one-element selected set changes to another one-element set, or when one new
opaque digest is unioned into the set. The server does not bind that digest to
an authorized immutable revision or its signed parent set.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping


@dataclass(frozen=True)
class Revision:
    digest: str
    parents: tuple[str, ...]


def v5_head_edit_shape(before: tuple[str, ...], after: tuple[str, ...]) -> bool:
    before = tuple(sorted(set(before)))
    after = tuple(sorted(set(after)))
    return (
        len(before) == 1
        and len(after) == 1
        and before != after
    ) or (
        len(after) == len(before) + 1
        and all(head in after for head in before)
    )


def v5_head_merge_shape(before: tuple[str, ...], after: tuple[str, ...]) -> bool:
    return len(set(before)) > 1 and len(set(after)) == 1 and set(before) != set(after)


def reachable(tips: tuple[str, ...], objects: Mapping[str, Revision]) -> set[str] | None:
    """Return reachable revision digests, or None when a selected link is absent."""
    todo = list(tips)
    seen: set[str] = set()
    while todo:
        digest = todo.pop()
        if digest in seen:
            continue
        revision = objects.get(digest)
        if revision is None:
            return None
        seen.add(digest)
        todo.extend(revision.parents)
    return seen


def corrected_transition(
    before: tuple[str, ...],
    after: tuple[str, ...],
    selected_revision: Revision | None,
    operation: str,
) -> bool:
    """Minimal repair: consume an exact persisted-child transition permit."""
    if selected_revision is None or tuple(sorted(set(after))) != (selected_revision.digest,):
        return False
    expected = tuple(sorted(set(before)))
    parents = tuple(sorted(set(selected_revision.parents)))
    if operation == "edit":
        return len(expected) == 1 and parents == expected
    if operation == "merge":
        return len(expected) > 1 and parents == expected
    return False


def main() -> None:
    objects = {
        "r0": Revision("r0", ()),
        "r1": Revision("r1", ("r0",)),
        "r2": Revision("r2", ("r1",)),
    }
    before = ("r2",)

    missing = ("not-stored",)
    missing_accepted = v5_head_edit_shape(before, missing)
    missing_open = reachable(missing, objects)

    reset = Revision("reset", ())
    objects_with_reset = dict(objects)
    objects_with_reset[reset.digest] = reset
    reset_accepted = v5_head_edit_shape(before, (reset.digest,))
    reset_reachable = reachable((reset.digest,), objects_with_reset)
    pruned = set(objects) - (reset_reachable or set())

    fork_before = ("left", "right")
    arbitrary_merge = Revision("merge-omits-both", ("left",))
    merge_shape_accepted = v5_head_merge_shape(fork_before, (arbitrary_merge.digest,))

    valid_successor = Revision("r3", ("r2",))
    valid_merge = Revision("merged", tuple(sorted(fork_before)))

    print("v5 vulnerable model")
    print(f"missing selected digest accepted by HeadEdit shape: {missing_accepted}")
    print(f"clean reader can traverse missing selection: {missing_open is not None}")
    print(f"parentless reset accepted after genesis: {reset_accepted}")
    print(f"reachable after reset: {sorted(reset_reachable or set())}")
    print(f"silently unreachable prior history: {sorted(pruned)}")
    print(f"merge selecting revision that omits a live branch accepted by shape: {merge_shape_accepted}")
    print()
    print("request-bound transition-permit model")
    print(f"missing selection accepted: {corrected_transition(before, missing, None, 'edit')}")
    print(f"parentless reset accepted: {corrected_transition(before, (reset.digest,), reset, 'edit')}")
    print(
        "exact one-tip successor accepted: "
        f"{corrected_transition(before, (valid_successor.digest,), valid_successor, 'edit')}"
    )
    print(
        "exact all-tip merge accepted: "
        f"{corrected_transition(fork_before, (valid_merge.digest,), valid_merge, 'merge')}"
    )
    print(
        "branch-omitting merge accepted: "
        f"{corrected_transition(fork_before, (arbitrary_merge.digest,), arbitrary_merge, 'merge')}"
    )


if __name__ == "__main__":
    main()

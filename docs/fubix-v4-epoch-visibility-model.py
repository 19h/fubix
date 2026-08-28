#!/usr/bin/env python3
"""Executable abstract model of fubix v4 epoch/visibility loading failures.

This models the client behavior in asd3.zip:

* a scoped capability carries only explicitly granted epoch keys;
* rotate() advances Head.key_epoch without creating a cutover snapshot;
* load_history() starts at every selected tip and recursively loads every parent;
* every revision/event requires the key named in its stored header;
* every visibility event is additionally rejected unless its stored epoch equals
  the *current* Head epoch.

This is a source-grounded state-machine reproduction, not a binary exploit.
"""

from __future__ import annotations

from dataclasses import dataclass


class Unauthorized(Exception):
    pass


class Tampered(Exception):
    pass


@dataclass(frozen=True)
class Revision:
    name: str
    epoch: int
    parents: tuple[str, ...]
    payload_kind: str


@dataclass(frozen=True)
class VisibilityEvent:
    name: str
    epoch: int
    parent: str | None


def load_revisions_v4(
    tips: tuple[str, ...], revisions: dict[str, Revision], available_epochs: set[int]
) -> tuple[str, ...]:
    queue = list(tips)
    seen: set[str] = set()
    order: list[str] = []
    while queue:
        name = queue.pop(0)
        if name in seen:
            continue
        seen.add(name)
        revision = revisions[name]
        if revision.epoch not in available_epochs:
            raise Unauthorized(f"missing epoch {revision.epoch} for revision {name}")
        order.append(name)
        queue.extend(revision.parents)
    return tuple(order)


def load_visibility_v4(
    tip: str | None,
    events: dict[str, VisibilityEvent],
    available_epochs: set[int],
    current_head_epoch: int,
) -> tuple[str, ...]:
    loaded: list[str] = []
    cursor = tip
    while cursor is not None:
        event = events[cursor]
        if event.epoch not in available_epochs:
            raise Unauthorized(f"missing epoch {event.epoch} for visibility {cursor}")
        # Concrete v4 check: stored.payload.header.key_epoch != self.head.key_epoch.
        if event.epoch != current_head_epoch:
            raise Tampered(
                f"visibility {cursor} epoch {event.epoch} != current Head epoch {current_head_epoch}"
            )
        loaded.append(cursor)
        cursor = event.parent
    return tuple(loaded)


def load_revisions_with_cutover(
    tips: tuple[str, ...],
    revisions: dict[str, Revision],
    available_epochs: set[int],
    authenticated_cutover_snapshot: str,
) -> tuple[str, ...]:
    """Reference behavior for a late-reader current-state view.

    The authenticated Head says that `authenticated_cutover_snapshot` is a full
    snapshot and the history floor. The loader verifies and includes it, then does
    not traverse its pre-cutover parents.
    """
    queue = list(tips)
    seen: set[str] = set()
    order: list[str] = []
    while queue:
        name = queue.pop(0)
        if name in seen:
            continue
        seen.add(name)
        revision = revisions[name]
        if revision.epoch not in available_epochs:
            raise Unauthorized(f"missing epoch {revision.epoch} for revision {name}")
        order.append(name)
        if name == authenticated_cutover_snapshot:
            if revision.payload_kind != "Snapshot":
                raise Tampered("authenticated cutover is not a full snapshot")
            continue
        queue.extend(revision.parents)
    return tuple(order)


def expect_failure(label: str, function, expected: type[Exception]) -> str:
    try:
        function()
    except expected as error:
        message = f"{label}: FAILS as expected ({error})"
        print(message)
        return message
    raise AssertionError(f"{label}: unexpectedly succeeded")


def main() -> None:
    r0 = Revision("r0", epoch=0, parents=(), payload_kind="Snapshot")
    r1_patch = Revision("r1-patch", epoch=1, parents=("r0",), payload_kind="Patch")
    r1_snapshot = Revision("r1-snapshot", epoch=1, parents=("r0",), payload_kind="Snapshot")
    revisions = {revision.name: revision for revision in (r0, r1_patch, r1_snapshot)}
    scoped_current_only = {1}

    print("fubix v4 scoped-epoch loading")
    expect_failure(
        "immediately after rotate, Head still selects epoch-0 tip",
        lambda: load_revisions_v4(("r0",), revisions, scoped_current_only),
        Unauthorized,
    )
    expect_failure(
        "first epoch-1 patch follows epoch-0 parent",
        lambda: load_revisions_v4(("r1-patch",), revisions, scoped_current_only),
        Unauthorized,
    )
    expect_failure(
        "even an epoch-1 full snapshot still traverses epoch-0 parent",
        lambda: load_revisions_v4(("r1-snapshot",), revisions, scoped_current_only),
        Unauthorized,
    )

    print("\nfubix v4 visibility loading")
    events = {
        "v0": VisibilityEvent("v0", epoch=0, parent=None),
        "v1": VisibilityEvent("v1", epoch=1, parent="v0"),
    }
    expect_failure(
        "full-root holder opens pre-rotation visibility event after rotate",
        lambda: load_visibility_v4("v0", events, {0, 1}, current_head_epoch=1),
        Tampered,
    )
    expect_failure(
        "new event chains to old event and eventually rejects old epoch",
        lambda: load_visibility_v4("v1", events, {0, 1}, current_head_epoch=1),
        Tampered,
    )

    print("\nauthenticated cutover reference behavior")
    loaded = load_revisions_with_cutover(
        ("r1-snapshot",),
        revisions,
        scoped_current_only,
        authenticated_cutover_snapshot="r1-snapshot",
    )
    print(f"current-epoch-only reader loaded: {loaded}")
    assert loaded == ("r1-snapshot",)

    print(
        "\nRESULT: explicit epoch keys alone do not implement future-key redaction; "
        "rotation needs an authenticated full-snapshot cutover/history floor, and "
        "visibility history needs epoch-correct verification or its own key/cutover scheme."
    )


if __name__ == "__main__":
    main()

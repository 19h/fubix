#!/usr/bin/env python3
"""Executable safety model for prepared-mutation reconciliation."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Head:
    generation: int
    digest: str
    parent: str | None


PREDECESSOR = Head(10, "P", None)
SUCCESSOR = Head(11, "S", "P")
DESCENDANT = Head(12, "D", "S")


def descends(candidate: Head, ancestor: Head, graph: dict[str, Head]) -> bool:
    current = candidate
    while True:
        if current.digest == ancestor.digest:
            return True
        if current.parent is None or current.parent not in graph:
            return False
        current = graph[current.parent]


def vulnerable_reconcile(remote: Head) -> tuple[Head, bool]:
    """Authenticate D, persist S, and clear the journal: the v10 regression."""
    graph = {head.digest: head for head in (PREDECESSOR, SUCCESSOR, DESCENDANT)}
    assert descends(remote, SUCCESSOR, graph)
    return SUCCESSOR, True


def corrected_reconcile(remote: Head) -> tuple[Head, bool]:
    """Persist the exact highest authenticated observation before clearing."""
    graph = {head.digest: head for head in (PREDECESSOR, SUCCESSOR, DESCENDANT)}
    assert descends(remote, SUCCESSOR, graph)
    durable = remote
    journal_cleared = durable.digest == remote.digest
    return durable, journal_cleared


def main() -> None:
    vulnerable_anchor, vulnerable_clear = vulnerable_reconcile(DESCENDANT)
    corrected_anchor, corrected_clear = corrected_reconcile(DESCENDANT)

    print("remote authenticated descendant:", DESCENDANT.digest)
    print("vulnerable durable anchor:", vulnerable_anchor.digest)
    print("vulnerable journal cleared:", vulnerable_clear)
    print("vulnerable replay to S accepted:", vulnerable_anchor == SUCCESSOR)
    print("corrected durable anchor:", corrected_anchor.digest)
    print("corrected journal cleared:", corrected_clear)
    print("corrected replay to S rejected:", corrected_anchor.generation > SUCCESSOR.generation)

    assert vulnerable_anchor == SUCCESSOR and vulnerable_clear
    assert corrected_anchor == DESCENDANT and corrected_clear
    assert corrected_anchor.generation > SUCCESSOR.generation


if __name__ == "__main__":
    main()

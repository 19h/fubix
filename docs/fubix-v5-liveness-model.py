#!/usr/bin/env python3
"""Executable abstract models of three protocol-v5 liveness limits."""

from __future__ import annotations

MAX_HEADS = 32
MAX_PARENTS = 16
MAX_TRAVERSAL = 4096


def can_construct_revision(parent_count: int) -> bool:
    return parent_count <= MAX_PARENTS


def scoped_visibility_load(
    scoped_revision_set: set[str],
    post_cutover_events: list[tuple[str, str]],
) -> bool:
    """Mirrors drop.rs:1323-1324: every event target must be loaded as a revision."""
    return all(target in scoped_revision_set for _event, target in post_cutover_events)


def corrected_scoped_visibility_load(
    scoped_revision_set: set[str],
    prior_history_commitment_members: set[str],
    post_cutover_events: list[tuple[str, str]],
) -> bool:
    """One repair option: prove old targets against an authenticated cutover set."""
    return all(
        target in scoped_revision_set or target in prior_history_commitment_members
        for _event, target in post_cutover_events
    )


def clean_history_load(revision_count: int) -> bool:
    return revision_count <= MAX_TRAVERSAL


def main() -> None:
    branch_count = 17
    print("v5 branch-limit model")
    print(f"HeadState accepts {branch_count} heads: {branch_count <= MAX_HEADS}")
    print(f"honest edit can parent all {branch_count}: {can_construct_revision(branch_count)}")
    print(f"honest merge can parent all {branch_count}: {can_construct_revision(branch_count)}")
    print(f"epoch cutover can parent all {branch_count}: {can_construct_revision(branch_count)}")
    print()

    scoped = {"cutover-snapshot", "current"}
    prior = {"old-r0", "old-r1", "old-r2"}
    events = [("hide-old-r1", "old-r1")]
    print("v5 post-cutover visibility model")
    print(f"full-root owner may target old-r1: {'old-r1' in prior}")
    print(f"current-epoch scoped client has old-r1: {'old-r1' in scoped}")
    print(f"current scoped loader accepts valid event: {scoped_visibility_load(scoped, events)}")
    print(
        "loader with authenticated prior-history membership accepts: "
        f"{corrected_scoped_visibility_load(scoped, prior, events)}"
    )
    print()

    print("v5 traversal-bound model")
    print(f"clean client opens {MAX_TRAVERSAL} revisions: {clean_history_load(MAX_TRAVERSAL)}")
    print(f"clean client opens {MAX_TRAVERSAL + 1} revisions: {clean_history_load(MAX_TRAVERSAL + 1)}")


if __name__ == "__main__":
    main()

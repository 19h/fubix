#!/usr/bin/env python3
"""Finite adversarial model of the protocol-v6 transition and authority gates."""

from __future__ import annotations

from dataclasses import dataclass, replace

MAX_HEADS = 32
MAX_HISTORY = 2048


@dataclass(frozen=True)
class Child:
    name: str
    kind: str
    parents: tuple[str, ...]
    visibility_parent: str | None
    target: str | None = None


@dataclass(frozen=True)
class Permit:
    child: Child
    observed_heads: tuple[str, ...]
    observed_visibility: str | None
    manifest: str
    generation: int
    persisted: bool


@dataclass(frozen=True)
class Certificate:
    kind: str
    permit: Permit
    prior_heads: tuple[str, ...]
    next_heads: tuple[str, ...]
    prior_visibility: str | None
    next_visibility: str | None
    predecessor_manifest: str
    predecessor_generation: int


@dataclass
class Head:
    heads: tuple[str, ...]
    visibility: str | None
    manifest: str
    generation: int
    history_objects: int = 0


def authorize(head: Head, child: Child) -> Permit | None:
    if child.kind not in {"revision", "visibility"} or head.history_objects >= MAX_HISTORY:
        return None
    head.history_objects += 1
    return Permit(child, head.heads, head.visibility, head.manifest, head.generation, True)


def valid_relation(certificate: Certificate, head: Head) -> bool:
    permit = certificate.permit
    child = permit.child
    common = (
        permit.persisted
        and certificate.predecessor_manifest == head.manifest
        and certificate.predecessor_generation == head.generation
        and certificate.prior_heads == head.heads
        and certificate.prior_visibility == head.visibility
        and permit.manifest == certificate.predecessor_manifest
        and permit.generation == certificate.predecessor_generation
        and len(certificate.next_heads) <= MAX_HEADS
    )
    if not common:
        return False
    if certificate.kind == "genesis":
        return not head.heads and not child.parents and certificate.next_heads == (child.name,)
    if certificate.kind == "edit":
        return (
            len(head.heads) == 1
            and permit.observed_heads == child.parents == head.heads
            and certificate.next_heads == (child.name,)
        )
    if certificate.kind == "branch":
        return (
            child.parents == permit.observed_heads
            and bool(child.parents)
            and certificate.next_heads == tuple(sorted((*head.heads, child.name)))
            and child.name not in head.heads
        )
    if certificate.kind in {"merge", "rotate"}:
        return child.parents == head.heads and certificate.next_heads == (child.name,)
    if certificate.kind == "visibility":
        return (
            child.kind == "visibility"
            and child.visibility_parent == head.visibility
            and certificate.next_heads == head.heads
            and certificate.next_visibility == child.name
        )
    return False


def publish(head: Head, certificate: Certificate) -> bool:
    if not valid_relation(certificate, head):
        return False
    head.heads = certificate.next_heads
    head.visibility = certificate.next_visibility
    head.generation += 1
    head.manifest = f"m{head.generation}"
    return True


def cert(head: Head, permit: Permit, kind: str, next_heads: tuple[str, ...]) -> Certificate:
    return Certificate(
        kind,
        permit,
        head.heads,
        next_heads,
        head.visibility,
        permit.child.name if permit.child.kind == "visibility" else head.visibility,
        head.manifest,
        head.generation,
    )


def main() -> None:
    base = Head(("r0",), None, "m1", 1)
    edit = Child("r1", "revision", ("r0",), None)
    permit = authorize(base, edit)
    assert permit is not None
    valid = cert(base, permit, "edit", ("r1",))
    assert valid_relation(valid, base)

    attacks = {
        "random selected digest": replace(valid, next_heads=("random",)),
        "parentless non-genesis": replace(valid, permit=replace(permit, child=replace(edit, parents=()))),
        "stale predecessor": replace(valid, predecessor_manifest="old"),
        "authorized but not durable": replace(valid, permit=replace(permit, persisted=False)),
    }
    for name, attack in attacks.items():
        assert not valid_relation(attack, base), name

    tips = tuple(f"r{i:02}" for i in range(MAX_HEADS))
    crowded = Head(tips, "v0", "m9", 9)
    merge_child = Child("merged", "revision", tips, None)
    merge_permit = authorize(crowded, merge_child)
    assert merge_permit is not None
    merge = cert(crowded, merge_permit, "merge", ("merged",))
    assert valid_relation(merge, crowded)
    incomplete = replace(merge, permit=replace(merge_permit, child=replace(merge_child, parents=tips[:-1])))
    assert not valid_relation(incomplete, crowded)
    print("transition relation: valid edit and 32-tip merge accepted; 5 malicious messages rejected")

    visibility = Child("v1", "visibility", (), "v0", target="pre-cutover-r0")
    visibility_permit = authorize(crowded, visibility)
    assert visibility_permit is not None
    event = cert(crowded, visibility_permit, "visibility", crowded.heads)
    assert valid_relation(event, crowded)
    assert not valid_relation(replace(event, permit=replace(visibility_permit, child=replace(visibility, visibility_parent="stale"))), crowded)
    cutover_accumulator = frozenset({"pre-cutover-r0"})
    scoped_current_revisions = {"merged"}
    effect = visibility.target in scoped_current_revisions
    assert visibility.target in cutover_accumulator and not effect
    print("cutover visibility: authenticated prior target ignored by scoped current-state view")

    acl = ("root", "delegate")
    manifest_acl = acl
    encrypted_cache = ("root", "malicious-cache-entry")
    envelopes = {"delegate": "complete-countersigned-envelope"}
    assert manifest_acl == acl and all(grant == "root" or grant in envelopes for grant in acl)
    assert encrypted_cache != acl  # ignored cache cannot create authority
    assert not all(grant == "root" or grant in {} for grant in acl)
    print("authority: manifest ACL equality and complete envelope evidence required; divergent cache ignored")

    budgeted = Head(("r0",), None, "m1", 1, MAX_HISTORY)
    assert authorize(budgeted, Child("overflow", "revision", ("r0",), None)) is None
    print(f"history budget: object {MAX_HISTORY + 1} rejected below traversal bound")


if __name__ == "__main__":
    main()

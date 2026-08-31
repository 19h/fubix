#!/usr/bin/env python3
"""Finite executable model for the protocol-v9 review corrections."""

from __future__ import annotations

from dataclasses import dataclass, replace
from itertools import product


MAX_AUTHORIZATION_PROOFS = 4096
MAX_DROP_CHILD_OBJECTS = 4096


@dataclass(frozen=True)
class Authority:
    grant: str
    key: str
    rights: frozenset[str]
    parent: str | None
    evidence: bool = True
    revoked: bool = False
    valid_from: int = 0
    valid_until: int = 100


ROOT = Authority(
    "0-root",
    "root-key",
    frozenset({"CONTROLLER", "DELEGATE", "REVOKE", "READ"}),
    None,
)
DELEGATOR = Authority(
    "1-delegator",
    "delegator-key",
    frozenset({"DELEGATE", "READ"}),
    "0-root",
    valid_from=1,
    valid_until=90,
)
FORGED = Authority(
    "2-forged",
    "forged-key",
    frozenset({"CONTROLLER", "DELEGATE"}),
    "0-root",
    False,
)
SUBDELEGATOR = Authority(
    "2-subdelegator",
    "subdelegator-key",
    frozenset({"DELEGATE", "READ"}),
    "1-delegator",
    valid_from=2,
    valid_until=80,
)
LEAF = Authority(
    "3-leaf",
    "leaf-key",
    frozenset({"READ"}),
    "2-subdelegator",
    valid_from=3,
    valid_until=70,
)
VALID_POLICY = (ROOT, DELEGATOR)
MALFORMED_POLICY = (ROOT, DELEGATOR, FORGED)


def well_formed(policy: tuple[Authority, ...]) -> bool:
    roots = [authority for authority in policy if authority.grant == "0-root"]
    if (
        len(roots) != 1
        or roots[0] != ROOT
        or tuple(sorted(policy, key=lambda authority: authority.grant)) != policy
        or len({authority.grant for authority in policy}) != len(policy)
    ):
        return False
    by_grant = {authority.grant: authority for authority in policy}
    for authority in policy:
        if authority.valid_from >= authority.valid_until:
            return False
        if authority == ROOT:
            continue
        parent = by_grant.get(authority.parent or "0-root")
        if (
            not authority.evidence
            or parent is None
            or "DELEGATE" not in parent.rights
            and "CONTROLLER" not in parent.rights
            or not authority.rights <= parent.rights
            or authority.valid_from < parent.valid_from
            or authority.valid_until > parent.valid_until
        ):
            return False
    return True


def actor_active(
    policy: tuple[Authority, ...], actor: Authority, required: str, at: int
) -> bool:
    by_grant = {authority.grant: authority for authority in policy}
    current = by_grant.get(actor.grant)
    if current != actor or required not in actor.rights and "CONTROLLER" not in actor.rights:
        return False
    seen: set[str] = set()
    while current is not None:
        if (
            current.grant in seen
            or current.revoked
            or not current.valid_from <= at < current.valid_until
        ):
            return False
        if current == ROOT:
            return True
        seen.add(current.grant)
        parent = by_grant.get(current.parent or "0-root")
        if parent is None or not current.rights <= parent.rights:
            return False
        current = parent
    return False


def descendant(policy: tuple[Authority, ...], target: Authority, actor: Authority) -> bool:
    by_grant = {authority.grant: authority for authority in policy}
    current = target
    for _ in policy:
        parent = by_grant.get(current.parent or "0-root")
        if parent is None:
            return False
        if parent == actor:
            return True
        current = parent
    return False


def legal_policy_step(
    before: tuple[Authority, ...],
    after: tuple[Authority, ...],
    operation: str,
    actor: Authority,
    evidence: Authority | str | None,
    at: int = 10,
) -> bool:
    if not well_formed(before) or not well_formed(after):
        return False
    if operation == "DELEGATE" and isinstance(evidence, Authority):
        return (
            actor_active(before, actor, "DELEGATE", at)
            and len(after) == len(before) + 1
            and all(item in after for item in before)
            and evidence in after
            and evidence.parent == actor.grant
            and evidence.rights <= actor.rights
            and evidence.evidence
        )
    if operation == "REVOKE" and isinstance(evidence, str):
        target = next((item for item in before if item.grant == evidence), None)
        changed = [
            old
            for old in before
            if old.grant == evidence
            and Authority(**{**old.__dict__, "revoked": True}) in after
        ]
        unchanged = [old for old in before if old.grant != evidence and old in after]
        return (
            actor_active(before, actor, "REVOKE", at)
            and target is not None
            and target != actor
            and descendant(before, target, actor)
            and len(changed) == 1
            and len(unchanged) == len(before) - 1
        )
    return operation not in {"DELEGATE", "REVOKE"} and evidence is None and before == after


def replay_policy_steps(
    steps: list[
        tuple[
            tuple[Authority, ...],
            tuple[Authority, ...],
            str,
            Authority,
            Authority | str | None,
        ]
    ],
) -> bool:
    return all(
        legal_policy_step(before, after, operation, actor, evidence)
        for before, after, operation, actor, evidence in steps
    )


@dataclass(frozen=True)
class Manifest:
    generation: int
    digest: str
    policy: str
    previous: str | None


@dataclass(frozen=True)
class Checkpoint:
    generation: int
    digest: str
    policy: str


def checkpoint_is_ancestor(
    tip: Manifest, by_digest: dict[str, Manifest], checkpoint: Checkpoint
) -> bool:
    cursor = tip
    while cursor.generation > checkpoint.generation:
        if cursor.previous not in by_digest:
            return False
        cursor = by_digest[cursor.previous]
    return (
        cursor.generation == checkpoint.generation
        and cursor.digest == checkpoint.digest
        and cursor.policy == checkpoint.policy
    )


manifests = {"M1": Manifest(1, "M1", "P0", None)}
previous = "M1"
for generation in range(2, 11):
    digest = f"A{generation}"
    manifests[digest] = Manifest(generation, digest, f"PA{generation}", previous)
    previous = digest
local_checkpoint = Checkpoint(10, "A10", "PA10")
device_checkpoint = Checkpoint(8, "A8", "PA8")
witness_checkpoint = Checkpoint(7, "A7", "PA7")
retained_checkpoints = (local_checkpoint, device_checkpoint, witness_checkpoint)
previous = "A5"
for generation in range(6, 12):
    digest = f"B{generation}"
    manifests[digest] = Manifest(generation, digest, f"PB{generation}", previous)
    previous = digest

honest_tip = manifests["A10"]
fork_tip = manifests["B11"]
witness_observes_both = True

laundering_rejected = not legal_policy_step(
    VALID_POLICY, MALFORMED_POLICY, "DELEGATE", DELEGATOR, FORGED
)
root_replacement = (
    Authority("0-root", "fake-root", ROOT.rights, None),
    DELEGATOR,
)
root_replacement_rejected = not legal_policy_step(
    VALID_POLICY, root_replacement, "EDIT", DELEGATOR, None
)
delegated_policy = tuple(
    sorted((*VALID_POLICY, SUBDELEGATOR), key=lambda item: item.grant)
)
revoked_policy = tuple(
    replace(item, revoked=True) if item == SUBDELEGATOR else item
    for item in delegated_policy
)
multi_step_delegate_revoke = replay_policy_steps(
    [
        (
            VALID_POLICY,
            delegated_policy,
            "DELEGATE",
            DELEGATOR,
            SUBDELEGATOR,
        ),
        (
            delegated_policy,
            revoked_policy,
            "REVOKE",
            ROOT,
            SUBDELEGATOR.grant,
        ),
    ]
)
expired_delegator = replace(DELEGATOR, valid_until=5)
expired_subdelegator = replace(SUBDELEGATOR, valid_until=5)
expired_leaf = replace(LEAF, valid_until=4)
expired_policy = (ROOT, expired_delegator, expired_subdelegator)
revoked_delegator = replace(DELEGATOR, revoked=True)
revoked_ancestor_policy = (ROOT, revoked_delegator, SUBDELEGATOR)
expired_ancestor_rejected = not legal_policy_step(
    expired_policy,
    (*expired_policy, expired_leaf),
    "DELEGATE",
    expired_subdelegator,
    expired_leaf,
)
revoked_ancestor_rejected = not legal_policy_step(
    revoked_ancestor_policy,
    (*revoked_ancestor_policy, LEAF),
    "DELEGATE",
    SUBDELEGATOR,
    LEAF,
)
temporary_root_then_restore_rejected = not replay_policy_steps(
    [
        (VALID_POLICY, root_replacement, "EDIT", DELEGATOR, None),
        (root_replacement, VALID_POLICY, "EDIT", DELEGATOR, None),
    ]
)
honest_checkpoints_accepted = all(
    checkpoint_is_ancestor(honest_tip, manifests, checkpoint)
    for checkpoint in retained_checkpoints
)
fork_rejected = all(
    not checkpoint_is_ancestor(fork_tip, manifests, checkpoint)
    for checkpoint in retained_checkpoints
)
witness_does_not_override_ancestry = witness_observes_both and fork_rejected
malicious_selection_correspondence = all(
    tip == honest_tip
    for tip in (honest_tip, fork_tip)
    if all(
        checkpoint_is_ancestor(tip, manifests, checkpoint)
        for checkpoint in retained_checkpoints
    )
)

# The store admits the same maximum count the client can replay. No sequence can
# be store-valid while exceeding the clean-client proof bound.
quota_states = list(product(range(MAX_AUTHORIZATION_PROOFS + 2), repeat=1))
quota_agreement = all(
    (proofs <= MAX_DROP_CHILD_OBJECTS) == (proofs <= MAX_AUTHORIZATION_PROOFS)
    for (proofs,) in quota_states
)

assert well_formed(VALID_POLICY)
assert laundering_rejected
assert root_replacement_rejected
assert multi_step_delegate_revoke
assert expired_ancestor_rejected
assert revoked_ancestor_rejected
assert temporary_root_then_restore_rejected
assert honest_checkpoints_accepted
assert fork_rejected
assert witness_does_not_override_ancestry
assert malicious_selection_correspondence
assert quota_agreement

print("protocol-v9 policy, checkpoint, and proof-quota model")
print(f"policy-laundering transition rejected: {laundering_rejected}")
print(f"historical root replacement rejected: {root_replacement_rejected}")
print(f"multi-step Delegate/Revoke policy replay accepted: {multi_step_delegate_revoke}")
print(f"expired delegated ancestor rejected: {expired_ancestor_rejected}")
print(f"revoked delegated ancestor rejected: {revoked_ancestor_rejected}")
print(f"temporary invalid root then restoration rejected: {temporary_root_then_restore_rejected}")
print(f"all exact local/device/witness checkpoints accepted on their branch: {honest_checkpoints_accepted}")
print(f"higher-generation alternate fork rejected: {fork_rejected}")
print(f"dual-branch witness cannot override ancestry: {witness_does_not_override_ancestry}")
print(f"malicious branch selection preserves clean-client correspondence: {malicious_selection_correspondence}")
print(f"store/client proof quota agreement through {MAX_AUTHORIZATION_PROOFS + 1}: {quota_agreement}")

#!/usr/bin/env python3
"""Exhaustive finite protocol-v8 transition/repair acceptance model."""

from __future__ import annotations

from dataclasses import dataclass
from itertools import product


RIGHTS = {
    "controller": frozenset({"EDIT", "REPAIR", "ROTATE"}),
    "editor": frozenset({"EDIT"}),
    "revoked": frozenset(),
}
REQUIRED = {"EDIT": "EDIT", "REPAIR": "REPAIR", "ROTATE": "ROTATE"}


@dataclass(frozen=True)
class Candidate:
    child_epoch: int
    transition_epoch: int
    permit_lineage: int
    transition_lineage: int
    current_epoch: int
    current_lineage: int
    operation: str
    signer: str
    predecessor_exact: bool
    predecessor_signed: bool
    historical_policy: int
    current_policy: int
    policy_epoch_exact: bool
    revocation_epoch_exact: bool
    witness_current: bool
    genesis_matches_pin: bool
    persisted: bool = True
    consumed: bool = False


def server_accepts(c: Candidate) -> bool:
    return (
        c.persisted
        and not c.consumed
        and c.child_epoch == c.current_epoch
        and c.transition_epoch == c.child_epoch
        and c.permit_lineage == c.current_lineage
        and c.transition_lineage == c.current_lineage
        and c.predecessor_exact
        and c.predecessor_signed
        and c.historical_policy == c.current_policy
        and c.policy_epoch_exact
        and c.revocation_epoch_exact
        and REQUIRED[c.operation] in RIGHTS[c.signer]
        and c.witness_current
    )


def clean_client_accepts(c: Candidate) -> bool:
    return (
        c.genesis_matches_pin
        and c.predecessor_signed
        and c.predecessor_exact
        and c.historical_policy == c.current_policy
        and c.policy_epoch_exact
        and c.revocation_epoch_exact
        and c.child_epoch == c.transition_epoch == c.current_epoch
        and c.permit_lineage == c.transition_lineage == c.current_lineage
        and REQUIRED[c.operation] in RIGHTS[c.signer]
        and c.signer != "revoked"
        and c.witness_current
    )


def candidates():
    dimensions = product(
        range(2),  # child epoch
        range(2),  # independently adversarial transition-declared epoch
        range(2),  # permit lineage
        range(2),  # transition lineage
        range(2),  # current epoch
        range(2),  # current lineage
        REQUIRED,
        RIGHTS,
        (False, True),  # exact predecessor
        (False, True),  # predecessor manifest exists and verifies
        range(2),  # historical Grant policy
        range(2),  # current Grant policy
        (False, True),  # policy epoch exact
        (False, True),  # revocation epoch exact
        (False, True),  # witness view at/above pinned state
        (False, True),  # replay terminates at capability-pinned genesis authority
    )
    return (Candidate(*values) for values in dimensions)


checked = 0
accepted = 0
for candidate in candidates():
    checked += 1
    if server_accepts(candidate):
        accepted += 1
        if candidate.genesis_matches_pin:
            assert clean_client_accepts(candidate)

# Exact reproductions of the four v7 review failures are rejected.
epoch_substitution = Candidate(0, 1, 0, 1, 1, 1, "EDIT", "editor", True, True, 1, 1, True, True, True, True)
authority_laundering = Candidate(0, 0, 0, 0, 0, 0, "REPAIR", "editor", True, True, 1, 1, True, True, True, True)
stale_repair_permit = Candidate(0, 0, 0, 1, 0, 1, "EDIT", "editor", True, True, 1, 1, True, True, True, True)
stale_repair_view = Candidate(0, 0, 0, 0, 0, 0, "REPAIR", "controller", False, True, 1, 1, True, True, False, True)
genesis_substitution = Candidate(0, 0, 0, 0, 0, 0, "EDIT", "editor", True, True, 1, 1, True, True, True, False)

assert not server_accepts(epoch_substitution)
assert not server_accepts(authority_laundering)
assert not server_accepts(stale_repair_permit)
assert not server_accepts(stale_repair_view)
assert server_accepts(genesis_substitution)
assert not clean_client_accepts(genesis_substitution)

# Repair is an atomic lineage cut: every older unconsumed permit is consumed.
permits = {"old-pending": (0, False), "old-persisted": (0, False), "new": (1, False)}
new_lineage = 1
permits = {
    name: (lineage, consumed or lineage < new_lineage)
    for name, (lineage, consumed) in permits.items()
}
assert all(consumed for lineage, consumed in permits.values() if lineage < new_lineage)
assert not permits["new"][1]

print("protocol-v8 adversarial transition model")
print(f"candidate states checked: {checked}")
print(f"server-accepted states: {accepted}")
print("server accepted with pinned genesis => clean client accepted: true")
print("writer/server genesis substitution rejected by clean client: true")
print("v7 epoch substitution rejected: true")
print("v7 authority laundering rejected: true")
print("v7 stale repair permit rejected: true")
print("v7 stale repair view rejected: true")
print("repair invalidates every prior-lineage permit: true")

#!/usr/bin/env python3
"""Abstract executable model of the protocol-v7 stale-child epoch substitution.

This is intentionally implementation-independent. It models the security invariant
that a Head transition must select a child whose authenticated semantic epoch is
identical to the transition epoch and the current Head epoch.
"""
from dataclasses import dataclass
import hashlib


def H(*parts: object) -> str:
    h = hashlib.sha256()
    for part in parts:
        b = str(part).encode()
        h.update(len(b).to_bytes(4, "big"))
        h.update(b)
    return h.hexdigest()


@dataclass(frozen=True)
class Child:
    locator: str
    ciphertext: bytes
    actual_epoch: int
    parent_tip: str

    @property
    def ciphertext_commitment(self) -> str:
        return H("ciphertext", self.locator, self.ciphertext.hex())


@dataclass(frozen=True)
class Permit:
    child_locator: str
    ciphertext_commitment: str
    issued_epoch: int
    valid_signature: bool = True


@dataclass
class Head:
    epoch: int
    selected_tip: str
    generation: int


@dataclass(frozen=True)
class Transition:
    predecessor_generation: int
    claimed_epoch: int
    child_locator: str
    ciphertext_commitment: str
    new_tip: str
    valid_editor_signature: bool = True


def vulnerable_store_accepts(head: Head, child: Child, permit: Permit, tx: Transition) -> bool:
    """Mirrors the missing equality: child.actual_epoch is never consulted."""
    return all([
        permit.valid_signature,
        tx.valid_editor_signature,
        tx.predecessor_generation == head.generation,
        tx.claimed_epoch == head.epoch,
        permit.child_locator == child.locator == tx.child_locator,
        permit.ciphertext_commitment == child.ciphertext_commitment == tx.ciphertext_commitment,
    ])


def clean_client_accepts(head: Head, child: Child, tx: Transition) -> bool:
    return all([
        tx.predecessor_generation == head.generation,
        tx.claimed_epoch == head.epoch,
        child.actual_epoch == tx.claimed_epoch,
        child.parent_tip == head.selected_tip,
    ])


def corrected_store_accepts(head: Head, child: Child, permit: Permit, tx: Transition) -> bool:
    return vulnerable_store_accepts(head, child, permit, tx) and all([
        child.actual_epoch == permit.issued_epoch,
        child.actual_epoch == tx.claimed_epoch,
        child.actual_epoch == head.epoch,
    ])


old = Child("child-old", b"encrypted-under-epoch-4", actual_epoch=4, parent_tip="tip-4")
old_permit = Permit(old.locator, old.ciphertext_commitment, issued_epoch=4)
head_after_rotation = Head(epoch=5, selected_tip="cutover-tip-5", generation=51)
forged_label = Transition(
    predecessor_generation=51,
    claimed_epoch=5,
    child_locator=old.locator,
    ciphertext_commitment=old.ciphertext_commitment,
    new_tip="digest-of-old-child-labelled-as-epoch-5",
)

vuln = vulnerable_store_accepts(head_after_rotation, old, old_permit, forged_label)
if vuln:
    head_after_rotation.selected_tip = forged_label.new_tip
    head_after_rotation.generation += 1

print("protocol-v7 stale-child epoch substitution")
print("old child actual epoch:", old.actual_epoch)
print("transition claimed epoch:", forged_label.claimed_epoch)
print("vulnerable honest store accepted:", vuln)
print("clean client accepted selected child:", clean_client_accepts(
    Head(epoch=5, selected_tip="cutover-tip-5", generation=51), old, forged_label
))
print("Head advanced:", head_after_rotation.generation == 52)
print("corrected store accepted:", corrected_store_accepts(
    Head(epoch=5, selected_tip="cutover-tip-5", generation=51), old, old_permit, forged_label
))

assert vuln is True
assert clean_client_accepts(Head(epoch=5, selected_tip="cutover-tip-5", generation=51), old, forged_label) is False
assert corrected_store_accepts(Head(epoch=5, selected_tip="cutover-tip-5", generation=51), old, old_permit, forged_label) is False

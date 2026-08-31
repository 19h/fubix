#!/usr/bin/env python3
"""Abstract model of a pre-repair child permit reattached after quarantine."""
from dataclasses import dataclass
import hashlib


def H(*xs: object) -> str:
    h=hashlib.sha256()
    for x in xs:
        b=str(x).encode(); h.update(len(b).to_bytes(4,'big')); h.update(b)
    return h.hexdigest()


@dataclass(frozen=True)
class Child:
    locator: str
    issued_against_manifest: str
    lineage: int
    semantic_parent: str
    ciphertext: bytes
    @property
    def commitment(self): return H(self.locator,self.ciphertext.hex())

@dataclass(frozen=True)
class Permit:
    child_locator: str
    child_commitment: str
    issued_against_manifest: str
    lineage: int
    expires: int

@dataclass
class Head:
    manifest: str
    generation: int
    lineage: int
    selected: str
    now: int


def repair(head: Head, safe_tip: str) -> None:
    # Vulnerable protocol advances state/quarantines history without creating a
    # server-enforced invalidation epoch for all outstanding permits.
    head.generation += 1
    head.lineage += 1
    head.selected = safe_tip
    head.manifest = H("repair", head.manifest, head.generation, safe_tip)


def vulnerable_publish(head: Head, child: Child, permit: Permit, active_editor: bool) -> bool:
    # Checks exact persisted child and unexpired permit, but not the repair lineage
    # or exact currently selected predecessor.
    return all([
        active_editor,
        head.now <= permit.expires,
        permit.child_locator == child.locator,
        permit.child_commitment == child.commitment,
        permit.issued_against_manifest == child.issued_against_manifest,
    ])


def clean_client_accepts(head_before_publish: Head, child: Child) -> bool:
    return all([
        child.lineage == head_before_publish.lineage,
        child.issued_against_manifest == head_before_publish.manifest,
        child.semantic_parent == head_before_publish.selected,
    ])


def corrected_publish(head: Head, child: Child, permit: Permit, active_editor: bool) -> bool:
    return vulnerable_publish(head, child, permit, active_editor) and all([
        permit.lineage == head.lineage,
        child.lineage == head.lineage,
        permit.issued_against_manifest == head.manifest,
        child.issued_against_manifest == head.manifest,
        child.semantic_parent == head.selected,
    ])

m0=H("manifest",0)
head=Head(manifest=m0,generation=20,lineage=0,selected="tip-before-repair",now=100)
stale=Child("stale-child",m0,0,"tip-before-repair",b"valid-old-lineage-ciphertext")
permit=Permit(stale.locator,stale.commitment,m0,0,expires=200)
repair(head,"safe-tip")
post_repair=Head(**head.__dict__)
accepted=vulnerable_publish(head,stale,permit,active_editor=True)
if accepted:
    head.generation += 1
    head.selected = "stale-child-logical-id"
    head.manifest = H("edit-after-repair",head.manifest,head.generation,head.selected)

print("protocol-v7 stale permit after repair")
print("permit lineage:",permit.lineage)
print("current repair lineage:",post_repair.lineage)
print("vulnerable store accepted reattachment:",accepted)
print("clean client accepted stale child:",clean_client_accepts(post_repair,stale))
print("Head advanced after repair:",head.generation==22)
print("corrected store accepted:",corrected_publish(post_repair,stale,permit,active_editor=True))

assert accepted is True
assert clean_client_accepts(post_repair,stale) is False
assert corrected_publish(post_repair,stale,permit,active_editor=True) is False

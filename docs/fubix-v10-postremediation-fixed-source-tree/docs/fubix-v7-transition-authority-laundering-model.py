#!/usr/bin/env python3
"""Abstract model of unsigned historical transition laundering.

The vulnerable verifier authenticates only the latest Head signer and structural
transition links. It lacks signed predecessor manifests and operation-specific
signatures on each transition certificate.
"""
from dataclasses import dataclass
import hashlib


def H(*xs: object) -> str:
    h=hashlib.sha256()
    for x in xs:
        b=str(x).encode(); h.update(len(b).to_bytes(4,'big')); h.update(b)
    return h.hexdigest()

RIGHTS={
    "controller": {"EDIT","REPAIR","ROTATE","REVOKE"},
    "editor": {"EDIT"},
    "revoked-editor": set(),
}

@dataclass(frozen=True)
class Transition:
    op: str
    predecessor: str
    successor: str
    claimed_actor: str
    signature: str|None

@dataclass(frozen=True)
class Manifest:
    commitment: str
    signer: str
    signature_valid: bool


def vulnerable_clean_client(latest: Manifest, chain: list[Transition]) -> bool:
    # Latest cryptographic signature and structural linkage only.
    if not latest.signature_valid: return False
    for a,b in zip(chain,chain[1:]):
        if a.successor != b.predecessor: return False
    return bool(chain) and chain[-1].successor == latest.commitment


def corrected_clean_client(genesis: Manifest, manifests: dict[str,Manifest], chain: list[Transition]) -> bool:
    current=genesis.commitment
    for tx in chain:
        if tx.predecessor != current: return False
        pred=manifests.get(tx.predecessor)
        succ=manifests.get(tx.successor)
        if pred is None or succ is None or not succ.signature_valid: return False
        if tx.signature is None: return False
        required="REPAIR" if tx.op=="REPAIR" else "EDIT"
        if required not in RIGHTS.get(tx.claimed_actor,set()): return False
        if succ.signer != tx.claimed_actor: return False
        if tx.signature != H("transition-signature",tx.op,tx.predecessor,tx.successor,tx.claimed_actor): return False
        current=tx.successor
    return current == chain[-1].successor

m0=Manifest(H("M",0),"controller",True)
# No authentic signed M1 is retained. A current editor invents a historical
# controller-only repair certificate, then signs only the final ordinary edit.
m1_commit=H("fabricated-repair-state")
m2=Manifest(H("M",2,m1_commit),"editor",True)
fake_repair=Transition("REPAIR",m0.commitment,m1_commit,"editor",None)
real_edit=Transition("EDIT",m1_commit,m2.commitment,"editor",None)
chain=[fake_repair,real_edit]

print("protocol-v7 unsigned transition-authority laundering")
print("latest Head signature valid:",m2.signature_valid)
print("vulnerable clean client accepted chain:",vulnerable_clean_client(m2,chain))
print("fabricated REPAIR actor has REPAIR right:","REPAIR" in RIGHTS["editor"])
print("corrected clean client accepted chain:",corrected_clean_client(m0,{m0.commitment:m0,m2.commitment:m2},chain))

assert vulnerable_clean_client(m2,chain) is True
assert "REPAIR" not in RIGHTS["editor"]
assert corrected_clean_client(m0,{m0.commitment:m0,m2.commitment:m2},chain) is False

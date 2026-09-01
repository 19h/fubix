#!/usr/bin/env python3
"""Abstract executable model of Fubix v8 historical policy laundering.

The model mirrors the relevant clean-client properties in
HeadAuthorization::verify()/authority_valid():
  * each proof binds exact predecessor/successor policy commitments;
  * each proof carries only the predecessor authority vector;
  * the authorizer is validated through that predecessor vector;
  * no proof carries or validates the exact successor vector or a Delegate/Revoke delta;
  * the next proof may provide any vector hashing to the prior successor commitment;
  * only the final current policy is fully envelope-validated by fetch_head().

Cryptographic signatures are abstracted as unforgeable signer labels. The attack
uses only keys actually controlled by the malicious delegator.
"""

from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
import json

RIGHTS = {
    "READ", "APPEND", "EDIT", "MERGE", "HIDE", "EXPIRY",
    "DELEGATE", "REVOKE", "ROTATE", "PURGE", "DELETE",
}
CONTROLLER = frozenset(RIGHTS)

@dataclass(frozen=True)
class Authority:
    grant: str
    key: str
    rights: frozenset[str]
    parent: str | None  # grant-hash; None means direct child of root in v8 authority_valid
    grant_hash: str
    valid_from: int = 0
    valid_until: int = 10_000
    revoked: bool = False
    envelope_valid: bool = True

    def serial(self):
        return {
            "grant": self.grant, "key": self.key, "rights": sorted(self.rights),
            "parent": self.parent, "grant_hash": self.grant_hash,
            "valid_from": self.valid_from, "valid_until": self.valid_until,
            "revoked": self.revoked, "envelope_valid": self.envelope_valid,
        }


def policy_hash(policy: tuple[Authority, ...]) -> str:
    raw = json.dumps([a.serial() for a in policy], sort_keys=True, separators=(",", ":")).encode()
    return sha256(raw).hexdigest()


def permits(a: Authority, required: frozenset[str], at: int) -> bool:
    return (
        not a.revoked
        and a.valid_from <= at < a.valid_until
        and required.issubset(a.rights)
    )


def authority_valid_v8(policy: tuple[Authority, ...], grant: str, key: str,
                       required: frozenset[str], at: int) -> bool:
    # Mirrors the shape of authorization.rs::authority_valid.
    if not policy or [a.grant for a in policy] != sorted(a.grant for a in policy):
        return False
    match = next((a for a in policy if a.grant == grant and a.key == key), None)
    if match is None or not permits(match, required, at):
        return False
    root = next((a for a in policy if a.grant == "0-root"), None)
    if root is None:
        return False
    if grant == "0-root":
        return match.parent is None
    child = match
    for _ in policy:
        parent = root if child.parent is None else next(
            (a for a in policy if a.grant_hash == child.parent), None
        )
        if parent is None:
            return False
        if not permits(parent, frozenset({"READ", "DELEGATE"}), at):
            return False
        if not child.rights.issubset(parent.rights):
            return False
        if child.valid_from < parent.valid_from or child.valid_until > parent.valid_until:
            return False
        if parent.grant == "0-root":
            return True
        child = parent
    return False


@dataclass(frozen=True)
class Manifest:
    generation: int
    policy: str
    policy_epoch: int
    operation: str
    authorizer: str
    authorizer_key: str
    signed_by: str

@dataclass(frozen=True)
class Proof:
    predecessor: Manifest
    successor: Manifest
    predecessor_authorities: tuple[Authority, ...]
    required: frozenset[str]
    authorized_at: int
    signed_by: str


def verify_proof_v8(p: Proof) -> bool:
    # Exact signatures are represented by signed_by == authorizer_key.
    return (
        p.predecessor.generation + 1 == p.successor.generation
        and p.predecessor.policy == policy_hash(p.predecessor_authorities)
        and p.successor.authorizer_key == p.signed_by
        and p.successor.signed_by == p.signed_by
        and p.successor.operation in {"DELEGATE", "WITNESS", "EXPIRY"}
        and authority_valid_v8(
            p.predecessor_authorities,
            p.successor.authorizer,
            p.successor.authorizer_key,
            p.required,
            p.authorized_at,
        )
        # Deliberately no successor-authorities vector or legal policy-delta check.
    )


def current_policy_fully_valid(policy: tuple[Authority, ...], current: Manifest) -> bool:
    # Abstracts fetch_head(): current commitment, current authorizer present,
    # and every non-root authority has valid immutable envelope evidence.
    return (
        current.policy == policy_hash(policy)
        and any(a.grant == current.authorizer and a.key == current.authorizer_key for a in policy)
        and all(a.grant == "0-root" or a.envelope_valid for a in policy)
    )

root = Authority("0-root", "K_root", CONTROLLER, None, "0" * 64)
delegator = Authority(
    "1-delegator", "K_D", frozenset({"READ", "DELEGATE", "EXPIRY"}),
    None, "D" * 64,
)
valid_policy = tuple(sorted((root, delegator), key=lambda a: a.grant))

# This authority has no countersigned Grant envelope and could never be produced
# by the honest server's delegated_authorities() transition. v8 clean proof
# verification nevertheless treats parent=None as a direct root child.
forged_controller = Authority(
    "2-forged-controller", "K_A", CONTROLLER, None, "A" * 64,
    envelope_valid=False,
)
malformed_policy = tuple(sorted((root, delegator, forged_controller), key=lambda a: a.grant))

m0 = Manifest(1, policy_hash(valid_policy), 0, "GENESIS", "0-root", "K_root", "K_root")

# Legitimate limited delegator signs a DELEGATE Head whose successor commitment
# names an arbitrary malformed policy. The proof does not carry/validate it.
m1 = Manifest(2, policy_hash(malformed_policy), 1, "DELEGATE", "1-delegator", "K_D", "K_D")
p1 = Proof(m0, m1, valid_policy, frozenset({"READ", "DELEGATE"}), 10, "K_D")

# The fabricated direct-root controller is now accepted from the malformed
# predecessor vector and performs a controller-only WITNESS transition.
m2 = Manifest(3, policy_hash(malformed_policy), 1, "WITNESS", "2-forged-controller", "K_A", "K_A")
p2 = Proof(m1, m2, malformed_policy, CONTROLLER, 20, "K_A")

# It signs another DELEGATE-shaped transition whose successor commitment silently
# restores the original valid policy. Again no exact delta is verified by clients.
m3 = Manifest(4, policy_hash(valid_policy), 2, "DELEGATE", "2-forged-controller", "K_A", "K_A")
p3 = Proof(m2, m3, malformed_policy, frozenset({"READ", "DELEGATE"}), 30, "K_A")

# A legitimate current authority adds an ordinary policy-preserving transition so
# the final Head's authorizer exists in the fully valid current policy.
m4 = Manifest(5, policy_hash(valid_policy), 2, "EXPIRY", "1-delegator", "K_D", "K_D")
p4 = Proof(m3, m4, valid_policy, frozenset({"EXPIRY"}), 40, "K_D")

proofs = (p1, p2, p3, p4)
print("protocol-v8 historical policy-laundering model")
for i, p in enumerate(proofs, 1):
    print(f"proof {i} accepted by v8 clean verifier: {verify_proof_v8(p)}")
print(f"final current policy fully valid: {current_policy_fully_valid(valid_policy, m4)}")
print(f"forged controller envelope present in final policy: {any(a.grant == forged_controller.grant for a in valid_policy)}")
print(f"controller-only historical operation accepted: {verify_proof_v8(p2)}")

assert all(verify_proof_v8(p) for p in proofs)
assert current_policy_fully_valid(valid_policy, m4)
assert not any(a.grant == forged_controller.grant for a in valid_policy)

# Corrected verifier: each proof carries exact successor policy and applies a
# typed legal delta. Here the first transition is rejected because the added
# authority exceeds the delegator and lacks valid Grant evidence.
def legal_delegate(before: tuple[Authority, ...], after: tuple[Authority, ...], signer: Authority) -> bool:
    old = {a.grant: a for a in before}
    new = {a.grant: a for a in after}
    added = [a for g, a in new.items() if g not in old]
    return (
        len(new) == len(old) + 1
        and all(g in new and new[g] == a for g, a in old.items())
        and len(added) == 1
        and added[0].parent == (None if signer.grant == "0-root" else signer.grant_hash)
        and added[0].rights.issubset(signer.rights)
        and added[0].envelope_valid
    )

print(f"corrected verifier accepts forged first policy transition: {legal_delegate(valid_policy, malformed_policy, delegator)}")
assert not legal_delegate(valid_policy, malformed_policy, delegator)


# Stronger variant: the successor policy may replace the pinned root authority
# itself, because authority_valid() checks only parent=None for ROOT_GRANT_ID and
# the authorization chain pins only the generation-one manifest, not the root
# entry of every historical policy.
fake_root = Authority("0-root", "K_FAKE_ROOT", CONTROLLER, None, "0" * 64)
root_replaced_policy = tuple(sorted((fake_root, delegator), key=lambda a: a.grant))

r1 = Manifest(2, policy_hash(root_replaced_policy), 1, "DELEGATE", "1-delegator", "K_D", "K_D")
rp1 = Proof(m0, r1, valid_policy, frozenset({"READ", "DELEGATE"}), 10, "K_D")
r2 = Manifest(3, policy_hash(root_replaced_policy), 1, "WITNESS", "0-root", "K_FAKE_ROOT", "K_FAKE_ROOT")
rp2 = Proof(r1, r2, root_replaced_policy, CONTROLLER, 20, "K_FAKE_ROOT")
r3 = Manifest(4, policy_hash(valid_policy), 2, "DELEGATE", "0-root", "K_FAKE_ROOT", "K_FAKE_ROOT")
rp3 = Proof(r2, r3, root_replaced_policy, frozenset({"READ", "DELEGATE"}), 30, "K_FAKE_ROOT")
r4 = Manifest(5, policy_hash(valid_policy), 2, "EXPIRY", "1-delegator", "K_D", "K_D")
rp4 = Proof(r3, r4, valid_policy, frozenset({"EXPIRY"}), 40, "K_D")

print(f"historical pinned-root replacement chain accepted: {all(verify_proof_v8(p) for p in (rp1, rp2, rp3, rp4))}")
print(f"fake root remains in final current policy: {any(a.key == 'K_FAKE_ROOT' for a in valid_policy)}")
assert all(verify_proof_v8(p) for p in (rp1, rp2, rp3, rp4))
assert not any(a.key == "K_FAKE_ROOT" for a in valid_policy)

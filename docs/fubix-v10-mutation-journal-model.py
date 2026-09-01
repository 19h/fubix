#!/usr/bin/env python3
"""Abstract crash-consistency model for Fubix v10 Head mutations.

This does not substitute for repository integration tests. It captures the
required durable-state invariant and exhaustively checks the modeled crash
boundaries for one mutation.
"""
from __future__ import annotations
from dataclasses import dataclass, replace
from enum import Enum, auto
from typing import Optional

class Remote(Enum):
    PREDECESSOR = auto()
    SUCCESSOR = auto()
    DESCENDANT = auto()
    FORK = auto()

@dataclass(frozen=True)
class Request:
    request_id: bytes
    predecessor: bytes
    successor: bytes
    canonical_signed_bytes: bytes

@dataclass
class Local:
    checkpoint: bytes
    journal: Optional[Request] = None

A = b"A10"
B = b"A11"
C = b"A12"
F = b"F11"
REQ = Request(b"nonce-0000000001", A, B, b"exact-canonical-signed-CAS")

def prepare(local: Local) -> None:
    # Durable write before the first possible network send.
    local.journal = REQ

def server_apply(remote: Remote, req: Request) -> Remote:
    # Exact request replay is idempotent. A server at the predecessor applies it;
    # a server already at the successor returns the same accepted outcome.
    if remote is Remote.PREDECESSOR:
        return Remote.SUCCESSOR
    if remote is Remote.SUCCESSOR:
        return Remote.SUCCESSOR
    return remote

def anchor(local: Local) -> None:
    local.checkpoint = B

def finalize(local: Local) -> None:
    local.journal = None

def recover_fixed(local: Local, remote: Remote) -> str:
    req = local.journal
    if req is None:
        return "clean"
    if local.checkpoint == req.successor:
        # Crash after local anchor but before journal cleanup.
        if remote in (Remote.SUCCESSOR, Remote.DESCENDANT):
            local.journal = None
            return "finalized-already-anchored"
        raise RuntimeError("local successor anchor conflicts with remote state")
    if local.checkpoint != req.predecessor:
        raise RuntimeError("journal does not match retained local checkpoint")
    if remote is Remote.PREDECESSOR:
        # Ambiguous/no-response case: retry the exact signed request.
        remote2 = server_apply(remote, req)
        assert remote2 is Remote.SUCCESSOR
        local.checkpoint = req.successor
        local.journal = None
        return "retried-exact-request"
    if remote is Remote.SUCCESSOR:
        local.checkpoint = req.successor
        local.journal = None
        return "anchored-accepted-successor"
    if remote is Remote.DESCENDANT:
        # Real implementation must authenticate exact ancestry before anchoring C.
        local.checkpoint = C
        local.journal = None
        return "authenticated-descendant"
    raise RuntimeError("unrelated fork")

def old_recovery_without_request(local: Local, remote: Remote) -> str:
    # The prior journal retained expected state but not the exact signed command.
    if local.journal is None:
        return "clean"
    if remote is Remote.PREDECESSOR:
        raise RuntimeError("ambiguous CAS cannot be retried deterministically")
    if local.checkpoint == B:
        raise RuntimeError("already-anchored successor not recognized")
    return "other"

def model_crash_points() -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []

    # 1. Crash after durable prepare, before send.
    local = Local(A)
    prepare(local)
    results.append(("after-prepare-before-send", recover_fixed(local, Remote.PREDECESSOR)))
    assert local.checkpoint == B and local.journal is None

    # 2. Crash after server accepts, before local anchor.
    local = Local(A)
    prepare(local)
    remote = server_apply(Remote.PREDECESSOR, REQ)
    results.append(("after-remote-accept-before-anchor", recover_fixed(local, remote)))
    assert local.checkpoint == B and local.journal is None

    # 3. Crash after local anchor, before journal cleanup.
    local = Local(A)
    prepare(local)
    remote = server_apply(Remote.PREDECESSOR, REQ)
    anchor(local)
    results.append(("after-anchor-before-cleanup", recover_fixed(local, remote)))
    assert local.checkpoint == B and local.journal is None

    # 4. Server moved to an authenticated descendant after the accepted successor.
    local = Local(A)
    prepare(local)
    results.append(("authenticated-descendant", recover_fixed(local, Remote.DESCENDANT)))
    assert local.checkpoint == C and local.journal is None

    # 5. Unrelated fork must fail closed and preserve the journal.
    local = Local(A)
    prepare(local)
    try:
        recover_fixed(local, Remote.FORK)
    except RuntimeError as exc:
        results.append(("unrelated-fork", f"rejected: {exc}"))
    else:
        raise AssertionError("fork was accepted")
    assert local.checkpoint == A and local.journal == REQ
    return results

def demonstrate_old_failures() -> list[str]:
    out: list[str] = []
    for name, checkpoint, remote in [
        ("prepared-no-response", A, Remote.PREDECESSOR),
        ("anchored-journal-uncleared", B, Remote.SUCCESSOR),
    ]:
        local = Local(checkpoint, REQ)
        try:
            old_recovery_without_request(local, remote)
        except RuntimeError as exc:
            out.append(f"{name}: {exc}")
    return out

if __name__ == "__main__":
    print("prior failure modes")
    for row in demonstrate_old_failures():
        print("-", row)
    print("\nfixed crash-boundary results")
    for crash, result in model_crash_points():
        print(f"- {crash}: {result}")

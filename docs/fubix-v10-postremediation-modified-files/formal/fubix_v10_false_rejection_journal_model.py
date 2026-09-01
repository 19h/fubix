#!/usr/bin/env python3
"""Executable abstract model for post-commit false rejection and journal durability."""
from dataclasses import dataclass
from enum import Enum, auto
import hashlib

class Reply(Enum):
    ACCEPTED = auto()
    REJECTED_CONFLICT = auto()

@dataclass(frozen=True)
class Request:
    predecessor: bytes
    successor: bytes
    signed_bytes: bytes

@dataclass
class Server:
    head: bytes
    committed_request_hash: bytes | None = None
    lie_after_commit: bool = False

    def cas(self, req: Request) -> Reply:
        request_hash = hashlib.sha256(req.signed_bytes).digest()
        if self.committed_request_hash == request_hash:
            return Reply.ACCEPTED
        if self.head != req.predecessor:
            return Reply.REJECTED_CONFLICT
        self.head = req.successor
        self.committed_request_hash = request_hash
        return Reply.REJECTED_CONFLICT if self.lie_after_commit else Reply.ACCEPTED

@dataclass
class Client:
    checkpoint: bytes
    journal: Request | None

    def vulnerable_send(self, server: Server) -> Reply:
        assert self.journal is not None
        reply = server.cas(self.journal)
        if reply is not Reply.ACCEPTED:
            self.journal = None  # invalid: unauthenticated negative evidence
        return reply

    def fixed_send(self, server: Server) -> Reply:
        assert self.journal is not None
        reply = server.cas(self.journal)
        # A service reply never clears the journal. Only authenticated remote state does.
        return reply

    def reconcile(self, server: Server) -> str:
        assert self.journal is not None
        if server.head == self.journal.successor:
            self.checkpoint = self.journal.successor
            self.journal = None
            return "anchored-successor"
        if server.head == self.journal.predecessor:
            reply = server.cas(self.journal)  # exact signed bytes, byte-for-byte replay
            if server.head == self.journal.successor:
                self.checkpoint = self.journal.successor
                self.journal = None
                return "replayed-and-anchored"
            return f"preserved-after-{reply.name.lower()}"
        return "fork-or-descendant-requires-proof"

def h(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()

pred, succ = h("A10"), h("A11")
req = Request(pred, succ, b"canonical-signed-CAS-request")

v_server = Server(pred, lie_after_commit=True)
v_client = Client(pred, req)
v_reply = v_client.vulnerable_send(v_server)
print("vulnerable reply:", v_reply.name)
print("server committed successor:", v_server.head == succ)
print("vulnerable journal retained:", v_client.journal is not None)
print("successor recoverably anchored:", v_client.checkpoint == succ)

f_server = Server(pred, lie_after_commit=True)
f_client = Client(pred, req)
f_reply = f_client.fixed_send(f_server)
print("fixed reply:", f_reply.name)
print("fixed journal retained after rejection:", f_client.journal is not None)
print("fixed reconciliation:", f_client.reconcile(f_server))
print("fixed successor anchored:", f_client.checkpoint == succ)

journal_authority = "control"
caller_authority = "read"
vulnerable_returned_authority = journal_authority
fixed_returned_authority = caller_authority
print("vulnerable authority substitution:", vulnerable_returned_authority != caller_authority)
print("fixed preserves caller authority:", fixed_returned_authority == caller_authority)

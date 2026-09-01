#!/usr/bin/env python3
"""Finite model of false replies, exact replay, authority, and durability."""

from dataclasses import dataclass
from enum import Enum, auto
import hashlib


class Reply(Enum):
    ACCEPTED = auto()
    REJECTED_CONFLICT = auto()
    REJECTED_OTHER = auto()
    LOST = auto()
    MALFORMED = auto()


class Observation(Enum):
    PREDECESSOR = auto()
    SUCCESSOR = auto()
    DESCENDANT = auto()
    FORK = auto()
    UNAVAILABLE = auto()
    CORRUPT = auto()


@dataclass(frozen=True)
class Request:
    predecessor: bytes
    successor: bytes
    signed_bytes: bytes
    authority: str


@dataclass
class Server:
    head: bytes
    committed_request_hash: bytes | None = None
    reply_after_commit: Reply = Reply.ACCEPTED
    accept_without_commit_once: bool = False

    def cas(self, request: Request) -> Reply:
        if self.accept_without_commit_once:
            self.accept_without_commit_once = False
            return Reply.ACCEPTED
        request_hash = hashlib.sha256(request.signed_bytes).digest()
        if self.committed_request_hash == request_hash:
            return self.reply_after_commit
        if self.head != request.predecessor:
            return Reply.REJECTED_CONFLICT
        self.head = request.successor
        self.committed_request_hash = request_hash
        return self.reply_after_commit


@dataclass
class Client:
    checkpoint: bytes
    journal: Request | None
    caller_authority: str
    transmitted: list[bytes]

    def vulnerable_send(self, server: Server) -> Reply:
        assert self.journal is not None
        self.transmitted.append(self.journal.signed_bytes)
        reply = server.cas(self.journal)
        if reply is not Reply.ACCEPTED:
            self.journal = None
        return reply

    def fixed_send(self, server: Server) -> Reply:
        assert self.journal is not None
        self.transmitted.append(self.journal.signed_bytes)
        return server.cas(self.journal)

    def reconcile(
        self,
        server: Server,
        observation: Observation,
        *,
        descendant_proved: bool = False,
    ) -> str:
        assert self.journal is not None
        request = self.journal
        if observation in (Observation.UNAVAILABLE, Observation.CORRUPT):
            return "preserved-unverifiable"
        if observation is Observation.PREDECESSOR:
            self.transmitted.append(request.signed_bytes)
            server.cas(request)
            if server.head != request.successor:
                return "preserved-after-replay"
            observation = Observation.SUCCESSOR
        if observation is Observation.SUCCESSOR:
            self.checkpoint = request.successor
            self.journal = None
            return "anchored-successor"
        if observation is Observation.DESCENDANT and descendant_proved:
            self.checkpoint = server.head
            self.journal = None
            return "anchored-proved-descendant"
        return "preserved-fork-or-unproved-descendant"


@dataclass
class BrowserPrepare:
    durable_journal: bool = False
    memory_journal: bool = False
    network_permitted: bool = False

    def acknowledge(self, committed: bool) -> None:
        if committed:
            self.durable_journal = True
            self.memory_journal = True
            self.network_permitted = True


def h(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()


predecessor, successor, descendant, fork = (
    h("A10"),
    h("A11"),
    h("A12"),
    h("B11"),
)
request = Request(
    predecessor,
    successor,
    b"canonical-signed-CAS-request",
    "control",
)

vulnerable_server = Server(
    predecessor,
    reply_after_commit=Reply.REJECTED_CONFLICT,
)
vulnerable_client = Client(predecessor, request, "read", [])
vulnerable_reply = vulnerable_client.vulnerable_send(vulnerable_server)

fixed_server = Server(predecessor, reply_after_commit=Reply.REJECTED_CONFLICT)
fixed_client = Client(predecessor, request, "read", [])
fixed_reply = fixed_client.fixed_send(fixed_server)
fixed_journal_retained = fixed_client.journal is not None
fixed_reconciliation = fixed_client.reconcile(fixed_server, Observation.SUCCESSOR)

false_accept_server = Server(predecessor, accept_without_commit_once=True)
false_accept_client = Client(predecessor, request, "read", [])
false_accept_reply = false_accept_client.fixed_send(false_accept_server)
false_accept_preserved = (
    false_accept_reply is Reply.ACCEPTED
    and false_accept_server.head == predecessor
    and false_accept_client.checkpoint == predecessor
    and false_accept_client.journal is not None
)
false_accept_recovery = false_accept_client.reconcile(
    false_accept_server,
    Observation.PREDECESSOR,
)

all_replies_retain = True
for reply in Reply:
    server = Server(predecessor, reply_after_commit=reply)
    client = Client(predecessor, request, "read", [])
    client.fixed_send(server)
    all_replies_retain &= client.journal is not None

replay_server = Server(predecessor)
replay_client = Client(predecessor, request, "read", [])
replay_result = replay_client.reconcile(replay_server, Observation.PREDECESSOR)
exact_replay = replay_client.transmitted == [request.signed_bytes]

descendant_server = Server(descendant)
descendant_client = Client(predecessor, request, "read", [])
descendant_result = descendant_client.reconcile(
    descendant_server,
    Observation.DESCENDANT,
    descendant_proved=True,
)

preserved_nonterminal = True
for observation in (Observation.FORK, Observation.UNAVAILABLE, Observation.CORRUPT):
    server = Server(fork)
    client = Client(predecessor, request, "read", [])
    client.reconcile(server, observation)
    preserved_nonterminal &= client.journal is not None

failed_browser_prepare = BrowserPrepare()
failed_browser_prepare.acknowledge(False)
successful_browser_prepare = BrowserPrepare()
successful_browser_prepare.acknowledge(True)

assert vulnerable_server.head == successor and vulnerable_client.journal is None
assert fixed_reconciliation == "anchored-successor"
assert false_accept_preserved
assert false_accept_recovery == "anchored-successor"
assert all_replies_retain
assert replay_result == "anchored-successor" and exact_replay
assert descendant_result == "anchored-proved-descendant"
assert preserved_nonterminal
assert fixed_client.caller_authority == "read"
assert not failed_browser_prepare.memory_journal
assert not failed_browser_prepare.network_permitted
assert successful_browser_prepare.durable_journal
assert successful_browser_prepare.network_permitted

print("vulnerable reply:", vulnerable_reply.name)
print("server committed successor:", vulnerable_server.head == successor)
print("vulnerable journal retained:", vulnerable_client.journal is not None)
print("successor recoverably anchored:", vulnerable_client.checkpoint == successor)
print("fixed reply:", fixed_reply.name)
print("fixed journal retained after rejection:", fixed_journal_retained)
print("fixed reconciliation:", fixed_reconciliation)
print("fixed successor anchored:", fixed_client.checkpoint == successor)
print("false acceptance cannot clear or anchor:", false_accept_preserved)
print("false acceptance remains exactly replayable:", false_accept_recovery == "anchored-successor")
print("all post-send replies retain prepared journal:", all_replies_retain)
print("predecessor recovery replays exact bytes:", exact_replay)
print("proved descendant finalizes without replay:", descendant_result == "anchored-proved-descendant")
print("fork, unavailable, and corrupt preserve journal:", preserved_nonterminal)
print("fixed preserves caller authority:", fixed_client.caller_authority == "read")
print("failed browser persistence leaves memory uncommitted:", not failed_browser_prepare.memory_journal)
print("network waits for durable browser acknowledgement:", successful_browser_prepare.network_permitted)

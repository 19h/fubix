#!/usr/bin/env python3
"""Finite state exploration of atomic compaction and signed node boundaries.

The transaction and signature primitives are assumptions: this model checks
their composition, not redb or Ed25519. Native tests exercise the real primitives.
"""
from collections import deque
from dataclasses import dataclass, replace
from pathlib import Path
import runpy


TARGETS = ("r0", "r1", "unselected-revision")
ADMIN = ("authorization-chain", "transition-chain", "grant-envelope")
NODES = frozenset((0, 1))
COMMAND = ("CompactHistory", "anchor", "operation", "predecessor-policy", "sealed-successor")


@dataclass(frozen=True)
class State:
    snapshot: bool = False
    journal: bool = False
    transaction_prefix: int = 0
    generation: int = 7
    intent: bool = False
    frozen: bool = False
    removed: frozenset[str] = frozenset()
    cursor: int = 0
    reply: int = -1
    terminal: bool = False
    node_evidence: frozenset[int] = frozenset()
    shelf_checkpoint: int = 7
    shelf_receipt: bool = False
    retired: bool = False
    admin: tuple[str, ...] = ADMIN


def invariant(state: State) -> None:
    assert state.admin == ADMIN
    assert state.generation in (7, 8)
    assert (state.generation == 8) == state.intent
    assert not state.intent or state.snapshot
    assert not state.removed or state.intent
    assert state.removed <= frozenset(TARGETS)
    assert 0 <= state.cursor <= len(TARGETS)
    assert set(TARGETS[:state.cursor]) <= state.removed
    assert not state.terminal or state.cursor == len(TARGETS)
    assert state.frozen == (state.intent and not state.terminal)
    assert not state.node_evidence or state.terminal
    assert not state.shelf_receipt or state.node_evidence == NODES
    assert not state.retired or (state.shelf_checkpoint == 8 and state.shelf_receipt)
    assert state.journal or state.retired or not state.intent
    # The selected old history is intact before cutover; afterward the selected
    # parentless snapshot and administrative proofs remain clean-client openable.
    assert state.generation != 7 or not state.removed


def transitions(state: State):
    # Crash/abort discards provisional writes and undelivered replies only.
    yield replace(state, transaction_prefix=0, reply=-1)
    if not state.snapshot:
        yield replace(state, snapshot=True)
    if state.snapshot and not state.journal and not state.retired:
        yield replace(state, journal=True)
    if state.journal and not state.intent:
        if state.transaction_prefix < 5:
            yield replace(state, transaction_prefix=state.transaction_prefix + 1)
        else:
            # Selection, inventory, exact signed command, freeze and cursor
            # become observable at this one commit, never at a prefix.
            yield replace(state, transaction_prefix=0, generation=8, intent=True, frozen=True)
    if state.intent and not state.terminal:
        if state.cursor < len(TARGETS):
            target = TARGETS[state.cursor]
            if target not in state.removed:
                yield replace(state, removed=state.removed | {target})
            else:
                # A signature is released after the target disposition commit.
                yield replace(state, reply=state.cursor)
                if state.reply == state.cursor:
                    yield replace(state, cursor=state.cursor + 1, reply=-1)
        else:
            yield replace(state, terminal=True, frozen=False)
    if state.terminal:
        for node in NODES - state.node_evidence:
            yield replace(state, node_evidence=state.node_evidence | {node})
    if state.node_evidence == NODES and state.journal:
        # The authenticated successor and receipt share the Shelf commit.
        yield replace(state, shelf_checkpoint=8, shelf_receipt=True)
        if state.shelf_receipt:
            yield replace(state, journal=False, retired=True)


initial = State()
seen = {initial}
queue = deque((initial,))
edges = 0
while queue:
    state = queue.popleft()
    invariant(state)
    for successor in transitions(state):
        invariant(successor)
        edges += 1
        if successor not in seen:
            seen.add(successor)
            queue.append(successor)

terminals = [state for state in seen if state.retired]
assert terminals
assert all(state.removed == frozenset(TARGETS) for state in terminals)
assert all(state.generation == 8 for state in terminals)

# Symbolic signatures commit the complete binding, pinned membership and phase.
# A carried key never supplies its own trust. Every mutation is refused.
def accepts(statement, expected):
    return statement == expected


statement = ("membership", "node-1", "Disposition", COMMAND, "batch-2", 1, 0)
rejected = 0
for position in range(len(statement)):
    changed = list(statement)
    changed[position] = "different"
    assert not accepts(tuple(changed), statement)
    rejected += 1
assert not accepts(statement, ("membership", "node-1", "Terminal", COMMAND, "batch-2", 1, 0))

# The previous split cutover is a negative control: selecting its snapshot
# before durable intent immediately violates the same invariant.
negative_control_rejected = False
try:
    invariant(replace(initial, snapshot=True, generation=8))
except AssertionError:
    negative_control_rejected = True
assert negative_control_rejected

historical = runpy.run_path(str(Path(__file__).with_name("v10_1_addressed2_schema_upgrade_model.py")))
assert historical["corrected_start"](10, 3, []) == (False, 0)

print("atomic compaction and pinned-node receipt composition model")
print(f"reachable states: {len(seen)}; explored transitions: {edges}")
print("all crash/abort prefixes preserve atomic cutover and complete inventory: True")
print("terminal recovery retains one openable snapshot and all authorization proofs: True")
print("journal retirement requires one durable authenticated checkpoint/receipt update: True")
print(f"phase/identity/batch/count substitutions rejected: {rejected + 1}")
print(f"split-cutover negative control rejected: {negative_control_rejected}")
print("prior schema-2 model refuses node-policy schema 3: True")

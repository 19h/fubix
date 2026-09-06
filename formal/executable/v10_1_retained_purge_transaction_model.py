#!/usr/bin/env python3
"""Historical v10.1 model; new code keeps only selective Purge fail-closed.

The v10.2 full-compaction composition is modeled separately. The historical CLI
entry below denotes the removed selective command, not current `purge_history`.
"""

from dataclasses import dataclass, replace


ENTRY_POINTS = ("drop", "session", "cli", "browser", "rpc", "store")


@dataclass(frozen=True)
class State:
    head: str = "H0"
    visible_history: tuple[str, ...] = ("r0", "r1", "r2")
    snapshot_constructed: bool = False
    local_journal: tuple[str, ...] = ()
    network_requests: int = 0
    server_frozen: bool = False
    removed: tuple[str, ...] = ()
    durable_operation: str | None = None
    terminal_receipt: str | None = None


def vulnerable_crash_after_cutover() -> State:
    return replace(
        State(),
        head="SNAPSHOT",
        visible_history=("SNAPSHOT",),
        snapshot_constructed=True,
    )


def create_retained_purge(entry_point: str, state: State) -> tuple[bool, State]:
    assert entry_point in ENTRY_POINTS
    return False, state


def resume_durable_operation(state: State) -> State:
    assert state.durable_operation is not None
    return replace(
        state,
        server_frozen=False,
        removed=("r0", "r1"),
        terminal_receipt=state.durable_operation,
    )


initial = State()
attempts = [create_retained_purge(entry_point, initial) for entry_point in ENTRY_POINTS]
every_creation_path_fails_closed = all(not accepted for accepted, _ in attempts)
every_creation_path_has_zero_side_effects = all(state == initial for _, state in attempts)

vulnerable = vulnerable_crash_after_cutover()
cutover_without_recoverable_intent_is_reproduced = (
    vulnerable.head == "SNAPSHOT"
    and vulnerable.visible_history == ("SNAPSHOT",)
    and not vulnerable.local_journal
    and vulnerable.durable_operation is None
    and not vulnerable.server_frozen
)
targeted_semantic_mismatch_is_reproduced = (
    vulnerable.visible_history != initial.visible_history and vulnerable.removed == ()
)

legacy = replace(initial, server_frozen=True, durable_operation="op-legacy")
terminal = resume_durable_operation(legacy)
existing_durable_operation_continues = (
    terminal.terminal_receipt == "op-legacy"
    and terminal.removed == ("r0", "r1")
    and not terminal.server_frozen
)

assert cutover_without_recoverable_intent_is_reproduced
assert targeted_semantic_mismatch_is_reproduced
assert every_creation_path_fails_closed
assert every_creation_path_has_zero_side_effects
assert existing_durable_operation_continues

print("protocol-v10.1 retained-purge boundary model")
print(
    "snapshot cutover without recoverable intent is reproduced: "
    f"{cutover_without_recoverable_intent_is_reproduced}"
)
print(
    "targeted purge visibility/removal mismatch is reproduced: "
    f"{targeted_semantic_mismatch_is_reproduced}"
)
print(f"every public creation path fails closed: {every_creation_path_fails_closed}")
print(
    "rejected creation has no local, network, or server side effect: "
    f"{every_creation_path_has_zero_side_effects}"
)
print(
    "existing durable operation still reaches a terminal receipt: "
    f"{existing_durable_operation_continues}"
)

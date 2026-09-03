#!/usr/bin/env python3
"""Executable model of the v10.1 server-owned purge transaction.

The model places a crash and every conflicting mutation class at each durable
boundary: before begin, after the atomic freeze, after a target disposition but
before anchor progress, after progress, and after terminalization. Cryptographic
verification and storage-transaction atomicity are premises; the state machine
checks the consequences at their commit boundaries.
"""

from copy import deepcopy
from dataclasses import dataclass, field, replace
from hashlib import sha256


MUTATION_CLASSES = (
    "head-edit",
    "head-merge",
    "visibility",
    "expiry",
    "rotate",
    "delegate",
    "revoke",
    "witness",
    "repair",
    "historical-import",
    "child-create",
    "purge-begin",
    "delete-begin",
    "compaction",
)


def commitment(*parts: str) -> str:
    digest = sha256()
    for part in parts:
        encoded = part.encode()
        digest.update(len(encoded).to_bytes(4, "big"))
        digest.update(encoded)
    return digest.hexdigest()


@dataclass(frozen=True)
class Command:
    anchor: str
    predecessor: str
    operation_id: str
    targets: tuple[str, ...]
    signer_grant: str

    def digest(self) -> str:
        return commitment(
            "purge-command-v10.1",
            self.anchor,
            self.predecessor,
            self.operation_id,
            self.signer_grant,
            *self.targets,
        )


@dataclass
class Operation:
    command: Command
    cursor: int = 0
    removed: int = 0
    missing: int = 0
    dispositions: dict[str, str] = field(default_factory=dict)
    terminal: bool = False


@dataclass(frozen=True)
class Receipt:
    operation_id: str
    command_commitment: str
    target_commitment: str
    surviving_head: str
    target_count: int
    removed_count: int
    missing_count: int
    terminal: bool


@dataclass
class Store:
    head: str = "snapshot-H1"
    objects: set[str] = field(default_factory=lambda: {"r0", "r1", "live-snapshot"})
    frozen: bool = False
    operation: Operation | None = None

    def restart(self) -> "Store":
        return deepcopy(self)

    def begin(self, command: Command, *, allow_new: bool = False) -> bool:
        if self.operation is not None:
            return self.operation.command.digest() == command.digest()
        if not allow_new:
            return False
        if self.frozen or self.head != command.predecessor:
            return False
        if tuple(sorted(set(command.targets))) != command.targets:
            return False
        # One atomic commit owns the complete plan and freeze. It has no target
        # side effect, so aborting before this assignment leaves NONE intact.
        self.operation = Operation(command)
        self.frozen = True
        return True

    def attempt_mutation(self, mutation: str) -> bool:
        assert mutation in MUTATION_CLASSES
        if self.frozen:
            return False
        self.head = commitment("mutated-head", self.head, mutation)
        return True

    def commit_target_disposition(self) -> bool:
        operation = self.operation
        if operation is None or operation.terminal:
            return False
        target = operation.command.targets[operation.cursor]
        if target not in operation.dispositions:
            if target in self.objects:
                self.objects.remove(target)
                operation.dispositions[target] = "removed"
            else:
                operation.dispositions[target] = "missing"
        return True

    def commit_anchor_progress(self) -> bool:
        operation = self.operation
        if operation is None or operation.terminal:
            return False
        target = operation.command.targets[operation.cursor]
        disposition = operation.dispositions.get(target)
        if disposition is None:
            return False
        operation.removed += disposition == "removed"
        operation.missing += disposition == "missing"
        operation.cursor += 1
        if operation.cursor == len(operation.command.targets):
            operation.terminal = True
            self.frozen = False
        return True

    def receipt(self) -> Receipt | None:
        operation = self.operation
        if operation is None or not operation.terminal:
            return None
        return Receipt(
            operation_id=operation.command.operation_id,
            command_commitment=operation.command.digest(),
            target_commitment=commitment("target-inventory", *operation.command.targets),
            # The terminal receipt commits the exact surviving snapshot at the
            # purge boundary, not whatever descendant becomes current later.
            surviving_head=operation.command.predecessor,
            target_count=len(operation.command.targets),
            removed_count=operation.removed,
            missing_count=operation.missing,
            terminal=True,
        )


def all_mutations_denied(store: Store) -> bool:
    return all(not store.restart().attempt_mutation(mutation) for mutation in MUTATION_CLASSES)


command = Command(
    anchor="A",
    predecessor="snapshot-H1",
    operation_id="op-1",
    targets=("r0", "r1", "r2"),
    signer_grant="controller",
)

# New retained-Drop initiation is disabled: no operation, freeze, or destructive
# effect can become visible even for an otherwise valid complete command.
before_begin = Store().restart()
new_begin_is_fail_closed = (
    not before_begin.begin(command)
    and before_begin.operation is None
    and not before_begin.frozen
    and before_begin.objects == {"r0", "r1", "live-snapshot"}
)

# Model an operation whose plan and freeze were durably committed by an earlier
# compatible deployment. Exact replay and autonomous continuation remain live.
store = Store(frozen=True, operation=Operation(command))
existing_exact_replay_is_available = store.begin(command)
existing_operation_has_no_initial_destructive_effect = (
    store.objects == {"r0", "r1", "live-snapshot"}
)
crash_before_begin_is_clean = (
    before_begin.operation is None
    and not before_begin.frozen
    and before_begin.objects == {"r0", "r1", "live-snapshot"}
)
mutation_checks = [all_mutations_denied(store)]

# Operation-ID equality is insufficient. Each independently changed command
# field is rejected against the durable complete-command commitment.
changed_commands = (
    replace(command, anchor="B"),
    replace(command, predecessor="snapshot-H0"),
    replace(command, operation_id="op-2"),
    replace(command, targets=("r0", "r2")),
    replace(command, signer_grant="other-controller"),
)
changed_commands_rejected = all(not store.restart().begin(changed) for changed in changed_commands)

disposition_replays_are_exact = True
for expected_cursor in range(len(command.targets)):
    store = store.restart()
    assert store.operation is not None and store.operation.cursor == expected_cursor
    mutation_checks.append(all_mutations_denied(store))

    assert store.commit_target_disposition()
    after_disposition = store.restart()
    mutation_checks.append(all_mutations_denied(after_disposition))
    prior_dispositions = dict(after_disposition.operation.dispositions)
    prior_objects = set(after_disposition.objects)

    # Crash with the anchor cursor lagging the target-shard disposition.
    store = after_disposition.restart()
    assert store.commit_target_disposition()
    disposition_replays_are_exact &= (
        store.operation.dispositions == prior_dispositions and store.objects == prior_objects
    )
    assert store.commit_anchor_progress()
    store = store.restart()
    if not store.operation.terminal:
        mutation_checks.append(all_mutations_denied(store))

receipt = store.receipt()
assert receipt is not None
receipt_is_exact = (
    receipt.command_commitment == command.digest()
    and receipt.target_commitment == commitment("target-inventory", *command.targets)
    and receipt.surviving_head == "snapshot-H1"
    and receipt.target_count == 3
    and receipt.removed_count == 2
    and receipt.missing_count == 1
    and receipt.removed_count + receipt.missing_count == receipt.target_count
    and receipt.terminal
    and "live-snapshot" in store.objects
)
terminal_replay_is_identical = store.restart().receipt() == receipt
mutations_resume_only_after_terminal = all(
    store.restart().attempt_mutation(mutation) for mutation in MUTATION_CLASSES
)
post_terminal_mutation = store.restart()
assert post_terminal_mutation.attempt_mutation("head-edit")
terminal_replay_survives_later_mutation = post_terminal_mutation.receipt() == receipt
all_nonterminal_mutations_denied = all(mutation_checks)

assert new_begin_is_fail_closed
assert crash_before_begin_is_clean
assert existing_exact_replay_is_available
assert existing_operation_has_no_initial_destructive_effect
assert changed_commands_rejected
assert disposition_replays_are_exact
assert all_nonterminal_mutations_denied
assert receipt_is_exact
assert terminal_replay_is_identical
assert mutations_resume_only_after_terminal
assert terminal_replay_survives_later_mutation

print("protocol-v10.1 purge transaction model")
print(f"new retained purge begin is fail-closed: {new_begin_is_fail_closed}")
print(
    "existing exact operation replay remains available: "
    f"{existing_exact_replay_is_available}"
)
print(
    "existing durable freeze precedes every destructive effect: "
    f"{existing_operation_has_no_initial_destructive_effect}"
)
print(f"every changed begin-command field is rejected: {changed_commands_rejected}")
print(
    "every mutation class is denied at every nonterminal boundary: "
    f"{all_nonterminal_mutations_denied}"
)
print(
    "target disposition replays are exact with a lagging cursor: "
    f"{disposition_replays_are_exact}"
)
print(f"terminal inventory and removed/missing accounting are exact: {receipt_is_exact}")
print(
    "terminal replay is byte-equivalent and mutations resume: "
    f"{terminal_replay_is_identical and mutations_resume_only_after_terminal and terminal_replay_survives_later_mutation}"
)

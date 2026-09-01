#!/usr/bin/env python3
"""Small executable models for the v10 Shelf-record and purge regressions."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Checkpoint:
    generation: int
    manifest: str


def old_record_authenticated(current: Checkpoint, incoming: Checkpoint) -> bool:
    # Regression: only equality was admitted after authentication.
    return incoming == current


def fixed_record_authenticated(current: Checkpoint, incoming: Checkpoint,
                               ancestry_verified: bool) -> bool:
    if incoming.generation < current.generation:
        return False
    if incoming.generation == current.generation:
        return incoming.manifest == current.manifest
    return ancestry_verified


def old_purge_command(ciphertext_deleted: bool, head_journal_exists: bool) -> str:
    if not ciphertext_deleted:
        return "purge-failed"
    # Regression: purge unconditionally invoked Head completion.
    if not head_journal_exists:
        return "reported-failure-after-destructive-success"
    return "ok"


def fixed_purge_command(ciphertext_deleted: bool) -> str:
    # Purge has its own authorization/idempotency path and does not finalize a
    # nonexistent Head-mutation journal.
    return "ok" if ciphertext_deleted else "purge-failed"


if __name__ == "__main__":
    a10 = Checkpoint(10, "A10")
    a11 = Checkpoint(11, "A11")
    print("authenticated higher-generation Head")
    print("- old record accepted:", old_record_authenticated(a10, a11))
    print("- fixed record accepted after ancestry verification:",
          fixed_record_authenticated(a10, a11, True))
    print("- fixed record accepts unverified higher generation:",
          fixed_record_authenticated(a10, a11, False))
    print("\npurge completion")
    print("- old path:", old_purge_command(True, False))
    print("- fixed path:", fixed_purge_command(True))

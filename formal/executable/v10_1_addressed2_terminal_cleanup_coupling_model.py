#!/usr/bin/env python3
"""Finite model for global purge-proof cleanup coupling."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Operation:
    key: str
    terminal: bool
    expired: bool
    local_terminal_evidence: bool = False


def globally_suppressed_cleanup(operations: list[Operation]) -> list[str]:
    cleanup_allowed = not any(not operation.terminal for operation in operations)
    if not cleanup_allowed:
        return []
    return [operation.key for operation in operations if operation.terminal and operation.expired]


def per_operation_cleanup(operations: list[Operation]) -> list[str]:
    return [
        operation.key
        for operation in operations
        if operation.terminal
        and operation.expired
        and operation.local_terminal_evidence
    ]


def main() -> None:
    operations = [
        Operation("stuck-active-A", terminal=False, expired=False),
        Operation(
            "expired-terminal-B",
            terminal=True,
            expired=True,
            local_terminal_evidence=True,
        ),
        Operation("unproved-terminal-C", terminal=True, expired=True),
    ]
    global_removed = globally_suppressed_cleanup(operations)
    isolated_removed = per_operation_cleanup(operations)

    print("v10.1 addressed-2 terminal-cleanup coupling model")
    print(f"global suppression removed unrelated terminal proof: {'expired-terminal-B' in global_removed}")
    print(f"per-operation terminal evidence removed it: {'expired-terminal-B' in isolated_removed}")
    print(f"cleanup retained terminal state without local evidence: {'unproved-terminal-C' not in isolated_removed}")
    assert "expired-terminal-B" not in global_removed
    assert "expired-terminal-B" in isolated_removed
    assert "unproved-terminal-C" not in isolated_removed


if __name__ == "__main__":
    main()

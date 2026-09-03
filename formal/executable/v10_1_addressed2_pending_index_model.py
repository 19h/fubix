#!/usr/bin/env python3
"""Finite model for pending-operation indexing, work bounds, and rotation."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Operation:
    key: int
    terminal: bool
    remaining_targets: int
    fails: bool = False


def vulnerable_discovery(rows: list[Operation], budget: int) -> tuple[list[Operation], int]:
    result = []
    decoded = 0
    for row in rows:
        decoded += 1
        if row.terminal:
            continue
        result.append(row)
        if len(result) == budget:
            break
    return result, decoded


def indexed_discovery(rows: list[Operation], budget: int) -> tuple[list[Operation], int]:
    pending = [row for row in rows if not row.terminal]
    result = pending[:budget]
    return result, len(result)


def vulnerable_target_work(operations: list[Operation], operation_budget: int) -> int:
    return sum(op.remaining_targets for op in operations[:operation_budget])


def bounded_target_work(operations: list[Operation], target_budget: int) -> int:
    remaining = target_budget
    attempted = 0
    for op in operations:
        if remaining == 0:
            break
        step = max(1, min(op.remaining_targets, remaining, 256))
        attempted += step
        remaining -= step
    return attempted


def round_robin(keys: list[int], cursor: int | None, budget: int) -> tuple[list[int], int | None]:
    if not keys or budget == 0:
        return [], None
    keys = sorted(keys)
    if cursor in keys:
        at = keys.index(cursor)
        ring = keys[at + 1 :] + keys[: at + 1]
    else:
        ring = keys
    chosen = ring[:budget]
    return chosen, chosen[-1] if chosen else cursor


def vulnerable_corrupt_scan(
    keys: list[int], corrupt: set[int], cursor: int | None, budget: int
) -> tuple[list[int], int | None, bool]:
    chosen, proposed_cursor = round_robin(keys, cursor, budget)
    if any(key in corrupt for key in chosen):
        # Returning an error aborts the shard transaction, including the cursor
        # update, so the same lexicographically first corrupt row is retried.
        return [], cursor, True
    return chosen, proposed_cursor, False


def corrected_corrupt_scan(
    keys: list[int], corrupt: set[int], cursor: int | None, budget: int
) -> tuple[list[int], int | None, int]:
    chosen, committed_cursor = round_robin(keys, cursor, budget)
    valid = [key for key in chosen if key not in corrupt]
    return valid, committed_cursor, len(chosen) - len(valid)


def main() -> None:
    rows = [Operation(i, True, 0) for i in range(10_000)] + [Operation(20_000, False, 4096)]
    old_pending, old_decoded = vulnerable_discovery(rows, 1)
    new_pending, new_decoded = indexed_discovery(rows, 1)
    operations = [Operation(1, False, 4096), Operation(2, False, 4096)]
    old_work = vulnerable_target_work(operations, 2)
    new_work = bounded_target_work(operations, 256)

    cursor = None
    schedule = []
    for _ in range(4):
        selected, cursor = round_robin([1, 2], cursor, 1)
        schedule.extend(selected)
    sole_first, sole_cursor = round_robin([7], None, 1)
    sole_retry, _ = round_robin([7], sole_cursor, 1)

    vulnerable_cursor = None
    vulnerable_valid = []
    for _ in range(3):
        selected, vulnerable_cursor, _ = vulnerable_corrupt_scan(
            [1, 2], {1}, vulnerable_cursor, 1
        )
        vulnerable_valid.extend(selected)
    corrected_cursor = None
    corrected_valid = []
    corrected_faults = 0
    for _ in range(2):
        selected, corrected_cursor, faults = corrected_corrupt_scan(
            [1, 2], {1}, corrected_cursor, 1
        )
        corrected_valid.extend(selected)
        corrected_faults += faults

    print("v10.1 addressed-2 pending-index model")
    print(f"vulnerable rows decoded for one pending operation: {old_decoded}")
    print(f"indexed rows decoded for one pending operation: {new_decoded}")
    print(f"both discovered the pending operation: {old_pending == new_pending}")
    print(f"vulnerable target work under operation budget 2: {old_work}")
    print(f"corrected target work under target budget 256: {new_work}")
    print(f"round-robin schedule: {schedule}")
    print(f"sole failing operation remains retryable: {sole_first == sole_retry == [7]}")
    print(f"vulnerable corrupt-first scan reached later valid operation: {2 in vulnerable_valid}")
    print(f"corrected corrupt-first scan reached later valid operation: {2 in corrected_valid}")
    print(f"corrected corruption remained observable: {corrected_faults == 1}")
    assert old_decoded == 10_001 and new_decoded == 1
    assert old_work == 8192 and new_work == 256
    assert schedule == [1, 2, 1, 2]
    assert sole_first == sole_retry == [7]
    assert 2 not in vulnerable_valid
    assert 2 in corrected_valid
    assert corrected_faults == 1


if __name__ == "__main__":
    main()

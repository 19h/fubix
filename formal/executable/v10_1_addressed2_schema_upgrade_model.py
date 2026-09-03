#!/usr/bin/env python3
"""Finite model for v10/v10.1 destructive-row upgrade handling."""

from dataclasses import dataclass


@dataclass(frozen=True)
class PurgeRow:
    map_fields: int
    exact_begin_request: bool
    authorizing_authority: bool
    durable_cursor: bool


def vulnerable_start(global_schema: int, rows: list[PurgeRow]) -> tuple[bool, bool]:
    service_started = global_schema == 10
    runtime_collector_failed = service_started and any(row.map_fields < 19 for row in rows)
    return service_started, runtime_collector_failed


def corrected_start(
    global_schema: int, destructive_schema: int | None, rows: list[PurgeRow]
) -> tuple[bool, int]:
    if global_schema != 10 or destructive_schema not in (None, 1, 2):
        return False, 0
    safe = all(
        row.map_fields in (19, 20)
        and row.exact_begin_request
        and row.authorizing_authority
        and row.durable_cursor
        for row in rows
    )
    migrated = sum(row.map_fields == 19 for row in rows) if safe else 0
    return safe, migrated


def main() -> None:
    legacy = PurgeRow(13, False, False, False)
    old_started, old_runtime_failure = vulnerable_start(10, [legacy])
    new_started, _ = corrected_start(10, None, [legacy])
    upgraded_started, migrated = corrected_start(
        10, 1, [PurgeRow(19, True, True, True)]
    )
    current_started, current_migrated = corrected_start(
        10, 2, [PurgeRow(20, True, True, True)]
    )

    print("v10.1 addressed-2 schema-upgrade model")
    print(f"vulnerable service accepted legacy row at startup: {old_started}")
    print(f"vulnerable collector failed after listener start: {old_runtime_failure}")
    print(f"corrected service accepted legacy row: {new_started}")
    print(f"corrected service migrated safe 19-field row: {upgraded_started and migrated == 1}")
    print(f"corrected service accepted current 20-field row without migration: {current_started and current_migrated == 0}")
    assert old_started and old_runtime_failure
    assert not new_started
    assert upgraded_started and migrated == 1
    assert current_started and current_migrated == 0


if __name__ == "__main__":
    main()

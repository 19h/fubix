#!/usr/bin/env python3
"""Finite model for collector error isolation and retry behavior."""

from dataclasses import dataclass


@dataclass
class Shard:
    name: str
    due: int
    fail: bool = False


def vulnerable_loop(shards: list[Shard], passes: int) -> tuple[int, bool]:
    collected = 0
    running = True
    for _ in range(passes):
        if not running:
            break
        for shard in shards:
            if shard.fail:
                running = False
                break
            collected += shard.due
            shard.due = 0
    return collected, running


def corrected_loop(shards: list[Shard], passes: int) -> tuple[int, bool, int]:
    collected = 0
    errors = 0
    running = True
    for _ in range(passes):
        for shard in shards:
            if shard.fail:
                errors += 1
                continue
            collected += shard.due
            shard.due = 0
    return collected, running, errors


def main() -> None:
    vulnerable_shards = [Shard("faulted", 0, True), Shard("unrelated", 7)]
    corrected_shards = [Shard("faulted", 0, True), Shard("unrelated", 7)]
    old_collected, old_running = vulnerable_loop(vulnerable_shards, 2)
    new_collected, new_running, errors = corrected_loop(corrected_shards, 2)

    print("v10.1 addressed-2 collector-error model")
    print(f"vulnerable collector remained running: {old_running}")
    print(f"vulnerable unrelated objects collected: {old_collected}")
    print(f"corrected collector remained running: {new_running}")
    print(f"corrected unrelated objects collected: {new_collected}")
    print(f"corrected fault retried: {errors == 2}")
    assert not old_running and old_collected == 0
    assert new_running and new_collected == 7 and errors == 2


if __name__ == "__main__":
    main()

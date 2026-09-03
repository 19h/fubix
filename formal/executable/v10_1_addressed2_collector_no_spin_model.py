#!/usr/bin/env python3
"""Finite model for zero-delay scheduling over an all-frozen expiry index."""


def vulnerable_schedule(frozen_entries: int, budget: int, max_passes: int) -> int:
    """`deferred || exhausted || resumed` keeps requesting immediate passes."""
    cursor = 0
    immediate = 0
    for _ in range(max_passes):
        examined = min(budget, max(frozen_entries - cursor, 0))
        resumed = cursor != 0
        exhausted = examined == budget
        deferred = examined != 0
        if examined:
            cursor += examined
        else:
            cursor = 0
        more_work = deferred or exhausted or resumed
        if not more_work:
            break
        immediate += 1
    return immediate


def corrected_schedule(frozen_entries: int, budget: int, max_passes: int) -> int:
    """Only an exhausted bounded scan requests an immediate continuation."""
    cursor = 0
    immediate = 0
    for _ in range(max_passes):
        examined = min(budget, max(frozen_entries - cursor, 0))
        exhausted = examined == budget
        if examined:
            cursor += examined
        else:
            cursor = 0
        if not exhausted:
            break
        immediate += 1
    return immediate


def main() -> None:
    old = vulnerable_schedule(frozen_entries=3, budget=1, max_passes=20)
    new = corrected_schedule(frozen_entries=3, budget=1, max_passes=20)
    print("v10.1 addressed-2 collector no-spin model")
    print(f"vulnerable immediate passes within bound: {old}")
    print(f"vulnerable stopped within bound: {old < 20}")
    print(f"corrected immediate continuations: {new}")
    print(f"corrected reaches an interval wait: {new < 20}")
    assert old == 20
    assert new == 3


if __name__ == "__main__":
    main()

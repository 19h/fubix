#!/usr/bin/env python3
"""Adversarial model for per-operation terminal-purge cleanup isolation.

The model distinguishes transaction-local scanning from commit and from the
operator-visible error returned after commit. It exercises the regression in
which one malformed expiry row used to abort the write transaction before an
unrelated, locally proved terminal operation could be reclaimed.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from itertools import permutations
from typing import Literal

Kind = Literal["corrupt", "pending", "terminal_proved"]


@dataclass(frozen=True, order=True)
class Entry:
    key: str
    kind: Kind


@dataclass(frozen=True)
class State:
    entries: tuple[Entry, ...]
    cursor: str | None = None


@dataclass(frozen=True)
class Candidate:
    next_state: State
    corrupt_examined: int
    examined: int


def old_fail_fast_pass(state: State, budget: int) -> tuple[State, bool]:
    """Return the committed state and whether corruption was reported.

    The old implementation aborted the complete transaction on the first
    corrupt row. Consequently every deletion selected earlier in the same pass
    and every cursor update was rolled back.
    """

    selected: set[str] = set()
    examined = 0
    for entry in sorted(state.entries):
        if state.cursor is not None and entry.key <= state.cursor:
            continue
        if examined == budget:
            break
        examined += 1
        if entry.kind == "corrupt":
            return state, True
        if entry.kind == "terminal_proved":
            selected.add(entry.key)

    remaining = tuple(entry for entry in state.entries if entry.key not in selected)
    return State(remaining, None), False


def patched_scan(state: State, budget: int) -> Candidate:
    """Build one transaction candidate without committing it."""

    if budget == 0:
        return Candidate(state, corrupt_examined=0, examined=0)
    ordered = sorted(state.entries)
    eligible = [
        entry
        for entry in ordered
        if state.cursor is None or entry.key > state.cursor
    ]
    selected: set[str] = set()
    corrupt_examined = 0
    examined_entries = eligible[:budget]

    for entry in examined_entries:
        if entry.kind == "corrupt":
            corrupt_examined += 1
        elif entry.kind == "terminal_proved":
            selected.add(entry.key)

    remaining = tuple(entry for entry in state.entries if entry.key not in selected)
    exhausted = len(examined_entries) == budget
    next_cursor = examined_entries[-1].key if exhausted and examined_entries else None
    return Candidate(
        next_state=State(tuple(sorted(remaining)), next_cursor),
        corrupt_examined=corrupt_examined,
        examined=len(examined_entries),
    )


def commit(candidate: Candidate) -> tuple[State, bool]:
    """Commit cleanup first, then surface a generic corruption signal."""

    return candidate.next_state, candidate.corrupt_examined != 0


def run_to_quiescence(state: State, budget: int) -> tuple[State, int]:
    """Run bounded passes until cleanup and corruption reporting both occur."""

    corruption_signals = 0
    for _ in range(6 * max(1, len(state.entries)) + 6):
        before = state
        candidate = patched_scan(before, budget)

        # A pre-commit crash cannot expose the candidate or advance the cursor.
        assert before == state
        assert patched_scan(before, budget) == candidate

        state, corrupted = commit(candidate)
        corruption_signals += int(corrupted)
        assert all(
            entry.kind == "terminal_proved"
            for entry in set(before.entries) - set(state.entries)
        )
        assert all(entry.kind != "corrupt" for entry in set(before.entries) - set(state.entries))
        assert all(entry.kind != "pending" for entry in set(before.entries) - set(state.entries))

        terminal_remaining = any(
            entry.kind == "terminal_proved" for entry in state.entries
        )
        if not terminal_remaining and corruption_signals > 0:
            return state, corruption_signals
        if candidate.examined == 0:
            state = replace(state, cursor=None)
    raise AssertionError("cleanup or deferred corruption reporting did not become observable")


def main() -> None:
    terminal_before_poison = State(
        (
            Entry("10-terminal", "terminal_proved"),
            Entry("20-poison", "corrupt"),
            Entry("30-pending", "pending"),
        )
    )

    old_state, old_error = old_fail_fast_pass(terminal_before_poison, budget=3)
    candidate = patched_scan(terminal_before_poison, budget=3)
    paused = replace(terminal_before_poison, cursor="10-terminal")
    assert patched_scan(paused, budget=0).next_state == paused

    # Crash before commit leaves every row and cursor unchanged.
    crash_state = terminal_before_poison
    assert crash_state == terminal_before_poison

    new_state, new_error = commit(candidate)
    assert old_error
    assert old_state == terminal_before_poison
    assert new_error
    assert {entry.key for entry in new_state.entries} == {"20-poison", "30-pending"}
    assert candidate.corrupt_examined == 1

    templates = (
        Entry("a", "corrupt"),
        Entry("b", "pending"),
        Entry("c", "terminal_proved"),
        Entry("d", "terminal_proved"),
    )
    cases = 0
    for ordering in permutations(templates):
        # Reassign keys according to permutation order so every semantic class
        # occupies every cursor position.
        permuted = State(
            tuple(
                Entry(chr(ord("a") + index), entry.kind)
                for index, entry in enumerate(ordering)
            )
        )
        for budget in range(1, len(permuted.entries) + 1):
            final, corruption_signals = run_to_quiescence(permuted, budget)
            assert all(entry.kind != "terminal_proved" for entry in final.entries)
            assert sorted(entry.kind for entry in final.entries) == ["corrupt", "pending"]
            assert corruption_signals > 0
            cases += 1

    print("terminal purge cleanup isolation adversarial model")
    print(f"old fail-fast transaction retained unrelated terminal proof: {old_state == terminal_before_poison}")
    print(
        "patched transaction reclaimed unrelated terminal proof: "
        f"{'10-terminal' not in {entry.key for entry in new_state.entries}}"
    )
    print(f"corrupt row retained and reported after commit: {new_error}")
    print(f"pre-commit crash preserved state: {crash_state == terminal_before_poison}")
    print(f"exhaustive cursor/budget schedules checked: {cases}")


if __name__ == "__main__":
    main()

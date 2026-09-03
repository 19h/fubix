#!/usr/bin/env python3
"""Finite model for bounded expiry-index fairness around frozen anchors."""

from dataclasses import dataclass


@dataclass(frozen=True, order=True)
class Entry:
    key: int
    frozen: bool


def vulnerable_pass(entries: list[Entry], budget: int) -> tuple[list[int], list[Entry]]:
    prefix = entries[:budget]
    removed = [entry.key for entry in prefix if not entry.frozen]
    remaining = [entry for entry in entries if entry.key not in removed]
    return removed, remaining


def corrected_pass(
    entries: list[Entry], budget: int, cursor: int | None
) -> tuple[list[int], list[Entry], int | None, bool]:
    if budget <= 0 or not entries:
        return [], entries, None, False
    ordered = sorted(entries)
    start = 0
    if cursor is not None:
        for index, entry in enumerate(ordered):
            if entry.key > cursor:
                start = index
                break
        else:
            start = 0
    ring = ordered[start:] + ordered[:start]
    examined = ring[:budget]
    removed = [entry.key for entry in examined if not entry.frozen]
    remaining = [entry for entry in ordered if entry.key not in removed]
    next_cursor = examined[-1].key if examined else cursor
    return removed, remaining, next_cursor, bool(examined)


def main() -> None:
    initial = [Entry(1, True), Entry(2, False)]
    vulnerable = list(initial)
    vulnerable_removed: list[int] = []
    for _ in range(4):
        removed, vulnerable = vulnerable_pass(vulnerable, 1)
        vulnerable_removed.extend(removed)

    corrected = list(initial)
    cursor = None
    corrected_removed: list[int] = []
    progress = []
    for _ in range(2):
        removed, corrected, cursor, moved = corrected_pass(corrected, 1, cursor)
        corrected_removed.extend(removed)
        progress.append(moved)

    print("v10.1 addressed-2 frozen-prefix model")
    print(f"vulnerable removed unrelated object: {2 in vulnerable_removed}")
    print(f"vulnerable frozen prefix remains: {any(e.key == 1 for e in vulnerable)}")
    print(f"corrected removed unrelated object by pass 2: {2 in corrected_removed}")
    print(f"corrected preserved frozen anchor: {any(e.key == 1 for e in corrected)}")
    print(f"corrected scans remained bounded to one entry: {all(progress)}")
    assert 2 not in vulnerable_removed
    assert 2 in corrected_removed
    assert any(e.key == 1 for e in corrected)


if __name__ == "__main__":
    main()

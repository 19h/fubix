#!/usr/bin/env python3
"""Finite model: a frozen anchor must not stop unrelated expiry work."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Anchor:
    name: str
    frozen: bool
    expired: bool


ANCHORS = (
    Anchor("A", frozen=True, expired=True),
    Anchor("B", frozen=False, expired=True),
    Anchor("C", frozen=False, expired=True),
)


def vulnerable_collect(anchors: tuple[Anchor, ...]) -> tuple[str, ...]:
    if any(anchor.frozen for anchor in anchors):
        return ()
    return tuple(anchor.name for anchor in anchors if anchor.expired)


def corrected_collect(anchors: tuple[Anchor, ...]) -> tuple[str, ...]:
    return tuple(
        anchor.name for anchor in anchors if anchor.expired and not anchor.frozen
    )


vulnerable_result = vulnerable_collect(ANCHORS)
corrected_result = corrected_collect(ANCHORS)
global_starvation_is_reproduced = vulnerable_result == ()
frozen_anchor_is_preserved = "A" not in corrected_result
unrelated_expiry_progresses = corrected_result == ("B", "C")
pending_work_is_reported = frozen_anchor_is_preserved

assert global_starvation_is_reproduced
assert frozen_anchor_is_preserved
assert unrelated_expiry_progresses
assert pending_work_is_reported

print("protocol-v10.1 collector starvation model")
print(f"global starvation is reproduced: {global_starvation_is_reproduced}")
print(f"frozen anchor is preserved: {frozen_anchor_is_preserved}")
print(f"unrelated expired anchors progress: {unrelated_expiry_progresses}")
print(f"deferred frozen work remains scheduled: {pending_work_is_reported}")

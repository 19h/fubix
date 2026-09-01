#!/usr/bin/env python3
"""Finite adversarial model for the protocol-v4 aggregate/child state machine."""

from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import hmac
import itertools
import json


CELL_NAMES = ("selection", "visibility", "epoch", "expiry", "grants", "witness")
KEYS = {"root": b"root-signing-key", "reader": b"reader-signing-key"}
RIGHTS = {"root": frozenset({"append", "expiry"}), "reader": frozenset({"read"})}
SCOPE = "drop-A"


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(value: object) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


@dataclass(frozen=True)
class Head:
    generation: int
    previous: str | None
    nonce: str
    change: str
    cells: tuple[str, ...]
    effective_expiry: int
    maximum_expiry: int
    authorizer: str
    signature: str

    def unsigned(self) -> dict[str, object]:
        return {
            "scope": SCOPE,
            "generation": self.generation,
            "previous": self.previous,
            "nonce": self.nonce,
            "change": self.change,
            "cells": dict(zip(CELL_NAMES, self.cells, strict=True)),
            "effective_expiry": self.effective_expiry,
            "maximum_expiry": self.maximum_expiry,
            "authorizer": self.authorizer,
        }

    def commitment(self) -> str:
        return digest({"unsigned": self.unsigned(), "signature": self.signature})


def sign(unsigned: dict[str, object], signer: str) -> str:
    return hmac.new(KEYS[signer], canonical(unsigned), hashlib.sha256).hexdigest()


def make_head(
    generation: int,
    previous: str | None,
    nonce: str,
    change: str,
    cells: tuple[str, ...],
    expiry: int,
    maximum: int,
    signer: str,
) -> Head:
    blank = Head(generation, previous, nonce, change, cells, expiry, maximum, signer, "")
    return replace(blank, signature=sign(blank.unsigned(), signer))


def verify_head(head: Head) -> bool:
    return (
        head.authorizer in KEYS
        and head.signature == sign(head.unsigned(), head.authorizer)
        and 0 < head.effective_expiry <= head.maximum_expiry
        and ((head.generation == 1) == (head.previous is None and head.change == "genesis"))
    )


def transition(before: Head, changed: str, value: str, signer: str, nonce: str) -> Head | None:
    if (
        not verify_head(before)
        or signer not in RIGHTS
        or changed not in CELL_NAMES
        or (changed == "expiry" and "expiry" not in RIGHTS[signer])
        or (changed != "expiry" and "append" not in RIGHTS[signer])
    ):
        return None
    cells = list(before.cells)
    index = CELL_NAMES.index(changed)
    cells[index] = value
    expiry = int(value) if changed == "expiry" else before.effective_expiry
    if expiry <= 0 or expiry > before.maximum_expiry:
        return None
    return make_head(
        before.generation + 1,
        before.commitment(),
        nonce,
        changed,
        tuple(cells),
        expiry,
        before.maximum_expiry,
        signer,
    )


@dataclass(frozen=True)
class ChildRequest:
    scope: str
    anchor: str
    generation: int
    grant: str
    kind: str
    expiry: int
    nonce: str
    persona: str
    grant_persona: str


def authorize_child(head: Head, request: ChildRequest, now: int, used: set[str]) -> bool:
    return (
        verify_head(head)
        and now < head.effective_expiry
        and request.scope == SCOPE
        and request.anchor == head.commitment()
        and request.generation == head.generation
        and request.grant in RIGHTS
        and "append" in RIGHTS[request.grant]
        and request.kind == "revision"
        and now < request.expiry <= head.effective_expiry
        and request.nonce not in used
        and request.persona == request.grant_persona
    )


def fetch_child(head: Head, now: int, stored: bool) -> bool:
    return stored and verify_head(head) and now < head.effective_expiry


def main() -> None:
    old = make_head(1, None, "n1", "genesis", ("r1", "v1", "e0", "30", "g1", "w0"), 30, 180, "root")
    new = old
    replacements = {
        "selection": "r2",
        "visibility": "v2-hidden",
        "epoch": "e1",
        "expiry": "20",
        "grants": "g2-revoked",
        "witness": "w1-quorum",
    }
    for index, (cell, value) in enumerate(replacements.items(), start=2):
        advanced = transition(new, cell, value, "root", f"n{index}")
        assert advanced is not None and verify_head(advanced)
        new = advanced

    splice_rejections = 0
    for choices in itertools.product((0, 1), repeat=len(CELL_NAMES)):
        mixed = tuple((old.cells, new.cells)[pick][index] for index, pick in enumerate(choices))
        if mixed in (old.cells, new.cells):
            continue
        # A server may retain a valid signature, or alter fields, but cannot do
        # both. Reusing the new signed statement over mixed cells must fail.
        forged = replace(new, cells=mixed)
        assert not verify_head(forged)
        splice_rejections += 1

    child_cases = 0
    child_accepts = 0
    for grant, anchor_current, expiry, now, persona_match in itertools.product(
        RIGHTS, (False, True), (15, 20, 21), (10, 20), (False, True)
    ):
        request = ChildRequest(
            SCOPE,
            new.commitment() if anchor_current else old.commitment(),
            new.generation if anchor_current else old.generation,
            grant,
            "revision",
            expiry,
            f"nonce-{child_cases}",
            "p1" if persona_match else "attacker-persona",
            "p1",
        )
        accepted = authorize_child(new, request, now, set())
        expected = grant == "root" and anchor_current and now < 20 and now < expiry <= 20 and persona_match
        assert accepted == expected
        child_cases += 1
        child_accepts += int(accepted)

    # Both serialization orders of shorten/create preserve the same safety
    # property: no child is retrievable after the accepted group expiry.
    request = ChildRequest(SCOPE, new.commitment(), new.generation, "root", "revision", 20, "race", "p1", "p1")
    stored_before_shorten = authorize_child(new, request, 10, set())
    shortened = transition(new, "expiry", "15", "root", "n3")
    assert shortened is not None
    assert stored_before_shorten and not fetch_child(shortened, 15, stored_before_shorten)
    stale_after_shorten = authorize_child(shortened, request, 10, set())
    assert not stale_after_shorten

    print(f"aggregate splice candidates rejected: {splice_rejections}")
    print(f"child authorization states checked: {child_cases} ({child_accepts} accepted)")
    print("shorten/create serializations checked: 2")
    print("INVARIANTS HOLD: no Frankenstate, read-write escalation, Persona substitution, or post-expiry child fetch")


if __name__ == "__main__":
    main()

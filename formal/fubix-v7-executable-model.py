#!/usr/bin/env python3
"""Executable adversarial model of the protocol-v7 security boundaries."""

from __future__ import annotations

from dataclasses import dataclass, field, replace

MAX_HISTORY = 8
MAX_OBJECTS = 12
MAX_BYTES = 120
GRANT_MAX_OBJECTS = 6
GRANT_MAX_BYTES = 60
MAX_PENDING = 2
CONTROLLER_OBJECT_RESERVE = 2
CONTROLLER_BYTE_RESERVE = 20
CONTROLLER_HISTORY_RESERVE = 2
PERMIT_TTL = 10


@dataclass(frozen=True)
class Semantic:
    kind: str
    identity: str
    parents: tuple[str, ...] = ()
    target: str | None = None
    visibility_parent: str | None = None


@dataclass
class Permit:
    semantic: Semantic
    locator: str
    grant: str
    size: int
    manifest: str
    generation: int
    expires: int
    observed_heads: tuple[str, ...]
    observed_visibility: str | None
    persisted: bool = False
    retired: bool = False


@dataclass
class Usage:
    live_objects: int = 0
    live_bytes: int = 0
    pending_objects: int = 0
    pending_bytes: int = 0


@dataclass
class Store:
    heads: tuple[str, ...] = ("r0",)
    visibility: str | None = None
    manifest: str = "m1"
    generation: int = 1
    committed_history: int = 1
    pending_history: int = 0
    live_objects: int = 0
    live_bytes: int = 0
    pending_objects: int = 0
    pending_bytes: int = 0
    permits: dict[str, Permit] = field(default_factory=dict)
    inventory: dict[str, Permit] = field(default_factory=dict)
    transition_reservations: dict[str, str] = field(default_factory=dict)
    usage: dict[str, Usage] = field(default_factory=dict)
    invitation_claims: dict[str, tuple[str, str]] = field(default_factory=dict)
    fences: set[str] = field(default_factory=set)
    physical_objects: set[str] = field(default_factory=set)
    fence_outbox: set[str] = field(default_factory=set)
    deleting: bool = False
    repair_floor: str | None = None

    def authorize(
        self, semantic: Semantic, locator: str, grant: str, size: int, now: int, controller: bool
    ) -> bool:
        use = self.usage.setdefault(grant, Usage())
        object_limit = MAX_OBJECTS if controller else MAX_OBJECTS - CONTROLLER_OBJECT_RESERVE
        byte_limit = MAX_BYTES if controller else MAX_BYTES - CONTROLLER_BYTE_RESERVE
        history_limit = MAX_HISTORY if controller else MAX_HISTORY - CONTROLLER_HISTORY_RESERVE
        history = semantic.kind in {"revision", "visibility"}
        allowed = (
            not self.deleting
            and locator not in self.inventory
            and locator not in self.fences
            and self.live_objects + self.pending_objects < object_limit
            and self.live_bytes + self.pending_bytes + size <= byte_limit
            and use.live_objects + use.pending_objects < GRANT_MAX_OBJECTS
            and use.live_bytes + use.pending_bytes + size <= GRANT_MAX_BYTES
            and use.pending_objects < MAX_PENDING
            and (not history or self.committed_history + self.pending_history < history_limit)
        )
        if not allowed:
            return False
        permit = Permit(
            semantic,
            locator,
            grant,
            size,
            self.manifest,
            self.generation,
            now + PERMIT_TTL,
            self.heads,
            self.visibility,
        )
        self.permits[locator] = permit
        self.inventory[locator] = permit
        self.pending_objects += 1
        self.pending_bytes += size
        use.pending_objects += 1
        use.pending_bytes += size
        self.pending_history += int(history)
        return True

    def persist(self, locator: str, now: int) -> bool:
        permit = self.permits.get(locator)
        if permit is None or now >= permit.expires or permit.persisted or permit.retired:
            return False
        permit.persisted = True
        self.physical_objects.add(locator)
        self.pending_objects -= 1
        self.pending_bytes -= permit.size
        self.live_objects += 1
        self.live_bytes += permit.size
        use = self.usage[permit.grant]
        use.pending_objects -= 1
        use.pending_bytes -= permit.size
        use.live_objects += 1
        use.live_bytes += permit.size
        return True

    def expire_permits(self, now: int) -> None:
        for locator, permit in list(self.permits.items()):
            if now < permit.expires:
                continue
            if not permit.persisted and not permit.retired:
                self.pending_objects -= 1
                self.pending_bytes -= permit.size
                self.pending_history -= int(permit.semantic.kind in {"revision", "visibility"})
                use = self.usage[permit.grant]
                use.pending_objects -= 1
                use.pending_bytes -= permit.size
                permit.retired = True
                self.fence_outbox.add(locator)
            elif permit.persisted:
                self.pending_history -= int(
                    permit.semantic.kind in {"revision", "visibility"}
                )
                del self.permits[locator]

    def complete_fences(self) -> None:
        for locator in tuple(self.fence_outbox):
            self.physical_objects.discard(locator)
            self.fences.add(locator)
            self.inventory.pop(locator, None)
            self.permits.pop(locator, None)
            self.fence_outbox.remove(locator)

    def publish(
        self,
        locator: str,
        kind: str,
        public_semantic: Semantic,
        claimed_private_semantic: Semantic,
        transition_nonce: str,
        controller: bool = False,
        now: int = 0,
    ) -> bool:
        permit = self.permits.get(locator)
        if (
            permit is None
            or not permit.persisted
            or now >= permit.expires
            or permit.manifest != self.manifest
            or permit.generation != self.generation
            or permit.semantic != public_semantic
            or self.transition_reservations.get(locator) != transition_nonce
            or (
                kind != "repair"
                and public_semantic.kind == "revision"
                and public_semantic.parents != permit.observed_heads
            )
            or (
                public_semantic.kind == "visibility"
                and public_semantic.visibility_parent != permit.observed_visibility
            )
        ):
            return False
        # The encrypted wire representation omits topology. Opening reconstructs
        # it from public_semantic, so contradictory private topology cannot exist.
        reconstructed = replace(claimed_private_semantic, **public_semantic.__dict__)
        if reconstructed != public_semantic:
            return False
        valid = False
        if kind == "edit":
            valid = public_semantic.parents == self.heads
        elif kind == "visibility":
            valid = public_semantic.visibility_parent == self.visibility
        elif kind == "branch":
            valid = bool(public_semantic.parents) and set(public_semantic.parents).issubset(self.heads)
        elif kind == "repair":
            valid = controller and not public_semantic.parents and bool(self.heads)
        if not valid:
            return False
        if public_semantic.kind == "revision":
            self.heads = (public_semantic.identity,)
        else:
            self.visibility = public_semantic.identity
        self.pending_history -= 1
        self.committed_history = 1 if kind == "repair" else self.committed_history + 1
        if kind == "repair":
            self.repair_floor = public_semantic.identity
        self.generation += 1
        self.manifest = f"m{self.generation}"
        del self.transition_reservations[locator]
        del self.permits[locator]
        return True

    def reserve_transition(self, locator: str, nonce: str, now: int) -> bool:
        permit = self.permits.get(locator)
        if permit is None or not permit.persisted or permit.retired or now >= permit.expires:
            return False
        existing = self.transition_reservations.get(locator)
        if existing is not None:
            return existing == nonce
        self.transition_reservations[locator] = nonce
        return True

    def abandon_transition(self, locator: str, nonce: str) -> None:
        if self.transition_reservations.get(locator) == nonce:
            del self.transition_reservations[locator]

    def claim_invitation(self, invitation: str, anchor: str, grant_hash: str) -> bool:
        candidate = (anchor, grant_hash)
        existing = self.invitation_claims.get(invitation)
        if existing is not None:
            return existing == candidate
        self.invitation_claims[invitation] = candidate
        return True

    def delete(self) -> tuple[str, ...]:
        self.deleting = True
        targets = tuple(sorted(self.inventory))
        for locator, permit in list(self.inventory.items()):
            if not permit.persisted and not permit.retired:
                self.expire_permits(permit.expires)
        self.complete_fences()
        for locator in tuple(self.inventory):
            permit = self.inventory.pop(locator)
            if permit.persisted:
                self.live_objects -= 1
                self.live_bytes -= permit.size
                use = self.usage[permit.grant]
                use.live_objects -= 1
                use.live_bytes -= permit.size
            self.physical_objects.discard(locator)
            self.permits.pop(locator, None)
        self.fences.update(targets)
        assert not self.inventory and self.live_objects == self.pending_objects == 0
        assert self.live_bytes == self.pending_bytes == 0
        self.transition_reservations.clear()
        return targets


def acceptance_valid(
    invitation_signature: bool,
    offer_signature: bool,
    invitation_acceptance_signature: bool,
    scoped_api_signature: bool,
    attribution: str,
    persona_signature: bool,
    issued_not_future: bool,
    accepted_not_future: bool,
    invitation_live_at_install: bool,
) -> bool:
    return (
        invitation_signature
        and offer_signature
        and invitation_acceptance_signature
        and scoped_api_signature
        and issued_not_future
        and accepted_not_future
        and invitation_live_at_install
        and ((attribution == "audit") == persona_signature)
    )


def main() -> None:
    store = Store()
    semantic = Semantic("revision", "r1", ("r0",))
    assert store.authorize(semantic, "child-r1", "editor", 10, 0, False)
    assert store.persist("child-r1", 1)
    assert store.reserve_transition("child-r1", "transition-1", 1)
    assert not store.reserve_transition("child-r1", "transition-2", 1)
    malicious_private = Semantic("revision", "evil", (), target="contradiction")
    assert store.publish(
        "child-r1", "edit", semantic, malicious_private, "transition-1", now=1
    )
    print("semantic binding: contradictory encrypted topology is replaced by the authoritative public envelope")

    impossible_branch = Store(heads=("r0", "r1"))
    partial_parents = Semantic("revision", "r2", ("r0",))
    assert impossible_branch.authorize(
        partial_parents, "child-r2", "editor", 10, 0, False
    )
    assert impossible_branch.persist("child-r2", 1)
    assert impossible_branch.reserve_transition("child-r2", "transition-r2", 1)
    assert not impossible_branch.publish(
        "child-r2",
        "branch",
        partial_parents,
        partial_parents,
        "transition-r2",
        now=1,
    )
    print("observed state: non-repair child parents must exactly match the Head observed when its permit was issued")

    repair = Semantic("revision", "snapshot", ())
    assert store.authorize(repair, "repair", "root", 10, 2, True)
    assert store.persist("repair", 3)
    assert store.reserve_transition("repair", "repair-transition", 3)
    assert not store.publish(
        "repair", "repair", repair, repair, "repair-transition", controller=False, now=4
    )
    assert store.publish(
        "repair", "repair", repair, repair, "repair-transition", controller=True, now=4
    )
    assert store.repair_floor == "snapshot" and store.committed_history == 1
    print("repair: controller snapshot quarantines prior history and resets the verification floor")

    abandoned = Store()
    for index in range(MAX_PENDING):
        assert abandoned.authorize(
            Semantic("revision", f"pending-{index}", ("r0",)),
            f"pending-{index}",
            "editor",
            10,
            0,
            False,
        )
    assert not abandoned.authorize(
        Semantic("revision", "overflow", ("r0",)), "overflow", "editor", 10, 0, False
    )
    abandoned.expire_permits(PERMIT_TTL)
    assert abandoned.pending_objects == abandoned.pending_history == 0
    assert abandoned.authorize(
        Semantic("revision", "reclaimed", ("r0",)), "reclaimed", "editor", 10, 11, False
    )
    single = Store()
    child = Semantic("revision", "single-transition", ("r0",))
    assert single.authorize(child, "single-transition", "editor", 10, 0, False)
    assert single.persist("single-transition", 1)
    assert single.reserve_transition("single-transition", "first", 1)
    assert not single.reserve_transition("single-transition", "second", 1)
    single.abandon_transition("single-transition", "first")
    assert single.reserve_transition("single-transition", "second", 1)
    assert not single.publish(
        "single-transition", "edit", child, child, "second", now=PERMIT_TTL
    )
    print("resources: pending permits are bounded, expire, preserve controller capacity, and allow one active transition per child")

    crashed = Store()
    orphan = Semantic("attachment", "orphan")
    assert crashed.authorize(orphan, "orphan", "editor", 10, 0, False)
    crashed.physical_objects.add("orphan")
    crashed.expire_permits(PERMIT_TTL)
    assert "orphan" in crashed.inventory
    assert "orphan" in crashed.fence_outbox
    assert "orphan" in crashed.physical_objects
    crashed.complete_fences()
    assert "orphan" not in crashed.inventory
    assert "orphan" not in crashed.physical_objects
    assert "orphan" in crashed.fences
    print("cross-shard expiry: an unconfirmed physical child is durably fenced before its inventory record is retired")

    assert acceptance_valid(True, True, True, True, "audit", True, True, True, True)
    assert acceptance_valid(True, True, True, True, "group", False, True, True, True)
    assert acceptance_valid(
        True, True, True, True, "unattributed", False, True, True, True
    )
    assert not acceptance_valid(False, True, True, True, "audit", True, True, True, True)
    assert not acceptance_valid(True, False, True, True, "group", False, True, True, True)
    assert not acceptance_valid(True, True, False, True, "group", False, True, True, True)
    assert not acceptance_valid(True, True, True, False, "group", False, True, True, True)
    assert not acceptance_valid(True, True, True, True, "group", False, False, True, True)
    assert not acceptance_valid(True, True, True, True, "group", False, True, False, True)
    assert not acceptance_valid(True, True, True, True, "group", False, True, True, False)
    print("grant evidence: Invitation, offer, acceptance, scoped API, non-future timestamps, and live-at-install proofs are mandatory")

    claims = Store()
    assert claims.claim_invitation("invite-1", "drop-a", "grant-a")
    assert claims.claim_invitation("invite-1", "drop-a", "grant-a")
    assert not claims.claim_invitation("invite-1", "drop-b", "grant-b")
    print("invitation use: exact retry accepted; cross-Drop reuse rejected")

    deletion = Store()
    for name, kind in (("revision", "revision"), ("event", "visibility"), ("blob", "attachment"), ("grant", "grant"), ("certificate", "transition")):
        assert deletion.authorize(Semantic(kind, name), name, "root", 5, 0, True)
        assert deletion.persist(name, 1)
    assert deletion.authorize(Semantic("attachment", "abandoned"), "abandoned", "root", 5, 2, True)
    deleted = deletion.delete()
    assert deleted == ("abandoned", "blob", "certificate", "event", "grant", "revision")
    assert deletion.fences == set(deleted)
    assert not deletion.persist("abandoned", 3)
    print("deletion: authoritative inventory removed and fenced revisions, visibility, attachments, grants, transitions, and pending permits")


if __name__ == "__main__":
    main()

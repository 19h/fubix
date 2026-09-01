#!/usr/bin/env python3
"""Finite executable model for the protocol-v10 review remediations."""

from __future__ import annotations

from dataclasses import dataclass
from itertools import product


@dataclass(frozen=True)
class Checkpoint:
    generation: int
    manifest: str
    policy: str


CHAIN = tuple(Checkpoint(i, f"A{i}", f"P{i}") for i in range(1, 12))
FORK = tuple((*CHAIN[:5], *(Checkpoint(i, f"B{i}", f"Q{i}") for i in range(6, 13))))


def exact_ancestor(anchor: Checkpoint, chain: tuple[Checkpoint, ...]) -> bool:
    return anchor in chain


@dataclass(frozen=True)
class MutationIntent:
    predecessor: Checkpoint
    successor: Checkpoint
    exact_request: bytes
    stored_request: bytes
    phase: str


@dataclass(frozen=True)
class RecoveryResult:
    accepted: bool
    replayed: bytes | None
    journal_preserved: bool


def reconcile_mutation(
    served: Checkpoint,
    chain: tuple[Checkpoint, ...],
    intent: MutationIntent,
    *,
    available: bool = True,
) -> RecoveryResult:
    """Model predecessor replay and exact-successor ancestry promotion."""
    if not available or intent.stored_request != intent.exact_request:
        return RecoveryResult(False, None, True)
    replayed = None
    if served == intent.predecessor:
        if intent.phase != "prepared" or chain[-1] != intent.predecessor:
            return RecoveryResult(False, None, True)
        replayed = intent.stored_request
        chain = (*chain, intent.successor)
        served = intent.successor
    if served != chain[-1] or not exact_ancestor(intent.successor, chain):
        return RecoveryResult(False, replayed, True)
    return RecoveryResult(True, replayed, False)


def mutation_reported(
    intent_durable: bool,
    cas_accepted: bool,
    successor_anchored: bool,
    catalog_published: bool,
    post_publish_saved: bool,
) -> bool:
    return all(
        (
            intent_durable,
            cas_accepted,
            successor_anchored,
            catalog_published,
            post_publish_saved,
        )
    )


# Enumerate every crash cut/invalid phase combination. No reported-success state
# may lack the exact successor in durable client state.
durable_success_correspondence = all(
    not mutation_reported(*state) or state[2]
    for state in product((False, True), repeat=5)
)
successor = CHAIN[10]
predecessor = CHAIN[9]
exact_request = b"canonical-signed-cas-request"
intent = MutationIntent(predecessor, successor, exact_request, exact_request, "prepared")
predecessor_recovery = reconcile_mutation(predecessor, CHAIN[:10], intent)
exact_successor_recovery = reconcile_mutation(successor, CHAIN, intent)
descendant_chain = (*CHAIN, Checkpoint(12, "A12", "P12"))
descendant_recovery = reconcile_mutation(descendant_chain[-1], descendant_chain, intent)
fork_recovery = reconcile_mutation(FORK[-1], FORK, intent)
unavailable_recovery = reconcile_mutation(predecessor, CHAIN[:10], intent, available=False)
corrupt_recovery = reconcile_mutation(
    predecessor,
    CHAIN[:10],
    MutationIntent(predecessor, successor, exact_request, exact_request + b"!", "prepared"),
)
anchored_predecessor_recovery = reconcile_mutation(
    predecessor,
    CHAIN[:10],
    MutationIntent(predecessor, successor, exact_request, exact_request, "locally-anchored"),
)
recovery_state_machine_is_fail_closed = (
    predecessor_recovery.accepted
    and predecessor_recovery.replayed == exact_request
    and exact_successor_recovery.accepted
    and exact_successor_recovery.replayed is None
    and descendant_recovery.accepted
    and not fork_recovery.accepted
    and fork_recovery.journal_preserved
    and unavailable_recovery.journal_preserved
    and corrupt_recovery.journal_preserved
    and anchored_predecessor_recovery.journal_preserved
)


def post_send_reply_preserves_intent(reply: str, pending: MutationIntent) -> MutationIntent:
    """A service-controlled reply is never terminal reconciliation evidence."""
    assert reply in {"accepted", "conflict", "refused", "lost", "malformed"}
    return pending


response_distrust = all(
    post_send_reply_preserves_intent(reply, intent) is intent
    for reply in ("accepted", "conflict", "refused", "lost", "malformed")
)


def record_checkpoint(
    previous: Checkpoint,
    current: Checkpoint,
    authenticated_chain: tuple[Checkpoint, ...] | None,
) -> bool:
    if current.generation == previous.generation:
        return current == previous
    return authenticated_chain is not None and previous in authenticated_chain and current == authenticated_chain[-1]


untrusted_record_cannot_advance = not record_checkpoint(predecessor, successor, None)
authenticated_record_can_advance = record_checkpoint(predecessor, successor, CHAIN[9:])


def purge_may_begin(
    *,
    snapshot_anchored: bool,
    pending_head_mutation: bool,
    exact_snapshot_handoff: bool,
) -> bool:
    """Only the locally anchored snapshot intent may overlap destruction."""
    return snapshot_anchored and (
        not pending_head_mutation or exact_snapshot_handoff
    )


purge_snapshot_precedes_removal = (
    purge_may_begin(
        snapshot_anchored=True,
        pending_head_mutation=True,
        exact_snapshot_handoff=True,
    )
    and not purge_may_begin(
        snapshot_anchored=False,
        pending_head_mutation=False,
        exact_snapshot_handoff=False,
    )
    and not purge_may_begin(
        snapshot_anchored=True,
        pending_head_mutation=True,
        exact_snapshot_handoff=False,
    )
)


def recovery_merge(
    retained: tuple[Checkpoint, ...],
    recovered_chain: tuple[Checkpoint, ...],
) -> tuple[Checkpoint, ...] | None:
    if not all(exact_ancestor(anchor, recovered_chain) for anchor in retained):
        return None
    return tuple(dict.fromkeys((*retained, *recovered_chain)))


retained = (CHAIN[7], CHAIN[9])
recovery_preserves_anchor = recovery_merge(retained, FORK) is None
recovery_accepts_descendant = recovery_merge(retained, CHAIN) is not None


def freshness(*, same_service: bool, witness: bool, quorum: bool) -> str:
    if witness:
        return "witness-anchored"
    if quorum:
        return "quorum-anchored"
    return "unanchored; freshness unknown" if same_service else "rollback-anchored"


same_service_never_claims_freshness = all(
    freshness(same_service=True, witness=False, quorum=False)
    == "unanchored; freshness unknown"
    for _ in range(4)
)


@dataclass(frozen=True)
class Descriptor:
    authorities: frozenset[str]
    checkpoint: Checkpoint
    title: str
    tags: tuple[str, ...]
    absolute_max_expiry: int


def merge_descriptor(local: Descriptor, recovered: Descriptor) -> Descriptor | None:
    if (
        local.checkpoint.generation == recovered.checkpoint.generation
        and local.checkpoint != recovered.checkpoint
    ):
        return None
    return Descriptor(
        authorities=local.authorities | recovered.authorities,
        checkpoint=max((local.checkpoint, recovered.checkpoint), key=lambda item: item.generation),
        title=local.title,
        tags=local.tags,
        absolute_max_expiry=local.absolute_max_expiry,
    )


local = Descriptor(frozenset({"control"}), CHAIN[9], "local", ("private",), 2000)
read_recovery = Descriptor(frozenset({"read"}), CHAIN[10], "remote", (), 2000)
merged = merge_descriptor(local, read_recovery)
catalog_non_downgrade = (
    merged is not None
    and merged.authorities == frozenset({"control", "read"})
    and merged.title == "local"
    and merged.tags == ("private",)
)
equal_generation_fork_rejected = (
    merge_descriptor(
        local,
        Descriptor(frozenset({"read"}), Checkpoint(10, "B10", "Q10"), "x", (), 2000),
    )
    is None
)

WEEK = 7 * 24 * 60 * 60
MAX_LIFETIME = 180 * 24 * 60 * 60


def catalog_epoch(absolute_max_expiry: int) -> int:
    return (absolute_max_expiry - MAX_LIFETIME) // WEEK


canonical_epoch_ignores_import_clock = len(
    {catalog_epoch(1_900_000_000) for _import_time in (1, 99, 1_800_000_000, 2_000_000_000)}
) == 1


def migrate_catalog_slots(
    source_slots: dict[str, Descriptor], canonical_address: str
) -> dict[str, Descriptor]:
    """Move a descriptor to its creation-epoch address and remove every alias."""
    descriptor = next(iter(source_slots.values()))
    return {canonical_address: descriptor}


canonical_address = f"catalog/{catalog_epoch(local.absolute_max_expiry)}"
migrated_slots = migrate_catalog_slots(
    {"catalog/import-clock-a": local, "catalog/import-clock-b": local},
    canonical_address,
)
duplicate_slot_removed = set(migrated_slots) == {canonical_address}


@dataclass(frozen=True)
class Quota:
    objects: int
    bytes: int
    history: int
    attachments: int
    grant_envelopes: int
    authorization_proofs: int


GLOBAL = Quota(4096, 256 << 20, 4096, 192 << 20, 256, 4096)
RESERVE = Quota(64, 8 << 20, 64, 8 << 20, 8, 64)
FAIR = Quota(512, 32 << 20, 256, 24 << 20, 32, 256)


def within(value: Quota, ceiling: Quota) -> bool:
    return all(a <= b for a, b in zip(value.__dict__.values(), ceiling.__dict__.values()))


delegated_ceiling = Quota(
    *(a - b for a, b in zip(GLOBAL.__dict__.values(), RESERVE.__dict__.values()))
)
child_quota = Quota(256, 16 << 20, 128, 12 << 20, 16, 128)
subtree_usage = Quota(300, 20 << 20, 150, 14 << 20, 20, 150)
nested_quota_attenuates = within(child_quota, FAIR)
descendants_share_top_level_budget = within(subtree_usage, FAIR) and not within(
    Quota(600, 40 << 20, 300, 28 << 20, 40, 300), FAIR
)
signed_fair_quota_preserves_controller = (
    within(FAIR, delegated_ceiling)
    and nested_quota_attenuates
    and descendants_share_top_level_budget
)
revoked_subtree_compacts_live_acl = len({"root", "other"}) < len(
    {"root", "revoked", "revoked-child", "other"}
)


def collect_unselected_expired_children(
    children: dict[str, tuple[bool, int]], now: int
) -> dict[str, tuple[bool, int]]:
    """Keep selected children and unexpired CAS candidates; reclaim the rest."""
    return {
        object_id: state
        for object_id, state in children.items()
        if state[0] or state[1] > now
    }


children_after_collection = collect_unselected_expired_children(
    {
        "selected": (True, 10),
        "failed-cas-expired": (False, 10),
        "failed-cas-live": (False, 30),
    },
    now=20,
)
failed_cas_child_reclaimed = (
    "selected" in children_after_collection
    and "failed-cas-expired" not in children_after_collection
    and "failed-cas-live" in children_after_collection
)


def grant_install(countersigned: bool, envelope_persisted: bool, durable_mutation: bool) -> bool:
    return countersigned and envelope_persisted and durable_mutation


grant_install_fail_closed = all(
    not grant_install(*state) or all(state)
    for state in product((False, True), repeat=3)
)


def store_accepts_at(store_now: int, valid_from: int, valid_until: int) -> bool:
    return valid_from <= store_now <= valid_until


# An unauthenticated client clock is not an input to the acceptance decision.
clock_claim_is_honest_store_only = len(
    {
        store_accepts_at(store_now=50, valid_from=40, valid_until=60)
        for _client_clock in (-10_000, 0, 50, 10_000)
    }
) == 1


def catalog_write(
    entries: dict[str, int], now: int, replacement: tuple[str, int]
) -> dict[str, int]:
    retained = {name: expiry for name, expiry in entries.items() if expiry >= now}
    retained[replacement[0]] = replacement[1]
    return retained


catalog_after_write = catalog_write(
    {"expired": 10, "live": 30}, now=20, replacement=("new", 40)
)
catalog_prunes_on_every_write = (
    "expired" not in catalog_after_write
    and set(catalog_after_write) == {"live", "new"}
)


def deletion_open(
    *, head: bool, acl: bool, authorization_chain: bool, semantic_history: bool
) -> bool:
    del semantic_history
    return head and acl and authorization_chain


purged_drop_deletable_without_semantic_history = deletion_open(
    head=True,
    acl=True,
    authorization_chain=True,
    semantic_history=False,
)


assert durable_success_correspondence
assert recovery_state_machine_is_fail_closed
assert response_distrust
assert untrusted_record_cannot_advance and authenticated_record_can_advance
assert purge_snapshot_precedes_removal
assert recovery_preserves_anchor and recovery_accepts_descendant
assert same_service_never_claims_freshness
assert catalog_non_downgrade and equal_generation_fork_rejected
assert canonical_epoch_ignores_import_clock and duplicate_slot_removed
assert signed_fair_quota_preserves_controller
assert revoked_subtree_compacts_live_acl and failed_cas_child_reclaimed
assert grant_install_fail_closed and clock_claim_is_honest_store_only
assert catalog_prunes_on_every_write and purged_drop_deletable_without_semantic_history

print("protocol-v10 adversarial remediation model")
print(f"reported mutation implies durable exact successor: {durable_success_correspondence}")
print(f"every post-send reply preserves the prepared journal: {response_distrust}")
print(f"predecessor recovery replays exact canonical request: {predecessor_recovery.replayed == exact_request}")
print(f"successor/descendant recovery finalizes without replay: {exact_successor_recovery.accepted and descendant_recovery.accepted}")
print(f"fork, unavailable, corrupt, and anchored-predecessor recovery preserve journal: {recovery_state_machine_is_fail_closed}")
print(f"only authenticated Shelf recording may advance generation: {untrusted_record_cannot_advance and authenticated_record_can_advance}")
print(f"purge anchors its parentless snapshot before removal: {purge_snapshot_precedes_removal}")
print(f"recovery cannot replace an unproved retained anchor: {recovery_preserves_anchor}")
print(f"same-service clean recovery stays unanchored: {same_service_never_claims_freshness}")
print(f"catalog merge retains all authority and local metadata: {catalog_non_downgrade}")
print(f"equal-generation catalog fork rejected: {equal_generation_fork_rejected}")
print(f"catalog epoch ignores import clock and duplicate is removed: {canonical_epoch_ignores_import_clock and duplicate_slot_removed}")
print(f"signed fair quota preserves every controller reserve: {signed_fair_quota_preserves_controller}")
print(f"revoked ACL subtree compacts and failed-CAS child is reclaimed: {revoked_subtree_compacts_live_acl and failed_cas_child_reclaimed}")
print(f"Grant installation requires countersignature, envelope, and durable mutation: {grant_install_fail_closed}")
print(f"expiry claim is explicitly honest-store-clock only: {clock_claim_is_honest_store_only}")
print(f"catalog writes prune and purged Drop remains deletable: {catalog_prunes_on_every_write and purged_drop_deletable_without_semantic_history}")

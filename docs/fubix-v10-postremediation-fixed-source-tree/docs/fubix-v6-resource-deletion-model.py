#!/usr/bin/env python3
"""Executable abstraction of protocol-v6 resource and deletion-accounting defects."""

MAX_HISTORY = 2_048
MAX_OBJECT_BYTES = (4 << 20) - 4


def main() -> None:
    # Authorizations consume the monotonic budget before persistence/selection.
    history_objects = 0
    persisted = 0
    for _ in range(MAX_HISTORY):
        if history_objects >= MAX_HISTORY:
            break
        history_objects += 1
        # Malicious delegate abandons the permit.
    next_owner_revision_authorized = history_objects < MAX_HISTORY

    # The client enumerates only revision and visibility locators.
    anchor_children = {
        "revision-r1",
        "visibility-v1",
        "transition-t1",
        "grant-envelope-g1",
        "attachment-a1",
    }
    client_reachable = {"revision-r1", "visibility-v1"}
    remaining_after_delete_manifest = anchor_children - client_reachable

    # Non-history child classes do not consume history_objects.
    unbounded_attachment_bytes = 10_000 * MAX_OBJECT_BYTES
    one_revision_permit_transition_variants = 10_000

    hours = 180 * 24
    events_per_day = MAX_HISTORY / 180
    mean_hours_per_event = hours / MAX_HISTORY

    print("v6 resource/deletion model")
    print(f"abandoned history permits: {history_objects}")
    print(f"persisted history objects: {persisted}")
    print(f"owner can authorize next revision: {next_owner_revision_authorized}")
    print(f"events/day to exhaust in 180 days: {events_per_day:.2f}")
    print(f"mean interval to exhaust: {mean_hours_per_event:.2f} h")
    print(f"anchor children omitted by client delete: {sorted(remaining_after_delete_manifest)}")
    print(f"omitted active-store child count: {len(remaining_after_delete_manifest)}")
    print(f"illustrative unmetered attachment bytes: {unbounded_attachment_bytes}")
    print(f"illustrative certificates from one semantic permit: {one_revision_permit_transition_variants}")

    assert history_objects == MAX_HISTORY
    assert not next_owner_revision_authorized
    assert remaining_after_delete_manifest == {
        "transition-t1",
        "grant-envelope-g1",
        "attachment-a1",
    }


if __name__ == "__main__":
    main()

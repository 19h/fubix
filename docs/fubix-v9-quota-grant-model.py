#!/usr/bin/env python3
"""Executable arithmetic model for v9 delegated-resource and Grant-slot exhaustion."""
MAX_DROP_CHILD_OBJECTS = 4096
CONTROLLER_OBJECT_RESERVE = 64
MAX_GRANT_CHILD_OBJECTS = 4096
MAX_GRANTS = 256
ROOT_GRANT = 1


def main() -> None:
    delegated_limit = MAX_DROP_CHILD_OBJECTS - CONTROLLER_OBJECT_RESERVE
    one_delegate_capacity = min(delegated_limit, MAX_GRANT_CHILD_OBJECTS)
    print("non-controller Drop object budget:", delegated_limit)
    print("one Grant may consume:", one_delegate_capacity)
    print("other non-controller capacity afterward:", delegated_limit - one_delegate_capacity)
    print("controller emergency reserve:", CONTROLLER_OBJECT_RESERVE)

    non_root_slots = MAX_GRANTS - ROOT_GRANT
    active = non_root_slots
    revoked = active
    reclaimed_by_revocation = 0  # Grant records remain in canonical policy history/state.
    print("non-root Grant slots:", non_root_slots)
    print("slots after creating and revoking all Grants:", MAX_GRANTS - ROOT_GRANT - revoked + reclaimed_by_revocation)
    print("new Grant can be added after revocation churn:", False)

    # One expiry mutation consumes at least one immutable HeadAuthorization.
    toggles_to_block_delegates = delegated_limit
    days = 180
    print("expiry toggles sufficient to consume delegated object budget:", toggles_to_block_delegates)
    print("average toggles/day over 180 days:", round(toggles_to_block_delegates / days, 3))
    print("average interval hours:", round(days * 24 / toggles_to_block_delegates, 3))

if __name__ == "__main__":
    main()

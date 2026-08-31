#!/usr/bin/env python3
"""Executable abstraction of v9 catalog epoch placement and purge-history liveness."""

EPOCH_SECS = 7 * 24 * 3600
MAX_LIFETIME_SECS = 180 * 24 * 3600
CATALOG_EPOCHS = (MAX_LIFETIME_SECS + EPOCH_SECS - 1) // EPOCH_SECS
SLOT_LIFETIME = MAX_LIFETIME_SECS + EPOCH_SECS


def epoch(t: int) -> int:
    return t // EPOCH_SECS


def scanned(now: int, target_epoch: int) -> bool:
    newest = epoch(now)
    oldest = max(0, newest - CATALOG_EPOCHS)
    return oldest <= target_epoch <= newest


def catalog_clock_case() -> None:
    server_now = 1_800_000_000
    future_skew = 30 * EPOCH_SECS
    client_created_at = server_now + future_skew
    target_epoch = epoch(client_created_at)
    slot_expires = server_now + SLOT_LIFETIME
    first_scan_time = target_epoch * EPOCH_SECS

    print("catalog placement model")
    print("recovery epochs searched:", CATALOG_EPOCHS + 1)
    print("future-skewed slot visible in current scan:", scanned(server_now, target_epoch))
    print("slot expires before its epoch first enters the scan:", slot_expires <= first_scan_time)

    past_skew = 30 * EPOCH_SECS
    old_created_at = server_now - past_skew
    print("past-skewed slot visible in current scan:", scanned(server_now, epoch(old_created_at)))
    print("authenticated canonical creation source available:", "absolute_max_expiry - MAX_LIFETIME")


def purge_case() -> None:
    head_present = True
    required_history_present = True

    # v9 purge_history deletes all history locators but not the Head.
    required_history_present = False
    reopen_succeeds = head_present and required_history_present
    normal_remove_can_start = reopen_succeeds  # CLI remove invokes open_drop first.

    print("purge-history liveness model")
    print("Head remains after purge:", head_present)
    print("required history remains after purge:", required_history_present)
    print("clean client can reopen Drop:", reopen_succeeds)
    print("normal CLI remove path can subsequently start:", normal_remove_can_start)


if __name__ == "__main__":
    catalog_clock_case()
    purge_case()

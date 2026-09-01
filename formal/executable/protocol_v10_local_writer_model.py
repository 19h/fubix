#!/usr/bin/env python3
"""Model stale local Shelf overwrite and monotonic fencing."""

from dataclasses import dataclass


@dataclass
class Store:
    revision: int
    checkpoint: int


def vulnerable_save(store: Store, loaded_revision: int, new_checkpoint: int) -> None:
    del loaded_revision
    # Atomic replacement protects bytes, not a stale read-modify-write sequence.
    store.revision += 1
    store.checkpoint = new_checkpoint


def fenced_save(store: Store, loaded_revision: int, new_checkpoint: int) -> bool:
    if store.revision != loaded_revision:
        return False
    if new_checkpoint < store.checkpoint:
        return False
    store.revision += 1
    store.checkpoint = new_checkpoint
    return True


def main() -> None:
    vulnerable = Store(7, 100)
    writer_a_revision = vulnerable.revision
    writer_b_revision = vulnerable.revision
    vulnerable_save(vulnerable, writer_a_revision, 101)
    vulnerable_save(vulnerable, writer_b_revision, 100)
    print("vulnerable stale writer erased checkpoint 101:", vulnerable.checkpoint == 100)

    corrected = Store(7, 100)
    writer_a_revision = corrected.revision
    writer_b_revision = corrected.revision
    assert fenced_save(corrected, writer_a_revision, 101)
    stale_accepted = fenced_save(corrected, writer_b_revision, 100)
    print("fenced stale writer accepted:", stale_accepted)
    print("corrected checkpoint retained:", corrected.checkpoint)
    assert not stale_accepted and corrected.checkpoint == 101


if __name__ == "__main__":
    main()

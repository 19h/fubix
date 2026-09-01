#!/usr/bin/env python3
"""Executable abstract model of v9 checkpoint persistence and catalog recovery rollback."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Checkpoint:
    generation: int
    manifest: str
    policy: str

@dataclass
class Shelf:
    checkpoint: Checkpoint | None


def is_ancestor(anchor: Checkpoint, chain: list[Checkpoint]) -> bool:
    return any(x == anchor for x in chain)


def v9_open(served: Checkpoint, served_chain: list[Checkpoint], persisted: Shelf) -> bool:
    """Models open_checked: exact ancestry is enforced only for the persisted anchor."""
    anchor = persisted.checkpoint
    if anchor is None:
        return True
    return served.generation >= anchor.generation and is_ancestor(anchor, served_chain)


def main() -> None:
    chain = [Checkpoint(i, f"A{i}", "P0") for i in range(1, 12)]
    a10, a11 = chain[9], chain[10]

    # CLI open_drop persists A10 before the mutation. commit() reaches A11, but
    # edit/rotate/revoke/expiry do not persist the successor checkpoint.
    disk = Shelf(a10)
    server_current = a11
    print("post-mutation Head:", server_current.manifest)
    print("persisted Shelf checkpoint:", disk.checkpoint.manifest)

    replayed_chain = chain[:10]  # malicious service rolls the Head back to A10
    accepted = v9_open(a10, replayed_chain, disk)
    print("rollback to pre-mutation Head accepted:", accepted)
    print("successful mutation omitted from accepted ancestry:", a11 not in replayed_chain)

    # CLI `shelf recover` replaces the existing Shelf wholesale. An old but
    # authentic catalog descriptor can therefore lower A10 to A5.
    recovered_old = Shelf(chain[4])
    disk = recovered_old
    old_chain = chain[:5]
    print("checkpoint after replayed recovery:", disk.checkpoint.manifest)
    print("older Head accepted after recovery overwrite:", v9_open(chain[4], old_chain, disk))
    print("previously trusted A10 retained:", is_ancestor(a10, old_chain))

    # Corrected design: persist the exact successor before reporting success;
    # recovered catalog observations never replace local trust anchors until
    # exact ancestry has been verified against all retained anchors.
    corrected = Shelf(a11)
    print("corrected rollback accepted:", v9_open(a10, replayed_chain, corrected))
    recovered_candidate = chain[4]
    merge_allowed = recovered_candidate.generation >= corrected.checkpoint.generation and is_ancestor(
        corrected.checkpoint, old_chain
    )
    print("corrected recovery may replace A11 with A5:", merge_allowed)

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Impossibility witness for freshness from one mutable Byzantine catalog with no external anchor."""
from dataclasses import dataclass

@dataclass(frozen=True)
class State:
    generation: int
    manifest: str


def clean_recovery(catalog_checkpoint: State, served_head: State, served_chain: list[State]) -> bool:
    # The encrypted catalog is authentic but mutable. The recovered checkpoint
    # becomes the only anchor on a clean device.
    return catalog_checkpoint == served_head and catalog_checkpoint in served_chain


def main() -> None:
    history = [State(i, f"A{i}") for i in range(1, 11)]
    actual_latest = history[-1]
    replayed = history[4]
    accepted = clean_recovery(replayed, replayed, history[:5])
    print("actual latest state:", actual_latest.manifest)
    print("malicious service replays catalog and Head:", replayed.manifest)
    print("all returned ciphertext/signatures remain authentic:", True)
    print("clean-device recovery accepts replay:", accepted)
    print("omitted later states detectable without another anchor:", False)
    print("required external monotonic evidence:", "witness/latest-root, replica quorum, or offline checkpoint")

if __name__ == "__main__":
    main()

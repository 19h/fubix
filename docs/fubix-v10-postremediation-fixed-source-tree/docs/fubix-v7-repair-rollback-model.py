#!/usr/bin/env python3
"""Abstract model of signing a repair without checking local/witness monotonic state."""
from dataclasses import dataclass

@dataclass(frozen=True)
class State:
    generation:int
    manifest:str


def vulnerable_repair(controller_signs: bool, server_state: State, replacement: State) -> bool:
    return controller_signs and replacement.generation > server_state.generation


def corrected_repair(controller_signs: bool, server_state: State, replacement: State,
                     local_checkpoint: State|None, witnessed: State|None,
                     consistency_verified: bool) -> bool:
    floor=max([s.generation for s in (local_checkpoint,witnessed) if s is not None],default=-1)
    return all([
        controller_signs,
        consistency_verified,
        server_state.generation >= floor,
        replacement.generation > server_state.generation,
    ])

latest=State(102,"M102")
stale_served=State(99,"M99")
replacement=State(100,"repair-from-M99")

print("protocol-v7 unanchored repair rollback")
print("highest known generation:",latest.generation)
print("malicious server supplied generation:",stale_served.generation)
print("vulnerable controller repair accepted:",vulnerable_repair(True,stale_served,replacement))
print("corrected anchored repair accepted:",corrected_repair(True,stale_served,replacement,latest,latest,False))

assert vulnerable_repair(True,stale_served,replacement) is True
assert corrected_repair(True,stale_served,replacement,latest,latest,False) is False

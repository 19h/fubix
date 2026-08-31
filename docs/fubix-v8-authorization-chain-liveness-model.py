#!/usr/bin/env python3
"""Executable arithmetic model of Fubix v8 authorization-chain liveness.

Relevant implementation limits:
  * clean clients reject an authorization walk after MAX_TRAVERSAL=2048 proofs;
  * the store permits up to 4096 immutable children per Drop;
  * each Grant may persist up to 512 immutable children;
  * only Revision/Visibility children count against the 2048 history counter;
  * every Head transition persists one HeadAuthorization child;
  * each installed subordinate Grant consumes one GrantEnvelope and one
    HeadAuthorization child under the installing Grant.

The model constructs an honest-server-accepted sequence with a fully valid final
policy whose authorization chain has 2049 proofs, so every clean client rejects.
No malformed cryptographic object or malicious server is required.
"""
from dataclasses import dataclass

MAX_TRAVERSAL = 2048
MAX_DROP_CHILD_OBJECTS = 4096
MAX_GRANT_CHILD_OBJECTS = 512
MAX_GRANTS = 256

@dataclass
class GrantUsage:
    name: str
    live_objects: int = 0

    def consume(self, count: int = 1) -> None:
        assert self.live_objects + count <= MAX_GRANT_CHILD_OBJECTS
        self.live_objects += count

root = GrantUsage("root")
delegates = [GrantUsage(f"delegate-{i}") for i in range(1, 5)]

# Four valid direct subordinate grants. Each installation stores one immutable
# GrantEnvelope plus one immutable HeadAuthorization, both attributable to root.
authorization_chain = 0
drop_children = 0
for _ in delegates:
    root.consume(2)
    drop_children += 2
    authorization_chain += 1  # HeadDelegate authorization proof

# Alternate effective expiry between two legal future values. Every mutation
# persists one HeadAuthorization; it is not a Revision/Visibility history object.
target_expiry_mutations = MAX_TRAVERSAL + 1 - authorization_chain
actors = [root, *delegates]
for i in range(target_expiry_mutations):
    actor = actors[i % len(actors)]
    # Move to the next actor with quota when the round-robin choice is full.
    if actor.live_objects >= MAX_GRANT_CHILD_OBJECTS:
        actor = next(a for a in actors if a.live_objects < MAX_GRANT_CHILD_OBJECTS)
    actor.consume()
    drop_children += 1
    authorization_chain += 1

final_policy_grants = 1 + len(delegates)
history_objects = 0
clean_client_accepts = authorization_chain <= MAX_TRAVERSAL
store_accepts = (
    drop_children <= MAX_DROP_CHILD_OBJECTS
    and final_policy_grants <= MAX_GRANTS
    and all(a.live_objects <= MAX_GRANT_CHILD_OBJECTS for a in actors)
)

print("protocol-v8 authorization-chain liveness model")
print(f"final valid policy authorities: {final_policy_grants}")
print(f"immutable Drop children consumed: {drop_children}/{MAX_DROP_CHILD_OBJECTS}")
print(f"history objects consumed: {history_objects}/2048")
print(f"authorization proofs reachable from current Head: {authorization_chain}")
print("per-Grant immutable-object use:", {a.name: a.live_objects for a in actors})
print(f"honest store remains within every modeled quota: {store_accepts}")
print(f"clean client accepts complete authorization chain: {clean_client_accepts}")

assert authorization_chain == MAX_TRAVERSAL + 1
assert store_accepts
assert not clean_client_accepts

# A single root Grant hits its own immutable-child cap after four Grant installs
# and 504 further non-semantic Head mutations. For a semantic edit, three child
# objects are normally required: Revision, HeadTransition, HeadAuthorization.
root_semantic_edits_without_delegation = MAX_GRANT_CHILD_OBJECTS // 3
print(f"single-Grant upper bound for three-child semantic edits: {root_semantic_edits_without_delegation}")
print(f"average over 180 days: {root_semantic_edits_without_delegation / 180:.3f} edits/day")

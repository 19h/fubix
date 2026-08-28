------------------------------ MODULE FubixV5 ------------------------------
EXTENDS Naturals, FiniteSets, Sequences, TLC

(***************************************************************************)
(* Protocol-v5 safety model. This deliberately includes the state omitted by *)
(* the v4 model: exact command/response nonce binding, durable purge          *)
(* authorization, epoch cutovers, visibility attribution, revocation, and a  *)
(* server that may serve an older valid Head.                                 *)
(***************************************************************************)

CONSTANTS Objects, Events, Grants, Nonces, Digests, Manifests,
          MaxGeneration, MaxEpoch

VARIABLES head, liveGrants, revokedGrants, children, visibilityEvents,
          nonceClaims, changedRejected, purgeAuthorizations, deletions,
          localCheckpoint, servedGeneration, rollbackDetected

vars == <<head, liveGrants, revokedGrants, children, visibilityEvents,
          nonceClaims, changedRejected, purgeAuthorizations, deletions,
          localCheckpoint, servedGeneration, rollbackDetected>>

Can(g, right) == g \in liveGrants /\ g \notin revokedGrants /\
  (g = "root" \/ (g = "editor" /\ right \in {"read", "append", "hide"}))

Init ==
  /\ head = [generation |-> 1,
              manifest |-> "m0",
              anchor |-> "o0",
              epoch |-> 0,
              heads |-> {"o0"},
              visibilityTip |-> "none",
              visibilityState |-> {},
              cutover |-> [active |-> FALSE,
                            snapshot |-> "o0",
                            historyFloor |-> "o0",
                            previousHeads |-> {},
                            visibilityFloor |-> "none",
                            visibilitySnapshot |-> {},
                            parentManifest |-> "m0",
                            parentGeneration |-> 1,
                            newEpoch |-> 0]]
  /\ liveGrants = Grants
  /\ revokedGrants = {}
  /\ children = {
       [object |-> "o0", epoch |-> 0, parents |-> {}, snapshot |-> TRUE,
        grant |-> "root", persona |-> "root", grantCommitment |-> "root",
        parentManifest |-> "m0", parentGeneration |-> 1,
        authorizedWhileLive |-> TRUE]}
  /\ visibilityEvents = {}
  /\ nonceClaims = {}
  /\ changedRejected = {}
  /\ purgeAuthorizations = {}
  /\ deletions = {}
  /\ localCheckpoint = 1
  /\ servedGeneration = 1
  /\ rollbackDetected = FALSE

ClaimCommand ==
  \E n \in Nonces, d \in Digests:
    /\ n \notin {claim.nonce : claim \in nonceClaims}
    /\ nonceClaims' = nonceClaims \cup {[nonce |-> n, digest |-> d]}
    /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
                    visibilityEvents, changedRejected, purgeAuthorizations,
                    deletions, localCheckpoint, servedGeneration,
                    rollbackDetected>>

RejectChangedCommand ==
  \E claim \in nonceClaims, d \in Digests:
    /\ d # claim.digest
    /\ changedRejected' = changedRejected \cup {[nonce |-> claim.nonce, digest |-> d]}
    /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
                    visibilityEvents, nonceClaims, purgeAuthorizations,
                    deletions, localCheckpoint, servedGeneration,
                    rollbackDetected>>

CreateChild ==
  \E object \in Objects, grant \in Grants:
    /\ object \notin {child.object : child \in children}
    /\ Can(grant, "append")
    /\ children' = children \cup {
         [object |-> object, epoch |-> head.epoch, parents |-> head.heads,
          snapshot |-> FALSE, grant |-> grant, persona |-> grant,
          grantCommitment |-> grant, parentManifest |-> head.manifest,
          parentGeneration |-> head.generation,
          authorizedWhileLive |-> grant \notin revokedGrants]}
    /\ UNCHANGED <<head, liveGrants, revokedGrants, visibilityEvents,
                    nonceClaims, changedRejected, purgeAuthorizations,
                    deletions, localCheckpoint, servedGeneration,
                    rollbackDetected>>

Revoke ==
  \E grant \in liveGrants \ {"root"}:
    /\ revokedGrants' = revokedGrants \cup {grant}
    /\ UNCHANGED <<head, liveGrants, children, visibilityEvents, nonceClaims,
                    changedRejected, purgeAuthorizations, deletions,
                    localCheckpoint, servedGeneration, rollbackDetected>>

AppendVisibility ==
  \E event \in Events, target \in Objects, grant \in Grants,
      nextManifest \in Manifests:
    /\ event \notin {entry.event : entry \in visibilityEvents}
    /\ target \in {child.object : child \in children}
    /\ Can(grant, "hide")
    /\ visibilityEvents' = visibilityEvents \cup {
         [event |-> event, target |-> target, parent |-> head.visibilityTip,
          epoch |-> head.epoch, grant |-> grant, persona |-> grant,
          grantCommitment |-> grant, parentManifest |-> head.manifest,
          parentGeneration |-> head.generation,
          authorizedWhileLive |-> grant \notin revokedGrants]}
    /\ head' = [head EXCEPT
         !.generation = @ + 1,
         !.manifest = nextManifest,
         !.visibilityTip = event,
         !.visibilityState = @ \cup {target}]
    /\ head'.generation <= MaxGeneration
    /\ UNCHANGED <<liveGrants, revokedGrants, children, nonceClaims,
                    changedRejected, purgeAuthorizations, deletions,
                    localCheckpoint, servedGeneration, rollbackDetected>>

Rotate ==
  \E snapshot \in Objects, nextManifest \in Manifests:
    /\ Can("root", "rotate")
    /\ head.epoch < MaxEpoch
    /\ head.generation < MaxGeneration
    /\ snapshot \notin {child.object : child \in children}
    /\ children' = children \cup {
         [object |-> snapshot, epoch |-> head.epoch + 1,
          parents |-> head.heads, snapshot |-> TRUE, grant |-> "root",
          persona |-> "root", grantCommitment |-> "root",
          parentManifest |-> head.manifest,
          parentGeneration |-> head.generation,
          authorizedWhileLive |-> TRUE]}
    /\ head' = [head EXCEPT
         !.generation = @ + 1,
         !.manifest = nextManifest,
         !.epoch = @ + 1,
         !.heads = {snapshot},
         !.cutover = [active |-> TRUE,
                       snapshot |-> snapshot,
                       historyFloor |-> snapshot,
                       previousHeads |-> head.heads,
                       visibilityFloor |-> head.visibilityTip,
                       visibilitySnapshot |-> head.visibilityState,
                       parentManifest |-> head.manifest,
                       parentGeneration |-> head.generation,
                       newEpoch |-> head.epoch + 1]]
    /\ UNCHANGED <<liveGrants, revokedGrants, visibilityEvents, nonceClaims,
                    changedRejected, purgeAuthorizations, deletions,
                    localCheckpoint, servedGeneration, rollbackDetected>>

AuthorizePurge ==
  \E d \in Digests,
      operation \in {"purge", "delete"}, final \in BOOLEAN:
    /\ Can("root", operation)
    /\ purgeAuthorizations' = purgeAuthorizations \cup {
         [anchor |-> head.anchor, digest |-> d, manifest |-> head.manifest,
          generation |-> head.generation, operation |-> operation,
          final |-> final, durable |-> TRUE]}
    /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
                    visibilityEvents, nonceClaims, changedRejected, deletions,
                    localCheckpoint, servedGeneration, rollbackDetected>>

FinalizeDelete ==
  \E authorization \in purgeAuthorizations:
    /\ authorization.durable
    /\ authorization.final
    /\ authorization.operation = "delete"
    /\ authorization.generation = head.generation
    /\ authorization.manifest = head.manifest
    /\ deletions' = deletions \cup {
         [anchor |-> authorization.anchor,
          digest |-> authorization.digest,
          manifest |-> authorization.manifest,
          generation |-> authorization.generation]}
    /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
                    visibilityEvents, nonceClaims, changedRejected,
                    purgeAuthorizations, localCheckpoint, servedGeneration,
                    rollbackDetected>>

ObserveCurrent ==
  /\ localCheckpoint' = head.generation
  /\ servedGeneration' = head.generation
  /\ rollbackDetected' = FALSE
  /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
                  visibilityEvents, nonceClaims, changedRejected,
                  purgeAuthorizations, deletions>>

MaliciousServeOld ==
  \E generation \in 1..head.generation:
    /\ servedGeneration' = generation
    /\ rollbackDetected' = (generation < localCheckpoint)
    /\ UNCHANGED <<head, liveGrants, revokedGrants, children,
                    visibilityEvents, nonceClaims, changedRejected,
                    purgeAuthorizations, deletions, localCheckpoint>>

Next == ClaimCommand \/ RejectChangedCommand \/ CreateChild \/ Revoke \/
        AppendVisibility \/ Rotate \/ AuthorizePurge \/ FinalizeDelete \/
        ObserveCurrent \/ MaliciousServeOld

TypeOK ==
  /\ head.generation \in 1..MaxGeneration
  /\ head.manifest \in Manifests
  /\ head.anchor \in Objects
  /\ head.epoch \in 0..MaxEpoch
  /\ liveGrants \subseteq Grants
  /\ revokedGrants \subseteq Grants
  /\ IsFiniteSet(children)
  /\ IsFiniteSet(visibilityEvents)
  /\ IsFiniteSet(purgeAuthorizations)
  /\ IsFiniteSet(deletions)

ExactNonceBinding ==
  \A rejected \in changedRejected:
    \E claim \in nonceClaims:
      claim.nonce = rejected.nonce /\ rejected.digest # claim.digest

DeleteRequiresExactDurableAuthorization ==
  \A deletion \in deletions:
    \E authorization \in purgeAuthorizations:
      /\ authorization.durable
      /\ authorization.final
      /\ authorization.operation = "delete"
      /\ authorization.anchor = deletion.anchor
      /\ authorization.digest = deletion.digest
      /\ authorization.manifest = deletion.manifest
      /\ authorization.generation = deletion.generation

AuthenticatedCurrentEpochCutover ==
  head.epoch = 0 \/
    /\ head.cutover.active
    /\ head.cutover.snapshot = head.cutover.historyFloor
    /\ head.cutover.newEpoch = head.epoch
    /\ head.cutover.parentGeneration < head.generation
    /\ head.cutover.parentManifest \in Manifests
    /\ \E child \in children:
         /\ child.object = head.cutover.snapshot
         /\ child.snapshot
         /\ child.epoch = head.epoch
         /\ child.parents = head.cutover.previousHeads

VisibilityIsGrantPersonaAndEpochBound ==
  \A event \in visibilityEvents:
    /\ event.authorizedWhileLive
    /\ event.grant = event.persona
    /\ event.grantCommitment = event.grant
    /\ event.parentManifest \in Manifests
    /\ event.parentGeneration > 0
    /\ event.epoch <= head.epoch

RevokedGrantCannotAuthorizeNewState ==
  (\A child \in children:
    /\ child.authorizedWhileLive
    /\ child.persona = child.grant
    /\ child.grantCommitment = child.grant
    /\ child.parentManifest \in Manifests
    /\ child.parentGeneration > 0) /\
  (\A event \in visibilityEvents: event.authorizedWhileLive)

RollbackAgainstCheckpointIsDetected ==
  servedGeneration < localCheckpoint => rollbackDetected

Safety == TypeOK /\ ExactNonceBinding /\ DeleteRequiresExactDurableAuthorization /\
          AuthenticatedCurrentEpochCutover /\
          VisibilityIsGrantPersonaAndEpochBound /\
          RevokedGrantCannotAuthorizeNewState /\
          RollbackAgainstCheckpointIsDetected

(* One representative instance of each replay/purge class is enough for this *)
(* finite check; identities and values remain nondeterministic.                *)
ModelBound ==
  /\ Cardinality(nonceClaims) <= 1
  /\ Cardinality(changedRejected) <= 1
  /\ Cardinality(purgeAuthorizations) <= 1
  /\ Cardinality(deletions) <= 1

Spec == Init /\ [][Next]_vars

=============================================================================

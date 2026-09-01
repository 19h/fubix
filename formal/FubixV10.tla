----------------------------- MODULE FubixV10 -----------------------------
EXTENDS Naturals, FiniteSets, TLC

(***************************************************************************)
(* Protocol-v10 review model: an exact signed request and successor are     *)
(* journaled before CAS; remote linearization and local anchoring are       *)
(* distinct crash cuts; recovery replays only at the exact predecessor and *)
(* promotes only the exact successor or one of its descendants.            *)
(***************************************************************************)

CONSTANTS Nodes, Genesis, Null

VARIABLES live, parent, generation, tip, checkpoint,
          pending, preparedParent, preparedRequest, phase,
          reply,
          anchored, published, reported,
          recoveryCandidate, accepted

vars == <<live, parent, generation, tip, checkpoint,
          pending, preparedParent, preparedRequest, phase,
          reply,
          anchored, published, reported,
          recoveryCandidate, accepted>>

RECURSIVE Ancestors(_)
Ancestors(node) ==
  IF node = Genesis THEN {Genesis}
  ELSE IF parent[node] = Null THEN {node}
  ELSE {node} \cup Ancestors(parent[node])

CheckpointMatches(node) ==
  checkpoint = Null \/ checkpoint \in Ancestors(node)

Init ==
  /\ live = {Genesis}
  /\ parent = [node \in Nodes |-> Null]
  /\ generation = [node \in Nodes |-> IF node = Genesis THEN 1 ELSE 0]
  /\ tip = Genesis
  /\ checkpoint = Genesis
  /\ pending = Null
  /\ preparedParent = Null
  /\ preparedRequest = Null
  /\ phase = "none"
  /\ reply = "none"
  /\ anchored = {Genesis}
  /\ published = {Genesis}
  /\ reported = {}
  /\ recoveryCandidate = Null
  /\ accepted = <<Genesis, Genesis, TRUE>>

PrepareMutation ==
  \E node \in Nodes \ live:
    /\ pending = Null
    /\ pending' = node
    /\ preparedParent' = tip
    /\ preparedRequest' = node
    /\ phase' = "prepared"
    /\ reply' = "none"
    /\ UNCHANGED <<live, parent, generation, tip, checkpoint,
                    anchored, published, reported, recoveryCandidate, accepted>>

(* The request may reach the service and commit before any local anchor. *)
LinearizeExactCAS ==
  /\ pending # Null
  /\ phase = "prepared"
  /\ preparedRequest = pending
  /\ preparedParent = tip
  /\ pending \notin live
  /\ live' = live \cup {pending}
  /\ parent' = [parent EXCEPT ![pending] = preparedParent]
  /\ generation' = [generation EXCEPT
                      ![pending] = generation[preparedParent] + 1]
  /\ tip' = pending
  /\ UNCHANGED <<checkpoint, pending, preparedParent, preparedRequest, phase,
                  reply, anchored, published, reported,
                  recoveryCandidate, accepted>>

(* The service owns its reply and may emit any result before or after an      *)
(* actual commit. No reply transition changes or clears prepared evidence.   *)
ReceiveAdversarialReply ==
  /\ pending # Null
  /\ reply' \in {"accepted", "rejected", "lost", "malformed"}
  /\ UNCHANGED <<live, parent, generation, tip, checkpoint, pending,
                  preparedParent, preparedRequest, phase, anchored, published,
                  reported, recoveryCandidate, accepted>>

(* Normal acknowledgement and crash recovery share the same exact-ancestry *)
(* promotion boundary. A fork or served predecessor cannot satisfy it.      *)
AnchorAuthenticatedSuccessor ==
  /\ pending # Null
  /\ phase = "prepared"
  /\ pending \in Ancestors(tip)
  /\ anchored' = anchored \cup {pending}
  /\ checkpoint' = pending
  /\ phase' = "anchored"
  /\ UNCHANGED <<live, parent, generation, tip, pending, preparedParent,
                  preparedRequest, published, reported, recoveryCandidate,
                  accepted, reply>>

PublishCatalog ==
  /\ pending # Null
  /\ phase = "anchored"
  /\ pending \in anchored
  /\ published' = published \cup {pending}
  /\ UNCHANGED <<live, parent, generation, tip, checkpoint, pending,
                  preparedParent, preparedRequest, phase, anchored, reported, recoveryCandidate,
                  accepted, reply>>

ReportSuccess ==
  /\ pending # Null
  /\ phase = "anchored"
  /\ pending \in published
  /\ reported' = reported \cup {pending}
  /\ pending' = Null
  /\ preparedParent' = Null
  /\ preparedRequest' = Null
  /\ phase' = "none"
  /\ reply' = "none"
  /\ checkpoint' = tip
  /\ UNCHANGED <<live, parent, generation, tip, anchored, published,
                  recoveryCandidate, accepted>>

(* Another writer may extend the current branch or create an alternate one *)
(* while this client's response or local anchoring is interrupted.          *)
ExternalAdvance ==
  \E node \in Nodes \ (live \cup {pending}), base \in live:
    /\ live' = live \cup {node}
    /\ parent' = [parent EXCEPT ![node] = base]
    /\ generation' = [generation EXCEPT ![node] = generation[base] + 1]
    /\ tip' = node
    /\ UNCHANGED <<checkpoint, pending, preparedParent, preparedRequest, phase,
                    anchored, published, reported, recoveryCandidate, accepted, reply>>

ServeAnyBranch ==
  \E node \in live:
    /\ tip' = node
    /\ UNCHANGED <<live, parent, generation, checkpoint, pending,
                    preparedParent, preparedRequest, phase, anchored, published, reported,
                    recoveryCandidate, accepted, reply>>

SelectRecoveryCandidate ==
  \E node \in live:
    /\ recoveryCandidate' = node
    /\ UNCHANGED <<live, parent, generation, tip, checkpoint, pending,
                    preparedParent, preparedRequest, phase, anchored, published, reported, accepted,
                    reply>>

MergeProvedRecovery ==
  /\ recoveryCandidate # Null
  /\ CheckpointMatches(recoveryCandidate)
  /\ tip' = recoveryCandidate
  /\ recoveryCandidate' = Null
  /\ UNCHANGED <<live, parent, generation, checkpoint, pending,
                  preparedParent, preparedRequest, phase, anchored, published, reported, accepted,
                  reply>>

RejectUnprovedRecovery ==
  /\ recoveryCandidate # Null
  /\ ~CheckpointMatches(recoveryCandidate)
  /\ recoveryCandidate' = Null
  /\ UNCHANGED <<live, parent, generation, tip, checkpoint, pending,
                  preparedParent, preparedRequest, phase, anchored, published, reported, accepted,
                  reply>>

ClientEvaluate ==
  /\ accepted' = <<tip, checkpoint, CheckpointMatches(tip)>>
  /\ UNCHANGED <<live, parent, generation, tip, checkpoint, pending,
                  preparedParent, preparedRequest, phase, anchored, published, reported,
                  recoveryCandidate, reply>>

Next ==
  PrepareMutation \/ LinearizeExactCAS \/ ReceiveAdversarialReply \/
  AnchorAuthenticatedSuccessor \/ PublishCatalog \/ ReportSuccess \/
  ExternalAdvance \/ ServeAnyBranch \/ SelectRecoveryCandidate \/
  MergeProvedRecovery \/ RejectUnprovedRecovery \/ ClientEvaluate

TypeOK ==
  /\ live \subseteq Nodes
  /\ Genesis \in live
  /\ tip \in live
  /\ checkpoint \in live \cup {Null}
  /\ pending \in Nodes \cup {Null}
  /\ preparedParent \in live \cup {Null}
  /\ preparedRequest \in Nodes \cup {Null}
  /\ phase \in {"none", "prepared", "anchored"}
  /\ reply \in {"none", "accepted", "rejected", "lost", "malformed"}
  /\ anchored \subseteq live
  /\ published \subseteq live
  /\ reported \subseteq live
  /\ recoveryCandidate \in live \cup {Null}
  /\ accepted[1] \in live
  /\ accepted[2] \in live \cup {Null}
  /\ accepted[3] \in BOOLEAN

ReportedSuccessIsDurable ==
  reported \subseteq published /\ published \subseteq anchored

AcceptedCheckpointIsExactAncestor ==
  accepted[3] => accepted[2] = Null \/ accepted[2] \in Ancestors(accepted[1])

PendingBindsExactRequest ==
  pending # Null => /\ preparedParent # Null
                     /\ preparedRequest = pending
                     /\ phase # "none"

AnchoredPendingIsDurable ==
  phase = "anchored" => /\ pending \in anchored
                         /\ checkpoint = pending

ReplyCannotErasePrepared ==
  phase = "prepared" /\ reply # "none" =>
    /\ pending # Null
    /\ preparedRequest = pending

Safety == TypeOK /\ ReportedSuccessIsDurable /\
          AcceptedCheckpointIsExactAncestor /\ PendingBindsExactRequest /\
          AnchoredPendingIsDurable /\ ReplyCannotErasePrepared

Spec == Init /\ [][Next]_vars

=============================================================================

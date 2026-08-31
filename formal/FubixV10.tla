----------------------------- MODULE FubixV10 -----------------------------
EXTENDS Naturals, FiniteSets, TLC

(***************************************************************************)
(* Protocol-v10 review model: an exact successor is journaled before CAS,  *)
(* anchored and published before success, and recovery never replaces a    *)
(* retained exact checkpoint with a branch whose ancestry was not proved.  *)
(***************************************************************************)

CONSTANTS Nodes, Genesis, Null

VARIABLES live, parent, generation, tip, checkpoint,
          pending, preparedParent, anchored, published, reported,
          recoveryCandidate, accepted

vars == <<live, parent, generation, tip, checkpoint,
          pending, preparedParent, anchored, published, reported,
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
    /\ UNCHANGED <<live, parent, generation, tip, checkpoint,
                    anchored, published, reported, recoveryCandidate, accepted>>

AcceptCASAndAnchor ==
  /\ pending # Null
  /\ preparedParent = tip
  /\ live' = live \cup {pending}
  /\ parent' = [parent EXCEPT ![pending] = preparedParent]
  /\ generation' = [generation EXCEPT
                      ![pending] = generation[preparedParent] + 1]
  /\ tip' = pending
  /\ anchored' = anchored \cup {pending}
  /\ UNCHANGED <<checkpoint, pending, preparedParent, published, reported,
                  recoveryCandidate, accepted>>

PublishCatalog ==
  /\ pending # Null
  /\ pending \in anchored
  /\ published' = published \cup {pending}
  /\ UNCHANGED <<live, parent, generation, tip, checkpoint, pending,
                  preparedParent, anchored, reported, recoveryCandidate,
                  accepted>>

ReportSuccess ==
  /\ pending # Null
  /\ pending \in published
  /\ reported' = reported \cup {pending}
  /\ pending' = Null
  /\ preparedParent' = Null
  /\ checkpoint' = tip
  /\ UNCHANGED <<live, parent, generation, tip, anchored, published,
                  recoveryCandidate, accepted>>

RejectPreparedMutation ==
  /\ pending # Null
  /\ pending \notin live
  /\ pending' = Null
  /\ preparedParent' = Null
  /\ UNCHANGED <<live, parent, generation, tip, checkpoint, anchored,
                  published, reported, recoveryCandidate, accepted>>

ServeAnyBranch ==
  \E node \in live:
    /\ pending = Null
    /\ tip' = node
    /\ UNCHANGED <<live, parent, generation, checkpoint, pending,
                    preparedParent, anchored, published, reported,
                    recoveryCandidate, accepted>>

SelectRecoveryCandidate ==
  \E node \in live:
    /\ recoveryCandidate' = node
    /\ UNCHANGED <<live, parent, generation, tip, checkpoint, pending,
                    preparedParent, anchored, published, reported, accepted>>

MergeProvedRecovery ==
  /\ recoveryCandidate # Null
  /\ CheckpointMatches(recoveryCandidate)
  /\ tip' = recoveryCandidate
  /\ recoveryCandidate' = Null
  /\ UNCHANGED <<live, parent, generation, checkpoint, pending,
                  preparedParent, anchored, published, reported, accepted>>

RejectUnprovedRecovery ==
  /\ recoveryCandidate # Null
  /\ ~CheckpointMatches(recoveryCandidate)
  /\ recoveryCandidate' = Null
  /\ UNCHANGED <<live, parent, generation, tip, checkpoint, pending,
                  preparedParent, anchored, published, reported, accepted>>

ClientEvaluate ==
  /\ accepted' = <<tip, checkpoint, CheckpointMatches(tip)>>
  /\ UNCHANGED <<live, parent, generation, tip, checkpoint, pending,
                  preparedParent, anchored, published, reported,
                  recoveryCandidate>>

Next ==
  PrepareMutation \/ AcceptCASAndAnchor \/ PublishCatalog \/ ReportSuccess \/
  RejectPreparedMutation \/ ServeAnyBranch \/ SelectRecoveryCandidate \/
  MergeProvedRecovery \/ RejectUnprovedRecovery \/ ClientEvaluate

TypeOK ==
  /\ live \subseteq Nodes
  /\ Genesis \in live
  /\ tip \in live
  /\ checkpoint \in live \cup {Null}
  /\ pending \in Nodes \cup {Null}
  /\ preparedParent \in live \cup {Null}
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

PendingAcceptedCASIsAnchored ==
  pending \in live => pending \in anchored

Safety == TypeOK /\ ReportedSuccessIsDurable /\
          AcceptedCheckpointIsExactAncestor /\ PendingAcceptedCASIsAnchored

Spec == Init /\ [][Next]_vars

=============================================================================

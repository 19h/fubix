------------------------------ MODULE FubixV9 ------------------------------
EXTENDS Naturals, FiniteSets, TLC

(***************************************************************************)
(* Protocol-v9 review model: exact mutable policies, manifest ancestry,     *)
(* supplemental witnesses, and a shared store/client authorization bound.  *)
(***************************************************************************)

CONSTANTS Nodes, Genesis, Null, ValidPolicy, DelegatedPolicy, MalformedPolicy,
          RootReplacedPolicy, MaxProofs

VARIABLES live, parent, generation, policyAt, tip, checkpoint,
          checkpointPolicy,
          witnesses, proofCount, accepted, rejectedPolicySteps

vars == <<live, parent, generation, policyAt, tip, checkpoint,
          checkpointPolicy,
          witnesses, proofCount, accepted, rejectedPolicySteps>>

WellFormedPolicy(policy) ==
  policy \in {ValidPolicy, DelegatedPolicy}

LegalPolicyStep(before, after, operation, evidenceValid) ==
  /\ WellFormedPolicy(before)
  /\ WellFormedPolicy(after)
  /\ CASE operation = "delegate" ->
            /\ before = ValidPolicy
            /\ after = DelegatedPolicy
            /\ evidenceValid
       [] operation = "revoke" ->
            /\ before = DelegatedPolicy
            /\ after = ValidPolicy
            /\ evidenceValid
       [] OTHER -> before = after

RECURSIVE Ancestors(_)
Ancestors(node) ==
  IF node = Genesis THEN {Genesis}
  ELSE {node} \cup Ancestors(parent[node])

CheckpointMatches(node) ==
  checkpoint = Null \/
    /\ checkpoint \in Ancestors(node)
    /\ policyAt[checkpoint] = checkpointPolicy

Init ==
  /\ live = {Genesis}
  /\ parent = [node \in Nodes |-> Null]
  /\ generation = [node \in Nodes |-> IF node = Genesis THEN 1 ELSE 0]
  /\ policyAt = [node \in Nodes |-> ValidPolicy]
  /\ tip = Genesis
  /\ checkpoint = Null
  /\ checkpointPolicy = ValidPolicy
  /\ witnesses = {}
  /\ proofCount = 0
  /\ accepted = <<Null, Null, ValidPolicy, FALSE>>
  /\ rejectedPolicySteps = FALSE

Append(operation, nextPolicy, evidenceValid) ==
  \E node \in Nodes \ live:
    /\ proofCount < MaxProofs
    /\ LegalPolicyStep(policyAt[tip], nextPolicy, operation, evidenceValid)
    /\ live' = live \cup {node}
    /\ parent' = [parent EXCEPT ![node] = tip]
    /\ generation' = [generation EXCEPT ![node] = generation[tip] + 1]
    /\ policyAt' = [policyAt EXCEPT ![node] = nextPolicy]
    /\ tip' = node
    /\ proofCount' = proofCount + 1
    /\ UNCHANGED <<checkpoint, checkpointPolicy, witnesses, accepted,
                    rejectedPolicySteps>>

RejectIllegalPolicyStep ==
  \E operation \in {"delegate", "revoke", "edit"},
     bad \in {MalformedPolicy, RootReplacedPolicy}:
    /\ ~LegalPolicyStep(policyAt[tip], bad, operation, FALSE)
    /\ rejectedPolicySteps' = TRUE
    /\ UNCHANGED <<live, parent, generation, policyAt, tip, checkpoint,
                    checkpointPolicy, witnesses, proofCount, accepted>>

RetainCheckpoint ==
  /\ checkpoint' = tip
  /\ checkpointPolicy' = policyAt[tip]
  /\ UNCHANGED <<live, parent, generation, policyAt, tip, witnesses,
                  proofCount, accepted, rejectedPolicySteps>>

ServeAnyBranch ==
  \E node \in live:
    /\ tip' = node
    /\ UNCHANGED <<live, parent, generation, policyAt, checkpoint,
                    checkpointPolicy, witnesses, proofCount, accepted,
                    rejectedPolicySteps>>

WitnessAnyBranch ==
  \E node \in live:
    /\ witnesses' = witnesses \cup {node}
    /\ UNCHANGED <<live, parent, generation, policyAt, tip, checkpoint,
                    checkpointPolicy, proofCount, accepted,
                    rejectedPolicySteps>>

ClientEvaluate ==
  LET ok == CheckpointMatches(tip) /\ proofCount <= MaxProofs
  IN /\ accepted' = <<tip, checkpoint, checkpointPolicy, ok>>
     /\ UNCHANGED <<live, parent, generation, policyAt, tip, checkpoint,
                     checkpointPolicy, witnesses, proofCount,
                     rejectedPolicySteps>>

Next ==
  Append("edit", policyAt[tip], TRUE) \/
  Append("delegate", DelegatedPolicy, TRUE) \/
  Append("revoke", ValidPolicy, TRUE) \/
  RejectIllegalPolicyStep \/ RetainCheckpoint \/ ServeAnyBranch \/
  WitnessAnyBranch \/ ClientEvaluate

TypeOK ==
  /\ live \subseteq Nodes
  /\ Genesis \in live
  /\ tip \in live
  /\ checkpoint \in live \cup {Null}
  /\ WellFormedPolicy(checkpointPolicy)
  /\ witnesses \subseteq live
  /\ proofCount \in 0..MaxProofs

AcceptedCheckpointIsExactAncestor ==
  accepted[4] => accepted[2] = Null \/
    /\ accepted[2] \in Ancestors(accepted[1])
    /\ policyAt[accepted[2]] = accepted[3]

WitnessCannotAuthorizeFork ==
  accepted[4] => accepted[2] = Null \/
    /\ accepted[2] \in Ancestors(accepted[1])
    /\ policyAt[accepted[2]] = accepted[3]

NoMalformedPolicyBecomesLive ==
  \A node \in live: WellFormedPolicy(policyAt[node])

SharedProofBound == proofCount <= MaxProofs

Safety == TypeOK /\ AcceptedCheckpointIsExactAncestor /\
          WitnessCannotAuthorizeFork /\ NoMalformedPolicyBecomesLive /\
          SharedProofBound

Spec == Init /\ [][Next]_vars

=============================================================================

------------------------------ MODULE FubixV8 ------------------------------
EXTENDS Naturals, FiniteSets, TLC

(***************************************************************************)
(* Protocol-v8 transition boundary. Candidate child/transition epochs,      *)
(* permit/current lineages, signers, historical/current policies, served    *)
(* predecessors, and witness views are independently adversarial.           *)
(***************************************************************************)

CONSTANTS Objects, Signers, Operations, Epochs, Lineages, Policies,
          MaxGeneration

VARIABLES head, permits, evaluations, repairs, highestCheckpoint

vars == <<head, permits, evaluations, repairs, highestCheckpoint>>

RequiredRight(op) ==
  CASE op = "edit" -> "edit"
    [] op = "repair" -> "controller"
    [] op = "rotate" -> "rotate"
    [] OTHER -> "none"

SignerRight(signer) ==
  CASE signer = "controller" -> {"edit", "controller", "rotate"}
    [] signer = "editor" -> {"edit"}
    [] OTHER -> {}

SignerLive(signer) == signer # "revoked"

ServerPredicate(candidate) ==
  /\ candidate.persisted
  /\ ~candidate.consumed
  /\ candidate.childEpoch = head.epoch
  /\ candidate.transitionEpoch = candidate.childEpoch
  /\ candidate.permitLineage = head.lineage
  /\ candidate.transitionLineage = head.lineage
  /\ candidate.predecessorExact
  /\ candidate.predecessorExists
  /\ candidate.historicalPolicy = head.policy
  /\ candidate.currentPolicy = head.policy
  /\ candidate.policyEpochExact
  /\ candidate.revocationEpochExact
  /\ RequiredRight(candidate.operation) \in SignerRight(candidate.signer)
  /\ SignerLive(candidate.signer)
  /\ candidate.witnessCurrent

CleanClientPredicate(candidate) ==
  /\ candidate.genesisPinned
  /\ candidate.predecessorExists
  /\ candidate.predecessorExact
  /\ candidate.historicalPolicy = candidate.currentPolicy
  /\ candidate.currentPolicy = head.policy
  /\ candidate.policyEpochExact
  /\ candidate.revocationEpochExact
  /\ candidate.childEpoch = candidate.transitionEpoch
  /\ candidate.transitionEpoch = head.epoch
  /\ candidate.permitLineage = candidate.transitionLineage
  /\ candidate.transitionLineage = head.lineage
  /\ RequiredRight(candidate.operation) \in SignerRight(candidate.signer)
  /\ SignerLive(candidate.signer)
  /\ candidate.witnessCurrent

Init ==
  /\ head = [generation |-> 1, epoch |-> 0, lineage |-> 0,
             policy |-> 0, policyEpoch |-> 0, revocationEpoch |-> 0]
  /\ permits = {}
  /\ evaluations = {}
  /\ repairs = {}
  /\ highestCheckpoint = 1

IssuePermit ==
  \E object \in Objects,
     childEpoch \in Epochs,
     permitLineage \in Lineages:
    LET permit == [object |-> object,
                   childEpoch |-> childEpoch,
                   permitLineage |-> permitLineage,
                   generation |-> head.generation,
                   persisted |-> FALSE,
                   consumed |-> FALSE]
    IN /\ object \notin {p.object : p \in permits}
       /\ childEpoch = head.epoch
       /\ permitLineage = head.lineage
       /\ permits' = permits \cup {permit}
       /\ UNCHANGED <<head, evaluations, repairs, highestCheckpoint>>

PersistPermit ==
  \E old \in permits:
    LET fresh == [old EXCEPT !.persisted = TRUE]
    IN /\ ~old.persisted /\ ~old.consumed
       /\ permits' = (permits \ {old}) \cup {fresh}
       /\ UNCHANGED <<head, evaluations, repairs, highestCheckpoint>>

InvalidatePriorLineages(newLineage) ==
  {IF p.permitLineage < newLineage THEN [p EXCEPT !.consumed = TRUE] ELSE p
     : p \in permits}

Rotate ==
  /\ head.generation < MaxGeneration
  /\ head.epoch + 1 \in Epochs
  /\ head.lineage + 1 \in Lineages
  /\ head' = [head EXCEPT
                !.generation = @ + 1,
                !.epoch = @ + 1,
                !.lineage = @ + 1]
  /\ permits' = InvalidatePriorLineages(head.lineage + 1)
  /\ UNCHANGED <<evaluations, repairs, highestCheckpoint>>

Repair ==
  \E served \in 1..MaxGeneration,
     witnessView \in 1..MaxGeneration:
    LET newLineage == head.lineage + 1
    IN /\ head.generation < MaxGeneration
       /\ newLineage \in Lineages
       /\ served = head.generation
       /\ served >= highestCheckpoint
       /\ witnessView >= highestCheckpoint
       /\ head' = [head EXCEPT
                     !.generation = @ + 1,
                     !.lineage = newLineage]
       /\ permits' = InvalidatePriorLineages(newLineage)
       /\ repairs' = repairs \cup {
            [predecessor |-> served, highest |-> highestCheckpoint,
             oldLineage |-> head.lineage, newLineage |-> newLineage,
             witnessView |-> witnessView]}
       /\ UNCHANGED <<evaluations, highestCheckpoint>>

AdvanceCheckpoint ==
  /\ highestCheckpoint < head.generation
  /\ highestCheckpoint' = head.generation
  /\ UNCHANGED <<head, permits, evaluations, repairs>>

EvaluateCandidate ==
  \E permit \in permits,
     transitionEpoch \in Epochs,
     transitionLineage \in Lineages,
     signer \in Signers,
     operation \in Operations,
     historicalPolicy \in Policies,
     currentPolicy \in Policies,
     policyEpochExact \in BOOLEAN,
     revocationEpochExact \in BOOLEAN,
     predecessorExact \in BOOLEAN,
     predecessorExists \in BOOLEAN,
     witnessCurrent \in BOOLEAN,
     genesisPinned \in BOOLEAN:
    LET candidate == [object |-> permit.object,
                      persisted |-> permit.persisted,
                      consumed |-> permit.consumed,
                      childEpoch |-> permit.childEpoch,
                      transitionEpoch |-> transitionEpoch,
                      permitLineage |-> permit.permitLineage,
                      transitionLineage |-> transitionLineage,
                      signer |-> signer,
                      operation |-> operation,
                      historicalPolicy |-> historicalPolicy,
                      currentPolicy |-> currentPolicy,
                      policyEpochExact |-> policyEpochExact,
                      revocationEpochExact |-> revocationEpochExact,
                      predecessorExact |-> predecessorExact,
                      predecessorExists |-> predecessorExists,
                      witnessCurrent |-> witnessCurrent,
                      genesisPinned |-> genesisPinned]
        result == [serverAccepted |-> ServerPredicate(candidate),
                   cleanClientAccepted |-> CleanClientPredicate(candidate),
                   genesisPinned |-> candidate.genesisPinned,
                   epochSafe |-> candidate.childEpoch = head.epoch,
                   predecessorAuthorized |->
                     RequiredRight(candidate.operation)
                       \in SignerRight(candidate.signer)
                     /\ candidate.predecessorExists
                     /\ candidate.historicalPolicy = candidate.currentPolicy,
                   revokedSafe |->
                     candidate.signer # "revoked"]
    IN /\ Cardinality(evaluations) < 1
       /\ evaluations' = evaluations \cup {result}
       /\ UNCHANGED <<head, permits, repairs, highestCheckpoint>>

Next == IssuePermit \/ PersistPermit \/ Rotate \/ Repair \/
        AdvanceCheckpoint \/ EvaluateCandidate

TypeOK ==
  /\ head.generation \in 1..MaxGeneration
  /\ head.epoch \in Epochs
  /\ head.lineage \in Lineages
  /\ head.policy \in Policies
  /\ head.policyEpoch \in 0..MaxGeneration
  /\ head.revocationEpoch \in 0..MaxGeneration
  /\ permits \subseteq [object: Objects,
                         childEpoch: Epochs,
                         permitLineage: Lineages,
                         generation: 1..MaxGeneration,
                         persisted: BOOLEAN,
                         consumed: BOOLEAN]
  /\ highestCheckpoint \in 1..MaxGeneration

ServerAcceptedImpliesCleanClient ==
  \A result \in evaluations:
    result.serverAccepted /\ result.genesisPinned => result.cleanClientAccepted

SubstitutedGenesisRejected ==
  \A result \in evaluations:
    ~result.genesisPinned => ~result.cleanClientAccepted

SelectedChildEpochIsCurrent ==
  \A result \in evaluations:
    result.serverAccepted => result.epochSafe

RepairInvalidatesPriorLineage ==
  \A permit \in permits:
    permit.permitLineage < head.lineage => permit.consumed

RepairUsesHighestCheckpoint ==
  \A repair \in repairs:
    repair.predecessor >= repair.highest /\ repair.witnessView >= repair.highest

EveryTransitionAuthorizedAtPredecessor ==
  \A result \in evaluations:
    result.serverAccepted => result.predecessorAuthorized

RevokedGrantCannotTransition ==
  \A result \in evaluations:
    result.serverAccepted => result.revokedSafe

Safety == TypeOK /\ ServerAcceptedImpliesCleanClient /\
          SubstitutedGenesisRejected /\
          SelectedChildEpochIsCurrent /\ RepairInvalidatesPriorLineage /\
          RepairUsesHighestCheckpoint /\ EveryTransitionAuthorizedAtPredecessor /\
          RevokedGrantCannotTransition

Spec == Init /\ [][Next]_vars

=============================================================================

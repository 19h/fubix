------------------------------ MODULE FubixV4 ------------------------------
EXTENDS Naturals, FiniteSets, Sequences, TLC

CONSTANTS Cells, Values, Grants, MaxGeneration, MaxExpiry

VARIABLES head, children, usedNonces

vars == <<head, children, usedNonces>>

CanAppend(g) == g = "root"
CanExpire(g) == g = "root"

Manifest(h) ==
  [scope |-> h.scope,
   generation |-> h.generation,
   previous |-> h.previous,
   nonce |-> h.nonce,
   change |-> h.change,
   cells |-> h.cells,
   effectiveExpiry |-> h.effectiveExpiry,
   maximumExpiry |-> h.maximumExpiry,
   authorizer |-> h.authorizer]

Init ==
  /\ head = [scope |-> "drop-A",
              generation |-> 1,
              previous |-> "genesis",
              nonce |-> "n0",
              change |-> "genesis",
              cells |-> [c \in Cells |-> "old"],
              effectiveExpiry |-> MaxExpiry,
              maximumExpiry |-> MaxExpiry,
              authorizer |-> "root"]
  /\ children = {}
  /\ usedNonces = {"n0"}

HeadStep ==
  \E cell \in Cells, value \in Values, grant \in Grants, nonce \in Values:
    /\ head.generation < MaxGeneration
    /\ nonce \notin usedNonces
    /\ IF cell = "expiry" THEN CanExpire(grant) ELSE CanAppend(grant)
    /\ LET nextExpiry == IF cell = "expiry" THEN value ELSE head.effectiveExpiry IN
       /\ nextExpiry \in 1..head.maximumExpiry
       /\ head' = [head EXCEPT
             !.generation = @ + 1,
             !.previous = Manifest(head),
             !.nonce = nonce,
             !.change = cell,
             !.cells[cell] = value,
             !.effectiveExpiry = nextExpiry,
             !.authorizer = grant]
    /\ children' = children
    /\ usedNonces' = usedNonces \cup {nonce}

ChildCreate ==
  \E grant \in Grants, nonce \in Values, requestedExpiry \in 1..MaxExpiry:
    /\ CanAppend(grant)
    /\ nonce \notin usedNonces
    /\ requestedExpiry <= head.effectiveExpiry
    /\ children' = children \cup {
         [scope |-> head.scope,
          anchor |-> Manifest(head),
          generation |-> head.generation,
          grant |-> grant,
          nonce |-> nonce,
          requestedExpiry |-> requestedExpiry,
          groupMaximum |-> head.maximumExpiry]}
    /\ head' = head
    /\ usedNonces' = usedNonces \cup {nonce}

Next == HeadStep \/ ChildCreate

TypeOK ==
  /\ head.generation \in 1..MaxGeneration
  /\ head.effectiveExpiry \in 1..head.maximumExpiry
  /\ head.maximumExpiry = MaxExpiry
  /\ IsFiniteSet(children)

ChildBound == \A child \in children:
  /\ child.scope = "drop-A"
  /\ child.requestedExpiry <= child.groupMaximum
  /\ CanAppend(child.grant)

NoReplay == Cardinality(usedNonces) >= Cardinality(children)

Spec == Init /\ [][Next]_vars

Safety == TypeOK /\ ChildBound /\ NoReplay

=============================================================================

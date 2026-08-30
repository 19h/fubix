------------------------------ MODULE FubixV6 ------------------------------
EXTENDS Naturals, FiniteSets, TLC

(***************************************************************************)
(* Authorized clients may propose arbitrary objects and pointer messages.   *)
(* Only a durable permit plus the typed exact before/after relation changes  *)
(* the Head. The encrypted Grant cache is deliberately outside authority.    *)
(***************************************************************************)

CONSTANTS Objects, Grants, MaxHeads, MaxHistory, MaxGeneration

VARIABLES head, children, permits, transitions, historyCount,
          clearACL, authorityCommitment, encryptedGrantCache, envelopes,
          rejected

vars == <<head, children, permits, transitions, historyCount,
          clearACL, authorityCommitment, encryptedGrantCache, envelopes,
          rejected>>

ChildIds == {child.id : child \in children}
PermitIds == {permit.child : permit \in permits}

Init ==
  /\ head = [generation |-> 1, manifest |-> "m0", heads |-> {"o0"},
              visibility |-> "none"]
  /\ children = {[id |-> "o0", kind |-> "revision", parents |-> {},
                   visibilityParent |-> "none"]}
  /\ permits = {}
  /\ transitions = {}
  /\ historyCount = 1
  /\ clearACL = {"root"}
  /\ authorityCommitment = {"root"}
  /\ encryptedGrantCache = {"root"}
  /\ envelopes = {}
  /\ rejected = FALSE

CreateArbitraryChild ==
  \E object \in Objects \ ChildIds,
      kind \in {"revision", "visibility"},
      parents \in SUBSET Objects,
      visibilityParent \in Objects \cup {"none"}:
    /\ children' = children \cup {
         [id |-> object, kind |-> kind, parents |-> parents,
          visibilityParent |-> visibilityParent]}
    /\ UNCHANGED <<head, permits, transitions, historyCount, clearACL,
                    authorityCommitment, encryptedGrantCache, envelopes, rejected>>

PersistExactChildPermit ==
  \E child \in children:
    /\ child.id \notin PermitIds
    /\ historyCount < MaxHistory
    /\ permits' = permits \cup {
         [child |-> child.id, kind |-> child.kind, parents |-> child.parents,
          visibilityParent |-> child.visibilityParent,
          observedHeads |-> head.heads,
          observedVisibility |-> head.visibility,
          manifest |-> head.manifest, generation |-> head.generation,
          persisted |-> TRUE]}
    /\ historyCount' = historyCount + 1
    /\ UNCHANGED <<head, children, transitions, clearACL,
                    authorityCommitment, encryptedGrantCache, envelopes, rejected>>

ValidEdit(p, nextHeads) ==
  /\ p.kind = "revision"
  /\ Cardinality(head.heads) = 1
  /\ p.parents = head.heads
  /\ nextHeads = {p.child}

ValidBranch(p, nextHeads) ==
  /\ p.kind = "revision"
  /\ p.parents = p.observedHeads
  /\ p.parents # {}
  /\ p.child \notin head.heads
  /\ nextHeads = head.heads \cup {p.child}

ValidMerge(p, nextHeads) ==
  /\ p.kind = "revision"
  /\ p.parents = head.heads
  /\ head.heads # {}
  /\ nextHeads = {p.child}

ValidVisibility(p, nextHeads, nextVisibility) ==
  /\ p.kind = "visibility"
  /\ p.visibilityParent = head.visibility
  /\ nextHeads = head.heads
  /\ nextVisibility = p.child

Valid(p, kind, nextHeads, nextVisibility) ==
  /\ p.persisted
  /\ p.manifest = head.manifest
  /\ p.generation = head.generation
  /\ p.observedHeads = head.heads
  /\ p.observedVisibility = head.visibility
  /\ Cardinality(nextHeads) <= MaxHeads
  /\ ((kind = "edit" /\ ValidEdit(p, nextHeads) /\ nextVisibility = head.visibility)
      \/ (kind = "branch" /\ ValidBranch(p, nextHeads) /\ nextVisibility = head.visibility)
      \/ (kind \in {"merge", "rotate"} /\ ValidMerge(p, nextHeads) /\ nextVisibility = head.visibility)
      \/ (kind = "visibility" /\ ValidVisibility(p, nextHeads, nextVisibility)))

PublishAuthorizedProposal ==
  \E p \in permits, kind \in {"edit", "branch", "merge", "rotate", "visibility"},
      nextHeads \in SUBSET Objects, nextVisibility \in Objects \cup {"none"}:
    /\ head.generation < MaxGeneration
    /\ Valid(p, kind, nextHeads, nextVisibility)
    /\ head' = [generation |-> head.generation + 1,
                 manifest |-> IF head.manifest = "m0" THEN "m1" ELSE "m0",
                 heads |-> nextHeads, visibility |-> nextVisibility]
    /\ transitions' = transitions \cup {
         [child |-> p.child, kind |-> kind, before |-> head.heads,
          after |-> nextHeads, relationChecked |-> TRUE]}
    /\ UNCHANGED <<children, permits, historyCount, clearACL,
                    authorityCommitment, encryptedGrantCache, envelopes, rejected>>

RejectInvalidProposal ==
  \E p \in permits, kind \in {"edit", "branch", "merge", "rotate", "visibility"},
      nextHeads \in SUBSET Objects, nextVisibility \in Objects \cup {"none"}:
    /\ ~Valid(p, kind, nextHeads, nextVisibility)
    /\ rejected' = TRUE
    /\ UNCHANGED <<head, children, permits, transitions, historyCount,
                    clearACL, authorityCommitment, encryptedGrantCache, envelopes>>

InstallGrantEnvelope ==
  \E grant \in Grants \ clearACL:
    /\ envelopes' = envelopes \cup {grant}
    /\ clearACL' = clearACL \cup {grant}
    /\ authorityCommitment' = clearACL \cup {grant}
    /\ UNCHANGED <<head, children, permits, transitions, historyCount,
                    encryptedGrantCache, rejected>>

MutateIgnoredEncryptedCache ==
  \E cache \in SUBSET Grants:
    /\ encryptedGrantCache' = cache
    /\ UNCHANGED <<head, children, permits, transitions, historyCount,
                    clearACL, authorityCommitment, envelopes, rejected>>

Next == CreateArbitraryChild \/ PersistExactChildPermit \/ PublishAuthorizedProposal \/
        RejectInvalidProposal \/ InstallGrantEnvelope \/ MutateIgnoredEncryptedCache

TypeOK ==
  /\ head.generation \in 1..MaxGeneration
  /\ head.heads \subseteq Objects
  /\ historyCount \in 0..MaxHistory
  /\ clearACL \subseteq Grants
  /\ authorityCommitment \subseteq Grants
  /\ envelopes \subseteq Grants
  /\ rejected \in BOOLEAN

SelectedChildrenExist == head.heads \subseteq ChildIds
BoundedReachableState == Cardinality(head.heads) <= MaxHeads /\ historyCount <= MaxHistory
EveryAcceptedTransitionChecked == \A transition \in transitions: transition.relationChecked
CanonicalAuthority == authorityCommitment = clearACL
EveryDelegatedAuthorityHasEnvelope == clearACL \ {"root"} \subseteq envelopes

Safety == TypeOK /\ SelectedChildrenExist /\ BoundedReachableState /\
          EveryAcceptedTransitionChecked /\ CanonicalAuthority /\
          EveryDelegatedAuthorityHasEnvelope

ModelBound == Cardinality(children) <= Cardinality(Objects)

Spec == Init /\ [][Next]_vars

=============================================================================

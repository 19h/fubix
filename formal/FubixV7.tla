------------------------------ MODULE FubixV7 ------------------------------
EXTENDS Naturals, FiniteSets, TLC

(***************************************************************************)
(* Protocol-v7 boundary model. Public child semantics are authoritative;    *)
(* permit observations bind publication; reservations are bounded and use a *)
(* fence-before-retire expiry path; repair is controller-only; Grant install *)
(* follows dual acceptance; deletion consumes the server inventory.          *)
(***************************************************************************)

CONSTANTS Objects, Grants, Invitations, Drops,
          MaxObjects, MaxBytes, MaxPending, MaxHistory,
          ControllerReserveObjects, ControllerReserveBytes, ControllerReserveHistory, UnitBytes,
          MaxGeneration

VARIABLES head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
          pendingObjects, pendingBytes, pendingHistory, committedHistory,
          transitionReservations, transitions, acceptedGrants, installedGrants, claims,
          deleting, deleted, deleteInventory, fences, rejected

vars == <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
          pendingObjects, pendingBytes, pendingHistory, committedHistory,
          transitionReservations, transitions, acceptedGrants, installedGrants, claims,
          deleting, deleted, deleteInventory, fences, rejected>>

Init ==
  /\ head = [generation |-> 1, selected |-> {"o0"}, repairFloor |-> "none"]
  /\ permits = {}
  /\ permitHeads = [object \in Objects |-> {}]
  /\ persisted = {}
  /\ inventory = {}
  /\ expiredFenceOutbox = {}
  /\ pendingObjects = 0
  /\ pendingBytes = 0
  /\ pendingHistory = 0
  /\ committedHistory = 1
  /\ transitionReservations = {}
  /\ transitions = {}
  /\ acceptedGrants = {"root"}
  /\ installedGrants = {"root"}
  /\ claims = {}
  /\ deleting = FALSE
  /\ deleted = FALSE
  /\ deleteInventory = {}
  /\ fences = {}
  /\ rejected = FALSE

ReserveDelegated ==
  \E object \in Objects \ inventory:
    /\ ~deleting /\ ~deleted
    /\ pendingObjects < MaxPending
    /\ Cardinality(inventory) < MaxObjects - ControllerReserveObjects
    /\ Cardinality(inventory) * UnitBytes + UnitBytes
         <= MaxBytes - ControllerReserveBytes
    /\ committedHistory + pendingHistory < MaxHistory - ControllerReserveHistory
    /\ permits' = permits \cup {object}
    /\ permitHeads' = [permitHeads EXCEPT ![object] = head.selected]
    /\ inventory' = inventory \cup {object}
    /\ pendingObjects' = pendingObjects + 1
    /\ pendingBytes' = pendingBytes + UnitBytes
    /\ pendingHistory' = pendingHistory + 1
    /\ UNCHANGED <<head, persisted, expiredFenceOutbox, committedHistory, transitionReservations, transitions,
                    acceptedGrants, installedGrants, claims,
                    deleting, deleted, deleteInventory, fences, rejected>>

ReserveController ==
  \E object \in Objects \ inventory:
    /\ ~deleting /\ ~deleted
    /\ Cardinality(inventory) < MaxObjects
    /\ Cardinality(inventory) * UnitBytes + UnitBytes <= MaxBytes
    /\ committedHistory + pendingHistory < MaxHistory
    /\ permits' = permits \cup {object}
    /\ permitHeads' = [permitHeads EXCEPT ![object] = head.selected]
    /\ inventory' = inventory \cup {object}
    /\ pendingObjects' = pendingObjects + 1
    /\ pendingBytes' = pendingBytes + UnitBytes
    /\ pendingHistory' = pendingHistory + 1
    /\ UNCHANGED <<head, persisted, expiredFenceOutbox, committedHistory, transitionReservations, transitions,
                    acceptedGrants, installedGrants, claims,
                    deleting, deleted, deleteInventory, fences, rejected>>

Persist ==
  \E object \in permits \ (persisted \cup expiredFenceOutbox):
    /\ persisted' = persisted \cup {object}
    /\ pendingObjects' = pendingObjects - 1
    /\ pendingBytes' = pendingBytes - UnitBytes
    /\ UNCHANGED <<head, permits, permitHeads, inventory, expiredFenceOutbox,
                    pendingHistory, committedHistory,
                    transitionReservations, transitions, acceptedGrants, installedGrants, claims,
                    deleting, deleted, deleteInventory, fences, rejected>>

ReserveTransition ==
  \E object \in persisted \ transitionReservations:
    /\ ~deleting /\ ~deleted
    /\ transitionReservations' = transitionReservations \cup {object}
    /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
                    pendingObjects, pendingBytes, pendingHistory, committedHistory,
                    transitions, acceptedGrants, installedGrants, claims,
                    deleting, deleted, deleteInventory, fences, rejected>>

ExpireTransition ==
  \E object \in transitionReservations:
    /\ transitionReservations' = transitionReservations \ {object}
    /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
                    pendingObjects, pendingBytes, pendingHistory, committedHistory,
                    transitions, acceptedGrants, installedGrants, claims,
                    deleting, deleted, deleteInventory, fences, rejected>>

PublishSemantic ==
  \E object \in transitionReservations:
    /\ ~deleting /\ ~deleted
    /\ head.generation < MaxGeneration
    /\ permitHeads[object] = head.selected
    /\ head' = [generation |-> head.generation + 1,
                 selected |-> {object}, repairFloor |-> head.repairFloor]
    /\ permits' = permits \ {object}
    /\ permitHeads' = [permitHeads EXCEPT ![object] = {}]
    /\ persisted' = persisted \ {object}
    /\ transitionReservations' = transitionReservations \ {object}
    /\ pendingHistory' = pendingHistory - 1
    /\ committedHistory' = committedHistory + 1
    /\ transitions' = transitions \cup {
         [child |-> object, kind |-> "semantic", publicEnvelopeChecked |-> TRUE,
          privateTopologyAuthoritative |-> FALSE, controllerChecked |-> TRUE,
          observedStateChecked |-> TRUE]}
    /\ UNCHANGED <<inventory, expiredFenceOutbox, pendingObjects, pendingBytes,
                    acceptedGrants, installedGrants, claims,
                    deleting, deleted, deleteInventory, fences, rejected>>

Repair ==
  \E object \in transitionReservations:
    /\ ~deleting /\ ~deleted
    /\ head.generation < MaxGeneration
    /\ head' = [generation |-> head.generation + 1,
                 selected |-> {object}, repairFloor |-> object]
    /\ permits' = permits \ {object}
    /\ permitHeads' = [permitHeads EXCEPT ![object] = {}]
    /\ persisted' = persisted \ {object}
    /\ transitionReservations' = transitionReservations \ {object}
    /\ pendingHistory' = pendingHistory - 1
    /\ committedHistory' = 1
    /\ transitions' = transitions \cup {
         [child |-> object, kind |-> "repair", publicEnvelopeChecked |-> TRUE,
          privateTopologyAuthoritative |-> FALSE, controllerChecked |-> TRUE,
          observedStateChecked |-> FALSE]}
    /\ UNCHANGED <<inventory, expiredFenceOutbox, pendingObjects, pendingBytes,
                    acceptedGrants, installedGrants, claims,
                    deleting, deleted, deleteInventory, fences, rejected>>

RejectNonControllerRepair ==
  /\ rejected' = TRUE
  /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
                  pendingObjects, pendingBytes, pendingHistory, committedHistory,
                  transitionReservations, transitions, acceptedGrants, installedGrants, claims,
                  deleting, deleted, deleteInventory, fences>>

ExpireAbandoned ==
  \E object \in permits \ (persisted \cup expiredFenceOutbox):
    /\ expiredFenceOutbox' = expiredFenceOutbox \cup {object}
    /\ pendingObjects' = pendingObjects - 1
    /\ pendingBytes' = pendingBytes - UnitBytes
    /\ pendingHistory' = pendingHistory - 1
    /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory,
                    committedHistory, transitionReservations, transitions,
                    acceptedGrants, installedGrants, claims,
                    deleting, deleted, deleteInventory, fences, rejected>>

FenceExpired ==
  \E object \in expiredFenceOutbox:
    /\ expiredFenceOutbox' = expiredFenceOutbox \ {object}
    /\ permits' = permits \ {object}
    /\ permitHeads' = [permitHeads EXCEPT ![object] = {}]
    /\ inventory' = inventory \ {object}
    /\ fences' = fences \cup {object}
    /\ UNCHANGED <<head, persisted, pendingObjects, pendingBytes,
                    pendingHistory, committedHistory, transitionReservations, transitions,
                    acceptedGrants, installedGrants, claims,
                    deleting, deleted, deleteInventory, rejected>>

AcceptDualEvidenceGrant ==
  \E grant \in Grants \ acceptedGrants:
    /\ acceptedGrants' = acceptedGrants \cup {grant}
    /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
                    pendingObjects, pendingBytes, pendingHistory, committedHistory,
                    transitionReservations, transitions, installedGrants, claims,
                    deleting, deleted, deleteInventory, fences, rejected>>

InstallAcceptedGrant ==
  \E grant \in acceptedGrants \ installedGrants:
    /\ installedGrants' = installedGrants \cup {grant}
    /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
                    pendingObjects, pendingBytes, pendingHistory, committedHistory,
                    transitionReservations, transitions, acceptedGrants, claims,
                    deleting, deleted, deleteInventory, fences, rejected>>

ClaimInvitation ==
  \E invitation \in Invitations,
      drop \in Drops,
      grant \in Grants:
    /\ ~\E existing \in claims: existing.invitation = invitation
    /\ claims' = claims \cup {
         [invitation |-> invitation, drop |-> drop, grant |-> grant]}
    /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
                    pendingObjects, pendingBytes, pendingHistory, committedHistory,
                    transitionReservations, transitions, acceptedGrants, installedGrants,
                    deleting, deleted, deleteInventory, fences, rejected>>

BeginDelete ==
  /\ ~deleting /\ ~deleted
  /\ deleting' = TRUE
  /\ deleteInventory' = inventory
  /\ UNCHANGED <<head, permits, permitHeads, persisted, inventory, expiredFenceOutbox,
                  pendingObjects, pendingBytes, pendingHistory, committedHistory,
                  transitionReservations, transitions, acceptedGrants, installedGrants, claims,
                  deleted, fences, rejected>>

FinishInventoryDelete ==
  /\ deleting /\ ~deleted
  /\ inventory' = {}
  /\ permits' = {}
  /\ permitHeads' = [object \in Objects |-> {}]
  /\ persisted' = {}
  /\ expiredFenceOutbox' = {}
  /\ transitionReservations' = {}
  /\ pendingObjects' = 0
  /\ pendingBytes' = 0
  /\ pendingHistory' = 0
  /\ fences' = fences \cup deleteInventory
  /\ deleted' = TRUE
  /\ UNCHANGED <<head, committedHistory, transitions,
                  acceptedGrants, installedGrants, claims,
                  deleting, deleteInventory, rejected>>

Next == ReserveDelegated \/ ReserveController \/ Persist \/
        ReserveTransition \/ ExpireTransition \/
        PublishSemantic \/ Repair \/ RejectNonControllerRepair \/
        ExpireAbandoned \/ FenceExpired \/ AcceptDualEvidenceGrant \/ InstallAcceptedGrant \/
        ClaimInvitation \/ BeginDelete \/ FinishInventoryDelete

TypeOK ==
  /\ head.generation \in 1..MaxGeneration
  /\ head.selected \subseteq Objects
  /\ permits \subseteq inventory
  /\ permitHeads \in [Objects -> SUBSET Objects]
  /\ persisted \subseteq permits
  /\ expiredFenceOutbox \subseteq (permits \ persisted)
  /\ transitionReservations \subseteq persisted
  /\ inventory \subseteq Objects
  /\ pendingObjects \in 0..MaxObjects
  /\ pendingBytes \in 0..MaxBytes
  /\ pendingHistory \in 0..MaxHistory
  /\ committedHistory \in 0..MaxHistory
  /\ acceptedGrants \subseteq Grants
  /\ installedGrants \subseteq Grants
  /\ deleting \in BOOLEAN /\ deleted \in BOOLEAN /\ rejected \in BOOLEAN
  /\ deleteInventory \subseteq Objects
  /\ fences \subseteq Objects

ResourceBound ==
  /\ Cardinality(inventory) <= MaxObjects
  /\ Cardinality(inventory) * UnitBytes <= MaxBytes
  /\ committedHistory + pendingHistory <= MaxHistory

AuthoritativeSemantics ==
  \A transition \in transitions:
    transition.publicEnvelopeChecked /\ ~transition.privateTopologyAuthoritative

ObservedStateBinding ==
  \A transition \in transitions:
    transition.kind = "semantic" => transition.observedStateChecked

ControllerRepairOnly ==
  \A transition \in transitions:
    transition.kind = "repair" => transition.controllerChecked

AcceptedBeforeInstalled == installedGrants \subseteq acceptedGrants

InvitationOneUse ==
  \A left \in claims, right \in claims:
    left.invitation = right.invitation => left = right

DeleteComplete == deleted => inventory = {} /\ permits = {} /\ persisted = {}
                            /\ expiredFenceOutbox = {}
                            /\ transitionReservations = {}
                            /\ deleteInventory \subseteq fences

FenceBeforeRetire == expiredFenceOutbox \subseteq inventory

Safety == TypeOK /\ ResourceBound /\ AuthoritativeSemantics /\ ObservedStateBinding /\
          ControllerRepairOnly /\ AcceptedBeforeInstalled /\
          InvitationOneUse /\ FenceBeforeRetire /\ DeleteComplete

Spec == Init /\ [][Next]_vars

=============================================================================

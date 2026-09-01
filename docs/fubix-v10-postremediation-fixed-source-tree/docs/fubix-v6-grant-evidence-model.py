#!/usr/bin/env python3
"""Executable abstraction of protocol-v6 Grant evidence and mode contradictions."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256


def sign(key: str, message: str) -> str:
    return sha256((key + "|" + message).encode()).hexdigest()


def verify(public_identity: str, message: str, signature: str) -> bool:
    # Abstract self-signature: possession is proven only for the named identity.
    return signature == sign(public_identity, message)


@dataclass(frozen=True)
class Invitation:
    invitation_id: str
    delegate_api_key: str
    delegate_hpke_key: str
    signature: str


@dataclass(frozen=True)
class Offer:
    offer_hash: str
    invitation_id: str
    delegate_api_key: str
    drop_scope: str
    attribution: str


@dataclass(frozen=True)
class Acceptance:
    offer_hash: str
    persona: str
    signature: str


def v6_evidence_verifies(offer: Offer, acceptance: Acceptance) -> bool:
    # This mirrors the key omission: the acceptance proves only control of the
    # arbitrary Persona named inside the acceptance, not the Invitation/API key.
    message = f"{acceptance.offer_hash}|{acceptance.persona}"
    return (
        acceptance.offer_hash == offer.offer_hash
        and verify(acceptance.persona, message, acceptance.signature)
    )


def corrected_evidence_verifies(
    invitation: Invitation,
    offer: Offer,
    acceptance: Acceptance,
    delegate_api_signature: str,
) -> bool:
    invitation_message = (
        f"{invitation.invitation_id}|{invitation.delegate_api_key}|"
        f"{invitation.delegate_hpke_key}"
    )
    invitation_ok = verify(
        invitation.delegate_api_key, invitation_message, invitation.signature
    )
    acceptance_message = (
        f"{offer.offer_hash}|{invitation.invitation_id}|{offer.delegate_api_key}|"
        f"{invitation.delegate_hpke_key}|{acceptance.persona}|{offer.drop_scope}"
    )
    return (
        invitation_ok
        and offer.invitation_id == invitation.invitation_id
        and offer.delegate_api_key == invitation.delegate_api_key
        and verify(offer.delegate_api_key, acceptance_message, delegate_api_signature)
    )


def non_audit_installable(grantor_persona: str | None, signer_persona: str | None) -> bool:
    evidence_policy_ok = grantor_persona is None
    service_binding_ok = grantor_persona == signer_persona
    return evidence_policy_ok and service_binding_ok


def main() -> None:
    recipient_api = "recipient-api-key"
    recipient_hpke = "recipient-hpke-key"
    invitation_id = "invite-001"
    invitation_message = f"{invitation_id}|{recipient_api}|{recipient_hpke}"
    invitation = Invitation(
        invitation_id,
        recipient_api,
        recipient_hpke,
        sign(recipient_api, invitation_message),
    )
    offer = Offer(
        offer_hash="offer-for-recipient",
        invitation_id=invitation_id,
        delegate_api_key=recipient_api,
        drop_scope="drop-A",
        attribution="audit",
    )

    # The grantor creates a self-controlled Persona and fabricates the persisted
    # acceptance. No signature by recipient_api is required by the v6 evidence.
    fake_persona = "grantor-controlled-fake-delegate-persona"
    acceptance_message = f"{offer.offer_hash}|{fake_persona}"
    fabricated = Acceptance(
        offer.offer_hash,
        fake_persona,
        sign(fake_persona, acceptance_message),
    )

    v6_ok = v6_evidence_verifies(offer, fabricated)
    corrected_ok = corrected_evidence_verifies(
        invitation,
        offer,
        fabricated,
        delegate_api_signature="not-signed-by-recipient-api",
    )

    # Same invitation reused for another Drop exposes the same public key/id pair.
    offer_b = Offer(
        offer_hash="offer-for-recipient-B",
        invitation_id=invitation_id,
        delegate_api_key=recipient_api,
        drop_scope="drop-B",
        attribution="audit",
    )
    cross_drop_link = (
        offer.invitation_id == offer_b.invitation_id
        and offer.delegate_api_key == offer_b.delegate_api_key
    )

    # Because the persisted Grant does not include the signed Invitation, a verifier
    # cannot prove that the original Invitation was still live when acceptance occurred.
    original_invitation_expiry = 100
    acceptance_time = 200
    offer_valid_until = 300
    v6_can_check_original_invitation_expiry = False
    expired_invitation_evidence_rejected = (
        v6_can_check_original_invitation_expiry
        and acceptance_time >= original_invitation_expiry
    )

    # In non-Audit mode, Grant evidence requires no grantor Persona, while the
    # service requires equality with an always-present signing authority Persona.
    group_install = non_audit_installable(None, "current-authority-persona")
    unattributed_install = non_audit_installable(None, "current-authority-persona")

    print("v6 Grant-evidence model")
    print(f"fabricated Persona acceptance verifies: {v6_ok}")
    print(f"recipient API private-key control proven: {corrected_ok}")
    print(f"same Invitation links Drop A and Drop B: {cross_drop_link}")
    print(f"expired original Invitation rejected from persisted evidence: {expired_invitation_evidence_rejected}")
    print(f"Group-Ambiguous Grant installable: {group_install}")
    print(f"Unattributed Grant installable: {unattributed_install}")

    assert v6_ok
    assert not corrected_ok
    assert cross_drop_link
    assert not expired_invitation_evidence_rejected
    assert not group_install
    assert not unattributed_install


if __name__ == "__main__":
    main()

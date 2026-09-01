#!/usr/bin/env python3
"""Executable abstraction of the protocol-v6 child/certificate semantic-binding gap.

This model deliberately excludes cryptographic forgery. The writer owns a legitimate
EDIT key, persists one exact encrypted child, and signs one exact transition certificate.
The flaw is that the service can bind the certificate to the ciphertext bytes but cannot
verify that the encrypted child's logical digest and parent relation equal the public
claims in the certificate.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256


def h(data: bytes) -> str:
    return sha256(data).hexdigest()


@dataclass(frozen=True)
class EncryptedChild:
    locator: str
    sealed_bytes: bytes
    actual_logical_digest: str
    actual_parents: tuple[str, ...]

    @property
    def ciphertext_commitment(self) -> str:
        return h(self.sealed_bytes)


@dataclass(frozen=True)
class ChildPermit:
    locator: str
    ciphertext_commitment: str
    observed_heads: tuple[str, ...]
    persisted: bool = True
    consumed: bool = False


@dataclass(frozen=True)
class TransitionCertificate:
    child_locator: str
    child_ciphertext: str
    claimed_child_digest: str
    claimed_child_parents: tuple[str, ...]
    prior_heads: tuple[str, ...]
    next_heads: tuple[str, ...]


def v6_server_accepts(permit: ChildPermit, cert: TransitionCertificate) -> bool:
    """Represents the checks available to the content-blind v6 service."""
    return (
        permit.persisted
        and not permit.consumed
        and permit.locator == cert.child_locator
        and permit.ciphertext_commitment == cert.child_ciphertext
        and permit.observed_heads == cert.claimed_child_parents
        and cert.prior_heads == permit.observed_heads
        and cert.next_heads == (cert.claimed_child_digest,)
    )


def clean_reader_accepts(child: EncryptedChild, cert: TransitionCertificate) -> bool:
    """Represents the later client-side cross-check after decryption."""
    return (
        child.locator == cert.child_locator
        and child.ciphertext_commitment == cert.child_ciphertext
        and child.actual_logical_digest == cert.claimed_child_digest
        and child.actual_parents == cert.claimed_child_parents
    )


def corrected_server_accepts(
    permit: ChildPermit,
    cert: TransitionCertificate,
    authoritative_semantics_commitment: str,
) -> bool:
    """One corrected shape: the signed public semantic envelope is authoritative.

    The commitment covers the exact logical identity and parent set; the encrypted body
    carries content only and cannot contradict these authoritative fields.
    """
    expected = h(
        (
            cert.claimed_child_digest
            + "|"
            + ",".join(cert.claimed_child_parents)
            + "|"
            + cert.child_ciphertext
        ).encode()
    )
    return v6_server_accepts(permit, cert) and expected == authoritative_semantics_commitment


def main() -> None:
    prior = ("r0",)

    # The legitimate editor encrypts a child whose real semantics do NOT extend r0.
    child = EncryptedChild(
        locator="L-child",
        sealed_bytes=b"valid AEAD envelope containing parents=[evil-root], digest=real-r1",
        actual_logical_digest="real-r1",
        actual_parents=("evil-root",),
    )
    permit = ChildPermit(
        locator=child.locator,
        ciphertext_commitment=child.ciphertext_commitment,
        observed_heads=prior,
    )

    # The public certificate claims the expected parent, but selects a nonexistent digest.
    cert = TransitionCertificate(
        child_locator=child.locator,
        child_ciphertext=child.ciphertext_commitment,
        claimed_child_digest="claimed-r1",
        claimed_child_parents=prior,
        prior_heads=prior,
        next_heads=("claimed-r1",),
    )

    accepted = v6_server_accepts(permit, cert)
    reader_ok = clean_reader_accepts(child, cert)
    head_advanced = accepted
    reopenable = head_advanced and reader_ok

    print("v6 vulnerable semantic-binding model")
    print(f"server accepted certificate: {accepted}")
    print(f"clean reader accepted decrypted child: {reader_ok}")
    print(f"Head advanced: {head_advanced}")
    print(f"ordinary clients can reopen Drop: {reopenable}")

    authoritative = h(
        (
            child.actual_logical_digest
            + "|"
            + ",".join(child.actual_parents)
            + "|"
            + child.ciphertext_commitment
        ).encode()
    )
    corrected = corrected_server_accepts(permit, cert, authoritative)
    print("\ncorrected authoritative-semantic-envelope model")
    print(f"mismatched certificate accepted: {corrected}")

    assert accepted
    assert not reader_ok
    assert head_advanced
    assert not reopenable
    assert not corrected


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Abstract model of cross-read manifest substitution in verify-trusted-release.py.

The real verifier invokes OpenSSL separately for each signer against a pathname,
then invokes a second verifier and rereads that pathname. If the untrusted DIST
can change between those opens, signatures over different manifests can be
summed into one quorum.
"""

from __future__ import annotations


SIGNATURES = {
    "operator-one": {"manifest-A"},
    "operator-two": {"manifest-B"},
}


def verifies(operator: str, manifest: str) -> bool:
    return manifest in SIGNATURES[operator]


def vulnerable_verifier(observed_per_step: list[tuple[str, str]], threshold: int) -> bool:
    valid = 0
    for operator, pathname_contents_now in observed_per_step:
        valid += verifies(operator, pathname_contents_now)
    return valid >= threshold


def corrected_verifier(snapshot: str, operators: list[str], threshold: int) -> bool:
    return sum(verifies(operator, snapshot) for operator in operators) >= threshold


def main() -> None:
    race = [
        ("operator-one", "manifest-A"),
        ("operator-two", "manifest-B"),
    ]
    print("v5 pathname-reopen verifier")
    print(f"operator one signed A: {verifies('operator-one', 'manifest-A')}")
    print(f"operator two signed B: {verifies('operator-two', 'manifest-B')}")
    print(f"mixed-manifest threshold reported satisfied: {vulnerable_verifier(race, 2)}")
    print(f"manifest A actually has 2 signatures: {corrected_verifier('manifest-A', list(SIGNATURES), 2)}")
    print(f"manifest B actually has 2 signatures: {corrected_verifier('manifest-B', list(SIGNATURES), 2)}")
    print()
    print("immutable-snapshot verifier")
    print(f"snapshot A accepted: {corrected_verifier('manifest-A', list(SIGNATURES), 2)}")
    print(f"snapshot B accepted: {corrected_verifier('manifest-B', list(SIGNATURES), 2)}")


if __name__ == "__main__":
    main()

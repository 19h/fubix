#!/usr/bin/env python3
"""Model destructive-operation ambiguity and terminal-state anchoring."""

from dataclasses import dataclass


@dataclass
class Client:
    delete_journal: bool
    terminal_anchored: bool


@dataclass
class Store:
    deleted: bool
    terminal_record: bool


def vulnerable(client: Client, store: Store) -> None:
    store.deleted = True
    # The reply is lost and there is no durable request or terminal anchor.
    client.delete_journal = False


def corrected(client: Client, store: Store) -> None:
    client.delete_journal = True
    store.deleted = True
    store.terminal_record = True
    # Exact replay observes the durable terminal record twice. Only then does
    # the client anchor it locally and retire the exact-request journal.
    assert store.terminal_record
    assert store.terminal_record
    client.terminal_anchored = True
    client.delete_journal = False


def main() -> None:
    vulnerable_client = Client(False, False)
    vulnerable_store = Store(False, False)
    vulnerable(vulnerable_client, vulnerable_store)
    print("vulnerable store deleted:", vulnerable_store.deleted)
    print("vulnerable terminal state anchored:", vulnerable_client.terminal_anchored)

    corrected_client = Client(False, False)
    corrected_store = Store(False, False)
    corrected(corrected_client, corrected_store)
    print("corrected store deleted:", corrected_store.deleted)
    print("corrected terminal state anchored:", corrected_client.terminal_anchored)
    print("corrected journal cleared after anchor:", not corrected_client.delete_journal)
    assert vulnerable_store.deleted and not vulnerable_client.terminal_anchored
    assert (
        corrected_store.deleted
        and corrected_store.terminal_record
        and corrected_client.terminal_anchored
        and not corrected_client.delete_journal
    )


if __name__ == "__main__":
    main()

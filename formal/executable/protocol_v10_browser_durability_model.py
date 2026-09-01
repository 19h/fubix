#!/usr/bin/env python3
"""Model of host-persistence acknowledgement at the WASM/IndexedDB boundary."""

from dataclasses import dataclass


@dataclass
class State:
    memory_prepared: bool = False
    idb_committed: bool = False
    request_sent: bool = False


def vulnerable() -> State:
    state = State(memory_prepared=True)
    # A callback was invoked, but the IndexedDB transaction is not committed.
    state.request_sent = True
    return state


def corrected() -> State:
    state = State(memory_prepared=True)
    state.idb_committed = True
    assert state.idb_committed
    state.request_sent = True
    return state


def main() -> None:
    vulnerable_state = vulnerable()
    corrected_state = corrected()
    print(
        "vulnerable sent before durable commit:",
        vulnerable_state.request_sent and not vulnerable_state.idb_committed,
    )
    print(
        "corrected durable before send:",
        corrected_state.idb_committed and corrected_state.request_sent,
    )
    assert vulnerable_state.request_sent and not vulnerable_state.idb_committed
    assert corrected_state.idb_committed and corrected_state.request_sent


if __name__ == "__main__":
    main()

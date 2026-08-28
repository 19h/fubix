//! Concurrency without a runtime.
//!
//! The native client has tokio. The browser client has one thread, no executor,
//! and a host that drives it one poll at a time — and it still needs concurrency,
//! because a Shelf recovery probes several thousand candidate slots and doing
//! that one round trip at a time is a minute of waiting (§11.2).
//!
//! [`join_all`] is the whole of what is needed: poll every sub-future once per
//! poll, finish when all of them have. It makes no scheduling decisions and needs
//! no waker of its own, because the only thing these futures await is a transport
//! that the driver polls anyway.
//!
//! Bounded by construction: the caller supplies the batch, so the number of
//! requests in flight is the caller's choice rather than the length of the work.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

/// Runs every future to completion, polling them together.
///
/// Results are returned in the order the futures were given, not the order they
/// completed, so a caller can pair them with their inputs positionally.
pub async fn join_all<F: Future>(futures: Vec<F>) -> Vec<F::Output> {
    JoinAll {
        states: futures
            .into_iter()
            .map(|future| State::Pending(Box::pin(future)))
            .collect(),
    }
    .await
}

enum State<F: Future> {
    Pending(Pin<Box<F>>),
    Ready(F::Output),
    Taken,
}

struct JoinAll<F: Future> {
    states: Vec<State<F>>,
}

/// `JoinAll` may be moved freely.
///
/// The sub-futures are boxed, so moving the join does not move them, and the
/// outputs it holds are never handed out behind a `Pin`. `Unpin` is a safe trait
/// precisely so that a wrapper which upholds this can say so.
impl<F: Future> Unpin for JoinAll<F> {}

impl<F: Future> Future for JoinAll<F> {
    type Output = Vec<F::Output>;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        // `JoinAll` owns boxed futures, so moving the struct never moves them and
        // taking a `&mut` to the vector is sound without projection machinery.
        let this = self.get_mut();
        let mut all_ready = true;
        for state in &mut this.states {
            if let State::Pending(future) = state {
                match future.as_mut().poll(context) {
                    Poll::Ready(value) => *state = State::Ready(value),
                    Poll::Pending => all_ready = false,
                }
            }
        }
        if !all_ready {
            return Poll::Pending;
        }
        Poll::Ready(
            this.states
                .iter_mut()
                .filter_map(|state| match core::mem::replace(state, State::Taken) {
                    State::Ready(value) => Some(value),
                    State::Pending(_) | State::Taken => None,
                })
                .collect(),
        )
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::*;
    use core::cell::Cell;

    /// A future that reports Pending a fixed number of times before resolving.
    struct Delayed<'a> {
        remaining: usize,
        value: u32,
        polls: &'a Cell<usize>,
    }

    impl Future for Delayed<'_> {
        type Output = u32;
        fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u32> {
            let this = self.get_mut();
            this.polls.set(this.polls.get() + 1);
            if this.remaining == 0 {
                Poll::Ready(this.value)
            } else {
                this.remaining -= 1;
                Poll::Pending
            }
        }
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut future = Box::pin(future);
        let waker = core::task::Waker::noop();
        let mut context = Context::from_waker(waker);
        loop {
            if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
                return value;
            }
        }
    }

    #[test]
    fn results_are_returned_in_input_order() {
        let polls = Cell::new(0);
        let futures = vec![
            Delayed {
                remaining: 3,
                value: 1,
                polls: &polls,
            },
            Delayed {
                remaining: 0,
                value: 2,
                polls: &polls,
            },
            Delayed {
                remaining: 1,
                value: 3,
                polls: &polls,
            },
        ];
        assert_eq!(block_on(join_all(futures)), vec![1, 2, 3]);
    }

    #[test]
    fn every_future_is_polled_on_every_round() {
        // Three futures, the slowest needing four polls: the whole set is polled
        // together rather than one after another, so the total is bounded by the
        // slowest rather than by the sum.
        let polls = Cell::new(0);
        let futures = vec![
            Delayed {
                remaining: 3,
                value: 1,
                polls: &polls,
            },
            Delayed {
                remaining: 3,
                value: 2,
                polls: &polls,
            },
            Delayed {
                remaining: 3,
                value: 3,
                polls: &polls,
            },
        ];
        assert_eq!(block_on(join_all(futures)), vec![1, 2, 3]);
        assert_eq!(polls.get(), 12, "four rounds of three");
    }

    #[test]
    fn an_empty_batch_completes_immediately() {
        let empty: Vec<Delayed<'_>> = Vec::new();
        assert!(block_on(join_all(empty)).is_empty());
    }
}

//! Driving an async protocol operation from a host that has no executor.
//!
//! The browser supplies the network; everything else — key derivation,
//! encryption, signing, the revision DAG, the Shelf — happens in this module's
//! callers, in Rust. The host never sees a key, never parses a protocol object,
//! and never decides anything. It moves bytes.
//!
//! # How an async operation runs without a runtime
//!
//! [`fubix_client`]'s operations are ordinary `async fn`s, and the only thing
//! they ever await is a transport. So a complete executor for them is:
//!
//! ```text
//! poll the future with a no-op waker
//!   Ready(value)  -> the operation finished
//!   Pending       -> the transport recorded the requests it wants; hand them out
//! ```
//!
//! [`StepTransport`] makes that true: each of its futures records the request it
//! wants, returns `Pending`, and resolves once a response with its identifier has
//! been deposited. Several may be outstanding at once — a Shelf recovery probes
//! thousands of slots and issues them in batches — so the host performs a batch
//! concurrently and answers each by identifier. A `Pending` with nothing
//! outstanding means the future awaited something this host cannot supply, which
//! is a bug rather than a wait, and is reported as one instead of hanging.
//!
//! This is the sans-I/O shape the protocol crate was written for, taken to its
//! conclusion: the same code that runs against a socket on a server runs against
//! `fetch` in a browser, with no runtime, no threads, and no duplicated logic.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use fubix_client::transport::{BoxFuture, NetworkProfile, Transport, TransportError};

/// Host-only durable writes. These paths are never sent to the service.
pub const DURABLE_SHELF: &str = "fubix-local:durable-shelf";
/// Replace the encrypted pending-mutation set.
pub const DURABLE_MUTATIONS: &str = "fubix-local:durable-mutations";
/// Remove the encrypted pending-mutation set after the Shelf is durable.
pub const CLEAR_MUTATIONS: &str = "fubix-local:clear-mutations";
/// Replace the encrypted pending purge/delete set.
pub const DURABLE_DESTRUCTIVE: &str = "fubix-local:durable-destructive";
/// Remove a destructive journal only after its terminal receipt is durable.
pub const CLEAR_DESTRUCTIVE: &str = "fubix-local:clear-destructive";

/// A request the host must perform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRequest {
    /// Identifies this request, so responses can arrive in any order.
    pub id: u32,
    /// The endpoint path.
    pub path: String,
    /// The padded request body.
    pub body: Vec<u8>,
}

/// What one step of an operation produced.
#[derive(Debug)]
pub enum Step<T> {
    /// The host must perform these requests, answer each by identifier, and poll
    /// again. They are independent and may be performed concurrently.
    Requests(Vec<HostRequest>),
    /// The operation finished.
    Done(T),
}

/// A transport that hands its requests to the host and waits to be answered.
#[derive(Debug, Default)]
pub struct StepTransport {
    origin: String,
    // Mutexes rather than cells, so that one implementation compiles for both
    // the browser, where there is one thread, and the native tests, where the
    // transport trait requires `Sync`. There is never contention: the driver
    // polls, the host answers, in lockstep.
    next_id: Mutex<u32>,
    pending: Mutex<Vec<HostRequest>>,
    responses: Mutex<BTreeMap<u32, Result<Vec<u8>, TransportError>>>,
}

impl StepTransport {
    /// Creates a transport for `origin`.
    pub fn new(origin: impl Into<String>) -> Self {
        Self {
            origin: origin.into(),
            next_id: Mutex::new(1),
            pending: Mutex::new(Vec::new()),
            responses: Mutex::new(BTreeMap::new()),
        }
    }

    /// Deposits the response to one outstanding request.
    pub fn deliver(&self, id: u32, response: Result<Vec<u8>, TransportError>) {
        self.responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, response);
    }

    /// Takes every request recorded since the last call.
    pub fn take_requests(&self) -> Vec<HostRequest> {
        core::mem::take(&mut *self.pending.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Waits until the host acknowledges an atomic local persistence action.
    pub async fn durable_write(
        &self,
        path: &'static str,
        body: Vec<u8>,
    ) -> Result<(), TransportError> {
        self.send(path, body).await.map(|_| ())
    }

    fn claim_id(&self) -> u32 {
        let mut next = self.next_id.lock().unwrap_or_else(PoisonError::into_inner);
        let responses = self
            .responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let id = *next;
            *next = next.wrapping_add(1).max(1);
            if !responses.contains_key(&id) && !pending.iter().any(|req| req.id == id) {
                return id;
            }
        }
    }
}

impl Transport for StepTransport {
    fn send<'a>(
        &'a self,
        path: &'a str,
        body: Vec<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        Box::pin(SendFuture {
            transport: self,
            request: Some((path.to_owned(), body)),
            id: None,
        })
    }

    fn profile(&self) -> NetworkProfile {
        // The browser reaches the origin however the page was loaded. This client
        // cannot know whether that was over Tor, so it claims nothing.
        NetworkProfile::Direct
    }

    fn origin(&self) -> &str {
        &self.origin
    }
}

struct SendFuture<'a> {
    transport: &'a StepTransport,
    request: Option<(String, Vec<u8>)>,
    id: Option<u32>,
}

impl Future for SendFuture<'_> {
    type Output = Result<Vec<u8>, TransportError>;

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(id) = this.id
            && let Some(response) = this
                .transport
                .responses
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&id)
        {
            return Poll::Ready(response);
        }
        if let Some((path, body)) = this.request.take() {
            let id = this.transport.claim_id();
            this.id = Some(id);
            this.transport
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(HostRequest { id, path, body });
        }
        Poll::Pending
    }
}

/// A single in-flight operation.
///
/// The operation owns its transport handle rather than borrowing one, so the
/// future inside it is `'static` and can be stored in a table across host calls.
pub struct Operation<T> {
    future: Pin<Box<dyn Future<Output = T>>>,
    transport: Arc<StepTransport>,
    finished: bool,
}

impl<T> core::fmt::Debug for Operation<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Operation")
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl<T> Operation<T> {
    /// Wraps a future that awaits nothing but `transport`.
    pub fn new(transport: Arc<StepTransport>, future: impl Future<Output = T> + 'static) -> Self {
        Self {
            future: Box::pin(future),
            transport,
            finished: false,
        }
    }

    /// Answers one outstanding request.
    pub fn respond(&self, id: u32, response: Result<Vec<u8>, TransportError>) {
        self.transport.deliver(id, response);
    }

    /// Advances the operation.
    ///
    /// Returns `None` when the operation has already finished, or when it went to
    /// sleep with nothing outstanding — which cannot happen for the operations
    /// this host runs, and is reported rather than waited on.
    pub fn step(&mut self) -> Option<Step<T>> {
        if self.finished {
            return None;
        }
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);
        match self.future.as_mut().poll(&mut context) {
            Poll::Ready(value) => {
                self.finished = true;
                Some(Step::Done(value))
            }
            Poll::Pending => {
                let requests = self.transport.take_requests();
                (!requests.is_empty()).then_some(Step::Requests(requests))
            }
        }
    }

    /// Whether the operation has produced its result.
    pub const fn is_finished(&self) -> bool {
        self.finished
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_future_that_makes_no_request_finishes_in_one_step() {
        let transport = Arc::new(StepTransport::new("https://drop.example"));
        let mut operation = Operation::new(transport, async { 7u32 });
        assert!(matches!(operation.step(), Some(Step::Done(7))));
        assert!(operation.is_finished());
        assert!(operation.step().is_none());
    }

    #[test]
    fn one_request_is_handed_out_and_its_response_resumes_the_future() {
        let transport = Arc::new(StepTransport::new("https://drop.example"));
        let inner = Arc::clone(&transport);
        let mut operation = Operation::new(transport, async move {
            let response = inner.send("/v10/object/fetch", vec![1, 2, 3]).await?;
            Ok::<_, TransportError>(response.len())
        });

        let Some(Step::Requests(requests)) = operation.step() else {
            panic!("expected a request");
        };
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].path, "/v10/object/fetch");
        assert_eq!(requests[0].body, vec![1, 2, 3]);

        operation.respond(requests[0].id, Ok(vec![0; 9]));
        let Some(Step::Done(Ok(length))) = operation.step() else {
            panic!("expected completion");
        };
        assert_eq!(length, 9);
    }

    #[test]
    fn several_requests_are_handed_out_in_order() {
        let transport = Arc::new(StepTransport::new("https://drop.example"));
        let inner = Arc::clone(&transport);
        let mut operation = Operation::new(transport, async move {
            let mut total = 0;
            for index in 0..3u8 {
                let response = inner.send("/v10/object/fetch", vec![index]).await?;
                total += response.len();
            }
            Ok::<_, TransportError>(total)
        });

        for index in 0..3u8 {
            let Some(Step::Requests(requests)) = operation.step() else {
                panic!("expected request {index}");
            };
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].body, vec![index]);
            operation.respond(requests[0].id, Ok(vec![0; usize::from(index) + 1]));
        }
        let Some(Step::Done(Ok(total))) = operation.step() else {
            panic!("expected completion");
        };
        assert_eq!(total, 6);
    }

    #[test]
    fn a_transport_error_propagates_to_the_operation() {
        let transport = Arc::new(StepTransport::new("https://drop.example"));
        let inner = Arc::clone(&transport);
        let mut operation = Operation::new(transport, async move {
            inner.send("/v10/object/fetch", Vec::new()).await
        });
        let Some(Step::Requests(requests)) = operation.step() else {
            panic!("expected a request");
        };
        operation.respond(requests[0].id, Err(TransportError::Status(503)));
        let Some(Step::Done(result)) = operation.step() else {
            panic!("expected completion");
        };
        assert_eq!(result, Err(TransportError::Status(503)));
    }

    /// Several requests may be outstanding at once, which is what makes a
    /// thousands-of-probes Shelf recovery finish in a browser.
    #[test]
    fn a_batch_is_handed_out_together_and_answered_in_any_order() {
        let transport = Arc::new(StepTransport::new("https://drop.example"));
        let inner = Arc::clone(&transport);
        let mut operation = Operation::new(transport, async move {
            let probes = (0..4u8)
                .map(|index| {
                    let transport = &inner;
                    async move { transport.send("/v10/object/fetch", vec![index]).await }
                })
                .collect();
            fubix_client::join::join_all(probes).await
        });

        let Some(Step::Requests(requests)) = operation.step() else {
            panic!("expected a batch");
        };
        assert_eq!(
            requests.len(),
            4,
            "all four probes must be offered together"
        );

        // Answered out of order, and each future still gets its own response.
        for request in requests.iter().rev() {
            operation.respond(request.id, Ok(vec![request.body[0]; 1]));
        }
        let Some(Step::Done(results)) = operation.step() else {
            panic!("expected completion");
        };
        for (index, result) in results.iter().enumerate() {
            let expected = u8::try_from(index).unwrap();
            assert_eq!(result.as_deref(), Ok(&[expected][..]));
        }
    }

    /// A future that sleeps on something this host cannot supply is a bug, and is
    /// reported as one rather than silently hanging.
    #[test]
    fn a_stall_without_a_request_is_reported() {
        struct NeverReady;
        impl Future for NeverReady {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
                Poll::Pending
            }
        }
        let transport = Arc::new(StepTransport::new("https://drop.example"));
        let mut operation = Operation::new(transport, NeverReady);
        assert!(operation.step().is_none());
        assert!(!operation.is_finished());
    }
}

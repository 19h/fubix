# Protocol v10 post-review corrections

The supplied corrected tree changed CI and added an abstract model, but its own
source-correction report marked the native implementation and regression checks
as `FAIL`. Integration therefore applies the CI correction and independently
closes the source findings rather than treating the proposed tree as sufficient.

- `.github/workflows/security.yml` now executes and compares the v10 executable
  and false-rejection models; every stale v9 artifact label is now v10.
- `.github/workflows/fubix-v10-journal-model.yml` independently runs the focused
  journal model with an immutable checkout action.
- `formal/fubix_v10_false_rejection_journal_model.py` covers false `Conflict`,
  false `Accepted`, every other post-send outcome, exact predecessor replay,
  proved descendants, forks, authority attenuation, and the browser durability
  boundary.
- Native integration tests commit a Head CAS and replace its response with every
  protocol rejection code, then require the exact journal to reconcile it.
- Reconciliation authenticates the journal request with its retained authority
  but opens and returns the Drop using the caller-provided capability.
- Browser state is staged, host-persisted, and committed in memory in that order;
  failed prepare, Shelf, and journal-clear acknowledgements are regression-tested.
- The browser host uses an IndexedDB read-write transaction and acknowledges only
  its `complete` event, requesting strict durability where the browser supports it.

The original lower-case review artifacts and their manifest hashes remain
unchanged as provenance evidence.

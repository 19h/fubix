/*
 * Cross-tab durable writer protocol for the browser client.
 *
 * Web Locks provides exclusion when available. IndexedDB supplies the
 * authoritative monotonic fence in every browser: acquisition increments the
 * fence, heartbeats renew its bounded lease, and every durable mutation checks
 * and renews the same fence in the transaction that changes sealed state.
 */

export const STORAGE_DATABASE = "fubix-state-v10";
export const STORAGE_OBJECT_STORE = "sealed-state";
export const STORAGE_SHELF = "fubix.shelf.v10";
export const STORAGE_MUTATIONS = "fubix.mutations.v10";
export const STORAGE_DESTRUCTIVE = "fubix.destructive.v10";
export const STORAGE_FENCE = "fubix.writer-fence.v10";

const WRITER_LOCK = "fubix.writer.v10";
const LEASE_MILLISECONDS = 30_000;
const HEARTBEAT_MILLISECONDS = 8_000;

let databasePromise = null;

function database() {
  if (databasePromise) return databasePromise;
  databasePromise = new Promise((resolve, reject) => {
    const request = indexedDB.open(STORAGE_DATABASE, 1);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains(STORAGE_OBJECT_STORE)) {
        request.result.createObjectStore(STORAGE_OBJECT_STORE);
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("IndexedDB open failed"));
    request.onblocked = () => reject(new Error("IndexedDB upgrade was blocked"));
  });
  return databasePromise;
}

function readWrite(db) {
  try {
    return db.transaction(STORAGE_OBJECT_STORE, "readwrite", { durability: "strict" });
  } catch {
    return db.transaction(STORAGE_OBJECT_STORE, "readwrite");
  }
}

function ownerId() {
  if (typeof crypto.randomUUID === "function") return crypto.randomUUID();
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function fenceRecord(value) {
  if (value === undefined) return { revision: 0, owner: null, expiresAt: 0 };
  const validOwner = value && (value.owner === null || typeof value.owner === "string");
  const validRevision = value && Number.isSafeInteger(value.revision) && value.revision >= 0;
  const validExpiry = value && Number.isSafeInteger(value.expiresAt) && value.expiresAt >= 0;
  const validState = value && (value.owner === null ? value.expiresAt === 0 : value.owner.length > 0);
  if (!validOwner || !validRevision || !validExpiry || !validState) {
    throw new Error("browser writer fence record is malformed");
  }
  return value;
}

function abort(transaction, failure, error) {
  failure.value = error instanceof Error ? error : new Error(String(error));
  try {
    transaction.abort();
  } catch {
    /* The transaction already reached its terminal state. */
  }
}

async function acquireFence(owner) {
  const db = await database();
  return new Promise((resolve, reject) => {
    const transaction = readWrite(db);
    const store = transaction.objectStore(STORAGE_OBJECT_STORE);
    const failure = { value: null };
    let acquired = null;
    const request = store.get(STORAGE_FENCE);
    request.onsuccess = () => {
      let current;
      try {
        current = fenceRecord(request.result);
      } catch (error) {
        abort(transaction, failure, error);
        return;
      }
      if (current.owner && current.owner !== owner && current.expiresAt > Date.now()) {
        abort(transaction, failure, new Error("another browser tab holds the durable writer lease"));
        return;
      }
      const revision = current.revision + 1;
      if (!Number.isSafeInteger(revision)) {
        abort(transaction, failure, new Error("browser writer fence counter exhausted"));
        return;
      }
      acquired = { revision, owner, expiresAt: Date.now() + LEASE_MILLISECONDS };
      store.put(acquired, STORAGE_FENCE);
    };
    request.onerror = () => abort(transaction, failure, request.error);
    transaction.oncomplete = () => resolve(acquired);
    transaction.onabort = () =>
      reject(failure.value ?? transaction.error ?? new Error("writer fence acquisition aborted"));
    transaction.onerror = () => {
      /* The abort event is authoritative. */
    };
  });
}

async function mutateFence(lease, change) {
  const db = await database();
  return new Promise((resolve, reject) => {
    const transaction = readWrite(db);
    const store = transaction.objectStore(STORAGE_OBJECT_STORE);
    const failure = { value: null };
    const request = store.get(STORAGE_FENCE);
    request.onsuccess = () => {
      let current;
      try {
        current = fenceRecord(request.result);
      } catch (error) {
        abort(transaction, failure, error);
        return;
      }
      if (
        current.owner !== lease.owner ||
        current.revision !== lease.revision ||
        current.expiresAt <= Date.now()
      ) {
        abort(transaction, failure, new Error("stale browser writer was fenced out"));
        return;
      }
      try {
        change(store);
        store.put(
          { ...current, expiresAt: Date.now() + LEASE_MILLISECONDS },
          STORAGE_FENCE,
        );
      } catch (error) {
        abort(transaction, failure, error);
      }
    };
    request.onerror = () => abort(transaction, failure, request.error);
    transaction.oncomplete = () => resolve();
    transaction.onabort = () =>
      reject(failure.value ?? transaction.error ?? new Error("durable transaction aborted"));
    transaction.onerror = () => {
      /* The abort event is authoritative. */
    };
  });
}

async function releaseFence(lease) {
  const db = await database();
  return new Promise((resolve, reject) => {
    const transaction = readWrite(db);
    const store = transaction.objectStore(STORAGE_OBJECT_STORE);
    const failure = { value: null };
    const request = store.get(STORAGE_FENCE);
    request.onsuccess = () => {
      let current;
      try {
        current = fenceRecord(request.result);
      } catch (error) {
        abort(transaction, failure, error);
        return;
      }
      if (current.owner === lease.owner && current.revision === lease.revision) {
        store.put({ revision: current.revision, owner: null, expiresAt: 0 }, STORAGE_FENCE);
      }
    };
    request.onerror = () => abort(transaction, failure, request.error);
    transaction.oncomplete = () => resolve();
    transaction.onabort = () =>
      reject(
        failure.value ?? transaction.error ?? request.error ?? new Error("writer fence release aborted"),
      );
    transaction.onerror = () => {
      /* The abort event is authoritative. */
    };
  });
}

class WriterLease {
  constructor(record) {
    this.owner = record.owner;
    this.revision = record.revision;
    this.lost = null;
    this.heartbeat = null;
    this.renewing = false;
  }

  start() {
    this.heartbeat = setInterval(() => {
      if (this.renewing || this.lost) return;
      this.renewing = true;
      mutateFence(this, () => {})
        .catch((error) => {
          this.lost = error;
        })
        .finally(() => {
          this.renewing = false;
        });
    }, HEARTBEAT_MILLISECONDS);
  }

  async assertActive() {
    if (this.lost) throw this.lost;
    await mutateFence(this, () => {});
    if (this.lost) throw this.lost;
  }

  stop() {
    if (this.heartbeat !== null) clearInterval(this.heartbeat);
    this.heartbeat = null;
  }
}

export async function withExclusiveWriter(action) {
  const execute = async () => {
    const lease = new WriterLease(await acquireFence(ownerId()));
    lease.start();
    try {
      return await action(lease);
    } finally {
      lease.stop();
      await releaseFence(lease);
    }
  };
  if (navigator.locks && typeof navigator.locks.request === "function") {
    return navigator.locks.request(WRITER_LOCK, { mode: "exclusive" }, execute);
  }
  return execute();
}

export async function durableStore(key, value, lease) {
  if (!lease) throw new Error("durable browser write has no writer lease");
  await mutateFence(lease, (store) => store.put(value, key));
}

export async function durableRemove(key, lease) {
  if (!lease) throw new Error("durable browser removal has no writer lease");
  await mutateFence(lease, (store) => store.delete(key));
}

export async function durableLoad(key) {
  const db = await database();
  return new Promise((resolve, reject) => {
    const transaction = db.transaction(STORAGE_OBJECT_STORE, "readonly");
    const request = transaction.objectStore(STORAGE_OBJECT_STORE).get(key);
    let value = null;
    request.onsuccess = () => {
      value = request.result ?? null;
    };
    transaction.oncomplete = () => resolve(value);
    transaction.onabort = () =>
      reject(transaction.error ?? new Error("IndexedDB read transaction aborted"));
    transaction.onerror = () => {
      /* The abort event is authoritative. */
    };
  });
}

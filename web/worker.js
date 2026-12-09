/*
 * fubix — dedicated Web Worker engine host.
 *
 * Runs the WebAssembly protocol engine, PoW mining, cryptography, and
 * `fetch()` I/O off the main UI thread. Durable IndexedDB writes are delegated
 * back to the main thread's fenced writer lease so cross-tab serialization and
 * transaction-complete durability remain authoritative.
 */

const WASM_URL = "./fubix_web.wasm";
const EXPECTED_ABI_VERSION = 1;
const RANDOM_CHUNK_LIMIT = 65_536;
const FETCH_TIMEOUT_MS = 30_000;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: false });

let wasm = null;
let engineHandle = 0;

let nextDurableId = 1;
const pendingDurable = new Map();
let activeAbort = null;

function mem() {
  return new Uint8Array(wasm.memory.buffer);
}

function withBytes(bytes, fn, wipe = false) {
  if (!bytes || bytes.length === 0) return fn(0, 0);
  const pointer = wasm.fubix_alloc(bytes.length) >>> 0;
  if (pointer === 0) throw new Error("the engine is out of memory");
  mem().set(bytes, pointer);
  try {
    return fn(pointer, bytes.length);
  } finally {
    wasm.fubix_free(pointer, bytes.length);
    if (wipe) bytes.fill(0);
  }
}

function withText(text, fn, wipe = false) {
  const bytes = encoder.encode(text);
  return withBytes(bytes, fn, wipe);
}

function takeBuffer(pointer) {
  const ptr = pointer >>> 0;
  if (ptr === 0) return null;
  const view = new DataView(wasm.memory.buffer);
  const length = view.getUint32(ptr, true);
  const payload = mem().slice(ptr + 4, ptr + 4 + length);
  wasm.fubix_free(ptr, length + 4);
  return payload;
}

function takeText(pointer) {
  const bytes = takeBuffer(pointer);
  if (bytes === null) return null;
  try {
    return decoder.decode(bytes);
  } finally {
    bytes.fill(0);
  }
}

function takeJson(pointer) {
  const text = takeText(pointer);
  return text === null ? null : JSON.parse(text);
}

function base64urlDecode(text) {
  const padded = text.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

async function instantiateWasm() {
  const imports = {
    fubix: {
      /*
       * The engine's only import. Chunked at 64 KiB so requests above the
       * WebCrypto per-call quota succeed without throwing QuotaExceededError.
       */
      host_random(pointer, length) {
        const ptr = pointer >>> 0;
        const total = length >>> 0;
        try {
          let offset = 0;
          while (offset < total) {
            const chunk = Math.min(RANDOM_CHUNK_LIMIT, total - offset);
            crypto.getRandomValues(new Uint8Array(wasm.memory.buffer, ptr + offset, chunk));
            offset += chunk;
          }
          return 0;
        } catch {
          return 1;
        }
      },
    },
  };

  let instantiated;
  const response = await fetch(WASM_URL, { cache: "no-store" });
  if (!response.ok) {
    throw new Error(`failed to fetch WebAssembly engine (HTTP ${response.status})`);
  }
  if (typeof WebAssembly.instantiateStreaming === "function") {
    try {
      instantiated = await WebAssembly.instantiateStreaming(response.clone(), imports);
    } catch {
      instantiated = await WebAssembly.instantiate(await response.arrayBuffer(), imports);
    }
  } else {
    instantiated = await WebAssembly.instantiate(await response.arrayBuffer(), imports);
  }
  wasm = instantiated.instance.exports;

  const version = typeof wasm.fubix_abi_version === "function" ? wasm.fubix_abi_version() >>> 0 : 0;
  if (version !== EXPECTED_ABI_VERSION) {
    wasm = null;
    throw new Error(
      `incompatible WebAssembly engine ABI version ${version} (expected ${EXPECTED_ABI_VERSION})`,
    );
  }
}

function requireEngine() {
  if (!wasm || engineHandle === 0) {
    throw new Error("the engine is not initialized");
  }
}

function syncClock(nowSecs) {
  wasm.fubix_engine_set_time(engineHandle, BigInt(nowSecs));
}

function callDurable(op, body = null) {
  return new Promise((resolve, reject) => {
    const reqId = nextDurableId;
    nextDurableId += 1;
    pendingDurable.set(reqId, { resolve, reject });
    self.postMessage({ kind: "durable", reqId, op, body });
  });
}

let serviceOrigin = self.location.origin;
const witnessUrls = new Map();
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;

async function readFrame(response) {
  if (!response.body) throw new Error("missing response body");
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    if (Number(response.headers.get("content-length")) > MAX_RESPONSE_BYTES) {
      throw new Error("oversized response");
    }
    for (;;) {
      const {value, done} = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_RESPONSE_BYTES) throw new Error("oversized response");
      chunks.push(value);
    }
  } catch (error) {
    await reader.cancel();
    throw error;
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  return bytes;
}

async function performHttpRequest(path, body, signal) {
  const timeout = typeof AbortSignal.timeout === "function"
    ? AbortSignal.timeout(FETCH_TIMEOUT_MS)
    : null;
  let combined = signal;
  if (timeout && signal && typeof AbortSignal.any === "function") {
    combined = AbortSignal.any([signal, timeout]);
  } else if (timeout && !signal) {
    combined = timeout;
  }
  try {
    let url = witnessUrls.get(path);
    if (!url) {
      url = new URL(path, serviceOrigin);
      if (url.origin !== serviceOrigin || !url.pathname.startsWith("/v10/")) throw new Error("invalid API destination");
    }
    const response = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/octet-stream" },
      body,
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      redirect: "error",
      signal: combined,
    });
    if (!response.ok) return { status: response.status, body: new Uint8Array(0) };
    return { status: 1, body: await readFrame(response) };
  } catch {
    return { status: 2, body: new Uint8Array(0) };
  }
}

function buildDocument(docSpec) {
  const doc = wasm.fubix_doc_new() >>> 0;
  if (doc === 0) throw new Error("the engine could not allocate a document");
  try {
    const titleOk = withText(docSpec.title ?? "", (pointer, length) =>
      wasm.fubix_doc_title(doc, pointer, length),
    );
    if (titleOk !== 1) throw new Error("the engine rejected the document title");
    for (const file of docSpec.files) {
      const name = encoder.encode(file.name || "file.txt");
      const label = encoder.encode(file.label ?? "");
      const content =
        file.bytes instanceof Uint8Array
          ? file.bytes
          : encoder.encode(file.text ?? "");
      const ok = withBytes(name, (namePointer, nameLength) =>
        withBytes(label, (labelPointer, labelLength) =>
          withBytes(content, (contentPointer, contentLength) =>
            wasm.fubix_doc_file(
              doc,
              namePointer,
              nameLength,
              file.kind >>> 0,
              labelPointer,
              labelLength,
              contentPointer,
              contentLength,
            ),
          ),
        ),
      );
      if (ok !== 1) {
        throw new Error(`the engine rejected file "${file.name}"`);
      }
    }
    return doc;
  } catch (error) {
    wasm.fubix_doc_free(doc);
    throw error;
  }
}

function startOperation(op, args) {
  switch (op) {
    case "create": {
      const doc = buildDocument(args.document);
      const handle =
        wasm.fubix_op_create(
          engineHandle,
          doc,
          BigInt(args.ttlSecs),
          (args.attribution ?? 0) >>> 0,
        ) >>> 0;
      if (handle === 0) wasm.fubix_doc_free(doc);
      return handle;
    }
    case "witness":
      return withText(args.link, (p, n) => wasm.fubix_op_witness(engineHandle, p, n) >>> 0, true);
    case "open":
      return withText(
        args.link,
        (pointer, length) => wasm.fubix_op_open(engineHandle, pointer, length) >>> 0,
        true,
      );
    case "edit": {
      const doc = buildDocument(args.document);
      const handle = withText(
        args.link,
        (pointer, length) => wasm.fubix_op_edit(engineHandle, pointer, length, doc) >>> 0,
        true,
      );
      if (handle === 0) wasm.fubix_doc_free(doc);
      return handle;
    }
    case "grantInstall":
      return withText(
        args.link,
        (linkPtr, linkLen) =>
          withText(
            args.token,
            (tokenPtr, tokenLen) =>
              wasm.fubix_op_grant_install(engineHandle, linkPtr, linkLen, tokenPtr, tokenLen) >>> 0,
            true,
          ),
        true,
      );
    case "compactHistory":
      return withText(
        args.link,
        (pointer, length) => wasm.fubix_op_compact_history(engineHandle, pointer, length) >>> 0,
        true,
      );
    case "remove":
      return withText(
        args.link,
        (pointer, length) => wasm.fubix_op_remove(engineHandle, pointer, length) >>> 0,
        true,
      );
    case "recover":
      return wasm.fubix_op_recover(engineHandle) >>> 0;
    case "publish":
      return wasm.fubix_op_publish(engineHandle) >>> 0;
    default:
      throw new Error(`unknown operation: ${op}`);
  }
}

async function runOperation({ nowSecs, op, args, requireLease = true }) {
  requireEngine();
  syncClock(nowSecs);
  const operation = startOperation(op, args);
  if (operation === 0) {
    const message = takeText(wasm.fubix_take_error()) ?? "the engine refused the request";
    throw new Error(message);
  }

  const controller = new AbortController();
  activeAbort = controller;
  try {
    for (let step = 0; step < 100_000; step += 1) {
      if (controller.signal.aborted) {
        throw new Error("the operation was cancelled");
      }
      const reply = takeJson(wasm.fubix_op_poll(engineHandle, operation));
      if (!reply) throw new Error("the engine returned nothing");
      if (reply.state === "done") return reply;
      if (reply.state === "error") throw new Error(reply.message);

      if (requireLease) {
        await callDurable("assertActive");
      }

      await Promise.all(
        reply.requests.map(async (item) => {
          if (item.path.startsWith("fubix-local:")) {
            await callDurable(item.path, item.body);
            wasm.fubix_op_respond(operation, item.id >>> 0, 1, 0, 0);
            return;
          }
          const outcome = await performHttpRequest(
            item.path,
            base64urlDecode(item.body),
            controller.signal,
          );
          withBytes(outcome.body, (pointer, length) =>
            wasm.fubix_op_respond(operation, item.id >>> 0, outcome.status >>> 0, pointer, length),
          );
        }),
      );
    }
    throw new Error("the operation did not finish");
  } finally {
    if (activeAbort === controller) activeAbort = null;
    wasm.fubix_op_free(operation);
  }
}

async function handleCall(method, params) {
  switch (method) {
    case "init": {
      serviceOrigin = params.origin;
      if (!wasm) await instantiateWasm();
      if (engineHandle !== 0) {
        wasm.fubix_engine_free(engineHandle);
        engineHandle = 0;
      }
      engineHandle = withText(params.origin, (pointer, length) =>
        wasm.fubix_engine_new(pointer, length, BigInt(params.nowSecs)) >>> 0,
      );
      if (engineHandle === 0) {
        const message = takeText(wasm.fubix_take_error()) ?? "the engine would not start";
        throw new Error(message);
      }
      witnessUrls.clear();
      if (["chrome-extension:", "moz-extension:"].includes(self.location.protocol)) {
        const operators = params.witnessOperators;
        if (!Array.isArray(operators) || operators.length !== 2) throw new Error("Two witness pins required.");
        const hosts = new Set([new URL(serviceOrigin).hostname]);
        const keys = [];
        for (const {origin, pubkey} of operators) {
          const endpoint = new URL(origin);
          if (endpoint.protocol !== "https:" || endpoint.origin !== origin || hosts.has(endpoint.hostname) ||
              !/^[0-9a-f]{64}$/.test(pubkey)) throw new Error("Invalid witness configuration.");
          hosts.add(endpoint.hostname);
          witnessUrls.set("fubix-witness:" + pubkey, new URL("/v10/witness/submit", origin));
          witnessUrls.set("fubix-witness-range:" + pubkey, new URL("/v10/witness/range", origin));
          keys.push(...pubkey.match(/../g).map(pair => parseInt(pair, 16)));
        }
        if (witnessUrls.size !== 4 || !withBytes(Uint8Array.from(keys),
            (p, n) => wasm.fubix_set_witnesses(engineHandle, p, n))) throw new Error("Invalid witness pins.");
      } else if (serviceOrigin !== self.location.origin) {
        throw new Error("Unexpected service origin.");
      }
      const honesty = takeJson(wasm.fubix_honesty_statement());
      const identity = takeJson(wasm.fubix_identity_json(engineHandle));
      const shelf = takeJson(wasm.fubix_shelf_json(engineHandle));
      return { value: { honesty, identity, shelf } };
    }
    case "identityJson": {
      requireEngine();
      return { value: takeJson(wasm.fubix_identity_json(engineHandle)) };
    }
    case "shelfJson": {
      requireEngine();
      if (typeof params?.nowSecs === "number") syncClock(params.nowSecs);
      return { value: takeJson(wasm.fubix_shelf_json(engineHandle)) };
    }
    case "identityGenerate": {
      requireEngine();
      const text = takeJson(wasm.fubix_identity_generate(engineHandle));
      const identity = takeJson(wasm.fubix_identity_json(engineHandle));
      const shelf = takeJson(wasm.fubix_shelf_json(engineHandle));
      return { value: { text, identity, shelf } };
    }
    case "identityImportChecked": {
      requireEngine();
      const shelfBytes = params.shelf ? base64urlDecode(params.shelf) : new Uint8Array(0);
      const mutBytes = params.mutations ? base64urlDecode(params.mutations) : new Uint8Array(0);
      const destBytes = params.destructive ? base64urlDecode(params.destructive) : new Uint8Array(0);
      const result = withText(
        params.text,
        (tPtr, tLen) =>
          withBytes(shelfBytes, (sPtr, sLen) =>
            withBytes(mutBytes, (mPtr, mLen) =>
              withBytes(destBytes, (dPtr, dLen) =>
                takeJson(
                  wasm.fubix_identity_import_checked(
                    engineHandle,
                    tPtr,
                    tLen,
                    sPtr,
                    sLen,
                    mPtr,
                    mLen,
                    dPtr,
                    dLen,
                  ),
                ),
              ),
            ),
          ),
        true,
      );
      if (!result || result.state === "error") {
        return { value: { ok: false, message: result ? result.message : "That is not a Recovery Key." } };
      }
      const identity = takeJson(wasm.fubix_identity_json(engineHandle));
      const shelf = takeJson(wasm.fubix_shelf_json(engineHandle));
      return { value: { ok: true, identity, shelf } };
    }
    case "identityReveal": {
      requireEngine();
      return { value: takeJson(wasm.fubix_identity_reveal(engineHandle)) };
    }
    case "identityForget": {
      requireEngine();
      takeJson(wasm.fubix_identity_forget(engineHandle));
      return {
        value: {
          identity: takeJson(wasm.fubix_identity_json(engineHandle)),
          shelf: takeJson(wasm.fubix_shelf_json(engineHandle)),
        },
      };
    }
    case "persistentStateReset": {
      requireEngine();
      return { value: wasm.fubix_persistent_state_reset(engineHandle) === 1 };
    }
    case "shelfExport": {
      requireEngine();
      const bytes = takeBuffer(wasm.fubix_shelf_export(engineHandle));
      return bytes ? { value: bytes, transfer: [bytes.buffer] } : { value: null };
    }
    case "shelfImport": {
      requireEngine();
      const bytes = params.bytes instanceof Uint8Array ? params.bytes : base64urlDecode(params.base64url);
      const result = withBytes(bytes, (pointer, length) =>
        takeJson(wasm.fubix_shelf_import(engineHandle, pointer, length)),
      );
      return { value: result };
    }
    case "shelfImportBackup": {
      requireEngine();
      const result = withBytes(params.bytes, (pointer, length) =>
        takeJson(wasm.fubix_shelf_import_backup(engineHandle, pointer, length)),
      );
      return { value: result };
    }
    case "mutationsImport": {
      requireEngine();
      const bytes = base64urlDecode(params.base64url);
      const result = withBytes(bytes, (pointer, length) =>
        takeJson(wasm.fubix_mutations_import(engineHandle, pointer, length)),
      );
      return { value: result };
    }
    case "destructiveImport": {
      requireEngine();
      const bytes = base64urlDecode(params.base64url);
      const result = withBytes(bytes, (pointer, length) =>
        takeJson(wasm.fubix_destructive_import(engineHandle, pointer, length)),
      );
      return { value: result };
    }
    case "capabilityJson": {
      requireEngine();
      const result = withText(
        params.link,
        (pointer, length) => takeJson(wasm.fubix_capability_json(engineHandle, pointer, length)),
        true,
      );
      return { value: result };
    }
    case "dropFileBytes": {
      requireEngine();
      const bytes = takeBuffer(wasm.fubix_drop_file_bytes(engineHandle, params.index >>> 0));
      return bytes ? { value: bytes, transfer: [bytes.buffer] } : { value: null };
    }
    case "runOp": {
      const value = await runOperation(params);
      return { value };
    }
    case "cancel": {
      if (activeAbort) activeAbort.abort();
      return { value: true };
    }
    default:
      throw new Error(`unknown worker method: ${method}`);
  }
}

self.addEventListener("message", async (event) => {
  const message = event.data;
  if (!message || typeof message !== "object") return;

  if (message.kind === "durableReply") {
    const entry = pendingDurable.get(message.reqId);
    if (!entry) return;
    pendingDurable.delete(message.reqId);
    if (message.ok) entry.resolve();
    else entry.reject(new Error(message.error ?? "durable browser write failed"));
    return;
  }

  if (message.kind === "call") {
    try {
      const { value, transfer } = await handleCall(message.method, message.params ?? {});
      self.postMessage({ kind: "reply", id: message.id, ok: true, value }, transfer ?? []);
    } catch (error) {
      self.postMessage({
        kind: "reply",
        id: message.id,
        ok: false,
        error: String(error?.message ?? error),
      });
    }
  }
});

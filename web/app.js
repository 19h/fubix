/*
 * fubix — the browser host.
 *
 * This file does three things: it fetches, it paints, and it moves bytes between
 * the two. It holds no key, parses no protocol object, verifies nothing, and
 * decides nothing. Every one of those happens inside the WebAssembly engine,
 * which is the same Rust that the native client and the service run.
 *
 * The engine imports exactly one function from this host — a cryptographic
 * random source — and exports a handful that take and return length-prefixed
 * buffers. That is the whole interface.
 *
 * Constraints this file works under, and why:
 *
 *   - No innerHTML, ever. The page is served with `require-trusted-types-for
 *     'script'`, and §19.3 requires that plain text render as text nodes. Both
 *     point at the same discipline: build DOM, never parse strings into it.
 *   - No third-party origin, no remote font, no analytics (§19.1, NFR-02).
 *   - The URL fragment is scrubbed the instant it is parsed (§10.3, R-URL-01).
 *   - Nothing this host stores is plaintext: the Shelf and exact mutation
 *     journal go to transaction-acknowledged IndexedDB, sealed by the engine.
 *     Recovery Keys are session-memory only.
 */

const WASM_URL = "./fubix_web.wasm";
const STORAGE_SHELF = "fubix.shelf.v10";
const STORAGE_MUTATIONS = "fubix.mutations.v10";
const STORAGE_DATABASE = "fubix-state-v10";
const STORAGE_OBJECT_STORE = "sealed-state";
const LEGACY_PLAINTEXT_KEY = "fubix.recovery.v2";
const FRAGMENT_PREFIX = "v10/";

/* ------------------------------------------------------------------ engine */

let wasm = null;

/** Linear memory, re-read on every access because a wasm call may grow it. */
function mem() {
  return new Uint8Array(wasm.memory.buffer);
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: false });

/** Runs `fn(pointer, length)` over a copy of `bytes` inside wasm memory. */
function withBytes(bytes, fn) {
  if (bytes.length === 0) return fn(0, 0);
  const pointer = wasm.fubix_alloc(bytes.length);
  if (pointer === 0) throw new Error("the engine is out of memory");
  mem().set(bytes, pointer);
  try {
    return fn(pointer, bytes.length);
  } finally {
    wasm.fubix_free(pointer, bytes.length);
  }
}

const withText = (text, fn) => withBytes(encoder.encode(text), fn);

/** Copies and frees a `[u32 length][payload]` buffer returned by the engine. */
function takeBuffer(pointer) {
  if (pointer === 0) return null;
  const view = new DataView(wasm.memory.buffer);
  const length = view.getUint32(pointer, true);
  const payload = mem().slice(pointer + 4, pointer + 4 + length);
  wasm.fubix_free(pointer, length + 4);
  return payload;
}

const takeText = (pointer) => {
  const bytes = takeBuffer(pointer);
  return bytes === null ? null : decoder.decode(bytes);
};

const takeJson = (pointer) => {
  const text = takeText(pointer);
  return text === null ? null : JSON.parse(text);
};

async function loadEngine() {
  const imports = {
    fubix: {
      /*
       * The engine's only import. Assumption A-03 — that the Recovery Key
       * carries 256 CSPRNG bits — rests entirely on this function, so it is
       * `crypto.getRandomValues` and nothing else. If it is unavailable the
       * engine is told, and it refuses to create keys rather than inventing
       * them.
       */
      host_random(pointer, length) {
        try {
          crypto.getRandomValues(new Uint8Array(wasm.memory.buffer, pointer, length));
          return 0;
        } catch {
          return 1;
        }
      },
    },
  };

  const response = await fetch(WASM_URL, { cache: "no-store" });
  const module = await WebAssembly.instantiate(await response.arrayBuffer(), imports);
  wasm = module.instance.exports;
}

/* ------------------------------------------------------------------- state */

const state = {
  engine: 0,
  route: "new",
  link: null,
  drop: null,
  shelf: null,
  identity: null,
  busy: false,
  mode: "edit",
  files: [{ name: "paste.txt", kind: 0, label: "", text: "" }],
  active: 0,
  title: "",
  ttlDays: 30,
};

const now = () => Math.floor(Date.now() / 1000);

function syncClock() {
  wasm.fubix_engine_set_time(state.engine, BigInt(now()));
}

/* ------------------------------------------------- driving one operation */

/**
 * Runs an engine operation to completion, performing the requests it asks for.
 *
 * The engine is a state machine: each poll either hands back a request or the
 * result. This loop is the entire network stack of the browser client.
 */
async function run(startOperation) {
  syncClock();
  const operation = startOperation();
  if (operation === 0) {
    const message = takeText(wasm.fubix_take_error()) ?? "the engine refused the request";
    throw new Error(message);
  }

  try {
    for (let step = 0; step < 100000; step += 1) {
      const reply = takeJson(wasm.fubix_op_poll(state.engine, operation));
      if (!reply) throw new Error("the engine returned nothing");
      if (reply.state === "done") return reply;
      if (reply.state === "error") throw new Error(reply.message);

      /*
       * The engine hands out a batch of independent requests. Performing them
       * together is what makes a Shelf recovery — thousands of probes — finish
       * in a browser rather than a minute later.
       */
      await Promise.all(
        reply.requests.map(async (item) => {
          if (item.path === "fubix-local:durable-shelf") {
            await durableStore(STORAGE_SHELF, item.body);
            wasm.fubix_op_respond(operation, item.id, 1, 0, 0);
            return;
          }
          if (item.path === "fubix-local:durable-mutations") {
            await durableStore(STORAGE_MUTATIONS, item.body);
            wasm.fubix_op_respond(operation, item.id, 1, 0, 0);
            return;
          }
          if (item.path === "fubix-local:clear-mutations") {
            await durableRemove(STORAGE_MUTATIONS);
            wasm.fubix_op_respond(operation, item.id, 1, 0, 0);
            return;
          }
          const outcome = await request(item.path, base64urlDecode(item.body));
          withBytes(outcome.body, (pointer, length) =>
            wasm.fubix_op_respond(operation, item.id, outcome.status, pointer, length),
          );
        }),
      );
    }
    throw new Error("the operation did not finish");
  } finally {
    wasm.fubix_op_free(operation);
  }
}

/** Performs one padded request. */
async function request(path, body) {
  try {
    const response = await fetch(path, {
      method: "POST",
      headers: { "content-type": "application/octet-stream" },
      body,
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      redirect: "error",
    });
    if (!response.ok) return { status: response.status, body: new Uint8Array(0) };
    return { status: 1, body: new Uint8Array(await response.arrayBuffer()) };
  } catch {
    return { status: 2, body: new Uint8Array(0) };
  }
}

function base64urlDecode(text) {
  const padded = text.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

function base64urlEncode(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/* ------------------------------------------------------------ persistence */

/**
 * IndexedDB holds ciphertext and nothing else.  A host acknowledgement is sent
 * back to the engine only from the transaction's `complete` event; queuing an
 * IDB request or resolving an earlier callback is not the durability boundary.
 *
 * §9 is clear that a root-enabled device is the highest-consequence persistence
 * level, so remembering the Recovery Key is off by default and the consequence
 * is stated where the choice is made. Sealing the Shelf does not defend against
 * code this origin serves — §5.1.3 — and is still worth doing for every other
 * way a browser leaks.
 */
let stateDatabasePromise = null;

function stateDatabase() {
  if (stateDatabasePromise) return stateDatabasePromise;
  stateDatabasePromise = new Promise((resolve, reject) => {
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
  return stateDatabasePromise;
}

function durableTransaction(database, mutate) {
  return new Promise((resolve, reject) => {
    let transaction;
    try {
      transaction = database.transaction(STORAGE_OBJECT_STORE, "readwrite", {
        durability: "strict",
      });
    } catch {
      transaction = database.transaction(STORAGE_OBJECT_STORE, "readwrite");
    }
    transaction.oncomplete = () => resolve();
    transaction.onabort = () =>
      reject(transaction.error ?? new Error("IndexedDB transaction aborted"));
    transaction.onerror = () => {
      /* `abort` is the terminal event and carries the authoritative outcome. */
    };
    try {
      mutate(transaction.objectStore(STORAGE_OBJECT_STORE));
    } catch (error) {
      transaction.abort();
      reject(error);
    }
  });
}

async function durableStore(key, value) {
  const database = await stateDatabase();
  await durableTransaction(database, (store) => store.put(value, key));
}

async function durableRemove(key) {
  const database = await stateDatabase();
  await durableTransaction(database, (store) => store.delete(key));
}

async function durableLoad(key) {
  const database = await stateDatabase();
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(STORAGE_OBJECT_STORE, "readonly");
    const request = transaction.objectStore(STORAGE_OBJECT_STORE).get(key);
    let value = null;
    request.onsuccess = () => {
      value = request.result ?? null;
    };
    transaction.oncomplete = () => resolve(value);
    transaction.onabort = () =>
      reject(transaction.error ?? new Error("IndexedDB read transaction aborted"));
    transaction.onerror = () => {
      /* `abort` reports the terminal failure. */
    };
  });
}

async function loadWithLegacyFallback(key) {
  const stored = await durableLoad(key);
  if (stored !== null) return stored;
  const legacy = localStorage.getItem(key);
  if (legacy !== null) await durableStore(key, legacy);
  return legacy;
}

async function persistShelf() {
  const sealed = takeBuffer(wasm.fubix_shelf_export(state.engine));
  if (sealed) await durableStore(STORAGE_SHELF, base64urlEncode(sealed));
}

async function restoreShelf() {
  const stored = await loadWithLegacyFallback(STORAGE_SHELF);
  if (stored) {
    const bytes = base64urlDecode(stored);
    const result = withBytes(bytes, (pointer, length) =>
      takeJson(wasm.fubix_shelf_import(state.engine, pointer, length)),
    );
    if (result && result.state === "error") {
      /* §6.2.19: fail closed. The stored ciphertext is left exactly where it is. */
      toast("Stored Shelf state did not decrypt. It has been left untouched.", "warn");
    }
  }
  const pending = await loadWithLegacyFallback(STORAGE_MUTATIONS);
  if (pending) {
    const mutationBytes = base64urlDecode(pending);
    const mutationResult = withBytes(mutationBytes, (pointer, length) =>
      takeJson(wasm.fubix_mutations_import(state.engine, pointer, length)),
    );
    if (mutationResult && mutationResult.state === "error") {
      toast("Stored mutation recovery state did not decrypt. It has been left untouched.", "warn");
    }
  }
}

/* ------------------------------------------------------------------ views */

const el = (tag, className, text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
};

const byId = (id) => document.getElementById(id);
const clear = (node) => {
  while (node.firstChild) node.removeChild(node.firstChild);
  return node;
};

function toast(message, kind) {
  const node = byId("toast");
  node.textContent = message;
  node.dataset.kind = kind ?? "info";
  node.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => {
    node.hidden = true;
  }, kind === "error" ? 9000 : 5000);
}

function sheet(title, build) {
  byId("sheet-title").textContent = title;
  const body = clear(byId("sheet-body"));
  build(body);
  byId("overlay").hidden = false;
}

const closeSheet = () => {
  byId("overlay").hidden = true;
};

function field(parent, label, value, className) {
  const wrap = el("label", "field");
  wrap.appendChild(el("span", "field-label", label));
  const box = el("output", `field-value ${className ?? ""}`.trim(), value);
  wrap.appendChild(box);
  parent.appendChild(wrap);
  return box;
}

function note(parent, text, className) {
  parent.appendChild(el("p", `note ${className ?? ""}`.trim(), text));
}

function button(parent, label, onClick, className) {
  const node = el("button", `action ${className ?? ""}`.trim(), label);
  node.type = "button";
  node.addEventListener("click", onClick);
  parent.appendChild(node);
  return node;
}

/* --------------------------------------------------------------- markdown */

/**
 * A deliberately small Markdown renderer.
 *
 * §19.3 requires a strict sanitiser with remote media blocked by default. The
 * strictest sanitiser is one that never constructs HTML: this builds DOM nodes
 * for a fixed set of constructs and drops everything else into text. Images are
 * not rendered at all, because an image is a request to a third party, and links
 * are rendered only for schemes that cannot execute.
 */
function renderMarkdown(source, into) {
  const lines = source.split("\n");
  let index = 0;
  while (index < lines.length) {
    const line = lines[index];
    if (line.startsWith("```")) {
      const block = [];
      index += 1;
      while (index < lines.length && !lines[index].startsWith("```")) {
        block.push(lines[index]);
        index += 1;
      }
      index += 1;
      const pre = el("pre");
      pre.appendChild(el("code", null, block.join("\n")));
      into.appendChild(pre);
      continue;
    }
    const heading = /^(#{1,3})\s+(.*)$/.exec(line);
    if (heading) {
      into.appendChild(el(`h${heading[1].length}`, null, heading[2]));
      index += 1;
      continue;
    }
    if (/^\s*[-*]\s+/.test(line)) {
      const list = el("ul");
      while (index < lines.length && /^\s*[-*]\s+/.test(lines[index])) {
        const item = el("li");
        inline(lines[index].replace(/^\s*[-*]\s+/, ""), item);
        list.appendChild(item);
        index += 1;
      }
      into.appendChild(list);
      continue;
    }
    if (line.trim() === "") {
      index += 1;
      continue;
    }
    const paragraph = el("p");
    const buffer = [];
    while (index < lines.length && lines[index].trim() !== "" && !lines[index].startsWith("```")) {
      buffer.push(lines[index]);
      index += 1;
    }
    inline(buffer.join(" "), paragraph);
    into.appendChild(paragraph);
  }
}

/** Inline code and safe links. Everything else stays text. */
function inline(source, into) {
  const pattern = /`([^`]+)`|\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g;
  let cursor = 0;
  let match = pattern.exec(source);
  while (match) {
    if (match.index > cursor) into.appendChild(document.createTextNode(source.slice(cursor, match.index)));
    if (match[1] !== undefined) {
      into.appendChild(el("code", null, match[1]));
    } else {
      const anchor = el("a", null, match[2]);
      anchor.href = match[3];
      anchor.rel = "noopener noreferrer nofollow";
      anchor.target = "_blank";
      into.appendChild(anchor);
    }
    cursor = match.index + match[0].length;
    match = pattern.exec(source);
  }
  if (cursor < source.length) into.appendChild(document.createTextNode(source.slice(cursor)));
}

/* ------------------------------------------------------------------ paint */

function paint() {
  const main = clear(byId("main"));
  byId("bar").hidden = false;
  for (const route of ["new", "shelf"]) {
    const tab = byId(`nav-${route}`);
    if (state.route === route) tab.setAttribute("aria-current", "page");
    else tab.removeAttribute("aria-current");
  }
  byId("shelf-count").textContent = state.shelf ? String(state.shelf.count) : "";
  paintIdentity();

  if (state.route === "drop" && state.drop) main.appendChild(dropView());
  else if (state.route === "shelf") main.appendChild(shelfView());
  else main.appendChild(editorView());
}

function paintIdentity() {
  const node = byId("identity-button");
  if (!state.identity || !state.identity.present) {
    node.hidden = false;
    clear(node).appendChild(el("span", null, "[ no Recovery Key ]"));
    return;
  }
  node.hidden = false;
  clear(node);
  node.appendChild(el("span", null, `key ${state.identity.fingerprint}`));
}

/* --- editor -------------------------------------------------------------- */

function editorView() {
  const frame = el("div", "frame");

  const head = el("div", "frame-head");
  head.appendChild(el("span", "label label-accent", "new drop"));
  const title = el("input", "title-input");
  title.type = "text";
  title.placeholder = "title (optional, never leaves this device unencrypted)";
  title.value = state.title;
  title.addEventListener("input", () => {
    state.title = title.value;
  });
  head.appendChild(title);
  head.appendChild(el("span", "meta", `${state.files.length} file · ${totalBytes()} b`));
  frame.appendChild(head);

  frame.appendChild(fileTabs());
  frame.appendChild(editorBar());
  frame.appendChild(panes());
  frame.appendChild(editorFoot());
  return frame;
}

const totalBytes = () =>
  state.files.reduce((sum, file) => sum + encoder.encode(file.text).length, 0);

function fileTabs() {
  const bar = el("div", "files");
  state.files.forEach((file, index) => {
    const tab = el("div", "file");
    tab.setAttribute("role", "tab");
    tab.setAttribute("aria-selected", String(index === state.active));
    const name = el("span", "file-name", file.name);
    name.addEventListener("click", () => {
      state.active = index;
      paint();
    });
    tab.appendChild(name);
    if (state.files.length > 1) {
      const close = el("button", "file-close", "x");
      close.type = "button";
      close.addEventListener("click", () => {
        state.files.splice(index, 1);
        state.active = Math.min(state.active, state.files.length - 1);
        paint();
      });
      tab.appendChild(close);
    }
    bar.appendChild(tab);
  });
  const add = el("button", "file-add", "+");
  add.type = "button";
  add.addEventListener("click", () => {
    state.files.push({ name: `file${state.files.length + 1}.txt`, kind: 0, label: "", text: "" });
    state.active = state.files.length - 1;
    paint();
  });
  bar.appendChild(add);
  return bar;
}

function editorBar() {
  const bar = el("div", "editor-bar");
  const file = state.files[state.active];

  const name = el("input", "control");
  name.type = "text";
  name.value = file.name;
  name.setAttribute("aria-label", "file name");
  name.addEventListener("input", () => {
    file.name = name.value;
  });
  bar.appendChild(name);

  const kind = el("select");
  kind.setAttribute("aria-label", "how this file is treated");
  for (const [value, label] of [
    [0, "plain text"],
    [1, "markdown"],
    [2, "source code"],
  ]) {
    const option = el("option", null, label);
    option.value = String(value);
    if (file.kind === value) option.selected = true;
    kind.appendChild(option);
  }
  kind.addEventListener("change", () => {
    file.kind = Number(kind.value);
    if (file.kind === 2 && !file.label) file.label = "text";
    paint();
  });
  bar.appendChild(kind);

  if (file.kind === 2) {
    const language = el("input", "control");
    language.type = "text";
    language.value = file.label;
    language.placeholder = "language";
    language.setAttribute("aria-label", "language");
    language.addEventListener("input", () => {
      file.label = language.value;
    });
    bar.appendChild(language);
  }

  const modes = el("div", "modes");
  for (const mode of ["edit", "split", "preview"]) {
    const node = el("button", "mode", mode);
    node.type = "button";
    node.setAttribute("aria-pressed", String(state.mode === mode));
    node.addEventListener("click", () => {
      state.mode = mode;
      paint();
    });
    modes.appendChild(node);
  }
  bar.appendChild(el("span", "spacer"));
  bar.appendChild(modes);

  const ttl = el("select");
  ttl.setAttribute("aria-label", "how long this Drop lives");
  for (const days of [1, 7, 30, 90, 180]) {
    const option = el("option", null, `${days}d`);
    option.value = String(days);
    if (state.ttlDays === days) option.selected = true;
    ttl.appendChild(option);
  }
  ttl.addEventListener("change", () => {
    state.ttlDays = Number(ttl.value);
  });
  bar.appendChild(ttl);
  return bar;
}

function panes() {
  const wrap = el("div", "panes");
  const file = state.files[state.active];

  if (state.mode !== "preview") {
    const pane = el("div", "pane");
    const lines = Math.max(1, file.text.split("\n").length);
    pane.appendChild(
      el("div", "gutter", Array.from({ length: lines }, (_, index) => index + 1).join("\n")),
    );
    const area = el("textarea", "body");
    area.value = file.text;
    area.spellcheck = false;
    area.placeholder = "paste or type. nothing has left this device yet.";
    area.setAttribute("aria-label", "content");
    area.addEventListener("input", () => {
      file.text = area.value;
      const gutter = pane.firstChild;
      const count = Math.max(1, file.text.split("\n").length);
      gutter.textContent = Array.from({ length: count }, (_, index) => index + 1).join("\n");
    });
    pane.appendChild(area);
    wrap.appendChild(pane);
  }

  if (state.mode !== "edit") {
    const pane = el("div", "pane");
    const preview = el("div", "preview");
    if (file.text.trim() === "") {
      preview.appendChild(el("p", "empty", "nothing to preview yet"));
    } else if (file.kind === 1) {
      renderMarkdown(file.text, preview);
    } else {
      preview.appendChild(el("pre", null, file.text));
    }
    pane.appendChild(preview);
    wrap.appendChild(pane);
  }
  return wrap;
}

function editorFoot() {
  const foot = el("div", "frame-foot");
  const file = state.files[state.active];
  foot.appendChild(
    el(
      "span",
      null,
      `${encoder.encode(file.text).length} bytes · ${Math.max(1, file.text.split("\n").length)} lines`,
    ),
  );
  foot.appendChild(el("span", "spacer"));
  foot.appendChild(el("span", null, "encrypted here, before anything is sent"));
  const drop = button(foot, "[ drop ]", () => createDrop());
  drop.disabled = state.busy;
  return foot;
}

/* --- drop ---------------------------------------------------------------- */

function dropView() {
  const drop = state.drop;
  const frame = el("div", "frame");

  const head = el("div", "frame-head");
  head.appendChild(el("span", "label", drop.tier));
  head.appendChild(el("span", "title-input", drop.title ?? "untitled"));
  head.appendChild(
    el("span", "meta", `generation ${drop.generation} · ${remaining(drop.expiry)} left`),
  );
  frame.appendChild(head);

  if (drop.forked) {
    const warning = el("div", "editor-bar");
    warning.appendChild(
      el(
        "span",
        "warn",
        "Two editors wrote at once and neither was discarded. Both versions are in the history.",
      ),
    );
    frame.appendChild(warning);
  }

  for (const file of drop.files) {
    const bar = el("div", "editor-bar");
    bar.appendChild(el("span", "file-name", file.name));
    bar.appendChild(el("span", "meta", `${file.kind} · ${file.bytes} b · ${file.lines} lines`));
    frame.appendChild(bar);

    const body = el("div", "read");
    if (file.text === null) {
      body.appendChild(
        el("span", "warn", "This file is not text. Download it rather than rendering it."),
      );
    } else if (file.kind === "markdown") {
      const preview = el("div", "preview");
      renderMarkdown(file.text, preview);
      body.appendChild(preview);
    } else {
      body.textContent = file.text;
    }
    frame.appendChild(body);
  }

  if (drop.files.length === 0) {
    frame.appendChild(
      el("div", "empty", "The revision ciphertext for this Drop has been removed from the service."),
    );
  }

  frame.appendChild(timeline(drop));

  const foot = el("div", "frame-foot");
  foot.appendChild(el("span", null, `${drop.rights}`));
  foot.appendChild(el("span", "spacer"));
  button(foot, "[ share ]", () => shareSheet(drop));
  button(foot, "[ what is protected ]", () => securitySheet(drop));
  if (drop.rights.includes("edit")) {
    button(foot, "[ edit ]", () => beginEdit(drop));
  }
  if (drop.rights.includes("delegate")) {
    button(foot, "[ install grant ]", () => installGrantSheet(drop));
  }
  if (drop.rights.includes("delete")) {
    button(foot, "[ remove from service ]", () => removeSheet(drop), "action-danger");
  }
  frame.appendChild(foot);
  return frame;
}

function timeline(drop) {
  const wrap = el("div", "timeline");
  wrap.appendChild(el("div", "label", `${drop.revisions.length} revisions`));
  for (const revision of drop.revisions) {
    const row = el("div", `revision ${revision.head ? "revision-head" : ""}`.trim());
    row.appendChild(sigilNode(revision));
    row.appendChild(el("span", null, revision.hash.slice(0, 10)));
    row.appendChild(
      el("span", null, revision.sigil ? revision.sigil.label : revision.attribution),
    );
    row.appendChild(el("span", null, `${ago(revision.clientTime)} ago (claimed)`));
    if (revision.merge) row.appendChild(el("span", "flag", "merge"));
    if (revision.hidden) row.appendChild(el("span", "flag", "hidden"));
    if (!revision.attested) row.appendChild(el("span", "flag-bad", "UNVERIFIED"));
    wrap.appendChild(row);
  }
  wrap.appendChild(
    el(
      "div",
      "row-detail",
      "Times are what the author's own device claimed. They are not evidence of when anything happened.",
    ),
  );
  return wrap;
}

function sigilNode(revision) {
  const grid = el("div", "sigil");
  if (!revision.sigil) {
    grid.hidden = true;
    return grid;
  }
  grid.style.setProperty("--sigil", revision.sigil.colour);
  const rows = revision.sigil.grid;
  for (const row of rows) {
    for (const cell of row) {
      const node = el("span", "sigil-cell");
      node.dataset.on = cell ? "1" : "0";
      grid.appendChild(node);
    }
  }
  return grid;
}

function capabilityInfo(link) {
  if (!link) return null;
  const info = withText(link, (pointer, length) =>
    takeJson(wasm.fubix_capability_json(state.engine, pointer, length)),
  );
  return info && info.state === "error" ? null : info;
}

/* --- shelf --------------------------------------------------------------- */

function shelfView() {
  const frame = el("div", "frame");
  const head = el("div", "frame-head");
  head.appendChild(el("span", "label label-accent", "shelf"));
  head.appendChild(
    el("span", "meta", state.shelf ? state.shelf.statement : "no Recovery Key on this device"),
  );
  frame.appendChild(head);

  if (!state.shelf || state.shelf.count === 0) {
    frame.appendChild(el("div", "empty", "Nothing here yet."));
  }

  for (const entry of state.shelf ? state.shelf.drops : []) {
    const row = el("div", "shelf-row");
    row.appendChild(el("span", null, entry.scope.slice(0, 10)));
    const title = el("span", "shelf-title", entry.title ?? "untitled");
    row.appendChild(title);
    row.appendChild(el("span", null, entry.tier));
    row.appendChild(el("span", null, `${humanize(entry.remaining)} left`));
    row.addEventListener("click", () => openLink(`${location.origin}/#${entry.link}`));
    frame.appendChild(row);
  }

  const foot = el("div", "frame-foot");
  foot.appendChild(el("span", "spacer"));
  if (state.identity && state.identity.present) {
    button(foot, "[ recover from Recovery Key ]", () => recoverShelf());
    button(foot, "[ show Recovery Key ]", () => revealSheet());
  } else {
    button(foot, "[ create a Recovery Key ]", () => identitySheet());
  }
  frame.appendChild(foot);
  return frame;
}

/* ------------------------------------------------------------------ sheets */

function shareSheet(drop) {
  sheet("share this drop", (body) => {
    note(
      body,
      "Two links. One carries the key and opens the Drop; the other carries only the address, " +
        "so the key has to reach the recipient some other way.",
    );
    field(body, `${drop.tier} link — carries the key`, drop.link);
    field(body, "read-only link — carries the key, cannot write", drop.readLink);
    note(
      body,
      "Anyone with a link that carries the key can open this Drop. Browser history sync, " +
        "screenshots, clipboard managers, link previews, and the recipient's own device may " +
        "already hold a copy that cannot be recalled.",
      "warn",
    );
    const buttons = el("div", "buttons");
    button(buttons, "[ copy read link ]", () => copy(drop.readLink));
    button(buttons, "[ copy full link ]", () => copy(drop.link));
    body.appendChild(buttons);
  });
}

function installGrantSheet(drop) {
  sheet("install a countersigned grant", (body) => {
    note(
      body,
      "Paste the completed fbxgrt token returned by the recipient. The engine verifies the invitation, both signatures, policy, scope, epoch, and current Head before installing it.",
    );
    const token = el("textarea", "field-value");
    token.rows = 6;
    token.placeholder = "fbxgrt1…";
    token.setAttribute("aria-label", "Countersigned Grant token");
    body.appendChild(token);
    const buttons = el("div", "buttons");
    button(buttons, "[ verify and install ]", () =>
      guard(async () => {
        const reply = await run(() =>
          withText(drop.link, (linkPointer, linkLength) =>
            withText(token.value.trim(), (tokenPointer, tokenLength) =>
              wasm.fubix_op_grant_install(
                state.engine,
                linkPointer,
                linkLength,
                tokenPointer,
                tokenLength,
              ),
            ),
          ),
        );
        adopt(reply.drop);
        await publish();
        closeSheet();
        toast("Grant verified and installed.");
      }),
    );
    body.appendChild(buttons);
  });
}

function securitySheet(drop) {
  sheet("what is and is not protected", (body) => {
    const rows = el("div", "rows");
    for (const row of drop.security.rows) {
      const node = el("div", "row");
      node.appendChild(el("span", "row-label", row.label));
      const value = el("div");
      value.appendChild(el("div", null, row.value));
      value.appendChild(el("div", "row-detail", row.detail));
      node.appendChild(value);
      rows.appendChild(node);
    }
    body.appendChild(rows);
    note(body, drop.security.honesty, "warn");
  });
}

function removeSheet(drop) {
  sheet("remove from the service", (body) => {
    note(
      body,
      "This removes this Drop and its revision ciphertext from this service. It does not reach " +
        "anything a reader already downloaded, screenshotted, or copied, and it cannot reach " +
        "backups the operator may still hold. The address stays reserved until the original " +
        "180-day boundary, so nobody can recreate this Drop in its place.",
      "warn",
    );
    const buttons = el("div", "buttons");
    button(
      buttons,
      "[ remove it ]",
      async () => {
        closeSheet();
        await guard(async () => {
          await run(() => withText(drop.link, (p, l) => wasm.fubix_op_remove(state.engine, p, l)));
          await publish();
          state.route = "shelf";
          state.drop = null;
          paint();
          toast("Removed from the service.");
        });
      },
      "action-danger",
    );
    button(buttons, "[ keep it ]", closeSheet);
    body.appendChild(buttons);
  });
}

function identitySheet() {
  sheet("create a Recovery Key", (body) => {
    note(
      body,
      "A Recovery Key is 256 random bits generated in this page. It is the only way back to your " +
        "Drops from a clean device. Nobody — including whoever runs this service — can recover it " +
        "or reset it for you. It is not a wallet seed; do not type it into wallet software.",
      "warn",
    );
    note(
      body,
      "This browser keeps the Recovery Key only for this tab's session. Save it offline; it is " +
        "never written to web storage.",
    );

    const buttons = el("div", "buttons");
    button(buttons, "[ generate ]", () =>
      guard(async () => {
        const text = takeJson(wasm.fubix_identity_generate(state.engine));
        if (typeof text !== "string") {
          toast("Could not generate a Recovery Key.", "error");
          return;
        }
        refreshIdentity();
        await persistShelf();
        revealSheet();
      }),
    );
    button(buttons, "[ I already have one ]", () => importSheet());
    body.appendChild(buttons);
  });
}

function importSheet() {
  sheet("use an existing Recovery Key", (body) => {
    const input = el("input", "field-value");
    input.type = "text";
    input.placeholder = "fbxrk1…";
    input.setAttribute("aria-label", "Recovery Key");
    body.appendChild(input);
    note(body, "It is checksummed, so a mistyped character is caught here rather than later.");
    const buttons = el("div", "buttons");
    button(buttons, "[ use it ]", () =>
      guard(async () => {
        const result = withText(input.value.trim(), (pointer, length) =>
          takeJson(wasm.fubix_identity_import(state.engine, pointer, length)),
        );
        if (!result || result.state === "error") {
          toast(result ? result.message : "That is not a Recovery Key.", "error");
          return;
        }
        refreshIdentity();
        await restoreShelf();
        refreshShelf();
        closeSheet();
        paint();
      }),
    );
    body.appendChild(buttons);
  });
}

function revealSheet() {
  const text = takeJson(wasm.fubix_identity_reveal(state.engine));
  if (typeof text !== "string") {
    toast("There is no Recovery Key on this device.", "warn");
    return;
  }
  sheet("your Recovery Key", (body) => {
    field(body, "write this down", text, "warn");
    field(body, "check word", state.identity ? state.identity.fingerprint : "");
    note(
      body,
      "This is the only way back to your Drops from a clean device. Nobody can recover it for " +
        "you. Anyone who reads this screen owns every Drop on this Shelf.",
      "warn",
    );
    const buttons = el("div", "buttons");
    button(buttons, "[ copy ]", () => copy(text));
    button(buttons, "[ I have written it down ]", closeSheet);
    body.appendChild(buttons);
  });
}

/* ----------------------------------------------------------------- actions */

async function guard(action) {
  if (state.busy) return;
  state.busy = true;
  paint();
  try {
    await action();
  } catch (error) {
    toast(String(error.message ?? error), "error");
  } finally {
    state.busy = false;
    paint();
  }
}

function buildDocument() {
  const doc = wasm.fubix_doc_new();
  withText(state.title, (pointer, length) => wasm.fubix_doc_title(doc, pointer, length));
  for (const file of state.files) {
    const name = encoder.encode(file.name || "file.txt");
    const label = encoder.encode(file.label ?? "");
    const content = encoder.encode(file.text);
    withBytes(name, (namePointer, nameLength) =>
      withBytes(label, (labelPointer, labelLength) =>
        withBytes(content, (contentPointer, contentLength) =>
          wasm.fubix_doc_file(
            doc,
            namePointer,
            nameLength,
            file.kind,
            labelPointer,
            labelLength,
            contentPointer,
            contentLength,
          ),
        ),
      ),
    );
  }
  return doc;
}

async function createDrop() {
  if (state.files.every((file) => file.text.trim() === "")) {
    toast("There is nothing to drop yet.", "warn");
    return;
  }
  await guard(async () => {
    const doc = buildDocument();
    const ttl = BigInt(state.ttlDays * 86400);
    const reply = await run(() => wasm.fubix_op_create(state.engine, doc, ttl, 0));
    adopt(reply.drop);
    await publish();
    shareSheet(reply.drop);
  });
}

async function beginEdit(drop) {
  state.route = "new";
  state.title = drop.title ?? "";
  state.files = drop.files.map((file) => ({
    name: file.name,
    kind: file.kind === "markdown" ? 1 : 0,
    label: "",
    text: file.text ?? "",
  }));
  if (state.files.length === 0) state.files = [{ name: "paste.txt", kind: 0, label: "", text: "" }];
  state.active = 0;
  const link = drop.link;
  paint();

  const foot = document.querySelector(".frame-foot");
  if (foot) {
    button(foot, "[ save revision ]", () =>
      guard(async () => {
        const doc = buildDocument();
        const reply = await run(() =>
          withText(link, (pointer, length) =>
            wasm.fubix_op_edit(state.engine, pointer, length, doc),
          ),
        );
        adopt(reply.drop);
        await publish();
        toast("New revision appended.");
      }),
    );
  }
}

async function recoverShelf() {
  await guard(async () => {
    toast(
      `Probing ${state.identity.recoveryScanSize} candidate slots. A service watching this scan can group the lookups it makes.`,
      "warn",
    );
    await run(() => wasm.fubix_op_recover(state.engine));
    await persistShelf();
    refreshShelf();
    paint();
  });
}

async function openLink(link) {
  await guard(async () => {
    const reply = await run(() =>
      withText(link, (pointer, length) => wasm.fubix_op_open(state.engine, pointer, length)),
    );
    adopt(reply.drop);
    await publish();
  });
}

/**
 * Writes the Shelf: sealed into this browser's storage, and — in the recoverable
 * profile — into the catalog, which is what makes a clean device recoverable at
 * all (§11). Publishing is a separate operation because it is a separate
 * privacy decision, and the profile the user chose decides whether it happens.
 */
async function publish() {
  await persistShelf();
  refreshShelf();
  if (state.identity && state.identity.profile === "recoverable") {
    await run(() => wasm.fubix_op_publish(state.engine));
    await persistShelf();
    refreshShelf();
  }
}

function adopt(drop) {
  state.drop = drop;
  state.link = drop.link;
  state.route = "drop";
}

function refreshIdentity() {
  state.identity = takeJson(wasm.fubix_identity_json(state.engine));
}

function refreshShelf() {
  state.shelf = takeJson(wasm.fubix_shelf_json(state.engine));
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast("Copied. Your clipboard is readable by other software on this device.", "warn");
  } catch {
    toast("This browser would not let the page write to the clipboard.", "warn");
  }
}

/* ------------------------------------------------------------------ format */

const humanize = (seconds) => {
  if (seconds <= 0) return "0s";
  const days = Math.floor(seconds / 86400);
  if (days > 0) return `${days}d${String(Math.floor((seconds % 86400) / 3600)).padStart(2, "0")}h`;
  const hours = Math.floor(seconds / 3600);
  if (hours > 0) return `${hours}h${String(Math.floor((seconds % 3600) / 60)).padStart(2, "0")}m`;
  return `${Math.floor(seconds / 60)}m`;
};

const remaining = (expiry) => humanize(expiry - now());
const ago = (instant) => humanize(Math.max(0, now() - instant));

/* -------------------------------------------------------------------- boot */

/**
 * Reads the fragment, then scrubs it.
 *
 * §10.3 and R-URL-01: parse once, validate, and replace the visible URL with a
 * secret-free route before any further navigation can record it. That stops the
 * fragment being written into this browser's own history; it cannot erase copies
 * already synchronised to a browser vendor, screenshotted, or forwarded, which
 * is why the share sheet says so.
 */
function takeFragment() {
  const raw = location.hash.replace(/^#/, "");
  if (!raw.startsWith(FRAGMENT_PREFIX)) return null;
  history.replaceState(null, "", `${location.pathname}#/drop`);
  return `${location.origin}/#${raw}`;
}

/**
 * Routes on the current fragment.
 *
 * A capability may arrive at any time, not only on first load: pasting a link
 * into an already-open tab is a same-document navigation, and it must be parsed
 * and scrubbed exactly as a cold load is (R-URL-01). Checking here rather than
 * only in `boot` is the difference between scrubbing the fragment and leaving it
 * in the address bar and in this browser's history.
 */
function route() {
  const link = takeFragment();
  if (link) {
    openLink(link);
    return;
  }
  const hash = location.hash.replace(/^#\/?/, "");
  state.route = hash === "shelf" ? "shelf" : hash === "drop" && state.drop ? "drop" : "new";
  paint();
}

async function boot() {
  try {
    await loadEngine();
  } catch (error) {
    document.body.appendChild(
      el("p", "noscript", `The fubix engine did not load: ${String(error.message ?? error)}`),
    );
    return;
  }

  const origin = location.origin;
  state.engine = withText(origin, (pointer, length) =>
    wasm.fubix_engine_new(pointer, length, BigInt(now())),
  );
  if (state.engine === 0) {
    toast("The engine would not start.", "error");
    return;
  }

  const honesty = takeJson(wasm.fubix_honesty_statement());
  byId("honesty-text").textContent = honesty ?? "";
  byId("honesty-text").hidden = true;
  byId("honesty-toggle").addEventListener("click", () => {
    const text = byId("honesty-text");
    text.hidden = !text.hidden;
  });

  if (localStorage.getItem(LEGACY_PLAINTEXT_KEY) !== null) {
    localStorage.removeItem(LEGACY_PLAINTEXT_KEY);
    toast(
      "Removed a Recovery Key stored in plaintext by protocol v2. Import your offline copy to continue.",
      "warn",
    );
  }
  refreshIdentity();
  refreshShelf();

  byId("sheet-close").addEventListener("click", closeSheet);
  byId("overlay").addEventListener("click", (event) => {
    if (event.target === byId("overlay")) closeSheet();
  });
  byId("identity-button").addEventListener("click", () => {
    if (state.identity && state.identity.present) revealSheet();
    else identitySheet();
  });
  window.addEventListener("hashchange", route);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeSheet();
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter" && state.route === "new") {
      event.preventDefault();
      createDrop();
    }
  });

  route();
}

boot();

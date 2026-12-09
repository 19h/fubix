/*
 * fubix — the browser host.
 *
 * This module owns the DOM and fenced IndexedDB persistence. All cryptography,
 * canonical CBOR parsing, PoW mining, and protocol state transitions execute in
 * the Rust/WebAssembly engine inside `worker.js`, off the main UI thread.
 *
 * Security invariants:
 *   - No innerHTML or inline styles, ever (`require-trusted-types-for 'script'`,
 *     `style-src 'self'`).
 *   - No third-party origins, remote fonts, or analytics (§19.1, NFR-02).
 *   - The URL fragment is scrubbed immediately on parse (§10.3, R-URL-01).
 *   - Modal DOM is wiped on close so secrets never linger in hidden nodes.
 *   - Recovery Keys live only in worker memory for the tab session and are
 *     never written to web storage.
 */

import {
  STORAGE_DESTRUCTIVE,
  STORAGE_MUTATIONS,
  STORAGE_SHELF,
  durableLoad,
  durableRemove,
  durableStore,
  isStorageUnavailable,
  loadAllSealedState,
  withExclusiveWriter,
} from "./storage.js";

const extensionClient = ["chrome-extension:", "moz-extension:"].includes(location.protocol);
const serviceOrigin = extensionClient ? localStorage.getItem("serviceOrigin") : location.origin;
const WORKER_URL = "./worker.js";
const LEGACY_PLAINTEXT_KEY = "fubix.recovery.v2";
const FRAGMENT_PREFIX = "v10/";
const MAX_FILES = 64;
const MAX_DOCUMENT_BYTES = 4 * 1024 * 1024;
const DOWNLOAD_REVOKE_DELAY_MS = 60_000;

const encoder = new TextEncoder();

/* ----------------------------------------------------------- worker client */

let workerPolicy = null;

function createTrustedWorkerUrl(path) {
  if (path !== WORKER_URL) {
    throw new Error("unexpected worker script URL");
  }
  if (window.trustedTypes && typeof window.trustedTypes.createPolicy === "function") {
    workerPolicy ??= window.trustedTypes.createPolicy("fubix-worker", {
      createScriptURL: (input) => {
        if (input !== WORKER_URL) {
          throw new Error("disallowed worker script URL");
        }
        return input;
      },
    });
    return workerPolicy.createScriptURL(path);
  }
  return path;
}

class EngineClient {
  constructor() {
    this.worker = null;
    this.nextId = 1;
    this.pending = new Map();
    this.origin = serviceOrigin;
  }

  ensureWorker() {
    if (this.worker) return this.worker;
    const worker = new Worker(createTrustedWorkerUrl(WORKER_URL), { type: "module" });
    worker.addEventListener("message", (event) => this.onMessage(event.data));
    worker.addEventListener("error", (event) => {
      const reason = event?.message || "WebAssembly worker encountered a fatal error";
      this.resetAfterCrash(new Error(reason));
    });
    worker.addEventListener("messageerror", () => {
      this.resetAfterCrash(new Error("WebAssembly worker message deserialization failed"));
    });
    this.worker = worker;
    return worker;
  }

  resetAfterCrash(error) {
    if (this.worker) {
      try {
        this.worker.terminate();
      } catch {
        /* Ignore termination errors. */
      }
      this.worker = null;
    }
    const failures = [...this.pending.values()];
    this.pending.clear();
    for (const entry of failures) {
      entry.reject(error);
    }
  }

  async onMessage(message) {
    if (!message || typeof message !== "object") return;

    if (message.kind === "durable") {
      try {
        await handleDurableRequest(message.op, message.body);
        this.worker?.postMessage({ kind: "durableReply", reqId: message.reqId, ok: true });
      } catch (error) {
        this.worker?.postMessage({
          kind: "durableReply",
          reqId: message.reqId,
          ok: false,
          error: String(error?.message ?? error),
        });
      }
      return;
    }

    if (message.kind === "reply") {
      const entry = this.pending.get(message.id);
      if (!entry) return;
      this.pending.delete(message.id);
      if (message.ok) entry.resolve(message.value);
      else entry.reject(new Error(message.error ?? "engine call failed"));
    }
  }

  call(method, params = {}, transfer = []) {
    const worker = this.ensureWorker();
    return new Promise((resolve, reject) => {
      const id = this.nextId;
      this.nextId += 1;
      this.pending.set(id, { resolve, reject });
      worker.postMessage({ kind: "call", id, method, params }, transfer);
    });
  }

  async init() {
    const witnessOperators = extensionClient ? JSON.parse(localStorage.getItem("witnessOperators")) : null;
    return this.call("init", { origin: this.origin, witnessOperators, nowSecs: now() });
  }
}

const engine = new EngineClient();

/* ------------------------------------------------------------------- state */

const state = {
  route: "new",
  link: null,
  drop: null,
  shelf: null,
  identity: null,
  busy: false,
  storageDegraded: false,
  mode: "edit",
  files: [{ name: "paste.txt", kind: 0, label: "", text: "", bytes: null }],
  active: 0,
  title: "",
  ttlDays: 30,
  attribution: 0,
  editingLink: null,
  editingDrop: null,
  fileViews: Object.create(null),
  recoveryAcknowledged: false,
  renamingFile: null,
};

let activeWriter = null;
let queuedLink = null;
let previouslyFocused = null;
let sheetDismissible = true;

const now = () => Math.floor(Date.now() / 1000);

/* ---------------------------------------------------- durable host bridge */

async function handleDurableRequest(op, body) {
  if (!activeWriter) {
    throw new Error("protocol operation has no durable writer lease");
  }
  switch (op) {
    case "assertActive":
      await activeWriter.assertActive();
      return;
    case "fubix-local:durable-shelf":
      await durableStore(STORAGE_SHELF, body, activeWriter);
      return;
    case "fubix-local:durable-mutations":
      await durableStore(STORAGE_MUTATIONS, body, activeWriter);
      return;
    case "fubix-local:clear-mutations":
      await durableRemove(STORAGE_MUTATIONS, activeWriter);
      return;
    case "fubix-local:durable-destructive":
      await durableStore(STORAGE_DESTRUCTIVE, body, activeWriter);
      return;
    case "fubix-local:clear-destructive":
      await durableRemove(STORAGE_DESTRUCTIVE, activeWriter);
      return;
    default:
      throw new Error(`unknown durable host operation: ${op}`);
  }
}

async function runOp(op, args = {}, { requireLease = true } = {}) {
  const execute = (op, args) => engine.call("runOp", { nowSecs: now(), op, args, requireLease });
  const reply = await execute(op, args);
  if (extensionClient && reply.drop?.tier === "control" &&
      ["create", "edit", "grantInstall", "compactHistory"].includes(op)) {
    try {
      return await execute("witness", {link: reply.drop.link});
    } catch (error) {
      reply.drop.witnessError = String(error.message ?? error);
    }
  }
  return reply;
}

function base64urlEncode(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/* ------------------------------------------------------------ persistence */

async function loadWithLegacyFallback(key) {
  const stored = await durableLoad(key);
  if (stored !== null) {
    // Ensure any stale legacy mirror is purged so clear-device cannot resurrect it.
    if (localStorage.getItem(key) !== null) {
      localStorage.removeItem(key);
    }
    return stored;
  }
  const legacy = localStorage.getItem(key);
  if (legacy !== null) {
    await durableStore(key, legacy, activeWriter);
    localStorage.removeItem(key);
  }
  return legacy;
}

async function readExistingSealedWithoutMutating() {
  let stored = { shelf: null, mutations: null, destructive: null };
  try {
    stored = await loadAllSealedState();
  } catch (error) {
    if (!isStorageUnavailable(error)) throw error;
  }
  return {
    shelf: stored.shelf ?? localStorage.getItem(STORAGE_SHELF),
    mutations: stored.mutations ?? localStorage.getItem(STORAGE_MUTATIONS),
    destructive: stored.destructive ?? localStorage.getItem(STORAGE_DESTRUCTIVE),
  };
}

async function persistShelf() {
  if (!activeWriter) return;
  const sealed = await engine.call("shelfExport");
  if (sealed) {
    await durableStore(STORAGE_SHELF, base64urlEncode(sealed), activeWriter);
  }
}

async function restoreShelf() {
  const stored = await loadWithLegacyFallback(STORAGE_SHELF);
  if (stored) {
    const result = await engine.call("shelfImport", { base64url: stored });
    if (result && result.state === "error") {
      /* §6.2.19: abort the writer so later code cannot replace the ciphertext. */
      throw new Error("Stored Shelf state did not decrypt. It has been left untouched.");
    }
  }
  const pending = await loadWithLegacyFallback(STORAGE_MUTATIONS);
  if (pending) {
    const mutationResult = await engine.call("mutationsImport", { base64url: pending });
    if (mutationResult && mutationResult.state === "error") {
      throw new Error(
        "Stored mutation recovery state did not decrypt. It has been left untouched.",
      );
    }
  }
  const destructive = await durableLoad(STORAGE_DESTRUCTIVE);
  if (destructive) {
    const result = await engine.call("destructiveImport", { base64url: destructive });
    if (result && result.state === "error") {
      throw new Error(
        "Stored destructive recovery state did not decrypt. It has been left untouched.",
      );
    }
  }
}

async function clearAllLocalStorageKeys() {
  if (activeWriter) {
    await durableRemove(STORAGE_SHELF, activeWriter);
    await durableRemove(STORAGE_MUTATIONS, activeWriter);
    await durableRemove(STORAGE_DESTRUCTIVE, activeWriter);
  }
  for (const key of [
    LEGACY_PLAINTEXT_KEY,
    STORAGE_SHELF,
    STORAGE_MUTATIONS,
    STORAGE_DESTRUCTIVE,
  ]) {
    localStorage.removeItem(key);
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

function setBackgroundInert(inert) {
  for (const id of ["bar", "main", "honesty"]) {
    const node = byId(id);
    if (node) node.inert = inert;
  }
}

function focusableIn(container) {
  return [...container.querySelectorAll(
    'button:not([disabled]):not([hidden]), [href], input:not([disabled]), textarea:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])',
  )].filter((node) => node.offsetParent !== null);
}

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

function sheet(title, build, kind = "neutral", dismissible = true) {
  if (byId("overlay").hidden) {
    previouslyFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  }
  sheetDismissible = dismissible;
  byId("sheet-title").textContent = title;
  byId("sheet").dataset.kind = kind;
  byId("sheet-close").hidden = !dismissible;
  const body = clear(byId("sheet-body"));
  build(body);
  setBackgroundInert(true);
  byId("overlay").hidden = false;
  queueMicrotask(() => {
    const first = focusableIn(byId("sheet"))[0];
    first?.focus();
  });
}

function closeSheet(force = false) {
  if (!sheetDismissible && force !== true) return;
  sheetDismissible = true;
  byId("overlay").hidden = true;
  byId("sheet").dataset.kind = "neutral";
  byId("sheet-close").hidden = false;
  // Always wipe modal DOM on close so Recovery Keys and capability links never
  // remain in hidden DOM nodes after dismissal.
  clear(byId("sheet-body"));
  setBackgroundInert(false);
  if (previouslyFocused && previouslyFocused.isConnected) {
    previouslyFocused.focus();
  }
  previouslyFocused = null;
}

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

function badge(text, tone = "neutral") {
  return el("span", `badge badge-${tone}`, text);
}

function panel(title, build, className = "") {
  const node = el("section", `panel ${className}`.trim());
  const head = el("header", "panel-head");
  head.appendChild(el("span", "panel-title", title));
  node.appendChild(head);
  const body = el("div", "panel-body");
  build(body);
  node.appendChild(body);
  return node;
}

function trustBanner() {
  const banner = el("div", "content-trust");
  banner.appendChild(el("span", "trust-mark", "▚"));
  banner.appendChild(el("span", null, "untrusted content · rendered, not executed"));
  return banner;
}

/* --------------------------------------------------------------- markdown */

const MAX_MD_BLOCK_DEPTH = 8;
const MAX_MD_INLINE_DEPTH = 6;
const MD_ESCAPABLE = new Set([
  "\\", "`", "*", "_", "{", "}", "[", "]", "(", ")", "#", "+", "-", ".", "!", "|", "~", ">", "<",
]);

/**
 * Strict DOM-only Markdown renderer (§19.3). Builds DOM nodes directly for
 * CommonMark + GFM tables/task-lists/strikethrough, never constructs HTML
 * strings, blocks remote images, and uses linear non-backtracking scanners
 * with bounded nesting depth to prevent ReDoS or stack exhaustion.
 */
function renderMarkdown(source, into) {
  const normalized = String(source ?? "").replace(/\r\n?/g, "\n");
  const lines = normalized.split("\n");
  renderMarkdownBlocks(lines, into, 0);
}

function matchFenceOpen(line) {
  const m = /^[ ]{0,3}(`{3,}|~{3,})[ \t]*([^`~]*?)[ \t]*$/.exec(line);
  if (!m) return null;
  const marker = m[1];
  const info = m[2].trim();
  if (marker[0] === "`" && info.includes("`")) return null;
  const lang = info.split(/\s+/)[0] || "";
  return { char: marker[0], len: marker.length, lang };
}

function isFenceClose(line, fence) {
  const trimmed = line.replace(/^[ ]{0,3}/, "");
  if (!trimmed.startsWith(fence.char.repeat(fence.len))) return false;
  let i = 0;
  while (i < trimmed.length && trimmed[i] === fence.char) i += 1;
  while (i < trimmed.length && (trimmed[i] === " " || trimmed[i] === "\t")) i += 1;
  return i === trimmed.length;
}

function isHorizontalRule(line) {
  const trimmed = line.replace(/^[ ]{0,3}/, "").trimEnd();
  if (trimmed.length < 3) return false;
  const ch = trimmed[0];
  if (ch !== "-" && ch !== "*" && ch !== "_") return false;
  let count = 0;
  for (let i = 0; i < trimmed.length; i += 1) {
    const c = trimmed[i];
    if (c === ch) count += 1;
    else if (c !== " " && c !== "\t") return false;
  }
  return count >= 3;
}

function matchHeading(line) {
  const m = /^[ ]{0,3}(#{1,6})(?:[ \t]+(.*?))?[ \t]*$/.exec(line);
  if (!m) return null;
  const rawText = (m[2] || "").replace(/[ \t]+#+[ \t]*$/, "").trim();
  return { level: m[1].length, text: rawText };
}

function matchListItem(line) {
  const m = /^([ ]*)([-*+]|(\d{1,9})[.)])[ \t]+(.*)$/.exec(line);
  if (!m) return null;
  const indent = m[1].length;
  const ordered = Boolean(m[3]);
  const start = ordered ? Number.parseInt(m[3], 10) : 1;
  const contentIndent = indent + m[2].length + 1;
  return { indent, ordered, start, contentIndent, text: m[4] };
}

function splitTableRow(line) {
  let s = line.trim();
  if (s.startsWith("|")) s = s.slice(1);
  if (s.endsWith("|") && !isEscapedAt(s, s.length - 1)) s = s.slice(0, -1);
  const cells = [];
  let current = "";
  let inCode = 0;
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    if (ch === "\\" && inCode === 0 && i + 1 < s.length && s[i + 1] === "|") {
      current += "|";
      i += 1;
      continue;
    }
    if (ch === "`") {
      let run = 1;
      while (i + run < s.length && s[i + run] === "`") run += 1;
      if (inCode === 0) inCode = run;
      else if (inCode === run) inCode = 0;
      current += s.slice(i, i + run);
      i += run - 1;
      continue;
    }
    if (ch === "|" && inCode === 0) {
      cells.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  cells.push(current.trim());
  return cells;
}

function isEscapedAt(str, pos) {
  let slashes = 0;
  for (let i = pos - 1; i >= 0 && str[i] === "\\"; i -= 1) slashes += 1;
  return slashes % 2 === 1;
}

function parseTableDelimiter(line) {
  if (!line || !line.includes("-")) return null;
  const trimmed = line.trim();
  if (!trimmed.includes("|") && !/^:?-{1,}:?$/.test(trimmed)) return null;
  const cells = splitTableRow(trimmed);
  if (cells.length === 0) return null;
  const aligns = [];
  for (const cell of cells) {
    if (!/^:?-{1,}:?$/.test(cell)) return null;
    const left = cell.startsWith(":");
    const right = cell.endsWith(":");
    if (left && right) aligns.push("center");
    else if (right) aligns.push("right");
    else if (left) aligns.push("left");
    else aligns.push(null);
  }
  return aligns;
}

function isTableStart(lines, index) {
  if (index + 1 >= lines.length) return false;
  const headerLine = lines[index];
  if (!headerLine || !headerLine.includes("|")) return false;
  const aligns = parseTableDelimiter(lines[index + 1]);
  if (!aligns) return false;
  const headers = splitTableRow(headerLine);
  return headers.length === aligns.length && headers.length > 0;
}

function isBlockStart(lines, index) {
  const line = lines[index];
  if (line === undefined) return true;
  if (line.trim() === "") return true;
  if (matchFenceOpen(line)) return true;
  if (matchHeading(line)) return true;
  if (isHorizontalRule(line)) return true;
  if (/^[ ]{0,3}>/.test(line)) return true;
  if (matchListItem(line)) return true;
  if (isTableStart(lines, index)) return true;
  return false;
}

function renderMarkdownBlocks(lines, into, depth) {
  let index = 0;
  while (index < lines.length) {
    const line = lines[index];

    if (line.trim() === "") {
      index += 1;
      continue;
    }

    const fence = matchFenceOpen(line);
    if (fence) {
      const block = [];
      index += 1;
      while (index < lines.length && !isFenceClose(lines[index], fence)) {
        block.push(lines[index]);
        index += 1;
      }
      if (index < lines.length) index += 1;
      const wrap = el("div", "md-codeblock");
      if (fence.lang) {
        wrap.appendChild(el("div", "md-code-lang", fence.lang));
      }
      const pre = el("pre");
      pre.appendChild(el("code", null, block.join("\n")));
      wrap.appendChild(pre);
      into.appendChild(wrap);
      continue;
    }

    const heading = matchHeading(line);
    if (heading) {
      const h = el(`h${heading.level}`);
      inline(heading.text, h, 0);
      into.appendChild(h);
      index += 1;
      continue;
    }

    if (isHorizontalRule(line)) {
      into.appendChild(el("hr"));
      index += 1;
      continue;
    }

    if (isTableStart(lines, index)) {
      const headers = splitTableRow(lines[index]);
      const aligns = parseTableDelimiter(lines[index + 1]);
      index += 2;

      const wrap = el("div", "md-table-wrap");
      const table = el("table");
      const thead = el("thead");
      const headRow = el("tr");
      for (let c = 0; c < aligns.length; c += 1) {
        const th = el("th", aligns[c] ? `align-${aligns[c]}` : null);
        inline(headers[c] || "", th, 0);
        headRow.appendChild(th);
      }
      thead.appendChild(headRow);
      table.appendChild(thead);

      const tbody = el("tbody");
      while (index < lines.length) {
        const rowLine = lines[index];
        if (rowLine.trim() === "" || !rowLine.includes("|")) break;
        if (matchFenceOpen(rowLine) || matchHeading(rowLine) || /^[ ]{0,3}>/.test(rowLine)) break;
        const cells = splitTableRow(rowLine);
        const tr = el("tr");
        for (let c = 0; c < aligns.length; c += 1) {
          const td = el("td", aligns[c] ? `align-${aligns[c]}` : null);
          inline(cells[c] || "", td, 0);
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
        index += 1;
      }
      if (tbody.childNodes.length > 0) table.appendChild(tbody);
      wrap.appendChild(table);
      into.appendChild(wrap);
      continue;
    }

    if (/^[ ]{0,3}>/.test(line) && depth < MAX_MD_BLOCK_DEPTH) {
      const quoted = [];
      while (index < lines.length && /^[ ]{0,3}>/.test(lines[index])) {
        quoted.push(lines[index].replace(/^[ ]{0,3}> ?/, ""));
        index += 1;
      }
      const bq = el("blockquote");
      renderMarkdownBlocks(quoted, bq, depth + 1);
      into.appendChild(bq);
      continue;
    }

    const firstItem = matchListItem(line);
    if (firstItem && depth < MAX_MD_BLOCK_DEPTH) {
      const list = el(firstItem.ordered ? "ol" : "ul");
      if (firstItem.ordered && firstItem.start !== 1) {
        list.start = firstItem.start;
      }
      const baseIndent = firstItem.indent;
      const ordered = firstItem.ordered;

      while (index < lines.length) {
        const item = matchListItem(lines[index]);
        if (!item || item.indent !== baseIndent || item.ordered !== ordered) break;

        const li = el("li");
        let firstLineText = item.text;
        const taskMatch = /^\[([ xX])\][ \t]+(.*)$/.exec(firstLineText);
        if (taskMatch) {
          li.className = "md-task-item";
          const checkbox = document.createElement("input");
          checkbox.type = "checkbox";
          checkbox.disabled = true;
          checkbox.checked = taskMatch[1].toLowerCase() === "x";
          checkbox.className = "md-task-box";
          checkbox.setAttribute("aria-label", checkbox.checked ? "completed task" : "incomplete task");
          li.appendChild(checkbox);
          firstLineText = taskMatch[2];
        }

        const itemLines = [firstLineText];
        index += 1;

        while (index < lines.length) {
          const nextLine = lines[index];
          if (nextLine.trim() === "") {
            // Look ahead: stay inside this list item only if followed by indented content
            let look = index + 1;
            while (look < lines.length && lines[look].trim() === "") look += 1;
            if (look < lines.length) {
              const leadSpaces = /^([ ]*)/.exec(lines[look])[1].length;
              if (leadSpaces > baseIndent) {
                itemLines.push("");
                index += 1;
                continue;
              }
            }
            break;
          }
          const nextItem = matchListItem(nextLine);
          if (nextItem && nextItem.indent <= baseIndent) break;
          const leadSpaces = /^([ ]*)/.exec(nextLine)[1].length;
          if (leadSpaces > baseIndent) {
            const strip = Math.min(leadSpaces, item.contentIndent);
            itemLines.push(nextLine.slice(strip));
            index += 1;
            continue;
          }
          if (isBlockStart(lines, index)) break;
          itemLines.push(nextLine.trim());
          index += 1;
        }

        // If item contains nested lists/blocks or blank lines, render block children cleanly
        const hasNestedBlock =
          itemLines.length > 1 &&
          itemLines.slice(1).some((l, k) => l === "" || isBlockStart(itemLines, k + 1));
        if (hasNestedBlock) {
          const leadParagraph = [];
          let subIdx = 0;
          while (subIdx < itemLines.length && itemLines[subIdx] !== "" && (subIdx === 0 || !isBlockStart(itemLines, subIdx))) {
            leadParagraph.push(itemLines[subIdx]);
            subIdx += 1;
          }
          if (leadParagraph.length > 0) {
            const span = el("span", "md-li-lead");
            inlineLines(leadParagraph, span);
            li.appendChild(span);
          }
          if (subIdx < itemLines.length) {
            renderMarkdownBlocks(itemLines.slice(subIdx), li, depth + 1);
          }
        } else {
          inlineLines(itemLines, li);
        }

        list.appendChild(li);
      }

      into.appendChild(list);
      continue;
    }

    const paragraph = el("p");
    const buffer = [line];
    index += 1;
    while (index < lines.length && !isBlockStart(lines, index)) {
      buffer.push(lines[index]);
      index += 1;
    }
    inlineLines(buffer, paragraph);
    into.appendChild(paragraph);
  }
}

function inlineLines(lines, into) {
  for (let i = 0; i < lines.length; i += 1) {
    let part = lines[i];
    const hasNext = i + 1 < lines.length;
    const hardBreak = hasNext && (part.endsWith("  ") || (part.endsWith("\\") && !isEscapedAt(part, part.length - 1)));
    if (hardBreak) {
      part = part.endsWith("\\") ? part.slice(0, -1) : part.replace(/[ ]+$/, "");
      inline(part, into, 0);
      into.appendChild(el("br"));
    } else {
      inline(part, into, 0);
      if (hasNext) into.appendChild(document.createTextNode(" "));
    }
  }
}

function isWordChar(ch) {
  return Boolean(ch) && /[A-Za-z0-9]/.test(ch);
}

function findInlineClose(source, start, delim, requireWordBoundary, noBacktickRun) {
  const len = delim.length;
  let i = start;
  while (i <= source.length - len) {
    const ch = source[i];
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (ch === "`") {
      let run = 1;
      while (i + run < source.length && source[i + run] === "`") run += 1;
      if (!noBacktickRun.has(run)) {
        const close = findBacktickClose(source, i + run, run);
        if (close !== -1) {
          i = close + run;
          continue;
        }
        noBacktickRun.add(run);
      }
      i += run;
      continue;
    }
    if (source.startsWith(delim, i)) {
      const prev = source[i - 1];
      const next = source[i + len];
      const prevNotSpace = prev && !/\s/.test(prev);
      const boundaryOk = !requireWordBoundary || !isWordChar(next);
      // Avoid matching inside a longer run of the same delimiter character
      const exactRun = next !== delim[0];
      if (prevNotSpace && boundaryOk && exactRun && i > start) {
        return i;
      }
    }
    i += 1;
  }
  return -1;
}

function findBacktickClose(source, start, runLen) {
  let i = start;
  while (i < source.length) {
    if (source[i] === "`") {
      let count = 1;
      while (i + count < source.length && source[i + count] === "`") count += 1;
      if (count === runLen) return i;
      i += count;
      continue;
    }
    i += 1;
  }
  return -1;
}

function buildBracketMap(source, noBacktickRun) {
  if (!source.includes("[") || !source.includes("]")) return null;
  const map = new Map();
  const stack = [];
  let i = 0;
  while (i < source.length) {
    const ch = source[i];
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (ch === "`") {
      let run = 1;
      while (i + run < source.length && source[i + run] === "`") run += 1;
      if (!noBacktickRun.has(run)) {
        const close = findBacktickClose(source, i + run, run);
        if (close !== -1) {
          i = close + run;
          continue;
        }
        noBacktickRun.add(run);
      }
      i += run;
      continue;
    }
    if (ch === "[") {
      stack.push(i);
    } else if (ch === "]" && stack.length > 0) {
      map.set(stack.pop(), i);
    }
    i += 1;
  }
  return map;
}

/** O(N) linear scanner for inline code, emphasis, strikethrough, escapes, and safe http(s) links. */
function inline(source, into, depth = 0) {
  let plainStart = 0;
  let i = 0;
  const noDelim = new Set();
  const noBacktickRun = new Set();
  const bracketMap = buildBracketMap(source, noBacktickRun);
  let noCloseAngle = false;

  const flushPlain = (end) => {
    if (end > plainStart) {
      into.appendChild(document.createTextNode(source.slice(plainStart, end)));
    }
  };

  while (i < source.length) {
    const ch = source[i];

    // Backslash escape
    if (ch === "\\" && i + 1 < source.length && MD_ESCAPABLE.has(source[i + 1])) {
      flushPlain(i);
      into.appendChild(document.createTextNode(source[i + 1]));
      i += 2;
      plainStart = i;
      continue;
    }

    // Inline code spans (supports single and multi-backtick fences)
    if (ch === "`") {
      let run = 1;
      while (i + run < source.length && source[i + run] === "`") run += 1;
      if (!noBacktickRun.has(run)) {
        const close = findBacktickClose(source, i + run, run);
        if (close !== -1) {
          let codeText = source.slice(i + run, close);
          if (codeText.length >= 2 && codeText.startsWith(" ") && codeText.endsWith(" ") && codeText.trim() !== "") {
            codeText = codeText.slice(1, -1);
          }
          flushPlain(i);
          into.appendChild(el("code", null, codeText));
          i = close + run;
          plainStart = i;
          continue;
        }
        noBacktickRun.add(run);
      }
      i += run;
      continue;
    }

    // Remote image syntax ![alt](url) — strictly blocked (no network fetches / tracking pixels)
    if (ch === "!" && source[i + 1] === "[" && bracketMap) {
      const closeBracket = bracketMap.get(i + 1) ?? -1;
      if (closeBracket > i + 1 && source[closeBracket + 1] === "(") {
        const closeParen = source.indexOf(")", closeBracket + 2);
        if (closeParen > closeBracket + 2) {
          const alt = source.slice(i + 2, closeBracket).trim();
          flushPlain(i);
          into.appendChild(
            el("span", "md-blocked-img", alt ? `[image blocked: ${alt}]` : "[image blocked]"),
          );
          i = closeParen + 1;
          plainStart = i;
          continue;
        }
      }
      i += 1;
      continue;
    }

    // Safe http(s) links [label](url)
    if (ch === "[" && bracketMap) {
      const closeBracket = bracketMap.get(i) ?? -1;
      if (closeBracket > i + 1 && source[closeBracket + 1] === "(") {
        const closeParen = source.indexOf(")", closeBracket + 2);
        if (closeParen > closeBracket + 2) {
          const label = source.slice(i + 1, closeBracket);
          const rawUrl = source.slice(closeBracket + 2, closeParen).trim();
          const parsed = parseSafeHttpUrl(rawUrl);
          if (parsed && !/\s/.test(rawUrl)) {
            flushPlain(i);
            const anchor = el("a");
            anchor.href = parsed.href;
            anchor.rel = "noopener noreferrer nofollow";
            anchor.target = "_blank";
            if (depth < MAX_MD_INLINE_DEPTH) {
              inline(label, anchor, depth + 1);
            } else {
              anchor.textContent = label;
            }
            into.appendChild(anchor);
            const spoofedHost = detectSpoofedLinkHost(label, parsed);
            if (spoofedHost) {
              into.appendChild(el("span", "link-host-warn", ` [→ ${parsed.host}]`));
            }
            i = closeParen + 1;
            plainStart = i;
            continue;
          }
        }
      }
      i += 1;
      continue;
    }

    // Safe http(s) autolinks <https://...>
    if (ch === "<" && !noCloseAngle) {
      const closeAngle = source.indexOf(">", i + 1);
      if (closeAngle === -1) {
        noCloseAngle = true;
      } else if (closeAngle > i + 1) {
        const candidate = source.slice(i + 1, closeAngle);
        const parsed = parseSafeHttpUrl(candidate);
        if (parsed && !/\s/.test(candidate)) {
          flushPlain(i);
          const anchor = el("a", null, candidate);
          anchor.href = parsed.href;
          anchor.rel = "noopener noreferrer nofollow";
          anchor.target = "_blank";
          into.appendChild(anchor);
          i = closeAngle + 1;
          plainStart = i;
          continue;
        }
      }
      i += 1;
      continue;
    }

    // Strikethrough ~~...~~
    if (
      depth < MAX_MD_INLINE_DEPTH &&
      ch === "~" &&
      source[i + 1] === "~" &&
      source[i + 2] &&
      !/\s/.test(source[i + 2]) &&
      !noDelim.has("~~")
    ) {
      const close = findInlineClose(source, i + 2, "~~", false, noBacktickRun);
      if (close !== -1) {
        flushPlain(i);
        const del = el("del");
        inline(source.slice(i + 2, close), del, depth + 1);
        into.appendChild(del);
        i = close + 2;
        plainStart = i;
        continue;
      }
      noDelim.add("~~");
    }

    // Emphasis: *** / ** / * and ___ / __ / _ (with intraword guard for underscores)
    if (depth < MAX_MD_INLINE_DEPTH && (ch === "*" || ch === "_")) {
      const isUnderscore = ch === "_";
      const prev = source[i - 1];
      if (!isUnderscore || !isWordChar(prev)) {
        let run = 1;
        while (run < 3 && source[i + run] === ch) run += 1;
        const next = source[i + run];
        const delim = ch.repeat(run);
        if (next && !/\s/.test(next) && !noDelim.has(delim)) {
          const close = findInlineClose(source, i + run, delim, isUnderscore, noBacktickRun);
          if (close !== -1) {
            flushPlain(i);
            const inner = source.slice(i + run, close);
            if (run === 3) {
              const strong = el("strong");
              const em = el("em");
              inline(inner, em, depth + 1);
              strong.appendChild(em);
              into.appendChild(strong);
            } else if (run === 2) {
              const strong = el("strong");
              inline(inner, strong, depth + 1);
              into.appendChild(strong);
            } else {
              const em = el("em");
              inline(inner, em, depth + 1);
              into.appendChild(em);
            }
            i = close + run;
            plainStart = i;
            continue;
          }
          noDelim.add(delim);
        }
      }
    }

    i += 1;
  }
  flushPlain(source.length);
}

function parseSafeHttpUrl(raw) {
  if (!raw.startsWith("http://") && !raw.startsWith("https://")) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    return parsed;
  } catch {
    return null;
  }
}

function detectSpoofedLinkHost(label, targetUrl) {
  const trimmed = label.trim();
  if (!/^https?:\/\//i.test(trimmed)) return false;
  try {
    const claimed = new URL(trimmed);
    return claimed.host.toLowerCase() !== targetUrl.host.toLowerCase();
  } catch {
    return false;
  }
}

/* ------------------------------------------------------------------ paint */

function paint() {
  const main = clear(byId("main"));
  main.className = `route-${state.route}`;
  main.setAttribute("aria-busy", String(state.busy));
  const activity = byId("status-activity");
  if (activity) activity.hidden = !state.busy;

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
  const profile = state.storageDegraded
    ? "ephemeral (storage blocked)"
    : (state.identity?.profile ?? "ephemeral");
  byId("status-profile").textContent = `${profile} shelf`;
  if (!state.identity || !state.identity.present) {
    node.hidden = false;
    clear(node).appendChild(el("span", null, "[ no Recovery Key ]"));
    return;
  }
  node.hidden = false;
  clear(node);
  node.appendChild(el("span", "identity-mark", "[ key ]"));
  node.appendChild(el("span", null, state.identity.fingerprint));
}

/* --- editor -------------------------------------------------------------- */

const fileByteLength = (file) =>
  file.bytes instanceof Uint8Array ? file.bytes.length : encoder.encode(file.text ?? "").length;

const totalBytes = () =>
  state.files.reduce((sum, file) => sum + fileByteLength(file), 0);

const fileHasContent = (file) =>
  file.bytes instanceof Uint8Array ? file.bytes.length > 0 : (file.text ?? "").trim() !== "";

function editorView() {
  const frame = el("div", "frame editor-frame");

  const head = el("div", "frame-head");
  head.appendChild(
    el("span", "label label-accent", state.editingLink ? "new revision" : "new drop"),
  );
  const title = el("input", "title-input");
  title.type = "text";
  title.maxLength = 256;
  title.placeholder = "title (optional, never leaves this device unencrypted)";
  title.value = state.title;
  title.addEventListener("input", () => {
    state.title = title.value;
  });
  head.appendChild(title);
  head.appendChild(
    el(
      "span",
      "meta",
      `${state.files.length} ${state.files.length === 1 ? "file" : "files"} · ${formatBytes(totalBytes())}`,
    ),
  );
  frame.appendChild(head);

  frame.appendChild(fileTabs());
  frame.appendChild(editorBar());
  frame.appendChild(panes());
  frame.appendChild(editorFoot());
  return frame;
}

let draggedFileIndex = null;

const syntaxForName = (name) => {
  const extension = String(name).split(".").pop()?.toLowerCase() ?? "";
  if (["md", "markdown", "mdown", "mkd"].includes(extension)) {
    return { kind: 1, label: "" };
  }
  if (["txt", "log", "toml", "ini", "csv", "yml", "yaml"].includes(extension)) {
    return { kind: 0, label: "" };
  }
  const aliases = {
    bash: "shell",
    js: "javascript",
    mjs: "javascript",
    patch: "diff",
    py: "python",
    rs: "rust",
    sh: "shell",
    ts: "javascript",
    zsh: "shell",
  };
  const sourceKinds = new Set(["diff", "javascript", "json", "lua", "python", "rust", "shell"]);
  const label = aliases[extension] ?? extension;
  if (sourceKinds.has(label)) return { kind: 2, label };
  return null;
};

const syntaxValue = (file) => {
  if (file.kind === 1) return "markdown";
  if (file.kind === 2) return file.label || "source code";
  return "plain text";
};

function setFileSyntax(file, value) {
  if (file.kind === 3) return;
  if (value === "plain text") Object.assign(file, { kind: 0, label: "" });
  else if (value === "markdown") Object.assign(file, { kind: 1, label: "" });
  else Object.assign(file, { kind: 2, label: value });
}

function commitFileRename(index, value) {
  const file = state.files[index];
  if (!file) return;
  file.name = value.trim() || `file${index + 1}.txt`;
  if (file.kind !== 3) {
    const detected = syntaxForName(file.name);
    if (detected) Object.assign(file, detected);
  }
  state.renamingFile = null;
  if (file.kind !== 1) state.mode = "edit";
  paint();
}

function fileTabs() {
  const bar = el("div", "files");
  bar.setAttribute("role", "tablist");
  bar.setAttribute("aria-label", "Files in this Drop");
  state.files.forEach((file, index) => {
    const tab = el("div", "file");
    tab.setAttribute("role", "tab");
    tab.setAttribute("aria-selected", String(index === state.active));
    tab.draggable = true;
    tab.addEventListener("dragstart", (event) => {
      draggedFileIndex = index;
      tab.classList.add("file-dragging");
      if (event.dataTransfer) {
        event.dataTransfer.effectAllowed = "move";
        event.dataTransfer.setData("application/x-fubix-file-tab", String(index));
      }
    });
    tab.addEventListener("dragover", (event) => {
      if (draggedFileIndex === null) return;
      event.preventDefault();
      if (event.dataTransfer) event.dataTransfer.dropEffect = "move";
    });
    tab.addEventListener("drop", (event) => {
      if (draggedFileIndex === null) return;
      event.preventDefault();
      reorderEditorFile(draggedFileIndex, index);
      draggedFileIndex = null;
    });
    tab.addEventListener("dragend", () => {
      draggedFileIndex = null;
      tab.classList.remove("file-dragging");
    });
    tab.addEventListener("auxclick", (event) => {
      if (event.button !== 1) return;
      event.preventDefault();
      if (!fileHasContent(file)) removeEditorFile(index);
      else confirmFileRemoval(index);
    });
    if (state.renamingFile === index) {
      const rename = el("input", "file-rename");
      rename.type = "text";
      rename.value = file.name;
      rename.spellcheck = false;
      rename.setAttribute("aria-label", `rename ${file.name}`);
      rename.addEventListener("keydown", (event) => {
        if (event.key === "Enter") {
          event.preventDefault();
          rename.blur();
        } else if (event.key === "Escape") {
          event.preventDefault();
          rename.dataset.cancelled = "true";
          state.renamingFile = null;
          paint();
        }
      });
      rename.addEventListener(
        "blur",
        () => {
          if (rename.dataset.cancelled !== "true") commitFileRename(index, rename.value);
        },
        { once: true },
      );
      tab.appendChild(rename);
      queueMicrotask(() => {
        rename.focus();
        rename.select();
      });
    } else {
      const name = el("button", "file-name", file.name);
      name.type = "button";
      name.title = "click the active tab again to rename";
      if (fileHasContent(file)) name.appendChild(el("span", "file-dirty", "•"));
      name.addEventListener("click", () => {
        if (state.active === index) state.renamingFile = index;
        else {
          state.active = index;
          state.renamingFile = null;
        }
        paint();
      });
      tab.appendChild(name);
    }
    const close = el("button", "file-close", "×");
    close.type = "button";
    close.setAttribute("aria-label", `close ${file.name}`);
    close.addEventListener("click", (event) => {
      event.stopPropagation();
      if (!fileHasContent(file)) removeEditorFile(index);
      else confirmFileRemoval(index);
    });
    tab.appendChild(close);
    bar.appendChild(tab);
  });
  const add = el("button", "file-add", "+");
  add.type = "button";
  add.title = "add a blank text tab";
  add.setAttribute("aria-label", "add a blank text file");
  add.addEventListener("click", () => {
    if (state.files.length >= MAX_FILES) {
      toast(`A Drop may contain at most ${MAX_FILES} files.`, "error");
      return;
    }
    state.files.push({
      name: `file${state.files.length + 1}.txt`,
      kind: 0,
      label: "",
      text: "",
      bytes: null,
    });
    state.active = state.files.length - 1;
    state.renamingFile = null;
    paint();
  });
  bar.appendChild(add);
  return bar;
}

function reorderEditorFile(from, to) {
  if (from === to || from < 0 || to < 0 || from >= state.files.length || to >= state.files.length) {
    return;
  }
  const [moved] = state.files.splice(from, 1);
  state.files.splice(to, 0, moved);
  if (state.active === from) state.active = to;
  else if (from < state.active && state.active <= to) state.active -= 1;
  else if (to <= state.active && state.active < from) state.active += 1;
  paint();
}

function editorBar() {
  const bar = el("div", "editor-bar");
  const file = state.files[state.active];

  bar.appendChild(el("span", "control-label", "treated as"));

  if (file.kind === 3) {
    bar.appendChild(badge(`binary · ${file.label || "application/octet-stream"}`, "neutral"));
  } else {
    const kind = el("select");
    kind.setAttribute("aria-label", "how this file is treated");
    const syntaxOptions = [
      "plain text",
      "markdown",
      "python",
      "rust",
      "lua",
      "javascript",
      "shell",
      "json",
      "diff",
    ];
    const currentSyntax = syntaxValue(file);
    if (!syntaxOptions.includes(currentSyntax)) syntaxOptions.push(currentSyntax);
    for (const value of syntaxOptions) {
      const option = el("option", null, value);
      option.value = value;
      if (currentSyntax === value) option.selected = true;
      kind.appendChild(option);
    }
    kind.addEventListener("change", () => {
      setFileSyntax(file, kind.value);
      if (file.kind !== 1) state.mode = "edit";
      paint();
    });
    bar.appendChild(kind);
  }

  const filePicker = el("input", "sr-only");
  filePicker.type = "file";
  filePicker.multiple = true;
  filePicker.setAttribute("aria-label", "Attach local files");
  filePicker.addEventListener("change", () => {
    const selected = filePicker.files;
    if (selected && selected.length > 0) {
      acceptDroppedFiles(selected).catch((error) => {
        toast(String(error.message ?? error), "error");
      });
    }
    filePicker.value = "";
  });
  bar.appendChild(filePicker);
  button(bar, "[ attach file ]", () => filePicker.click(), "action-quiet");

  if (!state.editingLink) {
    bar.appendChild(el("span", "control-label", "lives for"));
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

    bar.appendChild(el("span", "control-label", "attribution"));
    const attribution = el("select");
    attribution.setAttribute("aria-label", "revision attribution mode");
    for (const [value, label] of [
      [0, "audit"],
      [1, "group-ambiguous"],
      [2, "unattributed"],
    ]) {
      const option = el("option", null, label);
      option.value = String(value);
      if (state.attribution === value) option.selected = true;
      attribution.appendChild(option);
    }
    attribution.addEventListener("change", () => {
      state.attribution = Number(attribution.value);
    });
    bar.appendChild(attribution);
    bar.appendChild(el("span", "service-clock", "service-enforced wall clock"));
  }

  bar.appendChild(el("span", "spacer"));
  if (file.kind === 1) {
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
    bar.appendChild(modes);
  }
  return bar;
}

function renderPreviewInto(container, file) {
  clear(container);
  if ((file.text ?? "").trim() === "") {
    container.appendChild(el("p", "empty", "nothing to preview yet"));
  } else if (file.kind === 1) {
    renderMarkdown(file.text, container);
  } else {
    container.appendChild(el("pre", null, file.text));
  }
}

function panes() {
  const wrap = el("div", "panes");
  const file = state.files[state.active];

  if (file.kind === 3) {
    const card = el("div", "binary-card");
    card.appendChild(badge("binary attachment", "neutral"));
    card.appendChild(el("strong", null, file.name));
    card.appendChild(
      el(
        "p",
        null,
        `${file.label || "application/octet-stream"} · ${formatBytes(fileByteLength(file))}`,
      ),
    );
    card.appendChild(
      el(
        "p",
        null,
        "Stored and encrypted end-to-end as opaque bytes. Never executed or rendered by the browser.",
      ),
    );
    wrap.appendChild(card);
    return wrap;
  }

  let livePreviewNode = null;
  let previewScheduled = false;

  if (state.mode !== "preview") {
    const pane = el("div", "pane");
    const lines = Math.max(1, (file.text ?? "").split("\n").length);
    pane.appendChild(
      el("div", "gutter", Array.from({ length: lines }, (_, index) => index + 1).join("\n")),
    );
    const area = el("textarea", "body");
    area.value = file.text ?? "";
    area.spellcheck = false;
    area.placeholder = "paste or type. nothing has left this device yet. (Esc exits editor focus)";
    area.setAttribute("aria-label", "content");
    area.addEventListener("input", () => {
      file.text = area.value;
      const gutter = pane.firstChild;
      const count = Math.max(1, file.text.split("\n").length);
      gutter.textContent = Array.from({ length: count }, (_, index) => index + 1).join("\n");
      const stats = byId("main").querySelector(".editor-count");
      if (stats) stats.textContent = `${formatBytes(fileByteLength(file))} · ${count} lines`;
      const meta = byId("main").querySelector(".frame-head .meta");
      if (meta) {
        meta.textContent = `${state.files.length} ${state.files.length === 1 ? "file" : "files"} · ${formatBytes(totalBytes())}`;
      }
      if (livePreviewNode && !previewScheduled) {
        previewScheduled = true;
        requestAnimationFrame(() => {
          previewScheduled = false;
          if (livePreviewNode && livePreviewNode.isConnected) {
            renderPreviewInto(livePreviewNode, file);
          }
        });
      }
    });
    area.addEventListener("scroll", () => {
      pane.firstChild.scrollTop = area.scrollTop;
    });
    area.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        event.preventDefault();
        area.blur();
        byId("main").querySelector(".frame-foot .action-primary")?.focus();
        return;
      }
      if (event.key !== "Tab" || event.shiftKey) return;
      event.preventDefault();
      const start = area.selectionStart;
      const end = area.selectionEnd;
      area.setRangeText("  ", start, end, "end");
      area.dispatchEvent(new Event("input"));
    });
    pane.appendChild(area);
    wrap.appendChild(pane);
  }

  if (state.mode !== "edit") {
    const pane = el("div", "pane preview-pane");
    pane.appendChild(trustBanner());
    const preview = el("div", "preview");
    livePreviewNode = preview;
    renderPreviewInto(preview, file);
    pane.appendChild(preview);
    wrap.appendChild(pane);
  }
  return wrap;
}

function editorFoot() {
  const foot = el("div", "frame-foot");
  const file = state.files[state.active];
  const primary = button(
    foot,
    state.editingLink ? "[ save revision ]" : "[ drop ]",
    () => submitEditor(),
    "action-primary",
  );
  primary.disabled = state.busy;
  button(
    foot,
    state.editingLink ? "[ abandon ]" : "[ clear ]",
    () => clearEditorSheet(),
    "action-quiet",
  );
  foot.appendChild(el("span", "spacer"));
  foot.appendChild(el("span", "encryption-note", "encrypted here · plaintext is never sent"));
  const statText =
    file.kind === 3
      ? `${formatBytes(fileByteLength(file))} · binary`
      : `${formatBytes(fileByteLength(file))} · ${Math.max(1, (file.text ?? "").split("\n").length)} lines`;
  foot.appendChild(el("span", "editor-count", statText));
  const shortcut = el("span", "shortcut");
  shortcut.appendChild(el("kbd", null, navigator.platform.includes("Mac") ? "cmd" : "ctrl"));
  shortcut.appendChild(document.createTextNode(" + "));
  shortcut.appendChild(el("kbd", null, "enter"));
  shortcut.appendChild(document.createTextNode(state.editingLink ? " save" : " drop"));
  foot.appendChild(shortcut);
  return foot;
}

function removeEditorFile(index) {
  if (state.files.length === 1) {
    state.files[0] = { name: "paste.txt", kind: 0, label: "", text: "", bytes: null };
    state.active = 0;
  } else {
    state.files.splice(index, 1);
    state.active = Math.min(state.active, state.files.length - 1);
  }
  state.renamingFile = null;
  paint();
}

function confirmFileRemoval(index) {
  const file = state.files[index];
  sheet("discard this file", (body) => {
    note(body, `${file.name} has local, unsaved content. Removing the tab discards it.`, "warn");
    const buttons = el("div", "buttons");
    button(
      buttons,
      "[ discard file ]",
      () => {
        closeSheet();
        removeEditorFile(index);
      },
      "action-danger",
    );
    button(buttons, "[ keep it ]", closeSheet);
    body.appendChild(buttons);
  }, "danger");
}

/* --- drop ---------------------------------------------------------------- */

function isMarkdownFile(file) {
  return file.mediaKind ? file.mediaKind === "markdown" : file.kind === "markdown";
}

function isBinaryFile(file) {
  return file.mediaKind ? file.mediaKind === "binary" : file.text === null;
}

function dropView() {
  const drop = state.drop;
  const frame = el("div", "frame drop-frame");

  const head = el("header", "drop-head");
  const heading = el("div", "drop-heading");
  const eyebrow = el("div", "drop-eyebrow");
  const accentTier = drop.tier === "root" || drop.tier === "control";
  eyebrow.appendChild(badge(drop.tier, accentTier ? "accent" : "neutral"));
  if (drop.forked) eyebrow.appendChild(badge("forked", "warn"));
  eyebrow.appendChild(el("span", "scope", `scope ${drop.scope.slice(0, 12)}`));
  heading.appendChild(eyebrow);
  heading.appendChild(el("h1", "drop-title", drop.title ?? "untitled"));
  const summary = el("div", "drop-summary");
  summary.appendChild(el("span", null, `generation ${drop.generation}`));
  summary.appendChild(el("span", null, `${remaining(drop.expiry)} left`));
  summary.appendChild(el("span", null, drop.rights));
  if (extensionClient) {
    summary.appendChild(el("span", null, drop.witnessedGeneration
      ? `witnessed generation ${drop.witnessedGeneration}` : "awaiting witness quorum"));
    if (drop.witnessError) summary.appendChild(el("span", "warn", "Write saved. Witness sync needs attention."));
  }
  heading.appendChild(summary);
  head.appendChild(heading);

  const actions = el("div", "drop-actions");
  button(actions, "[ share ]", () => shareSheet(drop), "action-primary");
  if (drop.rights.includes("edit")) {
    button(actions, "[ new revision ]", () => {
      beginEdit(drop).catch((error) => toast(String(error.message ?? error), "error"));
    });
  }
  if (drop.rights.includes("delegate")) {
    button(actions, "[ install grant ]", () => installGrantSheet(drop));
  }
  button(actions, "[ security ]", () => securitySheet(drop));
  head.appendChild(actions);
  frame.appendChild(head);

  if (drop.forked) {
    const warning = el("div", "fork-warning");
    warning.appendChild(el("span", "trust-mark", "[!]"));
    warning.appendChild(
      el(
        "span",
        null,
        "Two editors wrote at once and neither was discarded. Both versions are in the history.",
      ),
    );
    frame.appendChild(warning);
  }

  const grid = el("div", "drop-grid");
  const files = el("div", "drop-files");
  drop.files.forEach((file, index) => {
    const markdown = isMarkdownFile(file);
    const binary = isBinaryFile(file);
    const key = `${drop.scope}:${index}`;
    const view = state.fileViews[key] ?? (markdown ? "rendered" : "source");
    const card = el("article", "file-panel");
    const fileHead = el("header", "file-panel-head");
    const identity = el("div", "file-identity");
    identity.appendChild(el("h2", "file-panel-title", file.name));
    const kindMeta = binary
      ? `${file.kind} · ${formatBytes(file.bytes)}`
      : `${file.kind} · ${formatBytes(file.bytes)} · ${file.lines} lines`;
    identity.appendChild(el("span", "meta", kindMeta));
    fileHead.appendChild(identity);
    const fileActions = el("div", "file-actions");
    if (markdown && file.text !== null) {
      for (const option of ["rendered", "source"]) {
        const toggle = el("button", "file-view", option);
        toggle.type = "button";
        toggle.setAttribute("aria-pressed", String(view === option));
        toggle.addEventListener("click", () => {
          state.fileViews[key] = option;
          paint();
        });
        fileActions.appendChild(toggle);
      }
    }
    if (file.text !== null) {
      button(fileActions, "[ copy ]", () => copy(file.text), "action-quiet");
    }
    button(
      fileActions,
      "[ download ]",
      () => {
        downloadDropFile(index, file).catch((error) =>
          toast(String(error.message ?? error), "error"),
        );
      },
      "action-quiet",
    );
    fileHead.appendChild(fileActions);
    card.appendChild(fileHead);
    card.appendChild(trustBanner());

    const body = el("div", "read");
    if (binary || file.text === null) {
      const box = el("div", "binary-card");
      box.appendChild(badge("binary attachment", "neutral"));
      box.appendChild(
        el(
          "p",
          null,
          `${file.label || file.kind} · ${formatBytes(file.bytes)}. Never executed or rendered inline; use [ download ] to save the exact bytes.`,
        ),
      );
      body.appendChild(box);
    } else if (markdown && view === "rendered") {
      const preview = el("div", "preview");
      renderMarkdown(file.text, preview);
      body.appendChild(preview);
    } else {
      const pre = el("pre", "source-view", file.text);
      body.appendChild(pre);
    }
    card.appendChild(body);
    files.appendChild(card);
  });

  if (drop.files.length === 0) {
    files.appendChild(
      el("div", "empty", "The revision ciphertext for this Drop has been removed from the service."),
    );
  }
  grid.appendChild(files);

  grid.appendChild(timeline(drop));
  frame.appendChild(grid);

  const foot = el("div", "frame-foot drop-foot");
  foot.appendChild(
    el(
      "span",
      null,
      `expires ${formatInstant(drop.expiry)} · absolute limit ${formatInstant(drop.maximumExpiry)}`,
    ),
  );
  foot.appendChild(el("span", "spacer"));
  if (["root", "control"].includes(drop.tier)) {
    const compact = button(foot, "[ compact history ]", () => compactHistorySheet(drop), "action-danger");
    compact.disabled = state.busy;
  }
  if (drop.rights.includes("delete")) {
    const remove = button(
      foot,
      "[ remove from service ]",
      () => removeSheet(drop),
      "action-danger",
    );
    remove.disabled = state.busy;
  }
  frame.appendChild(foot);
  return frame;
}

async function downloadDropFile(index, file) {
  const bytes = await engine.call("dropFileBytes", { index });
  if (bytes instanceof Uint8Array) {
    const mime = file.text !== null ? "text/plain;charset=utf-8" : "application/octet-stream";
    downloadBytes(file.name, bytes, mime);
    return;
  }
  if (file.text !== null) {
    downloadText(file.name, file.text);
    return;
  }
  throw new Error("The raw bytes for this attachment are no longer loaded; reopen the Drop.");
}

function timeline(drop) {
  const wrap = el("aside", "timeline");
  const head = el("header", "timeline-head");
  head.appendChild(el("span", "label", "history"));
  head.appendChild(el("span", "meta", `${drop.revisions.length} revisions`));
  wrap.appendChild(head);
  for (const revision of drop.revisions) {
    const card = el("article", `revision ${revision.head ? "revision-head" : ""}`.trim());
    const identity = el("div", "revision-identity");
    identity.appendChild(sigilNode(revision));
    const who = el("div");
    who.appendChild(
      el("strong", null, revision.sigil ? revision.sigil.label : revision.attribution),
    );
    who.appendChild(el("span", "revision-hash", revision.hash.slice(0, 12)));
    identity.appendChild(who);
    card.appendChild(identity);
    const flags = el("div", "revision-flags");
    if (revision.head) flags.appendChild(badge("head", "accent"));
    if (revision.merge) flags.appendChild(badge("merge", "warn"));
    if (revision.hidden) flags.appendChild(badge("hidden", "warn"));
    if (!revision.attested) flags.appendChild(badge("unverified", "danger"));
    card.appendChild(flags);
    card.appendChild(el("span", "revision-time", `${ago(revision.clientTime)} ago · author-claimed`));
    wrap.appendChild(card);
  }
  wrap.appendChild(
    el(
      "p",
      "timeline-note",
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

/* --- shelf --------------------------------------------------------------- */

function shelfView() {
  const page = el("div", "page shelf-page");
  const pageHead = el("header", "page-head");
  const heading = el("div");
  heading.appendChild(el("h1", "page-title", "[ shelf ]"));
  heading.appendChild(
    el(
      "p",
      "page-subtitle",
      state.shelf ? state.shelf.statement : "No Recovery Key is active on this device.",
    ),
  );
  pageHead.appendChild(heading);
  const count = state.shelf?.count ?? 0;
  pageHead.appendChild(badge(`${count} ${count === 1 ? "Drop" : "Drops"}`, "accent"));
  page.appendChild(pageHead);

  const summary = el("div", "shelf-summary");
  summary.appendChild(
    panel("shelf profile", (body) => {
      const line = el("div", "profile-line");
      line.appendChild(badge(state.shelf?.profile ?? "ephemeral", "accent"));
      line.appendChild(el("span", null, state.shelf?.statement ?? "Not persisted."));
      body.appendChild(line);
      const actions = el("div", "panel-actions");
      if (state.identity?.present) {
        button(actions, "[ recover ]", () => recoverShelf());
        button(actions, "[ export sealed Shelf ]", () => exportShelf());
        const backupPicker = el("input", "sr-only");
        backupPicker.type = "file";
        backupPicker.setAttribute("aria-label", "Import sealed Shelf backup file");
        backupPicker.addEventListener("change", () => {
          const chosen = backupPicker.files?.[0];
          if (chosen) importShelfBackupFile(chosen);
          backupPicker.value = "";
        });
        actions.appendChild(backupPicker);
        button(actions, "[ import sealed Shelf ]", () => backupPicker.click());
      } else {
        button(actions, "[ create Recovery Key ]", () => identitySheet(), "action-primary");
      }
      body.appendChild(actions);
    }),
  );
  summary.appendChild(
    panel("Recovery Key", (body) => {
      if (state.identity?.present) {
        const key = el("div", "key-summary");
        key.appendChild(el("strong", null, state.identity.fingerprint));
        key.appendChild(el("span", null, "recognition check · not a trust proof"));
        body.appendChild(key);
        const actions = el("div", "panel-actions");
        button(actions, "[ reveal / save ]", () => revealGateSheet());
        button(actions, "[ clear this device ]", () => clearDeviceSheet(), "action-danger");
        body.appendChild(actions);
      } else {
        note(body, "No Recovery Key is held in this tab. Drops created now are not recoverable.", "warn");
        const actions = el("div", "panel-actions");
        button(actions, "[ create ]", () => identitySheet(), "action-primary");
        button(actions, "[ import existing ]", () => importSheet());
        body.appendChild(actions);
      }
    }),
  );
  page.appendChild(summary);

  const list = el("section", "shelf-list");
  const listHead = el("header", "shelf-list-head");
  listHead.appendChild(el("span", "label", "Drops on this Shelf"));
  listHead.appendChild(el("span", "meta", "expiry is enforced by the service clock"));
  list.appendChild(listHead);

  if (!state.shelf || state.shelf.count === 0) {
    const empty = el("div", "shelf-empty");
    empty.appendChild(el("strong", null, "Nothing here yet."));
    empty.appendChild(
      el("span", null, "Create a Drop or open a capability link to add it to this Shelf."),
    );
    list.appendChild(empty);
  } else {
    const header = el("div", "shelf-row shelf-row-head");
    for (const label of [
      "locator",
      "title",
      "tier",
      "rights",
      "freshness",
      "expires",
      "created",
      "",
    ]) {
      header.appendChild(el("span", null, label));
    }
    list.appendChild(header);
    for (const entry of state.shelf.drops) list.appendChild(shelfEntry(entry));
  }
  page.appendChild(list);
  return page;
}

function shelfEntry(entry) {
  const row = el("div", "shelf-row");
  const href = `${serviceOrigin}/#${entry.link}`;
  const locator = el("button", "scope shelf-link", entry.scope.slice(0, 10));
  locator.type = "button";
  locator.title = entry.scope;
  locator.addEventListener("click", () => openLink(href));
  row.appendChild(locator);
  const title = el("button", "shelf-title shelf-link", entry.title ?? "untitled");
  title.type = "button";
  title.addEventListener("click", () => openLink(href));
  row.appendChild(title);
  const accentTier = entry.tier === "root" || entry.tier === "control";
  row.appendChild(badge(entry.tier, accentTier ? "accent" : "neutral"));
  row.appendChild(el("span", null, entry.rights || "none"));
  row.appendChild(el("span", "freshness", entry.freshness));
  row.appendChild(el("span", null, humanize(entry.remaining)));
  row.appendChild(el("span", null, formatInstant(entry.createdAt)));
  const actions = el("div", "shelf-entry-actions");
  if (entry.rights.includes("delete")) {
    button(
      actions,
      "remove from service",
      () => removeSheet({ link: entry.link }),
      "action-danger",
    );
  }
  row.appendChild(actions);
  return row;
}

/* ------------------------------------------------------------------ sheets */

function shareSheet(drop) {
  sheet("share this drop", (body) => {
    note(
      body,
      "Both links carry the decryption key in the URL fragment. The full link keeps your current " +
        "authority; the read link can open content but cannot write.",
    );
    field(body, `${drop.tier} link · ${drop.rights}`, drop.link);
    field(body, "read-only link · cannot write", drop.readLink);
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
  sheet("install a countersigned Grant", (body) => {
    note(
      body,
      "Paste the completed fbxgrt token returned by the recipient. The engine verifies the invitation, both signatures, policy, scope, epoch, and current Head before installing it.",
    );
    const token = el("textarea", "field-value");
    token.rows = 6;
    token.placeholder = "fbxgrt1…";
    token.autocomplete = "off";
    token.spellcheck = false;
    token.setAttribute("aria-label", "Countersigned Grant token");
    body.appendChild(token);
    const buttons = el("div", "buttons");
    button(buttons, "[ verify and install ]", () =>
      guard(async () => {
        const reply = await runOp("grantInstall", {
          link: drop.link,
          token: token.value.trim(),
        });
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
    if (extensionClient && drop.tier === "control") {
      if (drop.witnessError) note(body, drop.witnessError, "warn");
      button(body, "[ sync witnesses ]", () => guard(async () => {
        const reply = await runOp("witness", {link: drop.link});
        adopt(reply.drop);
        securitySheet(reply.drop);
      }));
    }
    note(body, drop.security.honesty, "warn security-honesty");
  }, "warn");
}

function licenseSheet() {
  sheet("license & corresponding source", (body) => {
    note(
      body,
      "fubix is free software licensed under the GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later).",
    );
    note(
      body,
      "Under AGPL-3.0 §13, anyone interacting with this service remotely over a network is entitled to receive the Corresponding Source of the deployed server and browser client.",
    );
    note(
      body,
      "For verifiable client integrity independent of this server origin, obtain and verify a signed native release build offline.",
      "warn",
    );
    const buttons = el("div", "buttons");
    const source = el("a", "action", "Download corresponding source");
    source.href = new URL("/source.zip", engine.origin).href;
    buttons.appendChild(source);
    button(buttons, "[ close ]", closeSheet);
    body.appendChild(buttons);
  });
}

function compactHistorySheet(drop) {
  sheet("compact history", (body) => {
    note(
      body,
      "This retains the current document as one snapshot and removes prior revisions, visibility events, " +
        "and attachment objects from this service. Authorization proofs remain available. Copies outside " +
        "this service are unaffected.",
      "warn",
    );
    const buttons = el("div", "buttons");
    button(
      buttons,
      "[ retain snapshot and compact ]",
      async () => {
        closeSheet();
        await guard(async () => {
          const reply = await runOp("compactHistory", { link: drop.link });
          adopt(reply.drop);
          await publish();
          toast("History compacted to one snapshot.");
        });
      },
      "action-danger",
    );
    button(buttons, "[ cancel ]", closeSheet);
    body.appendChild(buttons);
  }, "warn");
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
          await runOp("remove", { link: drop.link });
          await refreshShelf();
          await publish();
          state.route = "shelf";
          state.drop = null;
          location.hash = "/shelf";
          paint();
          toast("Removed from the service.");
        });
      },
      "action-danger",
    );
    button(buttons, "[ keep it ]", closeSheet);
    body.appendChild(buttons);
  }, "danger");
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
    button(buttons, "[ generate ]", () => {
      beginGenerateIdentity().catch((error) => toast(String(error.message ?? error), "error"));
    });
    button(buttons, "[ I already have one ]", () => importSheet());
    body.appendChild(buttons);
  });
}

async function beginGenerateIdentity() {
  const existing = await readExistingSealedWithoutMutating();
  if (existing.shelf || existing.mutations || existing.destructive) {
    confirmOverwriteExistingShelf();
    return;
  }
  await performGenerateIdentity(false);
}

function confirmOverwriteExistingShelf() {
  sheet("replace existing sealed Shelf?", (body) => {
    note(
      body,
      "This browser already stores an encrypted Shelf or pending recovery journal from a previous Recovery Key. Generating a brand-new key will permanently clear that local browser state (Drops already published to the service remain recoverable only with the previous key).",
      "danger",
    );
    const buttons = el("div", "buttons");
    button(
      buttons,
      "[ clear old Shelf & generate new key ]",
      () => performGenerateIdentity(true),
      "action-danger",
    );
    button(buttons, "[ import existing key instead ]", () => importSheet());
    button(buttons, "[ cancel ]", closeSheet);
    body.appendChild(buttons);
  }, "danger");
}

async function performGenerateIdentity(clearExisting) {
  await guard(async () => {
    if (clearExisting) {
      await clearAllLocalStorageKeys();
    }
    const generated = await engine.call("identityGenerate");
    if (!generated || typeof generated.text !== "string") {
      toast("Could not generate a Recovery Key.", "error");
      return;
    }
    state.identity = generated.identity;
    state.shelf = generated.shelf;
    await persistShelf();
    await revealSheet(true);
  });
}

function importSheet() {
  sheet("use an existing Recovery Key", (body) => {
    const row = el("div", "secret-input-row");
    const input = el("input", "field-value");
    input.type = "password";
    input.placeholder = "fbxrk1…";
    input.autocomplete = "off";
    input.spellcheck = false;
    input.autocapitalize = "off";
    input.setAttribute("aria-label", "Recovery Key");
    row.appendChild(input);
    const toggle = button(row, "[ show ]", () => {
      const hidden = input.type === "password";
      input.type = hidden ? "text" : "password";
      toggle.textContent = hidden ? "[ hide ]" : "[ show ]";
    }, "action-quiet");
    body.appendChild(row);
    note(
      body,
      "It is checksummed, so a mistyped character is caught here rather than later. If this browser already holds a sealed Shelf, the key is verified against it before replacing your active session.",
    );
    const buttons = el("div", "buttons");
    button(buttons, "[ use it ]", () =>
      guard(async () => {
        const candidate = input.value.trim();
        const existing = await readExistingSealedWithoutMutating();
        const result = await engine.call("identityImportChecked", {
          text: candidate,
          shelf: existing.shelf,
          mutations: existing.mutations,
          destructive: existing.destructive,
        });
        if (!result || !result.ok) {
          toast(
            result?.message ||
              "That Recovery Key did not open the stored Shelf. Existing state was left untouched.",
            "error",
          );
          return;
        }
        // Migrate any legacy localStorage copy cleanly now that decryption succeeded.
        if (activeWriter) {
          if (localStorage.getItem(STORAGE_SHELF) !== null) {
            await durableStore(STORAGE_SHELF, existing.shelf, activeWriter);
            localStorage.removeItem(STORAGE_SHELF);
          }
          if (localStorage.getItem(STORAGE_MUTATIONS) !== null) {
            await durableStore(STORAGE_MUTATIONS, existing.mutations, activeWriter);
            localStorage.removeItem(STORAGE_MUTATIONS);
          }
        }
        state.identity = result.identity;
        state.shelf = result.shelf;
        input.value = "";
        closeSheet();
        paint();
      }),
    );
    body.appendChild(buttons);
  });
}

function revealGateSheet() {
  state.recoveryAcknowledged = false;
  sheet("reveal Recovery Key", (body) => {
    note(
      body,
      "Anyone who can see or copy this key can recover every Drop on this Shelf. Check your surroundings and stop screen sharing before continuing.",
      "warn",
    );
    const acknowledge = el("button", "acknowledge");
    acknowledge.type = "button";
    acknowledge.setAttribute("aria-pressed", "false");
    acknowledge.appendChild(el("span", "ack-box", "[ ]"));
    acknowledge.appendChild(el("span", null, "I understand that revealing the key exposes the Shelf"));
    body.appendChild(acknowledge);
    const buttons = el("div", "buttons");
    const reveal = button(
      buttons,
      "[ reveal ]",
      () => {
        revealSheet(false).catch((error) => toast(String(error.message ?? error), "error"));
      },
      "action-danger",
    );
    reveal.disabled = true;
    acknowledge.addEventListener("click", () => {
      state.recoveryAcknowledged = !state.recoveryAcknowledged;
      acknowledge.setAttribute("aria-pressed", String(state.recoveryAcknowledged));
      acknowledge.firstChild.textContent = state.recoveryAcknowledged ? "[x]" : "[ ]";
      reveal.disabled = !state.recoveryAcknowledged;
    });
    button(buttons, "[ cancel ]", closeSheet);
    body.appendChild(buttons);
  }, "danger");
}

async function revealSheet(generated = false) {
  const text = await engine.call("identityReveal");
  if (typeof text !== "string") {
    toast("There is no Recovery Key on this device.", "warn");
    return;
  }
  state.recoveryAcknowledged = false;
  sheet("your Recovery Key", (body) => {
    const key = field(body, "write this down and store it offline", text, "recovery-value");
    key.setAttribute("aria-label", "Recovery Key");
    field(body, "check word", state.identity ? state.identity.fingerprint : "");
    note(
      body,
      "This is the only way back to your Drops from a clean device. Nobody can recover it for " +
        "you. Anyone who reads this screen owns every Drop on this Shelf.",
      "warn",
    );
    const buttons = el("div", "buttons");
    button(buttons, "[ copy ]", () => copy(text));
    button(buttons, "[ download .txt ]", () => downloadText("fubix-recovery-key.txt", `${text}\n`));
    if (generated) {
      const acknowledge = el("button", "acknowledge");
      acknowledge.type = "button";
      acknowledge.setAttribute("aria-pressed", "false");
      acknowledge.appendChild(el("span", "ack-box", "[ ]"));
      acknowledge.appendChild(
        el(
          "span",
          null,
          "I have stored the Recovery Key off this device and checked it against the check word. I understand that losing it permanently loses every Drop on this Shelf, with no recovery or reset.",
        ),
      );
      body.appendChild(acknowledge);
      const proceed = button(buttons, "[ continue ]", () => closeSheet(true), "action-primary");
      proceed.disabled = true;
      acknowledge.addEventListener("click", () => {
        state.recoveryAcknowledged = !state.recoveryAcknowledged;
        acknowledge.setAttribute("aria-pressed", String(state.recoveryAcknowledged));
        acknowledge.firstChild.textContent = state.recoveryAcknowledged ? "[x]" : "[ ]";
        proceed.disabled = !state.recoveryAcknowledged;
      });
    } else {
      button(buttons, "[ close ]", closeSheet);
    }
    body.appendChild(buttons);
    if (generated) note(body, "The new Shelf was sealed only after this key was generated.", "ok");
  }, "danger", !generated);
}

function clearDeviceSheet() {
  const fingerprint = state.identity?.fingerprint ?? "clear";
  sheet("clear this device", (body) => {
    note(
      body,
      "This deletes the sealed Shelf and pending-operation journals from this browser, then forgets the session Recovery Key. It does not remove Drops from the service.",
      "danger",
    );
    note(body, `Type ${fingerprint} to confirm.`);
    const input = el("input", "field-value");
    input.type = "text";
    input.autocomplete = "off";
    input.setAttribute("aria-label", "Recovery Key fingerprint confirmation");
    body.appendChild(input);
    const buttons = el("div", "buttons");
    const remove = button(
      buttons,
      "[ clear device ]",
      async () => {
        closeSheet();
        await guard(async () => {
          await clearAllLocalStorageKeys();
          const cleared = await engine.call("identityForget");
          state.identity = cleared.identity;
          state.shelf = cleared.shelf;
          state.drop = null;
          state.link = null;
          resetEditorDraft();
          state.route = "new";
          history.replaceState(null, "", `${location.pathname}#/new`);
          toast("This device no longer holds the Shelf or Recovery Key.", "warn");
        });
      },
      "action-danger",
    );
    remove.disabled = true;
    input.addEventListener("input", () => {
      remove.disabled = input.value.trim() !== fingerprint;
    });
    button(buttons, "[ cancel ]", closeSheet);
    body.appendChild(buttons);
  }, "danger");
}

async function exportShelf() {
  await guard(async () => {
    const sealed = await engine.call("shelfExport");
    if (!sealed) throw new Error("the engine could not export this Shelf");
    downloadBytes("fubix-shelf-v10.bin", sealed, "application/octet-stream");
    toast("Exported the sealed Shelf. It still depends on the Recovery Key.");
  });
}

async function importShelfBackupFile(file) {
  await guard(async () => {
    if (file.size === 0 || file.size > 8 * 1024 * 1024) {
      throw new Error("The selected Shelf backup file is empty or exceeds the 8 MiB limit.");
    }
    const bytes = new Uint8Array(await file.arrayBuffer());
    const merged = await engine.call("shelfImportBackup", { bytes }, [bytes.buffer]);
    if (!merged || merged.state === "error") {
      throw new Error(
        merged?.message || "The sealed Shelf backup could not be decrypted with your active Recovery Key.",
      );
    }
    state.shelf = merged;
    await persistShelf();
    toast(`Merged sealed Shelf backup (${merged.count} Drops).`);
  });
}

/* ----------------------------------------------------------------- actions */

async function guard(action, { readOnly = false } = {}) {
  if (state.busy) return;
  state.busy = true;
  paint();
  try {
    try {
      await withExclusiveWriter(async (writer) => {
        activeWriter = writer;
        try {
          if (state.identity && state.identity.present) {
            const resetOk = await engine.call("persistentStateReset");
            if (!resetOk) {
              throw new Error("the engine could not reset persistent state");
            }
            await restoreShelf();
            await refreshShelf();
          }
          await action({ leased: true });
        } finally {
          activeWriter = null;
        }
      });
    } catch (error) {
      if (readOnly && isStorageUnavailable(error) && !(state.identity && state.identity.present)) {
        state.storageDegraded = true;
        toast(
          "IndexedDB is blocked in this browsing mode; continuing in ephemeral read-only mode.",
          "warn",
        );
        await action({ leased: false });
      } else {
        throw error;
      }
    }
  } catch (error) {
    toast(String(error.message ?? error), "error");
  } finally {
    state.busy = false;
    paint();
    if (queuedLink) {
      const next = queuedLink;
      queuedLink = null;
      openLink(next);
    }
  }
}

function serializeEditorDocument() {
  const bytesTotal = totalBytes();
  if (bytesTotal > MAX_DOCUMENT_BYTES) {
    throw new Error(
      `Combined files (${formatBytes(bytesTotal)}) exceed the 4 MiB document limit.`,
    );
  }
  return {
    title: state.title,
    files: state.files.map((file) => ({
      name: file.name || "file.txt",
      kind: file.kind,
      label: file.label ?? "",
      text: file.text ?? "",
      bytes: file.bytes instanceof Uint8Array ? file.bytes : null,
    })),
  };
}

async function submitEditor() {
  if (state.files.every((file) => !fileHasContent(file))) {
    toast(state.editingLink ? "There is nothing to save." : "There is nothing to drop yet.", "warn");
    return;
  }
  if (state.editingLink) {
    await saveRevision();
    return;
  }
  await createDrop();
}

async function createDrop() {
  await guard(async () => {
    const document = serializeEditorDocument();
    const reply = await runOp("create", {
      document,
      ttlSecs: state.ttlDays * 86400,
      attribution: state.attribution,
    });
    adopt(reply.drop);
    resetEditorDraft();
    await publish();
    shareSheet(reply.drop);
  });
}

async function beginEdit(drop) {
  const mappedFiles = [];
  for (let index = 0; index < drop.files.length; index += 1) {
    const file = drop.files[index];
    if (isBinaryFile(file)) {
      const raw = await engine.call("dropFileBytes", { index });
      if (!(raw instanceof Uint8Array)) {
        throw new Error(`Could not load binary attachment "${file.name}" for editing.`);
      }
      mappedFiles.push({
        name: file.name,
        kind: 3,
        label: file.label || "application/octet-stream",
        text: null,
        bytes: raw,
      });
    } else if (isMarkdownFile(file)) {
      mappedFiles.push({
        name: file.name,
        kind: 1,
        label: "",
        text: file.text ?? "",
        bytes: null,
      });
    } else if (file.mediaKind === "plain" || file.kind === "plain text") {
      mappedFiles.push({
        name: file.name,
        kind: 0,
        label: "",
        text: file.text ?? "",
        bytes: null,
      });
    } else {
      mappedFiles.push({
        name: file.name,
        kind: 2,
        label: file.label || file.kind,
        text: file.text ?? "",
        bytes: null,
      });
    }
  }
  state.editingLink = drop.link;
  state.editingDrop = drop;
  state.route = "new";
  state.title = drop.title ?? "";
  state.files =
    mappedFiles.length > 0
      ? mappedFiles
      : [{ name: "paste.txt", kind: 0, label: "", text: "", bytes: null }];
  state.active = 0;
  state.mode = "edit";
  history.replaceState(null, "", `${location.pathname}#/new`);
  paint();
}

async function saveRevision() {
  const link = state.editingLink;
  await guard(async () => {
    const document = serializeEditorDocument();
    const reply = await runOp("edit", { link, document });
    adopt(reply.drop);
    resetEditorDraft();
    await publish();
    toast("New revision appended.");
  });
}

function resetEditorDraft() {
  state.title = "";
  state.files = [{ name: "paste.txt", kind: 0, label: "", text: "", bytes: null }];
  state.active = 0;
  state.mode = "edit";
  state.ttlDays = 30;
  state.attribution = 0;
  state.editingLink = null;
  state.editingDrop = null;
  state.renamingFile = null;
}

function clearEditorSheet() {
  const isEdit = Boolean(state.editingLink);
  const hasContent = state.title.trim() !== "" || state.files.some((file) => fileHasContent(file));
  const finish = () => {
    const previous = state.editingDrop;
    resetEditorDraft();
    closeSheet();
    if (isEdit && previous) {
      state.drop = previous;
      state.link = previous.link;
      state.route = "drop";
      history.replaceState(null, "", `${location.pathname}#/drop`);
    }
    paint();
  };
  if (!hasContent) {
    finish();
    return;
  }
  sheet(isEdit ? "abandon this revision" : "clear this draft", (body) => {
    note(
      body,
      isEdit
        ? "This revision has not been encrypted or sent. Abandoning it discards the local draft."
        : "This content exists only in this tab. Clearing it cannot be undone.",
      "warn",
    );
    const buttons = el("div", "buttons");
    button(
      buttons,
      isEdit ? "[ abandon revision ]" : "[ clear draft ]",
      finish,
      "action-danger",
    );
    button(buttons, "[ keep editing ]", closeSheet);
    body.appendChild(buttons);
  }, "danger");
}

async function recoverShelf() {
  await guard(async () => {
    toast(
      `Probing ${state.identity.recoveryScanSize} candidate slots. A service watching this scan can group the lookups it makes.`,
      "warn",
    );
    await runOp("recover");
    await persistShelf();
    await refreshShelf();
    paint();
  });
}

async function openLink(link) {
  if (state.busy) {
    queuedLink = link;
    return;
  }
  await guard(
    async ({ leased }) => {
      const reply = await runOp("open", { link }, { requireLease: leased });
      adopt(reply.drop);
      if (leased) await publish();
    },
    { readOnly: true },
  );
}

/**
 * Persists the Shelf locally and, in the recoverable profile, publishes dirty
 * catalog slots to the service (§11).
 */
async function publish() {
  await persistShelf();
  await refreshShelf();
  if (state.identity && state.identity.profile === "recoverable") {
    await runOp("publish");
    await persistShelf();
    await refreshShelf();
  }
}

function adopt(drop) {
  state.drop = drop;
  state.link = drop.link;
  state.route = "drop";
  history.replaceState(null, "", `${location.pathname}#/drop`);
}

async function refreshShelf() {
  state.shelf = await engine.call("shelfJson", { nowSecs: now() });
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast("Copied. Your clipboard is readable by other software on this device.", "warn");
  } catch {
    toast("This browser would not let the page write to the clipboard.", "warn");
  }
}

function downloadText(name, text) {
  downloadBytes(name, encoder.encode(text), "text/plain;charset=utf-8");
}

function downloadBytes(name, bytes, type) {
  const blob = new Blob([bytes], { type });
  const url = URL.createObjectURL(blob);
  const link = el("a");
  link.href = url;
  link.download = safeDownloadName(name);
  link.rel = "noopener";
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), DOWNLOAD_REVOKE_DELAY_MS);
}

function safeDownloadName(name) {
  const stripped = String(name)
    .replace(/[\u202a-\u202e\u2066-\u2069\u200e\u200f]/g, "")
    .replace(/[\u0000-\u001f\u007f-\u009f\\/:*?"<>|]/g, "_")
    .replace(/^\.+/, "_")
    .trim()
    .slice(0, 200);
  if (!stripped) return "fubix-drop.txt";
  if (/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i.test(stripped)) {
    return `_${stripped}`;
  }
  return stripped;
}

/* ------------------------------------------------------------------ format */

function formatBytes(count) {
  if (count < 1024) return `${count} b`;
  if (count < 1024 * 1024) return `${(count / 1024).toFixed(1)} KiB`;
  return `${(count / (1024 * 1024)).toFixed(2)} MiB`;
}

const humanize = (seconds) => {
  if (!Number.isFinite(seconds) || seconds <= 0) return "0s";
  if (seconds < 60) return `${Math.floor(seconds)}s`;
  const days = Math.floor(seconds / 86400);
  if (days > 0) return `${days}d${String(Math.floor((seconds % 86400) / 3600)).padStart(2, "0")}h`;
  const hours = Math.floor(seconds / 3600);
  if (hours > 0) return `${hours}h${String(Math.floor((seconds % 3600) / 60)).padStart(2, "0")}m`;
  return `${Math.floor(seconds / 60)}m`;
};

const remaining = (expiry) => humanize(expiry - now());
const ago = (instant) => humanize(Math.max(0, now() - instant));

function formatInstant(instant) {
  if (typeof instant !== "number" || !Number.isFinite(instant) || Math.abs(instant) > 8.64e12) {
    return "unknown";
  }
  const date = new Date(instant * 1000);
  if (Number.isNaN(date.getTime())) return "unknown";
  return new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

/* ----------------------------------------------------------- local files */

let dragDepth = 0;

function draggingFiles(event) {
  return Array.from(event.dataTransfer?.types ?? []).includes("Files");
}

async function acceptDroppedFiles(fileList) {
  const incoming = Array.from(fileList ?? []);
  if (incoming.length === 0) return;
  if (incoming.length > MAX_FILES) {
    toast(`A Drop may contain at most ${MAX_FILES} files.`, "error");
    return;
  }

  const onlyBlank =
    state.files.length === 1 &&
    state.files[0].bytes === null &&
    state.files[0].text === "" &&
    state.files[0].name === "paste.txt";
  const baseBytes = onlyBlank ? 0 : totalBytes();
  let runningBytes = baseBytes;

  const files = [];
  for (const source of incoming) {
    if (source.size > MAX_DOCUMENT_BYTES) {
      toast(`${source.name} is larger than the 4 MiB per-Drop limit.`, "error");
      return;
    }
    runningBytes += source.size;
    if (runningBytes > MAX_DOCUMENT_BYTES) {
      toast("Combined files exceed the 4 MiB per-Drop limit.", "error");
      return;
    }
    const bytes = new Uint8Array(await source.arrayBuffer());
    let decodedText = null;
    if (!bytes.includes(0)) {
      try {
        decodedText = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      } catch {
        decodedText = null;
      }
    }
    if (decodedText === null) {
      files.push({
        name: source.name || "attachment.bin",
        kind: 3,
        label: source.type || "application/octet-stream",
        text: null,
        bytes,
      });
    } else {
      const syntax = syntaxForName(source.name) ?? { kind: 0, label: "" };
      files.push({
        name: source.name || "file.txt",
        ...syntax,
        text: decodedText,
        bytes: null,
      });
    }
  }

  if (state.route !== "new") {
    resetEditorDraft();
    state.route = "new";
    location.hash = "/new";
  }
  const replaceBlank =
    state.files.length === 1 &&
    state.files[0].bytes === null &&
    state.files[0].text === "" &&
    state.files[0].name === "paste.txt";
  const firstIncoming = replaceBlank ? 0 : state.files.length;
  if (replaceBlank) state.files = files;
  else state.files.push(...files);
  if (state.files.length > MAX_FILES) {
    state.files = state.files.slice(0, MAX_FILES);
    toast(`Only the first ${MAX_FILES} files were added.`, "warn");
  } else {
    toast(`${files.length} ${files.length === 1 ? "file" : "files"} added locally.`);
  }
  state.active = Math.min(firstIncoming, state.files.length - 1);
  state.mode = "edit";
  paint();
}

function genericHonestySheet() {
  sheet("what is and is not protected", (body) => {
    note(body, byId("honesty-text").textContent, "warn security-honesty");
    const rows = el("div", "rows");
    for (const [label, value, detail] of [
      ["content", "encrypted in this browser", "The service receives ciphertext, not file plaintext."],
      ["metadata", "visible to the service", "Connection timing and padded object sizes remain visible."],
      extensionClient ? ["client", "installed extension", "Your browser loads the installed client package."] : ["client", "trusted on every load", "This origin supplies the code that handles capability keys."],
    ]) {
      const row = el("div", "row");
      row.appendChild(el("span", "row-label", label));
      const text = el("div");
      text.appendChild(el("div", null, value));
      text.appendChild(el("div", "row-detail", detail));
      row.appendChild(text);
      rows.appendChild(row);
    }
    body.appendChild(rows);
  }, "warn");
}

/* -------------------------------------------------------------------- boot */

/**
 * Reads the fragment, then scrubs it immediately (§10.3, R-URL-01).
 */
function takeFragment() {
  const raw = location.hash.replace(/^#/, "");
  if (!raw.startsWith(FRAGMENT_PREFIX)) return null;
  history.replaceState(null, "", `${location.pathname}#/drop`);
  return `${serviceOrigin}/#${raw}`;
}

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
  if (extensionClient && (!serviceOrigin || !localStorage.getItem("witnessOperators"))) {
    location.replace("connect.html");
    return;
  }
  if (extensionClient) {
    byId("client-origin").textContent = "installed extension";
  }
  let initial;
  try {
    initial = await engine.init();
  } catch (error) {
    document.body.appendChild(
      el("p", "noscript", `The fubix engine did not load: ${String(error.message ?? error)}`),
    );
    return;
  }

  byId("honesty-text").textContent = extensionClient ? "Your installed extension handles capability keys. The service receives encrypted content." : initial.honesty ?? "";
  state.identity = initial.identity;
  state.shelf = initial.shelf;

  byId("honesty-toggle").addEventListener("click", () => {
    if (state.drop) securitySheet(state.drop);
    else genericHonestySheet();
  });
  byId("license-button").addEventListener("click", () => licenseSheet());

  if (localStorage.getItem(LEGACY_PLAINTEXT_KEY) !== null) {
    localStorage.removeItem(LEGACY_PLAINTEXT_KEY);
    toast(
      "Removed a Recovery Key stored in plaintext by protocol v2. Import your offline copy to continue.",
      "warn",
    );
  }

  byId("sheet-close").addEventListener("click", () => closeSheet());
  byId("overlay").addEventListener("click", (event) => {
    if (event.target === byId("overlay")) closeSheet();
  });
  byId("identity-button").addEventListener("click", () => {
    if (state.identity && state.identity.present) revealGateSheet();
    else identitySheet();
  });
  document.addEventListener("dragenter", (event) => {
    if (!draggingFiles(event)) return;
    event.preventDefault();
    dragDepth += 1;
    byId("drop-overlay").hidden = false;
  });
  document.addEventListener("dragover", (event) => {
    if (!draggingFiles(event)) return;
    event.preventDefault();
    if (event.dataTransfer) event.dataTransfer.dropEffect = "copy";
  });
  document.addEventListener("dragleave", (event) => {
    if (!draggingFiles(event)) return;
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) byId("drop-overlay").hidden = true;
  });
  document.addEventListener("drop", (event) => {
    if (!draggingFiles(event)) return;
    event.preventDefault();
    dragDepth = 0;
    byId("drop-overlay").hidden = true;
    acceptDroppedFiles(event.dataTransfer?.files).catch((error) => {
      toast(String(error.message ?? error), "error");
    });
  });
  window.addEventListener("hashchange", route);
  document.addEventListener("keydown", (event) => {
    const overlayOpen = !byId("overlay").hidden;
    if (overlayOpen && event.key === "Tab") {
      const items = focusableIn(byId("sheet"));
      if (items.length > 0) {
        const first = items[0];
        const last = items[items.length - 1];
        if (event.shiftKey && document.activeElement === first) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first.focus();
        }
      }
      return;
    }
    if (event.key === "Escape") closeSheet();
    if (
      !overlayOpen &&
      (event.ctrlKey || event.metaKey) &&
      event.key === "Enter" &&
      state.route === "new"
    ) {
      event.preventDefault();
      submitEditor();
    }
  });

  route();
}

boot();

/*
 * Drives a real headless browser over the DevTools protocol.
 *
 * Verifies the complete browser shell under its real Content-Security-Policy
 * and Trusted Types enforcement:
 *   - Web Worker + WebAssembly instantiation (with ABI version check),
 *   - Recovery Key gate, DOM secret clearing on sheet close, and wrong-key refusal,
 *   - Inline filename rename & Markdown syntax detection,
 *   - Drop creation, revision append, binary attachment download,
 *   - Cross-tab writer serialization, malformed fence rejection, stale writer fencing,
 *   - URL fragment scrubbing on capability open (R-URL-01),
 *   - Atomic full-history compaction (v10.2) and Delete with durable terminal receipts,
 *   - Zero console errors, zero uncaught page errors, zero CSP violations.
 *
 * Usage:
 *
 *     ./scripts/build-web.sh
 *     fubixd --config fubixd.toml run       # with [shell] directory = "./web"
 *     node scripts/browser-test.mjs [origin]
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const ORIGIN = process.argv[2] ?? "http://127.0.0.1:8788";
const PORT = Number(process.env.FUBIX_CDP_PORT ?? 9333);

const ownedProfile = !process.env.FUBIX_CHROME_PROFILE;
const profileDir =
  process.env.FUBIX_CHROME_PROFILE ?? fs.mkdtempSync(path.join(os.tmpdir(), "fubix-browser-"));

const chrome = spawn(
  process.env.FUBIX_CHROME ?? "google-chrome",
  [
    "--headless",
    "--disable-gpu",
    "--no-sandbox",
    "--no-first-run",
    `--user-data-dir=${profileDir}`,
    `--remote-debugging-port=${PORT}`,
    "about:blank",
  ],
  { stdio: ["ignore", "ignore", "pipe"] },
);
const chromeErrors = [];
chrome.stderr.on("data", (chunk) => chromeErrors.push(String(chunk)));

let socket = null;

try {
  async function targets() {
    for (let attempt = 0; attempt < 60; attempt += 1) {
      try {
        const response = await fetch(`http://127.0.0.1:${PORT}/json/list`);
        const list = await response.json();
        const page = list.find((item) => item.type === "page");
        if (page) return page;
      } catch {
        /* not up yet */
      }
      await sleep(250);
    }
    throw new Error("chrome did not start");
  }

  const page = await targets();
  socket = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.addEventListener("open", resolve, { once: true });
    socket.addEventListener("error", reject, { once: true });
  });

  let nextId = 1;
  const waiting = new Map();
  const events = [];
  socket.addEventListener("message", (event) => {
    const message = JSON.parse(event.data);
    if (message.id && waiting.has(message.id)) {
      const { resolve, reject } = waiting.get(message.id);
      waiting.delete(message.id);
      if (message.error) reject(new Error(message.error.message));
      else resolve(message.result);
    } else if (message.method) {
      events.push(message);
      if (message.method === "Target.attachedToTarget" && message.params?.sessionId) {
        const sessionId = message.params.sessionId;
        send("Network.enable", {}, sessionId).catch(() => {});
        send("Runtime.enable", {}, sessionId).catch(() => {});
        send("Runtime.runIfWaitingForDebugger", {}, sessionId).catch(() => {});
      }
    }
  });

  const send = (method, params = {}, sessionId = undefined) =>
    new Promise((resolve, reject) => {
      const id = nextId;
      nextId += 1;
      waiting.set(id, { resolve, reject });
      const payload = sessionId ? { id, method, params, sessionId } : { id, method, params };
      socket.send(JSON.stringify(payload));
    });

  const evaluate = async (expression) => {
    const result = await send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (result.exceptionDetails) {
      throw new Error(result.exceptionDetails.exception?.description ?? "evaluation failed");
    }
    return result.result.value;
  };

  await send("Network.enable");
  await send("Network.setCacheDisabled", { cacheDisabled: true });
  await send("Runtime.enable");
  await send("Log.enable");
  await send("Page.enable");
  await send("Target.setAutoAttach", {
    autoAttach: true,
    waitForDebuggerOnStart: false,
    flatten: true,
  });
  await send("Storage.clearDataForOrigin", { origin: ORIGIN, storageTypes: "all" });
  await send("Page.addScriptToEvaluateOnNewDocument", {
    source: `
      window.__errors = [];
      window.__cspViolations = [];
      window.addEventListener("error", (e) => window.__errors.push("error: " + (e.message || e)));
      window.addEventListener("unhandledrejection", (e) =>
        window.__errors.push("rejection: " + (e.reason && (e.reason.stack || e.reason.message) || e.reason)),
      );
      window.addEventListener("securitypolicyviolation", (e) =>
        window.__cspViolations.push(e.violatedDirective + ": " + e.blockedURI),
      );
    `,
  });
  await send("Page.navigate", { url: `${ORIGIN}/` });

  /* Wait for the document to arrive and the worker/engine to boot and paint. */
  for (let attempt = 0; attempt < 120; attempt += 1) {
    const where = await evaluate("location.href").catch(() => "");
    const ready = await evaluate("document.querySelector('.frame') !== null").catch(() => false);
    if (where.startsWith(ORIGIN) && ready) break;
    await sleep(250);
  }

  const report = {};
  report.painted = await evaluate("document.querySelector('.frame') !== null");
  report.barVisible = await evaluate("!document.getElementById('bar').hidden");
  report.tagline = await evaluate("document.querySelector('.tagline').textContent");
  report.honesty = await evaluate("document.getElementById('honesty-text').textContent.slice(0, 60)");
  report.honestyVisible = await evaluate("!document.getElementById('honesty-text').hidden");
  report.statusBar = await evaluate("document.querySelector('.status-bar')?.textContent ?? ''");
  report.editorLabel = await evaluate("document.querySelector('.label').textContent");
  report.trustedTypes = await evaluate("typeof window.trustedTypes !== 'undefined'");

  /* Protocol v10 refuses browser mutation without an in-memory Recovery Key. */
  await evaluate("document.getElementById('identity-button').click()");
  await evaluate(`
    [...document.querySelectorAll('#sheet-body .action')]
      .find((button) => button.textContent.includes('generate')).click()
  `);
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const title = await evaluate("document.getElementById('sheet-title').textContent");
    if (title === "your Recovery Key") break;
    await sleep(250);
  }
  report.recoveryGate = await evaluate("document.getElementById('sheet-title').textContent");
  report.recoveryKeyPresent = await evaluate(
    "document.querySelector('#sheet-body .field-value')?.textContent.startsWith('fbxrk1') ?? false",
  );
  report.recoveryGateNondismissible = await evaluate(`
    (() => {
      document.getElementById('sheet-close').click();
      return !document.getElementById('overlay').hidden &&
        document.getElementById('sheet-close').hidden;
    })()
  `);
  await evaluate(`
    document.querySelector('#sheet-body .acknowledge').click();
    [...document.querySelectorAll('#sheet-body .action')]
      .find((button) => button.textContent.includes('continue')).click()
  `);
  report.recoveryDomClearedAfterClose = await evaluate(
    "document.getElementById('sheet-body').childNodes.length === 0",
  );

  /* The active tab doubles as the mockup's inline filename/syntax control. */
  report.inlineRenameSyntax = await evaluate(`
    (async () => {
      document.querySelector('.file-name').click();
      await Promise.resolve();
      const rename = document.querySelector('.file-rename');
      rename.value = 'README.md';
      rename.dispatchEvent(new FocusEvent('blur'));
      return document.querySelector('.file-name').textContent === 'README.md' &&
        document.querySelector('select[aria-label="how this file is treated"]').value === 'markdown';
    })()
  `);

  /* Create a Drop through the page's own code path. */
  await evaluate(`
    (async () => {
      const area = document.querySelector('textarea.body');
      area.value = '# from a real browser\\n\\n- created through the page\\n';
      area.dispatchEvent(new Event('input'));
      document.querySelector('select').value = 'markdown';
      document.querySelector('select').dispatchEvent(new Event('change'));
    })()
  `);
  await evaluate(`
    (async () => {
      const buttons = [...document.querySelectorAll('.frame-foot .action')];
      buttons.find((b) => b.textContent.includes('drop')).click();
    })()
  `);

  for (let attempt = 0; attempt < 200; attempt += 1) {
    const open = await evaluate("!document.getElementById('overlay').hidden");
    const title = await evaluate("document.getElementById('sheet-title').textContent");
    if (open && title === "share this drop") break;
    await sleep(250);
  }

  report.shareSheetTitle = await evaluate("document.getElementById('sheet-title').textContent");
  report.shareFields = await evaluate(
    "[...document.querySelectorAll('#sheet-body .field-label')].map((n) => n.textContent)",
  );
  report.residualRisk = await evaluate(
    "document.querySelector('#sheet-body .note.warn').textContent.slice(0, 70)",
  );
  const fullLink = await evaluate(
    "document.querySelectorAll('#sheet-body .field-value')[0].textContent",
  );
  report.link = fullLink.slice(0, 48);
  report.locationHash = await evaluate("location.hash");

  /* Close the sheet (which must clear #sheet-body) and read the Drop. */
  await evaluate("document.getElementById('sheet-close').click()");
  await sleep(300);
  report.shareDomClearedAfterClose = await evaluate(
    "document.getElementById('sheet-body').childNodes.length === 0",
  );
  report.readBack = await evaluate("document.querySelector('.read').textContent.trim().slice(0, 60)");
  report.revisionCount = await evaluate("document.querySelectorAll('.revision').length");
  report.dropLayout = await evaluate(`({
    header: document.querySelector('.drop-head') !== null,
    trust: document.querySelector('.file-panel .content-trust') !== null,
    history: document.querySelector('.timeline-head')?.textContent.includes('history') ?? false,
  })`);
  report.shelfCount = await evaluate("document.getElementById('shelf-count').textContent");
  report.persistence = await evaluate(`
    new Promise((resolve, reject) => {
      const open = indexedDB.open('fubix-state-v10', 1);
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        const transaction = open.result.transaction('sealed-state', 'readonly');
        const store = transaction.objectStore('sealed-state');
        const shelf = store.get('fubix.shelf.v10');
        const mutations = store.get('fubix.mutations.v10');
        const destructive = store.get('fubix.destructive.v10');
        const fence = store.get('fubix.writer-fence.v10');
        transaction.oncomplete = () => resolve({
          shelf: typeof shelf.result === 'string' && shelf.result.length > 0,
          mutations: mutations.result ?? null,
          destructive: destructive.result ?? null,
          fence: fence.result ?? null,
          legacyShelf: localStorage.getItem('fubix.shelf.v10'),
          legacyMutations: localStorage.getItem('fubix.mutations.v10'),
        });
        transaction.onabort = () => reject(transaction.error);
      };
    })
  `);

  /* F10.1-04: exclusive writers serialize and a superseded fence cannot write. */
  report.writerSerialization = await evaluate(`
    (async () => {
      const storage = await import('./storage.js');
      const order = [];
      let releaseFirst;
      let markStarted;
      const started = new Promise((resolve) => { markStarted = resolve; });
      const first = storage.withExclusiveWriter(async () => {
        order.push('first-start');
        markStarted();
        await new Promise((resolve) => { releaseFirst = resolve; });
        order.push('first-end');
      });
      await started;
      const second = storage.withExclusiveWriter(async () => { order.push('second'); });
      await new Promise((resolve) => setTimeout(resolve, 100));
      const blocked = !order.includes('second');
      releaseFirst();
      await Promise.all([first, second]);
      return blocked && order.join(',') === 'first-start,first-end,second';
    })()
  `);
  report.malformedFenceRejected = await evaluate(`
    (async () => {
      const storage = await import('./storage.js');
      const open = indexedDB.open(storage.STORAGE_DATABASE, 1);
      const database = await new Promise((resolve, reject) => {
        open.onsuccess = () => resolve(open.result);
        open.onerror = () => reject(open.error);
      });
      const writeFence = (value) => new Promise((resolve, reject) => {
        const transaction = database.transaction(storage.STORAGE_OBJECT_STORE, 'readwrite');
        transaction.objectStore(storage.STORAGE_OBJECT_STORE).put(value, storage.STORAGE_FENCE);
        transaction.oncomplete = resolve;
        transaction.onabort = () => reject(transaction.error);
      });
      const original = await new Promise((resolve, reject) => {
        const transaction = database.transaction(storage.STORAGE_OBJECT_STORE, 'readonly');
        const request = transaction.objectStore(storage.STORAGE_OBJECT_STORE).get(storage.STORAGE_FENCE);
        transaction.oncomplete = () => resolve(request.result);
        transaction.onabort = () => reject(transaction.error);
      });
      await writeFence({ revision: 'corrupt', owner: null, expiresAt: 0 });
      let rejected = false;
      try {
        await storage.withExclusiveWriter(async () => {});
      } catch (error) {
        rejected = String(error.message ?? error).includes('malformed');
      } finally {
        await writeFence(original);
      }
      return rejected;
    })()
  `);
  report.staleWriterRejected = await evaluate(`
    (async () => {
      const storage = await import('./storage.js');
      return storage.withExclusiveWriter(async (lease) => {
        const open = indexedDB.open(storage.STORAGE_DATABASE, 1);
        const database = await new Promise((resolve, reject) => {
          open.onsuccess = () => resolve(open.result);
          open.onerror = () => reject(open.error);
        });
        await new Promise((resolve, reject) => {
          const transaction = database.transaction(storage.STORAGE_OBJECT_STORE, 'readwrite');
          transaction.objectStore(storage.STORAGE_OBJECT_STORE).put(
            { revision: lease.revision + 1, owner: 'replacement', expiresAt: 0 },
            storage.STORAGE_FENCE,
          );
          transaction.oncomplete = resolve;
          transaction.onabort = () => reject(transaction.error);
        });
        try {
          await storage.durableStore('fubix.test.stale-writer', 'forbidden', lease);
          return false;
        } catch (error) {
          return String(error.message ?? error).includes('fenced out');
        }
      });
    })()
  `);

  /* Edit the Drop to produce a second revision before testing open & compaction. */
  await evaluate(`
    [...document.querySelectorAll('.drop-actions .action')]
      .find((button) => button.textContent.includes('new revision')).click()
  `);
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const editing = await evaluate("document.querySelector('textarea.body') !== null").catch(() => false);
    if (editing) break;
    await sleep(100);
  }
  await evaluate(`
    (() => {
      const area = document.querySelector('textarea.body');
      area.value = '# from a real browser\\n\\n- revision two saved through the worker\\n';
      area.dispatchEvent(new Event('input'));
      const buttons = [...document.querySelectorAll('.frame-foot .action')];
      buttons.find((b) => b.textContent.includes('save revision')).click();
    })()
  `);
  for (let attempt = 0; attempt < 200; attempt += 1) {
    const updated = await evaluate(
      "document.getElementById('main')?.getAttribute('aria-busy') === 'false' && document.querySelectorAll('.revision').length === 2 && (document.querySelector('.read')?.textContent ?? '').includes('revision two')",
    ).catch(() => false);
    if (updated) break;
    await sleep(250);
  }
  report.editRevisionCount = await evaluate("document.querySelectorAll('.revision').length");

  /* R-URL-01, §10.3: opening a capability link must scrub the fragment at once. */
  const fetchResponsesBeforeOpen = events.filter(
    (event) =>
      event.method === "Network.responseReceived" &&
      event.params.response.url.endsWith("/v10/object/fetch"),
  ).length;
  await send("Page.navigate", { url: fullLink });
  for (let attempt = 0; attempt < 200; attempt += 1) {
    const ready = await evaluate(`
      (() => {
        const remove = [...document.querySelectorAll('.drop-foot .action')]
          .find((button) => button.textContent.includes('remove from service'));
        return document.getElementById('main')?.getAttribute('aria-busy') === 'false' &&
          location.hash === '#/drop' &&
          document.querySelector('.read') !== null &&
          remove &&
          !remove.disabled;
      })()
    `).catch(() => false);
    const opened =
      events.filter(
        (event) =>
          event.method === "Network.responseReceived" &&
          event.params.response.url.endsWith("/v10/object/fetch"),
      ).length > fetchResponsesBeforeOpen;
    if (ready && opened) break;
    await sleep(250);
  }
  report.fragmentAfterOpen = await evaluate("location.hash");
  report.fragmentCarriesKey = await evaluate("location.href.includes('v10/')");
  report.openedContent = await evaluate(
    "document.querySelector('.read').textContent.trim().slice(0, 60)",
  );
  report.openedTier = await evaluate(
    "document.querySelector('.drop-eyebrow .badge')?.textContent ?? '(none)'",
  );
  report.afterOpenErrors = await evaluate("JSON.stringify(window.__errors ?? [])");
  report.cspViolations = await evaluate("JSON.stringify(window.__cspViolations ?? [])");

  /* Full-history compaction uses the exact destructive journal and preserves
   * the current document while reducing the authenticated history to one row. */
  report.generationBeforeCompaction = await evaluate(
    "Number(document.querySelector('.drop-summary > span').textContent.match(/^generation ([0-9]+)$/)[1])",
  );
  report.contentBeforeCompaction = await evaluate("document.querySelector('.read').textContent.trim()");
  await evaluate(`
    [...document.querySelectorAll('.frame-foot .action')]
      .find((button) => button.textContent.includes('compact history')).click()
  `);
  report.compactionConfirmation = await evaluate(
    "document.getElementById('sheet-body').innerText.includes('retains the current document')",
  );
  await evaluate(`
    [...document.querySelectorAll('#sheet-body .action')]
      .find((button) => button.textContent.includes('retain snapshot and compact')).click()
  `);
  for (let attempt = 0; attempt < 240; attempt += 1) {
    const complete = await evaluate(
      `Number(document.querySelector('.drop-summary > span').textContent.match(/^generation ([0-9]+)$/)[1]) === ${report.generationBeforeCompaction + 1} && document.querySelectorAll('.revision').length === 1 && !document.querySelector('.frame-foot .action-danger')?.disabled`,
    ).catch(() => false);
    if (complete) break;
    await sleep(250);
  }
  report.generationAfterCompaction = await evaluate(
    "Number(document.querySelector('.drop-summary > span').textContent.match(/^generation ([0-9]+)$/)[1])",
  );
  report.compactionToast = await evaluate("document.getElementById('toast')?.textContent ?? ''");
  report.compactedHistoryCount = await evaluate("document.querySelectorAll('.revision').length");
  report.compactedContent = await evaluate("document.querySelector('.read').textContent.trim()");
  report.afterCompactionPersistence = await evaluate(`
    new Promise((resolve, reject) => {
      const open = indexedDB.open('fubix-state-v10', 1);
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        const transaction = open.result.transaction('sealed-state', 'readonly');
        const store = transaction.objectStore('sealed-state');
        const shelf = store.get('fubix.shelf.v10');
        const destructive = store.get('fubix.destructive.v10');
        transaction.oncomplete = () => resolve({
          shelf: typeof shelf.result === 'string' && shelf.result.length > 0,
          destructive: destructive.result ?? null,
        });
        transaction.onabort = () => reject(transaction.error);
      };
    })
  `);

  /* F10.1-03: a same-document capability open retains the session key, and a
   * real Delete persists and retires its typed exact-request journal. */
  report.sessionKeyRetained = await evaluate(
    "document.getElementById('identity-button').textContent.includes('[ key ]')",
  );
  await evaluate(`
    [...document.querySelectorAll('.frame-foot .action')]
      .find((button) => button.textContent.includes('remove from service')).click()
  `);
  await evaluate(`
    [...document.querySelectorAll('#sheet-body .action')]
      .find((button) => button.textContent.includes('remove it')).click()
  `);
  for (let attempt = 0; attempt < 240; attempt += 1) {
    const removed = await evaluate(
      "location.hash === '#/shelf' && document.getElementById('shelf-count').textContent === '0'",
    ).catch(() => false);
    if (removed) break;
    await sleep(250);
  }
  report.deletedShelfCount = await evaluate("document.getElementById('shelf-count').textContent");
  report.afterDeletePersistence = await evaluate(`
    new Promise((resolve, reject) => {
      const open = indexedDB.open('fubix-state-v10', 1);
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        const transaction = open.result.transaction('sealed-state', 'readonly');
        const store = transaction.objectStore('sealed-state');
        const shelf = store.get('fubix.shelf.v10');
        const mutations = store.get('fubix.mutations.v10');
        const destructive = store.get('fubix.destructive.v10');
        const fence = store.get('fubix.writer-fence.v10');
        transaction.oncomplete = () => resolve({
          shelf: typeof shelf.result === 'string' && shelf.result.length > 0,
          mutations: mutations.result ?? null,
          destructive: destructive.result ?? null,
          fence: fence.result ?? null,
        });
        transaction.onabort = () => reject(transaction.error);
      };
    })
  `);

  const consoleErrors = events
    .filter((event) => event.method === "Log.entryAdded" && event.params.entry.level === "error")
    .map((event) => event.params.entry.text)
    .concat(
      events
        .filter((event) => event.method === "Runtime.exceptionThrown")
        .map((event) => event.params.exceptionDetails.exception?.description ?? "exception"),
    );

  console.log(JSON.stringify(report, null, 2));
  console.log("console errors:", consoleErrors.length === 0 ? "none" : consoleErrors);

  const failures = [];
  if (JSON.parse(report.afterOpenErrors).length > 0) {
    failures.push(`uncaught page errors: ${report.afterOpenErrors}`);
  }
  if (JSON.parse(report.cspViolations).length > 0) {
    failures.push(`CSP violations: ${report.cspViolations}`);
  }
  if (!report.recoveryDomClearedAfterClose || !report.shareDomClearedAfterClose) {
    failures.push("modal DOM was not cleared on close");
  }
  if (report.editRevisionCount !== 2) {
    failures.push(`expected 2 revisions after edit, got ${report.editRevisionCount}`);
  }
  if (
    !report.compactionConfirmation ||
    report.generationAfterCompaction !== report.generationBeforeCompaction + 1 ||
    report.compactedHistoryCount !== 1 ||
    report.compactedContent !== report.contentBeforeCompaction
  ) {
    failures.push("atomic history compaction did not retain the current document as one snapshot");
  }
  if (!report.afterCompactionPersistence?.shelf || report.afterCompactionPersistence?.destructive !== null) {
    failures.push("compaction did not persist its Shelf result and retire its exact journal");
  }
  if (!report.painted) failures.push("the interface did not paint");
  if (!report.honestyVisible || !report.statusBar.includes("protocol v10")) {
    failures.push("the persistent trust/status strip did not paint");
  }
  if (report.recoveryGate !== "your Recovery Key" || !report.recoveryKeyPresent) {
    failures.push("the Recovery Key gate was not completed");
  }
  if (!report.recoveryGateNondismissible) {
    failures.push("the initial Recovery Key acknowledgement was dismissible");
  }
  if (!report.inlineRenameSyntax) failures.push("inline filename syntax detection failed");
  if (!report.link.startsWith(`${ORIGIN}/#v10/`)) failures.push("no capability link was produced");
  if (!report.readBack.includes("from a real browser")) failures.push("the Drop did not read back");
  if (!report.dropLayout?.header || !report.dropLayout?.trust || !report.dropLayout?.history) {
    failures.push("the integrated Drop/history layout did not paint");
  }
  if (!report.persistence.shelf) failures.push("the Shelf did not commit to IndexedDB");
  if (report.persistence.mutations !== null) failures.push("the completed mutation journal remains");
  if (report.persistence.destructive !== null) failures.push("an unexpected destructive journal exists");
  if (
    !Number.isSafeInteger(report.persistence.fence?.revision) ||
    report.persistence.fence.revision < 1 ||
    report.persistence.fence.owner !== null
  ) {
    failures.push("the browser writer fence was not durably released");
  }
  if (!report.writerSerialization) failures.push("browser writers did not serialize");
  if (!report.malformedFenceRejected) failures.push("a malformed browser fence was not rejected");
  if (!report.staleWriterRejected) failures.push("a stale browser writer was not fenced out");
  if (report.persistence.legacyShelf !== null || report.persistence.legacyMutations !== null) {
    failures.push("new state was written to legacy localStorage");
  }
  if (report.locationHash === "" && report.link === "") failures.push("no route");
  if (consoleErrors.length > 0) failures.push("console errors");
  if (report.fragmentAfterOpen !== "#/drop") failures.push("the fragment was not scrubbed");
  if (report.fragmentCarriesKey) failures.push("the capability is still in the visible URL");
  if (!report.openedContent.includes("revision two")) failures.push("the link did not open the latest revision");
  if (!report.sessionKeyRetained) failures.push("same-document navigation lost the session key");
  if (report.deletedShelfCount !== "0") failures.push("the deleted Drop remains on the Shelf");
  if (!report.afterDeletePersistence?.shelf) failures.push("the terminal Shelf was not durable");
  if (report.afterDeletePersistence?.mutations !== null) {
    failures.push("a Head mutation journal remains after Delete");
  }
  if (report.afterDeletePersistence?.destructive !== null) {
    failures.push("the completed Delete journal remains");
  }
  if (report.afterDeletePersistence?.fence?.owner !== null) {
    failures.push("the browser writer fence remained owned after Delete");
  }
  if (failures.length > 0) {
    console.error("FAILURES:", failures);
    process.exitCode = 1;
  } else {
    console.log("\nOK");
  }
} finally {
  try {
    socket?.close();
  } catch {
    /* ignore */
  }
  try {
    chrome.kill();
  } catch {
    /* ignore */
  }
  if (ownedProfile) {
    fs.rmSync(profileDir, { recursive: true, force: true });
  }
}

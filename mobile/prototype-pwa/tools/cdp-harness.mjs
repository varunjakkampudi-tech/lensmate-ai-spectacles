// Zero-dependency real-browser harness for the PWA prototype.
//
// Why hand-rolled CDP instead of Playwright/Puppeteer: the prototype is
// dependency-free and this repo installs nothing for tests. Node >= 22
// ships fetch + a WebSocket client, which is all the Chrome DevTools
// Protocol needs. If a Chromium/Chrome binary exists on the machine we
// drive the real browser (real input events, real accessibility tree,
// real service worker); if none exists, findChrome() returns null and
// the E2E test skips loudly instead of pretending to have run.
//
// Set CHROME_BIN to point at a specific binary.

import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { extname, join, normalize } from "node:path";

export function findChrome() {
  const fromEnv = process.env.CHROME_BIN || process.env.PUPPETEER_EXECUTABLE_PATH;
  if (fromEnv && existsSync(fromEnv)) return fromEnv;
  // Playwright browser cache, if a previous tool installed one. Layout
  // varies by version/platform (chrome-linux, chrome-linux64, ...), so
  // scan two levels for the binary instead of hard-coding one layout.
  const cache = join(process.env.HOME || "", ".cache", "ms-playwright");
  if (existsSync(cache)) {
    for (const entry of readdirSync(cache).sort((a, b) => Number(a.includes("headless")) - Number(b.includes("headless")) || b.localeCompare(a))) {
      const entryDir = join(cache, entry);
      let subdirs = [];
      try {
        subdirs = readdirSync(entryDir);
      } catch {
        continue;
      }
      for (const sub of subdirs) {
        for (const name of ["chrome", "headless_shell", "chrome-headless-shell"]) {
          const candidate = join(entryDir, sub, name);
          if (existsSync(candidate)) return candidate;
        }
        const mac = join(entryDir, sub, "Chromium.app", "Contents", "MacOS", "Chromium");
        if (existsSync(mac)) return mac;
      }
    }
  }
  const candidates = [
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
  ];
  for (const candidate of candidates) {
    if (!existsSync(candidate)) continue;
    // Some execution environments leave a Chromium launcher in place but
    // omit its actual browser payload. Do not mistake that wrapper for a
    // usable browser; CI's explicit CHROME_BIN remains a hard requirement.
    const probe = spawnSync(candidate, ["--version"], { encoding: "utf8", timeout: 5000 });
    if (probe.status === 0) return candidate;
  }
  return null;
}

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".webmanifest": "application/manifest+json",
  ".json": "application/json",
  ".png": "image/png",
};

// Static server for the prototype plus a same-origin fake broker, so the
// health check and the service-worker "never cache broker traffic" rule
// can be verified against a broker that shares the app origin (the hard
// case). Every request is logged for assertions.
export async function servePrototype(rootDir) {
  const requests = [];
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    requests.push({
      method: req.method,
      path: url.pathname,
      authorization: req.headers.authorization || null,
    });
    res.setHeader("cache-control", "no-store");
    if (url.pathname === "/health") {
      res.setHeader("content-type", "application/json");
      res.end(
        JSON.stringify({ ok: true, providerMode: "mock", modelConfigured: false, hits: requests.length }),
      );
      return;
    }
    if (url.pathname.startsWith("/v1/")) {
      res.statusCode = 501;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ error: "not implemented in test server" }));
      return;
    }
    const rel = normalize(url.pathname === "/" ? "index.html" : url.pathname.slice(1));
    if (rel.startsWith("..")) {
      res.statusCode = 403;
      res.end("forbidden");
      return;
    }
    try {
      const body = await readFile(join(rootDir, rel));
      res.setHeader("content-type", MIME[extname(rel)] || "application/octet-stream");
      res.end(body);
    } catch {
      res.statusCode = 404;
      res.end("not found");
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    origin: `http://127.0.0.1:${port}`,
    requests,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

class CdpClient {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
    ws.addEventListener("message", (event) => {
      const message = JSON.parse(event.data);
      if (message.id && this.pending.has(message.id)) {
        const { resolve, reject } = this.pending.get(message.id);
        this.pending.delete(message.id);
        if (message.error) reject(new Error(`${message.error.message} (${message.error.code})`));
        else resolve(message.result);
      } else if (message.method) {
        for (const listener of this.listeners.get(message.method) || []) listener(message.params);
      }
    });
  }

  send(method, params = {}, sessionId) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP ${method} timed out after 20s`));
      }, 20000);
      this.pending.set(id, {
        resolve: (value) => { clearTimeout(timer); resolve(value); },
        reject: (error) => { clearTimeout(timer); reject(error); },
      });
      this.ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    });
  }

  on(method, listener) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(listener);
  }
}

export async function launchBrowser(chromeBin) {
  const userDataDir = mkdtempSync(join(tmpdir(), "lensmate-e2e-"));
  const child = spawn(
    chromeBin,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-sandbox",
      "--disable-dev-shm-usage",
      "--no-first-run",
      "--remote-debugging-port=0",
      `--user-data-dir=${userDataDir}`,
      "about:blank",
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  const wsUrl = await new Promise((resolve, reject) => {
    let buffer = "";
    const timer = setTimeout(() => reject(new Error("Chrome DevTools endpoint did not start")), 20000);
    child.stderr.on("data", (chunk) => {
      buffer += chunk;
      const match = buffer.match(/DevTools listening on (ws:\/\/\S+)/);
      if (match) {
        clearTimeout(timer);
        resolve(match[1]);
      }
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`Chrome exited early (${code}): ${buffer.slice(-400)}`));
    });
  });
  const ws = new WebSocket(wsUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve, { once: true });
    ws.addEventListener("error", reject, { once: true });
  });
  const cdp = new CdpClient(ws);
  const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
  const send = (method, params) => cdp.send(method, params, sessionId);

  const consoleErrors = [];
  const exceptions = [];
  cdp.on("Runtime.consoleAPICalled", (params) => {
    if (params.type === "error") {
      consoleErrors.push(params.args?.map((arg) => arg.value ?? arg.description).join(" "));
    }
  });
  cdp.on("Runtime.exceptionThrown", (params) => {
    exceptions.push(params.exceptionDetails?.exception?.description || params.exceptionDetails?.text);
  });
  // Native confirm() dialogs (forget/delete/export): recorded so tests
  // can assert the prompt text, and answerable per-test (cancel path
  // included) instead of silently auto-accepting everything.
  const dialogs = [];
  let dialogAccept = true;
  cdp.on("Page.javascriptDialogOpening", (params) => {
    dialogs.push({ type: params.type, message: params.message, accepted: dialogAccept });
    send("Page.handleJavaScriptDialog", { accept: dialogAccept }).catch(() => {});
  });

  await send("Page.enable");
  await send("Runtime.enable");
  await send("DOM.enable");
  await send("Network.enable");
  await send("Accessibility.enable");
  await send("Emulation.setDeviceMetricsOverride", {
    width: 390,
    height: 844,
    deviceScaleFactor: 2,
    mobile: true,
  });

  async function evaluate(expression) {
    const result = await send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (result.exceptionDetails) {
      throw new Error(
        `evaluate failed: ${result.exceptionDetails.exception?.description || result.exceptionDetails.text}\n  in: ${expression.slice(0, 200)}`,
      );
    }
    return result.result.value;
  }

  async function waitFor(expression, { timeoutMs = 10000, label = expression } = {}) {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      if (await evaluate(`Boolean(${expression})`)) return;
      if (Date.now() > deadline) throw new Error(`waitFor timed out: ${label}`);
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }

  async function click(selector) {
    // Two-phase: instant-scroll first, let any in-flight smooth scroll
    // (e.g. from a focus() call) settle, then measure. Measuring in the
    // same frame as the scroll races the animation and clicks land on
    // whatever slid under the stale coordinates.
    await evaluate(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) throw new Error("no element " + ${JSON.stringify(selector)});
      el.scrollIntoView({ block: "center", behavior: "instant" });
    })()`);
    await new Promise((resolve) => setTimeout(resolve, 120));
    const point = await evaluate(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      const rect = el.getBoundingClientRect();
      return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
    })()`);
    await send("Input.dispatchMouseEvent", { type: "mousePressed", ...point, button: "left", clickCount: 1 });
    await send("Input.dispatchMouseEvent", { type: "mouseReleased", ...point, button: "left", clickCount: 1 });
  }

  async function pressKey(key, code = key) {
    const virtualKey = { Tab: 9, Enter: 13, " ": 32, Escape: 27 }[key];
    const base = { key, code, ...(virtualKey ? { windowsVirtualKeyCode: virtualKey, nativeVirtualKeyCode: virtualKey } : {}) };
    await send("Input.dispatchKeyEvent", { type: "keyDown", ...base });
    await send("Input.dispatchKeyEvent", { type: "keyUp", ...base });
    await new Promise((resolve) => setTimeout(resolve, 40)); // let focus settle
  }

  async function type(selector, text) {
    await click(selector);
    await send("Input.insertText", { text });
  }

  async function setFileInput(selector, filePath) {
    const { root } = await send("DOM.getDocument");
    const { nodeId } = await send("DOM.querySelector", { nodeId: root.nodeId, selector });
    if (!nodeId) throw new Error(`no file input ${selector}`);
    await send("DOM.setFileInputFiles", { nodeId, files: [filePath] });
  }

  return {
    send,
    evaluate,
    waitFor,
    click,
    pressKey,
    type,
    setFileInput,
    consoleErrors,
    exceptions,
    dialogs,
    setDialogAccept(value) { dialogAccept = Boolean(value); },
    async navigate(url) {
      await send("Page.navigate", { url });
      await waitFor("document.readyState === 'complete'", { label: "page load" });
    },
    async axTree() {
      const { nodes } = await send("Accessibility.getFullAXTree");
      return nodes.filter((node) => !node.ignored);
    },
    async close() {
      try {
        ws.close();
      } catch {
        // already closed
      }
      child.kill("SIGKILL");
      rmSync(userDataDir, { recursive: true, force: true });
    },
  };
}

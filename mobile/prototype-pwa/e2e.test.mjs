// Real-browser E2E + accessibility checks for the PWA prototype.
//
// Drives an actual Chromium/Chrome over CDP with no installed
// dependencies (see tools/cdp-harness.mjs): real keyboard/mouse input,
// the browser accessibility tree, the real service worker (including an
// offline reload), and instrumented forbidden-audio APIs. If no browser
// binary exists on the machine the test skips with a clear reason; the
// static audit in accessibility.test.mjs still runs everywhere.
//
// What this does NOT prove: screen-reader speech output, iOS Safari /
// Android Chrome behaviour, install-prompt UX, or any hardware claim.
// Those stay on the production checklist in README.md.

import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { findChrome, launchBrowser, servePrototype } from "./tools/cdp-harness.mjs";

const rootDir = dirname(fileURLToPath(import.meta.url));
const chromeBin = findChrome();
const visualArtifactDir = process.env.LENSMATE_VISUAL_ARTIFACT_DIR || join(tmpdir(), "lensmate-mobile-visual");

test(
  "PWA in a real browser: a11y tree, keyboard, flows, offline, fail-closed audio",
  { timeout: 120000, skip: chromeBin ? false : "no Chromium/Chrome binary found (set CHROME_BIN)" },
  async () => {
    const server = await servePrototype(rootDir);
    let browser;
    try {
      browser = await launchBrowser(chromeBin);
      const { evaluate, waitFor, click, pressKey, type } = browser;
      // Instrument every real-audio / capture API before any page script
      // runs. The prototype must never touch them: no speechSynthesis,
      // no media playback, no microphone/camera stream.
      await browser.send("Page.addScriptToEvaluateOnNewDocument", {
        source: `(() => {
          window.__forbiddenAudioCalls = [];
          const record = (name) => () => {
            window.__forbiddenAudioCalls.push(name);
            throw new Error(name + " must not be used by this prototype");
          };
          try {
            Object.defineProperty(window, "speechSynthesis", {
              value: { speak: record("speechSynthesis.speak"), cancel() {}, getVoices: () => [] },
            });
          } catch { /* read-only in some builds; static audit covers source */ }
          window.Audio = record("new Audio()");
          HTMLMediaElement.prototype.play = record("media.play()");
          if (navigator.mediaDevices) {
            navigator.mediaDevices.getUserMedia = record("getUserMedia()");
          }
        })();`,
      });
      // Deep link via the short #ask alias: it must canonicalise to
      // #askSection, show no route error, and mark Ask active in the
      // bottom nav (the only aria-current item).
      await browser.navigate(`${server.origin}/#ask`);
      await waitFor("document.getElementById('statusText').textContent.includes('Pair')", {
        label: "app init",
      });
      await waitFor("location.hash === '#askSection'", { label: "#ask canonicalised" });
      const askRoute = await evaluate(`(() => {
        const nav = [...document.querySelectorAll(".bottom-nav a")].map((a) => ({
          href: a.getAttribute("href"),
          current: a.getAttribute("aria-current"),
        }));
        const askRect = document.getElementById("askSection").getBoundingClientRect();
        return {
          hash: location.hash,
          routeErrorHidden: document.getElementById("routeError").hidden,
          nav,
          askTop: askRect.top,
          viewportHeight: window.innerHeight,
        };
      })()`);
      assert.equal(askRoute.hash, "#askSection", "#ask alias canonicalises in the URL");
      assert.equal(askRoute.routeErrorHidden, true, "#ask is a valid route, no route error");
      assert.deepEqual(
        askRoute.nav.filter((item) => item.current === "page").map((item) => item.href),
        ["#askSection"],
        "bottom nav marks only Ask active for #ask",
      );
      assert.ok(
        askRoute.askTop >= -1 && askRoute.askTop < askRoute.viewportHeight,
        `Ask section is scrolled into view for #ask (top ${askRoute.askTop})`,
      );
      // Every section's natural short name is a valid deep link too:
      // it canonicalises, shows no route error, and (for sections in
      // the bottom nav) marks only that section active.
      const aliasCases = [
        ["home", "#main", "#main"],
        ["memories", "#memorySection", "#memorySection"],
        ["glasses", "#deviceSection", "#deviceSection"],
        ["settings", "#deviceSection", "#deviceSection"],
        ["more", "#moreSection", null],
        ["bus", "#busSection", null],
        ["claim", "#claimSection", null],
        ["broker", "#brokerSection", null],
        ["diagnostics", "#diagnosticsSection", null],
      ];
      for (const [alias, canonical, navHref] of aliasCases) {
        await evaluate(`location.hash = ${JSON.stringify(alias)}`);
        await waitFor(`location.hash === ${JSON.stringify(canonical)}`, {
          label: `#${alias} canonicalised`,
        });
        const route = await evaluate(`(() => ({
          routeErrorHidden: document.getElementById("routeError").hidden,
          current: [...document.querySelectorAll(".bottom-nav a")]
            .filter((a) => a.getAttribute("aria-current") === "page")
            .map((a) => a.getAttribute("href")),
        }))()`);
        assert.equal(route.routeErrorHidden, true, `#${alias} is a valid route, no route error`);
        // Sections outside the bottom nav (More tools) leave nav state
        // to scroll position; nav sections must mark only themselves.
        if (navHref) {
          assert.deepEqual(route.current, [navHref], `bottom nav state for #${alias}`);
        }
      }
      await evaluate("location.hash = 'main'");
      await waitFor(
        "document.querySelector('.bottom-nav a[href=\"#main\"]').getAttribute('aria-current') === 'page'",
        { label: "bottom nav back to Home" },
      );
      // Anchor navigation moves the sequential-focus starting point;
      // reload clean so the keyboard checks below start from the top.
      await browser.navigate(`${server.origin}/`);
      await waitFor("document.getElementById('statusText').textContent.includes('Pair')", {
        label: "app init after alias check",
      });

      // --- landmarks, labels, live regions (DOM level) ---
      const domAudit = await evaluate(`(() => {
        const unlabelled = [...document.querySelectorAll("input, select, textarea")]
          .filter((el) => !(el.labels && el.labels.length) && !el.getAttribute("aria-label"))
          .map((el) => el.id || el.type);
        const live = (id) => {
          const el = document.getElementById(id);
          return { live: el.getAttribute("aria-live"), hidden: el.hidden };
        };
        return {
          lang: document.documentElement.lang,
          title: document.title,
          mains: document.querySelectorAll("main").length,
          h1: document.querySelectorAll("h1").length,
          unlabelled,
          status: live("statusText"),
          bus: live("busResult"),
          claim: live("claimResult"),
          health: live("healthResult"),
          batteryRole: document.getElementById("batteryBadge").getAttribute("role"),
          hiddenButRendered: [...document.querySelectorAll("[hidden]")]
            .filter((el) => el.getClientRects().length > 0).map((el) => el.id),
          positiveTabindex: [...document.querySelectorAll("[tabindex]")]
            .filter((el) => Number(el.getAttribute("tabindex")) > 0).length,
        };
      })()`);
      assert.equal(domAudit.lang, "en");
      assert.match(domAudit.title, /LensMate/);
      assert.equal(domAudit.mains, 1);
      assert.equal(domAudit.h1, 1);
      assert.deepEqual(domAudit.unlabelled, []);
      for (const region of [domAudit.status, domAudit.bus, domAudit.claim, domAudit.health]) {
        assert.equal(region.live, "polite");
        assert.equal(region.hidden, false, "live regions must exist (not hidden) before updates");
      }
      assert.equal(domAudit.batteryRole, "img");
      assert.equal(domAudit.positiveTabindex, 0);
      assert.deepEqual(domAudit.hiddenButRendered, [], "hidden elements must not render");

      // --- accessibility tree: every interactive node has a name ---
      const axNodes = await browser.axTree();
      const interactiveRoles = new Set(["button", "textbox", "checkbox", "combobox", "link", "switch"]);
      const unnamed = axNodes
        .filter((node) => interactiveRoles.has(node.role?.value))
        .filter((node) => !(node.name?.value || "").trim())
        .map((node) => node.role.value);
      assert.deepEqual(unnamed, [], "interactive AX nodes without accessible names");
      const axNames = axNodes.map((node) => node.name?.value || "");
      assert.ok(axNames.some((name) => name.includes("Skip to main content")));
      assert.ok(axNames.some((name) => name === "Physical mic mute (simulated)"));
      assert.ok(axNames.some((name) => name === "Private audio connected (simulated)"));

      // --- keyboard: skip link first, visible on focus, lands on main ---
      await pressKey("Tab");
      assert.equal(
        await evaluate("document.activeElement.className"),
        "skip-link",
        "first Tab stop is the skip link",
      );
      await new Promise((resolve) => setTimeout(resolve, 350)); // slide-in transition
      assert.ok(
        (await evaluate("document.activeElement.getBoundingClientRect().top")) >= 0,
        "skip link is visible when focused",
      );
      await pressKey("Enter");
      await waitFor("document.activeElement.id === 'main'", { label: "skip link target focus" });

      // Tab through the page: focus is never on a hidden element, and the
      // visually-hidden file inputs show a focus ring on their labels.
      const tabStops = [];
      let photoRing = null;
      let importRing = null;
      for (let i = 0; i < 90 && !importRing; i += 1) {
        await pressKey("Tab");
        const stop = await evaluate(`(() => {
          const el = document.activeElement;
          const ringOf = (label) => label ? getComputedStyle(label).outlineWidth : null;
          return {
            id: el.id || el.className || el.tagName,
            visible: el.getClientRects().length > 0 && getComputedStyle(el).visibility !== "hidden",
            photoRing: el.id === "photoInput" ? ringOf(document.querySelector(".photo-box")) : null,
            importRing: el.id === "importInput" ? ringOf(document.querySelector(".button-like")) : null,
          };
        })()`);
        tabStops.push(stop);
        if (stop.photoRing) photoRing = stop.photoRing;
        if (stop.importRing) importRing = stop.importRing;
      }
      assert.ok(tabStops.every((stop) => stop.visible), "Tab never lands on a hidden element");
      assert.equal(photoRing, "3px", "photo input focus ring is visible on its label");
      assert.equal(importRing, "3px", "import input focus ring is visible on its label");

      // --- reduced motion + narrow viewport (200%-zoom proxy) ---
      await browser.send("Emulation.setEmulatedMedia", {
        features: [{ name: "prefers-reduced-motion", value: "reduce" }],
      });
      assert.equal(
        await evaluate("getComputedStyle(document.querySelector('.skip-link')).transitionDuration"),
        "0s",
      );
      await browser.send("Emulation.setEmulatedMedia", { features: [] });
      await mkdir(visualArtifactDir, { recursive: true });
      for (const width of [320, 360, 390, 430, 768]) {
        const height = width >= 768 ? 1024 : 844;
        await browser.send("Emulation.setDeviceMetricsOverride", {
          width,
          height,
          deviceScaleFactor: 2,
          mobile: true,
        });
        // Measure the document box, card and touch controls at each
        // representative phone/tablet width. clientWidth catches overflow
        // hidden behind a classic scrollbar; tile bounds catch overflow
        // that does not increase document.scrollWidth.
        const layout = await evaluate(`(() => {
          const de = document.documentElement;
          const rect = (el) => {
            const r = el.getBoundingClientRect();
            return { left: r.left, right: r.right, top: r.top, bottom: r.bottom, width: r.width, height: r.height };
          };
          const box = rect(document.querySelector(".quick-actions"));
          const tiles = [...document.querySelectorAll(".quick-actions .action-tile")].map((el) => ({
            ...rect(el), scrollWidth: el.scrollWidth, clientWidth: el.clientWidth,
            nameFontSize: Number.parseFloat(getComputedStyle(el.querySelector(".action-name")).fontSize),
          }));
          const nav = [...document.querySelectorAll(".bottom-nav a")].map(rect);
          const app = rect(document.querySelector(".app"));
          const device = rect(document.querySelector(".device-card"));
          return { clientWidth: de.clientWidth, scrollWidth: de.scrollWidth,
            viewportWidth: window.innerWidth, viewportHeight: window.innerHeight,
            app, device, box, tiles, nav, pageHeight: de.scrollHeight };
        })()`);
        assert.equal(layout.viewportWidth, width, `emulated viewport is ${width}px`);
        assert.ok(layout.scrollWidth <= layout.clientWidth,
          `no horizontal page scroll at ${width}px (${layout.scrollWidth} > ${layout.clientWidth})`);
        assert.ok(layout.app.left >= -1 && layout.app.right <= width + 1,
          `app shell fits at ${width}px (${layout.app.left}..${layout.app.right})`);
        assert.ok(layout.device.left >= -1 && layout.device.right <= width + 1,
          `glasses card fits at ${width}px`);
        assert.equal(layout.tiles.length, 3, `three quick-action tiles at ${width}px`);
        if (width <= 340) {
          assert.equal(await evaluate("getComputedStyle(document.querySelector('.quick-actions')).gridTemplateColumns.split(' ').length"), 1,
            `quick actions stack at narrow ${width}px width`);
        }
        for (const tile of layout.tiles) {
          assert.ok(tile.left >= layout.box.left - 1 && tile.right <= layout.box.right + 1,
            `quick-action tile stays within its grid at ${width}px`);
          assert.ok(tile.scrollWidth <= tile.clientWidth + 1,
            `quick-action content fits its tile at ${width}px`);
          assert.ok(tile.nameFontSize >= 14,
            `quick-action title remains at least 14px at ${width}px (${tile.nameFontSize}px)`);
        }
        assert.equal(layout.nav.length, 4, `four bottom navigation targets at ${width}px`);
        for (const target of layout.nav) {
          assert.ok(target.width >= 44 && target.height >= 44,
            `bottom navigation target is at least 44x44px at ${width}px`);
          assert.ok(target.left >= -1 && target.right <= width + 1,
            `bottom navigation target stays on-screen at ${width}px`);
        }
        const { data } = await browser.send("Page.captureScreenshot", {
          format: "png",
          captureBeyondViewport: true,
          clip: { x: 0, y: 0, width, height: layout.pageHeight, scale: 1 },
        });
        await writeFile(join(visualArtifactDir, `lensmate-${width}px.png`), Buffer.from(data, "base64"));
      }
      await browser.send("Emulation.setDeviceMetricsOverride", {
        width: 390,
        height: 844,
        deviceScaleFactor: 2,
        mobile: true,
      });

      // --- manifest + service worker + offline shell ---
      const manifest = await evaluate(`fetch("manifest.webmanifest").then((r) => r.json())`);
      assert.equal(manifest.display, "standalone");
      assert.ok(manifest.icons.some((icon) => icon.sizes === "512x512" && icon.purpose === "maskable"));
      await waitFor("navigator.serviceWorker.controller", {
        timeoutMs: 15000,
        label: "service worker controlling the page",
      }).catch(async () => {
        await browser.navigate(`${server.origin}/`); // first install controls the next load
        await waitFor("navigator.serviceWorker.controller", { label: "service worker controller" });
      });
      const cacheNames = await evaluate("caches.keys()");
      assert.ok(cacheNames.some((name) => name.startsWith("lensmate-prototype-")), cacheNames.join(","));
      await browser.send("Network.emulateNetworkConditions", {
        offline: true,
        latency: 0,
        downloadThroughput: 0,
        uploadThroughput: 0,
      });
      await browser.navigate(`${server.origin}/`);
      assert.equal(await evaluate("document.querySelector('h1').textContent"), "LensMate AI");
      await browser.send("Network.emulateNetworkConditions", {
        offline: false,
        latency: 0,
        downloadThroughput: -1,
        uploadThroughput: -1,
      });
      await browser.navigate(`${server.origin}/`);
      await waitFor("document.getElementById('statusText').textContent.includes('Pair')", {
        label: "app init after offline reload",
      });

      // --- pairing: focus follows the control that replaces the clicked one ---
      await click("#pairButton");
      await waitFor("!document.getElementById('disconnectButton').hidden", { label: "paired" });
      assert.equal(await evaluate("document.activeElement.id"), "disconnectButton");
      assert.match(await evaluate("document.getElementById('connectionPill').textContent"), /Paired/);

      // --- mute refuses before capture, error summary takes focus ---
      await click("#muteToggle");
      await click("#askButton");
      await waitFor("!document.getElementById('errorSummary').hidden", { label: "mute refusal" });
      assert.equal(await evaluate("document.activeElement.id"), "errorSummary");
      assert.match(await evaluate("document.getElementById('errorList').textContent"), /muted/i);
      await click("#muteToggle");

      // --- ask with a real file, mock answer, simulated playback ---
      await browser.setFileInput("#photoInput", join(rootDir, "icons", "icon-192.png"));
      await waitFor("document.getElementById('photoMeta').textContent.includes('Photo ready')", {
        label: "photo prepared",
      });
      await type("#question", "What does that sign say?");
      await click("#askButton");
      await waitFor("!document.getElementById('answerBox').hidden", { label: "answer shown" });
      assert.equal(await evaluate("document.activeElement.id"), "answerHeading");
      assert.match(await evaluate("document.getElementById('deliveryText').textContent"), /private-audio/i);
      await click("#pauseButton");
      assert.equal(await evaluate("document.activeElement.id"), "resumeButton", "focus survives pause");
      await click("#resumeButton");
      assert.equal(await evaluate("document.activeElement.id"), "pauseButton", "focus survives resume");

      // --- private audio lost mid-playback: fail closed to text ---
      await click("#privateAudioToggle");
      await waitFor(
        "document.getElementById('deliveryText').textContent.includes('Text only')",
        { label: "text-only delivery" },
      );
      assert.match(await evaluate("document.getElementById('statusText').textContent"), /Phone speaker not used/);
      assert.match(await evaluate("document.getElementById('playbackLabel').textContent"), /stopped/);

      // --- simple home: secondary tools collapsed in More by default ---
      assert.equal(await evaluate("document.getElementById('moreSection').open"), false, "More collapsed by default");
      assert.ok(await evaluate("!!document.querySelector('#homeSection .home-links a')"), "home links Memories");
      await click("#moreSection summary");
      assert.equal(await evaluate("document.getElementById('moreSection').open"), true, "More opens on tap");

      // --- bus check: validation, then honest refusal (no live data) ---
      await click("#busForm button[type='submit']");
      await waitFor("document.getElementById('busRoute').getAttribute('aria-invalid') === 'true'", {
        label: "bus validation",
      });
      assert.equal(await evaluate("document.activeElement.id"), "errorSummary");
      assert.ok((await evaluate("document.getElementById('busRouteError').textContent")).length > 0);
      await type("#busRoute", "12A");
      await type("#busLocation", "Main stop");
      await click("#busForm button[type='submit']");
      await waitFor(
        "!document.getElementById('busResult').classList.contains('visually-hidden')",
        { label: "bus result revealed" },
      );
      assert.match(await evaluate("document.getElementById('busResult').textContent"), /cannot confirm/i);

      // --- broker health, same origin: SW must never cache it, no token sent ---
      await type("#brokerUrl", server.origin);
      const healthBefore = server.requests.filter((r) => r.path === "/health").length;
      await click("#healthButton");
      await waitFor("document.getElementById('healthResult').textContent.includes('reachable')", {
        label: "health ok",
      });
      await click("#healthButton");
      await waitFor(
        `document.getElementById('healthResult').textContent.includes('reachable')`,
        { label: "health ok again" },
      );
      await new Promise((resolve) => setTimeout(resolve, 300));
      const healthRequests = server.requests.filter((r) => r.path === "/health");
      assert.equal(healthRequests.length, healthBefore + 2, "every health check hit the network");
      assert.ok(healthRequests.every((r) => r.authorization === null), "health sends no token");

      // --- memories: distinct button names, edit focus, delete focus ---
      await type("#memoryTitle", "Parking spot");
      await type("#memoryNote", "Level 2 near the lift");
      await click("#memoryForm button[type='submit']");
      await waitFor("document.querySelectorAll('.memory-item').length === 1", { label: "memory saved" });
      await type("#memoryTitle", "Bus stop");
      await type("#memoryNote", "Route 12A from Main stop");
      await click("#memoryForm button[type='submit']");
      await waitFor("document.querySelectorAll('.memory-item').length === 2", { label: "second memory" });
      const memoryButtonNames = await evaluate(
        "[...document.querySelectorAll('[data-memory-action]')].map((b) => b.getAttribute('aria-label'))",
      );
      assert.equal(new Set(memoryButtonNames).size, memoryButtonNames.length, "distinct memory actions");
      await click("[data-memory-action='edit']");
      await waitFor("document.querySelector('.memory-edit')", { label: "edit form open" });
      assert.match(
        await evaluate("document.activeElement.getAttribute('aria-label') || ''"),
        /Title for memory:/,
        "edit form focuses its first field",
      );
      await evaluate(
        "[...document.querySelectorAll('.memory-edit button')].find((b) => b.textContent === 'Cancel').click()",
      );
      assert.equal(
        await evaluate("document.activeElement.dataset.memoryAction"),
        "edit",
        "cancel returns focus to the Edit button",
      );
      // Delete confirmation: cancelling keeps the memory; the prompt
      // itself is asserted, not silently auto-accepted.
      browser.setDialogAccept(false);
      await click("[data-memory-action='delete']");
      await new Promise((resolve) => setTimeout(resolve, 300));
      assert.equal(
        await evaluate("document.querySelectorAll('.memory-item').length"),
        2,
        "cancelling the delete confirmation keeps both memories",
      );
      const deleteDialog = browser.dialogs.at(-1);
      assert.equal(deleteDialog.type, "confirm");
      assert.match(deleteDialog.message, /Delete this memory permanently/);
      assert.equal(deleteDialog.accepted, false);
      browser.setDialogAccept(true);
      await click("[data-memory-action='delete']");
      await waitFor("document.querySelectorAll('.memory-item').length === 1", { label: "memory deleted" });
      assert.equal(browser.dialogs.at(-1).accepted, true, "confirming deletes");
      assert.equal(
        await evaluate("document.activeElement.id"),
        "memoryCount",
        "focus lands on the memory count after delete, not <body>",
      );
      // Stored memories are ciphertext only.
      const stored = await evaluate("localStorage.getItem('lensmate-prototype-memories')");
      assert.ok(!stored.includes("Parking spot") && !stored.includes("Level 2"), "no plaintext at rest");

      // --- forbidden APIs + console hygiene for the whole session ---
      assert.deepEqual(await evaluate("window.__forbiddenAudioCalls"), []);
      assert.deepEqual(browser.exceptions, []);
      assert.deepEqual(browser.consoleErrors, []);
      const external = server.requests.filter((r) => r.path.startsWith("http"));
      assert.deepEqual(external, []);
    } finally {
      await browser?.close();
      await server.close();
    }
  },
);

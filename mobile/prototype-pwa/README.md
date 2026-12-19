# LensMate phone companion prototype (PWA)

A runnable, dependency-free, phone-first PWA that upgrades the companion flow toward production
shape **without claiming capabilities a web page cannot have**. The glasses link, physical mic
mute, battery, firmware, and private-audio playback are **simulated and labelled as such in the
UI**. Encrypted memories, the cloud-photo resize, and broker HTTP requests are **real**.

Theme A — Swiss instrument (owner-selected 2026-12-18) is applied to
every screen/state; see `docs/design-theme.md` for tokens and rules.
Project checkpoint: ~60% deployment-ready on the full physical-product
definition (internal software/firmware/site structure complete without
hardware). Sealed media transfer, provisioning, the digit prompt, the
Opus audio seam, native pairing structure, and the iOS companion
structure are done in code/host tests; none is hardware- or
device-verified yet. This PWA remains the simulated-link prototype until
the native companion lands on a real device.

## Run locally

From the repository root:

```bash
python3 -m http.server 4173 --directory mobile/prototype-pwa
```

Open `http://localhost:4173`. On a phone, serve over HTTPS (or a trusted local address) —
camera capture, service-worker install, and WebCrypto need a secure context.

Tests:

```bash
node --test mobile/prototype-pwa/*.test.mjs
node --check mobile/prototype-pwa/app.js
```

That one command runs three layers, with no installed dependencies:

- **Pure-logic tests** (`state/device/memory/broker/flows/diagnostics.test.mjs`) — state
  machines, encryption, broker client, refusal rules.
- **Static accessibility/PWA audit** (`accessibility.test.mjs`) — labels, live regions,
  heading order, skip link, contrast tokens (WCAG AA math on the composited colours),
  manifest/icon sizes, service-worker shell coverage and broker-traffic exclusion, and
  tripwires for `speechSynthesis`/real audio, a capture-light feature, and personal names
  in UI copy. Runs everywhere.
- **Real-browser E2E** (`e2e.test.mjs` + `tools/cdp-harness.mjs`) — drives an installed
  Chromium/Chrome over the DevTools Protocol using only Node's built-in `fetch`/`WebSocket`
  (no Playwright/Puppeteer install). It uses real keyboard/mouse input and the browser
  accessibility tree to verify: skip link first/visible/landing on `<main>`, no unnamed
  interactive nodes, visible focus rings (including the visually-hidden file inputs),
  focus never dropped to `<body>` when a control hides/disables/is removed, reduced-motion
  and 320px layout, pairing/mute-refusal/ask/playback/private-audio-loss flows, bus
  validation and refusal, same-origin broker health never served from the service-worker
  cache and sent without a token, memory save/edit/delete with distinct action names and
  ciphertext-only storage, an offline reload from the service-worker shell, and zero calls
  to `speechSynthesis`/`Audio`/`media.play()`/`getUserMedia` (instrumented before page
  scripts run). Set `CHROME_BIN` to choose the binary; with no Chromium/Chrome on the
  machine this one test **skips with a stated reason** instead of passing silently.

Honest limits of the harness: it does not prove screen-reader speech output, iOS Safari or
Android Chrome behaviour, the install prompt, or 200% browser zoom (320px layout is the
proxy used). Those remain on the checklist below.

## Layout

| File                | Responsibility                                                                |
| ------------------- | ----------------------------------------------------------------------------- |
| `index.html`        | Accessible single-page UI (landmarks, labels, live regions, error summary).   |
| `app.js`            | UI wiring only; all decisions live in the pure modules below.                 |
| `device.mjs`        | Simulated pairing state machine: unpaired/pairing/paired/disconnected/error.  |
| `state.mjs`         | Ask flow + simulated playback; fail-closed rules; 1280px cloud-copy planning. |
| `memory.mjs`        | Structured memory records, AES-GCM encrypt/decrypt, search, export/import.    |
| `broker.mjs`        | Broker settings validation, health check, ask client, typed errors, timeouts. |
| `flows.mjs`         | Bus-check refusal logic, claim-check validation/formatting, ask presets.      |
| `diagnostics.mjs`   | Redacted event log and diagnostics export shape.                              |
| `service-worker.js` | Versioned offline shell, explicit update flow, broker traffic never cached.   |
| `icons/`            | Generated PNG icons (`tools/generate-icons.mjs`, no dependencies).            |
| `*.test.mjs`        | Node tests: pure modules, static a11y/PWA audit, real-browser E2E.            |
| `tools/cdp-harness.mjs` | Zero-dependency Chromium driver (CDP over Node fetch/WebSocket) for E2E.  |

## What is real

- **Encrypted memories.** Records (`id`, created/updated, kind photo/note/answer, title, note,
  tags, photo, answer) are AES-256-GCM encrypted with a random IV per record. The stored
  envelope is `{id, v, iv, ciphertext, byteSize}` only — title, tags, and timestamps live inside
  the ciphertext (tested). Search/filter by text, kind, and tag; edit title/note/tags
  (re-encrypts); delete single/all with confirmation; storage usage estimate; legacy prototype
  records still open.
- **Export/import.** Single/all export as versioned JSON, only after an explicit plaintext
  warning confirmation. Import validates the file, re-ids records (never overwrites),
  re-encrypts, and reports skipped invalid entries.
- **Broker integration.** `GET /health` (no token/photo/question sent) and `POST /v1/ask` with
  timeout/abort/cancel and typed errors (auth, quota, provider, offline, timeout, validation).
  URL must be https, except http on localhost. The device token is a masked password field kept
  in **session storage only** (cleared on tab close or the Lock button); only the broker URL is
  persisted. Consent is **per-send, default off**, and switches itself off after every attempt.
- **Cloud-photo resize.** The broker receives only a JPEG copy capped at a 1280px long edge
  (quality 0.82); the client refuses any non-JPEG cloud copy, re-encoding strips camera metadata. The original stays on-device for preview
  and memories. If the resized copy cannot be prepared, cloud sending is blocked rather than
  sending the original.
- **Bus refusal logic.** Confirmation requires visible route + location + fresh, agreeing,
  non-conflicting route data. This prototype has no live route-data source, so the UI always
  refuses — by design; the confirm path is unit-tested for when real data exists.
- **Claim checking.** Requires explicit claim consent + per-send cloud consent + at least one
  user-provided source, sent text-only to `POST /v1/claim-check` (no photo). The broker compares
  the claim only against those sources and returns a supported/contradicted/uncertain verdict with
  citations; it never fetches URLs or searches the web. Answers containing lie-detection language
  are flagged with a warning, never passed silently.
- **Offline/PWA.** Versioned service-worker cache with user-confirmed update, complete manifest
  with 192/512/maskable icons, install-prompt handling. Broker requests are never cached.
- **Diagnostics.** App version, broker health result, storage stats, and a redacted event log
  (no token, image, question, answer, or note content; export is redacted again) with
  clear/export.

## What is simulated (labelled in the UI)

- Glasses pairing/link, battery percentage, firmware version, capture state.
- Physical mic mute (a toggle that refuses questions before capture).
- Private-audio route and playback. **Decision: no `speechSynthesis`, no real audio output.**
  A browser cannot prove an answer would stay on a private route, so playback is a simulated
  state machine (playing/paused/stopped/finished with progress) and the answer is always text.
  Disconnecting the device or private route — before or during an ask or playback — stops
  playback, aborts the request, and fails closed to text. The phone speaker is never used.

## Prototype-only security limits (do not ship as-is)

- **Memory key storage.** The AES key is a raw key in browser local storage so memories survive
  reloads. Anyone with this browser profile can read key + ciphertext. There is deliberately
  **no key export**; the portability path is the warned decrypted export. Production must use
  Keychain (iOS) / Keystore (Android) backed, non-exportable keys, ideally with biometric unlock.
- **Device token.** Session storage is a prototype compromise; production should use platform
  secure storage and short-lived, revocable per-device credentials.

## Production native companion requirements checklist

- [x] Platform decision recorded: iOS-first native companion (in progress; not yet compiled/device-verified).
- [ ] Real BLE pairing with authenticated sessions and replay protection; reject unpaired senders. (In progress; sealed media transfer, provisioning, and digit prompt are done firmware/host-side, native integration pending.)
- [ ] Verified private-audio routing (glasses/earbuds), including call interruption and
      mid-sentence disconnect; phone-speaker fallback must be impossible, not just avoided.
- [ ] Keychain/Keystore-backed non-exportable memory keys; secure token storage; lock/unlock UX.
- [ ] Background Bluetooth behaviour and native wiring of the sealed media transfer (integrity checks done firmware/host-side) with retry/resume/cancel; Opus audio path in progress.
- [ ] Real battery/firmware/mute/capture state from the device protocol.
- [ ] Live route-data source for bus checks (freshness + conflict handling already modelled).
- [x] Text-only broker route for claim checks (`POST /v1/claim-check`, no forced photo).
- [ ] Screen-reader, 200% zoom, and real-device (iOS Safari/Android Chrome) verification.
- [ ] Acceptance checks in `../../docs/acceptance.md` on physical spectacles.

Simulator results here are development evidence only; they do not pass the physical-spectacles
acceptance checks.

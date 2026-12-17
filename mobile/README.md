# Mobile companion

A runnable phone-first PWA prototype lives in [`prototype-pwa/`](prototype-pwa/). It models the
full companion flow — pairing state machine, deliberate ask, bus/claim flows, encrypted
remember/recall/search/edit/export/import/delete, broker settings/health, diagnostics, and
offline install — before hardware is bought. The production native companion is iOS-first: a Swift package scaffold lives in [`ios/`](ios/)
(core state machine, audio fail-closed policy, BLE boundary, Keychain store; not yet
compiled/device-verified). A provider-agnostic transit adapter with synthetic fixtures lives
in [`transit/`](transit/); no live transit source is connected.

**Honest boundary:** the glasses link, physical mic mute, battery, firmware, and private-audio
playback in the PWA are **simulated and labelled simulated in the UI and docs**. Real in the PWA:
AES-GCM encrypted memories (ciphertext-only at rest), the 1280px cloud-photo resize, per-send
consent, and broker HTTP requests with typed errors. See
[`prototype-pwa/README.md`](prototype-pwa/README.md) for the full real-vs-simulated list,
prototype-only security limits (browser-local memory key, session-only device token), and the
production native requirements checklist.

Responsibilities (production native companion):

- Pair and authenticate the glasses over BLE; reject unpaired/replayed senders.
- Receive voice questions, photos, and short videos with integrity checks and retry/resume.
- Coordinate AI requests through the broker; provider credentials never reach the app.
- Store saved media and notes encrypted with Keychain/Keystore-backed keys.
- Recall, search, edit, export, and delete memories.
- Privacy controls, device status, battery state, and diagnostics.
- Stop speech or switch to text if the private audio route disconnects; never fall back to the
  phone speaker.

iOS is the first native platform; Android mirrors the core later. The PWA does not prove native
background Bluetooth, verified private-audio routing, or production key storage. Do not build a
large feature surface beyond the simple tasks in `../docs/product.md`.

PWA testing: `node --test mobile/prototype-pwa/*.test.mjs` runs the pure-logic tests, a static
accessibility/PWA audit, and a real-browser E2E (installed Chromium/Chrome driven over CDP with
no installed dependencies; it skips with a stated reason when no browser binary exists). See
[`prototype-pwa/README.md`](prototype-pwa/README.md) for exactly what each layer verifies and
what it does not (screen-reader speech, iOS Safari/Android Chrome, install prompt).

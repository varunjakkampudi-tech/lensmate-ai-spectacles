# LensMate v0.2.0-internal — release notes (proposal, not tagged)

Status: **internal software/firmware/site 100% of what is possible without
hardware; ~60% on the full physical-product definition.** Do not present
this as a finished physical product. Tag proposal only — no tag is pushed
until the owner approves and `main` is synced green.

Proposed tag: `v0.2.0-internal` on the synced `main` commit.
Live companion preview: https://lensmate.tech/ (glasses link simulated).

## Included

- Phone companion PWA (Theme A Swiss instrument + selected mobile layout):
  deliberate ask, encrypted memories (search/edit/export/import/delete),
  broker ask + consent-based claim check, bus refusal without reliable
  data, diagnostics with redacted export, offline shell, install/update.
- Audit fixes in this release: capture gated by pairing/mute before the
  picker opens; private-audio owner preference preserved across
  disconnect/reconnect; stale answers cleared on new/failed asks;
  "remember this answer" saves a real Answer memory without silently
  attaching the selected photo; selected photo cleared after saving;
  one-shot simulated pairing failure; claim results stay in the claim
  section; import size guard; export warns about undecryptable memories;
  loader watchdog with retry; production UI wording (no internal design
  labels); regenerated on-theme maskable icon; service-worker cache v8;
  nested-path-safe 404; Pages deploy now runs the full check first and
  publishes a clean runtime artifact (no tests/tools).
- Protocol v2: signed ephemeral auth, sealed AES-256-GCM session, no
  plaintext downgrade, pairing confirmation/repeat, media caps on wire.
- ESP32-S3 firmware structure: codec/crypto byte-matching JS vectors,
  Ed25519 via libsodium (fail-closed), C JSON validation, identity store
  with persisted pairing lockout, BLE GATT/NimBLE structure, audio codec
  seam (Opus fail-closed, PCM/WAV fallback), ESP-IDF compile in CI.
- Authenticated AI broker: multi-token auth, per-send consent, durable
  quota/spend accounting, claim check with citations, deployment
  artifacts and runbooks. Real OpenRouter vision answer verified once
  with `openai/gpt-4o-mini` under zero-data-retention settings.
- iOS companion structure: Swift package + SwiftUI app target, session
  authenticator, CoreBluetooth boundary, encrypted memory store.
  **Not compiled** — needs a Mac (`swift build && swift test`) and device.

## Privacy rules (unchanged)

Deliberate capture only; no always-on recording; no capture light;
physical microphone mute; owner control over capture/save/cloud send;
private audio fail-closed (never phone speaker); encrypted phone
storage; no face/person identification; no lie-detection claims.

## Honestly not done (~40% physical/external)

- No hardware bought, assembled, flashed, or physically acceptance-tested.
- No wearable frame iteration; no custom split-temple PCB.
- Pairing cannot complete on hardware yet (no production digit speech).
- iOS not compiled or device-verified; screen-reader/real-device checks open.
- Broker not deployed (host/domain/HTTPS is a spending decision, deferred
  until all projects are deployment-ready).
- No live transit data source; bus confirmation correctly refuses.

## Verification

- `npm run check`: 349/349 JavaScript tests (see README for firmware
  host-suite counts).
- `npm run test:firmware`: firmware host suites, 0 failures.
- CI required checks on `main`: Software checks and tests, Firmware host
  tests, Firmware ESP-IDF build (compile only).

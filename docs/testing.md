# Test strategy

LensMate quality rule: a behaviour counts as done only when an automated test or a recorded physical
check proves it. Simulation proves logic, never hardware. This document defines the layers and what
each layer is allowed to claim.

## Layers

| Layer | Command | Proves | Does not prove |
| --- | --- | --- | --- |
| Foundation + repo checks | `npm run check:repo` | Required docs exist, product rules present, no secret-shaped strings, formatting hygiene | Behaviour |
| Software prototype | `node --test prototype/` | Deliberate capture, mute refusal, private-audio fail-closed, encrypted remember/recall/delete in simulation | Camera, mic, speaker, radio, battery, fit |
| Protocol codec + session crypto | `node --test protocol/` | Framing, bounds, CRC, validation, replay window, chunk reassembly, Ed25519 auth, pairing code, X25519/HKDF AES-GCM seal/open, sealed-media framing, tamper/replay rejection | Radio behaviour, native pairing transport binding, key storage on device |
| Transit adapter | `node --test mobile/transit/` | Normalization, freshness, proximity, confirm/refuse decisions on synthetic fixtures; live-data provider boundary (injected fetcher, caching/staleness, error taxonomy, fail-closed when unconfigured) | Live transit data accuracy; no real provider is connected |
| Simulated end-to-end ask flow | `node --test tests/e2e-simulated/` | Sealed protocol ask flow through PWA logic to the mock broker and back: deliberate capture, mute refusal, consent gating, private-audio disconnect fail-closed to text, encrypted remember/recall, no capture light | C firmware execution, real radio/camera/mic/speaker, speech recognition, real provider answers |
| iOS companion core and app target | `swift build`, `swift test`, and XcodeGen + `xcodebuild` on macOS | Compiles the Swift package, runs core tests, and builds the installable iOS app for Simulator without signing | BLE pairing, Keychain, Opus/private-audio routing on a real iPhone |
| Broker | `node --test broker/src/*.test.mjs` | Auth, consent, quota/spend persistence, provider error mapping, headers, log redaction with stub provider; static deployment-artifact consistency (Dockerfile/Compose/systemd/Caddy/nginx vs config/routes, via `broker/scripts/validate-deployment.mjs`) | Real provider behaviour, Docker image build/run, deployed TLS/host hardening |
| Phone PWA | `node --test mobile/prototype-pwa/*.test.mjs` | Device state machine, memory records/search/edit/export/import bounds, bus refusal, claim caps/formatting, broker client consent/JPEG cloud-copy/timeout errors, static accessibility + Theme A contrast, service-worker shell/broker exclusion, real-browser E2E at 320/360/390/430/768 CSS px with viewport screenshots and geometry/touch-target checks | Native BLE/pairing, OS audio routing, secure key storage, screen-reader speech, real-device Safari/Chrome |
| Firmware host tests | `make -C firmware/host-tests` (see firmware README) | State-machine invariants, debounce, battery thresholds, sealed media transfer, provisioning, and digit prompt on the host compiler | ESP-IDF build, pin behaviour, peripherals, Opus audio on hardware, power, heat |
| Physical acceptance | [`acceptance.md`](acceptance.md) | The spectacles actually work for the owner | Anything not recorded with commit, hardware revision, and conditions |

`npm run check` runs the JavaScript layers above (foundation/repo/syntax/protocol checks plus the
prototype, protocol, broker, PWA and transit tests); it does not run the iOS Swift layer or firmware
host tests (`npm run test:firmware`). CI runs the JavaScript and firmware host suites, builds the
broker image without publishing it, and on macOS runs Swift package tests plus an unsigned iOS
Simulator build, launches the app in an iPhone Simulator, and uploads a home-screen screenshot.
The browser E2E job uploads five responsive PWA screenshots separately. A maintainer must inspect
both artifacts before release.

## Rules

- **No fake green.** Tests must assert behaviour, not implementation echoes. A test that cannot fail
  is deleted or fixed.
- **Privacy invariants are tests, not comments.** Mute refusal, no phone-speaker fallback, consent
  requirement (per-send, consumed on every attempt), the 1280px/JPEG-0.82 cloud-copy contract,
  ciphertext-only storage, and log redaction each have a failing-if-broken test.
- **Bounds are tested at the boundary.** Oversize frames, bodies, questions, images, and quotas are
  rejected in tests, including one-over-the-limit cases.
- **Failure paths are first-class.** Provider timeout/429/5xx, corrupt chunks, replayed sequences,
  disconnect mid-playback, and corrupt quota state all have tests.
- **No real secrets or personal data in tests.** Fake tokens only; generated images only; no captures
  from real life in the repo.
- **Deterministic and offline.** The software suite needs no network, no provider account, and no
  hardware. Live provider tests are manual, recorded with model and cost, and never required for CI.
- **Coverage is a signal, not a target.** New logic ships with tests for its invariants and failure
  modes; chasing a percentage with shallow tests is not accepted.

## Manual and physical evidence

Record for every physical run: date, commit, hardware revision, firmware version, phone model/OS,
conditions, result, and failures. Keep captures and recordings out of source control; reference them
by description. Bench-module results are development evidence and never pass the
physical-spectacles acceptance checks.

## Release gate

A release candidate must have: `npm run check` green locally and in CI, firmware host tests green,
broker deployment checklist complete, acceptance table filled for the exact hardware revision, and
the release checklist in [`release-checklist.md`](release-checklist.md) signed off item by item.
Anything unchecked is listed as a known limitation in the release notes, not silently shipped.

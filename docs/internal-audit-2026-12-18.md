# Internal software audit — 2026-12-18

Decision authority: The owner delegated all product/technical decisions to Muse
(2026-12-18). Only hardware spending and physical acceptance surface to him.
Pairing D1–D5 are decided in `docs/pairing-ux.md`.

## Decided this phase

- **Pairing phone confirmation**: `pairing_confirmation` (type 20, bootstrap
  v1, phone→glasses). The 8-digit code is never sent; the decision is bound
  by a SHA-256 attempt digest to session, both identity fingerprints and both
  ephemerals. Glasses button alone can never complete pairing; phone signal
  alone issues no challenge. Duplicate/replay/wrong binding/expired/wrong
  state all abort fail-closed.
- **Pairing timing**: first pairing gets the full 60 s window for owner code
  comparison; the 10 s auth timeout applies only to already-paired reconnect.
- **Media codec negotiation**: deterministic, local preference order, quality
  floors, every downgrade reported, `require` refuses instead of substituting,
  no silent downgrade, fail-closed on unknown/duplicate/out-of-bounds caps.
  JS and C mirrors share 16 vectors (`media/`, `lm_media_negotiation`).
  Caps ride hello/pairing as `mediaCaps` (strict JS/C/iOS validation,
  exact hello→pairing consistency); MP4 inner
  codec is decided at bench from measured encoder capability, not guessed.
- **Digit assets**: synthetic tone pipeline only
  (`scripts/generate-digit-test-assets.mjs`), manifest/digest format identical
  to `lm_digit_assets`, output gitignored, generator refuses production trees.
  Production speech assets are recorded/produced later and measured for
  leakage/intelligibility on hardware; synthetic tones must never ship.
- **iOS app target**: SwiftUI app structure complete (Theme A, 5 tabs,
  fail-closed ask/memory/settings, XcodeGen `project.yml`, privacy manifest).
  Not compiled — first proof is `swift build && swift test` on a Mac.
- **Factory reset (decided)**: hold button 10 s while disconnected, then short
  press within 10 s to confirm; anything else cancels. Wiring waits for bench
  button timing; the gesture must be impossible in a pocket.
- **Identity provisioning (decided)**: glasses identity generated on-device
  from CSPRNG at first provisioning, never injected from a file; flash/NVS
  encryption + Secure Boot are one irreversible provisioning step requiring
  explicit approval before any eFuse is burned.

## Software gaps — all structure-closed 2026-12-18

1. ~~Phone-side `pairing_confirmation` sender + repeat-code button (D3)~~ —
   done (JS + iOS structure; Swift not compiled/device-verified).
2. ~~Media caps carried on the wire (hello/pairing)~~ — done (JS/C/iOS
   strict validation, shared vectors, no silent downgrade).
3. ~~iOS capture media into Ask, TTS + private-route detection, persistent
   peripheral-ID store, background BLE~~ — structure done (Theme A, consent
   bound to capture digest, route classifier can never report glasses/speaker,
   no silent peripheral replacement); Mac compile + device proof remain.
4. ~~Persist pairing failure count with identity record (D4)~~ — done
   (record v2 + explicit migration, reboot reapplies lockout, host-tested).
5. ~~Opus backend behind the vtable~~ — libopus adapter done, BSD-3-Clause
   recorded in `docs/opus-backend.md`, compile-guarded fail-closed and
   disabled by default; no component pinned until registry verification on a
   build host (exact 7 steps documented), codec not vendored.
6. ~~Broker container verification without Docker~~ — image-layout + runtime
   simulation 24/24, validator 247 checks, broker tests 102/102; real Docker
   build + deployment remain (host/domain/secrets = spending decision).

## External / physical gates (not software)

- Bench hardware purchase (delivered total + owner approval), assembly, flash.
- Physical acceptance: camera, mic mute power-cut, speaker leakage, battery,
  heat, fit, extended wear, digit prompt intelligibility.
- Broker HTTPS deployment; live transit data; real-device/screen-reader checks.

Rules unchanged: deliberate capture only, no capture light, physical mic mute,
private audio fail-closed (never phone speaker), encrypted phone storage, no
face/person identification, no secrets in repo, Theme A.

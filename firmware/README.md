# Firmware

ESP32-S3 firmware skeleton for the LensMate bench prototype
(Seeed Studio XIAO ESP32S3 Sense + external INMP441 microphone +
MAX98357A amplifier/speaker + button + physical mic-mute switch).
Pin plan source: [`../hardware/bom.md`](../hardware/bom.md).

## Status — read this first

- **Host-tested:** the pure logic (state machine, button debounce,
  battery thresholds, CRC32, chunk planner, pin-plan invariants, protocol
  v2 codec, session crypto constructions) compiles with plain gcc/clang
  and passes `host-tests/`. Run it yourself; do not trust any number
  quoted here.
- **Not compiled with ESP-IDF.** ESP-IDF is not available in this
  environment, so every `#ifdef ESP_PLATFORM` code path is still
  **compile-unverified**. `scripts/build-idf.sh` is the one-command check
  (locally or in CI; see `ci-workflow-proposal.yml`), and it fails on
  unknown Kconfig options instead of letting them drop silently — the
  camera sensor options in `sdkconfig.defaults` were exactly that bug
  (`CONFIG_CAMERA_OV*_SUPPORT` matched nothing; correct names are
  `CONFIG_OV*_SUPPORT`, fixed 2026-12-17).
- **Not run on hardware.** No bench parts have been purchased yet.
  Nothing here proves camera, audio, radio, battery, heat, or comfort
  behaviour. Camera/PDM-mic/LED GPIO numbers are now verified against
  Seeed's official wiki (below), but that is paper verification of the
  pin table, not proof on a physical board.
- **App-main wiring for codec/pairing boundaries (fail-closed).**
  `app_main.c` wires the Opus boundary (`lm_audio_codec`) for
  lifecycle/gating in explicit PCM mode matching the WAV media path
  (no Opus component integrated, no silent downgrade), and pairing
  through `lm_pairing_flow` (physical gesture -> policy + protocol
  windows + pairing advertising -> private digit player ->
  dual-confirmation gate -> peer pinning on session-ready). Pairing
  still cannot complete: no recorded digit assets exist, so the
  player never arms and a completed gesture is refused before any
  window opens; no protocol signal carries phone-side confirmation
  yet, so the glasses button alone cannot open the auth gate.
  Sequencing is host-tested with fake ops (`test_pairing_flow.c`);
  `app_main.c` itself is ESP-IDF glue, not host-run.
- **Protocol v2 codec + session crypto boundary implemented, transport
  not.** `lm_codec` (framing, CRC, bounds, version-in-context/downgrade
  rejection, replay window, streaming decoder, resume bitmaps) and
  `lm_session_crypto` (signed-ephemeral auth transcript, handshake state
  machine, X25519/HKDF/AES-256-GCM sealed envelope) mirror
  [`../protocol/`](../protocol/) and are byte-pinned to the JS
  implementation by `host-tests/vectors/` (generated fixtures; drift
  check runs in `make -C firmware/host-tests`). Seal/open/sign/verify
  byte equality is proven on host through a **test-only OpenSSL
  backend** in `host-tests/test_crypto_openssl.c` — never linked into
  firmware. On device, primitives bind to ESP-IDF/mbedTLS PSA Crypto
  under `#ifdef ESP_PLATFORM` (compile-unverified, see above), except
  Ed25519, which mbedTLS does not provide: it binds to the pinned
  `espressif/libsodium` registry component (`==1.0.21`, sign/verify
  only; `../docs/ed25519-decision.md`) through
  `src/lm_ed25519_sodium.c`. If that component is absent from the
  build, those ops fail closed with `LM_ERR_NOT_SUPPORTED` and the
  handshake cannot complete — no fallback scheme. Still missing: BLE/Wi-Fi
  transport binding, per-type JSON field encode/validation (the codec
  checks framing + flat-JSON structure only), identity key storage, and
  radio send paths, which fail closed until then. C constants in
  `protocol_consts.h` are generated from `protocol/constants.json` (the
  single source of truth) and CI-checked; if they ever disagree, the
  JSON wins.

## Layout

```text
firmware/
  CMakeLists.txt            ESP-IDF project entry
  sdkconfig.defaults        ESP32-S3 / PSRAM / BLE (NimBLE) / Wi-Fi / camera
  partitions.csv            8 MB flash; no media/storage partition, by design
  main/
    app_main.c              poll loop: mute -> button -> battery -> watchdog
    CMakeLists.txt
  components/lm_core/
    include/                module headers (board_config.h is the pin plan)
    src/                    pure logic + ESP_PLATFORM-guarded hardware code
    idf_component.yml       esp32-camera + libsodium (Ed25519) dependencies
    CMakeLists.txt
  host-tests/
    test_main.c             plain-assert tests, no framework
    test_protocol.c         protocol v2 codec/session-construction tests
    test_crypto_openssl.c   TEST-ONLY OpenSSL backend + JS/RFC 8032 vectors
    test_ed25519_sodium.c   production Ed25519 glue vs system libsodium
    vectors/                JS-generated cross-language fixtures
    Makefile / CMakeLists.txt
  scripts/
    build-idf.sh            ESP-IDF configure+build, CI-ready, no flashing
    check-invariants.sh     static safety checks (no ESP-IDF needed)
  ci-workflow-proposal.yml  proposed ESP-IDF CI job; owner merges into
                            .github/workflows/ci.yml, then deletes this
```

Modules: `board` (pin table + invariants), `state_machine`, `button`
(debounce/classification), `mute`, `camera`, `audio_bus` (shared I2S),
`mic`, `speaker`, `radio` (BLE control + Wi-Fi burst abstraction),
`power` (battery/overheat), `storage_none` (deliberate absence of local
media storage), `protocol_consts`, `lm_crc`, `lm_chunk`, `lm_codec`
(protocol v2 framing/replay/streaming), `lm_session_crypto` (auth
handshake + sealed envelope over a platform-primitive vtable).

Hardware-facing functions return `LM_ERR_NOT_SUPPORTED` on host and are
guarded by `#ifdef ESP_PLATFORM`. Every unverified hardware point carries
a `TODO(bench)` marker — grep for it before bring-up:

```sh
grep -rn "TODO(bench)" firmware/
```

## Pin plan

From `hardware/bom.md` (agreed plan):

| XIAO pin | GPIO | Use |
|---|---:|---|
| D0 | GPIO1 | I2S BCLK, shared INMP441 + MAX98357A |
| D1 | GPIO2 | I2S WS/LRC, shared INMP441 + MAX98357A |
| D3 | GPIO4 | INMP441 SD (data into ESP32-S3) |
| D4 | GPIO5 | MAX98357A DIN (data out of ESP32-S3) |
| D5 | GPIO6 | Capture/ask button to GND, internal pull-up |
| D6 | GPIO43 | Mic-mute sense |
| D7 | GPIO44 | Spare, unassigned |
| D2 | GPIO3 | Strapping pin — avoid, unassigned |
| D8–D10 | GPIO7–GPIO9 | Reserved for microSD SPI if later approved; unused |

One I2S peripheral runs full duplex because mic and amp share BCLK/WS;
two peripherals must never both drive those pins (`audio_bus.c`).

**Verified against Seeed's official wiki on 2026-12-17** (pin-multiplexing,
camera-usage, mic, and getting-started pages; URLs in `board_config.h`):
camera XCLK 10, SIOD 40, SIOC 39, VSYNC 38, HREF 47, PCLK 13,
D7–D0 = 48/11/12/14/16/18/17/15, PWDN/RESET not wired (-1), XCLK 20 MHz;
onboard PDM mic CLK 42 / DATA 41; onboard LED GPIO21 (also microSD CS).
Every value already in `board_config.h` matched — no pin changed — and
host tests now pin these exact values. Flash 8 MB / PSRAM 8 MB octal also
confirmed from the wiki spec table (16 MB flash is the Plus variant).
Sensor variant still depends on delivery: Seeed states OV2640 is
discontinued, boards shipped with OV3660, and current Sense boards ship
OV5640 (fixed-focus on the expansion board); either OV3660 or OV5640 may
arrive during the transition. All three are enabled in
`sdkconfig.defaults`; esp32-camera auto-detects. Record the delivered
sensor at bring-up. This is wiki-table verification, not schematic-PDF
or physical-board proof.

## Safety invariants

Enforced in the state machine / board config and covered by host tests:

- **No capture light.** No state, output, action, or config option for
  one. The onboard LED pin is never configured or driven
  (`LM_CAPTURE_LIGHT_PRESENT == 0`, compile-time assert + pin-plan test).
- **Onboard PDM mic never initialised** (`LM_ONBOARD_PDM_MIC_ENABLED == 0`).
  The only microphone is the external INMP441 whose VDD the mute switch
  physically interrupts. The wearable revision must remove or electrically
  disable any always-powered microphone.
- **Mute refuses ask/video immediately**; mute during ask/record/video
  aborts and discards. Photo (no microphone) is allowed while muted.
  Unmuting never auto-resumes. Boot state is muted until the sense pin
  is read.
- **Deliberate capture only.** Capture/record actions come only from a
  button press in `idle` (plus the one ask-flow photo after the
  question). Camera and I2S clocks stay off while idle; the camera is
  initialised per capture and deinitialised immediately after.
- **Disconnect stops playback and capture** and discards unsaved media.
  Capture is refused while disconnected because there is no local media
  storage to fall back to.
- **Cancel discards unsaved media** and stops speech. Short press during
  playback stops speech.
- **Low battery refuses video first** (ask/photo still allowed; low
  battery mid-video stops gracefully and sends). **Critical battery**
  aborts everything and parks in `low-battery` until recovery.
- **Overheat placeholder input** aborts to `error`; cancel/timeout cannot
  clear it, only overheat-off can. No temperature sensor is in the BOM yet.
- **Watchdog timeout** returns every active state to `idle`, discarding
  unsaved media.
- **No unencrypted media persistence.** No storage partition, microSD
  unused, `storage_none` save always fails. Saved media belongs in
  encrypted phone storage.
- **Fail-closed defaults everywhere:** unknown mute = muted, no link =
  no capture, unimplemented send/video/battery-read = explicit error,
  never a fake success.

## State machine

States: `idle`, `asking`, `recording-question`, `capturing` (ask-flow
photo), `photo`, `video`, `sending`, `waiting-answer`, `playing`,
`error`, `low-battery`.

Button mapping (bench proposal, reconcile with phone UX): short = ask /
stop question / stop video / stop speech; long = photo; extra-long =
video. Debounce 30 ms, long ≥ 600 ms, extra-long ≥ 1500 ms (fires while
held).

Main transitions (global safety events apply in every state):

| From | Event | To | Actions |
|---|---|---|---|
| idle | button-short | asking | — (guards: mute/link/battery) |
| asking | session-ready | recording-question | start-record |
| recording-question | button-short / record-done | capturing | stop-record, capture-photo |
| capturing | capture-done | sending | send-request |
| idle | button-long | photo | capture-photo |
| photo | photo-done | sending | send-media |
| idle | button-extra-long | video | start-video (refused if muted/low-batt/disconnected) |
| video | button-short / video-done | sending | stop-video, send-media |
| sending | send-done | waiting-answer (ask) / idle (photo, video) | — |
| waiting-answer | answer-start | playing | start-playback |
| playing | answer-done / button-short | idle | — / stop-playback |
| any active | mute-on (mic sessions) | idle | stop + discard |
| any active | disconnect / cancel / timeout | idle (or low-battery) | stop playback/capture, discard unsaved |
| video | battery-low | sending | stop-video, send-media |
| any active | battery-critical | low-battery | stop + discard |
| low-battery | battery-low / battery-ok | idle | — |
| any active / idle | overheat-on | error | stop + discard |
| error | overheat-off, or cancel/timeout if not overheated | idle | — |
| any active | error-occurred | error | stop + discard |
| idle / low-battery / error / busy | button (refused) | unchanged | refuse-muted / -low-battery / -disconnected / -overheated / -busy |

Refusal order for starting a session: muted first (privacy), then
disconnected, then low battery. Full behaviour is in
`components/lm_core/src/state_machine.c`; invariants are asserted in
`host-tests/test_main.c`.

## Build and test

### Host tests (works today, no ESP-IDF)

```sh
make -C firmware/host-tests            # build + run, prints check count
# or
cmake -S firmware/host-tests -B /tmp/lm-host
cmake --build /tmp/lm-host
ctest --test-dir /tmp/lm-host --output-on-failure
```

### ESP-IDF build (script ready, not yet run — no ESP-IDF here)

Install ESP-IDF 5.x per Espressif's guide, then one command:

```sh
. "$HOME/esp/esp-idf/export.sh"        # path depends on your install
firmware/scripts/build-idf.sh          # invariants + set-target + build
LM_IDF_CLEAN=1 firmware/scripts/build-idf.sh   # fullclean first
```

The script locates `idf.py` (PATH, `$IDF_PATH`, `~/esp/esp-idf`, or
`/opt/esp/idf` in the `espressif/idf` Docker image), runs
`scripts/check-invariants.sh`, configures `esp32s3` only when no
`sdkconfig` exists (local menuconfig edits survive), builds, and fails
on unknown-Kconfig warnings or a missing binary. First build downloads
`espressif/esp32-camera` (pinned `^2.1.0`; registry latest 2.1.8 checked
2026-12-17, supports ESP32-S3 + OV2640/OV3660/OV5640) and writes
`firmware/dependencies.lock` — commit that lockfile after the first
green build. A green build proves compilation only.

CI: `firmware/ci-workflow-proposal.yml` contains a ready job
(`espressif/idf:v5.3` container running the same script) for the owner
to merge into `.github/workflows/ci.yml`; workflow files cannot be
changed from here. Delete the proposal file once merged.

Flashing (bench only, after bring-up step 1):
`idf.py -p /dev/ttyACM0 flash monitor` from `firmware/` (port varies).

Bench-only escape hatch: building with `-DLM_BENCH_UNSAFE_FORCE_CONNECTED`
forces the connected state so mic/camera/speaker paths can be exercised
before the radio protocol exists. Never use it in a wearable/release
build; remove it once pairing/auth lands.

## Bring-up checklist (safe order)

Do not skip ahead; each step gates the next. Record results against
[`../docs/acceptance.md`](../docs/acceptance.md) — bench results are
development evidence, not acceptance proof.

1. **Paper checks first.** Camera/PDM-mic/LED pins, 8 MB flash, and
   octal PSRAM are verified against the Seeed wiki (above); on delivery
   still record the actual board revision + sensor variant (OV5640 vs
   OV3660), confirm the expansion board is seated, and check
   antenna/heatsink package contents.
2. **Mute continuity (multimeter, unpowered).** Slide switch interrupts
   INMP441 VDD in the mute position and only there; check sense-pin
   wiring and polarity against `LM_MUTE_SENSE_ACTIVE_LEVEL`; confirm a
   disconnected sense wire fails closed (reads muted).
3. **Power.** Battery polarity/connector, charge behaviour, regulator
   rails, current draw at idle. No battery-sense divider exists yet —
   design one (D7 spare is a candidate) before trusting battery states.
4. **Button + mute sense in firmware.** Flash, watch logs: debounced
   short/long/extra-long classification, mute edges, refusal logs.
   Confirm no LED lights during any of it.
5. **Speaker.** I2S clocks on scope, MAX98357A wiring (never tie speaker
   terminals to ground), test tone at capped gain, pop noise, leakage.
   Decide whether SD_MODE needs a shutdown GPIO.
6. **Microphone.** INMP441 slot (L/R wiring), sample quality, then the
   critical test: muted recording produces no usable audio, and
   mute-on mid-recording aborts + discards.
7. **Camera.** Only after step 1: single JPEG capture, dimensions,
   focus, low-light/sign readability, init latency, heat. No capture
   light fitted or lit.
8. **Radio.** Pairing/auth/replay per reconciled `protocol/`, then
   control events, voice chunks, media transfer with CRC/retry/cancel.
   Measure BLE vs Wi-Fi burst time and power before keeping Wi-Fi.
9. **Full ask flow** on the bench, then disconnect/cancel/low-battery/
   overheat fault injection, then heat/battery measurements.

## Known unknowns

- Delivered sensor variant (OV5640 vs OV3660) + board revision; pinout
  itself is wiki-verified, physical-board proof is still pending.
- Mute sense polarity/pull, INMP441 slot wiring, MAX98357A gain/SD_MODE.
- Battery-sense pin/divider, threshold calibration, charge time, runtime.
- Temperature sensing (none in BOM) and overheat threshold.
- First ESP-IDF compile (script + CI proposal ready, never run);
  esp32-camera exact resolved version until `dependencies.lock` is
  committed; PSRAM boot behaviour on the delivered board.
- Ed25519 on device: libsodium component chosen and wired
  (`../docs/ed25519-decision.md`) but ESP-IDF compile, flash cost,
  timing, and hardware vectors unproven; identity key storage, JSON
  field layer, transport
  binding; BLE vs Wi-Fi transfer decision; answer-audio
  format/resampling.
- Video feasibility/quality on ESP32-S3 (main technical risk; not
  implemented beyond state-machine plumbing).
- Button thresholds and mapping vs real accidental-press behaviour.
- Frame, weight, heat, comfort — untouched until bench interaction works.

# Firmware

ESP32-S3 firmware skeleton for the LensMate bench prototype
(Seeed Studio XIAO ESP32S3 Sense + external INMP441 microphone +
MAX98357A amplifier/speaker + button + physical mic-mute switch).
Pin plan source: [`../hardware/bom.md`](../hardware/bom.md).

## Status — read this first

- **Host-tested:** the pure logic (state machine, button debounce,
  battery thresholds, CRC32, chunk planner, pin-plan invariants) compiles
  with plain gcc/clang and passes `host-tests/` (216 checks at time of
  writing). Run it yourself; do not trust this number.
- **Not compiled with ESP-IDF.** ESP-IDF was not available in the
  environment where this skeleton was written, so the ESP-IDF build,
  `sdkconfig.defaults`, component names, and every `#ifdef ESP_PLATFORM`
  code path are **unverified**. First `idf.py build` will likely need
  small fixes (config option names, component version pins).
- **Not run on hardware.** No bench parts have been purchased yet.
  Nothing here proves camera, audio, radio, battery, heat, or comfort
  behaviour. Camera GPIO numbers in particular are from memory and
  **must be verified against the Seeed schematic before flashing**.
- **Radio protocol not implemented.** Pairing, authenticated sessions,
  replay protection, and frame encoding wait on the canonical definition
  in [`../protocol/`](../protocol/). Send paths fail closed until then.
  C constants in `protocol_consts.h` were copied from
  `protocol/constants.json` (the single source of truth) and **must be
  generated from it or CI-checked against it** — if they ever disagree,
  `protocol/constants.json` wins.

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
    idf_component.yml       espressif/esp32-camera dependency (unverified pin)
    CMakeLists.txt
  host-tests/
    test_main.c             plain-assert tests, no framework
    Makefile / CMakeLists.txt
```

Modules: `board` (pin table + invariants), `state_machine`, `button`
(debounce/classification), `mute`, `camera`, `audio_bus` (shared I2S),
`mic`, `speaker`, `radio` (BLE control + Wi-Fi burst abstraction),
`power` (battery/overheat), `storage_none` (deliberate absence of local
media storage), `protocol_consts`, `lm_crc`, `lm_chunk`.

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

**Unverified, verify against the Seeed schematic before flashing:**
camera pins (XCLK 10, SIOD 40, SIOC 39, VSYNC 38, HREF 47, PCLK 13,
D7–D0 = 48/11/12/14/16/18/17/15), onboard PDM mic pins (believed
CLK 42 / DATA 41), onboard LED pin (believed GPIO21). See
`board_config.h`. Sensor variant (OV2640 vs OV3660) depends on the
delivered board; the BOM listing names OV3660.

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

### ESP-IDF build (not yet verified)

Install ESP-IDF 5.x per Espressif's guide, then:

```sh
. "$HOME/esp/esp-idf/export.sh"        # path depends on your install
cd firmware
idf.py set-target esp32s3
idf.py build                           # first build downloads esp32-camera
idf.py -p /dev/ttyACM0 flash monitor   # port depends on OS/board
```

Expect first-build fixes: `sdkconfig.defaults` option names, the
`espressif/esp32-camera` version pin in
`components/lm_core/idf_component.yml`, and component `REQUIRES` names.
Check the build log for unknown-config warnings instead of ignoring them.
Do not flash camera-enabled firmware until camera pins are verified
against the schematic (above).

Bench-only escape hatch: building with `-DLM_BENCH_UNSAFE_FORCE_CONNECTED`
forces the connected state so mic/camera/speaker paths can be exercised
before the radio protocol exists. Never use it in a wearable/release
build; remove it once pairing/auth lands.

## Bring-up checklist (safe order)

Do not skip ahead; each step gates the next. Record results against
[`../docs/acceptance.md`](../docs/acceptance.md) — bench results are
development evidence, not acceptance proof.

1. **Paper checks first.** Verify camera/PDM-mic/LED pins against the
   Seeed schematic for the delivered board revision; confirm sensor
   variant, flash/PSRAM size, antenna/heatsink package contents.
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

- Camera pinout + sensor variant (schematic verification pending).
- Mute sense polarity/pull, INMP441 slot wiring, MAX98357A gain/SD_MODE.
- Battery-sense pin/divider, threshold calibration, charge time, runtime.
- Temperature sensing (none in BOM) and overheat threshold.
- ESP-IDF version, esp32-camera version, sdkconfig option names,
  PSRAM mode/speed on the delivered board.
- Protocol reconciliation with `protocol/constants`; pairing/auth design;
  BLE vs Wi-Fi transfer decision; answer-audio format/resampling.
- Video feasibility/quality on ESP32-S3 (main technical risk; not
  implemented beyond state-machine plumbing).
- Button thresholds and mapping vs real accidental-press behaviour.
- Frame, weight, heat, comfort — untouched until bench interaction works.

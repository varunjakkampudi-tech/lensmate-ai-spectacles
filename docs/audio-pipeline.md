# Audio pipeline

Status: **design + pure logic only. No audio hardware has been purchased, nothing here has run on a
microphone, amplifier, or speaker, and ESP-IDF paths compile in CI; nothing has run on audio hardware.** Every number below
is either arithmetic (labelled, and host-tested where it lives in code), a datasheet value (cited), or
a provisional choice with the bench measurement that can overturn it. Do not quote any of it as a
measured result.

Scope: glasses-side capture (INMP441) and playback (MAX98357A + 8 Ω 1 W speaker), framing, buffering,
and the Opus-vs-PCM transport decision. Parts and pins: [`../hardware/bom.md`](../hardware/bom.md).
Product rules that bound this design: deliberate capture only, no capture light, physical mic mute,
never fall back from private glasses audio to the phone speaker ([`../AGENTS.md`](../AGENTS.md)).

## Decisions at a glance (provisional defaults)

| Choice | Provisional default | Why | Overturned by |
|---|---|---|---|
| Internal format | 16 kHz, mono, signed 16-bit PCM, both directions | One clock domain; wideband speech; phone resamples answer audio down, glasses never resample | Measured intelligibility/STT loss vs a higher rate |
| I2S wire format | Philips, 32-bit stereo slots, BCLK = 1.024 MHz | INMP441 requires 64 SCK/frame (below); MAX98357A accepts 32-bit words at BCLK = 64×LRCLK | Scope/datasheet contradiction on the delivered modules |
| Frame | 20 ms = 320 samples = 640 B PCM | Matches the provisional Opus frame, so PCM and Opus share framing; small enough for responsive stop/mute polling | Measured latency or overhead problem |
| Transport codec | **Opus, 16 kHz mono, 20 ms, 24 kbit/s target, both directions**; PCM kept as bench/debug and fallback | 10.7× less payload than PCM (arithmetic below); PCM needs 256 kbit/s sustained, which the phone link may not have | Bench gates in "Measurements plan" (STT quality, CPU, link throughput) |
| Capture ring | 50 frames (1 s, 32 KiB), drop-newest + fail session on overrun | Absorbs encoder/radio stalls; a holed question must not be sent silently | Measured stall distribution |
| Playback ring | 25 frames (500 ms, 16 KiB), 5-frame (100 ms) prebuffer, backpressure on full | Absorbs answer jitter without delaying first audio excessively | Measured jitter / first-audio latency |
| DMA | 4 descriptors × 160 frames = 40 ms per direction | Hides task jitter; bounded stop latency | Underrun/overrun counters under load |

## Capture path: INMP441

```text
INMP441 (VDD cut by mute switch) --SD--> ESP32-S3 I2S0 RX (32-bit stereo slots)
  -> audio_bus: extract mic slot, discard tri-stated slot, int32 slot -> int16
  -> framing: accumulate partial reads to whole 20 ms frames
  -> capture ring (audio_frame) -> codec at transport edge (Opus or PCM)
  -> authenticated phone link
```

- **Why 32-bit stereo slots for a mono mic.** The INMP441 datasheet (DS-INMP441-00) specifies a
  24-bit two's-complement word, MSB first, and **64 SCK cycles in each WS frame (32 per slot)**.
  L/R low selects the left slot, L/R high the right; SD tri-states outside its slot, and the
  datasheet asks for a 100 kΩ pulldown on SD. The previous firmware config (16-bit mono slots) would
  have produced 32 BCLK/frame and violated that timing — this is fixed in `audio_bus.c`, which now
  runs 32-bit stereo slots (BCLK = 64 × 16 kHz = 1.024 MHz, inside the part's 0.5–3.2 MHz SCK and
  7.8–50 kHz WS ranges) and converts at the boundary: keep the top 16 bits of the mic slot, discard
  the other slot entirely (never average a tri-stated line into the signal). Conversion is pure logic
  in `audio_frame.c`, host-tested including sign/floor edge cases.
- **Pins** (bench plan): BCLK GPIO1, WS GPIO2, mic SD GPIO4, amp DIN GPIO5. L/R is assumed tied to
  GND (left slot, `LM_MIC_SLOT_IS_LEFT`). Wrong slot = silence, which is at least fail-closed.
  `TODO(bench)`: verify L/R wiring, and whether the delivered breakout already pulls SD down — the
  100 kΩ pulldown is in the BOM (`hardware/bom.md`); fit it at the mic end if the module lacks one,
  and do not parallel a second pulldown without recalculating.
- **Startup zeros.** The datasheet states the INMP441 outputs zeros for the first 2^18 SCK cycles
  after power is applied. At BCLK 1.024 MHz that is **256 ms** (arithmetic). Because the mute switch
  cuts mic VDD, every unmute is a power-up, so a question started immediately after unmuting can lose
  its first ~256 ms unless the start path primes/discards (`LM_MIC_STARTUP_DISCARD_FRAMES` = 13
  frames = 260 ms) or the UX signals "ready" only after priming. Keeping I2S clocks running while
  idle to hide this is rejected: no clocked-but-idle microphone. Priming must not block the
  button/mute poll loop, so it belongs in the future audio task; **not implemented yet** (noted in
  `mic.h`). `TODO(bench)`: measure the actual zero run after unmute and after clocks-stopped idle
  with VDD held — the second case decides whether every recording pays the discard or only the
  first after unmute.
- **Levels.** No AGC, noise suppression, or high-pass is designed in yet. INMP441 sensitivity and the
  wearer's voice level at temple distance are unmeasured, so any gain staging now would be invented.
  `TODO(bench)`: record speech at realistic distance/angles, check headroom/clipping and noise
  floor, then decide fixed digital gain vs AGC. Whatever is chosen must be identical for the PCM and
  Opus paths so the codec comparison stays honest.
- **Partial reads.** `lm_audio_bus_read` may return fewer samples than asked (timeout). The caller
  accumulates to whole frames before the ring; a trailing partial frame at stop is zero-padded and
  the true sample count is what duration metadata must report — padding must not silently extend the
  question. (Metadata shape is the protocol owner's; flagged, not changed here.)

## Playback path: MAX98357A

```text
phone link -> codec at transport edge (Opus decode or PCM)
  -> playback ring (audio_frame) -> prebuffer gate -> gain cap (speaker.c)
  -> audio_bus: int16 -> int32 slot, duplicate into both slots
  -> ESP32-S3 I2S0 TX -> MAX98357A DIN -> speaker (never tie a terminal to GND)
```

- The MAX98357A accepts 16/24/32-bit I2S words with BCLK = 32/48/64×LRCLK and listed sample rates
  including 16 kHz, so the shared 64× clock suits both parts. Its SD_MODE pin selects shutdown /
  (L+R)/2 / right / left by voltage and its GAIN pin sets 3–15 dB; common breakouts default to
  (L+R)/2 at 9 dB with both pins open, but **the delivered module's wiring is unverified** and
  SD_MODE is not in the pin plan, so firmware cannot shut the amp down. Duplicating mono into both
  slots makes left/right/average all play the identical signal at the identical level, removing
  channel-select from the unknowns; only shutdown and gain remain wiring checks. `TODO(bench)`:
  confirm SD_MODE/GAIN on the delivered module, idle current, pop on start/stop, and whether the D7
  spare must become a shutdown GPIO.
- **Gain cap.** `LM_SPEAKER_MAX_GAIN_PERCENT` (70%) is a placeholder, not a safety value. Safe level
  depends on amp gain strap, supply rail, speaker, and ear distance — all unmeasured. `TODO(bench)`:
  measure SPL at the ear position and leakage at conversational distance, then set the cap from data.
  Until then, bench playback stays at low gain by procedure.
- **Stop behaviour.** Abort (disconnect/cancel/mute-of-session) disables the channel immediately and
  discards the ring; pop noise is accepted on abort. A graceful end-of-answer queues a short silence
  tail before stopping. Queued DMA (up to the 40 ms DMA depth) is the floor on how fast speech
  actually stops — one reason DMA depth is a measured tuning knob, not a default to grow.
- **Underrun.** An empty playback pop yields a silence frame and counts an underrun; it never
  replays stale audio. Repeated underruns mean the prebuffer/ring or the link is undersized —
  surface the counter in diagnostics rather than masking it with repeats.

## Sample rate and frame size

16 kHz both directions is the provisional rate: it is the wideband-speech rate Opus is built around,
keeps one I2S clock domain for mic and amp, and halves PCM size vs 32 kHz. 8 kHz would halve again
but discard the 4–8 kHz band that carries consonant detail; 24/48 kHz would raise BCLK to
1.536/3.072 MHz and PCM payload proportionally for speech benefit that is unproven on a 24×15 mm
speaker and a temple mic. Answer audio from the phone/broker must arrive at 16 kHz mono (resample on
the phone, which has the CPU and the source format) — if the TTS source is 24 kHz, that resample is
a phone-side requirement to confirm, not a glasses feature. `TODO(bench)`: A/B intelligibility and
STT accuracy at 16 kHz vs the source rate before freezing.

20 ms frames (320 samples) are the shared quantum for ring, codec, and mute/stop polling. Shorter
frames cut accumulation latency but multiply per-frame overhead and wakeups; longer frames do the
reverse and make each lost/dropped unit longer. 20 ms is also Opus's standard voice frame, so the
PCM fallback and the Opus path differ only at the transport edge.

## Opus vs PCM

Internal pipeline is PCM frames either way; the codec, if any, sits at the transport edge. That
boundary is what makes this decision reversible after bench data.

### Bandwidth (arithmetic, payload only)

| | Per 20 ms frame | Per second | 10 s question | 30 s question (max) | 60 s answer |
|---|---:|---:|---:|---:|---:|
| PCM 16 kHz/16-bit/mono | 640 B | 32,000 B (256 kbit/s) | 320,000 B | 960,000 B | 1,920,000 B |
| Opus @ 16 kbit/s | 40 B | 2,000 B | 20,000 B | 60,000 B | 120,000 B |
| Opus @ 24 kbit/s (provisional) | 60 B | 3,000 B | 30,000 B | 90,000 B | 180,000 B |
| Opus @ 32 kbit/s | 80 B | 4,000 B | 40,000 B | 120,000 B | 240,000 B |

Excludes protocol framing, sealing, retransmission, and VBR variation; real on-air bytes must be
measured. Even so, the shape is decisive: PCM needs **256 kbit/s sustained effective throughput**
just to stream in real time, before the photo that accompanies a question. Whether the BLE link (or
Wi-Fi burst) sustains that next to a phone in a pocket is unknown — it is a bench measurement, not
an assumption this design may make. Opus at 24 kbit/s needs under a tenth of that, leaving the link
budget for the photo and for retransmission. For scale only (illustrative arithmetic, **not** a link
measurement): at a hypothetical 100 kbit/s effective rate, a 10 s question takes ~25.6 s as PCM vs
~2.4 s as Opus 24 kbit/s payload. Store-and-forward instead of streaming does not rescue PCM; it
converts the same bytes into question-to-answer latency and 960 KB of RAM/PSRAM buffering for a max
question (vs 90 KB Opus). Protocol caps are not the constraint: audio transfers allow 16 MiB.

### Latency

PCM adds no codec delay; Opus at 20 ms frames adds its algorithmic lookahead (commonly quoted total
~26.5 ms for 20 ms VoIP mode — verify on the actual encoder via its lookahead query, do not hard-code
the quote). Against that, PCM's transfer time on a constrained link can add seconds, which dwarfs
codec delay. Frame accumulation (20 ms), DMA queueing (≤40 ms at provisional depth), playback
prebuffer (100 ms provisional), and network/broker time are separate budget lines; this document does
not sum them into a claimed total. End-to-end question-to-first-audio latency is a bench measurement
with timestamps at press, record start, send complete, answer start, first sample out.

### CPU and memory

PCM costs ~nothing to encode/decode. Opus costs real CPU and RAM on the ESP32-S3 in both directions
(encode question, decode answer), competing with camera, radio, and TLS/sealing work. Espressif's
published ESP audio codec figures for Opus on ESP32-S3R8 (16 kHz mono, complexity 1, VoIP, 20 ms)
report ~43 KB memory and ~16.8% CPU loading for encoding — **vendor figures under their conditions,
not our measurement**, and decode, our complexity setting, and contention with camera/radio are all
unmeasured. That is enough to say Opus is plausible on this chip and not enough to commit: the bench
gate below measures encode+decode as a fraction of the 20 ms frame budget on our build. Complexity
is a knob (lower = cheaper, possibly lower quality); DTX/FEC are off by default in this design
because the link is a local authenticated transfer with its own integrity/retry, not lossy RTP —
revisit only if measurements show loss the transport cannot repair.

### Quality risk

Opus is lossy. The risk that matters is not hi-fi quality but speech-recognition accuracy on the
wearer's Telugu/English questions in noise, and TTS intelligibility through the small speaker. Both
are measurable with recorded samples; neither can be settled by bitrate folklore. 24 kbit/s wideband
mono is the provisional point because it is a standard intelligible-speech operating point with
headroom over 16 kbit/s, while still 10.7× under PCM; 16 and 32 kbit/s are the bench alternatives.

### Recommendation

**Provisional default: Opus 16 kHz mono, 20 ms frames, 24 kbit/s target, VoIP application mode,
both directions; PCM retained behind the same frame boundary for bench comparison and as fallback.**
Rationale: bandwidth is the known-hard constraint (256 kbit/s PCM vs an unmeasured local link),
codec delay is small against transfer time, and vendor data makes CPU plausible. This is explicitly
not a claim that Opus quality/CPU is proven here — the gates below can overturn it, and the frame
boundary means overturning it changes the transport edge, not the pipeline.

## Codec integration structure (implemented; Opus component not integrated)

The transport-edge boundary now exists in code
(`firmware/components/lm_core/include/lm_audio_codec.h`), host-tested with a
fake backend. It is structure, not a codec: **no Opus code is vendored, linked,
or running, and no quality/CPU claim above changes.**

- **Vtable/adapter seam.** A future Opus backend implements
  `lm_audio_codec_ops_t` (init/encode/decode/reset/deinit over caller-owned
  state). The boundary validates the provisional config exactly — 16 kHz mono,
  20 ms frames, VoIP application, DTX/FEC off, complexity 0–10, bitrate one of
  16/24/32 kbit/s (24 default; 16 and 32 are the bench alternatives) — and
  derives the bounds from it: 320 samples / 640 B PCM per frame, 60 B average
  packet at 24 kbit/s, 1275 B maximum single Opus frame (RFC 6716). Encode
  buffers must hold the maximum, not the average, so a VBR packet can never be
  truncated by an average-sized buffer.
- **Fail closed, no silent downgrade.** Requesting Opus without an opted-in,
  complete backend returns `LM_ERR_NOT_SUPPORTED`
  (`lm_audio_codec_opus_component_available()` is false on every build until a
  component adapter lands). It never falls back to PCM silently — the peer
  negotiated a format. The WAV/PCM fallback is preserved as the explicit
  caller choice it already is in `lm_media_transfer.h`
  (`LM_AUDIO_CODEC_KIND_PCM_S16LE`, s16le frame passthrough; WAV wrapping stays
  with media transfer).
- **Output re-validation.** A backend encode reporting 0, over-capacity, or
  over-maximum length, or a decode not producing exactly one frame, poisons
  the instance: outputs zeroized, both directions reset, fresh init required.
- **Mute/disconnect.** Mute-on blocks capture encoding and resets/zeroizes
  encoder state; decoding and playback continue (existing policy: the speaker
  is not the mic). Disconnect resets both directions and requires re-init, so
  codec state never crosses sessions. Boot is capture-blocked until a real
  mute-sense read; unmute never auto-resumes.

### Licence and ESP component route (decision)

- **Licence:** Opus (libopus) is BSD-3-Clause, royalty-free, with no patent
  licence fee for the codec itself. That is compatible with this repo's
  proprietary all-rights-reserved posture for product code, provided the
  BSD-3-Clause copyright/conditions notice ships with any distributed binary
  that includes it. Re-verify the exact licence text of the component version
  actually pinned before release; do not rely on this summary.
- **Route: ESP-IDF managed component, pinned, never vendored.** When bench
  gates justify integrating, Opus arrives the same way libsodium did
  (`docs/ed25519-decision.md` pattern): an exact-version dependency in
  `firmware/components/lm_core/idf_component.yml`, resolved by the component
  manager, with the adapter behind `lm_audio_codec_ops_t` and a double gate
  (explicit opt-in macro **and** component header reachable) so a build without
  the component still compiles and fails closed. No git submodule, no copied
  codec sources in this repo, no floating version.
- **Not done yet, deliberately:** no dependency has been added, because the
  exact registry component, its version, licence file, flash/RAM footprint,
  and ESP32-S3 encode/decode cost must be verified at integration time
  (measurements plan items 6–8) rather than guessed now. Adding an unverified
  dependency today would break the build to prove nothing. The adapter work
  itself is small once the component is chosen: create encoder/decoder at the
  validated config, map reset to the codec's state-reset control, and keep all
  audio out of logs.

## Mute interaction

- The guarantee is electrical: the slide switch interrupts INMP441 VDD (`hardware/bom.md`). Firmware
  sense (`mute.c`) is the second layer: refuse to start while muted, abort + discard on mute-on
  mid-recording, never auto-resume on unmute, fail closed on any sense error (boot = muted). Sense
  polarity/pull are unverified (`TODO(bench)`: multimeter, including disconnected-wire = muted).
- A muted mic returns silence, not an error, so the recording loop must poll mute between frame
  reads (20 ms cadence) and treat mute-on as abort even though samples keep arriving. On abort:
  stop the bus, `lm_audio_ring_discard_zeroize` the capture ring, zero codec/transport copies, and
  send nothing. Zeroizing the ring covers only the ring — DMA buffers and any chunk already handed
  to the transport are the caller's responsibility, and a chunk already sent cannot be unsent, which
  is why question audio should not stream to the phone before the wearer finishes unless the
  protocol's discard semantics are proven. That streaming-vs-send-on-complete choice is a protocol/
  privacy decision flagged here, not settled here.
- Unmute is a mic power-up: startup zeros (~256 ms, above) apply. Unmuting never resumes a session.
- Mic mute does not stop playback (speaker is not the mic; state machine already encodes this).
  Whether wearers expect mute to also silence answers is a UX question to test, not a silent change.
- The onboard Sense PDM mic is never initialised (`LM_ONBOARD_PDM_MIC_ENABLED == 0`, host-tested,
  invariant-checked). It is always powered when the expansion board is attached, so the wearable
  revision must remove or electrically disable it; bench firmware discipline is not a wearable
  privacy guarantee.

## Private-audio fail-closed

- Glasses side: the MAX98357A/speaker is the only output that exists in firmware. Disconnect,
  cancel, or session error stops playback immediately, discards the playback ring (zeroized), and
  stops the bus. There is no fallback output to fall back to.
- Phone side (contract, owned by the companion): if the private route is missing or drops —
  before playback, mid-sentence, or on an incoming call — answer speech must stop and fail closed
  to text; it must never reroute to the phone speaker, and reconnecting must not resume a stale
  answer without a new deliberate request. Acceptance already tests this
  ([`acceptance.md`](acceptance.md)); this document adds the glasses-side half: after a disconnect
  the glasses hold no playable remainder.
- Underrun silence (above) is not a fail-closed violation; replaying stale frames or rerouting
  would be.

## Module boundaries

| Module | Owns | Does not own |
|---|---|---|
| `board_config.h` | Pins, rates, slot/DMA/startup constants | Behaviour |
| `audio_bus` | I2S peripheral, clocks, DMA, slot↔mono conversion calls | Framing, buffering, mute policy, codec |
| `audio_frame` | Frame constants, conversion + bandwidth pure logic, ring buffer | Hardware, allocation, locking, codec |
| `mic` / `speaker` | Start/stop/refusal, gain cap | Ring, codec, transport, priming (future audio task) |
| `mute` | Sense pin, allows-recording decision | The electrical cut (hardware), session policy |
| `state_machine` | Session/mute/disconnect policy and actions | Sample data |
| Future audio task | Priming, frame pumping, ring↔codec↔transport, counters | Policy (state machine), wire format (audio_bus) |
| `lm_audio_codec` | Codec config/bounds validation, Opus vtable seam, PCM s16le passthrough, mute/disconnect zeroize | The codec itself (future component), chunking, transport |

Not yet wired: `app_main.c` does not pump frames through the codec boundary, media transfer still
sends/receives WAV/PCM and refuses `audio/opus`, and no Opus component is integrated (above). The
rings and codec boundary are exercised by host tests. Wiring them is the next firmware step after
the bench gates; this slice deliberately does not fake that integration.

## Measurements plan (bench, in order)

Pre-register pass/overturn gates with the owner before measuring; the thresholds below are proposals,
not acceptance criteria.

1. **Wire format.** Scope BCLK/WS: BCLK 1.024 MHz, WS 16 kHz, 64 BCLK/frame. Confirm mic slot vs
   L/R wiring, SD pulldown need, amp SD_MODE/GAIN straps. Gate: datasheet timing met on the scope.
2. **Mute truth.** Continuity: switch cuts INMP441 VDD and only there. Record while muted: RMS/peak
   and an intelligibility check (muted audio must carry no usable speech). Sense polarity and
   disconnected-wire behaviour. Gate: no usable muted audio; firmware refuses/aborts correctly.
3. **Startup zeros.** Count zero frames after unmute and after clocks-stopped idle. Gate: priming
   rule set from data; first-word clipping test with a spoken phrase right after ready signal.
4. **Levels and speaker.** Speech level/headroom at temple distance; SPL at ear, leakage at 1 m,
   pop on start/stop/abort, amp idle current. Gate: gain cap set from SPL data; leakage acceptable
   to owner.
5. **Buffering under load.** Underrun/overrun/high-watermark counters during camera capture + radio
   transfer + playback. Gate: zero overruns in normal asks; DMA/ring depths retuned from counters.
6. **Link throughput.** Effective BLE (and Wi-Fi burst if kept) throughput and transfer time for
   10 s/30 s question payloads + a photo, phone in pocket, realistic distance. Gate: PCM is viable
   only if sustained effective throughput comfortably exceeds 256 kbit/s with the photo included —
   otherwise Opus stands.
7. **Codec CPU/RAM.** Encode and decode time per 20 ms frame (cycle counter), worst case under
   camera/radio load, heap/PSRAM footprint, at complexity settings under test. Proposed gate:
   encode+decode each <25% of the frame budget sustained, no deadline misses in a 10 min soak.
8. **Quality.** Same recorded Telugu/English questions (quiet + street noise) through PCM vs Opus
   16/24/32 kbit/s into the real STT path: word-error comparison. TTS answers through the speaker:
   intelligibility check. Proposed gate: Opus 24 kbit/s WER within an owner-agreed margin of PCM;
   if 24 fails and 32 passes, move to 32 before abandoning Opus.
9. **Latency and power.** Timestamped question-to-first-audio for PCM vs Opus; current draw for
   record, encode, transfer, decode, playback. Gate: owner-agreed latency/energy budget; no
   battery-life claim without this.
10. **Fail-closed drills.** Disconnect before/mid-answer, incoming call, mute mid-question,
    cancel mid-send: no phone-speaker leak, no stale resume, buffered audio discarded.

## References (paper check, 2026-12-18)

- INMP441 datasheet DS-INMP441-00 (24-bit word, 64 SCK/frame, L/R select, SD tri-state + 100 kΩ
  pulldown, 2^18-cycle startup zeros): https://www.embedr.app/datasheets/ds_9c6bf6c45b9bae33077e
- MAX98357A behaviour (word lengths, BCLK ratios, SD_MODE/GAIN straps, breakout defaults):
  https://learn.adafruit.com/adafruit-max98357-i2s-class-d-mono-amp?view=all
- ESP-IDF I2S standard mode (slots, slot mask, DMA framing):
  https://docs.espressif.com/projects/esp-idf/en/v5.0.2/esp32s3/api-reference/peripherals/i2s.html
- Opus (rates, frame sizes, VoIP mode, lookahead query): https://www.opus-codec.org/
- Espressif ESP audio codec Opus figures quoted above (vendor conditions, verify on our build):
  https://components-staging.espressif.com/components/jason-mao/esp_audio_codec/versions/0.0.1?language=en

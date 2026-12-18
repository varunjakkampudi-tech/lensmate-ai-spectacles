# Opus backend — adapter structure, licence, and component verification

Status: **adapter implemented, backend disabled by default, no ESP-IDF
component pinned.** This closes the structure half of audit gap 5
([`internal-audit-2026-12-18.md`](internal-audit-2026-12-18.md)); the
component integration half is gated on the verification below, which
cannot be done offline and must not be guessed. Product decision and
operating point: [`audio-pipeline.md`](audio-pipeline.md) (16 kHz mono,
20 ms frames, 24 kbit/s target with 16/32 kbit/s bench alternatives,
VoIP application, DTX/FEC off).

## What exists now

- `firmware/components/lm_core/src/lm_opus_backend.{h,c}` — private
  adapter (same shape as `lm_ed25519_sodium.{h,c}`) mapping the
  `lm_audio_codec_ops_t` vtable onto libopus:
  `opus_encoder_create`/`opus_decoder_create` at the validated config,
  explicit `OPUS_SET_BITRATE` / `OPUS_SET_COMPLEXITY` /
  `OPUS_SET_DTX(0)` / `OPUS_SET_INBAND_FEC(0)` (never libopus
  defaults), `opus_encode` of exactly 320 samples, `opus_decode` into
  exactly 320 samples with FEC off and no PLC invention,
  `OPUS_RESET_STATE` per direction on mute (capture only) /
  disconnect / poison (both), reset-then-destroy plus struct zeroize
  on deinit. No codec code is vendored, copied, or hand-rolled.
- `lm_audio_codec_init_opus_builtin()` wires that adapter through the
  same init path as any backend (config validation, boot-muted,
  fail-closed). Backend state is embedded in `lm_audio_codec_t`
  (`opus_state`, opaque outside the adapter) so it shares the
  instance lifetime and zeroize paths.
- Double gate, both required: build defines `LM_OPUS_USE_COMPONENT=1`
  **and** `<opus/opus.h>` or `<opus.h>` is reachable. Committed build
  config never opens gate 1 — `firmware/scripts/check-invariants.sh`
  fails if committed config defines the macro — so
  `lm_audio_codec_opus_component_available()` is false in every
  committed build, Opus init refuses `LM_ERR_NOT_SUPPORTED`, and PCM
  remains the explicit caller-chosen fallback. Merely linking or
  installing libopus can never enable Opus by accident.
- Host proof: the fake-backend boundary tests
  (`firmware/host-tests/test_audio_codec_pairing.c`) cover frame
  sizing (320 samples / 640 B PCM, 40/60/80 B average packets,
  1275 B maximum), encode/decode bounds, mute/disconnect stop and
  zeroize, and poison-on-lying-backend. When a system libopus is
  installed, `firmware/host-tests/test_opus_backend.c` additionally
  builds the real adapter (that test binary alone opts in, mirroring
  the libsodium host binary) and proves a real encode/decode round
  trip; without libopus headers it is skipped loudly, not silently.

Zeroize limit, stated plainly: libopus state is heap memory owned by
the library and its API offers no scrub function. The adapter runs
`OPUS_RESET_STATE` (clears codec history) before
`opus_encoder_destroy`/`opus_decoder_destroy` and zeroizes its own
struct; whether freed heap pages retain residue is the allocator's
business and is a bench/firmware-hardening question, not something
this adapter can claim away.

## Licence (recorded)

- **libopus is BSD-3-Clause**, royalty-free, with no patent licence
  fee for the codec itself. Compatible with this repo's proprietary
  all-rights-reserved posture for product code **provided** the
  BSD-3-Clause copyright/conditions notice ships with any distributed
  binary that includes it (firmware image, phone app if it links
  libopus there).
- This is a summary, not the licence. Before release, re-verify the
  exact licence text **of the component version actually pinned**
  (its archive must contain the licence file; a component that
  strips it is rejected) and record the notice in the product's
  third-party notices. A component wrapping libopus under additional
  terms must be assessed on its own text, not assumed BSD-clean.

## Why no manifest entry yet

`firmware/components/lm_core/idf_component.yml` deliberately has **no**
Opus dependency. The only Opus component mention anywhere in this
repo is a staging-registry URL for a vendor audio-codec bundle quoted
for CPU figures in [`audio-pipeline.md`](audio-pipeline.md) — a
staging page is not a verified, pinnable dependency, and a bundle is
not the same thing as libopus. Offline, none of these can be
confirmed: exact registry namespace/name, available versions,
ESP32-S3 + ESP-IDF 5.x support, header path, licence file presence,
flash/RAM footprint, or whether the component builds with the
fixed-point/optimisation settings the bench needs. Inventing
`espressif/opus: "==x.y.z"`-style entries from memory would break the
first real `idf.py` build to prove nothing — the exact failure the
libsodium pin avoided by being checked against the registry first
([`ed25519-decision.md`](ed25519-decision.md)).

## Exact verification steps (integration slice, needs network + bench)

Run these in order; stop at the first failure and record the result
here before changing any build config.

1. **Registry lookup.** On the ESP Component Registry
   (components.espressif.com), find candidate Opus/libopus
   components. Record for each: namespace/name, latest version and
   release date, declared ESP-IDF version range, target support
   (must include ESP32-S3), and source repository. Reject staging-only,
   unmaintained, or target-ambiguous candidates.
2. **Archive inspection.** Download the candidate version's archive
   (or clone its repo at that tag) and verify: licence file present
   and BSD-3-Clause (plus any wrapper terms), header path is
   `<opus/opus.h>` or `<opus.h>` (the adapter accepts both; anything
   else means an adapter change reviewed in the same slice),
   `idf_component.yml` of the component declares sane dependencies,
   and no prebuilt binary blobs without source.
3. **Pin.** Add the exact pin to
   `firmware/components/lm_core/idf_component.yml` in libsodium style
   (`namespace/name: "==x.y.z"`, never a floating range), with a
   comment recording registry check date, licence, and header path.
   Keep it out of CMake `REQUIRES` (private requirement supplies
   include/link; a build without the component manager must still
   compile and fail closed).
4. **Opt in.** Define `LM_OPUS_USE_COMPONENT=1` in the lm_core
   CMakeLists only, and remove the matching
   `firmware/scripts/check-invariants.sh` check in the same commit,
   so the gate flip is one reviewed, greppable change.
5. **First build.** `firmware/scripts/build-idf.sh` on a host with
   ESP-IDF 5.x and network: component resolves, adapter compiles
   against the real header, firmware links. Commit the generated
   `firmware/dependencies.lock`. Record flash/RAM delta from the
   size report here.
6. **Bench gates** ([`audio-pipeline.md`](audio-pipeline.md)
   measurements plan): encode/decode CPU and stack at complexity 5
   (and lower if needed), end-to-end latency, and Telugu/English
   speech-recognition quality at 16/24/32 kbit/s vs PCM. Opus is not
   the negotiated format until these pass.
7. **Negotiation + phone side, same slice as first enablement:**
   media negotiation must only offer `opus` when the backend is
   actually available, and the phone must decode it — enabling the
   glasses encoder alone would negotiate a format the peer cannot
   play. Until then `app_main.c` keeps selecting explicit PCM/WAV
   even if a component were present.

Until step 5 passes, every claim about Opus in this repo is
structure-only: no quality, CPU, or footprint numbers exist, and none
may be quoted from vendor figures as if measured here.

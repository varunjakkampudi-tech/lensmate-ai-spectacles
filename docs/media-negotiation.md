# Media codec negotiation

Status: structure only. `media/negotiation.mjs` (JS) and
`firmware/components/lm_core` `lm_media_negotiation.{h,c}` (C)
implement the same deterministic selection logic and are tested
against the same vectors (`media/negotiation-vectors.json`,
transcribed in `firmware/host-tests/test_media_negotiation.c`).
Nothing here captures, encodes, decodes, or transports media, and
no hardware codec support is claimed: whether the glasses can
actually produce PNG or MP4, or run Opus, is a bench question for
the capture/audio layers. Negotiation decides what both peers
*claim* they can handle, before any capture starts.

Product rules are unchanged: capture is deliberate and
user-initiated, there is no capture light, microphone mute is a
physical product requirement, and private glasses audio never
falls back to the phone speaker. Negotiation failing means the
requested capture does not start.

## Caps

Each peer advertises caps at version 1:

| Kind  | Codecs          | Caps per offer                                             |
| ----- | --------------- | ---------------------------------------------------------- |
| photo | `jpeg`, `png`   | `maxWidth`, `maxHeight`, `maxBytes`                        |
| video | `mp4`           | `maxWidth`, `maxHeight`, `maxFps`, `maxDurationMs`, `maxBitrateBps`, `maxBytes` |
| audio | `opus`, `pcm-wav` | opus: `sampleRateHz`, `channels`, `bitrateBps`; pcm-wav: `sampleRateHz`, `channels`, `bitsPerSample` |

Offer array order is preference order. A kind with no offers is
not offered by that peer. At most 4 offers per kind.

Audio caps are pinned to the internal pipeline format
(`docs/audio-pipeline.md`): 16 kHz, mono, Opus bitrate one of
16/24/32 kbit/s, PCM 16-bit. Negotiation never resamples,
re-channels, or invents a bitrate to make an offer fit. `pcm-wav`
is the explicit PCM fallback the media-transfer path already
uses; it is selected only when a peer actually offers it and
preference order (or an explicit requirement) picks it.

## Selection

`negotiateMedia(local, remote, { kinds, require })` in JS and
`lm_media_negotiate()` in C:

1. Validate the request, then both peers' caps. Unknown codecs,
   duplicate offers, unknown or irrelevant cap fields, and
   out-of-bounds caps are invalid, never ignored — ignoring an
   unknown offer could silently turn a peer's only format into a
   different one. A caps version above 1 is refused, not guessed
   at: the meaning of its fields is unknown.
2. For each requested kind (default: all three), walk the local
   offers in preference order and pick the first codec the remote
   peer also offers whose intersected caps (per-field minimum)
   meet the quality floor below.
3. The result is all-or-nothing: any requested kind without a
   usable common codec fails the whole negotiation with no
   partial selection (the C result struct is zeroed).

## No silent downgrade

Falling back to a less-preferred common codec is normal
negotiation, but it is never silent. Each selection reports:

- `preferenceRank` — index in the local offer order;
- `preferredUnavailable` — preferred codecs the peer does not
  offer;
- `skippedBelowFloor` — common codecs skipped because their
  intersected caps fall below the floor;
- `capsReduced` — whether intersection reduced any cap below the
  local offer (for example an Opus bitrate intersection of
  32 kbit/s local with 16 kbit/s remote selects 16 kbit/s and
  says so).

The caller must accept the reported selection before capture
starts. A caller that needs one exact codec passes
`require: { photo: "png" }` (C: `required[]`); if that codec is
not offered by both peers, or its intersection is below the
floor, negotiation refuses instead of substituting.

## Quality floors

An intersection below a floor is not a usable format, so the
candidate is skipped and reported rather than silently degraded.
If every common candidate is below the floor, negotiation fails
with `caps_below_floor`.

| Kind  | Floor                                                                 |
| ----- | --------------------------------------------------------------------- |
| photo | 640x480, 64 KiB                                                       |
| video | 640x360, 15 fps, 1000 ms, 400 kbit/s, 256 KiB                         |
| audio | Opus 16 kbit/s (PCM is exact-format, no floor needed)                 |

Bounds and floors are proposals to confirm against real camera,
encoder, and link measurements, not quality claims. Absolute
caps bounds (for example dimensions 16..8192, fps 1..60, video
duration up to 600 s) reject malformed or hostile caps before
they can size buffers or transfers.

## Errors

JS returns `{ ok: false, error: { code, kind? } }`; C returns an
`lm_err_t` plus the same detail code. Codes: `invalid_request`,
`invalid_caps`, `unsupported_version`, `no_common_codec`,
`required_codec_unavailable`, `caps_below_floor`. Every error is
fail-closed: no capture, no substitute format, no partial result.

## Open items

- Caps now ride the wire as `mediaCaps` in hello_request/
  hello_response/pairing_request and accepted pairing_response
  (rejected pairing forbids caps; absent caps fail closed).
  Pairing caps must exactly equal hello caps per attempt — a
  mid-attempt change aborts, no silent downgrade. Negotiated
  kinds are the glasses-offered (producer) kinds, glasses offer
  order is the preference order on both peers, and the reported
  selection (rank/unavailable/below-floor/reduced) must be
  accepted before capture. Capture-path wiring to the negotiated
  selection remains bench work.
- Confirm which codecs the hardware path can really produce and
  decode, and tune bounds/floors from bench measurements.
- MP4 inner audio/video codec detail is not negotiated yet; `mp4`
  is a container-level offer until the video path exists.

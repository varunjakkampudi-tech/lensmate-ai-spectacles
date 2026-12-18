# LensMate glasses-to-phone protocol, version 2

Versioned binary protocol between the spectacles and the phone companion: pairing and mutually
authenticated, encrypted sessions with replay protection, deliberate control events, capture/mute/
battery state, and bounded, resumable, integrity-checked media transfer (photo, video, voice-request
audio, answer audio).

**Status:** host-side reference implementation and tests only. The version 2 wire format below —
signed-ephemeral auth exchange and the `sealed_frame` session envelope — is implemented and tested
on the host (`src/codec.mjs`, `src/session.mjs`, `src/wire.mjs`). There is still no transport
(BLE/Wi-Fi), no firmware implementation, and no on-device key storage. Nothing in this directory
should be described as a working secure link until those parts exist and pass the physical
acceptance checks in [`../docs/acceptance.md`](../docs/acceptance.md).

## Versioning decision: v2 sessions, v1 bootstrap only, no downgrade

Version 1 defined framing and payload shapes but had no wire encoding for ephemeral keys,
ciphertext, or tags, and its auth transcript did not cover ephemeral keys — session traffic would
have been plaintext. Version 2 fixes that as an **incompatible session revision**, not an additive
one:

- **Bootstrap stays version 1.** `hello_*` and `pairing_*` are always sent in version 1 framing
  (header version byte `1`, sessionId `0`). This is the compatibility anchor that lets any peer
  parse the opening exchange and negotiate.
- **Sessions are version 2 only.** `auth_challenge`/`auth_response` are version 2 plaintext frames
  carrying X25519 ephemeral public keys authenticated by Ed25519 signatures. All session traffic
  after that travels inside `sealed_frame` (type 19): AES-256-GCM ciphertext + tag whose plaintext
  is the complete inner version 2 frame.
- **There is no version 1 session fallback.** `hello_request.supportedVersions` must include `2`
  to establish a session; `hello_response.selectedVersion` is always `2`. A peer without version 2
  receives `error`/`unsupported_version` in bootstrap framing and is disconnected. The codec
  rejects version 1 session frames, version 2 bootstrap frames, and unknown versions before any
  payload parsing, so a downgrade attempt (for example stripping `2` from `supportedVersions`)
  fails closed instead of producing a plaintext session. `negotiateSessionVersion` in the codec
  encodes this policy; the generic `negotiateVersion` must not be used to select a session version.
- Pre-session `error`/`disconnect` may use version 1 or 2 framing (they are unauthenticated
  advisory teardown hints only). After `session_ready`, `error`/`disconnect` are sealed inner
  frames like everything else; a plaintext one must be treated as a protocol violation and end
  the session.
- Type codes, field meanings, enum values, and flag bits are never reused. The retired version 1
  `authMethod` values (`paired_key_signature`, `transport_bonded_plus_signature`) stay reserved;
  version 2 `session_ready` must carry `signed_ephemeral_x25519`. Identity is Ed25519 and
  ephemeral agreement is X25519 in version 2 — other algorithm claims are rejected, not negotiated.

A version 1-only peer can therefore still be *detected and refused politely*, but it can never
capture, transfer media, or play answers. That break is deliberate: compatibility with a plaintext
session mode would defeat the encryption.

## Files

| File | Purpose |
| --- | --- |
| `constants.json` | Single source of truth for wire constants (type codes, flags, limits, enums, crypto sizes/algorithms, type groups) shared by phone and firmware. |
| `schema.json` | JSON Schema (draft 2020-12) for the frame envelope and every payload (binary payloads as tooling-only base64). |
| `src/codec.mjs` | Dependency-free framing, CRC-32, strict payload validation, version-in-context rules, version negotiation, resume bitmaps, streaming decoder. No Node-specific APIs, so it ports line-for-line to C firmware. |
| `src/replay.mjs` | Monotonic sequence-window replay protection. |
| `src/reassembly.mjs` | Bounded chunk reassembly with SHA-256 verification (Node-side; uses `node:crypto`). |
| `src/session.mjs` | Pairing/session crypto: Ed25519 identity, signed-ephemeral auth transcript, pairing confirmation code, X25519/HKDF directional AES-256-GCM sealing with replay rejection, and the `SessionHandshake` state machine that refuses to derive keys before mutual auth. |
| `src/wire.mjs` | Wire integration: auth frame encode/verify helpers and `sealInnerFrame`/`openSealedFrame` turning inner session messages into `sealed_frame` wire bytes and back. |
| `src/index.mjs` | Public entry point re-exporting the above. |
| `src/*.test.mjs` | Host tests: `node --test protocol/src/*.test.mjs` |

`src/codec.mjs` mirrors `constants.json` in code; a test fails if they drift. Firmware must
generate its header from `constants.json` (or be checked against it in CI), never copy numbers by
hand. The generator script lives outside this directory (`scripts/generate-firmware-protocol.mjs`);
it already iterates `messageTypes`/`limits`, so regenerating picks up version 2 and `sealed_frame`,
but it does not yet emit the `crypto` constants section or the type-group lists — that extension
is required before firmware implements the sealed envelope.

## Wire format

Every frame is an 18-byte header, a payload, and a 4-byte CRC trailer. All integers are big-endian.
Firmware must read/write fields by offset, never by casting a packed struct. The header layout is
identical in versions 1 and 2; only the version byte and the rules for which types may use which
version changed.

| Offset | Size | Field | Meaning |
| ---: | ---: | --- | --- |
| 0 | 2 | magic | `0x4C4D` (ASCII `LM`) |
| 2 | 1 | version | `1` for bootstrap (`hello_*`, `pairing_*`) and optionally pre-session `error`/`disconnect`; `2` for auth, `sealed_frame`, and every inner session frame. Any other combination is rejected. |
| 3 | 1 | type | Message type code from `constants.json`. |
| 4 | 1 | flags | Bit 0 `ackRequested`, bit 1 `retransmit`. Unknown bits are rejected. Outer `sealed_frame` flags must be `0`; flag semantics live on the inner frame. |
| 5 | 1 | reserved | Must be `0`; non-zero is rejected. |
| 6 | 4 | sessionId | `0` for bootstrap; fresh non-zero value per session afterwards (auth, sealed outer, and inner headers all carry it). |
| 10 | 4 | sequence | Per-direction sequence (two spaces, see below). Starts at `1`, `0` is reserved. |
| 14 | 4 | payloadLength | Payload byte count, header and CRC excluded. |
| 18 | n | payload | UTF-8 JSON object for control types; binary for `media_chunk` and `sealed_frame`. |
| 18+n | 4 | crc32 | CRC-32 (IEEE, reflected, poly `0xEDB88320`, init/xorout `0xFFFFFFFF`) over header + payload. Check value: CRC of ASCII `123456789` is `0xCBF43926`. |

CRC detects corruption only. It is not a MAC and gives no authenticity or confidentiality;
authenticity and confidentiality for session traffic come from the sealed envelope below.

Test vectors (sessionId `0x01020304`). These are **inner** version 2 frames — on the wire they
only ever appear encrypted inside a `sealed_frame`:

```text
heartbeat, sequence 1, payload {"uptimeMs":1} (36 bytes):
4c4d0208000001020304000000010000000e7b22757074696d654d73223a317d1f3d7e1f

media_chunk, sequence 2, transferId 99, chunkIndex 0, data deadbeef (34 bytes):
4c4d020d000001020304000000020000000c0000006300000000deadbeefc292b1c7
```

`media_chunk` payload layout: `transferId` u32, `chunkIndex` u32, then 1..8192 raw data bytes.
Every other control payload is a flat JSON object; nested objects do not exist, duplicate keys are
rejected, and unknown fields are rejected rather than ignored.

### Sealed frame envelope (type 19)

```text
outer header (18 bytes, version 2, type 19, flags 0, sessionId, sequence,
              payloadLength = innerFrameLength + 16)
payload:      AES-256-GCM ciphertext (innerFrameLength bytes) || tag (16 bytes)
CRC-32 trailer over outer header + payload
plaintext:    the complete inner version 2 frame (header + payload + CRC)
```

- Keys: X25519 ephemeral agreement per session; HKDF-SHA256 derives independent directional
  AES-256-GCM keys (`glasses_to_phone`, `phone_to_glasses`), salted with sessionId, both identity
  fingerprints, and both ephemeral public keys (fixed glasses-then-phone order).
- Nonce: deterministic counter nonce `directionCode(u8) || 0x000000 || sequence(u64 BE)`, never
  transmitted. Uniqueness rests on per-direction keys, fresh ephemerals per session, and a send
  counter that never resets or wraps inside a session (hard cap 2^20 frames per direction, then
  re-authenticate).
- AAD: `"lensmate-session-frame-v2" || directionCode(u8) || outerHeader(18 bytes exactly as
  transmitted)`. Renumbering, retyping, resizing, reflecting, or moving a sealed frame to another
  session fails tag verification. The CRC trailer is not AAD (it is recomputable).
- Inner/outer consistency: inner version must be `2`, inner sessionId and sequence must equal the
  outer header's, and the inner type must be a sealed-inner type (`session_ready`, `heartbeat`,
  `device_status`, `control_event`, `capture_state`, `media_metadata`, `media_chunk`, `ack`,
  `nack`, `cancel`, `error`, `disconnect`). Bootstrap, auth, and nested sealed frames inside a
  sealed frame are rejected. The inner type and payload are therefore hidden from a passive radio
  observer; frame lengths and timing are not.
- Overhead is 38 bytes around the inner frame (outer header + CRC + tag). Negotiated
  `maxFrameBytes` is the **outer** wire frame; a media chunk needs
  `maxChunkBytes + 8 + 22 + 38 <= maxFrameBytes`, enforced by the codec validators. The largest
  inner frame is 16,346 bytes (`maxSealedPlaintextBytes`); the smallest is 23.

Only standard primitives are used (Ed25519, X25519, HKDF-SHA256, AES-256-GCM, SHA-256), via a
vetted library — never hand-rolled. The host reference uses `node:crypto`; firmware must use its
platform crypto (for example ESP-IDF/mbedTLS) with these exact constructions and test vectors.

## Message types

Type codes are never reused or renumbered. A retired type keeps its code forever.

| Code | Type | Direction | Framing | Purpose |
| ---: | --- | --- | --- | --- |
| 1 | `hello_request` | glasses → phone | v1, session 0 | Device id, supported versions (must include 2 for a session), capabilities, firmware/hardware revision. |
| 2 | `hello_response` | phone → glasses | v1, session 0 | Selected version (always 2), app version, capabilities, pairing requirement, negotiated size limits. |
| 3 | `pairing_request` | glasses → phone | v1, session 0 | Device **public** key + SHA-256 fingerprint, key algorithm, pairing method, requested capabilities. |
| 4 | `pairing_response` | phone → glasses | v1, session 0 | Accepted (phone public key + fingerprint + assigned sessionId) or rejected with reason. |
| 20 | `pairing_confirmation` | phone → glasses | v1, session 0 | Owner's explicit confirm/reject for one pairing attempt, bound by SHA-256 attempt digest to session, both fingerprints and both ephemerals. The 8-digit code is never sent. Glasses button alone can never complete pairing. |
| 5 | `auth_challenge` | either | v2, assigned session | Single-use public nonce (32 bytes), challenge id, expiry, Ed25519 identity algorithm, challenger's X25519 ephemeral public key. |
| 6 | `auth_response` | either | v2, assigned session | Responder's X25519 ephemeral public key + Ed25519 signature over the v2 transcript binding both ephemerals. |
| 7 | `session_ready` | phone → glasses | sealed inner | Auth succeeded; heartbeat interval and negotiated limits. First phone→glasses sealed frame; no capture/media before this. |
| 8 | `heartbeat` | either | sealed inner | Liveness with sender uptime. |
| 9 | `device_status` | glasses → phone | sealed inner | Battery, charging, **physical mute state**, capture state, free storage, optional temperature/last error. |
| 10 | `control_event` | either, restricted | sealed inner | Deliberate owner action: `ask`, `photo`, `video_start`, `video_stop`, `cancel`, `stop_speech`, `remember`. |
| 11 | `capture_state` | glasses → phone | sealed inner | `idle`/`listening`/`capturing_photo`/`recording_video`/`recording_audio`/`processing`/`playing_answer`/`error`, request id, mute state, media kind. |
| 12 | `media_metadata` | either | sealed inner | Transfer id, request id, kind (`photo`/`video`/`audio`), MIME type, total bytes, chunk size/count, SHA-256 hex, dimensions (photo/video), duration (video/audio). |
| 13 | `media_chunk` | either | sealed inner | One binary chunk of a declared transfer. |
| 14 | `ack` | either | sealed inner | Acknowledges a sequence; for transfers also `nextExpectedChunk` and/or resume bitmap. |
| 15 | `nack` | either | sealed inner | Negative acknowledgement with reason, missing chunks / resume state, retry hint. |
| 16 | `cancel` | either | sealed inner | Cancel a transfer, request, capture, playback, or the session, with reason. |
| 17 | `error` | either | v1/v2 pre-session; sealed inner after | Typed error code, bounded diagnostic message, retryable flag, related sequence. |
| 18 | `disconnect` | either | v1/v2 pre-session; sealed inner after | Orderly teardown with reason and optional reconnect hint. |
| 19 | `sealed_frame` | either | v2 outer | AES-256-GCM ciphertext + tag wrapping one inner session frame (types 7–18 as above). Outer flags must be 0. |

Receiver policy that the codec cannot enforce by itself, and which implementations **must** enforce:

- Glasses accept `control_event` from the phone only for `stop_speech` and `cancel`. Capture
  (`ask`, `photo`, `video_start`, `remember`) starts only from the physical deliberate control.
  There is no ambient/always-on capture message.
- While the physical mute is engaged, ask/audio capture must be refused (error `muted`), and the
  mute state must be reported truthfully in `device_status`/`capture_state`.
- No capture, media, or speech before `session_ready`; disconnect or missed heartbeats stop
  capture and speech immediately. Speech never falls back to the phone speaker.
- Plaintext session traffic is a protocol violation: after auth begins, the only plaintext frames
  accepted are `auth_challenge`/`auth_response` (until mutual auth completes) and pre-session
  `error`/`disconnect` as teardown hints. Everything else must arrive sealed.
- There is deliberately **no capture-light field**, no person/face/voice identification field, and
  no lie-detection field anywhere in this protocol. A test guards the schema, constants, and codec
  against those field names appearing.

## Session flow

```text
glasses                                   phone
   |  hello_request (v1, session 0)        |
   | ------------------------------------> |
   |  hello_response (v1, selected 2)      |
   | <------------------------------------ |
   |  pairing_request (v1, public key)     |   only when pairing is required;
   | ------------------------------------> |   owner confirms on the phone
   |  pairing_response (v1, sessionId)     |
   | <------------------------------------ |
   |  auth_challenge (v2, phone ephemeral) |
   | <------------------------------------ |
   |  auth_response (v2, glasses ephemeral |
   |    + signature over both ephemerals)  |
   | ------------------------------------> |
   |  auth_challenge (v2, glasses eph.)    |
   | ------------------------------------> |
   |  auth_response (v2, phone ephemeral   |
   |    + signature over both ephemerals)  |
   | <------------------------------------ |
   |  sealed_frame(session_ready)          |   proves phone derived keys
   | <------------------------------------ |
   |  sealed_frame(heartbeat/status/...)   |   proves glasses derived keys
   | ------------------------------------> |
   |  sealed media_metadata + media_chunk* -> sealed ack/nack (resume)
   |  sealed cancel / error / disconnect   |
```

Details that matter:

- **SessionId assignment.** The phone assigns a fresh, unpredictable, non-zero sessionId: in
  `pairing_response` when pairing, otherwise in its first `auth_challenge` header (already-paired
  devices skip pairing and go from hello straight to phone-initiated mutual auth). Reusing a
  sessionId, or resetting sequence numbers inside a session, is forbidden.
- **One ephemeral pair per side per attempt**, generated fresh for the attempt and presented
  identically in that side's challenge and response. The peer ephemeral key is pinned on first
  sight (pairing code, challenge, or response); a later change aborts the attempt.
- **Auth transcript** (signed by the responder, verified against the paired identity key):
  `"lensmate-auth-v2" || sessionId(u32 BE) || challengeId(u32 BE) || expiresInMs(u32 BE) ||
  nonce(32) || signerFingerprint(32) || peerFingerprint(32) || signerEphemeralPublic(32) ||
  peerEphemeralPublic(32)`. Substituting either ephemeral key, reflecting a response, replaying
  into another session/challenge, or extending the expiry invalidates the signature. Challenges
  are single-use, expire within `expiresInMs` (caller-enforced timing), and any auth failure
  aborts the attempt — retry means a fresh sessionId and fresh ephemeral keys, rate-limited.
- **Mutual completion.** Neither side derives session keys until it has both verified the peer's
  response and answered the peer's challenge (`SessionHandshake.complete()` enforces this on the
  host). The phone then sends sealed `session_ready`; the glasses must not capture before it, and
  the phone must not accept capture/media until it has opened a valid sealed frame from the
  glasses.
- **First pairing** additionally requires owner confirmation: fingerprint comparison and/or the
  8-digit pairing confirmation code derived from both fingerprints and both ephemeral keys,
  compared on both devices, one attempt, abort on mismatch. The signatures authenticate the
  ephemeral exchange to the *paired* identities; the owner confirmation is what establishes that
  those identities belong to the owner's devices in the first place. Unpair/revoke must exist.

### Version negotiation

Bootstrap frames (`hello_*`, `pairing_*`) are always version 1 framing, listing every supported
version in `hello_request.supportedVersions`. The phone selects version 2 if and only if both
sides support it (`negotiateSessionVersion`) and returns `selectedVersion: 2`; subsequent auth and
sealed frames use version 2. With no common version 2, the phone sends `error`/
`unsupported_version` (version 1 framing, session 0) and disconnects. The shared header layout is
what makes that rejection — and a future version's bootstrap — possible.

## Sequence numbers and replay protection

There are two per-direction sequence spaces, distinguished by frame context; never mix them:

- **Bootstrap sequence**: plaintext bootstrap/auth frames on one connection, starting at 1 per
  direction. Guarded by a `SequenceWindow` for session 0 / the auth exchange, plus single-use
  challenge state (a replayed `auth_response` has no outstanding challenge and is refused; a
  replayed challenge is refused by the responder).
- **Session sequence**: sealed frames, starting at 1 per direction per session. The inner frame
  sequence always equals the outer `sealed_frame` sequence, so exactly one replay window per
  direction (inside `SessionCrypto`) guards session traffic. Verification order is tag first, then
  replay window, so forged frames cannot burn sequence slots; a replayed genuine frame decrypts
  but is rejected and its plaintext discarded.

Within each space: every frame has a unique sequence; an application-level retransmission (for
example a media chunk resent after a `nack`) is a **new** frame with a new sequence and the
`retransmit` flag on the inner frame. Duplicates inside the 64-frame window return `replay`;
older sequences return `too_old`; implausible forward jumps return `jump_too_large` (desync or
forgery — tear the session down). Rejected sequences never mutate window state. Sequence wrap is
not handled by wrapping: re-authenticate into a new session long before the 2^20-frame session cap,
and long before 2^32 bootstrap frames on one connection (in practice, reconnect).

Any sealed-frame error (tag failure, replay, inner/outer mismatch, plaintext session frame) is
fatal to the session: stop capture and speech, close the session keys, drop the connection, and
re-authenticate fresh. Do not attempt to continue a session after an authentication failure.

## Media transfer and resume

1. Sender declares the item with sealed `media_metadata` (kind, MIME, exact `totalBytes`,
   `chunkSize`, `chunkCount = ceil(totalBytes / chunkSize)`, SHA-256 of the whole item,
   dimensions/duration).
2. Sender sends sealed `media_chunk` frames. Chunks may arrive out of order; every chunk except
   the last is exactly `chunkSize` bytes, the last is exactly the remainder. Short/long chunks are
   rejected, never padded or truncated.
3. Receiver answers sealed `ack`/`nack` carrying `nextExpectedChunk` and/or `receivedBitmapHex`
   (chunk *i* = byte `i/8`, bit `i%8`, LSB first; padding bits must be zero). The sender resends
   only missing chunks, each as a new sealed frame with the inner `retransmit` flag.
4. Identical duplicate chunks are harmless (`duplicate`); a duplicate index with different bytes
   is a conflict and fails loudly.
5. `ChunkReassembler.assemble()` releases bytes only when all chunks are present **and** SHA-256
   matches. On hash mismatch the transfer fails, memory is freed, and the sender must restart
   under a new `transferId`.
6. Transfers expire (default 5 minutes) and can be cancelled; both free all stored chunks.
   Unsaved media is not retained by default — the phone stores media encrypted only after an
   explicit save request, and drops assembled bytes promptly otherwise.

Voice-request audio and answer audio use the same transfer machinery with `kind: "audio"`, so they
inherit the same bounds, resume, and integrity rules.

## Limits

| Limit | Value | Why |
| --- | ---: | --- |
| Max frame (outer wire) | 16,384 bytes | A receiver never buffers more than one maximum frame; oversize declared lengths fail at the header. |
| Max inner frame (sealed plaintext) | 16,346 bytes | Outer maximum minus 38 bytes of sealed overhead. |
| Max control (JSON) payload | 4,096 bytes | Bounds JSON parsing work on firmware. |
| Max chunk data | 8,192 bytes | Fits BLE-with-large-MTU and Wi-Fi without excessive fragmentation; sealed chunk frame is 8,260 bytes at the cap. |
| Max chunks per transfer | 8,192 | Bounds the resume bitmap to 1 KiB. |
| Max media | photo 32 MiB, video 64 MiB, audio 16 MiB | Per-kind caps; the reassembler also takes a caller byte budget. |
| Max duration | 600,000 ms (10 min) | Short video / bounded audio only. |
| Error message | 256 chars, no control characters | Diagnostics only; never personal data or secrets. |
| Bitmap hex | 2,048 chars | Matches the chunk cap. |
| Session frames per direction | 1,048,576 (2^20) | Bounds counter-nonce/sequence lifetime; re-authenticate before the cap. |
| Auth challenge expiry | 1,000–60,000 ms | Short-lived, single-use challenges only. |

Validation is strict everywhere: closed enums, integer ranges, string length/pattern rules,
lowercase-only hex with exact lengths (fingerprints, nonces, ephemeral keys, SHA-256 are 64 hex
chars; Ed25519 signatures are 128), unique ascending version/missing-chunk lists, and cross-field
rules (pairing accepted/rejected shape, media kind vs MIME/dimensions/duration, cancel target vs
ids, capture state vs media kind, ack/nack resume-field pairing, negotiated chunk fitting inside
the negotiated sealed frame, version-in-context). Failures raise `ProtocolError` with a stable
`code` (`ERR_CRC_MISMATCH`, `ERR_TRUNCATED`, `ERR_VALIDATION`, `ERR_UNSUPPORTED_VERSION`, …) and,
for validation, the offending `field`; session crypto failures raise `SessionError` with codes
such as `ERR_SESSION_AUTH_FAILED` and `ERR_SESSION_REPLAY`. Nothing is silently truncated,
padded, coerced, or ignored — including unknown fields and unknown flag bits.

The streaming `FrameDecoder` accepts fragmented/coalesced transport bytes, returns complete frames
in order, and keeps an internal remainder smaller than one maximum frame. `openSealedFrame`
accepts either raw outer frame bytes or a decoded outer frame from the decoder. The decoder
deliberately does **not** resynchronise by scanning for the next magic after an error: it poisons
itself and the caller must drop the connection. Scanning attacker-controlled bytes for magic
would invite frame smuggling.

## Security responsibilities

Implemented and host-tested in this directory: strict framing/validation with downgrade
rejection, signed-ephemeral mutual auth (`SessionHandshake`), X25519/HKDF/AES-256-GCM sealed
envelope with header-bound AAD and replay rejection (`wire.mjs`), pairing confirmation code, and
bounded media reassembly. The following remain caller/transport/firmware responsibilities, and
the design must be reviewed as a whole before any real device relies on it:

1. **Transport binding.** BLE GATT characteristics / Wi-Fi framing, MTU negotiation, and flow
   control do not exist yet. The sealed envelope provides confidentiality and authenticity at the
   protocol layer; an authenticated transport (for example BLE LE Secure Connections bonding) is
   still recommended as defence in depth, but plaintext session traffic is never acceptable with
   or without it. CRC-32 is not a substitute for either layer.
2. **Key generation and storage.** Each device generates its Ed25519 identity key pair on-device;
   the private key never leaves the device, is stored in the most protected storage available
   (secure element / OS keystore decision still open), and is never transmitted, logged, or backed
   up in plaintext. Only the public key and its SHA-256 fingerprint travel in
   `pairing_request`/`pairing_response`. Ephemeral private keys are single-attempt and discarded.
3. **Owner-confirmed pairing.** Explicit owner confirmation on the phone (numeric comparison /
   QR / BLE out-of-band per `pairingMethod`), fingerprint comparison, rate limiting, and a way to
   unpair/revoke. A fingerprint or pairing-code mismatch must abort, not warn-and-continue.
4. **Auth timing and rate limits.** Challenge expiry enforcement, attempt rate limiting, and
   lockout/backoff are caller responsibilities; the handshake enforces single-use and abort-on-
   failure, but cannot enforce wall-clock expiry or radio-level flooding.
5. **Fresh session ids.** Non-zero, unpredictable (CSPRNG), unique per session, assigned by the
   phone as described above. Sequence windows reset only with a new sessionId.
6. **Fail-closed behaviour.** Auth failure, replay detection, CRC/protocol errors, disconnect,
   or missed heartbeats end capture and speech and kill the session. Private audio never falls
   back to the phone speaker. Errors sent to an unauthenticated peer reveal no personal data or
   internal detail beyond the typed code and bounded message.
7. **No secrets in the protocol.** Provider credentials never reach the glasses or the app;
   private keys, PINs, tokens, and personal data have no field to travel in, by design.

## Versioning and change rules

- Fields, type codes, enum values, and flag bits are **never reused** or redefined. Retired
  meanings stay retired.
- Additive, backward-compatible changes still need a spec revision here, `constants.json`,
  `schema.json`, codec validation, and tests updated together. Receivers reject unknown fields
  and enum values, so a sender must never emit a new field/value to a peer that did not negotiate
  support for it (via version or capability).
- Incompatible changes get a new protocol version and a new bootstrap negotiation; version 1
  framing for `hello_*`/`pairing_*` is the compatibility anchor, and a future version must keep
  the no-plaintext-session rule: selecting an older session version than the newest mutually
  supported authenticated one requires an explicit security review, never silent fallback.
- Capability strings (`photo`, `video`, `audio_request`, …) negotiate optional features within a
  version; unknown capabilities are ignored by the receiver, unlike unknown fields.

## Testing

```sh
node --test protocol/src/*.test.mjs
```

Covers round-trips of all 19 types, exact wire layout and test vectors, CRC corruption,
truncation/trailing bytes, oversize frames/payloads/chunks, bad magic/version/type/flags/reserved
byte, version-in-context and downgrade rejection, invalid JSON/duplicate keys/invalid UTF-8,
session and sequence rules, cross-field validation, version negotiation (including fail-closed
session selection), resume bitmaps, streaming decode (fragmentation, coalescing, fail-fast
oversize, poisoning), replay windows (duplicate, out-of-order, too-old, jump, wrong session),
reassembly (out-of-order, duplicate, conflicting duplicate, corrupt-hash, resume, cancel, expiry,
byte budget), auth transcript layout and tamper cases (including ephemeral substitution), pairing
codes, seal/open tamper/replay/cap/close behaviour, handshake mutual-auth gating, substitution,
reflection, single-use and pinning, end-to-end wire auth + sealed session traffic, sealed-frame
tamper/replay/inner-outer mismatch, and drift checks between `constants.json`, `schema.json`, and
the codec.

## Remaining gaps

- No transport binding (BLE GATT characteristics / Wi-Fi framing, MTU negotiation, flow control),
  and no radio-level replay/jamming measurement.
- No C firmware implementation of the codec or crypto, and no shared test-vector run on device;
  JSON parsing bounds and crypto timing on ESP32-S3 are unmeasured. The firmware header generator
  (outside this directory) does not yet emit the `crypto` constants or type-group lists from
  `constants.json`.
- Key storage / secure-element decision, challenge-expiry timing, auth rate limiting, and
  unpair/revoke flows are caller responsibilities that do not exist yet.
- The mobile mirror of these constants (outside this directory) must be regenerated/updated to
  version 2 before it can speak this protocol; a version 1 build will be refused a session.
- No congestion/throughput tuning: chunk size, ack cadence, and heartbeat interval defaults are
  starting values to measure on hardware, not measured results.
- Concurrent-transfer policy (how many simultaneous `transferId`s, priority of answer audio over
  bulk media) is a phone/firmware policy decision; the reassembler handles one transfer and the
  caller enforces count/budget across transfers.

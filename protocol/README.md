# LensMate glasses-to-phone protocol, version 1

Versioned binary protocol between the spectacles and the phone companion: pairing and authenticated
sessions with replay protection, deliberate control events, capture/mute/battery state, and bounded,
resumable, integrity-checked media transfer (photo, video, voice-request audio, answer audio).

**Status:** host-side reference implementation and tests only. There is no transport (BLE/Wi-Fi), no
firmware implementation, and pairing/session cryptography is host-implemented in `src/session.mjs`
(Ed25519 identity, X25519 + HKDF-SHA256, AES-256-GCM) but its transport/wire binding is pending — see
[Security responsibilities](#security-responsibilities-not-implemented-here). Nothing in this
directory should be described as a working secure link until those parts exist and pass the physical
acceptance checks in [`../docs/acceptance.md`](../docs/acceptance.md).

## Files

| File | Purpose |
| --- | --- |
| `constants.json` | Single source of truth for wire constants (type codes, flags, limits, enums) shared by phone and firmware. |
| `schema.json` | JSON Schema (draft 2020-12) for the frame envelope and every control payload. |
| `src/codec.mjs` | Dependency-free framing, CRC-32, strict payload validation, version negotiation, resume bitmaps, streaming decoder. No Node-specific APIs, so it ports line-for-line to C firmware. |
| `src/replay.mjs` | Monotonic sequence-window replay protection. |
| `src/reassembly.mjs` | Bounded chunk reassembly with SHA-256 verification (Node-side; uses `node:crypto`). |
| `src/session.mjs` | Pairing/session crypto: Ed25519 identity + auth transcript, pairing confirmation code, X25519/HKDF directional AES-256-GCM sealing with replay rejection. In-memory envelope only; wire binding pending spec revision. |
| `src/index.mjs` | Public entry point re-exporting the above. |
| `src/*.test.mjs` | Host tests: `node --test protocol/src/*.test.mjs` |

`src/codec.mjs` mirrors `constants.json` in code; a test fails if they drift. Firmware must generate
its header from `constants.json` (or be checked against it in CI), never copy numbers by hand.

## Wire format

Every frame is an 18-byte header, a payload, and a 4-byte CRC trailer. All integers are big-endian.
Firmware must read/write fields by offset, never by casting a packed struct.

| Offset | Size | Field | Meaning |
| ---: | ---: | --- | --- |
| 0 | 2 | magic | `0x4C4D` (ASCII `LM`) |
| 2 | 1 | version | Protocol version of this frame. `1` in this specification. |
| 3 | 1 | type | Message type code from `constants.json`. |
| 4 | 1 | flags | Bit 0 `ackRequested`, bit 1 `retransmit`. Unknown bits are rejected. |
| 5 | 1 | reserved | Must be `0` in version 1; non-zero is rejected. |
| 6 | 4 | sessionId | `0` before a session exists; fresh non-zero value per session afterwards. |
| 10 | 4 | sequence | Per-direction, per-session sequence. Starts at `1`, `0` is reserved. |
| 14 | 4 | payloadLength | Payload byte count, header and CRC excluded. |
| 18 | n | payload | UTF-8 JSON object for control types; binary for `media_chunk`. |
| 18+n | 4 | crc32 | CRC-32 (IEEE, reflected, poly `0xEDB88320`, init/xorout `0xFFFFFFFF`) over header + payload. Check value: CRC of ASCII `123456789` is `0xCBF43926`. |

CRC detects corruption only. It is not a MAC and gives no authenticity or confidentiality.

Test vectors (sessionId `0x01020304`):

```text
heartbeat, sequence 1, payload {"uptimeMs":1} (36 bytes):
4c4d0108000001020304000000010000000e7b22757074696d654d73223a317d5b9c5b07

media_chunk, sequence 2, transferId 99, chunkIndex 0, data deadbeef:
4c4d010d000001020304000000020000000c0000006300000000deadbeefc04cb6e0
```

`media_chunk` payload layout: `transferId` u32, `chunkIndex` u32, then 1..8192 raw data bytes.
Every other payload is a flat JSON object; nested objects do not exist in version 1, duplicate keys
are rejected, and unknown fields are rejected rather than ignored.

## Message types

Type codes are never reused or renumbered. A retired type keeps its code forever.

| Code | Type | Direction | Session | Purpose |
| ---: | --- | --- | --- | --- |
| 1 | `hello_request` | glasses → phone | 0 | Device id, supported versions, capabilities, firmware/hardware revision. |
| 2 | `hello_response` | phone → glasses | 0 | Selected version, app version, capabilities, pairing requirement, negotiated size limits. |
| 3 | `pairing_request` | glasses → phone | 0 | Device **public** key + SHA-256 fingerprint, key algorithm, pairing method, requested capabilities. |
| 4 | `pairing_response` | phone → glasses | 0 | Accepted (phone public key + fingerprint + assigned sessionId) or rejected with reason. |
| 5 | `auth_challenge` | either | assigned | Single-use public nonce (32 bytes), challenge id, expiry, key algorithm. |
| 6 | `auth_response` | either | assigned | Signature over the challenge transcript (see security section). |
| 7 | `session_ready` | phone → glasses | assigned | Auth succeeded; heartbeat interval and negotiated limits. No capture/media before this. |
| 8 | `heartbeat` | either | assigned | Liveness with sender uptime. |
| 9 | `device_status` | glasses → phone | assigned | Battery, charging, **physical mute state**, capture state, free storage, optional temperature/last error. |
| 10 | `control_event` | either, restricted | assigned | Deliberate owner action: `ask`, `photo`, `video_start`, `video_stop`, `cancel`, `stop_speech`, `remember`. |
| 11 | `capture_state` | glasses → phone | assigned | `idle`/`listening`/`capturing_photo`/`recording_video`/`recording_audio`/`processing`/`playing_answer`/`error`, request id, mute state, media kind. |
| 12 | `media_metadata` | either | assigned | Transfer id, request id, kind (`photo`/`video`/`audio`), MIME type, total bytes, chunk size/count, SHA-256 hex, dimensions (photo/video), duration (video/audio). |
| 13 | `media_chunk` | either | assigned | One binary chunk of a declared transfer. |
| 14 | `ack` | either | assigned | Acknowledges a sequence; for transfers also `nextExpectedChunk` and/or resume bitmap. |
| 15 | `nack` | either | assigned | Negative acknowledgement with reason, missing chunks / resume state, retry hint. |
| 16 | `cancel` | either | assigned | Cancel a transfer, request, capture, playback, or the session, with reason. |
| 17 | `error` | either | any | Typed error code, bounded diagnostic message, retryable flag, related sequence. |
| 18 | `disconnect` | either | any | Orderly teardown with reason and optional reconnect hint. |

Receiver policy that the codec cannot enforce by itself, and which implementations **must** enforce:

- Glasses accept `control_event` from the phone only for `stop_speech` and `cancel`. Capture
  (`ask`, `photo`, `video_start`, `remember`) starts only from the physical deliberate control.
  There is no ambient/always-on capture message, and there never will be in version 1.
- While the physical mute is engaged, ask/audio capture must be refused (error `muted`), and the
  mute state must be reported truthfully in `device_status`/`capture_state`.
- No capture, media, or speech before `session_ready`; disconnect or missed heartbeats stop
  capture and speech immediately. Speech never falls back to the phone speaker.
- There is deliberately **no capture-light field**, no person/face/voice identification field, and
  no lie-detection field anywhere in this protocol. A test guards the schema, constants, and codec
  against those field names appearing.

## Session flow

```text
glasses                                   phone
   |  hello_request (session 0)            |
   | ------------------------------------> |
   |  hello_response (selectedVersion)     |
   | <------------------------------------ |
   |  pairing_request (public key)         |   only when pairing is required;
   | ------------------------------------> |   owner confirms on the phone
   |  pairing_response (sessionId)         |
   | <------------------------------------ |
   |  auth_challenge  <------------------> |   mutual: each side challenges the
   |  auth_response   <------------------> |   other and verifies the signature
   |  session_ready                        |
   | <------------------------------------ |
   |  heartbeat / device_status / control_event / capture_state
   |  media_metadata + media_chunk*  ->  ack/nack (resume bitmap)
   |  cancel / error / disconnect          |
```

Already-paired devices skip the pairing exchange and go from hello to mutual auth with a **fresh**
sessionId. Reusing a sessionId, or resetting sequence numbers inside a session, is forbidden.

### Version negotiation

Bootstrap frames (`hello_*`, `pairing_*`) are always sent in version 1 framing, listing every
supported version in `hello_request.supportedVersions`. The phone selects the highest common
version (`negotiateVersion` in the codec) and returns it in `hello_response.selectedVersion`;
subsequent frames use the selected version. With no common version, the phone sends
`error`/`unsupported_version` and disconnects. This codec implements version 1 only and rejects
other frame versions with `ERR_UNSUPPORTED_VERSION` — the header layout above is what makes that
rejection (and a future version's bootstrap) possible.

## Sequence numbers and replay protection

- One `SequenceWindow` per direction per session (plus one for the pre-session bootstrap on a
  connection). First frame must be sequence `1`; each frame increments by 1.
- Every frame on the wire has a unique sequence. An application-level retransmission (for example
  a media chunk resent after a `nack`) is a **new** frame with a new sequence and the `retransmit`
  flag; the payload identifies what it repeats. Exact replays are therefore always rejectable.
- Duplicates inside the 64-frame window return `replay`; older sequences return `too_old`;
  implausible forward jumps return `jump_too_large` (desync or forgery — tear the session down).
  Rejected sequences never mutate window state.
- Sequence wrap is not handled by wrapping: re-authenticate into a new session long before
  2^32 frames in one session.

## Media transfer and resume

1. Sender declares the item with `media_metadata` (kind, MIME, exact `totalBytes`, `chunkSize`,
   `chunkCount = ceil(totalBytes / chunkSize)`, SHA-256 of the whole item, dimensions/duration).
2. Sender sends `media_chunk` frames. Chunks may arrive out of order; every chunk except the last
   is exactly `chunkSize` bytes, the last is exactly the remainder. Short/long chunks are rejected,
   never padded or truncated.
3. Receiver answers `ack`/`nack` carrying `nextExpectedChunk` and/or `receivedBitmapHex`
   (chunk *i* = byte `i/8`, bit `i%8`, LSB first; padding bits must be zero). The sender resends
   only missing chunks, each as a new frame with the `retransmit` flag.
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
| Max frame | 16,384 bytes | A receiver never buffers more than one maximum frame; oversize declared lengths fail at the header. |
| Max control (JSON) payload | 4,096 bytes | Bounds JSON parsing work on firmware. |
| Max chunk data | 8,192 bytes | Fits BLE-with-large-MTU and Wi-Fi without excessive fragmentation. |
| Max chunks per transfer | 8,192 | Bounds the resume bitmap to 1 KiB. |
| Max media | photo 32 MiB, video 64 MiB, audio 16 MiB | Per-kind caps; the reassembler also takes a caller byte budget. |
| Max duration | 600,000 ms (10 min) | Short video / bounded audio only. |
| Error message | 256 chars, no control characters | Diagnostics only; never personal data or secrets. |
| Bitmap hex | 2,048 chars | Matches the chunk cap. |

Validation is strict everywhere: closed enums, integer ranges, string length/pattern rules,
lowercase-only hex with exact lengths (fingerprints, nonces, SHA-256 are 64 hex chars), unique
ascending version/missing-chunk lists, and cross-field rules (pairing accepted/rejected shape,
media kind vs MIME/dimensions/duration, cancel target vs ids, capture state vs media kind,
ack/nack resume-field pairing, negotiated chunk fitting inside negotiated frame). Failures raise
`ProtocolError` with a stable `code` (`ERR_CRC_MISMATCH`, `ERR_TRUNCATED`, `ERR_VALIDATION`, …)
and, for validation, the offending `field`. Nothing is silently truncated, padded, coerced, or
ignored — including unknown fields and unknown flag bits.

The streaming `FrameDecoder` accepts fragmented/coalesced transport bytes, returns complete frames
in order, and keeps an internal remainder smaller than one maximum frame. It deliberately does
**not** resynchronise by scanning for the next magic after an error: it poisons itself and the
caller must drop the connection. Scanning attacker-controlled bytes for magic would invite frame
smuggling.

## Security responsibilities (not implemented here)

This codec validates message shape only. It does **not** pair, sign, verify, encrypt, or
authenticate anything, and the presence of `publicKeyHex`/`signatureHex` fields must not be
mistaken for working crypto. Before any real device relies on this protocol, the transport and
app layers must provide all of the following, with the design reviewed as a whole:

1. **Confidential, authenticated transport.** BLE with LE Secure Connections bonding, or Wi-Fi
   with equivalent authenticated encryption. Media, voice audio, and answers are sensitive;
   sending them over an unencrypted link is not acceptable. CRC-32 is not a substitute.
2. **Key generation and storage.** Each device generates its key pair on-device (Ed25519
   preferred, or ECDSA P-256); the private key never leaves the device, is stored in the most
   protected storage available, and is never transmitted, logged, or backed up in plaintext.
   Only the public key and its SHA-256 fingerprint travel in `pairing_request`/`pairing_response`.
3. **Owner-confirmed pairing.** Pairing requires explicit owner confirmation on the phone
   (numeric comparison / QR / BLE out-of-band per `pairingMethod`), fingerprint comparison, rate
   limiting, and a way to unpair/revoke. A fingerprint mismatch must abort, not warn-and-continue.
4. **Mutual challenge-response auth.** Each side sends a fresh, unpredictable 32-byte nonce from
   a CSPRNG; the peer signs the domain-separated transcript
   `"lensmate-auth-v1" || sessionId(u32 BE) || challengeId(u32 BE) || nonce || deviceId(UTF-8)`
   and the verifier checks the signature against the paired public key before `session_ready`.
   Challenges are single-use, expire within `expiresInMs`, and failed attempts are rate-limited
   and end the session. (Transcript format is specified here so both sides agree; the signing and
   verification code itself does not exist yet and must be implemented with a vetted library —
   never hand-rolled primitives.)
5. **Fresh session ids.** Non-zero, unpredictable (CSPRNG), unique per session. Sequence windows
   reset only with a new sessionId.
6. **Fail-closed behaviour.** Auth failure, replay detection, CRC/protocol errors, disconnect,
   or missed heartbeats end capture and speech. Private audio never falls back to the phone
   speaker. Errors sent to an unauthenticated peer reveal no personal data or internal detail
   beyond the typed code and bounded message.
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
  framing for `hello_*`/`pairing_*` is the compatibility anchor.
- Capability strings (`photo`, `video`, `audio_request`, …) negotiate optional features within a
  version; unknown capabilities are ignored by the receiver, unlike unknown fields.

## Testing

```sh
node --test protocol/src/*.test.mjs
```

Covers round-trips of all 18 types, exact wire layout and test vectors, CRC corruption,
truncation/trailing bytes, oversize frames/payloads/chunks, bad magic/version/type/flags/reserved
byte, invalid JSON/duplicate keys/invalid UTF-8, session and sequence rules, cross-field
validation, version negotiation, resume bitmaps, streaming decode (fragmentation, coalescing,
fail-fast oversize, poisoning), replay windows (duplicate, out-of-order, too-old, jump, wrong
session), reassembly (out-of-order, duplicate, conflicting duplicate, corrupt-hash, resume,
cancel, expiry, byte budget), and drift checks between `constants.json`, `schema.json`, and the
codec.

## Remaining gaps

- No transport binding (BLE GATT characteristics / Wi-Fi framing, MTU negotiation, flow control).
- Session crypto is host-implemented and tested, but has no wire format yet: v1 schema has no ephemeral/ciphertext/tag fields, so a spec revision is required before transport integration. Key storage and secure-element decision remain open. The auth transcript does not cover ephemeral keys; pairing-code comparison or a signed-ephemeral revision must authenticate the exchange.
- No C firmware implementation or shared test-vector run on device; JSON parsing bounds on
  ESP32-S3 are unmeasured.
- No congestion/throughput tuning: chunk size, ack cadence, and heartbeat interval defaults are
  starting values to measure on hardware, not measured results.
- Concurrent-transfer policy (how many simultaneous `transferId`s, priority of answer audio over
  bulk media) is a phone/firmware policy decision; the reassembler handles one transfer and the
  caller enforces count/budget across transfers.

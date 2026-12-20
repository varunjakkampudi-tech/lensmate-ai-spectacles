# BLE GATT transport design

How protocol frames (`protocol/`, version 2 sessions over version 1 bootstrap) move between the
glasses (BLE peripheral, NimBLE on ESP32-S3) and the phone (BLE central, iOS CoreBluetooth).
This document is the transport binding that `protocol/README.md` lists as missing. It defines the
GATT profile, fragmentation over the ATT MTU, pairing/bonding, the session-crypto handshake order,
reconnection, and advertising privacy.

**Status: design + CI-compiled iOS structure; no radio proof.** Firmware structure lives in
`firmware/components/lm_core/` (`radio.c` NimBLE peripheral, `lm_ble_frag.c` pure fragmentation
logic, host-tested). iOS structure lives in `mobile/ios/Sources/LensMateBLE/` (pure fragmentation
mirror + CoreBluetooth central; compiled/tested in macOS CI, but never run
against real glasses). Nothing here has paired, bonded, or moved a frame over a real radio.
Every `TODO(bench)` below is a measurement or device check that must happen before any claim.

## Roles and layering

```text
protocol frames (protocol/: bootstrap v1, auth v2, sealed_frame session traffic)
        |  one opaque frame per send, <= 16,384 bytes (maxFrameBytes)
fragment layer (this document: 8-byte header, control/bulk channels)
        |  one fragment per ATT value, <= ATT_MTU - 3 bytes
GATT: one service, two characteristics (phone->glasses write, glasses->phone notify)
        |
BLE link: LE Secure Connections bonding (encryption), single connection
```

The radio transports **opaque encoded frames**. It never parses payloads, never sees plaintext
session content (that is sealed before it reaches the radio), and never decides capture policy.
The protocol layer above it owns pairing identity, auth, replay windows, and session state.
BLE bonding is defence in depth, not a substitute for protocol auth: plaintext session traffic
is forbidden with or without bonding (`protocol/README.md`, no-downgrade rule).

Wi-Fi burst transfer remains undecided (`firmware/README.md` radio step). This design carries
everything over BLE first; if bench measurements later justify Wi-Fi for bulk media, it must carry
the same sealed frames with the same session, not a parallel plaintext path.
TODO(bench): BLE throughput/power for a photo and a 60 s video at the negotiated MTU and
connection interval; decide whether Wi-Fi burst earns its complexity in v1.

## GATT profile

One primary service, two characteristics. No other services are exposed in v1 (no Device
Information, Battery, or HID service: battery/mute/capture state already travel sealed inside
`device_status`, and every extra unauthenticated surface is attack and fingerprinting surface).
The standard GAP/GATT services NimBLE provides internally are not application data.

UUIDs below were generated for this project (random v4, 2026-12-18). They are permanent wire
identifiers: never reuse them for another meaning, and changing one is a breaking change that
strands already-paired phones. Canonical text form is what iOS `CBUUID(string:)` takes; NimBLE
`BLE_UUID128_INIT(...)` takes the same 16 bytes fully reversed (little-endian). The firmware
header `lm_ble_frag.h` carries both forms and a host test pins the reversal, because a byte-order
slip here produces a service the phone simply never finds.

| Attribute | UUID (canonical) | Properties | Permissions |
| --- | --- | --- | --- |
| LensMate Link service (primary) | `212dbe3e-a9b0-4235-9ccc-4ee6e546084b` | — | — |
| Phone → glasses (`phone_to_glasses`) | `409f2979-8423-401f-9800-16d50333ce2e` | Write, Write Without Response | Write requires encrypted link, min key size 16 |
| Glasses → phone (`glasses_to_phone`) | `366d8ddd-309a-4296-ba2d-d9f7d43deded` | Notify | Notifications only to the bonded, encrypted, subscribed central (enforced in the send path; NimBLE has no notify-encryption permission flag) |

Rules:

- **Single connection.** The glasses accept one central at a time and stop advertising while
  connected. A second connection attempt is refused, never queued.
- **No data before encryption.** Characteristic access callbacks check the connection's security
  state (encrypted + bonded) and reject with ATT Insufficient Encryption otherwise. The
  `WRITE_ENC` property flag makes the stack enforce the same thing before the callback runs.
  Bootstrap frames are therefore also encrypted on the wire, even though the protocol treats
  them as unauthenticated until pairing/auth completes.
- **No reads.** Neither characteristic is readable; there is no unauthenticated (or authenticated)
  way to pull state out of the glasses outside the protocol. The GAP device name is the generic
  product name only.
- **Write type.** The phone writes fragments with Write Without Response and respects
  CoreBluetooth flow control (`canSendWriteWithoutResponse` /
  `peripheralIsReady(toSendWriteWithoutResponse:)`); Write With Response is permitted by the
  profile for debugging tools but the app does not use it (per-fragment ATT responses halve
  throughput and add nothing: the BLE link layer already delivers reliably and in order, and
  end-to-end reliability is the protocol's ack/nack/resume). Notifications (not indications) for
  the same reason; a dropped notification is impossible on a healthy link and a torn-down link
  ends the session anyway.
- **No long writes / prepare-write.** Fragmentation is ours (below), so ATT long-write procedures
  are not used; a write longer than `ATT_MTU - 3` is a protocol violation and is rejected, never
  truncated.

## Fragmentation: protocol frames over the ATT MTU

A protocol frame is up to 16,384 bytes (`maxFrameBytes`); the largest frame the current protocol
actually produces is a sealed `media_chunk` at the chunk cap: 8,192 data + 8 chunk header + 22
inner frame overhead + 38 sealed overhead = **8,260 bytes**. An ATT value is at most
`ATT_MTU - 3` bytes. The fragment layer slices one frame into ATT-sized pieces with an 8-byte
header so the receiver can reassemble, detect gaps, and — critically — let a small control frame
(cancel, stop_speech, disconnect) overtake a bulk media frame that is still fragmenting.

### Fragment header (8 bytes, big-endian fields)

| Offset | Size | Field | Meaning |
| ---: | ---: | --- | --- |
| 0 | 1 | version/channel/flags | Bits 7–6: fragment version = `01`. Bits 5–4: channel (`00` control, `01` bulk; `10`/`11` reserved, reject). Bits 3–2: reserved, must be 0. Bit 1: FIRST fragment of a frame. Bit 0: LAST fragment of a frame. |
| 1 | 1 | reserved | Must be 0; non-zero is rejected in version 1. |
| 2 | 2 | frame_id | Per-direction, per-connection counter, increments by 1 for every frame sent (both channels share the counter), wraps modulo 65,536. Distinct from the protocol sequence number; the fragment layer must not parse protocol headers. A retransmitted protocol frame is a new frame and gets a new frame_id. |
| 4 | 2 | fragment_index | 0-based index within the frame. |
| 6 | 2 | total_frame_len | Complete protocol frame length, 1–16,384. Repeated in every fragment so any fragment can be validated standalone. |
| 8 | n | payload | The next slice of the protocol frame. `n <= ATT_MTU - 3 - 8`. |

Sender rules:

- Payload capacity per fragment is `ATT_MTU - 11`. Every fragment except the last is filled to
  capacity; the last carries the remainder (1..capacity). A frame that fits in one fragment is
  FIRST|LAST with index 0.
- Fragments of one frame are sent in index order. Fragments of two frames on the **same channel**
  never interleave: finish one frame before starting the next on that channel.
- A **control** frame may interleave between fragments of a bulk frame already in flight, and
  must be scheduled ahead of bulk fragments not yet sent. Bulk frames never preempt control.
  Frames queued after a control frame do not overtake it. This bounds cancel/stop-speech latency
  to roughly one fragment time instead of one whole media chunk.
- Channel assignment is by the sending protocol layer, by inner frame kind: bootstrap, auth,
  and sealed control/status/ack/nack/cancel/error/disconnect frames are **control**; sealed
  `media_chunk` frames are **bulk**. (The outer sealed frame hides the inner type from the radio;
  the sender knows what it sealed. A receiver must not infer trust from the channel: a bulk-channel
  frame that opens to a control inner type, or vice versa, is handled by normal protocol rules,
  and channel is never an authorization signal.)
- If the MTU changes mid-connection (it should not after the initial exchange), the sender
  re-plans unsent frames with the new capacity; a frame already fragmenting keeps its original
  fragment size. Receivers therefore derive fragment size from the first fragment, not the MTU.

Receiver rules (per channel, one reassembly buffer, caller-owned, max 16,384 bytes):

- Accept fragments strictly in index order (BLE delivers in order; out-of-order means a bug or an
  attacker, not a case to buffer for). A duplicate fragment (same frame_id, index already
  received) is ignored idempotently. A gap (index ahead of expected) aborts the frame and is a
  transport error: drop the partial frame, and because a fragment was lost on a supposedly
  reliable link, tear the session down per protocol fail-closed rules rather than resynchronising.
  There is deliberately **no resync-by-scanning**, matching the protocol decoder's poisoning rule.
- A FIRST fragment with a new frame_id while a frame is incomplete drops the incomplete frame
  (counted/logged) and starts the new one. This is the normal shape after a sender abort.
- Validate every fragment: version, channel, reserved bits/byte zero, `total_frame_len` in
  1..16,384 and identical across the frame's fragments, payload non-empty, non-last payloads all
  the same length as the first fragment's, `received + payload <= total_frame_len`, LAST set
  exactly when `received + payload == total_frame_len`. Any violation aborts the frame; repeated
  violations are a disconnect reason (rate-limit unauthenticated garbage, see Pairing).
- On LAST, the reassembled bytes are exactly one protocol frame, handed to the protocol layer.
  The fragment layer does not check magic/CRC/session — that is the codec's job — but it does
  guarantee the length the sender declared.

Cross-channel reordering is expected and safe: a control frame can complete before an earlier
bulk frame. Protocol sequence numbers are per-direction across both channels, and the 64-frame
replay window absorbs the reorder (at most one bulk frame is ever overtaken). Consequences the
protocol layer must already handle, restated here so they are not rediscovered as bugs:
`cancel`/`disconnect`/`stop_speech` may be processed before media chunks sent earlier; late
chunks for a cancelled transfer or closed session are dropped, never resurrected.

### MTU and chunk-size numbers

- The glasses request a preferred ATT MTU of 512 (`ble_att_set_preferred_mtu`); iOS centrals
  typically negotiate 185–512 depending on model/OS. TODO(bench): record the negotiated MTU,
  connection interval, and PHY (1M vs 2M) with the owner's iPhone; 2M PHY and data-length
  extension settings are bench decisions, not assumptions. The design is correct at any MTU
  ≥ 23 (the BLE minimum) and merely slow there.
- Fragment payload capacity: MTU 512 → 501 bytes; 247 → 236; 185 → 174; 23 → 12.
  A maximum sealed media chunk frame (8,260 bytes) is 17 fragments at MTU 512, 48 at MTU 185.
- Protocol `media_chunk` size is a different knob from fragment size: chunk size is the
  resume/hash granularity negotiated in `media_metadata` (cap 8,192 data bytes). Recommended
  default **4,096 data bytes** (sealed frame 4,164 bytes; per-chunk overhead 68 bytes ≈ 1.7%),
  keeping one chunk's fragment train short enough that control interleave stays responsive while
  the resume bitmap stays small. TODO(bench): tune chunk size, ack cadence, and how many chunks
  may be unacknowledged in flight, from measured throughput/loss; do not raise the 8,192 cap
  without a protocol revision.
- Flow control: the sender must never overrun the stack. Firmware checks notify return codes
  (`BLE_HS_ENOMEM` = mbuf pool exhausted → wait for TX-complete, do not drop a fragment silently);
  iOS checks `canSendWriteWithoutResponse`. A fragment that cannot be queued within a bounded
  wait fails the send and the session is torn down — a silently dropped fragment is worse than a
  disconnect, because the receiver can only detect it as a gap.

## Pairing and bonding

Two independent layers, both required, neither sufficient alone:

1. **BLE bonding (LE Secure Connections)** encrypts the link and lets the phone/glasses recognise
   each other on reconnect (LTK/IRK in NimBLE bond storage / iOS system keychain).
2. **Protocol pairing** (Ed25519 identity keys, fingerprints, owner confirmation) establishes that
   the bonded peer is the owner's device. This is the layer that authorizes capture/media.

Glasses IO capability decision: the glasses have **no display and no keyboard**, so BLE pairing
is `NoInputNoOutput` → **Just Works** LESC. Just Works gives encryption but **no MITM
authentication at the BLE layer**; anyone in range during the pairing window could bond. That is
exactly why the protocol layer's owner confirmation is a release blocker, and why the pairing
window is physically gated (below). Do not claim "authenticated BLE pairing" anywhere; the
honest claim is "encrypted BLE link + owner-confirmed protocol identity".

Pairing flow (first time):

1. Owner puts the glasses in pairing mode by a deliberate physical action (DECIDED 2026-12-18 D1: extra-long press ≥1.5 s while disconnected; it must not
   collide with ask/photo/video gestures and must be impossible to trigger in a pocket). Pairing
   mode is time-boxed (proposed 60 s), single-attempt, and visibly/audibly indicated in the app
   flow. Outside pairing mode, an unbonded central cannot connect usefully: the glasses either
   do not advertise connectably to unknown centrals or disconnect unbonded centrals immediately
   after a failed/absent security procedure. TODO(bench): confirm NimBLE can express
   "bonded-only reconnection + time-boxed open pairing" cleanly (advertising policy + GAP
   security callbacks), and what iOS shows the owner at each step.
2. Phone scans filtered by the LensMate Link service UUID, owner selects the glasses in the app,
   connects, discovers the service/characteristics, subscribes to notifications. Accessing the
   encrypted characteristics (or the glasses' security request on connect) triggers the iOS
   system pairing prompt (Just Works: confirm pairing). Bonding keys are stored by NimBLE in NVS
   and by iOS in the system keychain.
3. Over the now-encrypted link, protocol bootstrap runs: `hello_request`/`hello_response`
   (v1 framing, selected version must be 2), then `pairing_request`/`pairing_response` exchanging
   Ed25519 identity **public** keys and SHA-256 fingerprints. Private keys never leave either
   device (glasses: generated on-device, stored in the most protected storage available —
   TODO(security): NVS vs secure element decision in `docs/security.md` is still open; flash
   encryption/secure boot are one-way eFuse decisions and are not enabled by this design).
4. **Owner confirmation.** The 8-digit pairing confirmation code is derived from both
   fingerprints and both ephemeral keys (`protocol/src/session.mjs`). The phone displays it.
   The glasses have no display, so the proposed confirmation is: glasses **speak the code**
   through the private speaker and the owner compares it with the phone and confirms in the app,
   plus a physical button press on the glasses to accept. The code is not a secret (knowing it
   grants nothing; it is single-attempt and expires with the attempt), so speaking it does not
   weaken the check — a man-in-the-middle produces two different codes on the two legs, which is
   what the comparison detects. DECIDED 2026-12-18 (D1–D5, docs/pairing-ux.md): spoken code only for v1, phone sends pairing_confirmation (type 20, code never on wire), short=accept/long=reject on glasses, max 3 code plays, lockout 2 free failures then 60 s doubling to 15 min. Mismatch, timeout, or
   a second attempt in one window aborts pairing, deletes any bond just created, and disconnects.
   Never warn-and-continue.
5. Mutual auth and session establishment (next section). Only after sealed `session_ready` may
   capture/media/speech flow.
6. Rate limiting: failed pairing/auth attempts back off exponentially and the pairing window
   closes; the glasses do not sit in open pairing mode. Limits decided in D4; bench verifies owner lockout behaviour.

Forget/unpair: either side can revoke. Glasses: physical gesture or sealed command deletes bond
storage **and** the paired phone identity; next connection must re-pair from step 1. Phone:
deletes the paired glasses identity and stored peripheral identifier; note iOS gives apps **no
API to delete the system BLE bond** — the app must tell the owner to also forget the device in
iOS Settings, and must treat a still-bonded-but-unpaired glasses as unpaired (protocol pairing
is what authorizes, so a stale BLE bond alone grants nothing).

## Session crypto handshake over GATT

After bonding (first pairing) or on every reconnection, before any capture/media/speech:

```text
glasses                                   phone
   |  BLE connect + LESC encryption        |
   | <-----------------------------------> |
   |  hello_request (v1, control ch.)      |
   | ------------------------------------> |
   |  hello_response (v1, selected 2)      |
   | <------------------------------------ |
   |  [pairing_request/response if first]  |
   |  auth_challenge (v2, phone eph.)      |
   | <------------------------------------ |
   |  auth_response (v2, glasses eph.+sig) |
   | ------------------------------------> |
   |  auth_challenge (v2, glasses eph.)    |
   | ------------------------------------> |
   |  auth_response (v2, phone eph.+sig)   |
   | <------------------------------------ |
   |  sealed_frame(session_ready)          |
   | <------------------------------------ |
   |  sealed heartbeat / device_status     |
   | ------------------------------------> |
   |  sealed session traffic (both ch.)    |
```

Transport obligations around the protocol handshake (`protocol/README.md` has the crypto detail):

- Fresh sessionId (phone-assigned, unpredictable, non-zero), fresh X25519 ephemerals, and fresh
  fragment frame_id counter on **every** connection. Nothing cryptographic survives a disconnect:
  session keys are discarded, replay windows reset only with the new sessionId, and a reconnect
  is a new session, never a resume of the old one. (Media transfer resume is at the chunk/bitmap
  layer inside a new session, per protocol.)
- Auth frames are control-channel, plaintext v2, and the only plaintext frames accepted once auth
  begins (plus pre-session error/disconnect teardown hints). Everything after mutual auth is
  `sealed_frame`; a plaintext session frame is a protocol violation and ends the session.
- Challenge expiry and attempt rate limiting are enforced by the endpoints (the host handshake
  enforces single-use/abort-on-failure; wall-clock expiry is a caller duty). Proposed auth
  timeout: the whole hello→session_ready exchange completes within 10 s or the link drops.
  TODO(bench): measure Ed25519/X25519/HKDF/AES-GCM timing on ESP32-S3 (mbedTLS) and set the
  timeout from data; crypto must use the platform library, never hand-rolled.
- Any auth failure, tag failure, replay, or fragment gap: stop capture and speech, discard
  unsaved media, close session keys, disconnect, require fresh auth. Private audio never falls
  back to the phone speaker on any of these paths.

## Reconnection

- Bonded reconnection is the normal path: glasses advertise (privacy rules below), phone connects
  (foreground scan by service UUID, or CoreBluetooth state restoration / background reconnection
  to the known peripheral), link re-encrypts with the stored LTK, hello + mutual auth run again,
  new session. No owner interaction, but also no shortcut: bonded ≠ authenticated session.
- The phone stores the peripheral identifier (iOS `CBPeripheral.identifier`, an opaque per-phone
  UUID — not the glasses' MAC and not personal data) to reconnect directly with
  `retrievePeripherals(withIdentifiers:)`; if that fails (bond deleted, new phone), fall back to
  service-UUID scan. The identifier lives in app storage the owner can clear via Forget; it is
  never sent to the broker or logged.
- Glasses side: after disconnect, resume advertising after a short delay; advertising interval is
  fast only in pairing mode, slow (≥ 1 s proposed) when idle-bonded, to save power and reduce
  tracking surface. TODO(bench): measure reconnect latency vs advertising interval and idle
  current; pick values from data. Directed advertising to the bonded phone is preferred if
  NimBLE + iOS cooperate with resolvable addresses; TODO(bench) to verify, undirected RPA
  advertising is the fallback.
- iOS background: `bluetooth-central` background mode + state restoration
  (`CBCentralManagerOptionRestoreIdentifierKey`) only if device testing proves the product needs
  it (see `mobile/ios/App/README.md` — do not request unused modes). Background scanning must
  filter by service UUID; duplicate advertisements are coalesced by iOS in the background.
- Missed heartbeats, link supervision timeout, or app termination all converge on the same
  fail-closed state: capture/speech stopped, unsaved media discarded, session keys closed.

## Advertising and privacy

Advertising payload contains **only**: flags, the LensMate Link service UUID (complete list),
and TX power level if needed for ranging (proposed: omit until a use exists). Specifically never
advertised: device name, serial number, identity public key or fingerprint, battery, mute or
capture state, owner-identifying data, or manufacturer-specific data. The scan response is
empty (no name). A passive scanner learns "a LensMate device is nearby" — the service UUID is
unavoidable for iOS discovery/background filtering — and nothing about whose it is or what it is
doing. Residual risk is recorded here rather than hidden: presence detection by a nearby
scanner is possible while the glasses advertise; mitigate by not advertising while connected,
slow idle advertising, and a future owner-visible radio-off state if the product wants one.

Address privacy: the glasses advertise with a **resolvable private address (RPA)** rotating at
least every 15 minutes (BLE privacy standard practice), with the IRK distributed during bonding
so only the bonded phone can resolve it. The identity address is never advertised after first
bonding. TODO(bench): verify NimBLE host-privacy configuration on ESP-IDF (RPA generation,
rotation interval, IRK distribution flags `BLE_SM_PAIR_KEY_DIST_ID`) and that iOS reconnects
across rotations; until verified, do not claim address privacy. First-pairing advertising also
uses an RPA if the stack allows it before any bond exists.

Logs and diagnostics on both sides must not record frame payloads, keys, fingerprints beyond what
pairing UI shows the owner, or the peripheral identifier. Connection events, MTU, and error codes
are enough.

## Implementation map and open items

| Piece | Where | State |
| --- | --- | --- |
| Fragment planner + reassembler (pure C) | `firmware/components/lm_core/include/lm_ble_frag.h`, `src/lm_ble_frag.c` | Host-tested (`firmware/host-tests`) |
| NimBLE peripheral (GATT service, GAP events, advertising, notify/write) | `firmware/components/lm_core/src/radio.c` behind `ESP_PLATFORM` | Structure only; not compiled with ESP-IDF in this slice, never run on hardware |
| Fragment mirror (pure Swift) | `mobile/ios/Sources/LensMateBLE/GATTProfile.swift` | Compiled and XCTest-tested in macOS CI; no real radio verification |
| CoreBluetooth central | `mobile/ios/Sources/LensMateBLE/CoreBluetoothGlassesLink.swift` | Compiled in the iOS Simulator target; session authenticator injected; physical pairing and radio behavior not verified |
| Protocol codec/session crypto on firmware and iOS | `mobile/ios/Sources/LensMateCore/ProtocolCodec.swift`, `mobile/ios/Sources/LensMateSecurity/` | Implemented and covered by JS reference vectors/XCTest; not proven over a real BLE link |

Open decisions that block a working link, in order: pairing-mode gesture and confirmation UX
(owner), identity-key storage on glasses (security), NimBLE privacy/bonded-only advertising
behaviour (bench), negotiated MTU/PHY/interval and chunk/ack tuning (bench), crypto timing on
ESP32-S3 (bench), iOS background-mode need (device test), Wi-Fi burst keep/drop (bench).

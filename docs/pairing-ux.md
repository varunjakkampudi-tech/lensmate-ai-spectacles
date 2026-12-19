# Pairing UX: DECIDED

Status: **DECIDED 2026-12-18 (D1–D5 below).** Under the owner's decision-delegation
instruction, Muse decided D1–D5 using the recommended defaults; these are approved product
behaviour, not pending owner questions. Only hardware spending and physical acceptance surface
to the owner. The policy boundary, physical-gesture classifier, digit-asset manifest/player,
pairing-flow coordinator, and the phone-side `pairing_confirmation` protocol signal (type 20,
attempt-bound, code never sent) are implemented and host-tested and wired in `app_main`.
The phone-side sender now exists in JS (`protocol/src/pairing-sender.mjs`) and iOS
(`PhonePairingSender` + Theme A repeat button): it sends only from an explicit owner
decision, never automatically. D3 repeat transport is `pairing_repeat_request` (type 21,
bootstrap v1, digest-bound, max 2 requests/attempt = 3 plays total, ≥1 s apart, inside
the window); the glasses replay digits on the private speaker only. Still true: no
recorded digit assets exist yet, nothing has run on hardware, no radio has paired, and
the Swift code is compiled/tested in macOS CI but is not device-verified. Pairing still cannot complete end-to-end until production digit assets are installed and hardware is tested.

Context: the glasses have no display and no keyboard, so BLE pairing is Just Works LE Secure
Connections — encrypted, but with no man-in-the-middle authentication at the BLE layer
([`ble-gatt.md`](ble-gatt.md)). Owner confirmation of the protocol identity is therefore the actual
MITM check and a release blocker ([`security.md`](security.md)). The confirmation value already
exists: an 8-digit code derived from both identity fingerprints and both ephemeral keys
(`protocol/src/session.mjs`). This document decides only how a human compares it with display-less
glasses.

## Recommendation (summary)

1. Owner opens a **60-second, single-attempt** pairing window with a deliberate physical gesture on
   the glasses while disconnected. No radio event can open it.
2. Phone connects, bonds, and exchanges identity keys over the encrypted link. The phone **displays**
   the 8-digit code grouped as `1234 5678`.
3. Glasses **speak the code through the private glasses speaker only** — never the phone speaker —
   grouped the same way, with a repeat on request inside the window.
4. Owner compares. **Short press** on the glasses = codes match, accept. **Long press** = reject.
   The phone also needs an explicit "codes match" confirmation. Both are required, inside the
   window.
5. Mismatch, reject, timeout, or a second attempt in the window aborts pairing, **deletes any bond
   just created**, disconnects, and counts toward exponential lockout. Never warn-and-continue.

## Gesture and digit-asset structure (implemented; D1–D5 DECIDED)

Structure pieces under the policy above, host-tested and wired through
`lm_pairing_flow` into `app_main`:

- **Gesture state machine** (`lm_pairing_gesture.h`): consumes classified
  button events (`button.h`) plus live context and emits the physical-hold
  token only for a completed deliberate gesture while disconnected, unbonded,
  and not locked out. All three D1 candidates are implemented behind config
  (extra-long default, long, triple-short with gap/total timeouts) so the
  D1 is DECIDED as extra-long; the other candidates stay behind config
  only as testable alternatives, not product options. Connected context
  refuses and resets any partial sequence (extra-long while connected means
  video, never pairing); lockout refuses; after emitting, the machine latches
  for the 60 s window so a held/repeated gesture cannot re-open or extend it.
  `lm_pairing_gesture_try_open` derives lockout from the policy module itself
  and the policy re-checks everything independently — two layers, either of
  which alone keeps the window shut. Mic mute does not gate pairing (speaker,
  not microphone).
- **Digit asset manifest + player** (`lm_digit_assets.h`): the format recorded
  digits will land in. Raw s16le PCM, 16 kHz mono (the pipeline format, no
  on-device decode/resample), exactly digits 0–9 once each, per-digit duration
  bounds, and a SHA-256 per digit verified through an injected hash op before
  playback — a corrupt or swapped asset set fails closed instead of speaking
  wrong digits and voiding the comparison. The player is an
  `lm_digit_prompt_sink_fn`: it re-samples the route before every token and
  refuses anything but the private glasses route with the sinks untouched (no
  phone-speaker value exists to fall back to), enqueues whole 20 ms frames
  (final frame zero-padded), and honours group/end pacing through a pause op.
  **No audio assets are generated or bundled**; recording them, the prompt
  volume cap, and leakage measurement are bench work. Nothing in this path logs
  digits — the playback order is code-equivalent.

### Decisions D1–D5: DECIDED 2026-12-18

| Decision | DECIDED | Rationale (short) |
|---|---|---|
| D1 open-window gesture | Extra-long press (≥1.5 s) while disconnected | Deliberate, pocket-resistant, free while disconnected (video needs a session), already classified by `button.h`; sequence is harder to remember/explain |
| D2 accept/reject mapping | Short = accept, long = reject, extra-long ignored | Matches ask/stop habit; explicit reject kills a suspicious attempt immediately; held D1 gesture cannot double as accept |
| D3 repeating the spoken code | Phone app repeat button, max 3 plays total per attempt, same window | Owner is already looking at the phone; no new glasses gesture to confuse with accept/reject; cap bounds speaker leakage; auto-double-play leaks for everyone |
| D4 lockout limits | 2 free failures, then 60 s doubling to 15 min cap | Honest mis-hears are likely early; still bounds radio-range attempts to a handful per hour; lockout-from-first punishes the owner, fixed 5 min is cruder |
| D5 alternatives to spoken code | Spoken code only for v1; QR/label, display entry, BLE passkey/numeric-comparison, fingerprint-only all rejected | Each alternative either proves packaging not the radio peer, needs hardware the glasses lack, or gives the owner nothing to compare (detail below) |

App copy may now promise the D1 gesture and D2 mapping. Bench work may tune
timings/pacing/volume and revisit numbers with measurements; it does not
re-open D1–D5 without new evidence.
product behaviour, and the app copy must not promise a gesture.

## Why speaking the code is safe enough

The code is not a secret and knowing it grants nothing: it is single-attempt, expires with the
window, and only proves the two devices derived the same value from the same keys. A man in the
middle produces two different codes on the two legs; the owner comparing spoken vs displayed digits
is what detects that. Someone overhearing the spoken code cannot use it to pair their own device,
because acceptance also needs the physical button press on the glasses and the confirmation in the
owner's phone app within the same 60 seconds.

Residual risks, stated plainly:

- **Speaker leakage.** The glasses speaker is private by design but not silent to a quiet room.
  Mitigation: speak at the capped prompt volume, group digits for one listen, repeat only on
  request. TODO(bench): measure leakage at 1 m in a quiet room before claiming privacy.
- **Owner compares carelessly.** Eight digits is a real comparison burden. Grouping (`1234 5678`),
  speaking slowly, and allowing repeats reduce mis-hearing; nothing removes the need for the owner
  to actually check. If the owner taps accept without comparing, the MITM check is void — the app
  copy must say so in plain words.
- **Denial of service.** Anyone in radio range during an open window can burn the single attempt.
  The window is owner-opened and short, and lockout (below) bounds repeated abuse, but a determined
  neighbour can still delay pairing. That is accepted for v1; pairing at home is the practical
  advice.

## Flow in detail

| Step | Glasses | Phone app | Boundary (`lm_pairing.h`) |
|---|---|---|---|
| Open window | Extra-long press while disconnected (D1); short private prompt tone/voice "pairing" | Shows "put glasses in pairing mode" instructions | `lm_pairing_gesture_try_open` classifies the physical gesture (disconnected + unbonded + not locked out) into the token `lm_pairing_open_window` re-checks; 60 s deadline |
| Connect + bond | Advertise connectably for pairing only; single connection | Scan by service UUID, owner selects glasses, iOS system pairing prompt | Radio glue in `app_main`; window deadline keeps running |
| Identity exchange | `pairing_request/response`, derive code | Same derivation, display `1234 5678` | Protocol layer; code handed to `lm_pairing_begin_attempt` (single attempt) |
| Speak code | Speak grouped digits via glasses speaker; repeat via phone button, max 3 plays (D3 DECIDED) | "Listen to the glasses and compare" | `lm_digit_prompt_play` + `lm_digit_assets_player_sink` — private route re-sampled per token, live window only, validated assets only |
| Confirm | Short press = match, long press = reject (D2) | Owner taps "codes match" or "doesn't match" | `lm_pairing_button` + `lm_pairing_phone_confirm` — both required |
| Accept | Persist peer identity, close window, private "paired" prompt | Persist glasses identity, proceed to session auth | `ACCEPTED` action, then `lm_pairing_complete` zeroizes the code |
| Abort | Delete bond just created, disconnect, stop speech, close window | Show plain failure + retry guidance | `DELETE_BOND \| DISCONNECT \| STOP_SPEECH \| CLOSE_WINDOW` actions |

Timeout handling: the 60 s covers the whole flow from gesture to both confirmations. An unused
window expiring is not a failure (owner changed their mind). A pending attempt expiring is a
failure. The app should show a countdown so expiry is not a surprise; the glasses give a private
"pairing timed out" prompt if the speaker path is available.

Lockout (D4 DECIDED): failures 1–2 just close the window; from failure 3, pairing locks out for 60 s,
doubling per further failure (120 s, 240 s, …) capped at 15 min. A successful pairing resets the
count. The failure count and lockout remaining persist with the identity record
(record v2, explicit v1 migration, never silent plaintext); a reboot reapplies the
full persisted lockout remaining, so power-cycling cannot shorten it. Persistence
failure disables pairing rather than falling back to RAM-only lockout.

## Decisions (DECIDED 2026-12-18)

### D1. Open-window gesture — DECIDED: extra-long press while disconnected

Options considered: (a) extra-long press (≥1.5 s) while disconnected — **DECIDED**; (b) long press while
disconnected; (c) a press sequence (e.g. three short presses).

Extra-long already means video while connected, but while disconnected capture is refused anyway,
so the gesture is free in exactly the state pairing needs. It is hard to trigger in a pocket
compared with a short press, needs no new hardware, and `button.h` already classifies it. Risk: an
owner who extra-long-presses expecting video while disconnected opens pairing instead — mitigated
by the private "pairing" prompt and the 60 s self-close. A sequence (c) is more pocket-proof but
harder to remember and to explain in the app.

### D2. Accept / reject mapping — DECIDED: short = accept, long = reject

Options considered: (a) short = accept, long = reject — **DECIDED**; (b) long = accept, short = reject;
(c) short = accept, any other input or timeout = reject (no explicit reject).

Short-accept matches the ask/stop-speech short-press habit. Explicit long-reject (a) lets the owner
kill a suspicious attempt immediately instead of waiting out the window, which matters if the codes
clearly differ. Extra-long is deliberately ignored during confirmation so the held open-window
gesture cannot double as acceptance.

### D3. Repeating the spoken code — DECIDED: phone repeat button, max 3 plays total

Options considered: (a) phone app "repeat" button re-triggers speech — **DECIDED** (cap:
`LM_DIGIT_PROMPT_MAX_PLAYS` = 3 total including the initial play, enforced in
`lm_digit_prompt_play`, exposed as `lm_pairing_flow_repeat_code`); (b) glasses button
gesture repeats; (c) speak twice automatically, then stop.

The owner is already looking at the phone to compare; a repeat button there needs no new glasses
gesture and cannot be confused with accept/reject. Repeats stay inside the same single attempt and
the same 60 s window; they do not extend it. Speaking twice by default (c) doubles leakage for
every pairing to help the minority who mis-hear.

### D4. Lockout limits — DECIDED: 2 free failures, then 60 s doubling to 15 min

Options considered: (a) 2 free failures, then 60 s doubling to 15 min — **DECIDED, as coded**; (b) lockout
from the first failure; (c) fixed 5 min after 3 failures.

Honest mistakes (mis-heard digit, slow comparison) are likely in early use; two free retries keep
the owner from being punished while still bounding an attacker's attempt rate to a handful per
hour. Bench: revisit numbers after watching real pairing attempts; they are decided defaults,
not measurements.

### D5. Alternatives to spoken code — DECIDED: spoken code only for v1

- **QR code / printed label with the device:** proves possession of the packaging, not that this
  radio peer is the glasses in hand; a photographed label pairs a stranger's device. Could be a
  future factory-provisioning aid, not the confirmation.
- **Code entry on the phone from a glasses display:** there is no display.
- **BLE passkey entry / numeric comparison at the BLE layer:** needs display or keyboard IO
  capability the glasses do not have; claiming it would be false. Just Works + protocol
  confirmation is the honest design.
- **Fingerprint comparison in the app only:** the owner has nothing on the glasses side to compare
  against, so it detects nothing.

## Accessibility and failure copy

- Hearing the code is required in this design. For an owner who cannot, there is currently **no
  equivalent confirmation path** — DECIDED as a known v1 gap, not a solved problem and not a
  pending D1–D5 item. Haptic digit patterns need a motor (hardware spending — surfaces to the
  owner); a trusted second person comparing is the interim workaround. Do not ship an
  accessibility claim without an equivalent path.
- Noisy environments: repeat (D3) plus grouped digits; if it still cannot be heard, abort and pair
  somewhere quieter — never fall back to the phone speaker, and never skip comparison.
- App copy must distinguish: codes differ (possible attack — do not retry immediately in the same
  place), timed out (retry), locked out (wait, with remaining time), and bond deleted after abort
  (including the iOS Settings forget step, since apps cannot delete the system bond —
  [`ble-gatt.md`](ble-gatt.md)).

## What is implemented vs not

Implemented and host-tested: window gating, single attempt, code format/grouping, private-route-only
spoken digits with the D3 repeat cap, D1 extra-long gesture, D2 button accept/reject, dual
confirmation including the attempt-bound `pairing_confirmation` phone signal (type 20; wrong
attempt/expired/replay/duplicate/rejection all abort; the 8-digit code is never sent), timeout,
abort actions, D4 exponential lockout, code zeroization (`lm_pairing.c`, `lm_digit_prompt.c`,
`lm_protocol.c`), the physical-gesture classifier with timeout/latch/lockout refusal
(`lm_pairing_gesture.c`), digit-asset manifest validation plus the private-route-only asset
player (`lm_digit_assets.c`), and the `lm_pairing_flow` coordinator wired into `app_main`,
including host tests from gesture through dual confirmation to the one-shot auth gate.

Not implemented: recorded digit assets themselves (none exist; the player refuses without a
validated manifest, so the gesture refuses before opening), phone app sender/UI and countdown
(including the D3 repeat-button transport; the glasses-side repeat policy/API is implemented),
identity persistence on accept, lockout persistence across reboot, and every bench item above.
D1–D5 are DECIDED and are not on this list. Acceptance remains the physical check in
[`acceptance.md`](acceptance.md): pair the spectacles, reject unpaired/replayed senders, disconnect
ends capture and speech.

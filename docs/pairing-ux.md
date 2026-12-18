# Pairing UX: owner decision needed

Status: **decision needed from the owner.** The policy boundary is implemented and host-tested
(`firmware/components/lm_core/include/lm_pairing.h`); the gesture and button mapping below are the
recommended defaults coded into that boundary, not approved product behaviour. Nothing here has run
on hardware, no radio has paired, and the flow is not wired into `app_main`, the radio, or the iOS
app yet.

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
| Open window | Extra-long press while disconnected (D1); short private prompt tone/voice "pairing" | Shows "put glasses in pairing mode" instructions | `lm_pairing_open_window` — gesture + not bonded + not locked out, 60 s deadline |
| Connect + bond | Advertise connectably for pairing only; single connection | Scan by service UUID, owner selects glasses, iOS system pairing prompt | Radio glue (not yet wired); window deadline keeps running |
| Identity exchange | `pairing_request/response`, derive code | Same derivation, display `1234 5678` | Protocol layer; code handed to `lm_pairing_begin_attempt` (single attempt) |
| Speak code | Speak grouped digits via glasses speaker; repeat on short-press-and-hold? (D3) | "Listen to the glasses and compare" | `lm_pairing_spoken_digits` — private route only, live window only |
| Confirm | Short press = match, long press = reject (D2) | Owner taps "codes match" or "doesn't match" | `lm_pairing_button` + `lm_pairing_phone_confirm` — both required |
| Accept | Persist peer identity, close window, private "paired" prompt | Persist glasses identity, proceed to session auth | `ACCEPTED` action, then `lm_pairing_complete` zeroizes the code |
| Abort | Delete bond just created, disconnect, stop speech, close window | Show plain failure + retry guidance | `DELETE_BOND \| DISCONNECT \| STOP_SPEECH \| CLOSE_WINDOW` actions |

Timeout handling: the 60 s covers the whole flow from gesture to both confirmations. An unused
window expiring is not a failure (owner changed their mind). A pending attempt expiring is a
failure. The app should show a countdown so expiry is not a surprise; the glasses give a private
"pairing timed out" prompt if the speaker path is available.

Lockout (D4): failures 1–2 just close the window; from failure 3, pairing locks out for 60 s,
doubling per further failure (120 s, 240 s, …) capped at 15 min. A successful pairing resets the
count. The lockout survives only in RAM in the current boundary — TODO(security): decide whether it
must persist across reboot (an attacker with physical access can power-cycle; one without cannot).
Recommendation: persist the failure count with the identity record once identity storage lands,
because the whole point is bounding radio-range attempts over time.

## Decisions for the owner

### D1. Open-window gesture

Options: (a) extra-long press (≥1.5 s) while disconnected — **recommended**; (b) long press while
disconnected; (c) a press sequence (e.g. three short presses).

Extra-long already means video while connected, but while disconnected capture is refused anyway,
so the gesture is free in exactly the state pairing needs. It is hard to trigger in a pocket
compared with a short press, needs no new hardware, and `button.h` already classifies it. Risk: an
owner who extra-long-presses expecting video while disconnected opens pairing instead — mitigated
by the private "pairing" prompt and the 60 s self-close. A sequence (c) is more pocket-proof but
harder to remember and to explain in the app.

### D2. Accept / reject mapping

Options: (a) short = accept, long = reject — **recommended**; (b) long = accept, short = reject;
(c) short = accept, any other input or timeout = reject (no explicit reject).

Short-accept matches the ask/stop-speech short-press habit. Explicit long-reject (a) lets the owner
kill a suspicious attempt immediately instead of waiting out the window, which matters if the codes
clearly differ. Extra-long is deliberately ignored during confirmation so the held open-window
gesture cannot double as acceptance.

### D3. Repeating the spoken code

Options: (a) phone app "repeat" button re-triggers speech — **recommended**; (b) glasses button
gesture repeats; (c) speak twice automatically, then stop.

The owner is already looking at the phone to compare; a repeat button there needs no new glasses
gesture and cannot be confused with accept/reject. Repeats stay inside the same single attempt and
the same 60 s window; they do not extend it. Speaking twice by default (c) doubles leakage for
every pairing to help the minority who mis-hear.

### D4. Lockout limits

Options: (a) 2 free failures, then 60 s doubling to 15 min — **recommended, as coded**; (b) lockout
from the first failure; (c) fixed 5 min after 3 failures.

Honest mistakes (mis-heard digit, slow comparison) are likely in early use; two free retries keep
the owner from being punished while still bounding an attacker's attempt rate to a handful per
hour. TODO(bench): revisit after watching real pairing attempts; these numbers are proposals, not
measurements.

### D5. Alternatives to spoken code — rejected for v1, recorded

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
  equivalent confirmation path** — this is a known v1 gap, not a solved problem. Options needing
  owner input before any claim: haptic digit patterns (no motor in the current BOM), or a trusted
  second person comparing. Do not ship an accessibility claim without one.
- Noisy environments: repeat (D3) plus grouped digits; if it still cannot be heard, abort and pair
  somewhere quieter — never fall back to the phone speaker, and never skip comparison.
- App copy must distinguish: codes differ (possible attack — do not retry immediately in the same
  place), timed out (retry), locked out (wait, with remaining time), and bond deleted after abort
  (including the iOS Settings forget step, since apps cannot delete the system bond —
  [`ble-gatt.md`](ble-gatt.md)).

## What is implemented vs not

Implemented and host-tested: window gating, single attempt, code format/grouping, private-route-only
spoken digits, button accept/reject, dual confirmation, timeout, abort actions, exponential
lockout, code zeroization (`lm_pairing.c`, `firmware/host-tests/test_boundaries.c`).

Not implemented: radio/bond glue executing the action flags, speech synthesis or recorded digit
prompts, app UI and countdown, identity persistence on accept, lockout persistence across reboot,
and every bench item above. Acceptance remains the physical check in
[`acceptance.md`](acceptance.md): pair the spectacles, reject unpaired/replayed senders, disconnect
ends capture and speech.

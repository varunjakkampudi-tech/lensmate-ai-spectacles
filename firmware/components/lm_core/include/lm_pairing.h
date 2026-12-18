#ifndef LM_PAIRING_H
#define LM_PAIRING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "button.h"
#include "lm_audio_task.h"
#include "lm_err.h"

/*
 * Pairing-window boundary: pure policy for the physically gated,
 * time-boxed first-pairing confirmation. UX rationale and the
 * DECIDED D1-D5 choices (2026-12-18) are in docs/pairing-ux.md;
 * transport/crypto
 * context is docs/ble-gatt.md (Just Works LESC bonding is encrypted
 * but unauthenticated, so this owner confirmation is the MITM check)
 * and protocol/src/session.mjs (8-digit code derivation — this
 * module never derives or logs the code, it only gates its use).
 *
 * Rules enforced here, fail-closed:
 *   - The window opens only on a deliberate physical gesture while
 *     no bonded session is active, lasts 60 s, and admits exactly
 *     one attempt. A second attempt in one window aborts pairing.
 *   - The 8-digit code may be spoken only through the private
 *     glasses speaker (lm_audio_route_t has no phone-speaker value)
 *     and only while confirmation is pending. The code is not a
 *     secret — a MITM yields different codes on each leg, which the
 *     comparison detects — but it is still zeroized on every exit.
 *   - Acceptance needs BOTH the glasses button accept and the phone
 *     confirming the codes match, inside the window. Either side
 *     rejecting, a mismatch, or timeout aborts: caller must delete
 *     any bond just created and disconnect (action flags below).
 *   - Repeated failures lock pairing out with exponential backoff
 *     so the glasses never sit in open pairing mode. A successful
 *     pairing resets the failure count. The count/lockout are
 *     persisted with the identity record (lm_identity_store.h) and
 *     restored at boot via lm_pairing_restore_failures(), so a
 *     reboot never resets the backoff.
 *
 * This module owns no radio, bond storage, identity keys, or speech
 * synthesis. It returns action flags; lm_pairing_flow/app_main
 * execute them. Gesture/button mapping is DECIDED D1/D2
 * (docs/pairing-ux.md).
 */

#define LM_PAIRING_WINDOW_MS 60000u
#define LM_PAIRING_CODE_DIGITS 8u
/* DECIDED D4 (2026-12-18): failures 1-2 free (window closes, retry
 * with a fresh gesture); from failure 3 lockout doubles per failure
 * from 60 s, capped at 15 min. Bench may tune, not re-decide. */
#define LM_PAIRING_LOCKOUT_AFTER_FAILURES 3u
#define LM_PAIRING_LOCKOUT_BASE_MS 60000u
#define LM_PAIRING_LOCKOUT_MAX_MS (15u * 60000u)

/* The only way in: a deliberate physical gesture. DECIDED D1
 * mapping is extra-long press while disconnected;
 * the caller classifies the press (button.h) and passes this token
 * only for that gesture in that context, so a remote/radio event
 * can never open the window. */
typedef enum {
    LM_PAIRING_GESTURE_NONE = 0,
    LM_PAIRING_GESTURE_PHYSICAL_HOLD
} lm_pairing_gesture_t;

typedef enum {
    LM_PAIRING_IDLE = 0,
    LM_PAIRING_WINDOW_OPEN,       /* awaiting the one attempt */
    LM_PAIRING_AWAITING_CONFIRM,  /* code set; owner comparing */
    LM_PAIRING_ACCEPTED,          /* both sides confirmed in time */
    LM_PAIRING_LOCKED_OUT
} lm_pairing_state_t;

/* Caller duties returned as a bitmask. DELETE_BOND + DISCONNECT on
 * every abort path is mandatory, never warn-and-continue
 * (docs/ble-gatt.md). */
enum {
    LM_PAIRING_ACTION_NONE = 0,
    LM_PAIRING_ACTION_OPEN_WINDOW = 1u << 0,  /* advertise for pairing */
    LM_PAIRING_ACTION_CLOSE_WINDOW = 1u << 1, /* stop pairing advertising */
    LM_PAIRING_ACTION_SPEAK_CODE = 1u << 2,   /* private speaker only */
    LM_PAIRING_ACTION_STOP_SPEECH = 1u << 3,  /* stop prompt playback */
    LM_PAIRING_ACTION_DELETE_BOND = 1u << 4,  /* drop bond just created */
    LM_PAIRING_ACTION_DISCONNECT = 1u << 5,
    LM_PAIRING_ACTION_ACCEPTED = 1u << 6      /* persist peer identity */
};

typedef struct {
    lm_pairing_state_t state;
    uint32_t deadline_ms;      /* window expiry (monotonic clock) */
    uint32_t lockout_until_ms;
    uint32_t consecutive_failures;
    uint32_t attempt_id;       /* increments per attempt; never reused */
    bool glasses_accepted;
    bool phone_confirmed;
    char code[LM_PAIRING_CODE_DIGITS + 1]; /* zeroized on every exit */
} lm_pairing_t;

void lm_pairing_init(lm_pairing_t *pairing);

/*
 * Open the 60 s window. Refuses without the physical gesture, while
 * a bonded session is active, while already open/confirming, or
 * during lockout. On success *actions_out has OPEN_WINDOW.
 */
lm_err_t lm_pairing_open_window(lm_pairing_t *pairing,
                                lm_pairing_gesture_t gesture,
                                bool bonded_session_active, uint32_t now_ms,
                                uint32_t *actions_out);

/*
 * Register the single attempt's confirmation code (derived by the
 * protocol layer from both fingerprints + ephemerals). A second
 * attempt in the same window, a malformed code, or an expired
 * window aborts pairing with failure accounting. On success the
 * caller speaks the code via lm_pairing_spoken_digits().
 */
lm_err_t lm_pairing_begin_attempt(lm_pairing_t *pairing, const char *code,
                                  uint32_t now_ms, uint32_t *actions_out);

/*
 * Digits to speak, in order, for the glasses prompt. Refuses unless
 * confirmation is pending, the window is live, and route is the
 * private glasses speaker — the code is never spoken through the
 * phone. Repeat requests inside the window are allowed (noisy
 * room); each repeat is the same single attempt, not a new one.
 */
lm_err_t lm_pairing_spoken_digits(const lm_pairing_t *pairing,
                                  lm_audio_route_t route, uint32_t now_ms,
                                  uint8_t digits_out[LM_PAIRING_CODE_DIGITS]);

/*
 * Glasses button during confirmation. DECIDED D2 mapping:
 * SHORT = codes match, accept; LONG = reject/abort;
 * EXTRA_LONG is ignored (it is the open-window gesture, and a held
 * button must not double as acceptance). Outside confirmation the
 * button does nothing here.
 */
lm_err_t lm_pairing_button(lm_pairing_t *pairing, lm_button_event_t event,
                           uint32_t now_ms, uint32_t *actions_out);

/* Phone-side result: owner compared the displayed code with the
 * spoken code. codes_match=false aborts with failure accounting. */
lm_err_t lm_pairing_phone_confirm(lm_pairing_t *pairing, bool codes_match,
                                  uint32_t now_ms, uint32_t *actions_out);

/*
 * Time-driven transitions: window expiry (no attempt = no failure;
 * pending attempt = failure), lockout expiry. Call regularly;
 * returns action flags for the caller to execute.
 */
uint32_t lm_pairing_poll(lm_pairing_t *pairing, uint32_t now_ms);

/* Abort from any state (disconnect, cancel, error). A pending
 * attempt counts as a failure; an idle/open window does not.
 * Always returns CLOSE_WINDOW | STOP_SPEECH | DELETE_BOND |
 * DISCONNECT when an attempt was pending. */
uint32_t lm_pairing_abort(lm_pairing_t *pairing, uint32_t now_ms);

/* After ACCEPTED and the caller has persisted the peer identity:
 * zeroize the code and return to IDLE. Refused in other states. */
lm_err_t lm_pairing_complete(lm_pairing_t *pairing);

/* Consecutive failure count (persist this with the lockout
 * remaining; a successful pairing resets it to 0). */
uint32_t lm_pairing_failure_count(const lm_pairing_t *pairing);

/*
 * Restore persisted failure accounting at boot (identity record).
 * Only in IDLE/LOCKED_OUT, before any window opens. A non-zero
 * lockout_remaining_ms applies in full from now_ms, so rebooting
 * can never shorten a lockout; the caller persists the served
 * state (remaining 0, count preserved) once it expires. Refuses a
 * remaining value above the lockout cap (corrupt record).
 */
lm_err_t lm_pairing_restore_failures(lm_pairing_t *pairing,
                                     uint32_t failure_count,
                                     uint32_t lockout_remaining_ms,
                                     uint32_t now_ms);

/* Milliseconds of lockout remaining at now_ms (0 = may open). */
uint32_t lm_pairing_lockout_remaining_ms(const lm_pairing_t *pairing,
                                         uint32_t now_ms);

/* Lockout duration for a failure count (pure; host-tested). */
uint32_t lm_pairing_lockout_ms_for_failures(uint32_t consecutive_failures);

/* Exactly 8 ASCII digits. Leading zeros are significant. */
bool lm_pairing_code_is_valid(const char *code);

/* "12345678" -> "1234 5678" for grouped display/speech pacing.
 * out must hold 10 bytes. False on a malformed code. */
bool lm_pairing_format_grouped(const char *code, char out[10]);

#endif /* LM_PAIRING_H */

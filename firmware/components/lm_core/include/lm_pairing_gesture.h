#ifndef LM_PAIRING_GESTURE_H
#define LM_PAIRING_GESTURE_H

#include <stdbool.h>
#include <stdint.h>

#include "button.h"
#include "lm_err.h"
#include "lm_pairing.h"

/*
 * Physical pairing-window gesture state machine (docs/pairing-ux.md).
 *
 * lm_pairing.h owns window policy (60 s, single attempt, lockout) but
 * takes the gesture as a caller-supplied token. This module is the
 * missing classifier that earns that token: it consumes classified
 * button events (button.h) plus live context and emits
 * LM_PAIRING_GESTURE_PHYSICAL_HOLD only for a deliberate physical
 * gesture performed while disconnected, unbonded, and not locked out.
 * No radio/phone event type exists in its input, so nothing remote
 * can open the window through here.
 *
 * The gesture mapping itself is owner decision D1 in
 * docs/pairing-ux.md and is still PENDING. All three candidate
 * mappings are implemented behind config so the decision, when made,
 * is a config change rather than new logic; the default is the
 * recommended extra-long press. Nothing here is wired into app_main
 * yet, and selecting a mapping in code does not approve it.
 *
 * Fail-closed rules:
 *   - Connected or bonded-session-active context refuses and resets
 *     any partial sequence (extra-long while connected means video;
 *     it must never also mean pairing).
 *   - Lockout context refuses and resets; the window policy in
 *     lm_pairing independently refuses during lockout, so this is a
 *     second layer, not the only one.
 *   - A partial triple-press sequence times out (poll or next event)
 *     and any non-matching press resets it. Pocket presses spaced
 *     out over time cannot accumulate into an opening.
 *   - After emitting, the machine latches for the window duration:
 *     a held/repeated gesture cannot re-open or extend the window.
 *     The latch clears on poll after LM_PAIRING_WINDOW_MS, or early
 *     via lm_pairing_gesture_reset() when the caller closes the
 *     window (accept/abort/timeout).
 *   - Mic mute does not gate pairing: pairing uses the speaker, not
 *     the microphone. Mute policy stays with capture (lm_audio_task).
 *
 * Pure logic, no allocation, no logging. Monotonic millisecond clock
 * supplied by the caller; wraparound handled by unsigned math.
 */

typedef enum {
    /* D1(a), recommended, default: extra-long press (>= 1.5 s,
     * button.h) while disconnected. Fires while held. */
    LM_PAIRING_GESTURE_KIND_EXTRA_LONG = 0,
    /* D1(b): long press (600 ms..1.5 s) while disconnected. */
    LM_PAIRING_GESTURE_KIND_LONG,
    /* D1(c): three short presses, each gap and the total span
     * bounded below. Most pocket-proof, hardest to remember. */
    LM_PAIRING_GESTURE_KIND_TRIPLE_SHORT
} lm_pairing_gesture_kind_t;

/* Triple-short bounds. TODO(owner/bench): tune with real users if D1
 * selects this mapping; proposals, not measurements. */
#define LM_PAIRING_GESTURE_TRIPLE_COUNT 3u
#define LM_PAIRING_GESTURE_TRIPLE_GAP_MS 1500u
#define LM_PAIRING_GESTURE_TRIPLE_TOTAL_MS 2500u

typedef enum {
    LM_PAIRING_GESTURE_STATE_IDLE = 0,
    LM_PAIRING_GESTURE_STATE_COUNTING, /* partial triple sequence */
    LM_PAIRING_GESTURE_STATE_LATCHED   /* emitted; window running */
} lm_pairing_gesture_state_t;

/* Live levels sampled by the caller at event time. Boot/unknown must
 * be fail-closed: connected=true or locked_out=true until proven
 * otherwise, so a gesture during boot uncertainty opens nothing. */
typedef struct {
    bool connected;             /* any radio link up */
    bool bonded_session_active; /* paired session exists/active */
    bool locked_out;            /* lm_pairing lockout remaining > 0 */
} lm_pairing_gesture_context_t;

typedef struct {
    lm_pairing_gesture_kind_t kind;
    lm_pairing_gesture_state_t state;
    uint32_t sequence_start_ms; /* first press of a triple sequence */
    uint32_t last_press_ms;
    uint32_t presses;           /* counted shorts in sequence */
    uint32_t latched_until_ms;  /* latch expiry (window duration) */
} lm_pairing_gesture_machine_t;

/* Default config is the D1(a) recommendation, still pending owner
 * approval. An out-of-range kind fails closed to a machine that
 * never emits (state stays IDLE, feed returns NONE). */
void lm_pairing_gesture_init(lm_pairing_gesture_machine_t *gesture,
                             lm_pairing_gesture_kind_t kind);

/*
 * Feed one classified button event. Returns
 * LM_PAIRING_GESTURE_PHYSICAL_HOLD exactly once per completed
 * gesture in a permissive context, LM_PAIRING_GESTURE_NONE
 * otherwise. The caller passes a returned token to
 * lm_pairing_open_window / lm_digit_prompt_open_window, which
 * re-checks window/lockout policy independently.
 */
lm_pairing_gesture_t lm_pairing_gesture_feed(
    lm_pairing_gesture_machine_t *gesture, lm_button_event_t event,
    const lm_pairing_gesture_context_t *context, uint32_t now_ms);

/* Time-driven transitions: partial-sequence timeout, latch expiry. */
void lm_pairing_gesture_poll(lm_pairing_gesture_machine_t *gesture,
                             uint32_t now_ms);

/* Caller closed the window (accept/abort/timeout): clear latch and
 * any partial sequence so a fresh deliberate gesture is required. */
void lm_pairing_gesture_reset(lm_pairing_gesture_machine_t *gesture);

/*
 * Convenience: feed + open the lm_pairing window in one step.
 * Lockout context is derived from the pairing policy itself, so the
 * two layers cannot disagree. On a completed gesture the window
 * opens for LM_PAIRING_WINDOW_MS and *actions_out carries
 * LM_PAIRING_ACTION_OPEN_WINDOW. No gesture / refused context /
 * lockout returns LM_ERR_INVALID with no window opened. The caller
 * still owns executing action flags (advertise, prompts).
 */
lm_err_t lm_pairing_gesture_try_open(lm_pairing_gesture_machine_t *gesture,
                                     lm_pairing_t *pairing,
                                     lm_button_event_t event,
                                     bool connected,
                                     bool bonded_session_active,
                                     uint32_t now_ms,
                                     uint32_t *actions_out);

#endif /* LM_PAIRING_GESTURE_H */

#ifndef LM_DIGIT_PROMPT_H
#define LM_DIGIT_PROMPT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "button.h"
#include "lm_audio_task.h"
#include "lm_err.h"
#include "lm_pairing.h"

/*
 * First-pairing digit-prompt structure: renders the 8-digit pairing
 * confirmation code (derived by the protocol layer; never derived,
 * logged, or displayed here) as a prompt-token sequence and delivers
 * it ONLY through the private glasses-audio boundary, gating the
 * auth challenge on owner dual confirmation. Policy underneath is
 * lm_pairing.h (60 s single-attempt window, lockout backoff, abort
 * actions); UX rationale and DECIDED D1-D5: docs/pairing-ux.md.
 * This module is what app_main's "pairing refused until private
 * digit-prompt audio exists" stub is waiting for structurally.
 *
 * Rules enforced here, fail-closed:
 *  - Delivery refuses any route other than
 *    LM_AUDIO_ROUTE_GLASSES_PRIVATE (the route enum has no
 *    phone-speaker value; any other value is refused, the sink is
 *    never called, and no fallback exists). The route and the live
 *    window are re-checked before every token, so a route/window
 *    change mid-sequence stops delivery and aborts the attempt.
 *  - Neither confirmation side counts until the full sequence has
 *    been delivered successfully at least once: the owner cannot
 *    confirm a code the glasses never spoke.
 *  - Plays are capped per attempt (initial + repeats) to bound
 *    speaker leakage; repeats stay in the same attempt/window and
 *    never extend it.
 *  - The code copy held by lm_pairing and the rendered sequence
 *    here are zeroized on every exit: accept-consumed, reject,
 *    mismatch, second attempt, timeout (poll), abort, sink failure.
 *  - The auth-challenge gate opens only after BOTH the glasses
 *    button accept and the phone confirmation, and is one-shot:
 *    lm_digit_prompt_consume_auth_gate() is the single point after
 *    which the caller may let the protocol send its auth challenge
 *    (lm_protocol_confirm_pairing(accept=true)) and pin the peer
 *    (lm_provisioning_pin_peer). Before that it must not.
 *
 * No TTS and no audio samples live here. The sink is the private
 * audio boundary: on device it will enqueue recorded digit prompts
 * into lm_audio_task LOCAL_PROMPT playback (explicit local grant +
 * private route). TODO(bench): recorded digit assets, prompt volume
 * cap, digit/group pacing below, speaker leakage at 1 m, and the
 * repeat cap are proposals to measure, not measurements
 * (docs/pairing-ux.md). Nothing here has run on hardware.
 */

/* DECIDED D3: initial play + phone-requested repeats, 3 total per
 * attempt, same window (pairing-ux.md). Bench may tune pacing. */
#define LM_DIGIT_PROMPT_MAX_PLAYS 3u
/* Minimum interval between plays (initial and D3 repeats), matching
 * the pairing_repeat_request wire bound: a too-soon repeat refuses
 * with the attempt unharmed and the sink untouched. */
#define LM_DIGIT_PROMPT_MIN_PLAY_INTERVAL_MS 1000u

/* Pacing hints carried on tokens for the sink. TODO(bench): tune
 * with the real speaker and real listeners; grouped 4+4 pacing
 * mirrors the phone display grouping. */
#define LM_DIGIT_PROMPT_DIGIT_GAP_MS 350u
#define LM_DIGIT_PROMPT_GROUP_PAUSE_MS 900u

typedef enum {
    LM_DIGIT_PROMPT_TOKEN_DIGIT = 0, /* speak digit (0-9) */
    LM_DIGIT_PROMPT_TOKEN_GROUP_PAUSE,
    LM_DIGIT_PROMPT_TOKEN_END
} lm_digit_prompt_token_kind_t;

typedef struct {
    lm_digit_prompt_token_kind_t kind;
    uint8_t digit;         /* 0-9 for DIGIT; 0xFF otherwise */
    uint16_t pause_after_ms;
} lm_digit_prompt_token_t;

/* 4 digits + group pause + 4 digits + end. Code-equivalent while
 * populated: zeroize after delivery (this module does; callers who
 * build one directly must too). */
#define LM_DIGIT_PROMPT_SEQUENCE_TOKENS (LM_PAIRING_CODE_DIGITS + 2u)

typedef struct {
    lm_digit_prompt_token_t tokens[LM_DIGIT_PROMPT_SEQUENCE_TOKENS];
    size_t count;
} lm_digit_prompt_sequence_t;

/* Build the grouped sequence from 8 digit values (0-9). Pure.
 * Refuses (and zeroizes *out) on any out-of-range digit. */
lm_err_t lm_digit_prompt_build_sequence(
    const uint8_t digits[LM_PAIRING_CODE_DIGITS],
    lm_digit_prompt_sequence_t *out);

void lm_digit_prompt_sequence_zeroize(lm_digit_prompt_sequence_t *seq);

/*
 * Private-audio sink: deliver one token to the glasses speaker
 * path. Called only with the private route verified and the window
 * live. Returning non-LM_OK aborts the attempt (fail closed).
 * The sink must not log digit tokens.
 */
typedef lm_err_t (*lm_digit_prompt_sink_fn)(
    void *ctx, const lm_digit_prompt_token_t *token);

typedef struct {
    lm_pairing_t pairing; /* window/attempt/lockout policy */
    lm_digit_prompt_sequence_t sequence; /* zeroized on every exit */
    uint32_t plays;          /* successful full deliveries, this attempt */
    uint32_t last_play_ms;   /* last successful play (interval bound) */
    bool delivered_once;     /* full sequence delivered >= once */
    bool auth_gate_open;     /* both sides confirmed, not yet consumed */
} lm_digit_prompt_t;

void lm_digit_prompt_init(lm_digit_prompt_t *prompt);

/* Window/attempt entry points delegate to lm_pairing (physical
 * gesture only, single attempt, 60 s). Action flags are
 * lm_pairing's; the caller executes them (advertise, delete bond,
 * disconnect, stop speech). */
lm_err_t lm_digit_prompt_open_window(lm_digit_prompt_t *prompt,
                                     lm_pairing_gesture_t gesture,
                                     bool bonded_session_active,
                                     uint32_t now_ms,
                                     uint32_t *actions_out);

/* Register the protocol-derived code for the single attempt. The
 * code is handed to lm_pairing and never logged or displayed by
 * this module. A second attempt aborts with failure accounting. */
lm_err_t lm_digit_prompt_begin_attempt(lm_digit_prompt_t *prompt,
                                       const char *code, uint32_t now_ms,
                                       uint32_t *actions_out);

/*
 * Deliver the grouped digit sequence through the private glasses
 * audio boundary. Refuses (sink untouched, attempt unharmed) when
 * route is not LM_AUDIO_ROUTE_GLASSES_PRIVATE, no attempt is
 * pending, the play cap is reached, or the sink is NULL. An
 * expired window or a sink failure aborts the attempt with failure
 * accounting and the usual DELETE_BOND|DISCONNECT|STOP_SPEECH|
 * CLOSE_WINDOW actions. On success *actions_out is SPEAK_CODE.
 */
lm_err_t lm_digit_prompt_play(lm_digit_prompt_t *prompt,
                              lm_audio_route_t route,
                              lm_digit_prompt_sink_fn sink, void *sink_ctx,
                              uint32_t now_ms, uint32_t *actions_out);

/* Glasses button (SHORT accept / LONG reject / EXTRA_LONG ignored)
 * and phone confirmation. Both refuse until delivered_once, both
 * must land inside the window, either rejecting aborts. When the
 * second side confirms, the auth gate opens (see consume). */
lm_err_t lm_digit_prompt_button(lm_digit_prompt_t *prompt,
                                lm_button_event_t event, uint32_t now_ms,
                                uint32_t *actions_out);
lm_err_t lm_digit_prompt_phone_confirm(lm_digit_prompt_t *prompt,
                                       bool codes_match, uint32_t now_ms,
                                       uint32_t *actions_out);

/* Time-driven transitions (window expiry = failure if an attempt
 * was pending; lockout expiry). Zeroizes on expiry. */
uint32_t lm_digit_prompt_poll(lm_digit_prompt_t *prompt, uint32_t now_ms);

/* Abort from any state (disconnect/cancel/error): zeroizes, counts
 * a pending attempt as a failure, returns caller action flags. */
uint32_t lm_digit_prompt_abort(lm_digit_prompt_t *prompt, uint32_t now_ms);

/* True only after dual confirmation and before consumption. The
 * protocol auth challenge must be withheld while this is false. */
bool lm_digit_prompt_auth_gate_open(const lm_digit_prompt_t *prompt);

/*
 * One-shot: consume the dual confirmation. Only then may the
 * caller confirm pairing to the protocol and pin the peer.
 * Zeroizes the code/sequence and returns the pairing policy to
 * IDLE. Refused (gate stays shut) in every other state.
 */
lm_err_t lm_digit_prompt_consume_auth_gate(lm_digit_prompt_t *prompt);

/* Lockout backoff remaining (0 = window may open) and the current
 * pairing state, for caller copy/telemetry without exposing code. */
/* Failure accounting passthrough for persistence (identity record):
 * restore at boot, read count + lockout remaining to persist. */
lm_err_t lm_digit_prompt_restore_failures(lm_digit_prompt_t *prompt,
                                          uint32_t failure_count,
                                          uint32_t lockout_remaining_ms,
                                          uint32_t now_ms);
uint32_t lm_digit_prompt_failure_count(const lm_digit_prompt_t *prompt);

uint32_t lm_digit_prompt_lockout_remaining_ms(
    const lm_digit_prompt_t *prompt, uint32_t now_ms);
lm_pairing_state_t lm_digit_prompt_state(const lm_digit_prompt_t *prompt);

#endif /* LM_DIGIT_PROMPT_H */

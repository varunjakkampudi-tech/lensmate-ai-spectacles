#include "lm_digit_prompt.h"

#include <string.h>

/* See lm_digit_prompt.h and docs/pairing-ux.md. Structure only:
 * no TTS, no samples, no logging of digits. The sink is the
 * private glasses-audio boundary. */

static void secure_zero(void *ptr, size_t len)
{
    if (ptr == NULL) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
}

void lm_digit_prompt_sequence_zeroize(lm_digit_prompt_sequence_t *seq)
{
    if (seq != NULL) {
        secure_zero(seq, sizeof(*seq));
    }
}

lm_err_t lm_digit_prompt_build_sequence(
    const uint8_t digits[LM_PAIRING_CODE_DIGITS],
    lm_digit_prompt_sequence_t *out)
{
    if (out == NULL) {
        return LM_ERR_INVALID;
    }
    lm_digit_prompt_sequence_zeroize(out);
    if (digits == NULL) {
        return LM_ERR_INVALID;
    }
    for (size_t i = 0; i < LM_PAIRING_CODE_DIGITS; i++) {
        if (digits[i] > 9u) {
            lm_digit_prompt_sequence_zeroize(out);
            return LM_ERR_INVALID;
        }
    }
    size_t n = 0;
    for (size_t i = 0; i < LM_PAIRING_CODE_DIGITS; i++) {
        if (i == LM_PAIRING_CODE_DIGITS / 2u) {
            out->tokens[n].kind = LM_DIGIT_PROMPT_TOKEN_GROUP_PAUSE;
            out->tokens[n].digit = 0xFFu;
            out->tokens[n].pause_after_ms = LM_DIGIT_PROMPT_GROUP_PAUSE_MS;
            n++;
        }
        out->tokens[n].kind = LM_DIGIT_PROMPT_TOKEN_DIGIT;
        out->tokens[n].digit = digits[i];
        out->tokens[n].pause_after_ms = LM_DIGIT_PROMPT_DIGIT_GAP_MS;
        n++;
    }
    out->tokens[n].kind = LM_DIGIT_PROMPT_TOKEN_END;
    out->tokens[n].digit = 0xFFu;
    out->tokens[n].pause_after_ms = 0;
    n++;
    out->count = n;
    return LM_OK;
}

/* Zeroize everything code-equivalent and reset per-attempt flags.
 * Lockout/failure accounting lives in lm_pairing and survives. */
static void clear_attempt(lm_digit_prompt_t *prompt)
{
    lm_digit_prompt_sequence_zeroize(&prompt->sequence);
    prompt->plays = 0;
    prompt->last_play_ms = 0;
    prompt->delivered_once = false;
    prompt->auth_gate_open = false;
}

void lm_digit_prompt_init(lm_digit_prompt_t *prompt)
{
    if (prompt != NULL) {
        memset(prompt, 0, sizeof(*prompt));
        lm_pairing_init(&prompt->pairing);
    }
}

lm_err_t lm_digit_prompt_open_window(lm_digit_prompt_t *prompt,
                                     lm_pairing_gesture_t gesture,
                                     bool bonded_session_active,
                                     uint32_t now_ms, uint32_t *actions_out)
{
    if (prompt == NULL) {
        if (actions_out != NULL) {
            *actions_out = LM_PAIRING_ACTION_NONE;
        }
        return LM_ERR_INVALID;
    }
    lm_err_t err = lm_pairing_open_window(&prompt->pairing, gesture,
                                          bonded_session_active, now_ms,
                                          actions_out);
    if (err == LM_OK) {
        clear_attempt(prompt);
    }
    return err;
}

lm_err_t lm_digit_prompt_begin_attempt(lm_digit_prompt_t *prompt,
                                       const char *code, uint32_t now_ms,
                                       uint32_t *actions_out)
{
    if (prompt == NULL) {
        if (actions_out != NULL) {
            *actions_out = LM_PAIRING_ACTION_NONE;
        }
        return LM_ERR_INVALID;
    }
    lm_err_t err =
        lm_pairing_begin_attempt(&prompt->pairing, code, now_ms, actions_out);
    if (err == LM_OK) {
        clear_attempt(prompt); /* fresh attempt: nothing delivered yet */
    } else if (prompt->pairing.state != LM_PAIRING_AWAITING_CONFIRM) {
        clear_attempt(prompt); /* abort path zeroized the code already */
    }
    return err;
}

lm_err_t lm_digit_prompt_play(lm_digit_prompt_t *prompt,
                              lm_audio_route_t route,
                              lm_digit_prompt_sink_fn sink, void *sink_ctx,
                              uint32_t now_ms, uint32_t *actions_out)
{
    if (actions_out != NULL) {
        *actions_out = LM_PAIRING_ACTION_NONE;
    }
    if (prompt == NULL || actions_out == NULL || sink == NULL) {
        return LM_ERR_INVALID;
    }
    if (!lm_audio_route_is_private(route)) {
        /* Private glasses speaker only. Never the phone speaker,
         * no fallback; the sink is not called and the attempt is
         * unharmed (nothing leaked). */
        return LM_ERR_INVALID;
    }
    if (prompt->pairing.state != LM_PAIRING_AWAITING_CONFIRM ||
        prompt->plays >= LM_DIGIT_PROMPT_MAX_PLAYS) {
        return LM_ERR_INVALID;
    }
    if (prompt->plays > 0 &&
        (int32_t)(now_ms - prompt->last_play_ms) <
            (int32_t)LM_DIGIT_PROMPT_MIN_PLAY_INTERVAL_MS) {
        /* Too soon after the last play: refuse, sink untouched,
         * attempt unharmed (D3 rate bound). */
        return LM_ERR_INVALID;
    }
    uint8_t digits[LM_PAIRING_CODE_DIGITS];
    lm_err_t err = lm_pairing_spoken_digits(&prompt->pairing, route, now_ms,
                                            digits);
    if (err != LM_OK) {
        /* Expired window (or no live attempt): run the timeout
         * abort so failure accounting + zeroization happen. */
        secure_zero(digits, sizeof(digits));
        *actions_out = lm_pairing_poll(&prompt->pairing, now_ms);
        if (prompt->pairing.state != LM_PAIRING_AWAITING_CONFIRM) {
            clear_attempt(prompt);
            return LM_ERR_AUTH_FAILED;
        }
        return LM_ERR_INVALID;
    }
    err = lm_digit_prompt_build_sequence(digits, &prompt->sequence);
    secure_zero(digits, sizeof(digits));
    if (err != LM_OK) {
        *actions_out = lm_digit_prompt_abort(prompt, now_ms);
        return LM_ERR_AUTH_FAILED;
    }
    for (size_t i = 0; i < prompt->sequence.count; i++) {
        /* Re-verify the private route + live window before every
         * token: delivery must stop, not drift, if either changes
         * mid-sequence. spoken_digits is the window/route check;
         * its digit output is discarded (zeroized) here. */
        uint8_t probe[LM_PAIRING_CODE_DIGITS];
        err = lm_pairing_spoken_digits(&prompt->pairing, route, now_ms,
                                       probe);
        secure_zero(probe, sizeof(probe));
        if (err != LM_OK) {
            *actions_out = lm_digit_prompt_abort(prompt, now_ms);
            return LM_ERR_AUTH_FAILED;
        }
        err = sink(sink_ctx, &prompt->sequence.tokens[i]);
        if (err != LM_OK) {
            /* Speaker path failed mid-code: fail closed, delete
             * the bond, disconnect. Never warn-and-continue. */
            *actions_out = lm_digit_prompt_abort(prompt, now_ms);
            return LM_ERR_HW;
        }
    }
    lm_digit_prompt_sequence_zeroize(&prompt->sequence);
    prompt->plays++;
    prompt->last_play_ms = now_ms;
    prompt->delivered_once = true;
    *actions_out = LM_PAIRING_ACTION_SPEAK_CODE;
    return LM_OK;
}

static lm_err_t after_confirm(lm_digit_prompt_t *prompt, lm_err_t err,
                              uint32_t actions)
{
    if (err == LM_OK &&
        prompt->pairing.state == LM_PAIRING_ACCEPTED &&
        (actions & LM_PAIRING_ACTION_ACCEPTED) != 0) {
        prompt->auth_gate_open = true;
        lm_digit_prompt_sequence_zeroize(&prompt->sequence);
    } else if (prompt->pairing.state != LM_PAIRING_AWAITING_CONFIRM &&
               prompt->pairing.state != LM_PAIRING_ACCEPTED) {
        clear_attempt(prompt); /* abort/timeout exit */
    }
    return err;
}

lm_err_t lm_digit_prompt_button(lm_digit_prompt_t *prompt,
                                lm_button_event_t event, uint32_t now_ms,
                                uint32_t *actions_out)
{
    if (actions_out != NULL) {
        *actions_out = LM_PAIRING_ACTION_NONE;
    }
    if (prompt == NULL || actions_out == NULL) {
        return LM_ERR_INVALID;
    }
    if (event == LM_BUTTON_SHORT && !prompt->delivered_once &&
        prompt->pairing.state == LM_PAIRING_AWAITING_CONFIRM) {
        /* Cannot accept a code the glasses never spoke. Refuse
         * without burning the attempt; LONG reject still works. */
        return LM_ERR_INVALID;
    }
    lm_err_t err =
        lm_pairing_button(&prompt->pairing, event, now_ms, actions_out);
    return after_confirm(prompt, err, *actions_out);
}

lm_err_t lm_digit_prompt_phone_confirm(lm_digit_prompt_t *prompt,
                                       bool codes_match, uint32_t now_ms,
                                       uint32_t *actions_out)
{
    if (actions_out != NULL) {
        *actions_out = LM_PAIRING_ACTION_NONE;
    }
    if (prompt == NULL || actions_out == NULL) {
        return LM_ERR_INVALID;
    }
    if (codes_match && !prompt->delivered_once &&
        prompt->pairing.state == LM_PAIRING_AWAITING_CONFIRM) {
        return LM_ERR_INVALID; /* nothing spoken to compare against */
    }
    lm_err_t err = lm_pairing_phone_confirm(&prompt->pairing, codes_match,
                                            now_ms, actions_out);
    return after_confirm(prompt, err, *actions_out);
}

uint32_t lm_digit_prompt_poll(lm_digit_prompt_t *prompt, uint32_t now_ms)
{
    if (prompt == NULL) {
        return LM_PAIRING_ACTION_NONE;
    }
    uint32_t actions = lm_pairing_poll(&prompt->pairing, now_ms);
    if (actions != LM_PAIRING_ACTION_NONE &&
        prompt->pairing.state != LM_PAIRING_ACCEPTED) {
        clear_attempt(prompt); /* expiry exit: zeroize */
    }
    return actions;
}

uint32_t lm_digit_prompt_abort(lm_digit_prompt_t *prompt, uint32_t now_ms)
{
    if (prompt == NULL) {
        return LM_PAIRING_ACTION_NONE;
    }
    if (prompt->pairing.state == LM_PAIRING_ACCEPTED) {
        /* Dual-confirmed but gate not yet consumed (disconnect /
         * cancel before auth): the confirmation must not survive.
         * Zeroize and demand bond deletion like any abort. */
        (void)lm_pairing_complete(&prompt->pairing);
        clear_attempt(prompt);
        return LM_PAIRING_ACTION_CLOSE_WINDOW |
               LM_PAIRING_ACTION_STOP_SPEECH |
               LM_PAIRING_ACTION_DELETE_BOND | LM_PAIRING_ACTION_DISCONNECT;
    }
    uint32_t actions = lm_pairing_abort(&prompt->pairing, now_ms);
    clear_attempt(prompt);
    return actions;
}

bool lm_digit_prompt_auth_gate_open(const lm_digit_prompt_t *prompt)
{
    return prompt != NULL && prompt->auth_gate_open &&
           prompt->pairing.state == LM_PAIRING_ACCEPTED &&
           prompt->delivered_once;
}

lm_err_t lm_digit_prompt_consume_auth_gate(lm_digit_prompt_t *prompt)
{
    if (!lm_digit_prompt_auth_gate_open(prompt)) {
        return LM_ERR_AUTH_FAILED; /* gate stays shut */
    }
    lm_err_t err = lm_pairing_complete(&prompt->pairing);
    clear_attempt(prompt); /* one-shot; code zeroized by complete() */
    return err;
}

lm_err_t lm_digit_prompt_restore_failures(lm_digit_prompt_t *prompt,
                                          uint32_t failure_count,
                                          uint32_t lockout_remaining_ms,
                                          uint32_t now_ms)
{
    if (prompt == NULL) {
        return LM_ERR_INVALID;
    }
    return lm_pairing_restore_failures(&prompt->pairing, failure_count,
                                       lockout_remaining_ms, now_ms);
}

uint32_t lm_digit_prompt_failure_count(const lm_digit_prompt_t *prompt)
{
    return prompt == NULL ? 0
                          : lm_pairing_failure_count(&prompt->pairing);
}

uint32_t lm_digit_prompt_lockout_remaining_ms(
    const lm_digit_prompt_t *prompt, uint32_t now_ms)
{
    if (prompt == NULL) {
        return 0;
    }
    return lm_pairing_lockout_remaining_ms(&prompt->pairing, now_ms);
}

lm_pairing_state_t lm_digit_prompt_state(const lm_digit_prompt_t *prompt)
{
    return prompt == NULL ? LM_PAIRING_IDLE : prompt->pairing.state;
}

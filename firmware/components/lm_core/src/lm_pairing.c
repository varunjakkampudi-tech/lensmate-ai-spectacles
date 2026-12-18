#include "lm_pairing.h"

#include <string.h>

/* See lm_pairing.h and docs/pairing-ux.md. Pure policy: no radio,
 * no bond storage, no speech synthesis, no code derivation. */

static void zeroize_code(lm_pairing_t *pairing)
{
    volatile char *p = pairing->code;
    for (size_t i = 0; i < sizeof(pairing->code); i++) {
        p[i] = 0;
    }
    pairing->glasses_accepted = false;
    pairing->phone_confirmed = false;
}

/* Wraparound-safe deadline test for intervals far below 2^31 ms. */
static bool reached(uint32_t now_ms, uint32_t deadline_ms)
{
    return (int32_t)(now_ms - deadline_ms) >= 0;
}

uint32_t lm_pairing_lockout_ms_for_failures(uint32_t consecutive_failures)
{
    if (consecutive_failures < LM_PAIRING_LOCKOUT_AFTER_FAILURES) {
        return 0;
    }
    uint32_t doublings =
        consecutive_failures - LM_PAIRING_LOCKOUT_AFTER_FAILURES;
    if (doublings >= 4) { /* 60 s << 4 = 960 s, past the cap */
        return LM_PAIRING_LOCKOUT_MAX_MS;
    }
    uint32_t lockout = LM_PAIRING_LOCKOUT_BASE_MS << doublings;
    return lockout > LM_PAIRING_LOCKOUT_MAX_MS ? LM_PAIRING_LOCKOUT_MAX_MS
                                               : lockout;
}

/* Shared abort path. count_failure distinguishes a failed attempt
 * (mismatch/reject/timeout/second attempt) from a window that
 * simply expired unused. Returns caller action flags. */
static uint32_t abort_internal(lm_pairing_t *pairing, uint32_t now_ms,
                               bool count_failure)
{
    bool attempt_pending = pairing->state == LM_PAIRING_AWAITING_CONFIRM;
    zeroize_code(pairing);
    if (count_failure) {
        if (pairing->consecutive_failures < UINT32_MAX) {
            pairing->consecutive_failures++; /* saturates, never wraps */
        }
        uint32_t lockout =
            lm_pairing_lockout_ms_for_failures(pairing->consecutive_failures);
        if (lockout > 0) {
            pairing->lockout_until_ms = now_ms + lockout;
            pairing->state = LM_PAIRING_LOCKED_OUT;
        } else {
            pairing->state = LM_PAIRING_IDLE;
        }
    } else if (pairing->state != LM_PAIRING_LOCKED_OUT) {
        pairing->state = LM_PAIRING_IDLE;
    }
    uint32_t actions = LM_PAIRING_ACTION_CLOSE_WINDOW |
                       LM_PAIRING_ACTION_STOP_SPEECH;
    if (attempt_pending || count_failure) {
        /* A bond may have been created for this attempt: it must
         * not survive a failed confirmation. */
        actions |= LM_PAIRING_ACTION_DELETE_BOND |
                   LM_PAIRING_ACTION_DISCONNECT;
    }
    return actions;
}

static uint32_t maybe_accept(lm_pairing_t *pairing)
{
    if (pairing->state == LM_PAIRING_AWAITING_CONFIRM &&
        pairing->glasses_accepted && pairing->phone_confirmed) {
        pairing->state = LM_PAIRING_ACCEPTED;
        pairing->consecutive_failures = 0;
        pairing->lockout_until_ms = 0;
        /* Code stays until complete() zeroizes it; it is not a
         * secret and grants nothing after acceptance. */
        return LM_PAIRING_ACTION_CLOSE_WINDOW |
               LM_PAIRING_ACTION_STOP_SPEECH | LM_PAIRING_ACTION_ACCEPTED;
    }
    return LM_PAIRING_ACTION_NONE;
}

void lm_pairing_init(lm_pairing_t *pairing)
{
    if (pairing != NULL) {
        memset(pairing, 0, sizeof(*pairing));
        pairing->state = LM_PAIRING_IDLE;
    }
}

uint32_t lm_pairing_failure_count(const lm_pairing_t *pairing)
{
    return pairing == NULL ? 0 : pairing->consecutive_failures;
}

lm_err_t lm_pairing_restore_failures(lm_pairing_t *pairing,
                                     uint32_t failure_count,
                                     uint32_t lockout_remaining_ms,
                                     uint32_t now_ms)
{
    if (pairing == NULL ||
        lockout_remaining_ms > LM_PAIRING_LOCKOUT_MAX_MS ||
        (pairing->state != LM_PAIRING_IDLE &&
         pairing->state != LM_PAIRING_LOCKED_OUT)) {
        return LM_ERR_INVALID;
    }
    pairing->consecutive_failures = failure_count;
    if (lockout_remaining_ms > 0) {
        pairing->lockout_until_ms = now_ms + lockout_remaining_ms;
        pairing->state = LM_PAIRING_LOCKED_OUT;
    } else {
        pairing->lockout_until_ms = 0;
        pairing->state = LM_PAIRING_IDLE;
    }
    return LM_OK;
}

uint32_t lm_pairing_lockout_remaining_ms(const lm_pairing_t *pairing,
                                         uint32_t now_ms)
{
    if (pairing == NULL || pairing->state != LM_PAIRING_LOCKED_OUT ||
        reached(now_ms, pairing->lockout_until_ms)) {
        return 0;
    }
    return pairing->lockout_until_ms - now_ms;
}

lm_err_t lm_pairing_open_window(lm_pairing_t *pairing,
                                lm_pairing_gesture_t gesture,
                                bool bonded_session_active, uint32_t now_ms,
                                uint32_t *actions_out)
{
    if (actions_out != NULL) {
        *actions_out = LM_PAIRING_ACTION_NONE;
    }
    if (pairing == NULL || actions_out == NULL) {
        return LM_ERR_INVALID;
    }
    if (pairing->state == LM_PAIRING_LOCKED_OUT &&
        reached(now_ms, pairing->lockout_until_ms)) {
        pairing->state = LM_PAIRING_IDLE; /* lockout served */
    }
    if (gesture != LM_PAIRING_GESTURE_PHYSICAL_HOLD ||
        bonded_session_active || pairing->state != LM_PAIRING_IDLE) {
        /* No physical gesture, already paired/connected, already
         * open, or locked out: the window stays shut. In
         * particular a radio event can never open it. */
        return LM_ERR_INVALID;
    }
    zeroize_code(pairing);
    pairing->deadline_ms = now_ms + LM_PAIRING_WINDOW_MS;
    pairing->state = LM_PAIRING_WINDOW_OPEN;
    *actions_out = LM_PAIRING_ACTION_OPEN_WINDOW;
    return LM_OK;
}

bool lm_pairing_code_is_valid(const char *code)
{
    if (code == NULL) {
        return false;
    }
    for (size_t i = 0; i < LM_PAIRING_CODE_DIGITS; i++) {
        if (code[i] < '0' || code[i] > '9') {
            return false;
        }
    }
    return code[LM_PAIRING_CODE_DIGITS] == '\0';
}

bool lm_pairing_format_grouped(const char *code, char out[10])
{
    if (!lm_pairing_code_is_valid(code) || out == NULL) {
        return false;
    }
    memcpy(out, code, 4);
    out[4] = ' ';
    memcpy(out + 5, code + 4, 4);
    out[9] = '\0';
    return true;
}

lm_err_t lm_pairing_begin_attempt(lm_pairing_t *pairing, const char *code,
                                  uint32_t now_ms, uint32_t *actions_out)
{
    if (actions_out != NULL) {
        *actions_out = LM_PAIRING_ACTION_NONE;
    }
    if (pairing == NULL || actions_out == NULL) {
        return LM_ERR_INVALID;
    }
    if (pairing->state == LM_PAIRING_AWAITING_CONFIRM) {
        /* Single attempt per window: a second attempt is an abort,
         * never a retry with a fresh code in the same window. */
        *actions_out = abort_internal(pairing, now_ms, true);
        return LM_ERR_AUTH_FAILED;
    }
    if (pairing->state != LM_PAIRING_WINDOW_OPEN) {
        return LM_ERR_INVALID; /* no window, no attempt */
    }
    if (reached(now_ms, pairing->deadline_ms)) {
        *actions_out = abort_internal(pairing, now_ms, false);
        return LM_ERR_INVALID; /* window expired unused */
    }
    if (!lm_pairing_code_is_valid(code)) {
        *actions_out = abort_internal(pairing, now_ms, true);
        return LM_ERR_AUTH_FAILED;
    }
    memcpy(pairing->code, code, LM_PAIRING_CODE_DIGITS + 1);
    pairing->glasses_accepted = false;
    pairing->phone_confirmed = false;
    pairing->attempt_id++;
    pairing->state = LM_PAIRING_AWAITING_CONFIRM;
    *actions_out = LM_PAIRING_ACTION_SPEAK_CODE;
    return LM_OK;
}

lm_err_t lm_pairing_spoken_digits(const lm_pairing_t *pairing,
                                  lm_audio_route_t route, uint32_t now_ms,
                                  uint8_t digits_out[LM_PAIRING_CODE_DIGITS])
{
    if (digits_out != NULL) {
        memset(digits_out, 0, LM_PAIRING_CODE_DIGITS);
    }
    if (pairing == NULL || digits_out == NULL ||
        !lm_audio_route_is_private(route) ||
        pairing->state != LM_PAIRING_AWAITING_CONFIRM ||
        reached(now_ms, pairing->deadline_ms) ||
        !lm_pairing_code_is_valid(pairing->code)) {
        /* Private glasses speaker only, only while confirmation is
         * pending inside a live window. Never the phone speaker. */
        return LM_ERR_INVALID;
    }
    for (size_t i = 0; i < LM_PAIRING_CODE_DIGITS; i++) {
        digits_out[i] = (uint8_t)(pairing->code[i] - '0');
    }
    return LM_OK;
}

lm_err_t lm_pairing_button(lm_pairing_t *pairing, lm_button_event_t event,
                           uint32_t now_ms, uint32_t *actions_out)
{
    if (actions_out != NULL) {
        *actions_out = LM_PAIRING_ACTION_NONE;
    }
    if (pairing == NULL || actions_out == NULL) {
        return LM_ERR_INVALID;
    }
    if (pairing->state != LM_PAIRING_AWAITING_CONFIRM) {
        return LM_ERR_INVALID;
    }
    if (reached(now_ms, pairing->deadline_ms)) {
        *actions_out = abort_internal(pairing, now_ms, true);
        return LM_ERR_AUTH_FAILED; /* too late: attempt expired */
    }
    switch (event) {
    case LM_BUTTON_SHORT: /* accept: spoken code matches phone */
        pairing->glasses_accepted = true;
        *actions_out = maybe_accept(pairing);
        return LM_OK;
    case LM_BUTTON_LONG: /* reject */
        *actions_out = abort_internal(pairing, now_ms, true);
        return LM_ERR_AUTH_FAILED;
    default:
        return LM_ERR_INVALID; /* extra-long/none never accept */
    }
}

lm_err_t lm_pairing_phone_confirm(lm_pairing_t *pairing, bool codes_match,
                                  uint32_t now_ms, uint32_t *actions_out)
{
    if (actions_out != NULL) {
        *actions_out = LM_PAIRING_ACTION_NONE;
    }
    if (pairing == NULL || actions_out == NULL) {
        return LM_ERR_INVALID;
    }
    if (pairing->state != LM_PAIRING_AWAITING_CONFIRM) {
        return LM_ERR_INVALID;
    }
    if (reached(now_ms, pairing->deadline_ms)) {
        *actions_out = abort_internal(pairing, now_ms, true);
        return LM_ERR_AUTH_FAILED;
    }
    if (!codes_match) {
        *actions_out = abort_internal(pairing, now_ms, true);
        return LM_ERR_AUTH_FAILED; /* mismatch: possible MITM, abort */
    }
    pairing->phone_confirmed = true;
    *actions_out = maybe_accept(pairing);
    return LM_OK;
}

uint32_t lm_pairing_poll(lm_pairing_t *pairing, uint32_t now_ms)
{
    if (pairing == NULL) {
        return LM_PAIRING_ACTION_NONE;
    }
    switch (pairing->state) {
    case LM_PAIRING_WINDOW_OPEN:
        if (reached(now_ms, pairing->deadline_ms)) {
            return abort_internal(pairing, now_ms, false);
        }
        break;
    case LM_PAIRING_AWAITING_CONFIRM:
        if (reached(now_ms, pairing->deadline_ms)) {
            return abort_internal(pairing, now_ms, true);
        }
        break;
    case LM_PAIRING_LOCKED_OUT:
        if (reached(now_ms, pairing->lockout_until_ms)) {
            pairing->state = LM_PAIRING_IDLE;
        }
        break;
    default:
        break;
    }
    return LM_PAIRING_ACTION_NONE;
}

uint32_t lm_pairing_abort(lm_pairing_t *pairing, uint32_t now_ms)
{
    if (pairing == NULL || pairing->state == LM_PAIRING_IDLE ||
        pairing->state == LM_PAIRING_LOCKED_OUT ||
        pairing->state == LM_PAIRING_ACCEPTED) {
        return LM_PAIRING_ACTION_NONE;
    }
    bool attempt_pending = pairing->state == LM_PAIRING_AWAITING_CONFIRM;
    return abort_internal(pairing, now_ms, attempt_pending);
}

lm_err_t lm_pairing_complete(lm_pairing_t *pairing)
{
    if (pairing == NULL || pairing->state != LM_PAIRING_ACCEPTED) {
        return LM_ERR_INVALID;
    }
    zeroize_code(pairing);
    pairing->state = LM_PAIRING_IDLE;
    return LM_OK;
}

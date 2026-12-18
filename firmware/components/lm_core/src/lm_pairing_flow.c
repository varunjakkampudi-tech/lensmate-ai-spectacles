#include "lm_pairing_flow.h"

#include <stddef.h>
#include <string.h>

/* See lm_pairing_flow.h. Pure sequencing over injected ops: no
 * radio, speaker, or protocol state of its own, no logging, and the
 * confirmation code is never copied or printed here. */

static bool ops_usable(const lm_pairing_flow_t *flow)
{
    return flow != NULL && flow->ops.open_protocol_window != NULL &&
           flow->ops.close_protocol_window != NULL &&
           flow->ops.set_advertising_pairing != NULL &&
           flow->ops.confirm_protocol != NULL &&
           flow->ops.play_digits != NULL && flow->ops.stop_speech != NULL &&
           flow->ops.delete_bond != NULL && flow->ops.disconnect != NULL;
}

/* Execute lm_pairing action flags. OPEN_WINDOW/SPEAK_CODE/ACCEPTED
 * are handled by the callers that produced them, not here. */
static void execute_actions(lm_pairing_flow_t *flow, uint32_t actions)
{
    if ((actions & LM_PAIRING_ACTION_STOP_SPEECH) != 0) {
        flow->ops.stop_speech(flow->ops.ctx);
    }
    if ((actions & LM_PAIRING_ACTION_CLOSE_WINDOW) != 0) {
        flow->window_open = false;
        lm_pairing_gesture_reset(&flow->gesture);
        flow->ops.close_protocol_window(flow->ops.ctx);
        (void)flow->ops.set_advertising_pairing(flow->ops.ctx, false);
    }
    if ((actions & LM_PAIRING_ACTION_DELETE_BOND) != 0) {
        flow->ops.delete_bond(flow->ops.ctx);
    }
    if ((actions & LM_PAIRING_ACTION_DISCONNECT) != 0) {
        flow->ops.disconnect(flow->ops.ctx);
    }
}

/* Reject the protocol confirmation if one is pending, then execute
 * the abort actions. Order matters: the protocol teardown may drop
 * the link, after which bond deletion still must run. */
static void reject_and_execute(lm_pairing_flow_t *flow, uint32_t actions,
                               uint32_t now_ms)
{
    if (flow->confirmation_pending) {
        flow->confirmation_pending = false;
        (void)flow->ops.confirm_protocol(flow->ops.ctx, false, now_ms);
    }
    execute_actions(flow, actions);
}

/* After either confirmation side lands: if both are in, consume the
 * one-shot gate and only then let the protocol proceed. */
static lm_err_t maybe_consume_gate(lm_pairing_flow_t *flow, uint32_t now_ms)
{
    if (!lm_digit_prompt_auth_gate_open(&flow->prompt)) {
        return LM_OK; /* one side still outstanding; nothing to do */
    }
    lm_err_t err = lm_digit_prompt_consume_auth_gate(&flow->prompt);
    if (err != LM_OK) {
        uint32_t actions = lm_digit_prompt_abort(&flow->prompt, now_ms);
        reject_and_execute(flow, actions, now_ms);
        return err;
    }
    flow->dual_confirmation_consumed = true;
    flow->confirmation_pending = false;
    flow->window_open = false;
    lm_pairing_gesture_reset(&flow->gesture);
    err = flow->ops.confirm_protocol(flow->ops.ctx, true, now_ms);
    if (err != LM_OK) {
        /* Auth could not proceed after confirmation: the consumed
         * confirmation must not be reusable for a later attempt. */
        flow->dual_confirmation_consumed = false;
        flow->ops.stop_speech(flow->ops.ctx);
        flow->ops.delete_bond(flow->ops.ctx);
        flow->ops.disconnect(flow->ops.ctx);
        (void)flow->ops.set_advertising_pairing(flow->ops.ctx, false);
        return err;
    }
    (void)flow->ops.set_advertising_pairing(flow->ops.ctx, false);
    return LM_OK;
}

void lm_pairing_flow_init(lm_pairing_flow_t *flow,
                          const lm_pairing_flow_ops_t *ops,
                          lm_pairing_gesture_kind_t gesture_kind)
{
    if (flow == NULL) {
        return;
    }
    memset(flow, 0, sizeof(*flow));
    if (ops != NULL) {
        flow->ops = *ops;
    }
    lm_pairing_gesture_init(&flow->gesture, gesture_kind);
    lm_digit_prompt_init(&flow->prompt);
}

static lm_err_t open_window(lm_pairing_flow_t *flow,
                            lm_pairing_gesture_t token,
                            const lm_pairing_flow_context_t *context,
                            uint32_t now_ms)
{
    uint32_t actions = 0;
    lm_err_t err = lm_digit_prompt_open_window(
        &flow->prompt, token, context->bonded_session_active, now_ms,
        &actions);
    if (err != LM_OK) {
        lm_pairing_gesture_reset(&flow->gesture);
        return err;
    }
    err = flow->ops.open_protocol_window(flow->ops.ctx, now_ms,
                                         LM_PAIRING_WINDOW_MS);
    if (err != LM_OK) {
        /* Roll back the policy window; nothing was advertised and no
         * bond exists, so abort actions stay local. */
        uint32_t abort_actions = lm_digit_prompt_abort(&flow->prompt, now_ms);
        flow->window_open = true; /* so execute_actions closes it */
        execute_actions(flow, abort_actions);
        return err;
    }
    err = flow->ops.set_advertising_pairing(flow->ops.ctx, true);
    if (err != LM_OK) {
        uint32_t abort_actions = lm_digit_prompt_abort(&flow->prompt, now_ms);
        flow->window_open = true;
        execute_actions(flow, abort_actions); /* closes protocol too */
        return err;
    }
    flow->window_open = true;
    return LM_OK;
}

lm_err_t lm_pairing_flow_on_button(lm_pairing_flow_t *flow,
                                   lm_button_event_t event,
                                   const lm_pairing_flow_context_t *context,
                                   uint32_t now_ms)
{
    if (!ops_usable(flow) || context == NULL) {
        return LM_ERR_INVALID;
    }
    if (event == LM_BUTTON_NONE) {
        lm_pairing_gesture_poll(&flow->gesture, now_ms);
        return LM_OK;
    }

    if (lm_digit_prompt_state(&flow->prompt) ==
        LM_PAIRING_AWAITING_CONFIRM) {
        /* D2: SHORT accept / LONG reject. EXTRA_LONG is ignored by
         * the policy layer (it opened the window; a held button must
         * not double as acceptance). */
        uint32_t actions = 0;
        lm_err_t err =
            lm_digit_prompt_button(&flow->prompt, event, now_ms, &actions);
        if (err != LM_OK) {
            if ((actions & LM_PAIRING_ACTION_CLOSE_WINDOW) != 0) {
                reject_and_execute(flow, actions, now_ms);
            }
            return err;
        }
        if ((actions & LM_PAIRING_ACTION_ACCEPTED) != 0) {
            /* Stop speech only: CLOSE_WINDOW here must not close the
             * protocol window before confirm(true) consumes it --
             * closing mid-pairing would abort the attempt. */
            flow->ops.stop_speech(flow->ops.ctx);
        }
        return maybe_consume_gate(flow, now_ms);
    }

    lm_pairing_gesture_context_t gesture_context;
    gesture_context.connected = context->connected;
    gesture_context.bonded_session_active = context->bonded_session_active;
    gesture_context.locked_out =
        lm_digit_prompt_lockout_remaining_ms(&flow->prompt, now_ms) > 0;
    lm_pairing_gesture_t token = lm_pairing_gesture_feed(
        &flow->gesture, event, &gesture_context, now_ms);
    if (token != LM_PAIRING_GESTURE_PHYSICAL_HOLD) {
        return LM_OK; /* partial/refused/latched: window stays shut */
    }
    if (!context->protocol_ready || !context->digit_player_ready ||
        !context->capture_idle || flow->window_open) {
        /* Completed gesture, missing prerequisite: refuse before any
         * layer opens. In particular a window whose code cannot be
         * spoken (no recorded assets yet) never opens. The latch is
         * cleared so a later deliberate gesture can retry once the
         * prerequisite exists; nothing was opened to protect. */
        lm_pairing_gesture_reset(&flow->gesture);
        return LM_ERR_NOT_SUPPORTED;
    }
    return open_window(flow, token, context, now_ms);
}

lm_err_t lm_pairing_flow_on_confirmation_required(
    lm_pairing_flow_t *flow, const char *code, bool digit_player_ready,
    uint32_t now_ms)
{
    if (!ops_usable(flow) || code == NULL) {
        return LM_ERR_INVALID;
    }
    flow->confirmation_pending = true;
    if (!flow->window_open ||
        lm_digit_prompt_state(&flow->prompt) != LM_PAIRING_WINDOW_OPEN ||
        !digit_player_ready) {
        /* No live window, or the code cannot be spoken privately:
         * reject before beginning the attempt so no failure/lockout
         * is charged for a device-side prerequisite, delete any bond
         * just created, and disconnect. */
        uint32_t actions = lm_digit_prompt_abort(&flow->prompt, now_ms);
        actions |= LM_PAIRING_ACTION_CLOSE_WINDOW |
                   LM_PAIRING_ACTION_STOP_SPEECH |
                   LM_PAIRING_ACTION_DELETE_BOND |
                   LM_PAIRING_ACTION_DISCONNECT;
        reject_and_execute(flow, actions, now_ms);
        return LM_ERR_NOT_SUPPORTED;
    }
    uint32_t actions = 0;
    lm_err_t err =
        lm_digit_prompt_begin_attempt(&flow->prompt, code, now_ms, &actions);
    if (err != LM_OK) {
        reject_and_execute(flow, actions, now_ms);
        return err;
    }
    err = flow->ops.play_digits(flow->ops.ctx, &flow->prompt, now_ms);
    if (err != LM_OK) {
        /* Speaker path failed: abort with failure accounting, delete
         * the bond, disconnect. Never confirm an unheard code. */
        actions = lm_digit_prompt_abort(&flow->prompt, now_ms);
        reject_and_execute(flow, actions, now_ms);
        return err;
    }
    return LM_OK; /* awaiting glasses button + phone confirmation */
}

lm_err_t lm_pairing_flow_phone_confirm(lm_pairing_flow_t *flow,
                                       bool codes_match, uint32_t now_ms)
{
    if (!ops_usable(flow)) {
        return LM_ERR_INVALID;
    }
    uint32_t actions = 0;
    lm_err_t err = lm_digit_prompt_phone_confirm(&flow->prompt, codes_match,
                                                 now_ms, &actions);
    if (err != LM_OK) {
        if ((actions & LM_PAIRING_ACTION_CLOSE_WINDOW) != 0) {
            reject_and_execute(flow, actions, now_ms);
        }
        return err;
    }
    if ((actions & LM_PAIRING_ACTION_ACCEPTED) != 0) {
        /* Stop speech only, as in on_button: confirm(true) consumes
         * the protocol window; closing it first would abort. */
        flow->ops.stop_speech(flow->ops.ctx);
    }
    return maybe_consume_gate(flow, now_ms);
}

lm_err_t lm_pairing_flow_repeat_code(lm_pairing_flow_t *flow,
                                     uint32_t now_ms)
{
    if (!ops_usable(flow)) {
        return LM_ERR_INVALID;
    }
    if (!flow->window_open || !flow->confirmation_pending ||
        lm_digit_prompt_state(&flow->prompt) !=
            LM_PAIRING_AWAITING_CONFIRM) {
        return LM_ERR_INVALID;
    }
    lm_err_t err = flow->ops.play_digits(flow->ops.ctx, &flow->prompt,
                                         now_ms);
    if (err == LM_ERR_INVALID) {
        /* Play cap reached (or route refused before any token):
         * nothing leaked, attempt continues to its deadline. */
        return err;
    }
    if (err != LM_OK) {
        uint32_t actions = lm_digit_prompt_abort(&flow->prompt, now_ms);
        reject_and_execute(flow, actions, now_ms);
        return err;
    }
    return LM_OK;
}

void lm_pairing_flow_poll(lm_pairing_flow_t *flow, uint32_t now_ms)
{
    if (!ops_usable(flow)) {
        return;
    }
    lm_pairing_gesture_poll(&flow->gesture, now_ms);
    uint32_t actions = lm_digit_prompt_poll(&flow->prompt, now_ms);
    if (actions != LM_PAIRING_ACTION_NONE) {
        /* Window/attempt expiry. An expired pending attempt also
         * rejects the protocol confirmation; an unused window just
         * closes and returns advertising to bonded idle. */
        reject_and_execute(flow, actions, now_ms);
    }
}

void lm_pairing_flow_abort(lm_pairing_flow_t *flow, uint32_t now_ms)
{
    if (!ops_usable(flow)) {
        return;
    }
    flow->dual_confirmation_consumed = false;
    uint32_t actions = lm_digit_prompt_abort(&flow->prompt, now_ms);
    if (flow->window_open || flow->confirmation_pending) {
        actions |= LM_PAIRING_ACTION_CLOSE_WINDOW |
                   LM_PAIRING_ACTION_STOP_SPEECH;
        if (flow->confirmation_pending) {
            actions |= LM_PAIRING_ACTION_DELETE_BOND |
                       LM_PAIRING_ACTION_DISCONNECT;
        }
    }
    reject_and_execute(flow, actions, now_ms);
    lm_pairing_gesture_reset(&flow->gesture);
}

void lm_pairing_flow_on_session_ready(lm_pairing_flow_t *flow)
{
    if (flow == NULL) {
        return;
    }
    flow->window_open = false;
    flow->confirmation_pending = false;
    lm_pairing_gesture_reset(&flow->gesture);
    /* dual_confirmation_consumed survives for peer pinning. */
}

bool lm_pairing_flow_take_dual_confirmation(lm_pairing_flow_t *flow)
{
    if (flow == NULL || !flow->dual_confirmation_consumed) {
        return false;
    }
    flow->dual_confirmation_consumed = false;
    return true;
}

bool lm_pairing_flow_window_open(const lm_pairing_flow_t *flow)
{
    return flow != NULL && flow->window_open;
}

lm_pairing_state_t lm_pairing_flow_state(const lm_pairing_flow_t *flow)
{
    return flow == NULL ? LM_PAIRING_IDLE
                        : lm_digit_prompt_state(&flow->prompt);
}

lm_err_t lm_pairing_flow_restore_failures(lm_pairing_flow_t *flow,
                                          uint32_t failure_count,
                                          uint32_t lockout_remaining_ms,
                                          uint32_t now_ms)
{
    if (flow == NULL || flow->window_open ||
        flow->confirmation_pending) {
        return LM_ERR_INVALID;
    }
    return lm_digit_prompt_restore_failures(&flow->prompt, failure_count,
                                            lockout_remaining_ms, now_ms);
}

uint32_t lm_pairing_flow_failure_count(const lm_pairing_flow_t *flow)
{
    return flow == NULL ? 0 : lm_digit_prompt_failure_count(&flow->prompt);
}

uint32_t lm_pairing_flow_lockout_remaining_ms(
    const lm_pairing_flow_t *flow, uint32_t now_ms)
{
    return flow == NULL
               ? 0
               : lm_digit_prompt_lockout_remaining_ms(&flow->prompt,
                                                      now_ms);
}

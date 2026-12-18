#include "lm_pairing_gesture.h"

#include <string.h>

/* See lm_pairing_gesture.h and docs/pairing-ux.md (D1 DECIDED: extra-long).
 * Pure classifier: button events + context in, gesture token out. */

static bool kind_valid(lm_pairing_gesture_kind_t kind)
{
    return kind == LM_PAIRING_GESTURE_KIND_EXTRA_LONG ||
           kind == LM_PAIRING_GESTURE_KIND_LONG ||
           kind == LM_PAIRING_GESTURE_KIND_TRIPLE_SHORT;
}

static bool context_permissive(const lm_pairing_gesture_context_t *context)
{
    /* NULL context is unknown context: fail closed. */
    return context != NULL && !context->connected &&
           !context->bonded_session_active && !context->locked_out;
}

static void clear_sequence(lm_pairing_gesture_machine_t *gesture)
{
    gesture->presses = 0;
    gesture->sequence_start_ms = 0;
    gesture->last_press_ms = 0;
    if (gesture->state == LM_PAIRING_GESTURE_STATE_COUNTING) {
        gesture->state = LM_PAIRING_GESTURE_STATE_IDLE;
    }
}

static lm_pairing_gesture_t emit(lm_pairing_gesture_machine_t *gesture,
                                 uint32_t now_ms)
{
    clear_sequence(gesture);
    gesture->state = LM_PAIRING_GESTURE_STATE_LATCHED;
    gesture->latched_until_ms = now_ms + LM_PAIRING_WINDOW_MS;
    return LM_PAIRING_GESTURE_PHYSICAL_HOLD;
}

void lm_pairing_gesture_init(lm_pairing_gesture_machine_t *gesture,
                             lm_pairing_gesture_kind_t kind)
{
    if (gesture == NULL) {
        return;
    }
    memset(gesture, 0, sizeof(*gesture));
    gesture->kind = kind;
    gesture->state = LM_PAIRING_GESTURE_STATE_IDLE;
}

void lm_pairing_gesture_poll(lm_pairing_gesture_machine_t *gesture,
                             uint32_t now_ms)
{
    if (gesture == NULL) {
        return;
    }
    if (gesture->state == LM_PAIRING_GESTURE_STATE_COUNTING &&
        (uint32_t)(now_ms - gesture->last_press_ms) >
            LM_PAIRING_GESTURE_TRIPLE_GAP_MS) {
        clear_sequence(gesture); /* partial sequence expired */
    }
    if (gesture->state == LM_PAIRING_GESTURE_STATE_LATCHED &&
        (int32_t)(now_ms - gesture->latched_until_ms) >= 0) {
        gesture->state = LM_PAIRING_GESTURE_STATE_IDLE;
        clear_sequence(gesture);
    }
}

void lm_pairing_gesture_reset(lm_pairing_gesture_machine_t *gesture)
{
    if (gesture == NULL) {
        return;
    }
    gesture->state = LM_PAIRING_GESTURE_STATE_IDLE;
    gesture->latched_until_ms = 0;
    clear_sequence(gesture);
}

lm_pairing_gesture_t lm_pairing_gesture_feed(
    lm_pairing_gesture_machine_t *gesture, lm_button_event_t event,
    const lm_pairing_gesture_context_t *context, uint32_t now_ms)
{
    if (gesture == NULL || !kind_valid(gesture->kind)) {
        return LM_PAIRING_GESTURE_NONE;
    }
    lm_pairing_gesture_poll(gesture, now_ms);
    if (gesture->state == LM_PAIRING_GESTURE_STATE_LATCHED) {
        return LM_PAIRING_GESTURE_NONE; /* window already running */
    }
    if (!context_permissive(context)) {
        /* Connected/bonded/locked-out/unknown: refuse and drop any
         * partial sequence so presses cannot straddle a context
         * change into an opening. */
        clear_sequence(gesture);
        return LM_PAIRING_GESTURE_NONE;
    }

    switch (gesture->kind) {
    case LM_PAIRING_GESTURE_KIND_EXTRA_LONG:
        return event == LM_BUTTON_EXTRA_LONG ? emit(gesture, now_ms)
                                             : LM_PAIRING_GESTURE_NONE;
    case LM_PAIRING_GESTURE_KIND_LONG:
        return event == LM_BUTTON_LONG ? emit(gesture, now_ms)
                                       : LM_PAIRING_GESTURE_NONE;
    case LM_PAIRING_GESTURE_KIND_TRIPLE_SHORT:
        break;
    default:
        return LM_PAIRING_GESTURE_NONE;
    }

    if (event != LM_BUTTON_SHORT) {
        clear_sequence(gesture); /* wrong press breaks the sequence */
        return LM_PAIRING_GESTURE_NONE;
    }
    if (gesture->state != LM_PAIRING_GESTURE_STATE_COUNTING) {
        gesture->state = LM_PAIRING_GESTURE_STATE_COUNTING;
        gesture->sequence_start_ms = now_ms;
        gesture->presses = 1;
    } else if ((uint32_t)(now_ms - gesture->sequence_start_ms) >
               LM_PAIRING_GESTURE_TRIPLE_TOTAL_MS) {
        /* Too slow overall: this press starts a fresh sequence
         * rather than completing a stale one. */
        gesture->sequence_start_ms = now_ms;
        gesture->presses = 1;
    } else {
        gesture->presses++;
    }
    gesture->last_press_ms = now_ms;
    if (gesture->presses >= LM_PAIRING_GESTURE_TRIPLE_COUNT) {
        return emit(gesture, now_ms);
    }
    return LM_PAIRING_GESTURE_NONE;
}

lm_err_t lm_pairing_gesture_try_open(lm_pairing_gesture_machine_t *gesture,
                                     lm_pairing_t *pairing,
                                     lm_button_event_t event,
                                     bool connected,
                                     bool bonded_session_active,
                                     uint32_t now_ms,
                                     uint32_t *actions_out)
{
    if (actions_out != NULL) {
        *actions_out = LM_PAIRING_ACTION_NONE;
    }
    if (gesture == NULL || pairing == NULL || actions_out == NULL) {
        return LM_ERR_INVALID;
    }
    lm_pairing_gesture_context_t context;
    context.connected = connected;
    context.bonded_session_active = bonded_session_active;
    /* Lockout truth comes from the policy module itself. */
    context.locked_out =
        lm_pairing_lockout_remaining_ms(pairing, now_ms) > 0;
    lm_pairing_gesture_t token =
        lm_pairing_gesture_feed(gesture, event, &context, now_ms);
    if (token != LM_PAIRING_GESTURE_PHYSICAL_HOLD) {
        return LM_ERR_INVALID;
    }
    /* Policy re-checks gesture/bonded/state/lockout independently;
     * if it refuses, the gesture stays latched (consumed) rather
     * than retrying on every subsequent press. */
    return lm_pairing_open_window(pairing, token, bonded_session_active,
                                  now_ms, actions_out);
}

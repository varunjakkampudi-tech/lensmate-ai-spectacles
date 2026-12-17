#include "lm_app.h"

#include <stddef.h>

/* See lm_app.h. Pure logic: no ESP-IDF, no allocation, host-tested. */

/* Bound on dispatch->execute->follow-up-event rounds. Real chains are
 * short (button -> ASKING -> SESSION_READY -> START_RECORD; capture ->
 * CAPTURE_DONE -> SEND_REQUEST; failure -> ERROR_OCCURRED -> teardown).
 * The bound exists so a pathological ops/state combination terminates
 * fail-closed instead of spinning in the poll loop. */
#define LM_APP_MAX_ROUNDS 8

void lm_app_init(lm_app_t *app, uint32_t now_ms)
{
    lm_sm_init(&app->sm); /* muted + disconnected until proven otherwise */
    lm_button_init(&app->button);
    lm_battery_classifier_init(&app->battery);
    app->state_entered_ms = now_ms;
    app->ask_session_ready = false;
}

uint32_t lm_app_state_timeout_ms(lm_state_t state)
{
    switch (state) {
    case LM_STATE_ASKING: return 5000;
    case LM_STATE_RECORDING_QUESTION: return 35000; /* 30 s + slack */
    case LM_STATE_CAPTURING: return 10000;
    case LM_STATE_PHOTO: return 10000;
    case LM_STATE_VIDEO: return 65000; /* 60 s video + slack */
    case LM_STATE_SENDING: return 60000;
    case LM_STATE_WAITING_ANSWER: return 60000;
    case LM_STATE_PLAYING: return 70000;
    default: return 0; /* IDLE / ERROR / LOW_BATTERY: no watchdog */
    }
}

static bool ops_usable(const lm_app_ops_t *ops)
{
    return ops != NULL && ops->mic_start != NULL && ops->mic_stop != NULL &&
           ops->speaker_start != NULL && ops->speaker_stop != NULL &&
           ops->capture_photo != NULL && ops->video_start != NULL &&
           ops->video_stop != NULL && ops->send_request != NULL &&
           ops->send_media != NULL && ops->discard_recording != NULL &&
           ops->discard_media != NULL;
}

/*
 * Execute one action mask. Stops/discards run before starts so an
 * abort tears hardware down even when the same mask also starts
 * something (e.g. STOP_RECORD | CAPTURE_PHOTO, STOP_VIDEO |
 * SEND_MEDIA). Returns the first error; *follow_up receives an event
 * the controller must feed next (photo completion, or ERROR_OCCURRED
 * on failure), or -1 for none. On failure the remaining start actions
 * are skipped: never start capture/playback/send after a failure in
 * the same mask.
 */
static lm_err_t execute_actions(lm_app_t *app, uint32_t actions,
                                const lm_app_ops_t *ops, int *follow_up)
{
    *follow_up = -1;
    lm_err_t err = LM_OK;

    if (actions & LM_ACTION_STOP_RECORD) {
        err = ops->mic_stop(ops->ctx);
    }
    if (err == LM_OK && (actions & LM_ACTION_STOP_VIDEO)) {
        err = ops->video_stop(ops->ctx);
    }
    if (err == LM_OK && (actions & LM_ACTION_STOP_PLAYBACK)) {
        err = ops->speaker_stop(ops->ctx);
    }
    if (actions & LM_ACTION_DISCARD_RECORDING) {
        ops->discard_recording(ops->ctx);
    }
    if (actions & LM_ACTION_DISCARD_MEDIA) {
        ops->discard_media(ops->ctx);
    }
    if (err != LM_OK) {
        *follow_up = LM_EVENT_ERROR_OCCURRED;
        return err;
    }

    if (actions & LM_ACTION_START_RECORD) {
        err = ops->mic_start(ops->ctx, app->sm.muted);
    }
    if (err == LM_OK && (actions & LM_ACTION_CAPTURE_PHOTO)) {
        err = ops->capture_photo(ops->ctx);
        if (err == LM_OK) {
            *follow_up = app->sm.state == LM_STATE_PHOTO
                             ? LM_EVENT_PHOTO_DONE
                             : LM_EVENT_CAPTURE_DONE;
        }
    }
    if (err == LM_OK && (actions & LM_ACTION_START_VIDEO)) {
        err = ops->video_start(ops->ctx);
    }
    if (err == LM_OK && (actions & LM_ACTION_SEND_REQUEST)) {
        err = ops->send_request(ops->ctx);
    }
    if (err == LM_OK && (actions & LM_ACTION_SEND_MEDIA)) {
        err = ops->send_media(ops->ctx);
    }
    if (err == LM_OK && (actions & LM_ACTION_START_PLAYBACK)) {
        err = ops->speaker_start(ops->ctx);
    }
    if (err != LM_OK) {
        *follow_up = LM_EVENT_ERROR_OCCURRED;
        return err;
    }

    if (ops->refuse != NULL) {
        static const uint32_t k_refusals[] = {
            LM_ACTION_REFUSE_MUTED, LM_ACTION_REFUSE_LOW_BATTERY,
            LM_ACTION_REFUSE_DISCONNECTED, LM_ACTION_REFUSE_OVERHEATED,
            LM_ACTION_REFUSE_BUSY,
        };
        for (size_t i = 0; i < sizeof(k_refusals) / sizeof(k_refusals[0]);
             i++) {
            if (actions & k_refusals[i]) {
                ops->refuse(ops->ctx, k_refusals[i]);
            }
        }
    }
    return LM_OK;
}

lm_err_t lm_app_dispatch(lm_app_t *app, lm_event_t event, uint32_t now_ms,
                         const lm_app_ops_t *ops)
{
    if (app == NULL || !ops_usable(ops)) {
        return LM_ERR_INVALID;
    }
    lm_err_t first_err = LM_OK;
    int next_event = (int)event;
    for (int round = 0; round < LM_APP_MAX_ROUNDS && next_event >= 0;
         round++) {
        lm_state_t before = app->sm.state;
        uint32_t actions = lm_sm_handle(&app->sm, (lm_event_t)next_event);
        if (app->sm.state != before) {
            app->state_entered_ms = now_ms;
        }
        int follow_up = -1;
        lm_err_t err = execute_actions(app, actions, ops, &follow_up);
        if (err != LM_OK && first_err == LM_OK) {
            first_err = err;
        }
        next_event = follow_up;
        if (next_event < 0 && app->sm.state == LM_STATE_ASKING &&
            app->ask_session_ready) {
            /* Bench-only: no protocol layer to prepare the ask session
             * yet. Mute is re-checked inside the state machine. */
            next_event = LM_EVENT_SESSION_READY;
        }
    }
    return first_err;
}

lm_err_t lm_app_poll(lm_app_t *app, const lm_app_inputs_t *inputs,
                     const lm_app_ops_t *ops)
{
    if (app == NULL || inputs == NULL || !ops_usable(ops)) {
        return LM_ERR_INVALID;
    }
    lm_err_t first_err = LM_OK;
    /* Local helper via macro: dispatch and remember the first error,
     * but never skip later safety events because an action failed. */
#define POLL_DISPATCH(ev)                                                  \
    do {                                                                   \
        lm_err_t e = lm_app_dispatch(app, (ev), inputs->now_ms, ops);      \
        if (e != LM_OK && first_err == LM_OK) {                            \
            first_err = e;                                                 \
        }                                                                  \
    } while (0)

    /* 1. Link loss / transport violation: stop capture and speech and
     *    discard unsaved media before anything else this poll. */
    if (inputs->radio_link_down || inputs->radio_transport_error) {
        POLL_DISPATCH(LM_EVENT_DISCONNECT);
    }
    /* 2. Physical mute: abort recording with minimum latency. */
    if (inputs->muted != app->sm.muted) {
        POLL_DISPATCH(inputs->muted ? LM_EVENT_MUTE_ON : LM_EVENT_MUTE_OFF);
    }
    /* 3. Protocol session level vs state machine. CONNECT only ever
     *    means an authenticated session (radio.h), never mere BLE. A
     *    link-down/transport-error edge overrides a stale session_ready
     *    level in the same poll: never reconnect on a dead link. */
    bool session_ready = inputs->session_ready &&
                         !inputs->radio_link_down &&
                         !inputs->radio_transport_error;
    if (session_ready != app->sm.connected) {
        POLL_DISPATCH(session_ready ? LM_EVENT_CONNECT
                                    : LM_EVENT_DISCONNECT);
    }
    /* 4. Deliberate button press. */
    switch (lm_button_sample(&app->button, inputs->button_raw_pressed,
                             inputs->now_ms)) {
    case LM_BUTTON_SHORT: POLL_DISPATCH(LM_EVENT_BUTTON_SHORT); break;
    case LM_BUTTON_LONG: POLL_DISPATCH(LM_EVENT_BUTTON_LONG); break;
    case LM_BUTTON_EXTRA_LONG:
        POLL_DISPATCH(LM_EVENT_BUTTON_EXTRA_LONG);
        break;
    default: break;
    }
    /* 5. Battery / overheat inputs. */
    if (inputs->battery_valid &&
        lm_battery_classifier_update(&app->battery, inputs->battery_mv)) {
        POLL_DISPATCH(app->battery.level == LM_BATTERY_CRITICAL
                          ? LM_EVENT_BATTERY_CRITICAL
                      : app->battery.level == LM_BATTERY_LOW
                          ? LM_EVENT_BATTERY_LOW
                          : LM_EVENT_BATTERY_OK);
    }
    if (inputs->overheated != app->sm.overheated) {
        POLL_DISPATCH(inputs->overheated ? LM_EVENT_OVERHEAT_ON
                                         : LM_EVENT_OVERHEAT_OFF);
    }
    /* 6. Watchdog: an active state that outlives its budget returns
     *    to resting with unsaved media discarded. */
    uint32_t timeout = lm_app_state_timeout_ms(app->sm.state);
    if (timeout != 0 &&
        (uint32_t)(inputs->now_ms - app->state_entered_ms) >= timeout) {
        POLL_DISPATCH(LM_EVENT_TIMEOUT);
    }
#undef POLL_DISPATCH
    return first_err;
}

#include "state_machine.h"

/* See state_machine.h for the invariant list and firmware/README.md for
 * the full transition table. */

static bool is_button(lm_event_t event)
{
    return event == LM_EVENT_BUTTON_SHORT || event == LM_EVENT_BUTTON_LONG ||
           event == LM_EVENT_BUTTON_EXTRA_LONG;
}

static bool is_active(lm_state_t state)
{
    return state == LM_STATE_ASKING || state == LM_STATE_RECORDING_QUESTION ||
           state == LM_STATE_CAPTURING || state == LM_STATE_PHOTO ||
           state == LM_STATE_VIDEO || state == LM_STATE_SENDING ||
           state == LM_STATE_WAITING_ANSWER || state == LM_STATE_PLAYING;
}

/* Where the machine parks when a session ends. */
static lm_state_t resting_state(const lm_sm_t *sm)
{
    return sm->battery == LM_BATTERY_CRITICAL ? LM_STATE_LOW_BATTERY
                                              : LM_STATE_IDLE;
}

/* Actions needed to tear down whatever the current state is doing.
 * Everything unsaved is discarded; playback/recording/video stop. */
static uint32_t abort_actions(const lm_sm_t *sm)
{
    switch (sm->state) {
    case LM_STATE_RECORDING_QUESTION:
        return LM_ACTION_STOP_RECORD | LM_ACTION_DISCARD_RECORDING;
    case LM_STATE_VIDEO:
        return LM_ACTION_STOP_VIDEO | LM_ACTION_DISCARD_MEDIA;
    case LM_STATE_PLAYING:
        return LM_ACTION_STOP_PLAYBACK;
    case LM_STATE_CAPTURING:
        /* Question audio exists and is unsaved; photo may be partial. */
        return LM_ACTION_DISCARD_RECORDING | LM_ACTION_DISCARD_MEDIA;
    case LM_STATE_ASKING:
    case LM_STATE_PHOTO:
    case LM_STATE_SENDING:
    case LM_STATE_WAITING_ANSWER:
        return sm->has_unsaved_media ? LM_ACTION_DISCARD_MEDIA
                                     : LM_ACTION_NONE;
    default:
        return LM_ACTION_NONE;
    }
}

static uint32_t abort_to_resting(lm_sm_t *sm)
{
    uint32_t actions = abort_actions(sm);
    sm->state = resting_state(sm);
    sm->session = LM_SESSION_NONE;
    sm->has_unsaved_media = false;
    return actions;
}

void lm_sm_init(lm_sm_t *sm)
{
    sm->state = LM_STATE_IDLE;
    sm->session = LM_SESSION_NONE;
    sm->battery = LM_BATTERY_OK;
    sm->muted = true;      /* fail-closed until sense pin is read */
    sm->connected = false; /* fail-closed until authenticated link */
    sm->overheated = false;
    sm->has_unsaved_media = false;
}

/* Guard checks for starting a session from IDLE. Refusal order is
 * deliberate: mute (privacy) first, then link, then battery.
 * Photo needs no microphone, so mute does not refuse it. */
static uint32_t start_session(lm_sm_t *sm, lm_capture_session_t session)
{
    bool needs_mic = session == LM_SESSION_ASK || session == LM_SESSION_VIDEO;
    if (needs_mic && sm->muted) {
        return LM_ACTION_REFUSE_MUTED;
    }
    if (!sm->connected) {
        return LM_ACTION_REFUSE_DISCONNECTED;
    }
    if (sm->battery == LM_BATTERY_LOW && session == LM_SESSION_VIDEO) {
        return LM_ACTION_REFUSE_LOW_BATTERY; /* video refused first */
    }
    if (sm->battery == LM_BATTERY_CRITICAL) {
        return LM_ACTION_REFUSE_LOW_BATTERY;
    }
    sm->session = session;
    switch (session) {
    case LM_SESSION_ASK:
        sm->state = LM_STATE_ASKING;
        return LM_ACTION_NONE; /* recorder starts on SESSION_READY */
    case LM_SESSION_PHOTO:
        sm->state = LM_STATE_PHOTO;
        return LM_ACTION_CAPTURE_PHOTO;
    case LM_SESSION_VIDEO:
        sm->state = LM_STATE_VIDEO;
        return LM_ACTION_START_VIDEO;
    default:
        sm->session = LM_SESSION_NONE;
        return LM_ACTION_NONE;
    }
}

uint32_t lm_sm_handle(lm_sm_t *sm, lm_event_t event)
{
    /* ---- Global safety events, handled in every state ---- */

    switch (event) {
    case LM_EVENT_MUTE_ON:
        sm->muted = true;
        /* Mic-using sessions abort and discard immediately. Photo,
         * sending, waiting, and playback use no microphone and continue. */
        if (sm->state == LM_STATE_ASKING ||
            sm->state == LM_STATE_RECORDING_QUESTION ||
            sm->state == LM_STATE_CAPTURING || sm->state == LM_STATE_VIDEO) {
            return abort_to_resting(sm);
        }
        return LM_ACTION_NONE;
    case LM_EVENT_MUTE_OFF:
        sm->muted = false; /* never auto-resumes anything */
        return LM_ACTION_NONE;
    case LM_EVENT_CONNECT:
        sm->connected = true;
        return LM_ACTION_NONE;
    case LM_EVENT_DISCONNECT:
        sm->connected = false;
        if (is_active(sm->state)) {
            return abort_to_resting(sm); /* stops playback + capture */
        }
        return LM_ACTION_NONE;
    case LM_EVENT_OVERHEAT_ON:
        sm->overheated = true;
        if (is_active(sm->state)) {
            uint32_t actions = abort_actions(sm);
            sm->state = LM_STATE_ERROR;
            sm->session = LM_SESSION_NONE;
            sm->has_unsaved_media = false;
            return actions;
        }
        if (sm->state == LM_STATE_IDLE) {
            sm->state = LM_STATE_ERROR;
        }
        return LM_ACTION_NONE;
    case LM_EVENT_OVERHEAT_OFF:
        sm->overheated = false;
        if (sm->state == LM_STATE_ERROR) {
            sm->state = resting_state(sm);
        }
        return LM_ACTION_NONE;
    case LM_EVENT_BATTERY_CRITICAL:
        sm->battery = LM_BATTERY_CRITICAL;
        if (is_active(sm->state)) {
            return abort_to_resting(sm); /* resting == LOW_BATTERY here */
        }
        if (sm->state == LM_STATE_IDLE) {
            sm->state = LM_STATE_LOW_BATTERY;
        }
        return LM_ACTION_NONE;
    case LM_EVENT_BATTERY_LOW:
        if (sm->battery == LM_BATTERY_CRITICAL &&
            sm->state == LM_STATE_LOW_BATTERY) {
            sm->battery = LM_BATTERY_LOW;
            sm->state = LM_STATE_IDLE; /* recovered enough for ask/photo */
            return LM_ACTION_NONE;
        }
        sm->battery = LM_BATTERY_LOW;
        if (sm->state == LM_STATE_VIDEO) {
            /* Video is refused first at low battery: stop gracefully and
             * send what was deliberately recorded instead of discarding. */
            sm->state = LM_STATE_SENDING;
            sm->has_unsaved_media = true;
            return LM_ACTION_STOP_VIDEO | LM_ACTION_SEND_MEDIA;
        }
        return LM_ACTION_NONE;
    case LM_EVENT_BATTERY_OK:
        sm->battery = LM_BATTERY_OK;
        if (sm->state == LM_STATE_LOW_BATTERY) {
            sm->state = LM_STATE_IDLE;
        }
        return LM_ACTION_NONE;
    case LM_EVENT_ERROR_OCCURRED:
        if (is_active(sm->state)) {
            uint32_t actions = abort_actions(sm);
            sm->state = LM_STATE_ERROR;
            sm->session = LM_SESSION_NONE;
            sm->has_unsaved_media = false;
            return actions;
        }
        return LM_ACTION_NONE;
    case LM_EVENT_CANCEL:
    case LM_EVENT_TIMEOUT:
        /* Watchdog timeout and cancel share semantics: stop, discard
         * unsaved media, return to resting. ERROR clears only when not
         * overheated. */
        if (is_active(sm->state)) {
            return abort_to_resting(sm);
        }
        if (sm->state == LM_STATE_ERROR && !sm->overheated) {
            sm->state = resting_state(sm);
        }
        return LM_ACTION_NONE;
    default:
        break;
    }

    /* ---- Per-state session events ---- */

    switch (sm->state) {
    case LM_STATE_IDLE:
        if (sm->overheated) {
            return (event == LM_EVENT_BUTTON_SHORT ||
                    event == LM_EVENT_BUTTON_LONG ||
                    event == LM_EVENT_BUTTON_EXTRA_LONG)
                       ? LM_ACTION_REFUSE_OVERHEATED
                       : LM_ACTION_NONE;
        }
        switch (event) {
        case LM_EVENT_BUTTON_SHORT:
            return start_session(sm, LM_SESSION_ASK);
        case LM_EVENT_BUTTON_LONG:
            return start_session(sm, LM_SESSION_PHOTO);
        case LM_EVENT_BUTTON_EXTRA_LONG:
            return start_session(sm, LM_SESSION_VIDEO);
        default:
            return LM_ACTION_NONE;
        }
    case LM_STATE_LOW_BATTERY:
        if (event == LM_EVENT_BUTTON_SHORT || event == LM_EVENT_BUTTON_LONG ||
            event == LM_EVENT_BUTTON_EXTRA_LONG) {
            return LM_ACTION_REFUSE_LOW_BATTERY;
        }
        return LM_ACTION_NONE;
    case LM_STATE_ASKING:
        if (event == LM_EVENT_SESSION_READY) {
            if (sm->muted) { /* mute raced session setup */
                return abort_to_resting(sm) | LM_ACTION_REFUSE_MUTED;
            }
            sm->state = LM_STATE_RECORDING_QUESTION;
            return LM_ACTION_START_RECORD;
        }
        return is_button(event) ? LM_ACTION_REFUSE_BUSY : LM_ACTION_NONE;
    case LM_STATE_RECORDING_QUESTION:
        if (event == LM_EVENT_BUTTON_SHORT || event == LM_EVENT_RECORD_DONE) {
            sm->state = LM_STATE_CAPTURING;
            return LM_ACTION_STOP_RECORD | LM_ACTION_CAPTURE_PHOTO;
        }
        return is_button(event) ? LM_ACTION_REFUSE_BUSY : LM_ACTION_NONE;
    case LM_STATE_CAPTURING:
        if (event == LM_EVENT_CAPTURE_DONE) {
            sm->state = LM_STATE_SENDING;
            sm->has_unsaved_media = true;
            return LM_ACTION_SEND_REQUEST;
        }
        return is_button(event) ? LM_ACTION_REFUSE_BUSY : LM_ACTION_NONE;
    case LM_STATE_PHOTO:
        if (event == LM_EVENT_PHOTO_DONE) {
            sm->state = LM_STATE_SENDING;
            sm->has_unsaved_media = true;
            return LM_ACTION_SEND_MEDIA;
        }
        return is_button(event) ? LM_ACTION_REFUSE_BUSY : LM_ACTION_NONE;
    case LM_STATE_VIDEO:
        if (event == LM_EVENT_BUTTON_SHORT || event == LM_EVENT_VIDEO_DONE) {
            sm->state = LM_STATE_SENDING;
            sm->has_unsaved_media = true;
            return LM_ACTION_STOP_VIDEO | LM_ACTION_SEND_MEDIA;
        }
        return is_button(event) ? LM_ACTION_REFUSE_BUSY : LM_ACTION_NONE;
    case LM_STATE_SENDING:
        if (event == LM_EVENT_SEND_DONE) {
            sm->has_unsaved_media = false;
            if (sm->session == LM_SESSION_ASK) {
                sm->state = LM_STATE_WAITING_ANSWER;
            } else {
                sm->state = resting_state(sm);
                sm->session = LM_SESSION_NONE;
            }
            return LM_ACTION_NONE;
        }
        return is_button(event) ? LM_ACTION_REFUSE_BUSY : LM_ACTION_NONE;
    case LM_STATE_WAITING_ANSWER:
        if (event == LM_EVENT_ANSWER_START) {
            sm->state = LM_STATE_PLAYING;
            return LM_ACTION_START_PLAYBACK;
        }
        return is_button(event) ? LM_ACTION_REFUSE_BUSY : LM_ACTION_NONE;
    case LM_STATE_PLAYING:
        if (event == LM_EVENT_ANSWER_DONE) {
            sm->state = resting_state(sm);
            sm->session = LM_SESSION_NONE;
            return LM_ACTION_NONE;
        }
        if (event == LM_EVENT_BUTTON_SHORT) { /* stop speech */
            sm->state = resting_state(sm);
            sm->session = LM_SESSION_NONE;
            return LM_ACTION_STOP_PLAYBACK;
        }
        return is_button(event) ? LM_ACTION_REFUSE_BUSY : LM_ACTION_NONE;
    case LM_STATE_ERROR:
        if (event == LM_EVENT_BUTTON_SHORT || event == LM_EVENT_BUTTON_LONG ||
            event == LM_EVENT_BUTTON_EXTRA_LONG) {
            return sm->overheated ? LM_ACTION_REFUSE_OVERHEATED
                                  : LM_ACTION_REFUSE_BUSY;
        }
        return LM_ACTION_NONE;
    }
    return LM_ACTION_NONE;
}

const char *lm_state_name(lm_state_t state)
{
    switch (state) {
    case LM_STATE_IDLE: return "idle";
    case LM_STATE_ASKING: return "asking";
    case LM_STATE_RECORDING_QUESTION: return "recording-question";
    case LM_STATE_CAPTURING: return "capturing";
    case LM_STATE_PHOTO: return "photo";
    case LM_STATE_VIDEO: return "video";
    case LM_STATE_SENDING: return "sending";
    case LM_STATE_WAITING_ANSWER: return "waiting-answer";
    case LM_STATE_PLAYING: return "playing";
    case LM_STATE_ERROR: return "error";
    case LM_STATE_LOW_BATTERY: return "low-battery";
    }
    return "unknown";
}

const char *lm_event_name(lm_event_t event)
{
    switch (event) {
    case LM_EVENT_BUTTON_SHORT: return "button-short";
    case LM_EVENT_BUTTON_LONG: return "button-long";
    case LM_EVENT_BUTTON_EXTRA_LONG: return "button-extra-long";
    case LM_EVENT_MUTE_ON: return "mute-on";
    case LM_EVENT_MUTE_OFF: return "mute-off";
    case LM_EVENT_CANCEL: return "cancel";
    case LM_EVENT_CONNECT: return "connect";
    case LM_EVENT_DISCONNECT: return "disconnect";
    case LM_EVENT_TIMEOUT: return "timeout";
    case LM_EVENT_SESSION_READY: return "session-ready";
    case LM_EVENT_RECORD_DONE: return "record-done";
    case LM_EVENT_CAPTURE_DONE: return "capture-done";
    case LM_EVENT_PHOTO_DONE: return "photo-done";
    case LM_EVENT_VIDEO_DONE: return "video-done";
    case LM_EVENT_SEND_DONE: return "send-done";
    case LM_EVENT_ANSWER_START: return "answer-start";
    case LM_EVENT_ANSWER_DONE: return "answer-done";
    case LM_EVENT_BATTERY_LOW: return "battery-low";
    case LM_EVENT_BATTERY_CRITICAL: return "battery-critical";
    case LM_EVENT_BATTERY_OK: return "battery-ok";
    case LM_EVENT_OVERHEAT_ON: return "overheat-on";
    case LM_EVENT_OVERHEAT_OFF: return "overheat-off";
    case LM_EVENT_ERROR_OCCURRED: return "error-occurred";
    }
    return "unknown";
}

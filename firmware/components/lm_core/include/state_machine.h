#ifndef LM_STATE_MACHINE_H
#define LM_STATE_MACHINE_H

#include <stdbool.h>
#include <stdint.h>

/*
 * LensMate glasses state machine: pure C, no hardware or OS dependency,
 * fully host-testable. The caller feeds events in and executes the returned
 * action bitmask (start/stop recording, capture, send, play, discard...).
 * The machine never touches hardware itself.
 *
 * Button mapping (bench proposal, TODO: reconcile with phone UX):
 *   short press       -> ask (record question, capture one photo, send,
 *                        wait, play answer). Short press also stops the
 *                        question recording, stops video, stops speech.
 *   long press        -> deliberate photo (sent to phone, no answer wait)
 *   extra-long press  -> deliberate short video (audio included)
 *
 * Safety invariants enforced here (all covered by host tests):
 *   - Mute refuses ask/video immediately; mute during ask/record/video
 *     aborts and discards. Photo (no microphone) is allowed while muted.
 *     Unmuting never auto-resumes anything.
 *   - Capture/record actions are emitted only from a deliberate button
 *     press in IDLE (plus the one ask-flow photo after the question).
 *   - No capture-light state or action exists anywhere.
 *   - Disconnect stops playback and capture and discards unsaved media.
 *     Capture is refused while disconnected (no local media storage).
 *   - Cancel discards unsaved media and stops speech.
 *   - Low battery refuses video first (ask/photo still allowed); critical
 *     battery refuses everything and parks in LOW_BATTERY until recovery.
 *   - Overheat input aborts to ERROR; watchdog TIMEOUT returns to IDLE.
 *   - Boot state is fail-closed: muted and disconnected until the caller
 *     reads the real mute pin and establishes an authenticated link.
 */

typedef enum {
    LM_STATE_IDLE = 0,
    LM_STATE_ASKING,            /* ask session started, recorder not yet on */
    LM_STATE_RECORDING_QUESTION,
    LM_STATE_CAPTURING,         /* one vision photo for the ask flow */
    LM_STATE_PHOTO,             /* deliberate photo capture */
    LM_STATE_VIDEO,             /* deliberate video recording */
    LM_STATE_SENDING,           /* request/media transfer to phone */
    LM_STATE_WAITING_ANSWER,
    LM_STATE_PLAYING,           /* private answer playback on glasses */
    LM_STATE_ERROR,
    LM_STATE_LOW_BATTERY
} lm_state_t;

typedef enum {
    LM_EVENT_BUTTON_SHORT = 0,
    LM_EVENT_BUTTON_LONG,
    LM_EVENT_BUTTON_EXTRA_LONG,
    LM_EVENT_MUTE_ON,
    LM_EVENT_MUTE_OFF,
    LM_EVENT_CANCEL,
    LM_EVENT_CONNECT,     /* authenticated phone link established */
    LM_EVENT_DISCONNECT,
    LM_EVENT_TIMEOUT,     /* per-state watchdog expiry */
    LM_EVENT_SESSION_READY, /* ask session prepared; recorder may start */
    LM_EVENT_RECORD_DONE,   /* question finished (stop press handled in SM,
                               or max-duration/VAD from caller) */
    LM_EVENT_CAPTURE_DONE,  /* ask-flow photo captured */
    LM_EVENT_PHOTO_DONE,    /* deliberate photo captured */
    LM_EVENT_VIDEO_DONE,    /* video max duration reached */
    LM_EVENT_SEND_DONE,     /* transfer acknowledged by phone */
    LM_EVENT_ANSWER_START,  /* answer audio started arriving */
    LM_EVENT_ANSWER_DONE,
    LM_EVENT_BATTERY_LOW,
    LM_EVENT_BATTERY_CRITICAL,
    LM_EVENT_BATTERY_OK,
    LM_EVENT_OVERHEAT_ON,   /* placeholder thermal input, see power module */
    LM_EVENT_OVERHEAT_OFF,
    LM_EVENT_ERROR_OCCURRED
} lm_event_t;

/* Actions for the caller to execute. Bitmask; LM_ACTION_NONE == 0. */
enum {
    LM_ACTION_NONE = 0,
    LM_ACTION_START_RECORD = 1u << 0,
    LM_ACTION_STOP_RECORD = 1u << 1,
    LM_ACTION_DISCARD_RECORDING = 1u << 2,
    LM_ACTION_CAPTURE_PHOTO = 1u << 3,
    LM_ACTION_START_VIDEO = 1u << 4,
    LM_ACTION_STOP_VIDEO = 1u << 5,
    LM_ACTION_DISCARD_MEDIA = 1u << 6,
    LM_ACTION_SEND_REQUEST = 1u << 7, /* ask: question audio + photo */
    LM_ACTION_SEND_MEDIA = 1u << 8,   /* photo/video transfer */
    LM_ACTION_START_PLAYBACK = 1u << 9,
    LM_ACTION_STOP_PLAYBACK = 1u << 10,
    LM_ACTION_REFUSE_MUTED = 1u << 11,
    LM_ACTION_REFUSE_LOW_BATTERY = 1u << 12,
    LM_ACTION_REFUSE_DISCONNECTED = 1u << 13,
    LM_ACTION_REFUSE_OVERHEATED = 1u << 14,
    LM_ACTION_REFUSE_BUSY = 1u << 15
};

typedef enum {
    LM_BATTERY_OK = 0,
    LM_BATTERY_LOW,      /* refuse video; ask/photo still allowed */
    LM_BATTERY_CRITICAL  /* refuse ask/photo/video; park in LOW_BATTERY */
} lm_battery_level_t;

typedef enum {
    LM_SESSION_NONE = 0,
    LM_SESSION_ASK,
    LM_SESSION_PHOTO,
    LM_SESSION_VIDEO
} lm_capture_session_t;

typedef struct {
    lm_state_t state;
    lm_capture_session_t session;
    lm_battery_level_t battery;
    bool muted;            /* true at boot until sense pin is read */
    bool connected;        /* false at boot until authenticated link */
    bool overheated;
    bool has_unsaved_media; /* captured but not yet acknowledged by phone */
} lm_sm_t;

/* Fail-closed boot: IDLE, muted, disconnected, battery unknown-but-OK level
 * until the power module reports; caller must feed real mute/battery/link
 * events before any capture can start. */
void lm_sm_init(lm_sm_t *sm);

/* Feed one event; returns the action bitmask to execute. */
uint32_t lm_sm_handle(lm_sm_t *sm, lm_event_t event);

const char *lm_state_name(lm_state_t state);
const char *lm_event_name(lm_event_t event);

#endif /* LM_STATE_MACHINE_H */

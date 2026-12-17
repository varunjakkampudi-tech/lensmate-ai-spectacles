#ifndef LM_APP_H
#define LM_APP_H

#include <stdbool.h>
#include <stdint.h>

#include "button.h"
#include "lm_err.h"
#include "power.h"
#include "radio.h"
#include "state_machine.h"

/*
 * Application controller: the host-testable wiring between the state
 * machine and the hardware boundaries (button, mute, camera, radio,
 * audio). app_main.c owns only the ESP-IDF glue -- reading pins/clock,
 * supplying lm_app_ops_t backed by mic/camera/speaker/radio modules,
 * and the poll loop. Everything decidable without hardware lives here
 * and is covered by firmware/host-tests with fake ops:
 *
 *  - Event priority per poll: radio link-down/transport-error and mute
 *    first (stop capture/speech with minimum latency), then session
 *    connect/disconnect edges, button, battery, overheat, watchdog.
 *  - Action execution order: stops and discards before starts, so an
 *    abort never leaves the mic/camera/speaker running while a new
 *    action starts. Refusals touch no hardware.
 *  - Failure handling: any ops failure feeds LM_EVENT_ERROR_OCCURRED
 *    back into the state machine and executes the resulting teardown
 *    actions, bounded so a failing teardown cannot loop forever.
 *  - Photo completion: a successful capture_photo op feeds
 *    CAPTURE_DONE/PHOTO_DONE according to the current state. Send ops
 *    returning LM_OK mean "queued", not acknowledged: SEND_DONE,
 *    ANSWER_START/DONE, RECORD_DONE and VIDEO_DONE arrive from the
 *    protocol/audio layer via lm_app_dispatch, never invented here.
 *  - ASKING auto-advance: SESSION_READY is fed automatically only when
 *    ask_session_ready was explicitly enabled (bench builds before the
 *    protocol layer exists). Default off: without a protocol session
 *    the ask watchdog expires and the machine returns to IDLE instead
 *    of recording into a session that does not exist.
 *
 * No capture light exists in any action or op. Physical mute is read
 * by the caller every poll and also passed to mic_start, which refuses
 * independently (mic.h): two layers, neither optional.
 */

typedef struct {
    void *ctx;
    /* Audio boundaries (mic.h / speaker.h). mic_start receives the
     * state machine's muted flag and must refuse when true. */
    lm_err_t (*mic_start)(void *ctx, bool muted);
    lm_err_t (*mic_stop)(void *ctx);
    lm_err_t (*speaker_start)(void *ctx);
    lm_err_t (*speaker_stop)(void *ctx);
    /* Camera boundary (camera.h): capture one photo into the caller's
     * buffer path. LM_OK means a frame exists; the controller then
     * feeds the matching *_DONE event. */
    lm_err_t (*capture_photo)(void *ctx);
    lm_err_t (*video_start)(void *ctx);
    lm_err_t (*video_stop)(void *ctx);
    /* Radio/protocol boundary: queue the encoded request/media for the
     * phone. Until the protocol layer exists these fail closed with
     * LM_ERR_NOT_SUPPORTED and the session tears down to ERROR. */
    lm_err_t (*send_request)(void *ctx);
    lm_err_t (*send_media)(void *ctx);
    /* Drop buffered unsaved audio/media from RAM. Nothing is persisted
     * locally (storage_none.h), so discard is a RAM zeroize/drop. */
    void (*discard_recording)(void *ctx);
    void (*discard_media)(void *ctx);
    /* User feedback for a refused press (private tone/log; never a
     * light). reason is one LM_ACTION_REFUSE_* bit. May be NULL. */
    void (*refuse)(void *ctx, uint32_t reason_action);
} lm_app_ops_t;

typedef struct {
    lm_sm_t sm;
    lm_button_t button;
    lm_battery_classifier_t battery;
    uint32_t state_entered_ms;
    bool ask_session_ready; /* see header: bench-only auto-advance */
} lm_app_t;

/* One poll's worth of boundary readings, gathered by app_main (or by
 * host tests). Radio edges are latched by the radio callback in
 * app_main and consumed here; session_ready is a level (protocol
 * session established), not BLE link state (radio.h). */
typedef struct {
    uint32_t now_ms;
    bool muted;            /* physical mute sense, read every poll */
    bool button_raw_pressed;
    bool battery_valid;    /* false: no reading this poll */
    uint32_t battery_mv;
    bool overheated;
    bool radio_link_down;       /* edge: BLE link dropped */
    bool radio_transport_error; /* edge: fragment violation/gap */
    bool session_ready;         /* level: authenticated protocol session */
} lm_app_inputs_t;

void lm_app_init(lm_app_t *app, uint32_t now_ms);

/* Per-state watchdog budget in ms; 0 = no watchdog for that state.
 * TODO(bench): tune from measured transfer/answer latency; these only
 * guarantee the machine returns to IDLE instead of hanging. */
uint32_t lm_app_state_timeout_ms(lm_state_t state);

/* Feed one event, execute the resulting actions through ops, and feed
 * back completion/failure events as described above. Returns LM_OK
 * when every executed op succeeded, otherwise the first ops error
 * (the state machine has already been driven to its teardown state). */
lm_err_t lm_app_dispatch(lm_app_t *app, lm_event_t event, uint32_t now_ms,
                         const lm_app_ops_t *ops);

/* One poll iteration: translate boundary readings to events in safety
 * priority order and dispatch each. Returns the first ops error, if
 * any; polling continues regardless so mute/link-down are never
 * skipped because an earlier action failed. */
lm_err_t lm_app_poll(lm_app_t *app, const lm_app_inputs_t *inputs,
                     const lm_app_ops_t *ops);

#endif /* LM_APP_H */

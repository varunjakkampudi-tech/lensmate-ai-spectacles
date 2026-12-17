/*
 * LensMate glasses firmware entry point (ESP-IDF, ESP32-S3).
 *
 * Skeleton status: NOT yet compiled with ESP-IDF and NOT run on hardware.
 * The state machine and pure logic are host-tested (firmware/host-tests);
 * this glue, the radio protocol, and every hardware path still need bench
 * bring-up in the order given in firmware/README.md.
 *
 * Fail-closed by construction: boot state is muted + disconnected, radio
 * send paths return LM_ERR_NOT_SUPPORTED until pairing/auth/protocol are
 * implemented, and any hardware error feeds LM_EVENT_ERROR_OCCURRED.
 */
#include <stdbool.h>
#include <stdint.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "board.h"
#include "button.h"
#include "camera.h"
#include "mic.h"
#include "mute.h"
#include "power.h"
#include "radio.h"
#include "speaker.h"
#include "state_machine.h"

static const char *TAG = "lensmate";

static lm_sm_t s_sm;
static lm_button_t s_button;
static lm_battery_classifier_t s_battery;
static uint32_t s_state_entered_ms = 0;

/* Per-state watchdog budgets. TODO(bench): tune from measured transfer /
 * answer latency; these are placeholders that only guarantee the machine
 * eventually returns to IDLE instead of hanging in a capture state. */
static uint32_t state_timeout_ms(lm_state_t state)
{
    switch (state) {
    case LM_STATE_ASKING: return 5000;
    case LM_STATE_RECORDING_QUESTION: return 35000; /* 30 s question + slack */
    case LM_STATE_CAPTURING: return 10000;
    case LM_STATE_PHOTO: return 10000;
    case LM_STATE_VIDEO: return 65000; /* 60 s video + slack */
    case LM_STATE_SENDING: return 60000;
    case LM_STATE_WAITING_ANSWER: return 60000;
    case LM_STATE_PLAYING: return 70000;
    default: return 0; /* IDLE / ERROR / LOW_BATTERY: no watchdog */
    }
}

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static void dispatch(lm_event_t event); /* forward: execute may dispatch */

/* Execute state-machine actions. Data paths (question audio buffering,
 * media chunking, answer streaming) are TODO(protocol): until the radio
 * protocol is reconciled and implemented, send actions fail closed. */
static void execute_actions(uint32_t actions)
{
    if (actions == LM_ACTION_NONE) {
        return;
    }
    ESP_LOGI(TAG, "state=%s actions=0x%lx", lm_state_name(s_sm.state),
             (unsigned long)actions);

    if (actions & LM_ACTION_START_RECORD) {
        if (lm_mic_start(s_sm.muted) != LM_OK) {
            dispatch(LM_EVENT_ERROR_OCCURRED);
            return;
        }
        /* TODO(protocol): stream/buffer question audio in bounded chunks;
         * poll mute between reads and dispatch LM_EVENT_MUTE_ON on change. */
    }
    if (actions & LM_ACTION_STOP_RECORD) {
        lm_mic_stop();
    }
    if (actions & LM_ACTION_CAPTURE_PHOTO) {
        /* TODO(bench): verify camera pins first (board_config.h). Frame
         * handling (RAM buffer + chunked send) is TODO(protocol). */
        lm_err_t err = lm_camera_capture_photo(NULL, NULL);
        if (err == LM_ERR_INVALID) {
            ESP_LOGW(TAG, "photo capture not wired yet (skeleton)");
        }
    }
    if (actions & LM_ACTION_START_VIDEO) {
        if (lm_camera_start_video() != LM_OK) {
            dispatch(LM_EVENT_ERROR_OCCURRED);
            return;
        }
    }
    if (actions & LM_ACTION_STOP_VIDEO) {
        lm_camera_stop_video();
    }
    if (actions & (LM_ACTION_SEND_REQUEST | LM_ACTION_SEND_MEDIA)) {
        /* Fail closed: no authenticated protocol implementation yet. */
        ESP_LOGW(TAG, "send path not implemented; failing closed");
        dispatch(LM_EVENT_ERROR_OCCURRED);
        return;
    }
    if (actions & LM_ACTION_START_PLAYBACK) {
        if (lm_speaker_start() != LM_OK) {
            dispatch(LM_EVENT_ERROR_OCCURRED);
            return;
        }
        /* TODO(protocol): stream answer audio; stop on disconnect/cancel. */
    }
    if (actions & LM_ACTION_STOP_PLAYBACK) {
        lm_speaker_stop();
    }
    if (actions & LM_ACTION_DISCARD_RECORDING) {
        /* TODO(protocol): drop buffered question audio from RAM. */
        ESP_LOGI(TAG, "discarded unsaved recording");
    }
    if (actions & LM_ACTION_DISCARD_MEDIA) {
        /* TODO(protocol): drop buffered media from RAM; nothing was
         * persisted locally (storage_none). */
        ESP_LOGI(TAG, "discarded unsaved media");
    }
    if (actions & LM_ACTION_REFUSE_MUTED) {
        ESP_LOGI(TAG, "refused: microphone muted");
        /* TODO(bench): short private refusal tone via speaker, measured
         * for leakage; never any light. */
    }
    if (actions & LM_ACTION_REFUSE_LOW_BATTERY) {
        ESP_LOGI(TAG, "refused: low battery");
    }
    if (actions & LM_ACTION_REFUSE_DISCONNECTED) {
        ESP_LOGI(TAG, "refused: phone not connected");
    }
    if (actions & LM_ACTION_REFUSE_OVERHEATED) {
        ESP_LOGI(TAG, "refused: overheated");
    }
    if (actions & LM_ACTION_REFUSE_BUSY) {
        ESP_LOGI(TAG, "refused: busy");
    }
}

static void dispatch(lm_event_t event)
{
    lm_state_t before = s_sm.state;
    uint32_t actions = lm_sm_handle(&s_sm, event);
    if (s_sm.state != before) {
        s_state_entered_ms = now_ms();
        ESP_LOGI(TAG, "%s --%s--> %s", lm_state_name(before),
                 lm_event_name(event), lm_state_name(s_sm.state));
    }
    execute_actions(actions);
    /* Ask session setup is currently trivial; when radio session setup
     * exists, SESSION_READY must wait for it. Mute is re-checked in the SM. */
    if (s_sm.state == LM_STATE_ASKING) {
        dispatch(LM_EVENT_SESSION_READY);
    }
}

void app_main(void)
{
    ESP_LOGI(TAG, "LensMate firmware skeleton starting");
    lm_sm_init(&s_sm);
    lm_button_init(&s_button);
    lm_battery_classifier_init(&s_battery);
    s_state_entered_ms = now_ms();

    if (lm_board_init() != LM_OK) {
        ESP_LOGE(TAG, "board init failed; staying fail-closed in IDLE");
    }
    /* Radio stack init only; no connection is claimed. LM_EVENT_CONNECT is
     * dispatched only when an authenticated session exists (TODO). */
    if (lm_radio_init() != LM_OK) {
        ESP_LOGW(TAG, "radio not ready (skeleton); captures will refuse");
    }

    /* Initial mute reading: machine boots muted, unmute only on evidence. */
    dispatch(lm_mute_is_muted() ? LM_EVENT_MUTE_ON : LM_EVENT_MUTE_OFF);
    /* No battery-sense pin yet: classifier starts at LOW, so video is
     * refused until real readings exist. TODO(bench): sense divider. */
    dispatch(LM_EVENT_BATTERY_LOW);

#ifdef LM_BENCH_UNSAFE_FORCE_CONNECTED
    /* BENCH ONLY: lets mic/camera/speaker paths be exercised before the
     * radio protocol exists. Never define in a wearable/release build;
     * remove once pairing/auth lands. */
    ESP_LOGW(TAG, "BENCH BUILD: forcing connected state (unsafe)");
    dispatch(LM_EVENT_CONNECT);
#endif

    while (true) {
        uint32_t now = now_ms();

        /* Mute is polled first, every iteration: mute-on must abort a
         * recording with minimum latency. TODO(bench): measure latency;
         * move to GPIO interrupt if polling is too slow. */
        bool muted = lm_mute_is_muted();
        if (muted != s_sm.muted) {
            dispatch(muted ? LM_EVENT_MUTE_ON : LM_EVENT_MUTE_OFF);
        }

        switch (lm_button_sample(&s_button, lm_button_gpio_pressed(), now)) {
        case LM_BUTTON_SHORT: dispatch(LM_EVENT_BUTTON_SHORT); break;
        case LM_BUTTON_LONG: dispatch(LM_EVENT_BUTTON_LONG); break;
        case LM_BUTTON_EXTRA_LONG: dispatch(LM_EVENT_BUTTON_EXTRA_LONG); break;
        default: break;
        }

        uint32_t millivolts = 0;
        if (lm_power_read_mv(&millivolts) == LM_OK &&
            lm_battery_classifier_update(&s_battery, millivolts)) {
            dispatch(s_battery.level == LM_BATTERY_CRITICAL
                         ? LM_EVENT_BATTERY_CRITICAL
                     : s_battery.level == LM_BATTERY_LOW
                         ? LM_EVENT_BATTERY_LOW
                         : LM_EVENT_BATTERY_OK);
        }
        if (lm_power_overheated() != s_sm.overheated) {
            dispatch(s_sm.overheated ? LM_EVENT_OVERHEAT_OFF
                                     : LM_EVENT_OVERHEAT_ON);
        }

        uint32_t timeout = state_timeout_ms(s_sm.state);
        if (timeout != 0 && (uint32_t)(now - s_state_entered_ms) >= timeout) {
            ESP_LOGW(TAG, "watchdog timeout in %s", lm_state_name(s_sm.state));
            dispatch(LM_EVENT_TIMEOUT);
        }

        vTaskDelay(pdMS_TO_TICKS(10)); /* TODO(bench): poll rate vs power */
    }
}

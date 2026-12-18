/*
 * LensMate glasses firmware entry point (ESP-IDF, ESP32-S3).
 *
 * This file is only the ESP-IDF glue: NVS ownership, identity-store
 * load, radio callback latching, hardware-backed lm_app_ops_t, and the
 * poll loop. Every decision that can be made without hardware lives in
 * lm_app.c / state_machine.c and is host-tested (firmware/host-tests).
 *
 * Honest status: ESP-IDF compile is verified in CI, not run on
 * hardware. The protocol layer is wired to the radio when a local
 * identity exists; session_ready asserts only after mutual auth and
 * the phone's sealed session_ready. First-pairing confirmation is
 * refused until private digit-prompt audio exists (pairing-ux.md),
 * and media send ops still fail closed outside the bench-only
 * LM_BENCH_UNSAFE_FORCE_CONNECTED build. Identity storage boundary:
 * lm_identity_store.h + docs/identity-key-storage.md; on the current
 * bench config (no NVS encryption) saving an identity is refused
 * unless LM_IDENTITY_ALLOW_PLAINTEXT_BENCH is explicitly defined for a
 * disposable bench identity.
 *
 * Fail-closed by construction: boot state is muted + disconnected, the
 * physical mute switch cuts INMP441 VDD and its sense pin is polled
 * first-class every iteration, no capture light exists or is driven,
 * and any hardware/protocol failure tears the session down through
 * LM_EVENT_ERROR_OCCURRED (lm_app.c).
 */
#ifdef ESP_PLATFORM

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "esp_err.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"

#include "board.h"
#include "button.h"
#include "camera.h"
#include "lm_app.h"
#include "lm_identity_store.h"
#include "lm_protocol.h"
#include "lm_session_crypto.h"
#include "mic.h"
#include "mute.h"
#include "power.h"
#include "radio.h"
#include "speaker.h"
#include "state_machine.h"

static const char *TAG = "lensmate";

static lm_app_t s_app;
static lm_identity_store_t s_identity_store;
static bool s_identity_store_ready = false;
static bool s_has_local_identity = false;
static bool s_has_paired_peer = false;
static bool s_video_started = false;
static lm_protocol_t s_protocol;
static bool s_protocol_ready = false;
static uint8_t s_local_public[32];
static uint8_t s_peer_public[32];

/* Latched by the NimBLE host-task callback (must not block there);
 * consumed by the poll loop, which owns all state-machine work. */
static volatile bool s_radio_link_down = false;
static volatile bool s_radio_transport_error = false;

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

/* ------------------------------------------------------- radio latch */

static void on_radio_event(lm_radio_event_t event, void *ctx)
{
    (void)ctx;
    if (s_protocol_ready) {
        lm_protocol_radio_on_event(event, &s_protocol);
    }
    switch (event) {
    case LM_RADIO_EVENT_LINK_DOWN:
        s_radio_link_down = true;
        break;
    case LM_RADIO_EVENT_TRANSPORT_ERROR:
        s_radio_transport_error = true;
        break;
    case LM_RADIO_EVENT_LINK_ENCRYPTED:
    case LM_RADIO_EVENT_MTU_CHANGED:
        /* BLE link state is not a protocol session: nothing here may
         * mark the glasses connected for capture (radio.h). */
        break;
    }
}

static void on_radio_frame(lm_ble_channel_t channel, const uint8_t *frame,
                           size_t len, void *ctx)
{
    (void)ctx;
    if (!s_protocol_ready) {
        ESP_LOGW(TAG, "dropping %u-byte frame: no local identity/protocol",
                 (unsigned)len);
        return;
    }
    /* Unvalidated wire data: protocol layer validates; never log it.
     * TODO(bench): marshal to app task if crypto latency blocks NimBLE. */
    lm_protocol_radio_on_frame(channel, frame, len, &s_protocol);
}

/* --------------------------------------------------------- app ops */

static lm_err_t op_mic_start(void *ctx, bool muted)
{
    (void)ctx;
    /* lm_mic_start refuses independently when muted; the physical
     * switch cutting INMP441 VDD is the primary guarantee. */
    return lm_mic_start(muted);
}

static lm_err_t op_mic_stop(void *ctx)
{
    (void)ctx;
    return lm_mic_stop();
}

static lm_err_t op_speaker_start(void *ctx)
{
    (void)ctx;
    return lm_speaker_start();
}

static lm_err_t op_speaker_stop(void *ctx)
{
    (void)ctx;
    return lm_speaker_stop();
}

static void on_photo_frame(const uint8_t *jpeg, size_t len, void *ctx)
{
    (void)jpeg;
    size_t *len_out = (size_t *)ctx;
    *len_out = len;
    /* TODO(protocol): copy the frame into a bounded PSRAM buffer for
     * chunked send. Until the send path exists the frame is dropped
     * here and send_request/send_media fail closed, so the session
     * ends in ERROR instead of pretending the photo was delivered. */
}

static lm_err_t op_capture_photo(void *ctx)
{
    (void)ctx;
    size_t jpeg_len = 0;
    lm_err_t err = lm_camera_capture_photo(on_photo_frame, &jpeg_len);
    if (err == LM_OK) {
        ESP_LOGI(TAG, "captured photo (%u bytes, not yet sendable)",
                 (unsigned)jpeg_len);
    }
    return err;
}

static lm_err_t op_video_start(void *ctx)
{
    (void)ctx;
    lm_err_t err = lm_camera_start_video(); /* NOT_SUPPORTED skeleton */
    s_video_started = err == LM_OK;
    return err;
}

static lm_err_t op_video_stop(void *ctx)
{
    (void)ctx;
    if (!s_video_started) {
        return LM_OK; /* teardown of a video that never started */
    }
    s_video_started = false;
    return lm_camera_stop_video();
}

static lm_err_t op_send_request(void *ctx)
{
    (void)ctx;
    if (!s_protocol_ready || !lm_protocol_session_ready(&s_protocol)) {
        return LM_ERR_DISCONNECTED;
    }
    /* Request payload assembly (question audio + photo metadata) is
     * the next wiring step; until then fail closed rather than send
     * a heartbeat and pretend the request was delivered. */
    ESP_LOGW(TAG, "request payload not wired; failing closed");
    return LM_ERR_NOT_SUPPORTED;
}

static lm_err_t op_send_media(void *ctx)
{
    (void)ctx;
    ESP_LOGW(TAG, "send_media not implemented; failing closed");
    return LM_ERR_NOT_SUPPORTED;
}

static void op_discard_recording(void *ctx)
{
    (void)ctx;
    /* TODO(protocol): zeroize/drop buffered question audio. Nothing is
     * buffered yet (no audio task), and nothing is persisted locally. */
    ESP_LOGI(TAG, "discarded unsaved recording");
}

static void op_discard_media(void *ctx)
{
    (void)ctx;
    ESP_LOGI(TAG, "discarded unsaved media");
}

static void op_refuse(void *ctx, uint32_t reason_action)
{
    (void)ctx;
    const char *reason = "busy";
    if (reason_action == LM_ACTION_REFUSE_MUTED) {
        reason = "microphone muted";
    } else if (reason_action == LM_ACTION_REFUSE_LOW_BATTERY) {
        reason = "low battery";
    } else if (reason_action == LM_ACTION_REFUSE_DISCONNECTED) {
        reason = "phone not connected";
    } else if (reason_action == LM_ACTION_REFUSE_OVERHEATED) {
        reason = "overheated";
    }
    ESP_LOGI(TAG, "refused: %s", reason);
    /* TODO(bench): short private refusal tone via speaker, measured
     * for leakage; never any light. */
}

static const lm_app_ops_t k_ops = {
    .ctx = NULL,
    .mic_start = op_mic_start,
    .mic_stop = op_mic_stop,
    .speaker_start = op_speaker_start,
    .speaker_stop = op_speaker_stop,
    .capture_photo = op_capture_photo,
    .video_start = op_video_start,
    .video_stop = op_video_stop,
    .send_request = op_send_request,
    .send_media = op_send_media,
    .discard_recording = op_discard_recording,
    .discard_media = op_discard_media,
    .refuse = op_refuse,
};

/* ------------------------------------------------------------- boot */

/* app_main is the single NVS owner: identity store and NimBLE bond
 * storage both live in the default NVS partition and both assume this
 * ran first. Never erase NVS silently on a version/full error: that
 * would destroy identity + bonds on boot (docs/identity-key-storage.md
 * factory-reset procedure is the only erase path). */
static bool init_nvs(void)
{
    esp_err_t err = nvs_flash_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nvs init failed: %d; identity/radio unavailable",
                 (int)err);
        return false;
    }
    return true;
}

static void init_identity_store(void)
{
    const lm_identity_backend_t *backend =
        lm_identity_store_platform_backend();
#ifdef LM_IDENTITY_ALLOW_PLAINTEXT_BENCH
    /* Bench only: identity seed would persist to plaintext NVS.
     * Disposable identity, never a production one; see design doc. */
    ESP_LOGW(TAG, "BENCH BUILD: plaintext identity storage allowed");
    const bool allow_plaintext = true;
#else
    const bool allow_plaintext = false;
#endif
    if (lm_identity_store_init(&s_identity_store, backend,
                               allow_plaintext) != LM_OK) {
        ESP_LOGE(TAG, "identity store unavailable; pairing disabled");
        return;
    }
    s_identity_store_ready = true;
    lm_identity_record_t record;
    lm_err_t err = lm_identity_store_load(&s_identity_store, &record);
    if (err == LM_OK) {
        s_has_local_identity = record.has_local;
        s_has_paired_peer = record.has_peer;
        memcpy(s_local_public, record.local_public, sizeof(s_local_public));
        memcpy(s_peer_public, record.peer_public, sizeof(s_peer_public));
    } else if (err == LM_ERR_NOT_FOUND) {
        ESP_LOGI(TAG, "no stored identity yet (first pairing pending)");
    } else {
        /* Corrupt/unreadable: fail closed, do not auto-erase. Owner
         * factory reset is the recovery path. */
        ESP_LOGE(TAG, "stored identity unreadable (%d); pairing disabled",
                 (int)err);
    }
    /* Seed is not needed until the pairing/session layer exists; do
     * not keep it in RAM. Only the presence flags stay. */
    lm_identity_record_zeroize(&record);
    ESP_LOGI(TAG, "identity: local=%d peer=%d encrypted_at_rest=%d",
             (int)s_has_local_identity, (int)s_has_paired_peer,
             (int)backend->encrypted_at_rest);
    /* TODO(owner): factory-reset gesture + confirmation, then call
     * lm_identity_store_factory_reset with the radio quiesced and
     * reboot. No gesture is wired yet: extra-long press already means
     * video, and an accidental reset must be impossible in a pocket. */
    (void)s_identity_store_ready;
}

static lm_err_t load_identity_seed(void *ctx, uint8_t seed_out[32])
{
    (void)ctx;
    lm_identity_record_t record;
    lm_err_t err = lm_identity_store_load(&s_identity_store, &record);
    if (err == LM_OK && record.has_local) {
        memcpy(seed_out, record.seed, 32);
    } else if (err == LM_OK) {
        err = LM_ERR_NOT_FOUND;
    }
    lm_identity_record_zeroize(&record);
    return err;
}

static void on_protocol_event(void *ctx, const lm_protocol_event_t *event)
{
    (void)ctx;
    switch (event->type) {
    case LM_PROTOCOL_EVENT_PAIRING_CONFIRMATION_REQUIRED:
        /* No private digit-prompt audio yet: refusing is the only
         * honest confirmation path (docs/pairing-ux.md). Never log
         * the code. */
        ESP_LOGW(TAG, "pairing refused: private code audio not wired");
        lm_protocol_confirm_pairing(&s_protocol, false, now_ms());
        break;
    case LM_PROTOCOL_EVENT_SESSION_READY:
        ESP_LOGI(TAG, "protocol session ready (new_pairing=%d)",
                 (int)event->new_pairing);
        break;
    case LM_PROTOCOL_EVENT_SESSION_ENDED:
        s_radio_link_down = true;
        ESP_LOGW(TAG, "protocol session ended: %d",
                 (int)event->end_reason);
        break;
    default:
        break;
    }
}

static void init_protocol(void)
{
    static const char *const capabilities[] = {"photo", "audio_request",
                                               "remember"};
    if (!s_identity_store_ready || !s_has_local_identity) {
        ESP_LOGW(TAG, "protocol unavailable until identity provisioning");
        return;
    }
    if (lm_crypto_platform_init() != LM_OK) {
        ESP_LOGE(TAG, "crypto platform init failed");
        return;
    }
    const lm_crypto_ops_t *crypto = lm_crypto_platform_ops();
    if (crypto == NULL) {
        ESP_LOGE(TAG, "crypto platform ops unavailable");
        return;
    }
    lm_protocol_config_t config;
    memset(&config, 0, sizeof(config));
    config.crypto_ops = crypto;
    config.transport = lm_protocol_radio_transport_ops();
    config.identity.load_seed = load_identity_seed;
    memcpy(config.local_public, s_local_public, sizeof(config.local_public));
    config.has_peer = s_has_paired_peer;
    memcpy(config.peer_public, s_peer_public, sizeof(config.peer_public));
    config.device_id = "lensmate-glasses-01";
    config.firmware_version = "0.1.0";
    config.hardware_revision = "bench-1";
    config.capabilities = capabilities;
    config.capability_count = 3;
    config.pairing_method = "numeric_comparison";
    config.on_event = on_protocol_event;
    s_protocol_ready = lm_protocol_init(&s_protocol, &config) == LM_OK;
    ESP_LOGI(TAG, "protocol ready=%d", (int)s_protocol_ready);
}

void app_main(void)
{
    ESP_LOGI(TAG, "LensMate firmware starting");
    lm_app_init(&s_app, now_ms());

    bool nvs_ready = init_nvs();
    if (nvs_ready) {
        init_identity_store();
        init_protocol();
    }

    if (lm_board_init() != LM_OK) {
        ESP_LOGE(TAG, "board init failed; staying fail-closed in IDLE");
    }

    if (nvs_ready) {
        lm_radio_callbacks_t callbacks = {
            .on_event = on_radio_event,
            .on_frame = on_radio_frame,
            .ctx = NULL,
        };
        lm_radio_set_callbacks(&callbacks);
        if (lm_radio_init() != LM_OK) {
            ESP_LOGW(TAG, "radio not ready; captures will refuse");
        }
    }

    /* Initial inputs through the same poll path as steady state:
     * mute from the sense pin (machine boots muted), battery LOW
     * until a real reading exists (no sense divider yet, power.h),
     * disconnected until a protocol session exists. */
    lm_app_inputs_t inputs = {
        .now_ms = now_ms(),
        .muted = lm_mute_is_muted(),
        .button_raw_pressed = false,
        .battery_valid = false,
        .battery_mv = 0,
        .overheated = false,
        .radio_link_down = false,
        .radio_transport_error = false,
        .session_ready = false,
    };
    lm_app_poll(&s_app, &inputs, &k_ops);
    lm_app_dispatch(&s_app, LM_EVENT_BATTERY_LOW, now_ms(), &k_ops);

#ifdef LM_BENCH_UNSAFE_FORCE_CONNECTED
    /* BENCH ONLY: lets mic/camera/speaker paths be exercised before
     * the radio protocol exists. Never define in a wearable/release
     * build; check-invariants.sh keeps it out of committed config. */
    ESP_LOGW(TAG, "BENCH BUILD: forcing connected state (unsafe)");
    s_app.ask_session_ready = true;
    lm_app_dispatch(&s_app, LM_EVENT_CONNECT, now_ms(), &k_ops);
#endif

    lm_state_t logged_state = s_app.sm.state;
    while (true) {
        uint32_t millivolts = 0;
        bool battery_valid = lm_power_read_mv(&millivolts) == LM_OK;

        inputs.now_ms = now_ms();
        inputs.muted = lm_mute_is_muted(); /* every iteration, first */
        inputs.button_raw_pressed = lm_button_gpio_pressed();
        inputs.battery_valid = battery_valid;
        inputs.battery_mv = millivolts;
        inputs.overheated = lm_power_overheated();
        inputs.radio_link_down = s_radio_link_down;
        inputs.radio_transport_error = s_radio_transport_error;
        s_radio_link_down = false;
        s_radio_transport_error = false;
        /* Protocol session level; false until the protocol layer
         * authenticates and calls lm_radio_set_session_ready(true). */
        if (s_protocol_ready) {
            lm_protocol_poll(&s_protocol, inputs.now_ms);
        }
        inputs.session_ready = s_protocol_ready &&
                               lm_protocol_session_ready(&s_protocol);
#ifdef LM_BENCH_UNSAFE_FORCE_CONNECTED
        inputs.session_ready = true; /* bench only, see above */
#endif

        lm_err_t err = lm_app_poll(&s_app, &inputs, &k_ops);
        if (err != LM_OK) {
            ESP_LOGW(TAG, "poll action failed: %d (state=%s)", (int)err,
                     lm_state_name(s_app.sm.state));
        }
        if (inputs.radio_transport_error) {
            /* Fragment violation: end the session, never resynchronise
             * (radio.h). Disconnect after the SM teardown above. */
            lm_radio_disconnect();
        }
        if (s_app.sm.state != logged_state) {
            ESP_LOGI(TAG, "state=%s", lm_state_name(s_app.sm.state));
            logged_state = s_app.sm.state;
        }

        vTaskDelay(pdMS_TO_TICKS(10)); /* TODO(bench): poll rate vs power */
    }
}

#endif /* ESP_PLATFORM */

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
 * the phone's sealed session_ready. Request/media assembly
 * (lm_media_transfer.c) is wired: ask = control_event + WAV question
 * audio + JPEG photo as sealed media_metadata/media_chunk transfers,
 * standalone photo likewise, and inbound answer audio is verified
 * whole (SHA-256) before private glasses playback. Opus is not
 * integrated yet (WAV/PCM fallback, docs/audio-pipeline.md), video
 * still fails closed, and first-pairing confirmation routes through
 * the digit-prompt gate but still refuses until the physical window
 * gesture and recorded digit assets exist (pairing-ux.md). Identity
 * provisioning (lm_provisioning.h) probes at boot and generates
 * on-device only when storage is lawful. Identity storage boundary:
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
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"

#include "board.h"
#include "button.h"
#include "camera.h"
#include "lm_app.h"
#include "lm_audio_task.h"
#include "lm_capture_pipeline.h"
#include "lm_digit_prompt.h"
#include "lm_identity_store.h"
#include "lm_media_transfer.h"
#include "lm_provisioning.h"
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
static lm_provisioning_t s_provisioning;
static lm_digit_prompt_t s_digit_prompt;
static lm_protocol_t s_protocol;
static bool s_protocol_ready = false;
static uint8_t s_local_public[32];
static uint8_t s_peer_public[32];

/* Latched by the NimBLE host-task callback (must not block there);
 * consumed by the poll loop, which owns all state-machine work. */
static volatile bool s_radio_link_down = false;
static volatile bool s_radio_transport_error = false;
/* Latched by the protocol event callback (radio context); consumed
 * by the poll loop so lm_app dispatch never runs reentrantly there. */
static volatile bool s_pending_send_done = false;
static volatile bool s_pending_answer_start = false;
static volatile bool s_pending_cancel = false;

/* Media assembly / answer playback (lm_media_transfer.h). Buffers
 * are PSRAM allocations made once at boot; if any allocation fails
 * the sender/receiver stay unready and every media op fails closed.
 * Nothing is persisted: owned buffers are zeroized on send/abort. */
static lm_audio_task_t s_audio;
static int16_t s_capture_storage[LM_AUDIO_CAPTURE_RING_FRAMES *
                                 LM_AUDIO_FRAME_SAMPLES];
static int16_t s_playback_storage[LM_AUDIO_PLAYBACK_RING_FRAMES *
                                  LM_AUDIO_FRAME_SAMPLES];
static lm_media_sender_t s_sender;
static bool s_sender_ready = false;
static lm_answer_rx_t s_answer;
static bool s_answer_ready = false;
static bool s_answer_enqueued_all = false;
static uint8_t *s_jpeg_buf = NULL;
static size_t s_jpeg_len = 0;
static bool s_jpeg_overflow = false;
static lm_capture_config_t s_capture_config;
static bool s_capture_config_valid = false;
static uint8_t *s_question_scratch = NULL;
static uint8_t *s_answer_buf = NULL;
static uint32_t s_ask_session_id = 0;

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

/* ------------------------------------------- media transfer ops */

/* Sealed-send boundary for lm_media_transfer: every frame goes
 * through lm_protocol's sealed session; gate levels are sampled
 * live (mute pin + protocol session, never mere BLE link state). */
static bool media_gate(void *ctx, lm_media_gate_t *gate_out)
{
    (void)ctx;
    bool ready = s_protocol_ready && lm_protocol_session_ready(&s_protocol);
    gate_out->connected = ready;
    gate_out->session_ready = ready;
    gate_out->muted = lm_mute_is_muted();
    gate_out->now_ms = now_ms();
    return true;
}

static lm_err_t media_send_json(void *ctx, lm_msg_type_t type,
                                const uint8_t *payload, size_t len)
{
    (void)ctx;
    if (!s_protocol_ready) {
        return LM_ERR_DISCONNECTED;
    }
    return lm_protocol_send_json(&s_protocol, type, 0, payload, len);
}

static lm_err_t media_send_chunk(void *ctx, uint32_t transfer_id,
                                 uint32_t chunk_index, const uint8_t *data,
                                 size_t len)
{
    (void)ctx;
    if (!s_protocol_ready) {
        return LM_ERR_DISCONNECTED;
    }
    return lm_protocol_send_media_chunk(&s_protocol, transfer_id,
                                        chunk_index, 0, data, len);
}

static lm_err_t media_sha256(void *ctx, const uint8_t *data, size_t len,
                             uint8_t out[32])
{
    (void)ctx;
    const lm_crypto_ops_t *crypto = lm_crypto_platform_ops();
    if (crypto == NULL || crypto->sha256 == NULL) {
        return LM_ERR_NOT_SUPPORTED;
    }
    return crypto->sha256(crypto->ctx, data, len, out);
}

/* Capture-side session level. The bench-only forced-connected
 * build may exercise mic/camera without a protocol session, but
 * media_gate/send ops stay strict: nothing is ever sent unsealed. */
static bool capture_session_ready(void)
{
#ifdef LM_BENCH_UNSAFE_FORCE_CONNECTED
    return true;
#else
    return s_protocol_ready && lm_protocol_session_ready(&s_protocol);
#endif
}

static void zeroize_jpeg(void)
{
    if (s_jpeg_buf != NULL && s_jpeg_len > 0) {
        lm_secure_zero(s_jpeg_buf, s_jpeg_len);
    }
    s_jpeg_len = 0;
    s_jpeg_overflow = false;
    s_capture_config_valid = false;
}

static void discard_all_media(void)
{
    zeroize_jpeg();
    if (s_question_scratch != NULL) {
        lm_secure_zero(s_question_scratch, LM_MEDIA_QUESTION_MAX_BYTES);
    }
    if (s_answer_ready) {
        lm_answer_rx_abort(&s_answer);
    }
    s_answer_enqueued_all = false;
}

/* PSRAM buffers + sender/receiver init. Any failure leaves media
 * unready (fail closed); capture is then refused at send time and
 * the session tears down instead of pretending delivery. */
static void init_media(void)
{
    if (!lm_audio_task_init(&s_audio, s_capture_storage,
                            sizeof(s_capture_storage) / sizeof(int16_t),
                            s_playback_storage,
                            sizeof(s_playback_storage) / sizeof(int16_t))) {
        ESP_LOGE(TAG, "audio task init failed; media unavailable");
        return;
    }
    s_jpeg_buf = heap_caps_malloc(LM_CAPTURE_PHOTO_MAX_JPEG_BYTES,
                                  MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    s_question_scratch = heap_caps_malloc(LM_MEDIA_QUESTION_MAX_BYTES,
                                          MALLOC_CAP_SPIRAM |
                                              MALLOC_CAP_8BIT);
    s_answer_buf = heap_caps_malloc(LM_MEDIA_ANSWER_MAX_BYTES,
                                    MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (s_jpeg_buf == NULL || s_question_scratch == NULL ||
        s_answer_buf == NULL) {
        ESP_LOGE(TAG, "PSRAM media buffers unavailable; media disabled");
        return;
    }
    lm_media_ops_t ops = {
        .ctx = NULL,
        .send_json = media_send_json,
        .send_chunk = media_send_chunk,
        .sha256 = media_sha256,
        .gate = media_gate,
    };
    s_sender_ready = lm_media_sender_init(&s_sender, &ops) == LM_OK;
    s_answer_ready = lm_answer_rx_init(&s_answer, &ops, &s_audio,
                                       s_answer_buf,
                                       LM_MEDIA_ANSWER_MAX_BYTES) == LM_OK;
    ESP_LOGI(TAG, "media sender=%d answer_rx=%d", (int)s_sender_ready,
             (int)s_answer_ready);
}

/* --------------------------------------------------------- app ops */

static lm_err_t op_mic_start(void *ctx, bool muted)
{
    (void)ctx;
    /* Audio-task capture boundary first (muted/disconnected/busy
     * refusals, priming discard), then the mic itself, which also
     * refuses independently when muted; the physical switch cutting
     * INMP441 VDD is the primary guarantee. */
    lm_audio_task_set_link(&s_audio, capture_session_ready(),
                           capture_session_ready());
    lm_audio_task_set_muted(&s_audio, muted);
    lm_err_t err = lm_audio_task_start_capture(&s_audio);
    if (err != LM_OK) {
        return err;
    }
    err = lm_mic_start(muted);
    if (err != LM_OK) {
        lm_audio_task_stop_all(&s_audio);
        return err;
    }
    s_ask_session_id++;
    if (s_ask_session_id == 0) {
        s_ask_session_id = 1;
    }
    return LM_OK;
}

static lm_err_t op_mic_stop(void *ctx)
{
    (void)ctx;
    /* Finish (not discard) capture: the question ring is drained by
     * send_request. Mute/cancel paths follow with discard_recording,
     * which zeroizes it. */
    if (s_audio.state == LM_AUDIO_TASK_CAPTURING) {
        lm_audio_task_finish_capture(&s_audio);
    }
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
    /* Stop speech = discard the answer and silence the glasses amp.
     * There is no other speaker to fall back to. */
    if (s_answer_ready) {
        lm_answer_rx_abort(&s_answer);
    }
    s_answer_enqueued_all = false;
    return lm_speaker_stop();
}

static void on_photo_frame(const uint8_t *jpeg, size_t len, void *ctx)
{
    (void)ctx;
    /* Driver buffer is valid only during this callback: copy into
     * the owned PSRAM buffer (zeroized on send/abort). Oversize
     * frames are dropped and flagged, never truncated. */
    if (s_jpeg_buf == NULL || len == 0 ||
        len > LM_CAPTURE_PHOTO_MAX_JPEG_BYTES) {
        s_jpeg_overflow = true;
        s_jpeg_len = 0;
        return;
    }
    memcpy(s_jpeg_buf, jpeg, len);
    s_jpeg_len = len;
}

static lm_err_t op_capture_photo(void *ctx)
{
    (void)ctx;
    bool standalone = s_app.sm.state == LM_STATE_PHOTO;
    lm_capture_request_t request;
    memset(&request, 0, sizeof(request));
    request.purpose = standalone ? LM_CAPTURE_PURPOSE_PHOTO
                                 : LM_CAPTURE_PURPOSE_ASK_VISION;
    request.trigger = standalone ? LM_CAPTURE_TRIGGER_BUTTON_LONG
                                 : LM_CAPTURE_TRIGGER_ASK_SESSION;
    request.session_id = standalone ? 0 : s_ask_session_id;
    /* TODO(bench): press timestamp is not plumbed through lm_app, so
     * the trigger-window check is authorised at capture time; the
     * state machine already guarantees a deliberate press/session
     * led here. Plumb the press time before claiming staleness
     * protection. */
    request.authorized_at_ms = now_ms();
    lm_capture_gate_t gate;
    memset(&gate, 0, sizeof(gate));
    gate.connected = capture_session_ready();
    gate.session_authenticated = gate.connected;
    gate.muted = lm_mute_is_muted();
    gate.busy = s_sender_ready && s_sender.busy;
    gate.active_session_id = s_ask_session_id;
    gate.now_ms = now_ms();
    lm_err_t err = lm_capture_plan(&request, &gate, &s_capture_config);
    if (err != LM_OK) {
        return err; /* muted ask / disconnected / busy: fail closed */
    }
    s_capture_config_valid = true;
    s_jpeg_len = 0;
    s_jpeg_overflow = false;
    err = lm_camera_capture_photo(on_photo_frame, NULL);
    if (err == LM_OK && (s_jpeg_overflow || s_jpeg_len == 0)) {
        zeroize_jpeg();
        return LM_ERR_INVALID;
    }
    if (err == LM_OK) {
        ESP_LOGI(TAG, "captured photo (%u bytes)", (unsigned)s_jpeg_len);
    } else {
        zeroize_jpeg();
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
    if (!s_sender_ready || s_question_scratch == NULL ||
        !s_capture_config_valid || s_jpeg_len == 0) {
        discard_all_media();
        return LM_ERR_NOT_SUPPORTED; /* media path unready: fail closed */
    }
    uint32_t request_id = 0;
    lm_err_t err = lm_media_send_ask_request(
        &s_sender, &s_audio, s_question_scratch,
        LM_MEDIA_QUESTION_MAX_BYTES, s_jpeg_buf, s_jpeg_len,
        &s_capture_config, s_ask_session_id, true, now_ms(),
        &request_id);
    s_jpeg_len = 0; /* zeroized inside, success or abort */
    s_capture_config_valid = false;
    if (err == LM_OK) {
        /* Bind the incoming answer to this ask; SEND_DONE arrives
         * via the phone's sealed ack (or the answer itself). */
        if (s_answer_ready) {
            lm_answer_rx_expect(&s_answer, request_id);
        }
        ESP_LOGI(TAG, "ask request sent (id=%lu)",
                 (unsigned long)request_id);
    } else {
        ESP_LOGW(TAG, "ask request send failed: %d", (int)err);
    }
    return err;
}

static lm_err_t op_send_media(void *ctx)
{
    (void)ctx;
    if (!s_sender_ready || !s_capture_config_valid || s_jpeg_len == 0 ||
        s_capture_config.purpose != LM_CAPTURE_PURPOSE_PHOTO) {
        /* Video has no capture path yet (camera.c skeleton): fail
         * closed rather than send a photo in its place. */
        discard_all_media();
        return LM_ERR_NOT_SUPPORTED;
    }
    lm_err_t err = lm_media_send_photo_media(
        &s_sender, s_jpeg_buf, s_jpeg_len, &s_capture_config, true,
        now_ms(), NULL);
    s_jpeg_len = 0;
    s_capture_config_valid = false;
    if (err != LM_OK) {
        ESP_LOGW(TAG, "photo send failed: %d", (int)err);
    }
    return err;
}

static void op_discard_recording(void *ctx)
{
    (void)ctx;
    lm_audio_task_stop_all(&s_audio); /* zeroizes capture+playback rings */
    if (s_question_scratch != NULL) {
        lm_secure_zero(s_question_scratch, LM_MEDIA_QUESTION_MAX_BYTES);
    }
    ESP_LOGI(TAG, "discarded unsaved recording");
}

static void op_discard_media(void *ctx)
{
    (void)ctx;
    discard_all_media();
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

static lm_err_t provision_public_from_seed(void *ctx,
                                           const uint8_t seed[32],
                                           uint8_t public_out[32])
{
    (void)ctx;
    return lm_crypto_platform_ed25519_public_from_seed(seed, public_out);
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
    lm_digit_prompt_init(&s_digit_prompt);
    lm_provisioning_init(&s_provisioning);
    lm_err_t err = lm_provisioning_probe(&s_provisioning, &s_identity_store);
    if (err == LM_OK &&
        s_provisioning.state == LM_PROVISIONING_UNPROVISIONED) {
        /* First boot: generate on-device only if storage is lawful
         * (encrypted at rest, or explicit bench plaintext build).
         * Generation itself refuses otherwise, before creating any
         * secret (lm_provisioning.h). */
        if (lm_crypto_platform_init() == LM_OK &&
            lm_crypto_platform_ed25519_available()) {
            const lm_crypto_ops_t *crypto = lm_crypto_platform_ops();
            lm_provisioning_ops_t ops;
            memset(&ops, 0, sizeof(ops));
            ops.ctx = (void *)crypto;
            ops.random = crypto->random;
            ops.ed25519_public_from_seed = provision_public_from_seed;
            ops.sign = crypto->ed25519_sign;
            ops.verify = crypto->ed25519_verify;
            err = lm_provisioning_generate_identity(
                &s_provisioning, &s_identity_store, &ops, allow_plaintext,
                NULL);
            if (err != LM_OK) {
                ESP_LOGW(TAG, "identity generation refused (%d); "
                              "pairing disabled", (int)err);
            }
        } else {
            ESP_LOGW(TAG, "no Ed25519 backend; identity not generated");
        }
    } else if (err != LM_OK) {
        /* Corrupt/unreadable: fail closed, do not auto-erase. Owner
         * factory reset is the recovery path. */
        ESP_LOGE(TAG, "stored identity unreadable (%d); pairing disabled",
                 (int)err);
    }
    s_has_local_identity =
        s_provisioning.state == LM_PROVISIONING_IDENTITY_UNPAIRED ||
        s_provisioning.state == LM_PROVISIONING_PAIRED;
    s_has_paired_peer = s_provisioning.state == LM_PROVISIONING_PAIRED;
    memcpy(s_local_public, s_provisioning.local_public,
           sizeof(s_local_public));
    memcpy(s_peer_public, s_provisioning.peer_public, sizeof(s_peer_public));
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

static bool payload_contains(const uint8_t *payload, size_t len,
                             const char *needle)
{
    size_t needle_len = strlen(needle);
    if (payload == NULL || len < needle_len) {
        return false;
    }
    for (size_t i = 0; i + needle_len <= len; i++) {
        if (memcmp(payload + i, needle, needle_len) == 0) {
            return true;
        }
    }
    return false;
}

/* No recorded digit assets yet: the sink refuses, which aborts the
 * attempt fail-closed (lm_digit_prompt.h). TODO(bench): enqueue
 * recorded digits into lm_audio_task LOCAL_PROMPT playback. */
static lm_err_t digit_prompt_sink(void *ctx,
                                  const lm_digit_prompt_token_t *token)
{
    (void)ctx;
    (void)token;
    return LM_ERR_NOT_SUPPORTED;
}

static void on_protocol_event(void *ctx, const lm_protocol_event_t *event)
{
    (void)ctx;
    switch (event->type) {
    case LM_PROTOCOL_EVENT_PAIRING_CONFIRMATION_REQUIRED: {
        /* Route through the digit-prompt gate (lm_digit_prompt.h):
         * confirmation is possible only after the code is spoken on
         * the private glasses route and both sides confirm. The
         * physical window gesture and recorded digit assets are not
         * wired yet (owner decisions, docs/pairing-ux.md), so the
         * attempt refuses and pairing fails closed. Never log the
         * code. */
        uint32_t actions = 0;
        lm_err_t perr = lm_digit_prompt_begin_attempt(
            &s_digit_prompt, event->pairing_code, now_ms(), &actions);
        if (perr == LM_OK) {
            perr = lm_digit_prompt_play(
                &s_digit_prompt, LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                digit_prompt_sink, NULL, now_ms(), &actions);
        }
        if (perr != LM_OK || !lm_digit_prompt_auth_gate_open(&s_digit_prompt)) {
            ESP_LOGW(TAG, "pairing refused: digit prompt unavailable (%d)",
                     (int)perr);
            lm_digit_prompt_abort(&s_digit_prompt, now_ms());
            lm_protocol_confirm_pairing(&s_protocol, false, now_ms());
        }
        break;
    }
    case LM_PROTOCOL_EVENT_SESSION_READY:
        ESP_LOGI(TAG, "protocol session ready (new_pairing=%d)",
                 (int)event->new_pairing);
        break;
    case LM_PROTOCOL_EVENT_SESSION_ENDED:
        s_radio_link_down = true;
        ESP_LOGW(TAG, "protocol session ended: %d",
                 (int)event->end_reason);
        break;
    case LM_PROTOCOL_EVENT_SESSION_MESSAGE:
        /* Sealed, authenticated phone traffic only (lm_protocol
         * enforces direction/policy). Answer chunks are copied into
         * the reassembly buffer here because the payload span dies
         * with this callback; app-state dispatch is latched for the
         * poll loop. TODO(bench): marshal frames to the app task so
         * rx/audio state has a single owner (existing radio TODO). */
        switch (event->msg_type) {
        case LM_MSG_ACK:
            s_pending_send_done = true;
            break;
        case LM_MSG_MEDIA_METADATA:
            if (s_answer_ready) {
                lm_err_t err = lm_answer_rx_on_metadata(
                    &s_answer, event->payload, event->payload_len);
                if (err != LM_OK) {
                    ESP_LOGW(TAG, "answer metadata refused: %d",
                             (int)err);
                }
            }
            break;
        case LM_MSG_MEDIA_CHUNK:
            if (s_answer_ready) {
                bool ready = false;
                lm_err_t err = lm_answer_rx_on_chunk(
                    &s_answer, event->transfer_id, event->chunk_index,
                    event->chunk_data, event->chunk_data_len, &ready);
                if (err != LM_OK) {
                    ESP_LOGW(TAG, "answer chunk refused: %d", (int)err);
                } else if (ready) {
                    s_pending_answer_start = true;
                }
            }
            break;
        case LM_MSG_CONTROL_EVENT:
            /* Protocol layer already restricts phone control to
             * cancel / stop_speech; both stop capture/speech. */
            if (payload_contains(event->payload, event->payload_len,
                                 "\"cancel\"") ||
                payload_contains(event->payload, event->payload_len,
                                 "\"stop_speech\"")) {
                s_pending_cancel = true;
            }
            break;
        default:
            break;
        }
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

/* Poll-loop media pumps: mic -> capture ring while recording, and
 * verified answer -> playback ring -> glasses speaker while playing.
 * Bounded per iteration so mute/link polling is never starved.
 * TODO(bench): mic_read/speaker_write blocking semantics, DMA
 * underrun/overrun, and whether this belongs in a dedicated audio
 * task (lm_audio_task ESP skeleton) must be measured on hardware;
 * the half-duplex shared I2S bus is why one pump owns both. */
static void pump_capture(void)
{
    if (s_app.sm.state != LM_STATE_RECORDING_QUESTION) {
        return;
    }
    for (int i = 0; i < 5; i++) {
        int16_t frame[LM_AUDIO_FRAME_SAMPLES];
        size_t read = 0;
        if (lm_mic_read(frame, LM_AUDIO_FRAME_SAMPLES, &read) != LM_OK ||
            read != LM_AUDIO_FRAME_SAMPLES) {
            lm_secure_zero(frame, sizeof(frame));
            break;
        }
        lm_err_t err = lm_audio_task_capture_push(&s_audio, frame);
        lm_secure_zero(frame, sizeof(frame));
        if (err != LM_OK) {
            /* Overrun/mute race: holed question must not be sent. */
            ESP_LOGW(TAG, "capture push failed: %d", (int)err);
            lm_app_dispatch(&s_app, LM_EVENT_ERROR_OCCURRED, now_ms(),
                            &k_ops);
            break;
        }
    }
}

static void pump_playback(void)
{
    if (s_app.sm.state != LM_STATE_PLAYING || !s_answer_ready) {
        return;
    }
    bool enqueued_all = false;
    if (lm_answer_rx_pump(&s_answer, &enqueued_all) != LM_OK) {
        lm_app_dispatch(&s_app, LM_EVENT_ERROR_OCCURRED, now_ms(), &k_ops);
        return;
    }
    if (enqueued_all) {
        s_answer_enqueued_all = true;
    }
    for (int i = 0; i < 5; i++) {
        int16_t frame[LM_AUDIO_FRAME_SAMPLES];
        if (!lm_audio_task_playback_pop(&s_audio, frame)) {
            lm_secure_zero(frame, sizeof(frame));
            break; /* prebuffering or played out */
        }
        size_t written = 0;
        lm_err_t err =
            lm_speaker_write(frame, LM_AUDIO_FRAME_SAMPLES, &written);
        lm_secure_zero(frame, sizeof(frame));
        if (err != LM_OK || written != LM_AUDIO_FRAME_SAMPLES) {
            ESP_LOGW(TAG, "speaker write failed: %d", (int)err);
            lm_app_dispatch(&s_app, LM_EVENT_ERROR_OCCURRED, now_ms(),
                            &k_ops);
            return;
        }
    }
    if (s_answer_enqueued_all &&
        s_audio.state == LM_AUDIO_TASK_IDLE) {
        s_answer_enqueued_all = false;
        lm_app_dispatch(&s_app, LM_EVENT_ANSWER_DONE, now_ms(), &k_ops);
        lm_speaker_stop(); /* ANSWER_DONE emits no stop action */
        if (s_answer_ready) {
            lm_answer_rx_abort(&s_answer); /* reset for the next ask */
            lm_answer_rx_expect(&s_answer, 0);
        }
    }
}

/* Consume protocol-callback latches in the poll loop (single owner
 * of lm_app dispatch). Order: cancel, send-done, answer-start. */
static void consume_pending_events(void)
{
    if (s_pending_cancel) {
        s_pending_cancel = false;
        discard_all_media();
        lm_app_dispatch(&s_app, LM_EVENT_CANCEL, now_ms(), &k_ops);
    }
    if (s_pending_send_done) {
        s_pending_send_done = false;
        if (s_app.sm.state == LM_STATE_SENDING) {
            lm_app_dispatch(&s_app, LM_EVENT_SEND_DONE, now_ms(), &k_ops);
        }
    }
    if (s_pending_answer_start) {
        s_pending_answer_start = false;
        if (s_app.sm.state == LM_STATE_SENDING) {
            /* Answer arriving proves the request landed even if the
             * ack was missed: advance through WAITING_ANSWER. */
            lm_app_dispatch(&s_app, LM_EVENT_SEND_DONE, now_ms(), &k_ops);
        }
        if (s_app.sm.state == LM_STATE_WAITING_ANSWER) {
            s_answer_enqueued_all = false;
            lm_app_dispatch(&s_app, LM_EVENT_ANSWER_START, now_ms(),
                            &k_ops);
        } else if (s_app.sm.state != LM_STATE_PLAYING) {
            /* Answer for a session that no longer exists: discard. */
            if (s_answer_ready) {
                lm_answer_rx_abort(&s_answer);
            }
        }
    }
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
    init_media();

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
        if (inputs.radio_link_down || inputs.radio_transport_error) {
            /* Session/link loss: discard unsaved media and stop
             * answer speech before the state machine teardown.
             * Never fall back to any other speaker. */
            discard_all_media();
            lm_audio_task_set_link(&s_audio, false, false);
            s_pending_send_done = false;
            s_pending_answer_start = false;
            s_pending_cancel = false;
        }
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

        lm_audio_task_set_muted(&s_audio, inputs.muted);
        lm_audio_task_set_link(&s_audio, inputs.session_ready,
                               inputs.session_ready);

        lm_err_t err = lm_app_poll(&s_app, &inputs, &k_ops);
        if (err != LM_OK) {
            ESP_LOGW(TAG, "poll action failed: %d (state=%s)", (int)err,
                     lm_state_name(s_app.sm.state));
        }
        /* Ask session prepared = sealed protocol session already
         * ready; there is no per-ask handshake to wait for. */
        if (s_app.sm.state == LM_STATE_ASKING && inputs.session_ready) {
            lm_app_dispatch(&s_app, LM_EVENT_SESSION_READY, now_ms(),
                            &k_ops);
        }
        consume_pending_events();
        pump_capture();
        pump_playback();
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

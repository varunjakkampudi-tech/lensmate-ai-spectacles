/*
 * Host tests for the camera/audio/pairing boundaries
 * (lm_capture_pipeline, lm_audio_task, lm_pairing). Pure logic only:
 * no sensor, radio, speaker, or ESP-IDF path is exercised or claimed.
 * See test_boundaries.h for how to run standalone / register.
 */
#include <stdio.h>
#include <string.h>

#include "lm_audio_task.h"
#include "lm_capture_pipeline.h"
#include "lm_pairing.h"
#include "test_boundaries.h"

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        g_checks++;                                                        \
        if (!(cond)) {                                                     \
            g_failures++;                                                  \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
        }                                                                  \
    } while (0)

/* ---- capture pipeline -------------------------------------------- */

static lm_capture_gate_t ready_gate(void)
{
    lm_capture_gate_t gate;
    memset(&gate, 0, sizeof(gate));
    gate.connected = true;
    gate.session_authenticated = true;
    gate.muted = false;
    gate.active_session_id = 7;
    gate.now_ms = 10000;
    return gate;
}

static lm_capture_request_t photo_request(void)
{
    lm_capture_request_t req;
    memset(&req, 0, sizeof(req));
    req.purpose = LM_CAPTURE_PURPOSE_PHOTO;
    req.trigger = LM_CAPTURE_TRIGGER_BUTTON_LONG;
    req.authorized_at_ms = 9000;
    return req;
}

static lm_capture_request_t ask_request(void)
{
    lm_capture_request_t req;
    memset(&req, 0, sizeof(req));
    req.purpose = LM_CAPTURE_PURPOSE_ASK_VISION;
    req.trigger = LM_CAPTURE_TRIGGER_ASK_SESSION;
    req.session_id = 7;
    req.authorized_at_ms = 9000;
    return req;
}

static void test_capture_plan_gates(void)
{
    lm_capture_gate_t gate = ready_gate();
    lm_capture_request_t req = photo_request();
    lm_capture_config_t cfg;

    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_OK);
    CHECK(cfg.max_width == LM_CAPTURE_PHOTO_MAX_WIDTH);
    CHECK(cfg.max_height == LM_CAPTURE_PHOTO_MAX_HEIGHT);
    CHECK(cfg.jpeg_quality == LM_CAPTURE_DEFAULT_QUALITY);
    CHECK(cfg.chunk_bytes == LM_CAPTURE_DEFAULT_CHUNK_BYTES);
    CHECK(cfg.max_jpeg_bytes == LM_CAPTURE_PHOTO_MAX_JPEG_BYTES);

    /* No deliberate trigger / wrong trigger / no purpose: refused. */
    req.trigger = LM_CAPTURE_TRIGGER_NONE;
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_ERR_INVALID);
    CHECK(cfg.max_width == 0); /* zeroed on refusal */
    req = photo_request();
    req.trigger = LM_CAPTURE_TRIGGER_ASK_SESSION;
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_ERR_INVALID);
    req = photo_request();
    req.purpose = LM_CAPTURE_PURPOSE_NONE;
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_ERR_INVALID);

    /* Stale press refused; wraparound-safe fresh press accepted. */
    req = photo_request();
    req.authorized_at_ms = gate.now_ms - LM_CAPTURE_PHOTO_TRIGGER_WINDOW_MS - 1;
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_ERR_INVALID);
    gate.now_ms = 100; /* clock wrapped */
    req.authorized_at_ms = 0xFFFFFF00u;
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_OK);
    gate = ready_gate();

    /* Photo allowed while muted (no mic); ask refused while muted. */
    gate.muted = true;
    req = photo_request();
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_OK);
    req = ask_request();
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_ERR_MUTED);
    gate.muted = false;

    /* Disconnected or unauthenticated refuses both purposes. */
    gate.connected = false;
    req = photo_request();
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_ERR_DISCONNECTED);
    gate.connected = true;
    gate.session_authenticated = false;
    req = ask_request();
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_ERR_DISCONNECTED);
    gate.session_authenticated = true;

    /* Ask needs the matching active session; busy never queues. */
    req = ask_request();
    req.session_id = 8;
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_ERR_INVALID);
    req.session_id = 0;
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_ERR_INVALID);
    req = ask_request();
    gate.busy = true;
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_ERR_INVALID);
    gate.busy = false;
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_OK);
    CHECK(cfg.max_width == LM_CAPTURE_ASK_MAX_WIDTH);
    CHECK(cfg.max_jpeg_bytes == LM_CAPTURE_ASK_MAX_JPEG_BYTES);
}

static void test_capture_plan_clamps(void)
{
    lm_capture_gate_t gate = ready_gate();
    lm_capture_request_t req = photo_request();
    lm_capture_config_t cfg;

    req.requested_width = 8000;
    req.requested_height = 6000;
    req.requested_quality = 1; /* higher quality than allowed */
    req.requested_chunk_bytes = 100000;
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_OK);
    CHECK(cfg.max_width == LM_CAPTURE_PHOTO_MAX_WIDTH);
    CHECK(cfg.max_height == LM_CAPTURE_PHOTO_MAX_HEIGHT);
    CHECK(cfg.jpeg_quality == LM_CAPTURE_PHOTO_MIN_QUALITY);
    CHECK(cfg.chunk_bytes == LM_PROTOCOL_MAX_CHUNK_DATA_BYTES);

    req.requested_width = 640;
    req.requested_height = 480;
    req.requested_quality = 63; /* lowest quality */
    req.requested_chunk_bytes = 10;
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_OK);
    CHECK(cfg.max_width == 640 && cfg.max_height == 480);
    CHECK(cfg.jpeg_quality == LM_CAPTURE_MAX_QUALITY);
    CHECK(cfg.chunk_bytes == LM_CAPTURE_MIN_CHUNK_BYTES);

    /* Ask quality floor is stricter than photo. */
    req = ask_request();
    req.requested_quality = 1;
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_OK);
    CHECK(cfg.jpeg_quality == LM_CAPTURE_ASK_MIN_QUALITY);
}

/* Minimal synthetic JPEG: SOI, APP0, SOF0 (w x h), SOS, entropy, EOI. */
static size_t build_jpeg(uint8_t *buf, uint16_t width, uint16_t height)
{
    static const uint8_t head[] = {
        0xFF, 0xD8,                         /* SOI */
        0xFF, 0xE0, 0x00, 0x04, 0x4A, 0x46, /* APP0, len 4 */
        0xFF, 0xC0, 0x00, 0x0B, 0x08,       /* SOF0, len 11, 8-bit */
        0, 0, 0, 0,                         /* height, width (filled) */
        0x01, 0x01, 0x11, 0x00,             /* 1 component */
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00,
        0x12, 0x34,                         /* entropy bytes */
        0xFF, 0xD9                          /* EOI */
    };
    memcpy(buf, head, sizeof(head));
    buf[13] = (uint8_t)(height >> 8);
    buf[14] = (uint8_t)height;
    buf[15] = (uint8_t)(width >> 8);
    buf[16] = (uint8_t)width;
    return sizeof(head);
}

static void test_capture_inspect_jpeg(void)
{
    lm_capture_gate_t gate = ready_gate();
    lm_capture_request_t req = ask_request();
    lm_capture_config_t cfg;
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_OK);

    uint8_t jpeg[64];
    size_t len = build_jpeg(jpeg, 1600, 1200);
    lm_jpeg_info_t info;
    CHECK(lm_capture_inspect_jpeg(jpeg, len, &cfg, &info) == LM_OK);
    CHECK(info.width == 1600 && info.height == 1200 && info.bytes == len);

    /* Over the dimension caps: well-formed but refused. */
    len = build_jpeg(jpeg, 2048, 1200);
    CHECK(lm_capture_inspect_jpeg(jpeg, len, &cfg, &info) == LM_ERR_INVALID);
    len = build_jpeg(jpeg, 1600, 1536);
    CHECK(lm_capture_inspect_jpeg(jpeg, len, &cfg, &info) == LM_ERR_INVALID);

    /* Over the byte cap. */
    len = build_jpeg(jpeg, 1600, 1200);
    cfg.max_jpeg_bytes = len - 1;
    CHECK(lm_capture_inspect_jpeg(jpeg, len, &cfg, &info) == LM_ERR_INVALID);
    cfg.max_jpeg_bytes = LM_CAPTURE_ASK_MAX_JPEG_BYTES;

    /* Corrupt: bad SOI/EOI, truncated segment, zero dimension. */
    jpeg[1] = 0x00;
    CHECK(lm_capture_inspect_jpeg(jpeg, len, &cfg, &info) == LM_ERR_CORRUPT);
    len = build_jpeg(jpeg, 1600, 1200);
    jpeg[len - 1] = 0x00;
    CHECK(lm_capture_inspect_jpeg(jpeg, len, &cfg, &info) == LM_ERR_CORRUPT);
    len = build_jpeg(jpeg, 0, 1200);
    CHECK(lm_capture_inspect_jpeg(jpeg, len, &cfg, &info) == LM_ERR_CORRUPT);
    len = build_jpeg(jpeg, 1600, 1200);
    CHECK(lm_capture_inspect_jpeg(jpeg, 10, &cfg, &info) == LM_ERR_CORRUPT);
    CHECK(lm_capture_inspect_jpeg(NULL, len, &cfg, &info) == LM_ERR_INVALID);
}

static void test_capture_transfer(void)
{
    lm_capture_gate_t gate = ready_gate();
    lm_capture_request_t req = ask_request();
    req.requested_chunk_bytes = 512;
    lm_capture_config_t cfg;
    CHECK(lm_capture_plan(&req, &gate, &cfg) == LM_OK);

    lm_capture_transfer_t transfer;
    lm_capture_transfer_init(&transfer);
    CHECK(lm_capture_transfer_begin(&transfer, &cfg, 1300, 7) == LM_OK);
    /* Single-flight: second begin refused while active. */
    CHECK(lm_capture_transfer_begin(&transfer, &cfg, 10, 7) ==
          LM_ERR_INVALID);

    size_t offset = 0;
    size_t chunk_len = 0;
    CHECK(lm_capture_transfer_next(&transfer, &gate, &offset, &chunk_len) ==
          LM_OK);
    CHECK(offset == 0 && chunk_len == 512);
    CHECK(lm_capture_transfer_next(&transfer, &gate, &offset, &chunk_len) ==
          LM_OK);
    CHECK(offset == 512 && chunk_len == 512);

    /* Mute-on mid-ask-transfer aborts instead of sending more. */
    gate.muted = true;
    CHECK(lm_capture_transfer_next(&transfer, &gate, &offset, &chunk_len) ==
          LM_ERR_MUTED);
    CHECK(!transfer.active && chunk_len == 0);
    gate.muted = false;

    /* Disconnect mid-transfer aborts; abort zeroizes owned copy. */
    uint8_t owned[1300];
    memset(owned, 0xAB, sizeof(owned));
    CHECK(lm_capture_transfer_begin(&transfer, &cfg, sizeof(owned), 7) ==
          LM_OK);
    gate.connected = false;
    CHECK(lm_capture_transfer_next(&transfer, &gate, &offset, &chunk_len) ==
          LM_ERR_DISCONNECTED);
    lm_capture_transfer_abort(&transfer, owned, sizeof(owned));
    CHECK(owned[0] == 0 && owned[sizeof(owned) - 1] == 0);
    gate.connected = true;

    /* Full drain: 512 + 512 + 276, then len 0 / complete. */
    CHECK(lm_capture_transfer_begin(&transfer, &cfg, 1300, 7) == LM_OK);
    size_t total = 0;
    for (int i = 0; i < 3; i++) {
        CHECK(lm_capture_transfer_next(&transfer, &gate, &offset,
                                       &chunk_len) == LM_OK);
        total += chunk_len;
    }
    CHECK(total == 1300 && transfer.complete);
    CHECK(lm_capture_transfer_next(&transfer, &gate, &offset, &chunk_len) ==
          LM_OK);
    CHECK(chunk_len == 0 && !transfer.active);

    /* Oversize / empty payloads refused at begin. */
    CHECK(lm_capture_transfer_begin(&transfer, &cfg, 0, 7) ==
          LM_ERR_INVALID);
    CHECK(lm_capture_transfer_begin(&transfer, &cfg,
                                    cfg.max_jpeg_bytes + 1, 7) ==
          LM_ERR_INVALID);
}

/* ---- audio task ---------------------------------------------------- */

static int16_t g_capture_storage[LM_AUDIO_CAPTURE_RING_FRAMES *
                                 LM_AUDIO_FRAME_SAMPLES];
static int16_t g_playback_storage[LM_AUDIO_PLAYBACK_RING_FRAMES *
                                  LM_AUDIO_FRAME_SAMPLES];

static void fill_frame(int16_t frame[LM_AUDIO_FRAME_SAMPLES], int16_t value)
{
    for (size_t i = 0; i < LM_AUDIO_FRAME_SAMPLES; i++) {
        frame[i] = value;
    }
}

static lm_audio_task_t ready_audio(void)
{
    lm_audio_task_t task;
    lm_audio_task_init(&task, g_capture_storage,
                       sizeof(g_capture_storage) / sizeof(int16_t),
                       g_playback_storage,
                       sizeof(g_playback_storage) / sizeof(int16_t));
    lm_audio_task_set_link(&task, true, true);
    lm_audio_task_set_muted(&task, false);
    return task;
}

static void test_audio_capture_gates_and_priming(void)
{
    lm_audio_task_t task;
    CHECK(lm_audio_task_init(&task, g_capture_storage,
                             sizeof(g_capture_storage) / sizeof(int16_t),
                             g_playback_storage,
                             sizeof(g_playback_storage) / sizeof(int16_t)));
    /* Boots muted + disconnected: capture refused, mute first. */
    CHECK(lm_audio_task_start_capture(&task) == LM_ERR_MUTED);
    lm_audio_task_set_muted(&task, false);
    CHECK(lm_audio_task_start_capture(&task) == LM_ERR_DISCONNECTED);
    lm_audio_task_set_link(&task, true, false); /* not authenticated */
    CHECK(lm_audio_task_start_capture(&task) == LM_ERR_DISCONNECTED);
    lm_audio_task_set_link(&task, true, true);
    CHECK(lm_audio_task_start_capture(&task) == LM_OK);
    CHECK(lm_audio_task_start_capture(&task) == LM_ERR_INVALID); /* busy */

    /* Priming frames discarded, then real frames kept in order. */
    int16_t frame[LM_AUDIO_FRAME_SAMPLES];
    fill_frame(frame, 111);
    for (uint32_t i = 0; i < LM_MIC_STARTUP_DISCARD_FRAMES; i++) {
        CHECK(lm_audio_task_capture_push(&task, frame) == LM_OK);
    }
    CHECK(task.priming_frames_discarded == LM_MIC_STARTUP_DISCARD_FRAMES);
    CHECK(lm_audio_ring_available_frames(&task.capture_ring) == 0);
    fill_frame(frame, 222);
    CHECK(lm_audio_task_capture_push(&task, frame) == LM_OK);
    int16_t out[LM_AUDIO_FRAME_SAMPLES];
    CHECK(lm_audio_task_capture_pop(&task, out));
    CHECK(out[0] == 222);

    /* Mute-on mid-capture discards; unmute does not resume. */
    CHECK(lm_audio_task_capture_push(&task, frame) == LM_OK);
    lm_audio_task_set_muted(&task, true);
    CHECK(task.state == LM_AUDIO_TASK_IDLE);
    CHECK(lm_audio_ring_available_frames(&task.capture_ring) == 0);
    lm_audio_task_set_muted(&task, false);
    CHECK(task.state == LM_AUDIO_TASK_IDLE);
    CHECK(lm_audio_task_capture_push(&task, frame) == LM_ERR_INVALID);
}

static void test_audio_capture_overrun_fails(void)
{
    lm_audio_task_t task = ready_audio();
    CHECK(lm_audio_task_start_capture(&task) == LM_OK);
    int16_t frame[LM_AUDIO_FRAME_SAMPLES];
    fill_frame(frame, 5);
    for (uint32_t i = 0; i < LM_MIC_STARTUP_DISCARD_FRAMES; i++) {
        lm_audio_task_capture_push(&task, frame);
    }
    lm_err_t err = LM_OK;
    for (uint32_t i = 0; i <= LM_AUDIO_CAPTURE_RING_FRAMES; i++) {
        err = lm_audio_task_capture_push(&task, frame);
    }
    CHECK(err == LM_ERR_HW); /* holed question fails, never sent */
    CHECK(task.state == LM_AUDIO_TASK_FAILED);
    CHECK(lm_audio_ring_available_frames(&task.capture_ring) == 0);
    lm_audio_task_stop_all(&task);
    CHECK(task.state == LM_AUDIO_TASK_IDLE);
}

static void test_audio_playback_private_only(void)
{
    lm_audio_task_t task = ready_audio();
    /* No route / bogus route refused; there is no phone fallback. */
    CHECK(!lm_audio_route_is_private(LM_AUDIO_ROUTE_NONE));
    CHECK(lm_audio_route_is_private(LM_AUDIO_ROUTE_GLASSES_PRIVATE));
    CHECK(lm_audio_task_start_playback(&task, LM_AUDIO_PLAYBACK_ANSWER,
                                       LM_AUDIO_ROUTE_NONE, false) ==
          LM_ERR_INVALID);
    CHECK(lm_audio_task_start_playback(&task, LM_AUDIO_PLAYBACK_ANSWER,
                                       (lm_audio_route_t)99, false) ==
          LM_ERR_INVALID);
    /* Local prompt needs its explicit grant. */
    CHECK(lm_audio_task_start_playback(&task,
                                       LM_AUDIO_PLAYBACK_LOCAL_PROMPT,
                                       LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                                       false) == LM_ERR_INVALID);
    CHECK(lm_audio_task_start_playback(&task,
                                       LM_AUDIO_PLAYBACK_LOCAL_PROMPT,
                                       LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                                       true) == LM_OK);
    lm_audio_task_stop_all(&task);

    /* Answer needs the authenticated session. */
    lm_audio_task_set_link(&task, false, false);
    CHECK(lm_audio_task_start_playback(&task, LM_AUDIO_PLAYBACK_ANSWER,
                                       LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                                       false) == LM_ERR_DISCONNECTED);
}

static void test_audio_playback_prebuffer_and_disconnect(void)
{
    lm_audio_task_t task = ready_audio();
    CHECK(lm_audio_task_start_playback(&task, LM_AUDIO_PLAYBACK_ANSWER,
                                       LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                                       false) == LM_OK);
    int16_t frame[LM_AUDIO_FRAME_SAMPLES];
    int16_t out[LM_AUDIO_FRAME_SAMPLES];
    fill_frame(frame, 77);
    /* Prebuffer gate holds first audio. */
    for (uint32_t i = 0; i + 1 < LM_AUDIO_PLAYBACK_PREBUFFER_FRAMES; i++) {
        CHECK(lm_audio_task_playback_enqueue(&task, frame) == LM_OK);
    }
    CHECK(!lm_audio_task_playback_pop(&task, out));
    CHECK(lm_audio_task_playback_enqueue(&task, frame) == LM_OK);
    CHECK(lm_audio_task_playback_pop(&task, out));
    CHECK(out[0] == 77);

    /* Mute does not stop playback (speaker is not the mic). */
    lm_audio_task_set_muted(&task, true);
    CHECK(task.state == LM_AUDIO_TASK_PLAYING);
    lm_audio_task_set_muted(&task, false);

    /* Disconnect stops speech, discards, never resumes. */
    lm_audio_task_set_link(&task, false, false);
    CHECK(task.state == LM_AUDIO_TASK_IDLE);
    CHECK(lm_audio_ring_available_frames(&task.playback_ring) == 0);
    CHECK(!lm_audio_task_playback_pop(&task, out));
    lm_audio_task_set_link(&task, true, true);
    CHECK(task.state == LM_AUDIO_TASK_IDLE); /* no stale resume */
}

static void test_audio_playback_underrun_and_drain(void)
{
    lm_audio_task_t task = ready_audio();
    CHECK(lm_audio_task_start_playback(&task, LM_AUDIO_PLAYBACK_ANSWER,
                                       LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                                       false) == LM_OK);
    int16_t frame[LM_AUDIO_FRAME_SAMPLES];
    int16_t out[LM_AUDIO_FRAME_SAMPLES];
    fill_frame(frame, 9);
    for (uint32_t i = 0; i < LM_AUDIO_PLAYBACK_PREBUFFER_FRAMES; i++) {
        lm_audio_task_playback_enqueue(&task, frame);
    }
    for (uint32_t i = 0; i < LM_AUDIO_PLAYBACK_PREBUFFER_FRAMES; i++) {
        CHECK(lm_audio_task_playback_pop(&task, out));
    }
    /* Underrun: silence, not stale speech. */
    CHECK(lm_audio_task_playback_pop(&task, out));
    CHECK(out[0] == 0 && out[LM_AUDIO_FRAME_SAMPLES - 1] == 0);
    CHECK(task.playback_ring.underrun_frames >= 1);

    /* Short prompt: finish before prebuffer still plays in full. */
    lm_audio_task_stop_all(&task);
    CHECK(lm_audio_task_start_playback(&task,
                                       LM_AUDIO_PLAYBACK_LOCAL_PROMPT,
                                       LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                                       true) == LM_OK);
    fill_frame(frame, 42);
    CHECK(lm_audio_task_playback_enqueue(&task, frame) == LM_OK);
    CHECK(lm_audio_task_finish_playback(&task) == LM_OK);
    CHECK(lm_audio_task_playback_pop(&task, out));
    CHECK(out[0] == 42);
    CHECK(!lm_audio_task_playback_pop(&task, out));
    CHECK(task.state == LM_AUDIO_TASK_IDLE);

    /* Enqueue into a full ring is backpressure, not overwrite. */
    CHECK(lm_audio_task_start_playback(&task, LM_AUDIO_PLAYBACK_ANSWER,
                                       LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                                       false) == LM_OK);
    lm_err_t err = LM_OK;
    for (uint32_t i = 0; i <= LM_AUDIO_PLAYBACK_RING_FRAMES; i++) {
        err = lm_audio_task_playback_enqueue(&task, frame);
    }
    CHECK(err == LM_ERR_INVALID);
    CHECK(task.playback_refused_frames == 1);
    lm_audio_task_stop_all(&task);

    /* ESP skeleton is not available on host. */
    CHECK(lm_audio_task_start_esp() == LM_ERR_NOT_SUPPORTED);
    CHECK(lm_audio_task_stop_esp() == LM_ERR_NOT_SUPPORTED);
}

/* ---- pairing -------------------------------------------------------- */

static lm_pairing_t open_pairing(uint32_t now_ms)
{
    lm_pairing_t pairing;
    lm_pairing_init(&pairing);
    uint32_t actions = 0;
    lm_pairing_open_window(&pairing, LM_PAIRING_GESTURE_PHYSICAL_HOLD,
                           false, now_ms, &actions);
    return pairing;
}

static void test_pairing_window_gates(void)
{
    lm_pairing_t pairing;
    lm_pairing_init(&pairing);
    uint32_t actions = 0;
    /* No physical gesture: window stays shut (radio cannot open). */
    CHECK(lm_pairing_open_window(&pairing, LM_PAIRING_GESTURE_NONE, false,
                                 0, &actions) == LM_ERR_INVALID);
    CHECK(pairing.state == LM_PAIRING_IDLE);
    /* Bonded session active: no re-pairing window. */
    CHECK(lm_pairing_open_window(&pairing, LM_PAIRING_GESTURE_PHYSICAL_HOLD,
                                 true, 0, &actions) == LM_ERR_INVALID);
    CHECK(lm_pairing_open_window(&pairing, LM_PAIRING_GESTURE_PHYSICAL_HOLD,
                                 false, 1000, &actions) == LM_OK);
    CHECK(actions & LM_PAIRING_ACTION_OPEN_WINDOW);
    /* Already open: second open refused. */
    CHECK(lm_pairing_open_window(&pairing, LM_PAIRING_GESTURE_PHYSICAL_HOLD,
                                 false, 2000, &actions) == LM_ERR_INVALID);
    /* Unused window expires at 60 s with no failure counted. */
    CHECK(lm_pairing_poll(&pairing, 1000 + LM_PAIRING_WINDOW_MS - 1) ==
          LM_PAIRING_ACTION_NONE);
    actions = lm_pairing_poll(&pairing, 1000 + LM_PAIRING_WINDOW_MS);
    CHECK(actions & LM_PAIRING_ACTION_CLOSE_WINDOW);
    CHECK(pairing.state == LM_PAIRING_IDLE);
    CHECK(pairing.consecutive_failures == 0);
}

static void test_pairing_code_and_accept(void)
{
    CHECK(lm_pairing_code_is_valid("01234567"));
    CHECK(!lm_pairing_code_is_valid("1234567"));
    CHECK(!lm_pairing_code_is_valid("123456789"));
    CHECK(!lm_pairing_code_is_valid("1234567a"));
    CHECK(!lm_pairing_code_is_valid(NULL));
    char grouped[10];
    CHECK(lm_pairing_format_grouped("01234567", grouped));
    CHECK(strcmp(grouped, "0123 4567") == 0);

    lm_pairing_t pairing = open_pairing(0);
    uint32_t actions = 0;
    CHECK(lm_pairing_begin_attempt(&pairing, "01234567", 100, &actions) ==
          LM_OK);
    CHECK(actions & LM_PAIRING_ACTION_SPEAK_CODE);

    /* Spoken only via the private glasses route. */
    uint8_t digits[LM_PAIRING_CODE_DIGITS];
    CHECK(lm_pairing_spoken_digits(&pairing, LM_AUDIO_ROUTE_NONE, 200,
                                   digits) == LM_ERR_INVALID);
    CHECK(lm_pairing_spoken_digits(&pairing,
                                   LM_AUDIO_ROUTE_GLASSES_PRIVATE, 200,
                                   digits) == LM_OK);
    CHECK(digits[0] == 0 && digits[1] == 1 && digits[7] == 7);
    /* Repeat inside the window is the same attempt. */
    CHECK(lm_pairing_spoken_digits(&pairing,
                                   LM_AUDIO_ROUTE_GLASSES_PRIVATE, 300,
                                   digits) == LM_OK);

    /* Both sides must confirm; either order works. */
    CHECK(lm_pairing_button(&pairing, LM_BUTTON_EXTRA_LONG, 400,
                            &actions) == LM_ERR_INVALID);
    CHECK(pairing.state == LM_PAIRING_AWAITING_CONFIRM);
    CHECK(lm_pairing_button(&pairing, LM_BUTTON_SHORT, 400, &actions) ==
          LM_OK);
    CHECK(pairing.state == LM_PAIRING_AWAITING_CONFIRM); /* phone pending */
    CHECK(lm_pairing_phone_confirm(&pairing, true, 500, &actions) == LM_OK);
    CHECK(pairing.state == LM_PAIRING_ACCEPTED);
    CHECK(actions & LM_PAIRING_ACTION_ACCEPTED);
    CHECK(lm_pairing_complete(&pairing) == LM_OK);
    CHECK(pairing.state == LM_PAIRING_IDLE);
    CHECK(pairing.code[0] == 0); /* zeroized */
}

static void test_pairing_reject_mismatch_second_attempt(void)
{
    uint32_t actions = 0;

    /* Button reject aborts, deletes bond, counts a failure. */
    lm_pairing_t pairing = open_pairing(0);
    lm_pairing_begin_attempt(&pairing, "12345678", 100, &actions);
    CHECK(lm_pairing_button(&pairing, LM_BUTTON_LONG, 200, &actions) ==
          LM_ERR_AUTH_FAILED);
    CHECK(actions & LM_PAIRING_ACTION_DELETE_BOND);
    CHECK(actions & LM_PAIRING_ACTION_DISCONNECT);
    CHECK(actions & LM_PAIRING_ACTION_STOP_SPEECH);
    CHECK(pairing.state == LM_PAIRING_IDLE);
    CHECK(pairing.consecutive_failures == 1);
    CHECK(pairing.code[0] == 0);

    /* Phone mismatch aborts the same way. */
    pairing = open_pairing(0);
    pairing.consecutive_failures = 1;
    lm_pairing_begin_attempt(&pairing, "12345678", 100, &actions);
    CHECK(lm_pairing_phone_confirm(&pairing, false, 200, &actions) ==
          LM_ERR_AUTH_FAILED);
    CHECK(pairing.consecutive_failures == 2);

    /* Second attempt in one window aborts; no fresh-code retry. */
    pairing = open_pairing(0);
    lm_pairing_begin_attempt(&pairing, "12345678", 100, &actions);
    CHECK(lm_pairing_begin_attempt(&pairing, "87654321", 200, &actions) ==
          LM_ERR_AUTH_FAILED);
    CHECK(pairing.state == LM_PAIRING_IDLE);
    CHECK(pairing.consecutive_failures == 1);

    /* Malformed code aborts; attempt with no window refused. */
    pairing = open_pairing(0);
    CHECK(lm_pairing_begin_attempt(&pairing, "123", 100, &actions) ==
          LM_ERR_AUTH_FAILED);
    lm_pairing_init(&pairing);
    CHECK(lm_pairing_begin_attempt(&pairing, "12345678", 100, &actions) ==
          LM_ERR_INVALID);
}

static void test_pairing_timeout_and_lockout(void)
{
    CHECK(lm_pairing_lockout_ms_for_failures(0) == 0);
    CHECK(lm_pairing_lockout_ms_for_failures(2) == 0);
    CHECK(lm_pairing_lockout_ms_for_failures(3) == 60000);
    CHECK(lm_pairing_lockout_ms_for_failures(4) == 120000);
    CHECK(lm_pairing_lockout_ms_for_failures(5) == 240000);
    CHECK(lm_pairing_lockout_ms_for_failures(20) ==
          LM_PAIRING_LOCKOUT_MAX_MS);

    uint32_t actions = 0;
    /* Pending attempt times out at the window deadline: failure. */
    lm_pairing_t pairing = open_pairing(0);
    lm_pairing_begin_attempt(&pairing, "12345678", 100, &actions);
    actions = lm_pairing_poll(&pairing, LM_PAIRING_WINDOW_MS);
    CHECK(actions & LM_PAIRING_ACTION_DELETE_BOND);
    CHECK(pairing.consecutive_failures == 1);
    CHECK(pairing.state == LM_PAIRING_IDLE);

    /* Late button accept after expiry is an abort, not acceptance. */
    pairing = open_pairing(0);
    lm_pairing_begin_attempt(&pairing, "12345678", 100, &actions);
    CHECK(lm_pairing_button(&pairing, LM_BUTTON_SHORT,
                            LM_PAIRING_WINDOW_MS, &actions) ==
          LM_ERR_AUTH_FAILED);
    CHECK(pairing.state == LM_PAIRING_IDLE);

    /* Third failure locks out; gesture cannot open until it lapses. */
    pairing = open_pairing(0);
    pairing.consecutive_failures = 2;
    lm_pairing_begin_attempt(&pairing, "12345678", 100, &actions);
    lm_pairing_button(&pairing, LM_BUTTON_LONG, 200, &actions);
    CHECK(pairing.state == LM_PAIRING_LOCKED_OUT);
    CHECK(lm_pairing_lockout_remaining_ms(&pairing, 200) == 60000);
    CHECK(lm_pairing_open_window(&pairing, LM_PAIRING_GESTURE_PHYSICAL_HOLD,
                                 false, 300, &actions) == LM_ERR_INVALID);
    lm_pairing_poll(&pairing, 200 + 60000);
    CHECK(pairing.state == LM_PAIRING_IDLE);
    CHECK(lm_pairing_open_window(&pairing, LM_PAIRING_GESTURE_PHYSICAL_HOLD,
                                 false, 200 + 60000, &actions) == LM_OK);

    /* Wraparound: window opened just before the clock wraps. */
    pairing = open_pairing(0xFFFFF000u);
    lm_pairing_begin_attempt(&pairing, "12345678", 0xFFFFF100u, &actions);
    uint8_t digits[LM_PAIRING_CODE_DIGITS];
    CHECK(lm_pairing_spoken_digits(&pairing,
                                   LM_AUDIO_ROUTE_GLASSES_PRIVATE, 1000,
                                   digits) == LM_OK);
    actions = lm_pairing_poll(&pairing, 0xFFFFF000u + LM_PAIRING_WINDOW_MS);
    CHECK(actions & LM_PAIRING_ACTION_DELETE_BOND);
}

int lm_test_boundaries(void)
{
    g_checks = 0;
    g_failures = 0;
    test_capture_plan_gates();
    test_capture_plan_clamps();
    test_capture_inspect_jpeg();
    test_capture_transfer();
    test_audio_capture_gates_and_priming();
    test_audio_capture_overrun_fails();
    test_audio_playback_private_only();
    test_audio_playback_prebuffer_and_disconnect();
    test_audio_playback_underrun_and_drain();
    test_pairing_window_gates();
    test_pairing_code_and_accept();
    test_pairing_reject_mismatch_second_attempt();
    test_pairing_timeout_and_lockout();
    printf("boundaries: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures;
}

#ifdef LM_TEST_BOUNDARIES_MAIN
int main(void)
{
    return lm_test_boundaries() == 0 ? 0 : 1;
}
#endif

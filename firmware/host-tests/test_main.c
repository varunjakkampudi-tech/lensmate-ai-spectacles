/*
 * Host tests for LensMate firmware pure logic. Plain asserts with a check
 * counter; no framework, no downloads. Build/run: make -C firmware/host-tests
 *
 * Covers: state-machine safety invariants, button debounce/classification,
 * battery thresholds + hysteresis, CRC32, chunk planner, pin-plan
 * invariants, protocol constants, speaker gain cap, audio frame/ring
 * logic, BLE fragmentation, identity store (fake backend), app
 * controller wiring (fake ops), fail-closed stubs.
 * Hardware paths (ESP_PLATFORM) are not exercised here and are not claimed
 * to work; see firmware/README.md.
 */
#include <stdio.h>
#include <string.h>

#include "audio_bus.h"
#include "audio_frame.h"
#include "board.h"
#include "board_config.h"
#include "button.h"
#include "camera.h"
#include "lm_app.h"
#include "lm_ble_frag.h"
#include "lm_chunk.h"
#include "lm_crc.h"
#include "lm_identity_store.h"
#include "lm_pairing.h"
#include "mic.h"
#include "mute.h"
#include "power.h"
#include "protocol_consts.h"
#include "radio.h"
#include "speaker.h"
#include "state_machine.h"
#include "storage_none.h"
#include "test_audio_codec_pairing.h"
#include "test_boundaries.h"
#include "test_json_validate.h"
#include "test_media_negotiation.h"
#include "test_media_transfer.h"
#include "test_pairing_flow.h"
#include "test_provisioning.h"
#include "test_protocol.h"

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

#define CHECK_HAS(actions, bit) CHECK(((actions) & (bit)) != 0)
#define CHECK_LACKS(actions, bit) CHECK(((actions) & (bit)) == 0)

/* Ready-to-ask machine: unmuted, connected, battery OK. */
static lm_sm_t ready_sm(void)
{
    lm_sm_t sm;
    lm_sm_init(&sm);
    lm_sm_handle(&sm, LM_EVENT_MUTE_OFF);
    lm_sm_handle(&sm, LM_EVENT_CONNECT);
    return sm;
}

/* Drive a ready machine to PLAYING through the full ask flow. */
static lm_sm_t playing_sm(void)
{
    lm_sm_t sm = ready_sm();
    lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT);
    lm_sm_handle(&sm, LM_EVENT_SESSION_READY);
    lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT);
    lm_sm_handle(&sm, LM_EVENT_CAPTURE_DONE);
    lm_sm_handle(&sm, LM_EVENT_SEND_DONE);
    lm_sm_handle(&sm, LM_EVENT_ANSWER_START);
    return sm;
}

static void test_boot_fail_closed(void)
{
    lm_sm_t sm;
    lm_sm_init(&sm);
    CHECK(sm.state == LM_STATE_IDLE);
    CHECK(sm.muted);       /* until sense pin read */
    CHECK(!sm.connected);  /* until authenticated link */
    uint32_t a = lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT);
    CHECK_HAS(a, LM_ACTION_REFUSE_MUTED); /* mute refusal wins first */
    CHECK(sm.state == LM_STATE_IDLE);
}

static void test_ask_happy_path(void)
{
    lm_sm_t sm = ready_sm();
    uint32_t a = lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT);
    CHECK(sm.state == LM_STATE_ASKING);
    CHECK_LACKS(a, LM_ACTION_START_RECORD); /* not before session ready */
    a = lm_sm_handle(&sm, LM_EVENT_SESSION_READY);
    CHECK(sm.state == LM_STATE_RECORDING_QUESTION);
    CHECK_HAS(a, LM_ACTION_START_RECORD);
    a = lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT); /* stop question */
    CHECK(sm.state == LM_STATE_CAPTURING);
    CHECK_HAS(a, LM_ACTION_STOP_RECORD);
    CHECK_HAS(a, LM_ACTION_CAPTURE_PHOTO);
    a = lm_sm_handle(&sm, LM_EVENT_CAPTURE_DONE);
    CHECK(sm.state == LM_STATE_SENDING);
    CHECK_HAS(a, LM_ACTION_SEND_REQUEST);
    CHECK(sm.has_unsaved_media);
    a = lm_sm_handle(&sm, LM_EVENT_SEND_DONE);
    CHECK(sm.state == LM_STATE_WAITING_ANSWER);
    CHECK(!sm.has_unsaved_media);
    a = lm_sm_handle(&sm, LM_EVENT_ANSWER_START);
    CHECK(sm.state == LM_STATE_PLAYING);
    CHECK_HAS(a, LM_ACTION_START_PLAYBACK);
    a = lm_sm_handle(&sm, LM_EVENT_ANSWER_DONE);
    CHECK(sm.state == LM_STATE_IDLE);
    CHECK(sm.session == LM_SESSION_NONE);
}

static void test_photo_and_video_paths(void)
{
    lm_sm_t sm = ready_sm();
    uint32_t a = lm_sm_handle(&sm, LM_EVENT_BUTTON_LONG);
    CHECK(sm.state == LM_STATE_PHOTO);
    CHECK_HAS(a, LM_ACTION_CAPTURE_PHOTO);
    a = lm_sm_handle(&sm, LM_EVENT_PHOTO_DONE);
    CHECK(sm.state == LM_STATE_SENDING);
    CHECK_HAS(a, LM_ACTION_SEND_MEDIA);
    lm_sm_handle(&sm, LM_EVENT_SEND_DONE);
    CHECK(sm.state == LM_STATE_IDLE); /* no answer wait for photo */

    a = lm_sm_handle(&sm, LM_EVENT_BUTTON_EXTRA_LONG);
    CHECK(sm.state == LM_STATE_VIDEO);
    CHECK_HAS(a, LM_ACTION_START_VIDEO);
    a = lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT); /* stop video */
    CHECK(sm.state == LM_STATE_SENDING);
    CHECK_HAS(a, LM_ACTION_STOP_VIDEO);
    CHECK_HAS(a, LM_ACTION_SEND_MEDIA);
    lm_sm_handle(&sm, LM_EVENT_SEND_DONE);
    CHECK(sm.state == LM_STATE_IDLE);
}

static void test_mute_refuses_and_aborts(void)
{
    /* Muted: ask and video refused, photo allowed (no microphone). */
    lm_sm_t sm = ready_sm();
    lm_sm_handle(&sm, LM_EVENT_MUTE_ON);
    uint32_t a = lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT);
    CHECK_HAS(a, LM_ACTION_REFUSE_MUTED);
    CHECK(sm.state == LM_STATE_IDLE);
    a = lm_sm_handle(&sm, LM_EVENT_BUTTON_EXTRA_LONG);
    CHECK_HAS(a, LM_ACTION_REFUSE_MUTED);
    a = lm_sm_handle(&sm, LM_EVENT_BUTTON_LONG);
    CHECK(sm.state == LM_STATE_PHOTO);
    CHECK_HAS(a, LM_ACTION_CAPTURE_PHOTO);
    lm_sm_handle(&sm, LM_EVENT_CANCEL);

    /* Mute mid-recording: abort + discard immediately. */
    sm = ready_sm();
    lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT);
    lm_sm_handle(&sm, LM_EVENT_SESSION_READY);
    CHECK(sm.state == LM_STATE_RECORDING_QUESTION);
    a = lm_sm_handle(&sm, LM_EVENT_MUTE_ON);
    CHECK(sm.state == LM_STATE_IDLE);
    CHECK_HAS(a, LM_ACTION_STOP_RECORD);
    CHECK_HAS(a, LM_ACTION_DISCARD_RECORDING);
    /* Unmute never auto-resumes. */
    a = lm_sm_handle(&sm, LM_EVENT_MUTE_OFF);
    CHECK(sm.state == LM_STATE_IDLE);
    CHECK(a == LM_ACTION_NONE);

    /* Mute during video: stop + discard. */
    sm = ready_sm();
    lm_sm_handle(&sm, LM_EVENT_BUTTON_EXTRA_LONG);
    a = lm_sm_handle(&sm, LM_EVENT_MUTE_ON);
    CHECK(sm.state == LM_STATE_IDLE);
    CHECK_HAS(a, LM_ACTION_STOP_VIDEO);
    CHECK_HAS(a, LM_ACTION_DISCARD_MEDIA);

    /* Mute during playback: speaker is not the mic; playback continues. */
    sm = playing_sm();
    a = lm_sm_handle(&sm, LM_EVENT_MUTE_ON);
    CHECK(sm.state == LM_STATE_PLAYING);
    CHECK_LACKS(a, LM_ACTION_STOP_PLAYBACK);

    /* Mute racing ask-session setup: recorder never starts. */
    sm = ready_sm();
    lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT);
    lm_sm_handle(&sm, LM_EVENT_MUTE_ON);
    CHECK(sm.state == LM_STATE_IDLE);
    a = lm_sm_handle(&sm, LM_EVENT_SESSION_READY);
    CHECK_LACKS(a, LM_ACTION_START_RECORD);
}

static void test_disconnect_stops_everything(void)
{
    /* Mid-playback disconnect stops speech. */
    lm_sm_t sm = playing_sm();
    uint32_t a = lm_sm_handle(&sm, LM_EVENT_DISCONNECT);
    CHECK(sm.state == LM_STATE_IDLE);
    CHECK_HAS(a, LM_ACTION_STOP_PLAYBACK);
    CHECK(!sm.connected);

    /* Mid-recording disconnect stops + discards. */
    sm = ready_sm();
    lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT);
    lm_sm_handle(&sm, LM_EVENT_SESSION_READY);
    a = lm_sm_handle(&sm, LM_EVENT_DISCONNECT);
    CHECK(sm.state == LM_STATE_IDLE);
    CHECK_HAS(a, LM_ACTION_STOP_RECORD);
    CHECK_HAS(a, LM_ACTION_DISCARD_RECORDING);

    /* Capture refused while disconnected (no local storage). */
    sm = ready_sm();
    lm_sm_handle(&sm, LM_EVENT_DISCONNECT);
    a = lm_sm_handle(&sm, LM_EVENT_BUTTON_LONG);
    CHECK_HAS(a, LM_ACTION_REFUSE_DISCONNECTED);
    CHECK(sm.state == LM_STATE_IDLE);
    a = lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT);
    CHECK_HAS(a, LM_ACTION_REFUSE_DISCONNECTED);
}

static void test_cancel_and_timeout_discard(void)
{
    /* Cancel during sending discards unsaved media. */
    lm_sm_t sm = ready_sm();
    lm_sm_handle(&sm, LM_EVENT_BUTTON_LONG);
    lm_sm_handle(&sm, LM_EVENT_PHOTO_DONE);
    CHECK(sm.has_unsaved_media);
    uint32_t a = lm_sm_handle(&sm, LM_EVENT_CANCEL);
    CHECK(sm.state == LM_STATE_IDLE);
    CHECK_HAS(a, LM_ACTION_DISCARD_MEDIA);
    CHECK(!sm.has_unsaved_media);

    /* Cancel stops speech. */
    sm = playing_sm();
    a = lm_sm_handle(&sm, LM_EVENT_CANCEL);
    CHECK(sm.state == LM_STATE_IDLE);
    CHECK_HAS(a, LM_ACTION_STOP_PLAYBACK);

    /* Watchdog timeout from waiting returns to idle. */
    sm = ready_sm();
    lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT);
    lm_sm_handle(&sm, LM_EVENT_SESSION_READY);
    lm_sm_handle(&sm, LM_EVENT_RECORD_DONE);
    lm_sm_handle(&sm, LM_EVENT_CAPTURE_DONE);
    lm_sm_handle(&sm, LM_EVENT_SEND_DONE);
    CHECK(sm.state == LM_STATE_WAITING_ANSWER);
    lm_sm_handle(&sm, LM_EVENT_TIMEOUT);
    CHECK(sm.state == LM_STATE_IDLE);

    /* Short press stops speech (stop-speech control). */
    sm = playing_sm();
    a = lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT);
    CHECK(sm.state == LM_STATE_IDLE);
    CHECK_HAS(a, LM_ACTION_STOP_PLAYBACK);
}

static void test_battery_gating(void)
{
    /* Low: video refused first, ask and photo still allowed. */
    lm_sm_t sm = ready_sm();
    lm_sm_handle(&sm, LM_EVENT_BATTERY_LOW);
    CHECK(sm.state == LM_STATE_IDLE);
    uint32_t a = lm_sm_handle(&sm, LM_EVENT_BUTTON_EXTRA_LONG);
    CHECK_HAS(a, LM_ACTION_REFUSE_LOW_BATTERY);
    CHECK(sm.state == LM_STATE_IDLE);
    a = lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT);
    CHECK(sm.state == LM_STATE_ASKING);
    lm_sm_handle(&sm, LM_EVENT_CANCEL);
    a = lm_sm_handle(&sm, LM_EVENT_BUTTON_LONG);
    CHECK(sm.state == LM_STATE_PHOTO);
    lm_sm_handle(&sm, LM_EVENT_CANCEL);

    /* Low battery arriving mid-video: graceful stop + send. */
    sm = ready_sm();
    lm_sm_handle(&sm, LM_EVENT_BUTTON_EXTRA_LONG);
    a = lm_sm_handle(&sm, LM_EVENT_BATTERY_LOW);
    CHECK(sm.state == LM_STATE_SENDING);
    CHECK_HAS(a, LM_ACTION_STOP_VIDEO);
    CHECK_HAS(a, LM_ACTION_SEND_MEDIA);
    CHECK_LACKS(a, LM_ACTION_DISCARD_MEDIA);

    /* Critical: park in LOW_BATTERY, refuse everything, recover on OK. */
    sm = ready_sm();
    lm_sm_handle(&sm, LM_EVENT_BATTERY_CRITICAL);
    CHECK(sm.state == LM_STATE_LOW_BATTERY);
    a = lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT);
    CHECK_HAS(a, LM_ACTION_REFUSE_LOW_BATTERY);
    a = lm_sm_handle(&sm, LM_EVENT_BUTTON_LONG);
    CHECK_HAS(a, LM_ACTION_REFUSE_LOW_BATTERY);
    lm_sm_handle(&sm, LM_EVENT_BATTERY_OK);
    CHECK(sm.state == LM_STATE_IDLE);

    /* Critical mid-recording aborts to LOW_BATTERY. */
    sm = ready_sm();
    lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT);
    lm_sm_handle(&sm, LM_EVENT_SESSION_READY);
    a = lm_sm_handle(&sm, LM_EVENT_BATTERY_CRITICAL);
    CHECK(sm.state == LM_STATE_LOW_BATTERY);
    CHECK_HAS(a, LM_ACTION_STOP_RECORD);
    CHECK_HAS(a, LM_ACTION_DISCARD_RECORDING);
    /* Partial recovery to LOW returns to IDLE (ask allowed, video not). */
    lm_sm_handle(&sm, LM_EVENT_BATTERY_LOW);
    CHECK(sm.state == LM_STATE_IDLE);
    a = lm_sm_handle(&sm, LM_EVENT_BUTTON_EXTRA_LONG);
    CHECK_HAS(a, LM_ACTION_REFUSE_LOW_BATTERY);
}

static void test_overheat_and_error(void)
{
    lm_sm_t sm = playing_sm();
    uint32_t a = lm_sm_handle(&sm, LM_EVENT_OVERHEAT_ON);
    CHECK(sm.state == LM_STATE_ERROR);
    CHECK_HAS(a, LM_ACTION_STOP_PLAYBACK);
    a = lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT);
    CHECK_HAS(a, LM_ACTION_REFUSE_OVERHEATED);
    /* Cancel/timeout cannot clear an overheat error. */
    lm_sm_handle(&sm, LM_EVENT_CANCEL);
    CHECK(sm.state == LM_STATE_ERROR);
    lm_sm_handle(&sm, LM_EVENT_OVERHEAT_OFF);
    CHECK(sm.state == LM_STATE_IDLE);

    /* Generic error aborts and discards; cancel clears it. */
    sm = ready_sm();
    lm_sm_handle(&sm, LM_EVENT_BUTTON_LONG);
    lm_sm_handle(&sm, LM_EVENT_PHOTO_DONE);
    a = lm_sm_handle(&sm, LM_EVENT_ERROR_OCCURRED);
    CHECK(sm.state == LM_STATE_ERROR);
    CHECK_HAS(a, LM_ACTION_DISCARD_MEDIA);
    lm_sm_handle(&sm, LM_EVENT_CANCEL);
    CHECK(sm.state == LM_STATE_IDLE);
}

static void test_no_spurious_capture(void)
{
    /* Session events in IDLE never start capture/record/playback. */
    lm_sm_t sm = ready_sm();
    const lm_event_t stray[] = {LM_EVENT_SESSION_READY, LM_EVENT_RECORD_DONE,
                                LM_EVENT_CAPTURE_DONE, LM_EVENT_PHOTO_DONE,
                                LM_EVENT_VIDEO_DONE,   LM_EVENT_SEND_DONE,
                                LM_EVENT_ANSWER_START, LM_EVENT_ANSWER_DONE};
    for (size_t i = 0; i < sizeof(stray) / sizeof(stray[0]); i++) {
        uint32_t a = lm_sm_handle(&sm, stray[i]);
        CHECK(sm.state == LM_STATE_IDLE);
        CHECK_LACKS(a, LM_ACTION_START_RECORD | LM_ACTION_CAPTURE_PHOTO |
                           LM_ACTION_START_VIDEO | LM_ACTION_START_PLAYBACK);
    }
    /* Busy states refuse extra button presses. */
    lm_sm_handle(&sm, LM_EVENT_BUTTON_SHORT);
    lm_sm_handle(&sm, LM_EVENT_SESSION_READY);
    uint32_t a = lm_sm_handle(&sm, LM_EVENT_BUTTON_LONG);
    CHECK_HAS(a, LM_ACTION_REFUSE_BUSY);
    CHECK(sm.state == LM_STATE_RECORDING_QUESTION);
}

static void test_button_debounce(void)
{
    lm_button_t b;
    lm_button_init(&b);
    /* Bounce: rapid toggling produces no event and no press. */
    CHECK(lm_button_sample(&b, true, 0) == LM_BUTTON_NONE);
    CHECK(lm_button_sample(&b, false, 5) == LM_BUTTON_NONE);
    CHECK(lm_button_sample(&b, true, 10) == LM_BUTTON_NONE);
    CHECK(lm_button_sample(&b, false, 15) == LM_BUTTON_NONE);
    CHECK(lm_button_sample(&b, false, 100) == LM_BUTTON_NONE);
    CHECK(!b.stable_pressed);

    /* Clean short press: press at ~200, release at ~400. */
    lm_button_init(&b);
    CHECK(lm_button_sample(&b, true, 200) == LM_BUTTON_NONE);
    CHECK(lm_button_sample(&b, true, 231) == LM_BUTTON_NONE); /* debounced */
    CHECK(b.stable_pressed);
    CHECK(lm_button_sample(&b, false, 400) == LM_BUTTON_NONE);
    CHECK(lm_button_sample(&b, false, 431) == LM_BUTTON_SHORT);

    /* Long press: released after 600 ms, before extra-long. */
    lm_button_init(&b);
    lm_button_sample(&b, true, 0);
    lm_button_sample(&b, true, 31);
    lm_button_sample(&b, false, 900);
    CHECK(lm_button_sample(&b, false, 931) == LM_BUTTON_LONG);

    /* Extra-long fires while held; release emits nothing more. */
    lm_button_init(&b);
    lm_button_sample(&b, true, 0);
    lm_button_sample(&b, true, 31);
    CHECK(lm_button_sample(&b, true, 1000) == LM_BUTTON_NONE);
    CHECK(lm_button_sample(&b, true, 1600) == LM_BUTTON_EXTRA_LONG);
    CHECK(lm_button_sample(&b, true, 2000) == LM_BUTTON_NONE);
    lm_button_sample(&b, false, 2100);
    CHECK(lm_button_sample(&b, false, 2131) == LM_BUTTON_NONE);

    /* Millisecond wraparound: press near UINT32_MAX. */
    lm_button_init(&b);
    lm_button_sample(&b, true, 0xFFFFFFF0u);
    lm_button_sample(&b, true, 20u); /* wrapped, >30 ms later */
    CHECK(b.stable_pressed);
    lm_button_sample(&b, false, 200u);
    CHECK(lm_button_sample(&b, false, 231u) == LM_BUTTON_SHORT);
}

static void test_power_thresholds(void)
{
    CHECK(lm_battery_level_from_mv(4200) == LM_BATTERY_OK);
    CHECK(lm_battery_level_from_mv(LM_BATTERY_LOW_MV) == LM_BATTERY_OK);
    CHECK(lm_battery_level_from_mv(LM_BATTERY_LOW_MV - 1) == LM_BATTERY_LOW);
    CHECK(lm_battery_level_from_mv(LM_BATTERY_CRITICAL_MV) == LM_BATTERY_LOW);
    CHECK(lm_battery_level_from_mv(LM_BATTERY_CRITICAL_MV - 1) ==
          LM_BATTERY_CRITICAL);

    lm_battery_classifier_t c;
    lm_battery_classifier_init(&c);
    CHECK(c.level == LM_BATTERY_LOW); /* until first real reading */
    CHECK(lm_battery_classifier_update(&c, 4000));
    CHECK(c.level == LM_BATTERY_OK);
    /* Sag below LOW worsens immediately. */
    CHECK(lm_battery_classifier_update(&c, LM_BATTERY_LOW_MV - 10));
    CHECK(c.level == LM_BATTERY_LOW);
    /* Recovery inside hysteresis band does not flap back. */
    CHECK(!lm_battery_classifier_update(&c, LM_BATTERY_LOW_MV + 10));
    CHECK(c.level == LM_BATTERY_LOW);
    CHECK(lm_battery_classifier_update(
        &c, LM_BATTERY_LOW_MV + LM_BATTERY_HYSTERESIS_MV));
    CHECK(c.level == LM_BATTERY_OK);

    CHECK(lm_battery_percent_estimate(3300) == 0);
    CHECK(lm_battery_percent_estimate(4200) == 100);
    CHECK(lm_battery_percent_estimate(3000) == 0);
    CHECK(lm_battery_percent_estimate(4500) == 100);
    uint8_t mid = lm_battery_percent_estimate(3750);
    CHECK(mid > 40 && mid < 60);

    uint32_t mv = 0;
    CHECK(lm_power_read_mv(&mv) == LM_ERR_NOT_SUPPORTED); /* no sense pin yet */
    CHECK(!lm_power_overheated());
}

static void test_crc_and_chunks(void)
{
    /* Standard CRC-32 check value for "123456789". */
    CHECK(lm_crc32((const uint8_t *)"123456789", 9) == 0xCBF43926u);
    CHECK(lm_crc32((const uint8_t *)"", 0) == 0u);
    uint32_t crc = LM_CRC32_INIT;
    crc = lm_crc32_update(crc, (const uint8_t *)"1234", 4);
    crc = lm_crc32_update(crc, (const uint8_t *)"56789", 5);
    CHECK(lm_crc32_final(crc) == 0xCBF43926u);

    /* Cross-language vectors from protocol/README.md: the C CRC over
     * header+payload must reproduce the JS codec's big-endian trailer. */
    /* Inner version 2 frames (sealed on the wire); see test_protocol.c
     * for full JS byte-equality vectors. */
    static const uint8_t heartbeat_frame[] = {
        0x4c, 0x4d, 0x02, 0x08, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x0e, 0x7b, 0x22, 0x75, 0x70, 0x74, 0x69,
        0x6d, 0x65, 0x4d, 0x73, 0x22, 0x3a, 0x31, 0x7d, 0x1f, 0x3d, 0x7e, 0x1f};
    CHECK(lm_crc32(heartbeat_frame, sizeof(heartbeat_frame) - 4) == 0x1f3d7e1fu);
    static const uint8_t chunk_frame[] = {
        0x4c, 0x4d, 0x02, 0x0d, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00,
        0x00, 0x02, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x63, 0x00, 0x00,
        0x00, 0x00, 0xde, 0xad, 0xbe, 0xef, 0xc2, 0x92, 0xb1, 0xc7};
    CHECK(lm_crc32(chunk_frame, sizeof(chunk_frame) - 4) == 0xc292b1c7u);

    lm_chunk_plan_t plan;
    CHECK(lm_chunk_plan_init(&plan, 10000, 4096));
    CHECK(plan.chunk_count == 3);
    size_t off = 0, len = 0;
    CHECK(lm_chunk_plan_get(&plan, 0, &off, &len) && off == 0 && len == 4096);
    CHECK(lm_chunk_plan_get(&plan, 2, &off, &len) && off == 8192 && len == 1808);
    CHECK(!lm_chunk_plan_get(&plan, 3, &off, &len));
    CHECK(lm_chunk_plan_init(&plan, 0, 4096) && plan.chunk_count == 0);
    CHECK(!lm_chunk_plan_get(&plan, 0, &off, &len));
    CHECK(!lm_chunk_plan_init(&plan, 100, 0));
    CHECK(lm_chunk_plan_init(&plan, 4096, 4096) && plan.chunk_count == 1);
}

static void test_pin_plan_invariants(void)
{
    CHECK(LM_CAPTURE_LIGHT_PRESENT == 0);
    CHECK(LM_ONBOARD_PDM_MIC_ENABLED == 0);
    CHECK(LM_LOCAL_MEDIA_STORAGE_ENABLED == 0);
    CHECK(lm_board_pin_plan_valid());
    /* Agreed bench pin plan (hardware/bom.md). */
    CHECK(LM_PIN_I2S_BCLK == 1 && LM_PIN_I2S_WS == 2 && LM_PIN_MIC_SD == 4);
    CHECK(LM_PIN_SPK_DIN == 5 && LM_PIN_BUTTON == 6);
    CHECK(LM_PIN_MUTE_SENSE == 43 && LM_PIN_SPARE_D7 == 44);
    /* Camera/PDM/LED pins verified against Seeed wiki 2026-12-17
     * (board_config.h cites the pages). Pin these values so a careless
     * edit cannot silently move a camera or forbidden pin. */
    CHECK(LM_CAM_PIN_XCLK == 10 && LM_CAM_PIN_SIOD == 40 &&
          LM_CAM_PIN_SIOC == 39);
    CHECK(LM_CAM_PIN_VSYNC == 38 && LM_CAM_PIN_HREF == 47 &&
          LM_CAM_PIN_PCLK == 13);
    CHECK(LM_CAM_PIN_D7 == 48 && LM_CAM_PIN_D6 == 11 && LM_CAM_PIN_D5 == 12 &&
          LM_CAM_PIN_D4 == 14);
    CHECK(LM_CAM_PIN_D3 == 16 && LM_CAM_PIN_D2 == 18 && LM_CAM_PIN_D1 == 17 &&
          LM_CAM_PIN_D0 == 15);
    CHECK(LM_CAM_PIN_PWDN == -1 && LM_CAM_PIN_RESET == -1);
    CHECK(LM_CAM_XCLK_FREQ_HZ == 20000000);
    CHECK(LM_ONBOARD_PDM_MIC_CLK_GPIO == 42 &&
          LM_ONBOARD_PDM_MIC_DATA_GPIO == 41);
    CHECK(LM_ONBOARD_LED_GPIO == 21);
    size_t count = 0;
    const lm_pin_assignment_t *table = lm_board_pin_table(&count);
    CHECK(count > 0);
    for (size_t i = 0; i < count; i++) {
        if (table[i].assigned) {
            CHECK(table[i].gpio != LM_ONBOARD_PDM_MIC_CLK_GPIO);
            CHECK(table[i].gpio != LM_ONBOARD_PDM_MIC_DATA_GPIO);
            CHECK(table[i].gpio != LM_ONBOARD_LED_GPIO);
            CHECK(table[i].gpio != LM_PIN_STRAPPING_D2);
        }
    }
}

static void test_protocol_and_stubs_fail_closed(void)
{
    CHECK(lm_protocol_is_known_type(LM_MSG_PAIRING_REQUEST));
    CHECK(lm_protocol_is_known_type(LM_MSG_MEDIA_CHUNK));
    CHECK(lm_protocol_is_known_type(LM_MSG_CANCEL));
    CHECK(!lm_protocol_is_known_type(0x0000));
    CHECK(!lm_protocol_is_known_type(0xFFFF));
    CHECK(lm_protocol_is_known_type(LM_MSG_SEALED_FRAME)); /* type 19, v2 */
    CHECK(lm_protocol_is_known_type(LM_MSG_PAIRING_CONFIRMATION));
    CHECK(lm_protocol_is_known_type(LM_MSG_PAIRING_REPEAT_REQUEST));
    CHECK(!lm_protocol_is_known_type(22)); /* first unassigned code */

    CHECK(!lm_storage_media_persistence_enabled());
    CHECK(lm_storage_save_media((const uint8_t *)"x", 1) ==
          LM_ERR_NOT_SUPPORTED);
    CHECK(!lm_radio_is_connected());
    CHECK(lm_radio_send_control(LM_MSG_HEARTBEAT, NULL, 0) ==
          LM_ERR_NOT_SUPPORTED);
    CHECK(lm_camera_start_video() == LM_ERR_NOT_SUPPORTED);
    CHECK(lm_mic_start(true) == LM_ERR_MUTED); /* muted refusal before HW */
    CHECK(!lm_mic_is_recording());
    CHECK(lm_mute_is_muted()); /* fail-closed on host */
    CHECK(lm_mute_allows_recording(false));
    CHECK(!lm_mute_allows_recording(true));
    CHECK(!lm_audio_bus_is_running());
}

static void test_speaker_gain_cap(void)
{
    int16_t samples[] = {10000, -10000, 32767, -32768};
    lm_speaker_apply_gain(samples, 4, 1000); /* clamped to cap */
    CHECK(samples[0] == (10000 * (int)LM_SPEAKER_MAX_GAIN_PERCENT) / 100);
    CHECK(samples[2] <= 32767);
    int16_t quiet[] = {10000};
    lm_speaker_apply_gain(quiet, 1, 0);
    CHECK(quiet[0] == 0);
}

static void test_audio_format_and_bandwidth(void)
{
    /* Internal format vs wire format (docs/audio-pipeline.md). */
    CHECK(LM_AUDIO_SAMPLE_RATE_HZ == 16000);
    CHECK(LM_AUDIO_FRAME_MS == 20u);
    CHECK(LM_AUDIO_FRAME_SAMPLES == 320u);
    CHECK(LM_AUDIO_FRAME_BYTES == 640u);
    /* INMP441 needs 64 SCK/frame: 32-bit stereo slots, BCLK 1.024 MHz.
     * A 16-bit-slot config (32 BCLK/frame) must never come back. */
    CHECK(LM_AUDIO_SLOT_BITS == 32);
    CHECK(LM_AUDIO_SLOTS_PER_FRAME == 2);
    CHECK(LM_AUDIO_BCLK_HZ == 1024000);
    /* Startup zeros: 2^18 SCK at 1.024 MHz = 256 ms, covered by 13 frames. */
    CHECK(LM_MIC_STARTUP_ZERO_SCK_CYCLES == 262144u);
    CHECK(LM_MIC_STARTUP_DISCARD_FRAMES * LM_AUDIO_FRAME_MS >= 256u);
    CHECK((LM_MIC_STARTUP_DISCARD_FRAMES - 1u) * LM_AUDIO_FRAME_MS < 256u);

    /* PCM payload: 32 bytes/ms exact. 10 s question = 320,000 bytes. */
    CHECK(lm_audio_pcm_bytes(20) == 640u);
    CHECK(lm_audio_pcm_bytes(10000) == 320000u);
    CHECK(lm_audio_pcm_bytes(30000) == 960000u); /* max question (watchdog) */
    /* Opus payload estimate at the provisional 24 kbit/s: 60 B/frame,
     * 30,000 B per 10 s -- 10.7x smaller than PCM before overhead. */
    CHECK(LM_AUDIO_OPUS_BITRATE_BPS == 24000u);
    CHECK(lm_audio_opus_payload_bytes(24000, 20) == 60u);
    CHECK(lm_audio_opus_payload_bytes(24000, 10000) == 30000u);
    CHECK(lm_audio_opus_payload_bytes(16000, 10000) == 20000u);
    CHECK(lm_audio_opus_payload_bytes(32000, 10000) == 40000u);
    CHECK(lm_audio_frame_count(0) == 0u);
    CHECK(lm_audio_frame_count(1) == 1u);
    CHECK(lm_audio_frame_count(10000) == 500u);
}

static void test_audio_slot_conversion(void)
{
    /* 24-bit MSB-aligned in 32-bit slot -> top 16 bits. */
    CHECK(lm_audio_slot_to_sample(0) == 0);
    CHECK(lm_audio_slot_to_sample(INT32_MAX) == 32767);
    CHECK(lm_audio_slot_to_sample(INT32_MIN) == -32768);
    CHECK(lm_audio_slot_to_sample(0x12345678) == 0x1234);
    CHECK(lm_audio_slot_to_sample(-65536) == -1);
    CHECK(lm_audio_slot_to_sample(-1) == -1); /* floor, not truncation */
    CHECK(lm_audio_sample_to_slot(0) == 0);
    CHECK(lm_audio_sample_to_slot(32767) == 32767 * 65536);
    CHECK(lm_audio_sample_to_slot(-32768) == INT32_MIN);
    /* Round trip is exact for every int16 value class. */
    const int16_t vals[] = {-32768, -10000, -1, 0, 1, 10000, 32767};
    for (size_t i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {
        CHECK(lm_audio_slot_to_sample(lm_audio_sample_to_slot(vals[i])) ==
              vals[i]);
    }

    /* Extract mic slot only; the tri-stated slot must not leak in. */
    int32_t slots[6] = {lm_audio_sample_to_slot(1000), INT32_MAX,
                        lm_audio_sample_to_slot(-2000), INT32_MAX,
                        lm_audio_sample_to_slot(3000), INT32_MAX};
    int16_t mono[3] = {0, 0, 0};
    CHECK(lm_audio_extract_slot(slots, 3, 0, mono));
    CHECK(mono[0] == 1000 && mono[1] == -2000 && mono[2] == 3000);
    CHECK(lm_audio_extract_slot(slots, 3, 1, mono));
    CHECK(mono[0] == 32767);
    CHECK(!lm_audio_extract_slot(slots, 3, 2, mono));
    CHECK(!lm_audio_extract_slot(NULL, 3, 0, mono));
    CHECK(!lm_audio_extract_slot(slots, 3, 0, NULL));

    /* Duplicate mono to both slots: any SD_MODE select plays the same. */
    int16_t in[2] = {1234, -5678};
    int32_t out[4] = {0, 0, 0, 0};
    CHECK(lm_audio_duplicate_to_slots(in, 2, out));
    CHECK(out[0] == out[1] && out[2] == out[3]);
    CHECK(lm_audio_slot_to_sample(out[0]) == 1234);
    CHECK(lm_audio_slot_to_sample(out[3]) == -5678);
    CHECK(!lm_audio_duplicate_to_slots(NULL, 2, out));
}

static void fill_frame(int16_t *frame, int16_t value)
{
    for (size_t i = 0; i < LM_AUDIO_FRAME_SAMPLES; i++) {
        frame[i] = value;
    }
}

static void test_audio_ring(void)
{
    static int16_t storage[LM_AUDIO_FRAME_SAMPLES * 3];
    static int16_t frame[LM_AUDIO_FRAME_SAMPLES];
    static int16_t out[LM_AUDIO_FRAME_SAMPLES];
    lm_audio_ring_t ring;

    /* Bad capacities refused; storage zeroed on init. */
    storage[0] = 999;
    CHECK(!lm_audio_ring_init(&ring, storage, 0));
    CHECK(!lm_audio_ring_init(&ring, storage, LM_AUDIO_FRAME_SAMPLES - 1));
    CHECK(!lm_audio_ring_init(NULL, storage, sizeof(storage) / 2));
    CHECK(!lm_audio_ring_init(&ring, NULL, LM_AUDIO_FRAME_SAMPLES));
    CHECK(lm_audio_ring_init(&ring, storage,
                             LM_AUDIO_FRAME_SAMPLES * 3));
    CHECK(storage[0] == 0);
    CHECK(lm_audio_ring_available_frames(&ring) == 0);
    CHECK(lm_audio_ring_free_frames(&ring) == 3);

    /* Empty pop: silence out, underrun counted, never stale audio. */
    fill_frame(out, 777);
    CHECK(!lm_audio_ring_pop_frame(&ring, out));
    CHECK(out[0] == 0 && out[LM_AUDIO_FRAME_SAMPLES - 1] == 0);
    CHECK(ring.underrun_frames == 1u);

    /* FIFO order across the wrap boundary. */
    for (int16_t v = 1; v <= 3; v++) {
        fill_frame(frame, v);
        CHECK(lm_audio_ring_push_frame(&ring, frame));
    }
    CHECK(ring.high_watermark_samples == LM_AUDIO_FRAME_SAMPLES * 3);
    /* Full ring refuses and overwrites nothing. */
    fill_frame(frame, 99);
    CHECK(!lm_audio_ring_push_frame(&ring, frame));
    CHECK(ring.overrun_frames == 1u);
    CHECK(lm_audio_ring_pop_frame(&ring, out) && out[0] == 1);
    /* Consumed region zeroed in storage. */
    CHECK(storage[0] == 0);
    fill_frame(frame, 4);
    CHECK(lm_audio_ring_push_frame(&ring, frame)); /* wraps to offset 0 */
    const int16_t expect[] = {2, 3, 4};
    for (size_t i = 0; i < 3; i++) {
        CHECK(lm_audio_ring_pop_frame(&ring, out));
        CHECK(out[0] == expect[i] &&
              out[LM_AUDIO_FRAME_SAMPLES - 1] == expect[i]);
    }
    CHECK(lm_audio_ring_available_frames(&ring) == 0);

    /* Discard zeroizes everything and reports the drop (mute path). */
    fill_frame(frame, 4242);
    CHECK(lm_audio_ring_push_frame(&ring, frame));
    CHECK(lm_audio_ring_push_frame(&ring, frame));
    CHECK(lm_audio_ring_discard_zeroize(&ring) == 2u);
    CHECK(ring.discarded_frames == 2u);
    CHECK(lm_audio_ring_available_frames(&ring) == 0);
    for (size_t i = 0; i < LM_AUDIO_FRAME_SAMPLES * 3; i++) {
        CHECK(storage[i] == 0);
    }
    CHECK(lm_audio_ring_discard_zeroize(&ring) == 0u);
    CHECK(!lm_audio_ring_push_frame(NULL, frame));
    CHECK(!lm_audio_ring_pop_frame(&ring, NULL));
}

/* Build one ATT value (header + slice) for feeding the reassembler. */
static size_t build_fragment(const lm_ble_frag_plan_t *plan, size_t index,
                             const uint8_t *frame, uint8_t *att_out)
{
    size_t offset = 0, len = 0;
    if (!lm_ble_frag_plan_get(plan, index, att_out, &offset, &len)) {
        return 0;
    }
    memcpy(att_out + LM_BLE_FRAG_HEADER_BYTES, frame + offset, len);
    return LM_BLE_FRAG_HEADER_BYTES + len;
}

static void test_ble_fragmentation(void)
{
    /* UUID byte order: NimBLE form is the canonical text form fully
     * reversed. A slip here makes the service undiscoverable. */
    static const uint8_t service_nimble[] = {
        LM_BLE_SERVICE_UUID_NIMBLE_BYTES};
    CHECK(sizeof(service_nimble) == 16);
    CHECK(service_nimble[15] == 0x21 && service_nimble[14] == 0x2d &&
          service_nimble[0] == 0x4b && service_nimble[1] == 0x08);
    CHECK(strcmp(LM_BLE_SERVICE_UUID_TEXT,
                 "212dbe3e-a9b0-4235-9ccc-4ee6e546084b") == 0);
    CHECK(strcmp(LM_BLE_PHONE_TO_GLASSES_UUID_TEXT,
                 "409f2979-8423-401f-9800-16d50333ce2e") == 0);
    CHECK(strcmp(LM_BLE_GLASSES_TO_PHONE_UUID_TEXT,
                 "366d8ddd-309a-4296-ba2d-d9f7d43deded") == 0);

    /* MTU -> fragment payload capacity (ATT value minus header). */
    CHECK(lm_ble_frag_payload_capacity(22) == 0);
    CHECK(lm_ble_frag_payload_capacity(23) == 12);
    CHECK(lm_ble_frag_payload_capacity(185) == 174);
    CHECK(lm_ble_frag_payload_capacity(247) == 236);
    CHECK(lm_ble_frag_payload_capacity(512) == 501);
    CHECK(LM_BLE_RECOMMENDED_CHUNK_DATA_BYTES <=
          LM_PROTOCOL_MAX_CHUNK_DATA_BYTES);

    /* Largest real frame: sealed media_chunk at the chunk cap. */
    const size_t sealed_chunk_frame = LM_PROTOCOL_MAX_CHUNK_DATA_BYTES + 8 +
                                      LM_PROTOCOL_FRAME_OVERHEAD_BYTES + 38;
    CHECK(sealed_chunk_frame == 8260);
    lm_ble_frag_plan_t plan;
    CHECK(lm_ble_frag_plan_init(&plan, LM_BLE_CHANNEL_BULK, 7,
                                sealed_chunk_frame, 512));
    CHECK(plan.fragment_count == 17);
    CHECK(!lm_ble_frag_plan_init(&plan, LM_BLE_CHANNEL_BULK, 7, 0, 512));
    CHECK(!lm_ble_frag_plan_init(&plan, LM_BLE_CHANNEL_BULK, 7,
                                 LM_PROTOCOL_MAX_FRAME_BYTES + 1, 512));
    CHECK(!lm_ble_frag_plan_init(&plan, (lm_ble_channel_t)2, 7, 100, 512));
    CHECK(!lm_ble_frag_plan_init(&plan, LM_BLE_CHANNEL_CONTROL, 7, 100, 22));

    /* Round trip a patterned frame at several MTUs, both channels. */
    static uint8_t frame[LM_PROTOCOL_MAX_FRAME_BYTES];
    static uint8_t rx_buf[LM_PROTOCOL_MAX_FRAME_BYTES];
    for (size_t i = 0; i < sizeof(frame); i++) {
        frame[i] = (uint8_t)(i * 31u + 7u);
    }
    const uint16_t mtus[] = {23, 185, 247, 512};
    const size_t frame_lens[] = {1, 36, 501, 4164, 8260, 16384};
    for (size_t m = 0; m < sizeof(mtus) / sizeof(mtus[0]); m++) {
        for (size_t f = 0; f < sizeof(frame_lens) / sizeof(frame_lens[0]);
             f++) {
            lm_ble_channel_t channel =
                (f % 2 == 0) ? LM_BLE_CHANNEL_CONTROL : LM_BLE_CHANNEL_BULK;
            CHECK(lm_ble_frag_plan_init(&plan, channel, 0xBEEF,
                                        frame_lens[f], mtus[m]));
            lm_ble_rx_t rx;
            CHECK(lm_ble_rx_init(&rx, channel, rx_buf, sizeof(rx_buf)));
            uint8_t att[600];
            lm_ble_rx_status_t status = LM_BLE_RX_IN_PROGRESS;
            size_t got_len = 0;
            for (size_t i = 0; i < plan.fragment_count; i++) {
                size_t att_len = build_fragment(&plan, i, frame, att);
                CHECK(att_len > LM_BLE_FRAG_HEADER_BYTES &&
                      att_len <= (size_t)mtus[m] - 3u);
                status = lm_ble_rx_feed(&rx, att, att_len, &got_len);
                if (i + 1 < plan.fragment_count) {
                    CHECK(status == LM_BLE_RX_IN_PROGRESS);
                }
            }
            CHECK(status == LM_BLE_RX_COMPLETE);
            CHECK(got_len == frame_lens[f]);
            CHECK(memcmp(rx_buf, frame, frame_lens[f]) == 0);
        }
    }

    /* Header layout pinned byte for byte (docs/ble-gatt.md). */
    CHECK(lm_ble_frag_plan_init(&plan, LM_BLE_CHANNEL_BULK, 0x0102, 1000,
                                512));
    uint8_t header[LM_BLE_FRAG_HEADER_BYTES];
    size_t offset = 0, len = 0;
    CHECK(lm_ble_frag_plan_get(&plan, 0, header, &offset, &len));
    CHECK(header[0] == 0x52); /* v1, bulk, FIRST */
    CHECK(header[1] == 0 && header[2] == 0x01 && header[3] == 0x02);
    CHECK(header[4] == 0 && header[5] == 0);
    CHECK(header[6] == 0x03 && header[7] == 0xE8); /* 1000 */
    CHECK(offset == 0 && len == 501);
    CHECK(lm_ble_frag_plan_get(&plan, 1, header, &offset, &len));
    CHECK(header[0] == 0x51); /* v1, bulk, LAST */
    CHECK(offset == 501 && len == 499);
    CHECK(!lm_ble_frag_plan_get(&plan, 2, header, &offset, &len));

    /* Control interleaves between bulk fragments; both reassemble. */
    lm_ble_frag_plan_t bulk_plan, control_plan;
    CHECK(lm_ble_frag_plan_init(&bulk_plan, LM_BLE_CHANNEL_BULK, 10, 8260,
                                247));
    CHECK(lm_ble_frag_plan_init(&control_plan, LM_BLE_CHANNEL_CONTROL, 11,
                                36, 247));
    static uint8_t bulk_buf[LM_PROTOCOL_MAX_FRAME_BYTES];
    uint8_t control_buf[256];
    lm_ble_rx_t bulk_rx, control_rx;
    CHECK(lm_ble_rx_init(&bulk_rx, LM_BLE_CHANNEL_BULK, bulk_buf,
                         sizeof(bulk_buf)));
    CHECK(lm_ble_rx_init(&control_rx, LM_BLE_CHANNEL_CONTROL, control_buf,
                         sizeof(control_buf)));
    uint8_t att[600];
    size_t att_len = build_fragment(&bulk_plan, 0, frame, att);
    CHECK(lm_ble_rx_feed(&bulk_rx, att, att_len, NULL) ==
          LM_BLE_RX_IN_PROGRESS);
    att_len = build_fragment(&control_plan, 0, frame, att);
    size_t got_len = 0;
    CHECK(lm_ble_rx_feed(&control_rx, att, att_len, &got_len) ==
          LM_BLE_RX_COMPLETE);
    CHECK(got_len == 36 && memcmp(control_buf, frame, 36) == 0);
    lm_ble_rx_status_t status = LM_BLE_RX_IN_PROGRESS;
    for (size_t i = 1; i < bulk_plan.fragment_count; i++) {
        att_len = build_fragment(&bulk_plan, i, frame, att);
        status = lm_ble_rx_feed(&bulk_rx, att, att_len, &got_len);
    }
    CHECK(status == LM_BLE_RX_COMPLETE && got_len == 8260);
    CHECK(memcmp(bulk_buf, frame, 8260) == 0);

    /* Duplicate fragment ignored; gap is an error and drops the frame. */
    lm_ble_rx_t rx;
    CHECK(lm_ble_rx_init(&rx, LM_BLE_CHANNEL_BULK, rx_buf, sizeof(rx_buf)));
    CHECK(lm_ble_frag_plan_init(&plan, LM_BLE_CHANNEL_BULK, 20, 1000, 247));
    att_len = build_fragment(&plan, 0, frame, att);
    CHECK(lm_ble_rx_feed(&rx, att, att_len, NULL) == LM_BLE_RX_IN_PROGRESS);
    CHECK(lm_ble_rx_feed(&rx, att, att_len, NULL) == LM_BLE_RX_DUPLICATE);
    att_len = build_fragment(&plan, 2, frame, att); /* skip index 1 */
    CHECK(lm_ble_rx_feed(&rx, att, att_len, NULL) == LM_BLE_RX_ERROR);
    CHECK(rx.dropped_frames == 1);
    CHECK(!rx.active);
    /* Continuation after error: no resync, still an error. */
    att_len = build_fragment(&plan, 1, frame, att);
    CHECK(lm_ble_rx_feed(&rx, att, att_len, NULL) == LM_BLE_RX_ERROR);

    /* FIRST of a new frame drops a partial and restarts cleanly. */
    att_len = build_fragment(&plan, 0, frame, att);
    CHECK(lm_ble_rx_feed(&rx, att, att_len, NULL) == LM_BLE_RX_IN_PROGRESS);
    lm_ble_frag_plan_t plan2;
    CHECK(lm_ble_frag_plan_init(&plan2, LM_BLE_CHANNEL_BULK, 21, 1000, 247));
    att_len = build_fragment(&plan2, 0, frame, att);
    CHECK(lm_ble_rx_feed(&rx, att, att_len, NULL) == LM_BLE_RX_RESTARTED);
    CHECK(rx.dropped_frames == 2);

    /* Violations: wrong channel, reserved bits, bad version, oversize
     * declared length for the buffer, truncated ATT value. */
    CHECK(lm_ble_rx_init(&rx, LM_BLE_CHANNEL_CONTROL, rx_buf, 128));
    CHECK(lm_ble_frag_plan_init(&plan, LM_BLE_CHANNEL_BULK, 30, 100, 247));
    att_len = build_fragment(&plan, 0, frame, att);
    CHECK(lm_ble_rx_feed(&rx, att, att_len, NULL) == LM_BLE_RX_ERROR);
    CHECK(lm_ble_frag_plan_init(&plan, LM_BLE_CHANNEL_CONTROL, 30, 1000,
                                247));
    att_len = build_fragment(&plan, 0, frame, att);
    CHECK(lm_ble_rx_feed(&rx, att, att_len, NULL) ==
          LM_BLE_RX_ERROR); /* 1000 > 128 buffer, never truncated */
    CHECK(lm_ble_frag_plan_init(&plan, LM_BLE_CHANNEL_CONTROL, 30, 100,
                                247));
    att_len = build_fragment(&plan, 0, frame, att);
    att[0] |= 0x04; /* reserved bit */
    CHECK(lm_ble_rx_feed(&rx, att, att_len, NULL) == LM_BLE_RX_ERROR);
    att_len = build_fragment(&plan, 0, frame, att);
    att[0] = (uint8_t)((att[0] & 0x3Fu) | 0x80u); /* version 2 */
    CHECK(lm_ble_rx_feed(&rx, att, att_len, NULL) == LM_BLE_RX_ERROR);
    att_len = build_fragment(&plan, 0, frame, att);
    att[1] = 1; /* reserved byte */
    CHECK(lm_ble_rx_feed(&rx, att, att_len, NULL) == LM_BLE_RX_ERROR);
    CHECK(lm_ble_rx_feed(&rx, att, LM_BLE_FRAG_HEADER_BYTES, NULL) ==
          LM_BLE_RX_ERROR);
    CHECK(!lm_ble_rx_init(&rx, LM_BLE_CHANNEL_CONTROL, NULL, 128));
    CHECK(!lm_ble_rx_init(&rx, (lm_ble_channel_t)3, rx_buf, 128));

    /* Radio stubs fail closed on host; session flag alone is not a
     * connection without an encrypted link. */
    CHECK(lm_radio_init() == LM_ERR_NOT_SUPPORTED);
    CHECK(!lm_radio_link_encrypted());
    CHECK(lm_radio_att_mtu() == 0);
    lm_radio_set_session_ready(true);
    CHECK(!lm_radio_is_connected());
    lm_radio_set_session_ready(false);
    CHECK(lm_radio_send_frame(LM_BLE_CHANNEL_CONTROL, frame, 36) ==
          LM_ERR_NOT_SUPPORTED);
    CHECK(lm_radio_set_advertising(LM_RADIO_ADV_PAIRING_WINDOW) ==
          LM_ERR_NOT_SUPPORTED);
    CHECK(lm_radio_forget_bonds() == LM_ERR_NOT_SUPPORTED);
}

/* ---- identity store: fake backend (docs/identity-key-storage.md) ---- */

typedef struct {
    uint8_t blob[256];
    size_t len;
    bool present;
    bool last_write_all_zero;
    int writes;
    int erase_keys;
    int erase_alls;
    bool fail_erase_all;
    bool resurrect; /* read returns a blob even after erase */
} fake_store_t;

static lm_err_t fake_read(void *ctx, const char *key, uint8_t *buf,
                          size_t *len_inout)
{
    fake_store_t *fake = (fake_store_t *)ctx;
    (void)key;
    if (!fake->present && !fake->resurrect) {
        return LM_ERR_NOT_FOUND;
    }
    if (fake->len > *len_inout) {
        *len_inout = fake->len;
        return LM_ERR_INVALID;
    }
    memcpy(buf, fake->blob, fake->len);
    *len_inout = fake->len;
    return LM_OK;
}

static lm_err_t fake_write(void *ctx, const char *key, const uint8_t *data,
                           size_t len)
{
    fake_store_t *fake = (fake_store_t *)ctx;
    (void)key;
    memcpy(fake->blob, data, len);
    fake->len = len;
    fake->present = true;
    fake->writes++;
    fake->last_write_all_zero = true;
    for (size_t i = 0; i < len; i++) {
        if (data[i] != 0) {
            fake->last_write_all_zero = false;
        }
    }
    return LM_OK;
}

static lm_err_t fake_erase_key(void *ctx, const char *key)
{
    fake_store_t *fake = (fake_store_t *)ctx;
    (void)key;
    fake->present = false;
    fake->erase_keys++;
    return LM_OK;
}

static lm_err_t fake_erase_all(void *ctx)
{
    fake_store_t *fake = (fake_store_t *)ctx;
    if (fake->fail_erase_all) {
        return LM_ERR_HW;
    }
    memset(fake->blob, 0xFF, sizeof(fake->blob)); /* sector erase */
    fake->present = false;
    fake->erase_alls++;
    return LM_OK;
}

static lm_identity_backend_t fake_backend(fake_store_t *fake, bool encrypted,
                                          bool with_erase_all)
{
    lm_identity_backend_t backend = {
        .ctx = fake,
        .read_blob = fake_read,
        .write_blob = fake_write,
        .erase_key = fake_erase_key,
        .erase_all = with_erase_all ? fake_erase_all : NULL,
        .encrypted_at_rest = encrypted,
    };
    return backend;
}

static lm_identity_record_t test_record(void)
{
    lm_identity_record_t record;
    memset(&record, 0, sizeof(record));
    record.has_local = true;
    for (size_t i = 0; i < sizeof(record.seed); i++) {
        record.seed[i] = (uint8_t)(0x10 + i);
        record.local_public[i] = (uint8_t)(record.seed[i] ^ 0xA5);
    }
    return record;
}

/* TEST-ONLY toy Ed25519 stand-in for save_verified: public = seed^0xA5.
 * Proves the store calls sign/verify and refuses mismatch; it is not
 * cryptography and never leaves host-tests. */
static lm_err_t toy_sign(void *ctx, const uint8_t seed[32],
                         const uint8_t *message, size_t message_len,
                         uint8_t signature_out[64])
{
    (void)ctx;
    (void)message;
    (void)message_len;
    for (size_t i = 0; i < 32; i++) {
        signature_out[i] = seed[i];
        signature_out[32 + i] = (uint8_t)(seed[i] ^ 0x5A);
    }
    return LM_OK;
}

static lm_err_t toy_verify(void *ctx, const uint8_t public_key[32],
                           const uint8_t *message, size_t message_len,
                           const uint8_t signature[64])
{
    (void)ctx;
    (void)message;
    (void)message_len;
    for (size_t i = 0; i < 32; i++) {
        if ((uint8_t)(signature[i] ^ 0xA5) != public_key[i] ||
            signature[32 + i] != (uint8_t)(signature[i] ^ 0x5A)) {
            return LM_ERR_AUTH_FAILED;
        }
    }
    return LM_OK;
}

static void test_identity_store(void)
{
    fake_store_t fake;
    memset(&fake, 0, sizeof(fake));
    lm_identity_record_t record = test_record();
    lm_identity_record_t loaded;
    lm_identity_store_t store;

    /* No host production backend. */
    CHECK(lm_identity_store_platform_backend() == NULL);
    CHECK(lm_identity_store_init(&store, NULL, false) == LM_ERR_INVALID);

    /* Plaintext backend: save refused without the bench opt-in, and
     * nothing is written. With the opt-in it saves (disposable bench
     * identity) and round-trips. */
    lm_identity_backend_t backend = fake_backend(&fake, false, true);
    CHECK(lm_identity_store_init(&store, &backend, false) == LM_OK);
    CHECK(lm_identity_store_load(&store, &loaded) == LM_ERR_NOT_FOUND);
    CHECK(!loaded.has_local && loaded.seed[0] == 0);
    CHECK(lm_identity_store_save(&store, &record) ==
          LM_ERR_NOT_SUPPORTED);
    CHECK(fake.writes == 0 && !fake.present);
    CHECK(lm_identity_store_init(&store, &backend, true) == LM_OK);
    CHECK(lm_identity_store_save(&store, &record) == LM_OK);
    CHECK(fake.len == LM_IDENTITY_RECORD_BYTES);
    CHECK(lm_identity_store_load(&store, &loaded) == LM_OK);
    CHECK(loaded.has_local && !loaded.has_peer);
    CHECK(memcmp(loaded.seed, record.seed, sizeof(record.seed)) == 0);
    CHECK(memcmp(loaded.local_public, record.local_public, 32) == 0);

    /* Encrypted backend: save allowed without the bench opt-in. */
    memset(&fake, 0, sizeof(fake));
    backend = fake_backend(&fake, true, true);
    CHECK(lm_identity_store_init(&store, &backend, false) == LM_OK);
    CHECK(lm_identity_store_save(&store, &record) == LM_OK);

    /* Shape rules: zero seed, missing local, peer == local (reflection)
     * are all refused and write nothing. */
    lm_identity_record_t bad = record;
    memset(bad.seed, 0, sizeof(bad.seed));
    CHECK(lm_identity_store_save(&store, &bad) == LM_ERR_INVALID);
    bad = record;
    bad.has_local = false;
    CHECK(lm_identity_store_save(&store, &bad) == LM_ERR_INVALID);
    bad = record;
    bad.has_peer = true;
    memcpy(bad.peer_public, bad.local_public, 32);
    CHECK(lm_identity_store_save(&store, &bad) == LM_ERR_INVALID);

    /* Verified save: matching pair persists, mismatched public is
     * refused with nothing written, missing ops fail closed. */
    int writes_before = fake.writes;
    CHECK(lm_identity_store_save_verified(&store, &record, toy_sign,
                                          toy_verify, NULL) == LM_OK);
    bad = record;
    bad.local_public[0] ^= 0xFF;
    CHECK(lm_identity_store_save_verified(&store, &bad, toy_sign,
                                          toy_verify, NULL) ==
          LM_ERR_AUTH_FAILED);
    CHECK(lm_identity_store_save_verified(&store, &record, NULL, NULL,
                                          NULL) == LM_ERR_NOT_SUPPORTED);
    CHECK(fake.writes == writes_before + 1);

    /* Peer pin/clear (unpair keeps the local identity). */
    uint8_t peer[32];
    memset(peer, 0x77, sizeof(peer));
    CHECK(lm_identity_store_set_peer(&store, peer) == LM_OK);
    CHECK(lm_identity_store_load(&store, &loaded) == LM_OK);
    CHECK(loaded.has_peer && memcmp(loaded.peer_public, peer, 32) == 0);
    CHECK(lm_identity_store_clear_peer(&store) == LM_OK);
    CHECK(lm_identity_store_load(&store, &loaded) == LM_OK);
    CHECK(loaded.has_local && !loaded.has_peer);
    CHECK(lm_identity_store_clear_peer(&store) == LM_OK); /* idempotent */

    /* Corruption fails closed and zeroizes the output: flipped byte,
     * truncated blob, oversized blob. */
    fake.blob[20] ^= 0xFF;
    memset(&loaded, 0xEE, sizeof(loaded));
    CHECK(lm_identity_store_load(&store, &loaded) == LM_ERR_CORRUPT);
    CHECK(!loaded.has_local && loaded.seed[0] == 0);
    fake.blob[20] ^= 0xFF;
    fake.len = LM_IDENTITY_RECORD_BYTES - 1;
    CHECK(lm_identity_store_load(&store, &loaded) == LM_ERR_CORRUPT);
    fake.len = LM_IDENTITY_RECORD_BYTES + 8;
    CHECK(lm_identity_store_load(&store, &loaded) == LM_ERR_CORRUPT);
    fake.len = LM_IDENTITY_RECORD_BYTES;
    CHECK(lm_identity_store_load(&store, &loaded) == LM_OK);

    /* Factory reset with whole-store erase: overwrite, key erase,
     * store erase, verified absent, strongest level reported. */
    lm_identity_reset_level_t level = LM_IDENTITY_RESET_NONE;
    CHECK(lm_identity_store_factory_reset(&store, &level) == LM_OK);
    CHECK(level == LM_IDENTITY_RESET_STORE_ERASED);
    CHECK(fake.erase_keys == 1 && fake.erase_alls == 1 && !fake.present);
    CHECK(lm_identity_store_load(&store, &loaded) == LM_ERR_NOT_FOUND);

    /* Without erase_all the level is honestly KEY_ERASED, and the
     * overwrite step wrote zeros before the key erase. */
    CHECK(lm_identity_store_save(&store, &record) == LM_OK);
    backend = fake_backend(&fake, true, false);
    CHECK(lm_identity_store_init(&store, &backend, false) == LM_OK);
    CHECK(lm_identity_store_factory_reset(&store, &level) == LM_OK);
    CHECK(level == LM_IDENTITY_RESET_KEY_ERASED);
    CHECK(fake.last_write_all_zero);

    /* Store-erase failure: error surfaces, level shows key-only. */
    backend = fake_backend(&fake, true, true);
    CHECK(lm_identity_store_init(&store, &backend, false) == LM_OK);
    CHECK(lm_identity_store_save(&store, &record) == LM_OK);
    fake.fail_erase_all = true;
    CHECK(lm_identity_store_factory_reset(&store, &level) == LM_ERR_HW);
    CHECK(level == LM_IDENTITY_RESET_KEY_ERASED);
    fake.fail_erase_all = false;

    /* Verification failure: record still readable after erase is an
     * error, never a claimed reset. */
    CHECK(lm_identity_store_save(&store, &record) == LM_OK);
    fake.resurrect = true;
    CHECK(lm_identity_store_factory_reset(&store, &level) == LM_ERR_HW);
    fake.resurrect = false;

    /* RAM zeroization. */
    lm_identity_record_zeroize(&record);
    CHECK(!record.has_local && record.seed[0] == 0 &&
          record.local_public[0] == 0);
    lm_identity_record_zeroize(NULL); /* NULL-safe */
}

/* Pairing failure persistence (identity record v2): count/lockout
 * survive a simulated reboot (fresh store + pairing objects over the
 * same backend), v1 records migrate only on explicit save, and no
 * path writes plaintext silently. */
static void test_identity_pairing_failures(void)
{
    fake_store_t fake;
    memset(&fake, 0, sizeof(fake));
    lm_identity_record_t record = test_record();
    lm_identity_record_t loaded;
    lm_identity_store_t store;
    lm_identity_backend_t backend = fake_backend(&fake, true, true);
    CHECK(lm_identity_store_init(&store, &backend, false) == LM_OK);
    CHECK(lm_identity_store_save(&store, &record) == LM_OK);
    CHECK(fake.len == LM_IDENTITY_RECORD_BYTES);
    CHECK(fake.blob[4] == 2); /* version */

    /* Record failures; a fresh store over the same backend (reboot)
     * reads them back, and the pairing policy restores the lockout
     * in full from boot time. */
    CHECK(lm_identity_store_record_pairing_failure(&store, 3, 60000) ==
          LM_OK);
    lm_identity_store_t rebooted;
    CHECK(lm_identity_store_init(&rebooted, &backend, false) == LM_OK);
    CHECK(lm_identity_store_load(&rebooted, &loaded) == LM_OK);
    CHECK(loaded.pairing_failure_count == 3);
    CHECK(loaded.pairing_lockout_remaining_ms == 60000);
    lm_pairing_t pairing;
    lm_pairing_init(&pairing);
    CHECK(lm_pairing_restore_failures(
              &pairing, loaded.pairing_failure_count,
              loaded.pairing_lockout_remaining_ms, 100000) == LM_OK);
    CHECK(lm_pairing_failure_count(&pairing) == 3);
    CHECK(lm_pairing_lockout_remaining_ms(&pairing, 100000) == 60000);
    uint32_t actions = 0;
    CHECK(lm_pairing_open_window(&pairing,
                                 LM_PAIRING_GESTURE_PHYSICAL_HOLD, false,
                                 100000, &actions) == LM_ERR_INVALID);
    /* Lockout served in RAM: persist served, count preserved; a
     * later reboot does not re-apply it. */
    (void)lm_pairing_poll(&pairing, 160000);
    CHECK(lm_pairing_lockout_remaining_ms(&pairing, 160000) == 0);
    CHECK(lm_identity_store_mark_pairing_lockout_served(&rebooted) ==
          LM_OK);
    CHECK(lm_identity_store_load(&rebooted, &loaded) == LM_OK);
    CHECK(loaded.pairing_failure_count == 3);
    CHECK(loaded.pairing_lockout_remaining_ms == 0);

    /* Set/clear peer preserve failure accounting. */
    uint8_t peer[32];
    memset(peer, 0x77, sizeof(peer));
    CHECK(lm_identity_store_set_peer(&rebooted, peer) == LM_OK);
    CHECK(lm_identity_store_load(&rebooted, &loaded) == LM_OK);
    CHECK(loaded.has_peer && loaded.pairing_failure_count == 3);
    CHECK(lm_identity_store_clear_peer(&rebooted) == LM_OK);
    CHECK(lm_identity_store_load(&rebooted, &loaded) == LM_OK);
    CHECK(!loaded.has_peer && loaded.pairing_failure_count == 3);

    /* Successful pairing clears both; over-cap remaining refused. */
    CHECK(lm_identity_store_record_pairing_failure(
              &rebooted, 4, LM_IDENTITY_MAX_PAIRING_LOCKOUT_MS + 1) ==
          LM_ERR_INVALID);
    CHECK(lm_identity_store_clear_pairing_failures(&rebooted) == LM_OK);
    CHECK(lm_identity_store_load(&rebooted, &loaded) == LM_OK);
    CHECK(loaded.pairing_failure_count == 0 &&
          loaded.pairing_lockout_remaining_ms == 0);

    /* Corrupt failure fields fail closed (CRC covers them). */
    CHECK(lm_identity_store_record_pairing_failure(&rebooted, 5,
                                                   120000) == LM_OK);
    fake.blob[104] ^= 0xFF; /* failure count byte */
    CHECK(lm_identity_store_load(&rebooted, &loaded) == LM_ERR_CORRUPT);
    CHECK(loaded.pairing_failure_count == 0);
    fake.blob[104] ^= 0xFF;
    CHECK(lm_identity_store_load(&rebooted, &loaded) == LM_OK);
    CHECK(loaded.pairing_failure_count == 5);

    /* Factory reset erases failure accounting with the record. */
    lm_identity_reset_level_t level = LM_IDENTITY_RESET_NONE;
    CHECK(lm_identity_store_factory_reset(&rebooted, &level) == LM_OK);
    CHECK(lm_identity_store_load(&rebooted, &loaded) ==
          LM_ERR_NOT_FOUND);

    /* v1 migration: hand-build a valid 108-byte v1 blob. Loading
     * must not rewrite it; explicit migrate writes v2; plaintext
     * migration without the bench allowance writes nothing. */
    memset(&fake, 0, sizeof(fake));
    uint8_t *blob = fake.blob;
    memcpy(blob, "LMID", 4);
    blob[4] = 1;    /* version */
    blob[5] = 0x01; /* has_local */
    memcpy(blob + 8, record.seed, 32);
    memcpy(blob + 40, record.local_public, 32);
    uint32_t crc = lm_crc32(blob, 104);
    blob[104] = (uint8_t)(crc >> 24);
    blob[105] = (uint8_t)(crc >> 16);
    blob[106] = (uint8_t)(crc >> 8);
    blob[107] = (uint8_t)crc;
    fake.len = LM_IDENTITY_RECORD_V1_BYTES;
    fake.present = true;
    lm_identity_backend_t plain = fake_backend(&fake, false, true);
    CHECK(lm_identity_store_init(&store, &plain, false) == LM_OK);
    int writes_before = fake.writes;
    CHECK(lm_identity_store_load(&store, &loaded) == LM_OK);
    CHECK(loaded.has_local && loaded.pairing_failure_count == 0 &&
          loaded.pairing_lockout_remaining_ms == 0);
    CHECK(fake.len == LM_IDENTITY_RECORD_V1_BYTES); /* not rewritten */
    CHECK(lm_identity_store_migrate(&store) == LM_ERR_NOT_SUPPORTED);
    CHECK(fake.writes == writes_before); /* no silent plaintext */
    CHECK(fake.len == LM_IDENTITY_RECORD_V1_BYTES);
    CHECK(lm_identity_store_init(&store, &plain, true) == LM_OK);
    CHECK(lm_identity_store_migrate(&store) == LM_OK);
    CHECK(fake.len == LM_IDENTITY_RECORD_BYTES && fake.blob[4] == 2);
    CHECK(lm_identity_store_load(&store, &loaded) == LM_OK);
    CHECK(memcmp(loaded.seed, record.seed, 32) == 0);
    /* Migrate with no record: NOT_FOUND, nothing written. */
    memset(&fake, 0, sizeof(fake));
    CHECK(lm_identity_store_migrate(&store) == LM_ERR_NOT_FOUND);
    CHECK(fake.writes == 0);
}

/* ---- app controller: fake ops (lm_app.h) ---- */

typedef struct {
    char log[64];
    size_t log_len;
    bool mic_muted_arg;
    uint32_t last_refuse;
    lm_err_t fail_mic_start;
    lm_err_t fail_capture;
    lm_err_t fail_send;
} fake_ops_t;

static void fake_log(fake_ops_t *fake, char c)
{
    if (fake->log_len + 1 < sizeof(fake->log)) {
        fake->log[fake->log_len++] = c;
        fake->log[fake->log_len] = '\0';
    }
}

static lm_err_t fake_mic_start(void *ctx, bool muted)
{
    fake_ops_t *fake = (fake_ops_t *)ctx;
    fake->mic_muted_arg = muted;
    fake_log(fake, 'R');
    return muted ? LM_ERR_MUTED : fake->fail_mic_start;
}
static lm_err_t fake_mic_stop(void *ctx)
{
    fake_log((fake_ops_t *)ctx, 'r');
    return LM_OK;
}
static lm_err_t fake_speaker_start(void *ctx)
{
    fake_log((fake_ops_t *)ctx, 'P');
    return LM_OK;
}
static lm_err_t fake_speaker_stop(void *ctx)
{
    fake_log((fake_ops_t *)ctx, 'p');
    return LM_OK;
}
static lm_err_t fake_capture(void *ctx)
{
    fake_ops_t *fake = (fake_ops_t *)ctx;
    fake_log(fake, 'C');
    return fake->fail_capture;
}
static lm_err_t fake_video_start(void *ctx)
{
    fake_log((fake_ops_t *)ctx, 'V');
    return LM_OK;
}
static lm_err_t fake_video_stop(void *ctx)
{
    fake_log((fake_ops_t *)ctx, 'v');
    return LM_OK;
}
static lm_err_t fake_send_request(void *ctx)
{
    fake_ops_t *fake = (fake_ops_t *)ctx;
    fake_log(fake, 'S');
    return fake->fail_send;
}
static lm_err_t fake_send_media(void *ctx)
{
    fake_ops_t *fake = (fake_ops_t *)ctx;
    fake_log(fake, 'M');
    return fake->fail_send;
}
static void fake_discard_recording(void *ctx)
{
    fake_log((fake_ops_t *)ctx, 'd');
}
static void fake_discard_media(void *ctx)
{
    fake_log((fake_ops_t *)ctx, 'D');
}
static void fake_refuse(void *ctx, uint32_t reason)
{
    fake_ops_t *fake = (fake_ops_t *)ctx;
    fake->last_refuse = reason;
    fake_log(fake, '!');
}

static lm_app_ops_t fake_ops(fake_ops_t *fake)
{
    lm_app_ops_t ops = {
        .ctx = fake,
        .mic_start = fake_mic_start,
        .mic_stop = fake_mic_stop,
        .speaker_start = fake_speaker_start,
        .speaker_stop = fake_speaker_stop,
        .capture_photo = fake_capture,
        .video_start = fake_video_start,
        .video_stop = fake_video_stop,
        .send_request = fake_send_request,
        .send_media = fake_send_media,
        .discard_recording = fake_discard_recording,
        .discard_media = fake_discard_media,
        .refuse = fake_refuse,
    };
    return ops;
}

static lm_app_inputs_t base_inputs(uint32_t now_ms)
{
    lm_app_inputs_t inputs;
    memset(&inputs, 0, sizeof(inputs));
    inputs.now_ms = now_ms;
    inputs.muted = false;
    inputs.session_ready = true;
    return inputs;
}

static void test_app_controller(void)
{
    fake_ops_t fake;
    lm_app_ops_t ops;
    lm_app_t app;
    lm_app_inputs_t inputs;

    CHECK(lm_app_state_timeout_ms(LM_STATE_IDLE) == 0);
    CHECK(lm_app_state_timeout_ms(LM_STATE_RECORDING_QUESTION) > 30000);
    CHECK(lm_app_dispatch(NULL, LM_EVENT_CONNECT, 0, NULL) ==
          LM_ERR_INVALID);

    /* Ask flow (bench session auto-advance on): record starts unmuted,
     * mute poll aborts with stop + discard before anything else. */
    memset(&fake, 0, sizeof(fake));
    ops = fake_ops(&fake);
    lm_app_init(&app, 0);
    app.ask_session_ready = true;
    inputs = base_inputs(0);
    CHECK(lm_app_poll(&app, &inputs, &ops) == LM_OK);
    CHECK(app.sm.connected && !app.sm.muted);
    CHECK(lm_app_dispatch(&app, LM_EVENT_BUTTON_SHORT, 10, &ops) == LM_OK);
    CHECK(app.sm.state == LM_STATE_RECORDING_QUESTION);
    CHECK(strcmp(fake.log, "R") == 0 && !fake.mic_muted_arg);
    inputs = base_inputs(20);
    inputs.muted = true;
    inputs.button_raw_pressed = true; /* press same poll: mute wins */
    CHECK(lm_app_poll(&app, &inputs, &ops) == LM_OK);
    CHECK(app.sm.state == LM_STATE_IDLE && app.sm.muted);
    CHECK(strcmp(fake.log, "Rrd") == 0);

    /* Without ask-session readiness the ask never records and the
     * watchdog returns the machine to IDLE. */
    memset(&fake, 0, sizeof(fake));
    ops = fake_ops(&fake);
    lm_app_init(&app, 0);
    inputs = base_inputs(0);
    lm_app_poll(&app, &inputs, &ops);
    lm_app_dispatch(&app, LM_EVENT_BUTTON_SHORT, 10, &ops);
    CHECK(app.sm.state == LM_STATE_ASKING);
    CHECK(fake.log_len == 0); /* mic never started */
    inputs = base_inputs(10000);
    lm_app_poll(&app, &inputs, &ops);
    CHECK(app.sm.state == LM_STATE_IDLE);

    /* Photo: capture completion feeds PHOTO_DONE, media send queues,
     * SEND_DONE (protocol ack) returns to IDLE. */
    memset(&fake, 0, sizeof(fake));
    ops = fake_ops(&fake);
    lm_app_init(&app, 0);
    inputs = base_inputs(0);
    lm_app_poll(&app, &inputs, &ops);
    CHECK(lm_app_dispatch(&app, LM_EVENT_BUTTON_LONG, 10, &ops) == LM_OK);
    CHECK(app.sm.state == LM_STATE_SENDING);
    CHECK(strcmp(fake.log, "CM") == 0);
    lm_app_dispatch(&app, LM_EVENT_SEND_DONE, 20, &ops);
    CHECK(app.sm.state == LM_STATE_IDLE);

    /* Capture failure: ERROR, no send attempted. */
    memset(&fake, 0, sizeof(fake));
    fake.fail_capture = LM_ERR_HW;
    ops = fake_ops(&fake);
    lm_app_init(&app, 0);
    inputs = base_inputs(0);
    lm_app_poll(&app, &inputs, &ops);
    CHECK(lm_app_dispatch(&app, LM_EVENT_BUTTON_LONG, 10, &ops) ==
          LM_ERR_HW);
    CHECK(app.sm.state == LM_STATE_ERROR);
    CHECK(strcmp(fake.log, "C") == 0);

    /* Send failure after ask capture: ERROR + unsaved media discarded. */
    memset(&fake, 0, sizeof(fake));
    fake.fail_send = LM_ERR_NOT_SUPPORTED;
    ops = fake_ops(&fake);
    lm_app_init(&app, 0);
    app.ask_session_ready = true;
    inputs = base_inputs(0);
    lm_app_poll(&app, &inputs, &ops);
    lm_app_dispatch(&app, LM_EVENT_BUTTON_SHORT, 10, &ops);
    CHECK(lm_app_dispatch(&app, LM_EVENT_BUTTON_SHORT, 20, &ops) ==
          LM_ERR_NOT_SUPPORTED);
    CHECK(app.sm.state == LM_STATE_ERROR);
    CHECK(strcmp(fake.log, "RrCSD") == 0);

    /* Link-down during playback stops speech and disconnects; session
     * level drop does the same. */
    memset(&fake, 0, sizeof(fake));
    ops = fake_ops(&fake);
    lm_app_init(&app, 0);
    app.ask_session_ready = true;
    inputs = base_inputs(0);
    lm_app_poll(&app, &inputs, &ops);
    lm_app_dispatch(&app, LM_EVENT_BUTTON_SHORT, 10, &ops);
    lm_app_dispatch(&app, LM_EVENT_BUTTON_SHORT, 20, &ops);
    lm_app_dispatch(&app, LM_EVENT_SEND_DONE, 30, &ops);
    lm_app_dispatch(&app, LM_EVENT_ANSWER_START, 40, &ops);
    CHECK(app.sm.state == LM_STATE_PLAYING);
    inputs = base_inputs(50);
    inputs.radio_link_down = true;
    inputs.session_ready = true; /* stale level must not reconnect */
    lm_app_poll(&app, &inputs, &ops);
    CHECK(app.sm.state == LM_STATE_IDLE && !app.sm.connected);
    CHECK(strchr(fake.log, 'p') != NULL);

    /* Refusals touch no hardware: muted ask, disconnected ask. */
    memset(&fake, 0, sizeof(fake));
    ops = fake_ops(&fake);
    lm_app_init(&app, 0); /* boots muted + disconnected */
    lm_app_dispatch(&app, LM_EVENT_CONNECT, 0, &ops);
    lm_app_dispatch(&app, LM_EVENT_BUTTON_SHORT, 10, &ops);
    CHECK(fake.last_refuse == LM_ACTION_REFUSE_MUTED);
    CHECK(strcmp(fake.log, "!") == 0);
    lm_app_dispatch(&app, LM_EVENT_MUTE_OFF, 20, &ops);
    lm_app_dispatch(&app, LM_EVENT_DISCONNECT, 30, &ops);
    lm_app_dispatch(&app, LM_EVENT_BUTTON_SHORT, 40, &ops);
    CHECK(fake.last_refuse == LM_ACTION_REFUSE_DISCONNECTED);
    CHECK(strcmp(fake.log, "!!") == 0);
    CHECK(app.sm.state == LM_STATE_IDLE);
}

int main(void)
{
    test_boot_fail_closed();
    test_ask_happy_path();
    test_photo_and_video_paths();
    test_mute_refuses_and_aborts();
    test_disconnect_stops_everything();
    test_cancel_and_timeout_discard();
    test_battery_gating();
    test_overheat_and_error();
    test_no_spurious_capture();
    test_button_debounce();
    test_power_thresholds();
    test_crc_and_chunks();
    test_pin_plan_invariants();
    test_protocol_and_stubs_fail_closed();
    test_speaker_gain_cap();
    test_audio_format_and_bandwidth();
    test_audio_slot_conversion();
    test_audio_ring();
    test_ble_fragmentation();
    test_identity_store();
    test_identity_pairing_failures();
    test_app_controller();

    g_failures += lm_test_protocol();
    g_failures += lm_test_json_validate();
    g_failures += lm_test_boundaries();
    g_failures += lm_test_media_transfer();
    g_failures += lm_test_provisioning();
    g_failures += lm_test_audio_codec_pairing();
    g_failures += lm_test_pairing_flow();
    g_failures += lm_test_media_negotiation();

    printf("%d checks, %d failures\n", g_checks, g_failures);
    if (g_failures == 0) {
        printf("PASS\n");
        return 0;
    }
    printf("FAIL\n");
    return 1;
}

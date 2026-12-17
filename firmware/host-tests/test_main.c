/*
 * Host tests for LensMate firmware pure logic. Plain asserts with a check
 * counter; no framework, no downloads. Build/run: make -C firmware/host-tests
 *
 * Covers: state-machine safety invariants, button debounce/classification,
 * battery thresholds + hysteresis, CRC32, chunk planner, pin-plan
 * invariants, protocol constants, speaker gain cap, fail-closed stubs.
 * Hardware paths (ESP_PLATFORM) are not exercised here and are not claimed
 * to work; see firmware/README.md.
 */
#include <stdio.h>
#include <string.h>

#include "audio_bus.h"
#include "board.h"
#include "board_config.h"
#include "button.h"
#include "camera.h"
#include "lm_chunk.h"
#include "lm_crc.h"
#include "mic.h"
#include "mute.h"
#include "power.h"
#include "protocol_consts.h"
#include "radio.h"
#include "speaker.h"
#include "state_machine.h"
#include "storage_none.h"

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
    static const uint8_t heartbeat_frame[] = {
        0x4c, 0x4d, 0x01, 0x08, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x0e, 0x7b, 0x22, 0x75, 0x70, 0x74, 0x69,
        0x6d, 0x65, 0x4d, 0x73, 0x22, 0x3a, 0x31, 0x7d, 0x5b, 0x9c, 0x5b, 0x07};
    CHECK(lm_crc32(heartbeat_frame, sizeof(heartbeat_frame) - 4) == 0x5b9c5b07u);
    static const uint8_t chunk_frame[] = {
        0x4c, 0x4d, 0x01, 0x0d, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00,
        0x00, 0x02, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x63, 0x00, 0x00,
        0x00, 0x00, 0xde, 0xad, 0xbe, 0xef, 0xc0, 0x4c, 0xb6, 0xe0};
    CHECK(lm_crc32(chunk_frame, sizeof(chunk_frame) - 4) == 0xc04cb6e0u);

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
    CHECK(!lm_protocol_is_known_type(19)); /* first unassigned code */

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

    printf("%d checks, %d failures\n", g_checks, g_failures);
    if (g_failures == 0) {
        printf("PASS\n");
        return 0;
    }
    printf("FAIL\n");
    return 1;
}

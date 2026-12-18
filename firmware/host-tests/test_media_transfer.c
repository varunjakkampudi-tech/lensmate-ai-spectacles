/*
 * Host tests for lm_media_transfer: request/media payload assembly
 * (capture pipeline -> chunk transfer -> sealed-send ops) and the
 * answer playback path (sealed media_metadata/media_chunk -> verify
 * -> lm_audio_task private playback).
 *
 * The transport is a fake recording ops sink and sha256 is a fake
 * deterministic digest: this suite proves assembly/gating/zeroize
 * behaviour, not cryptography (real SHA-256/sealing byte equality is
 * pinned by the crypto-vector and protocol-layer suites) and not
 * hardware behaviour.
 */
#include <stdio.h>
#include <string.h>

#include "lm_media_transfer.h"
#include "test_media_transfer.h"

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

/* ------------------------------------------------------------ fakes */

typedef struct {
    lm_media_gate_t gate;
    int json_count;
    lm_msg_type_t json_types[8];
    char json_text[8][512];
    int chunk_count;
    uint32_t chunk_transfer[64];
    uint32_t chunk_index[64];
    uint8_t reassembled[8192]; /* chunks appended in arrival order */
    size_t reassembled_len;
    int fail_on_chunk;      /* 1-based chunk number to fail, 0 = never */
    int mute_after_chunks;  /* flip gate.muted after N chunks, 0 = never */
    int drop_after_chunks;  /* flip gate.session_ready after N chunks */
} fake_t;

static lm_err_t fake_send_json(void *ctx, lm_msg_type_t type,
                               const uint8_t *payload, size_t len)
{
    fake_t *fake = (fake_t *)ctx;
    if (fake->json_count < 8 && len < sizeof(fake->json_text[0])) {
        fake->json_types[fake->json_count] = type;
        memcpy(fake->json_text[fake->json_count], payload, len);
        fake->json_text[fake->json_count][len] = '\0';
    }
    fake->json_count++;
    return LM_OK;
}

static lm_err_t fake_send_chunk(void *ctx, uint32_t transfer_id,
                                uint32_t chunk_index, const uint8_t *data,
                                size_t len)
{
    fake_t *fake = (fake_t *)ctx;
    fake->chunk_count++;
    if (fake->fail_on_chunk == fake->chunk_count) {
        return LM_ERR_HW;
    }
    if (fake->chunk_count <= 64) {
        fake->chunk_transfer[fake->chunk_count - 1] = transfer_id;
        fake->chunk_index[fake->chunk_count - 1] = chunk_index;
    }
    if (fake->reassembled_len + len <= sizeof(fake->reassembled)) {
        memcpy(fake->reassembled + fake->reassembled_len, data, len);
        fake->reassembled_len += len;
    }
    if (fake->mute_after_chunks == fake->chunk_count) {
        fake->gate.muted = true;
    }
    if (fake->drop_after_chunks == fake->chunk_count) {
        fake->gate.session_ready = false;
        fake->gate.connected = false;
    }
    return LM_OK;
}

/* Deterministic fake digest (NOT SHA-256): enough to prove the
 * metadata/verify wiring agrees with itself. */
static lm_err_t fake_sha256(void *ctx, const uint8_t *data, size_t len,
                            uint8_t out[32])
{
    (void)ctx;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        h ^= data[i];
        h *= 16777619u;
    }
    for (size_t i = 0; i < 32; i++) {
        h ^= h << 13;
        h ^= h >> 17;
        h ^= h << 5;
        out[i] = (uint8_t)h;
    }
    return LM_OK;
}

static bool fake_gate(void *ctx, lm_media_gate_t *gate_out)
{
    *gate_out = ((fake_t *)ctx)->gate;
    return true;
}

static lm_media_ops_t fake_ops(fake_t *fake)
{
    memset(fake, 0, sizeof(*fake));
    fake->gate.connected = true;
    fake->gate.session_ready = true;
    fake->gate.muted = false;
    fake->gate.now_ms = 10000;
    lm_media_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.ctx = fake;
    ops.send_json = fake_send_json;
    ops.send_chunk = fake_send_chunk;
    ops.sha256 = fake_sha256;
    ops.gate = fake_gate;
    return ops;
}

static bool all_zero(const uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != 0) {
            return false;
        }
    }
    return true;
}

/* Minimal synthetic JPEG (SOI, APP0, SOF0, SOS, entropy, EOI) with
 * filler entropy so multi-chunk slicing is exercised. */
static size_t build_jpeg(uint8_t *buf, uint16_t width, uint16_t height,
                         size_t filler)
{
    static const uint8_t head[] = {
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x4A, 0x46,
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0, 0, 0, 0,
        0x01, 0x01, 0x11, 0x00,
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00,
    };
    memcpy(buf, head, sizeof(head));
    buf[13] = (uint8_t)(height >> 8);
    buf[14] = (uint8_t)height;
    buf[15] = (uint8_t)(width >> 8);
    buf[16] = (uint8_t)width;
    size_t pos = sizeof(head);
    for (size_t i = 0; i < filler; i++) {
        buf[pos++] = (uint8_t)(0x40 + (i % 0x3F)); /* never 0xFF */
    }
    buf[pos++] = 0xFF;
    buf[pos++] = 0xD9;
    return pos;
}

static lm_capture_config_t plan_config(lm_capture_purpose_t purpose)
{
    lm_capture_request_t req;
    memset(&req, 0, sizeof(req));
    req.purpose = purpose;
    req.trigger = purpose == LM_CAPTURE_PURPOSE_PHOTO
                      ? LM_CAPTURE_TRIGGER_BUTTON_LONG
                      : LM_CAPTURE_TRIGGER_ASK_SESSION;
    req.session_id = 7;
    req.authorized_at_ms = 9000;
    req.requested_chunk_bytes = 512;
    lm_capture_gate_t gate;
    memset(&gate, 0, sizeof(gate));
    gate.connected = true;
    gate.session_authenticated = true;
    gate.active_session_id = 7;
    gate.now_ms = 10000;
    lm_capture_config_t cfg;
    if (lm_capture_plan(&req, &gate, &cfg) != LM_OK) {
        memset(&cfg, 0, sizeof(cfg));
    }
    return cfg;
}

/* Audio task with a finished question of `frames` priming+kept frames. */
static int16_t s_capture_storage[LM_AUDIO_CAPTURE_RING_FRAMES *
                                 LM_AUDIO_FRAME_SAMPLES];
static int16_t s_playback_storage[LM_AUDIO_PLAYBACK_RING_FRAMES *
                                  LM_AUDIO_FRAME_SAMPLES];

static void audio_with_question(lm_audio_task_t *audio, int kept_frames)
{
    lm_audio_task_init(audio, s_capture_storage,
                       sizeof(s_capture_storage) / sizeof(int16_t),
                       s_playback_storage,
                       sizeof(s_playback_storage) / sizeof(int16_t));
    lm_audio_task_set_link(audio, true, true);
    lm_audio_task_set_muted(audio, false);
    lm_audio_task_start_capture(audio);
    int16_t frame[LM_AUDIO_FRAME_SAMPLES];
    for (int i = 0; i < (int)LM_MIC_STARTUP_DISCARD_FRAMES; i++) {
        memset(frame, 0, sizeof(frame));
        lm_audio_task_capture_push(audio, frame); /* priming: discarded */
    }
    for (int f = 0; f < kept_frames; f++) {
        for (size_t i = 0; i < LM_AUDIO_FRAME_SAMPLES; i++) {
            frame[i] = (int16_t)(1000 + f);
        }
        lm_audio_task_capture_push(audio, frame);
    }
    lm_audio_task_finish_capture(audio);
}

/* --------------------------------------------------------- outbound */

static void test_photo_media_happy_and_muted_ok(void)
{
    fake_t fake;
    lm_media_ops_t ops = fake_ops(&fake);
    fake.gate.muted = true; /* photo uses no mic: allowed muted */
    lm_media_sender_t sender;
    CHECK(lm_media_sender_init(&sender, &ops) == LM_OK);
    uint8_t jpeg[2048];
    size_t len = build_jpeg(jpeg, 2048, 1536, 1200);
    uint8_t original[2048];
    memcpy(original, jpeg, len);
    lm_capture_config_t cfg = plan_config(LM_CAPTURE_PURPOSE_PHOTO);
    uint32_t request_id = 0;
    CHECK(lm_media_send_photo_media(&sender, jpeg, len, &cfg, true, 5000,
                                    &request_id) == LM_OK);
    CHECK(request_id == 1);
    CHECK(fake.json_count == 2);
    CHECK(fake.json_types[0] == LM_MSG_CONTROL_EVENT);
    CHECK(strstr(fake.json_text[0], "\"event\":\"photo\"") != NULL);
    CHECK(fake.json_types[1] == LM_MSG_MEDIA_METADATA);
    CHECK(strstr(fake.json_text[1], "\"kind\":\"photo\"") != NULL);
    CHECK(strstr(fake.json_text[1], "\"mimeType\":\"image/jpeg\"") != NULL);
    CHECK(strstr(fake.json_text[1], "\"width\":2048") != NULL);
    CHECK(fake.chunk_count == (int)((len + 511) / 512));
    CHECK(fake.reassembled_len == len);
    CHECK(memcmp(fake.reassembled, original, len) == 0);
    for (int i = 0; i < fake.chunk_count; i++) {
        CHECK(fake.chunk_index[i] == (uint32_t)i);
        CHECK(fake.chunk_transfer[i] == fake.chunk_transfer[0]);
    }
    CHECK(all_zero(jpeg, len)); /* owned copy not retained */
    CHECK(!sender.busy);
}

static void test_photo_media_fail_closed(void)
{
    fake_t fake;
    lm_media_ops_t ops = fake_ops(&fake);
    lm_media_sender_t sender;
    lm_media_sender_init(&sender, &ops);
    lm_capture_config_t cfg = plan_config(LM_CAPTURE_PURPOSE_PHOTO);
    uint8_t jpeg[2048];
    size_t len = build_jpeg(jpeg, 800, 600, 100);

    /* Session not ready: nothing sent, owned buffer zeroized. */
    fake.gate.session_ready = false;
    CHECK(lm_media_send_photo_media(&sender, jpeg, len, &cfg, true, 0,
                                    NULL) == LM_ERR_DISCONNECTED);
    CHECK(fake.json_count == 0 && fake.chunk_count == 0);
    CHECK(all_zero(jpeg, len));

    /* Link down: same. */
    fake.gate.session_ready = true;
    fake.gate.connected = false;
    len = build_jpeg(jpeg, 800, 600, 100);
    CHECK(lm_media_send_photo_media(&sender, jpeg, len, &cfg, true, 0,
                                    NULL) == LM_ERR_DISCONNECTED);
    CHECK(fake.json_count == 0);

    /* Oversize / malformed JPEG: refused before control_event. */
    fake.gate.connected = true;
    len = build_jpeg(jpeg, 800, 600, 100);
    lm_capture_config_t small = cfg;
    small.max_jpeg_bytes = len - 1;
    CHECK(lm_media_send_photo_media(&sender, jpeg, len, &small, true, 0,
                                    NULL) == LM_ERR_INVALID);
    CHECK(fake.json_count == 0 && fake.chunk_count == 0);
    CHECK(all_zero(jpeg, len));

    /* Single-flight: busy sender refuses and keeps caller's buffer. */
    len = build_jpeg(jpeg, 800, 600, 100);
    sender.busy = true;
    CHECK(lm_media_send_photo_media(&sender, jpeg, len, &cfg, true, 0,
                                    NULL) == LM_ERR_INVALID);
    CHECK(!all_zero(jpeg, len));
    sender.busy = false;

    /* Mid-transfer link drop: aborts, zeroizes, no further chunks. */
    len = build_jpeg(jpeg, 800, 600, 1500);
    fake.drop_after_chunks = 1;
    CHECK(lm_media_send_photo_media(&sender, jpeg, len, &cfg, true, 0,
                                    NULL) == LM_ERR_DISCONNECTED);
    CHECK(fake.chunk_count == 1);
    CHECK(all_zero(jpeg, len));
    CHECK(!sender.busy);

    /* Missing ops fail init. */
    lm_media_ops_t bad = ops;
    bad.send_chunk = NULL;
    CHECK(lm_media_sender_init(&sender, &bad) == LM_ERR_INVALID);
}

static void test_ask_request_happy(void)
{
    fake_t fake;
    lm_media_ops_t ops = fake_ops(&fake);
    lm_media_sender_t sender;
    lm_media_sender_init(&sender, &ops);
    lm_audio_task_t audio;
    audio_with_question(&audio, 3); /* 60 ms question */
    static uint8_t scratch[LM_MEDIA_QUESTION_MAX_BYTES];
    uint8_t jpeg[2048];
    size_t jpeg_len = build_jpeg(jpeg, 1600, 1200, 700);
    lm_capture_config_t cfg = plan_config(LM_CAPTURE_PURPOSE_ASK_VISION);
    uint32_t request_id = 0;
    CHECK(lm_media_send_ask_request(&sender, &audio, scratch,
                                    sizeof(scratch), jpeg, jpeg_len,
                                    &cfg, 7, true, 6000,
                                    &request_id) == LM_OK);
    CHECK(request_id == 1);
    CHECK(fake.json_count == 3);
    CHECK(strstr(fake.json_text[0], "\"event\":\"ask\"") != NULL);
    CHECK(strstr(fake.json_text[1], "\"kind\":\"audio\"") != NULL);
    CHECK(strstr(fake.json_text[1], "\"mimeType\":\"audio/wav\"") != NULL);
    CHECK(strstr(fake.json_text[1], "\"durationMs\":60") != NULL);
    CHECK(strstr(fake.json_text[2], "\"kind\":\"photo\"") != NULL);
    /* Audio blob = 44-byte WAV + 3 frames; then the JPEG verbatim. */
    size_t audio_bytes = LM_MEDIA_WAV_HEADER_BYTES +
                         3 * LM_AUDIO_FRAME_BYTES;
    CHECK(fake.reassembled_len == audio_bytes + jpeg_len);
    CHECK(memcmp(fake.reassembled, "RIFF", 4) == 0);
    CHECK(memcmp(fake.reassembled + 8, "WAVE", 4) == 0);
    int16_t first_sample;
    memcpy(&first_sample, fake.reassembled + LM_MEDIA_WAV_HEADER_BYTES, 2);
    CHECK(first_sample == 1000);
    CHECK(memcmp(fake.reassembled + audio_bytes + jpeg_len - 2,
                 "\xFF\xD9", 2) == 0);
    /* Distinct transfer ids, same request id in both metadata. */
    CHECK(strstr(fake.json_text[1], "\"requestId\":1") != NULL);
    CHECK(strstr(fake.json_text[2], "\"requestId\":1") != NULL);
    CHECK(all_zero(jpeg, jpeg_len));
    CHECK(all_zero(scratch, sizeof(scratch)));
    CHECK(audio.state == LM_AUDIO_TASK_IDLE); /* drained */
}

static void test_ask_request_fail_closed(void)
{
    fake_t fake;
    lm_media_ops_t ops = fake_ops(&fake);
    lm_media_sender_t sender;
    lm_media_sender_init(&sender, &ops);
    lm_capture_config_t cfg = plan_config(LM_CAPTURE_PURPOSE_ASK_VISION);
    static uint8_t scratch[LM_MEDIA_QUESTION_MAX_BYTES];
    uint8_t jpeg[2048];
    size_t jpeg_len = build_jpeg(jpeg, 1600, 1200, 100);
    lm_audio_task_t audio;

    /* Muted: refused, nothing sent, ring not drained. */
    audio_with_question(&audio, 2);
    fake.gate.muted = true;
    CHECK(lm_media_send_ask_request(&sender, &audio, scratch,
                                    sizeof(scratch), jpeg, jpeg_len,
                                    &cfg, 7, true, 0, NULL) ==
          LM_ERR_MUTED);
    CHECK(fake.json_count == 0 && fake.chunk_count == 0);
    CHECK(lm_audio_ring_available_frames(&audio.capture_ring) == 2);
    CHECK(all_zero(jpeg, jpeg_len));
    fake.gate.muted = false;

    /* Empty question: refused before control_event. */
    audio_with_question(&audio, 0);
    jpeg_len = build_jpeg(jpeg, 1600, 1200, 100);
    CHECK(lm_media_send_ask_request(&sender, &audio, scratch,
                                    sizeof(scratch), jpeg, jpeg_len,
                                    &cfg, 7, true, 0, NULL) ==
          LM_ERR_INVALID);
    CHECK(fake.json_count == 0);

    /* Scratch too small for the question: refused, ring intact. */
    audio_with_question(&audio, 10);
    jpeg_len = build_jpeg(jpeg, 1600, 1200, 100);
    CHECK(lm_media_send_ask_request(&sender, &audio, scratch, 100, jpeg,
                                    jpeg_len, &cfg, 7, true, 0, NULL) ==
          LM_ERR_INVALID);
    CHECK(fake.json_count == 0);
    CHECK(lm_audio_ring_available_frames(&audio.capture_ring) == 10);

    /* Mute flips on mid-audio-transfer: abort, photo never sent. */
    audio_with_question(&audio, 10); /* 6444 bytes = 13 chunks @512 */
    jpeg_len = build_jpeg(jpeg, 1600, 1200, 100);
    fake.mute_after_chunks = 2;
    CHECK(lm_media_send_ask_request(&sender, &audio, scratch,
                                    sizeof(scratch), jpeg, jpeg_len,
                                    &cfg, 7, true, 0, NULL) ==
          LM_ERR_MUTED);
    CHECK(fake.json_count == 2); /* ask + audio metadata only */
    CHECK(all_zero(jpeg, jpeg_len));
    CHECK(all_zero(scratch, sizeof(scratch)));
    CHECK(!sender.busy);
    fake.mute_after_chunks = 0;

    /* Transport failure mid-photo: error surfaces, buffers zeroized. */
    memset(&fake, 0, sizeof(fake));
    fake.gate.connected = true;
    fake.gate.session_ready = true;
    fake.fail_on_chunk = 1;
    audio_with_question(&audio, 1);
    jpeg_len = build_jpeg(jpeg, 1600, 1200, 100);
    CHECK(lm_media_send_ask_request(&sender, &audio, scratch,
                                    sizeof(scratch), jpeg, jpeg_len,
                                    &cfg, 7, true, 0, NULL) == LM_ERR_HW);
    CHECK(all_zero(jpeg, jpeg_len));
    CHECK(all_zero(scratch, sizeof(scratch)));
}

/* ---------------------------------------------------------- inbound */

/* Build a WAV answer blob + its media_metadata JSON (fake digest). */
static size_t build_answer(uint8_t *blob, int frames, int16_t value)
{
    size_t pcm = (size_t)frames * LM_AUDIO_FRAME_BYTES;
    memset(blob, 0, LM_MEDIA_WAV_HEADER_BYTES + pcm);
    memcpy(blob, "RIFF", 4);
    uint32_t riff = (uint32_t)(36 + pcm);
    memcpy(blob + 4, &riff, 4);
    memcpy(blob + 8, "WAVEfmt ", 8);
    uint32_t fmt = 16;
    memcpy(blob + 16, &fmt, 4);
    uint16_t format = 1, channels = 1, block = 2, bits = 16;
    uint32_t rate = LM_AUDIO_SAMPLE_RATE_HZ, byte_rate = rate * 2;
    memcpy(blob + 20, &format, 2);
    memcpy(blob + 22, &channels, 2);
    memcpy(blob + 24, &rate, 4);
    memcpy(blob + 28, &byte_rate, 4);
    memcpy(blob + 32, &block, 2);
    memcpy(blob + 34, &bits, 2);
    memcpy(blob + 36, "data", 4);
    uint32_t data_size = (uint32_t)pcm;
    memcpy(blob + 40, &data_size, 4);
    for (size_t i = 0; i < pcm / 2; i++) {
        int16_t sample = (int16_t)(value + (int)(i / LM_AUDIO_FRAME_SAMPLES));
        memcpy(blob + LM_MEDIA_WAV_HEADER_BYTES + 2 * i, &sample, 2);
    }
    return LM_MEDIA_WAV_HEADER_BYTES + pcm;
}

static int build_metadata(char *json, size_t cap, const uint8_t *blob,
                          size_t total, uint32_t transfer_id,
                          uint32_t request_id, size_t chunk_size,
                          uint32_t duration_ms, const char *mime)
{
    uint8_t digest[32];
    fake_sha256(NULL, blob, total, digest);
    char hex[65];
    static const char k_hex[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; i++) {
        hex[2 * i] = k_hex[digest[i] >> 4];
        hex[2 * i + 1] = k_hex[digest[i] & 0x0F];
    }
    hex[64] = '\0';
    return snprintf(json, cap,
                    "{\"transferId\":%lu,\"requestId\":%lu,"
                    "\"kind\":\"audio\",\"mimeType\":\"%s\","
                    "\"totalBytes\":%lu,\"chunkSize\":%lu,"
                    "\"chunkCount\":%lu,\"sha256Hex\":\"%s\","
                    "\"durationMs\":%lu}",
                    (unsigned long)transfer_id, (unsigned long)request_id,
                    mime, (unsigned long)total,
                    (unsigned long)chunk_size,
                    (unsigned long)((total + chunk_size - 1) / chunk_size),
                    hex, (unsigned long)duration_ms);
}

static uint8_t s_answer_buffer[LM_MEDIA_ANSWER_MAX_BYTES];

static void answer_setup(lm_answer_rx_t *rx, lm_audio_task_t *audio,
                         fake_t *fake)
{
    lm_media_ops_t ops = fake_ops(fake);
    lm_audio_task_init(audio, s_capture_storage,
                       sizeof(s_capture_storage) / sizeof(int16_t),
                       s_playback_storage,
                       sizeof(s_playback_storage) / sizeof(int16_t));
    lm_audio_task_set_link(audio, true, true);
    lm_audio_task_set_muted(audio, false);
    CHECK(lm_answer_rx_init(rx, &ops, audio, s_answer_buffer,
                            sizeof(s_answer_buffer)) == LM_OK);
}

static void test_answer_happy_path(void)
{
    fake_t fake;
    lm_audio_task_t audio;
    lm_answer_rx_t rx;
    answer_setup(&rx, &audio, &fake);
    lm_answer_rx_expect(&rx, 42);

    static uint8_t blob[LM_MEDIA_WAV_HEADER_BYTES +
                        40 * LM_AUDIO_FRAME_BYTES];
    size_t total = build_answer(blob, 40, 2000); /* 800 ms, > ring depth */
    char json[512];
    int n = build_metadata(json, sizeof(json), blob, total, 9, 42, 4096,
                           800, "audio/wav");
    CHECK(lm_answer_rx_on_metadata(&rx, (const uint8_t *)json,
                                   (size_t)n) == LM_OK);
    CHECK(rx.state == LM_ANSWER_RX_RECEIVING);
    /* Single-flight: second metadata refused, first kept. */
    CHECK(lm_answer_rx_on_metadata(&rx, (const uint8_t *)json,
                                   (size_t)n) == LM_ERR_INVALID);
    CHECK(rx.state == LM_ANSWER_RX_RECEIVING);

    size_t chunks = (total + 4095) / 4096;
    bool ready = false;
    /* Out-of-order + identical duplicate are fine. */
    CHECK(lm_answer_rx_on_chunk(&rx, 9, 1, blob + 4096, 4096, &ready) ==
          LM_OK);
    CHECK(!ready);
    CHECK(lm_answer_rx_on_chunk(&rx, 9, 1, blob + 4096, 4096, &ready) ==
          LM_OK);
    for (size_t i = 0; i < chunks; i++) {
        if (i == 1) {
            continue;
        }
        size_t len = total - i * 4096 > 4096 ? 4096 : total - i * 4096;
        CHECK(lm_answer_rx_on_chunk(&rx, 9, (uint32_t)i, blob + i * 4096,
                                    len, &ready) == LM_OK);
    }
    CHECK(ready);
    CHECK(rx.state == LM_ANSWER_RX_PLAYING);
    CHECK(audio.state == LM_AUDIO_TASK_PLAYING);
    CHECK(audio.playback_kind == LM_AUDIO_PLAYBACK_ANSWER);

    /* Pump + pop until played out: every frame, in order, then IDLE.
     * One pop per pump, like the real-time speaker path: popping to
     * exhaustion while still PLAYING yields underrun silence frames
     * forever (lm_audio_task.h), it never signals end-of-answer. */
    int played = 0;
    bool enqueued_all = false;
    for (int guard = 0; guard < 400 && audio.state != LM_AUDIO_TASK_IDLE;
         guard++) {
        bool all = false;
        CHECK(lm_answer_rx_pump(&rx, &all) == LM_OK);
        enqueued_all = enqueued_all || all;
        int16_t frame[LM_AUDIO_FRAME_SAMPLES];
        if (lm_audio_task_playback_pop(&audio, frame)) {
            CHECK(played < 40);
            if (played < 40) {
                CHECK(frame[0] == (int16_t)(2000 + played));
            }
            played++;
        }
    }
    CHECK(enqueued_all);
    CHECK(played == 40);
    CHECK(audio.state == LM_AUDIO_TASK_IDLE);
    CHECK(all_zero(s_answer_buffer, sizeof(s_answer_buffer)));
    lm_answer_rx_abort(&rx);
    CHECK(rx.state == LM_ANSWER_RX_IDLE);
}

static void test_answer_fail_closed(void)
{
    fake_t fake;
    lm_audio_task_t audio;
    lm_answer_rx_t rx;
    static uint8_t blob[LM_MEDIA_WAV_HEADER_BYTES +
                        10 * LM_AUDIO_FRAME_BYTES];
    size_t total = build_answer(blob, 10, 3000);
    char json[512];
    int n;

    /* Session not ready: metadata refused, nothing stored. */
    answer_setup(&rx, &audio, &fake);
    fake.gate.session_ready = false;
    n = build_metadata(json, sizeof(json), blob, total, 9, 1, 4096, 200,
                       "audio/wav");
    CHECK(lm_answer_rx_on_metadata(&rx, (const uint8_t *)json,
                                   (size_t)n) == LM_ERR_DISCONNECTED);
    CHECK(rx.state == LM_ANSWER_RX_IDLE);
    fake.gate.session_ready = true;

    /* Wrong requestId, opus, oversize duration, photo kind: refused. */
    lm_answer_rx_expect(&rx, 42);
    CHECK(lm_answer_rx_on_metadata(&rx, (const uint8_t *)json,
                                   (size_t)n) == LM_ERR_INVALID);
    lm_answer_rx_expect(&rx, 0);
    n = build_metadata(json, sizeof(json), blob, total, 9, 1, 4096, 200,
                       "audio/opus");
    CHECK(lm_answer_rx_on_metadata(&rx, (const uint8_t *)json,
                                   (size_t)n) == LM_ERR_NOT_SUPPORTED);
    n = build_metadata(json, sizeof(json), blob, total, 9, 1, 4096,
                       LM_LOCAL_MAX_ANSWER_SECONDS * 1000u + 20,
                       "audio/wav");
    CHECK(lm_answer_rx_on_metadata(&rx, (const uint8_t *)json,
                                   (size_t)n) == LM_ERR_INVALID);
    CHECK(rx.state == LM_ANSWER_RX_IDLE);
    CHECK(audio.state == LM_AUDIO_TASK_IDLE); /* never played */

    /* Hash mismatch on completion: abort + zeroize, no playback. */
    n = build_metadata(json, sizeof(json), blob, total, 9, 1, 4096, 200,
                       "audio/wav");
    CHECK(lm_answer_rx_on_metadata(&rx, (const uint8_t *)json,
                                   (size_t)n) == LM_OK);
    uint8_t corrupted[sizeof(blob)];
    memcpy(corrupted, blob, total);
    corrupted[100] ^= 0xFF;
    bool ready = true;
    size_t chunks = (total + 4095) / 4096;
    lm_err_t err = LM_OK;
    for (size_t i = 0; i < chunks; i++) {
        size_t len = total - i * 4096 > 4096 ? 4096 : total - i * 4096;
        err = lm_answer_rx_on_chunk(&rx, 9, (uint32_t)i,
                                    corrupted + i * 4096, len, &ready);
    }
    CHECK(err == LM_ERR_CORRUPT);
    CHECK(!ready);
    CHECK(rx.state == LM_ANSWER_RX_IDLE);
    CHECK(audio.state == LM_AUDIO_TASK_IDLE);
    CHECK(all_zero(s_answer_buffer, sizeof(s_answer_buffer)));

    /* Conflicting duplicate + wrong transfer + short chunk. */
    n = build_metadata(json, sizeof(json), blob, total, 9, 1, 4096, 200,
                       "audio/wav");
    CHECK(lm_answer_rx_on_metadata(&rx, (const uint8_t *)json,
                                   (size_t)n) == LM_OK);
    CHECK(lm_answer_rx_on_chunk(&rx, 8, 0, blob, 4096, NULL) ==
          LM_ERR_INVALID);
    CHECK(lm_answer_rx_on_chunk(&rx, 9, 0, blob, 100, NULL) ==
          LM_ERR_INVALID); /* short chunk, still receiving */
    CHECK(rx.state == LM_ANSWER_RX_RECEIVING);
    CHECK(lm_answer_rx_on_chunk(&rx, 9, 0, blob, 4096, NULL) == LM_OK);
    memcpy(corrupted, blob, total);
    corrupted[10] ^= 0xFF;
    CHECK(lm_answer_rx_on_chunk(&rx, 9, 0, corrupted, 4096, NULL) ==
          LM_ERR_CORRUPT);
    CHECK(rx.state == LM_ANSWER_RX_IDLE);
    CHECK(all_zero(s_answer_buffer, sizeof(s_answer_buffer)));

    /* Session drop mid-receive and mid-playback: discard + silence. */
    n = build_metadata(json, sizeof(json), blob, total, 9, 1, 4096, 200,
                       "audio/wav");
    CHECK(lm_answer_rx_on_metadata(&rx, (const uint8_t *)json,
                                   (size_t)n) == LM_OK);
    fake.gate.connected = false;
    fake.gate.session_ready = false;
    CHECK(lm_answer_rx_on_chunk(&rx, 9, 0, blob, 4096, NULL) ==
          LM_ERR_DISCONNECTED);
    CHECK(rx.state == LM_ANSWER_RX_IDLE);
    fake.gate.connected = true;
    fake.gate.session_ready = true;
    CHECK(lm_answer_rx_on_metadata(&rx, (const uint8_t *)json,
                                   (size_t)n) == LM_OK);
    for (size_t i = 0; i < chunks; i++) {
        size_t len = total - i * 4096 > 4096 ? 4096 : total - i * 4096;
        lm_answer_rx_on_chunk(&rx, 9, (uint32_t)i, blob + i * 4096, len,
                              &ready);
    }
    CHECK(ready && audio.state == LM_AUDIO_TASK_PLAYING);
    fake.gate.session_ready = false;
    bool enqueued_all = true;
    CHECK(lm_answer_rx_pump(&rx, &enqueued_all) == LM_ERR_DISCONNECTED);
    CHECK(!enqueued_all);
    CHECK(rx.state == LM_ANSWER_RX_IDLE);
    CHECK(audio.state == LM_AUDIO_TASK_IDLE); /* stopped, no fallback */
    int16_t frame[LM_AUDIO_FRAME_SAMPLES];
    CHECK(!lm_audio_task_playback_pop(&audio, frame));
    CHECK(all_zero(s_answer_buffer, sizeof(s_answer_buffer)));
}

int lm_test_media_transfer(void)
{
    test_photo_media_happy_and_muted_ok();
    test_photo_media_fail_closed();
    test_ask_request_happy();
    test_ask_request_fail_closed();
    test_answer_happy_path();
    test_answer_fail_closed();
    printf("media_transfer: %d checks, %d failures\n", g_checks,
           g_failures);
    return g_failures;
}

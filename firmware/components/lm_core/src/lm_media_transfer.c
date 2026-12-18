#include "lm_media_transfer.h"

#include <stdio.h>
#include <string.h>

#include "board_config.h"
#include "lm_chunk.h"
#include "lm_json_validate.h"
#include "lm_session_crypto.h" /* lm_secure_zero */

/* See lm_media_transfer.h. Pure logic over injected sealed-send /
 * sha256 / gate ops: no radio, no sensor, no allocation, no logging
 * of payloads. */

#define JSON_BUF_BYTES 512u

static bool ops_usable(const lm_media_ops_t *ops, bool need_send)
{
    return ops != NULL && ops->sha256 != NULL && ops->gate != NULL &&
           (!need_send || (ops->send_json != NULL &&
                           ops->send_chunk != NULL));
}

static lm_media_gate_t sample_gate(const lm_media_ops_t *ops)
{
    lm_media_gate_t gate;
    memset(&gate, 0, sizeof(gate));
    gate.muted = true; /* fail-closed until the caller proves levels */
    if (!ops->gate(ops->ctx, &gate)) {
        memset(&gate, 0, sizeof(gate));
        gate.muted = true;
    }
    return gate;
}

static lm_err_t check_session(const lm_media_ops_t *ops, bool need_unmuted)
{
    lm_media_gate_t gate = sample_gate(ops);
    if (need_unmuted && gate.muted) {
        return LM_ERR_MUTED;
    }
    if (!gate.connected || !gate.session_ready) {
        return LM_ERR_DISCONNECTED;
    }
    return LM_OK;
}

static uint32_t alloc_id(uint32_t *next)
{
    uint32_t id = *next;
    *next = id + 1u;
    if (*next == 0) {
        *next = 1; /* ids are >= 1 on the wire; skip 0 on wrap */
    }
    return id;
}

static void hex_encode(const uint8_t *bytes, size_t len, char *out)
{
    static const char k_hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = k_hex[bytes[i] >> 4];
        out[2 * i + 1] = k_hex[bytes[i] & 0x0F];
    }
    out[2 * len] = '\0';
}

/* Build, self-validate, and sealed-send one JSON control payload.
 * Self-validation means a builder bug fails here, not on the phone. */
static lm_err_t send_json_checked(const lm_media_ops_t *ops,
                                  lm_msg_type_t type, const char *json,
                                  int json_len)
{
    if (json_len <= 0 || (size_t)json_len >= JSON_BUF_BYTES) {
        return LM_ERR_INVALID;
    }
    if (lm_json_validate_payload(type, (const uint8_t *)json,
                                 (size_t)json_len, NULL) != LM_CODEC_OK) {
        return LM_ERR_CORRUPT; /* our own payload broke the schema */
    }
    return ops->send_json(ops->ctx, type, (const uint8_t *)json,
                          (size_t)json_len);
}

static lm_err_t send_control_event(const lm_media_ops_t *ops,
                                   const char *event, uint32_t request_id,
                                   uint32_t uptime_ms)
{
    char json[JSON_BUF_BYTES];
    int n = snprintf(json, sizeof(json),
                     "{\"event\":\"%s\",\"requestId\":%lu,"
                     "\"uptimeMs\":%lu}",
                     event, (unsigned long)request_id,
                     (unsigned long)uptime_ms);
    lm_err_t err = send_json_checked(ops, LM_MSG_CONTROL_EVENT, json, n);
    lm_secure_zero(json, sizeof(json));
    return err;
}

typedef struct {
    const char *kind;     /* "photo" | "audio" */
    const char *mime;     /* "image/jpeg" | "audio/wav" */
    uint16_t width;       /* photo only */
    uint16_t height;      /* photo only */
    uint32_t duration_ms; /* audio only */
    size_t chunk_bytes;
    bool need_unmuted;
} blob_spec_t;

/*
 * media_metadata + media_chunk* for one in-RAM blob, gate re-checked
 * before the metadata and before every chunk. When transfer is
 * non-NULL the slicing goes through lm_capture_transfer (photo
 * path: capture-pipeline session/mute rules apply per chunk);
 * otherwise a plain lm_chunk_plan with the same gate checks.
 */
static lm_err_t send_blob(lm_media_sender_t *sender, uint32_t request_id,
                          const uint8_t *data, size_t len,
                          const blob_spec_t *spec,
                          lm_capture_transfer_t *transfer,
                          uint32_t ask_session_id)
{
    const lm_media_ops_t *ops = &sender->ops;
    if (len == 0 || spec->chunk_bytes == 0 ||
        spec->chunk_bytes > LM_PROTOCOL_MAX_CHUNK_DATA_BYTES) {
        return LM_ERR_INVALID;
    }
    lm_chunk_plan_t plan;
    if (!lm_chunk_plan_init(&plan, len, spec->chunk_bytes) ||
        plan.chunk_count == 0 ||
        plan.chunk_count > LM_PROTOCOL_MAX_CHUNKS_PER_TRANSFER) {
        return LM_ERR_INVALID;
    }
    lm_err_t err = check_session(ops, spec->need_unmuted);
    if (err != LM_OK) {
        return err;
    }
    uint8_t digest[32];
    err = ops->sha256(ops->ctx, data, len, digest);
    if (err != LM_OK) {
        lm_secure_zero(digest, sizeof(digest));
        return err;
    }
    char sha_hex[65];
    hex_encode(digest, sizeof(digest), sha_hex);
    lm_secure_zero(digest, sizeof(digest));

    uint32_t transfer_id = alloc_id(&sender->next_transfer_id);
    char json[JSON_BUF_BYTES];
    int n;
    if (spec->width != 0) {
        n = snprintf(json, sizeof(json),
                     "{\"transferId\":%lu,\"requestId\":%lu,"
                     "\"kind\":\"%s\",\"mimeType\":\"%s\","
                     "\"totalBytes\":%lu,\"chunkSize\":%lu,"
                     "\"chunkCount\":%lu,\"sha256Hex\":\"%s\","
                     "\"width\":%u,\"height\":%u}",
                     (unsigned long)transfer_id,
                     (unsigned long)request_id, spec->kind, spec->mime,
                     (unsigned long)len,
                     (unsigned long)spec->chunk_bytes,
                     (unsigned long)plan.chunk_count, sha_hex,
                     (unsigned)spec->width, (unsigned)spec->height);
    } else {
        n = snprintf(json, sizeof(json),
                     "{\"transferId\":%lu,\"requestId\":%lu,"
                     "\"kind\":\"%s\",\"mimeType\":\"%s\","
                     "\"totalBytes\":%lu,\"chunkSize\":%lu,"
                     "\"chunkCount\":%lu,\"sha256Hex\":\"%s\","
                     "\"durationMs\":%lu}",
                     (unsigned long)transfer_id,
                     (unsigned long)request_id, spec->kind, spec->mime,
                     (unsigned long)len,
                     (unsigned long)spec->chunk_bytes,
                     (unsigned long)plan.chunk_count, sha_hex,
                     (unsigned long)spec->duration_ms);
    }
    err = send_json_checked(ops, LM_MSG_MEDIA_METADATA, json, n);
    lm_secure_zero(json, sizeof(json));
    lm_secure_zero(sha_hex, sizeof(sha_hex));
    if (err != LM_OK) {
        return err;
    }

    for (size_t i = 0; i < plan.chunk_count; i++) {
        size_t offset = 0;
        size_t chunk_len = 0;
        if (transfer != NULL) {
            lm_media_gate_t gate = sample_gate(ops);
            lm_capture_gate_t capture_gate;
            memset(&capture_gate, 0, sizeof(capture_gate));
            capture_gate.connected = gate.connected;
            capture_gate.session_authenticated = gate.session_ready;
            capture_gate.muted = gate.muted;
            capture_gate.active_session_id = ask_session_id;
            capture_gate.now_ms = gate.now_ms;
            err = lm_capture_transfer_next(transfer, &capture_gate,
                                           &offset, &chunk_len);
            if (err != LM_OK) {
                return err; /* transfer already deactivated */
            }
            if (chunk_len == 0) {
                return LM_ERR_CORRUPT; /* plan/cursor disagreement */
            }
        } else {
            err = check_session(ops, spec->need_unmuted);
            if (err != LM_OK) {
                return err;
            }
            if (!lm_chunk_plan_get(&plan, i, &offset, &chunk_len)) {
                return LM_ERR_CORRUPT;
            }
        }
        err = ops->send_chunk(ops->ctx, transfer_id, (uint32_t)i,
                              data + offset, chunk_len);
        if (err != LM_OK) {
            return err;
        }
    }
    return LM_OK;
}

lm_err_t lm_media_sender_init(lm_media_sender_t *sender,
                              const lm_media_ops_t *ops)
{
    if (sender == NULL || !ops_usable(ops, true)) {
        return LM_ERR_INVALID;
    }
    memset(sender, 0, sizeof(*sender));
    sender->ops = *ops;
    sender->next_request_id = 1;
    sender->next_transfer_id = 1;
    return LM_OK;
}

/* Photo transfer shared by ask + standalone photo. Validates the
 * JPEG against the capture plan, slices via lm_capture_transfer,
 * and zeroizes an owned copy on every exit path. */
static lm_err_t send_photo_transfer(lm_media_sender_t *sender,
                                    uint32_t request_id,
                                    const uint8_t *jpeg, size_t jpeg_len,
                                    const lm_capture_config_t *config,
                                    uint32_t ask_session_id,
                                    bool owned_jpeg)
{
    lm_err_t err = LM_ERR_INVALID;
    lm_capture_transfer_t transfer;
    lm_capture_transfer_init(&transfer);
    lm_jpeg_info_t info;
    if (jpeg == NULL || config == NULL ||
        lm_capture_inspect_jpeg(jpeg, jpeg_len, config, &info) != LM_OK) {
        err = LM_ERR_INVALID; /* malformed or over the planned caps */
        goto out;
    }
    err = lm_capture_transfer_begin(&transfer, config, jpeg_len,
                                    ask_session_id);
    if (err != LM_OK) {
        goto out;
    }
    {
        blob_spec_t spec;
        memset(&spec, 0, sizeof(spec));
        spec.kind = "photo";
        spec.mime = "image/jpeg";
        spec.width = info.width;
        spec.height = info.height;
        spec.chunk_bytes = config->chunk_bytes;
        /* Ask photo is part of a microphone flow: mute aborts it.
         * Standalone photo uses no mic and stays allowed muted. */
        spec.need_unmuted =
            config->purpose == LM_CAPTURE_PURPOSE_ASK_VISION;
        err = send_blob(sender, request_id, jpeg, jpeg_len, &spec,
                        &transfer, ask_session_id);
    }
out:
    /* Zeroizes the owned copy (NULL for a driver-owned buffer) and
     * resets the cursor, on success and abort alike. */
    lm_capture_transfer_abort(
        &transfer, owned_jpeg ? (uint8_t *)jpeg : NULL,
        owned_jpeg ? jpeg_len : 0);
    return err;
}

lm_err_t lm_media_send_photo_media(lm_media_sender_t *sender,
                                   const uint8_t *jpeg, size_t jpeg_len,
                                   const lm_capture_config_t *config,
                                   bool owned_jpeg, uint32_t uptime_ms,
                                   uint32_t *request_id_out)
{
    if (request_id_out != NULL) {
        *request_id_out = 0;
    }
    if (sender == NULL || !ops_usable(&sender->ops, true) ||
        config == NULL ||
        config->purpose != LM_CAPTURE_PURPOSE_PHOTO) {
        if (owned_jpeg && jpeg != NULL) {
            lm_secure_zero((uint8_t *)jpeg, jpeg_len);
        }
        return LM_ERR_INVALID;
    }
    if (sender->busy) {
        return LM_ERR_INVALID; /* single-flight; caller keeps buffer */
    }
    lm_err_t err = check_session(&sender->ops, false);
    if (err != LM_OK) {
        if (owned_jpeg && jpeg != NULL) {
            lm_secure_zero((uint8_t *)jpeg, jpeg_len);
        }
        return err;
    }
    {
        lm_jpeg_info_t info;
        if (jpeg == NULL ||
            lm_capture_inspect_jpeg(jpeg, jpeg_len, config, &info) !=
                LM_OK) {
            if (owned_jpeg && jpeg != NULL) {
                lm_secure_zero((uint8_t *)jpeg, jpeg_len);
            }
            return LM_ERR_INVALID;
        }
    }
    sender->busy = true;
    uint32_t request_id = alloc_id(&sender->next_request_id);
    err = send_control_event(&sender->ops, "photo", request_id, uptime_ms);
    if (err == LM_OK) {
        err = send_photo_transfer(sender, request_id, jpeg, jpeg_len,
                                  config, 0, owned_jpeg);
    } else if (owned_jpeg && jpeg != NULL) {
        lm_secure_zero((uint8_t *)jpeg, jpeg_len);
    }
    sender->busy = false;
    if (err == LM_OK && request_id_out != NULL) {
        *request_id_out = request_id;
    }
    return err;
}

/* Canonical 44-byte WAV header for the internal PCM format. */
static void wav_write_header(uint8_t out[LM_MEDIA_WAV_HEADER_BYTES],
                             size_t pcm_bytes)
{
    uint32_t rate = LM_AUDIO_SAMPLE_RATE_HZ;
    uint32_t byte_rate = rate * 2u; /* mono s16le */
    memset(out, 0, LM_MEDIA_WAV_HEADER_BYTES);
    memcpy(out + 0, "RIFF", 4);
    uint32_t riff_size = (uint32_t)(36u + pcm_bytes);
    memcpy(out + 4, &riff_size, 4); /* host/ESP32 are little-endian */
    memcpy(out + 8, "WAVEfmt ", 8);
    uint32_t fmt_size = 16;
    memcpy(out + 16, &fmt_size, 4);
    uint16_t audio_format = 1; /* PCM */
    uint16_t channels = 1;
    uint16_t block_align = 2;
    uint16_t bits = 16;
    memcpy(out + 20, &audio_format, 2);
    memcpy(out + 22, &channels, 2);
    memcpy(out + 24, &rate, 4);
    memcpy(out + 28, &byte_rate, 4);
    memcpy(out + 32, &block_align, 2);
    memcpy(out + 34, &bits, 2);
    memcpy(out + 36, "data", 4);
    uint32_t data_size = (uint32_t)pcm_bytes;
    memcpy(out + 40, &data_size, 4);
}

lm_err_t lm_media_send_ask_request(lm_media_sender_t *sender,
                                   lm_audio_task_t *audio,
                                   uint8_t *scratch, size_t scratch_cap,
                                   const uint8_t *jpeg, size_t jpeg_len,
                                   const lm_capture_config_t *config,
                                   uint32_t ask_session_id,
                                   bool owned_jpeg, uint32_t uptime_ms,
                                   uint32_t *request_id_out)
{
    if (request_id_out != NULL) {
        *request_id_out = 0;
    }
    if (sender == NULL || !ops_usable(&sender->ops, true) ||
        audio == NULL || scratch == NULL || config == NULL ||
        config->purpose != LM_CAPTURE_PURPOSE_ASK_VISION ||
        ask_session_id == 0) {
        if (owned_jpeg && jpeg != NULL) {
            lm_secure_zero((uint8_t *)jpeg, jpeg_len);
        }
        if (scratch != NULL) {
            lm_secure_zero(scratch, scratch_cap);
        }
        return LM_ERR_INVALID;
    }
    if (sender->busy) {
        return LM_ERR_INVALID; /* single-flight; caller keeps buffers */
    }
    /* Gate before touching the ring or the wire: a muted or
     * disconnected ask sends nothing and drains nothing. */
    lm_err_t err = check_session(&sender->ops, true);
    if (err != LM_OK) {
        if (owned_jpeg && jpeg != NULL) {
            lm_secure_zero((uint8_t *)jpeg, jpeg_len);
        }
        lm_secure_zero(scratch, scratch_cap);
        return err;
    }
    /* Size the question from the ring before draining it, so an
     * oversize/scratch failure leaves the recording intact for the
     * caller's discard path instead of half-drained. */
    size_t frames = lm_audio_ring_available_frames(&audio->capture_ring);
    size_t pcm_bytes = frames * LM_AUDIO_FRAME_BYTES;
    size_t total_bytes = LM_MEDIA_WAV_HEADER_BYTES + pcm_bytes;
    uint32_t duration_ms = (uint32_t)(frames * LM_AUDIO_FRAME_MS);
    if (frames == 0 || duration_ms > LM_LOCAL_MAX_QUESTION_SECONDS * 1000u ||
        total_bytes > LM_MEDIA_QUESTION_MAX_BYTES ||
        total_bytes > scratch_cap) {
        if (owned_jpeg && jpeg != NULL) {
            lm_secure_zero((uint8_t *)jpeg, jpeg_len);
        }
        lm_secure_zero(scratch, scratch_cap);
        return LM_ERR_INVALID;
    }
    {
        /* Photo must be sendable before the question is drained or
         * anything is transmitted: no partial ask on the wire for a
         * JPEG that was never going to pass inspection. */
        lm_jpeg_info_t info;
        if (jpeg == NULL ||
            lm_capture_inspect_jpeg(jpeg, jpeg_len, config, &info) !=
                LM_OK) {
            if (owned_jpeg && jpeg != NULL) {
                lm_secure_zero((uint8_t *)jpeg, jpeg_len);
            }
            lm_secure_zero(scratch, scratch_cap);
            return LM_ERR_INVALID;
        }
    }
    if (audio->state == LM_AUDIO_TASK_CAPTURING) {
        err = lm_audio_task_finish_capture(audio);
        if (err != LM_OK) {
            lm_secure_zero(scratch, scratch_cap);
            return err;
        }
    } else if (audio->state != LM_AUDIO_TASK_DRAINING_CAPTURE) {
        if (owned_jpeg && jpeg != NULL) {
            lm_secure_zero((uint8_t *)jpeg, jpeg_len);
        }
        lm_secure_zero(scratch, scratch_cap);
        return LM_ERR_INVALID;
    }

    sender->busy = true;
    wav_write_header(scratch, pcm_bytes);
    size_t drained = 0;
    int16_t frame[LM_AUDIO_FRAME_SAMPLES];
    while (drained < frames &&
           lm_audio_task_capture_pop(audio, frame)) {
        memcpy(scratch + LM_MEDIA_WAV_HEADER_BYTES +
                   drained * LM_AUDIO_FRAME_BYTES,
               frame, LM_AUDIO_FRAME_BYTES);
        drained++;
    }
    if (drained == frames &&
        lm_audio_task_capture_pop(audio, frame)) {
        /* Ring held more than it reported: do not send a question
         * whose tail would be silently dropped. (The empty pop is
         * also what transitions DRAINING_CAPTURE -> IDLE.) */
        drained = frames + 1;
    }
    lm_secure_zero(frame, sizeof(frame));
    if (drained != frames) {
        err = LM_ERR_CORRUPT; /* ring shrank/grew under us: do not send */
        goto out;
    }

    {
        uint32_t request_id = alloc_id(&sender->next_request_id);
        err = send_control_event(&sender->ops, "ask", request_id,
                                 uptime_ms);
        if (err == LM_OK) {
            blob_spec_t spec;
            memset(&spec, 0, sizeof(spec));
            spec.kind = "audio";
            spec.mime = "audio/wav";
            spec.duration_ms = duration_ms;
            spec.chunk_bytes = config->chunk_bytes;
            spec.need_unmuted = true;
            err = send_blob(sender, request_id, scratch, total_bytes,
                            &spec, NULL, 0);
        }
        if (err == LM_OK) {
            err = send_photo_transfer(sender, request_id, jpeg, jpeg_len,
                                      config, ask_session_id, owned_jpeg);
            owned_jpeg = false; /* zeroized inside, success or abort */
        }
        if (err == LM_OK && request_id_out != NULL) {
            *request_id_out = request_id;
        }
    }
out:
    if (owned_jpeg && jpeg != NULL) {
        lm_secure_zero((uint8_t *)jpeg, jpeg_len);
    }
    lm_secure_zero(scratch, scratch_cap);
    sender->busy = false;
    return err;
}

/* -------------------------------------------------------- inbound */

/* Minimal field extraction over an already JSON-validated payload.
 * Escaped key spellings simply do not match and fail closed. */
static const char *find_field(const uint8_t *payload, size_t len,
                              const char *key)
{
    char pattern[40];
    int n = snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(pattern) || len < (size_t)n) {
        return NULL;
    }
    for (size_t i = 0; i + (size_t)n <= len; i++) {
        if (memcmp(payload + i, pattern, (size_t)n) == 0) {
            const char *p = (const char *)payload + i + n;
            const char *end = (const char *)payload + len;
            while (p < end && (*p == ' ' || *p == '\t')) {
                p++;
            }
            if (p < end && *p == ':') {
                p++;
                while (p < end && (*p == ' ' || *p == '\t')) {
                    p++;
                }
                return p < end ? p : NULL;
            }
            return NULL;
        }
    }
    return NULL;
}

static bool extract_u32(const uint8_t *payload, size_t len,
                        const char *key, uint32_t *out)
{
    const char *p = find_field(payload, len, key);
    const char *end = (const char *)payload + len;
    if (p == NULL || p >= end || *p < '0' || *p > '9') {
        return false;
    }
    uint64_t value = 0;
    while (p < end && *p >= '0' && *p <= '9') {
        value = value * 10u + (uint64_t)(*p - '0');
        if (value > UINT32_MAX) {
            return false;
        }
        p++;
    }
    *out = (uint32_t)value;
    return true;
}

static bool extract_string(const uint8_t *payload, size_t len,
                           const char *key, char *out, size_t out_cap)
{
    const char *p = find_field(payload, len, key);
    const char *end = (const char *)payload + len;
    if (p == NULL || p >= end || *p != '"') {
        return false;
    }
    p++;
    size_t i = 0;
    while (p < end && *p != '"') {
        if (*p == '\\' || i + 1 >= out_cap) {
            return false; /* escapes fail closed, never decoded here */
        }
        out[i++] = *p++;
    }
    if (p >= end || *p != '"') {
        return false;
    }
    out[i] = '\0';
    return true;
}

static bool hex_decode_32(const char *hex, uint8_t out[32])
{
    for (size_t i = 0; i < 32; i++) {
        int hi = -1;
        int lo = -1;
        char a = hex[2 * i];
        char b = hex[2 * i + 1];
        if (a >= '0' && a <= '9') hi = a - '0';
        if (a >= 'a' && a <= 'f') hi = a - 'a' + 10;
        if (b >= '0' && b <= '9') lo = b - '0';
        if (b >= 'a' && b <= 'f') lo = b - 'a' + 10;
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return hex[64] == '\0';
}

lm_err_t lm_answer_rx_init(lm_answer_rx_t *rx, const lm_media_ops_t *ops,
                           lm_audio_task_t *audio, uint8_t *buffer,
                           size_t buffer_cap)
{
    if (rx == NULL || !ops_usable(ops, false) || audio == NULL ||
        buffer == NULL || buffer_cap == 0) {
        return LM_ERR_INVALID;
    }
    memset(rx, 0, sizeof(*rx));
    rx->ops = *ops;
    rx->audio = audio;
    rx->buffer = buffer;
    rx->buffer_cap = buffer_cap;
    rx->state = LM_ANSWER_RX_IDLE;
    lm_secure_zero(buffer, buffer_cap);
    return LM_OK;
}

void lm_answer_rx_expect(lm_answer_rx_t *rx, uint32_t request_id)
{
    if (rx != NULL) {
        rx->expected_request_id = request_id;
    }
}

void lm_answer_rx_abort(lm_answer_rx_t *rx)
{
    if (rx == NULL) {
        return;
    }
    bool was_playing = rx->state == LM_ANSWER_RX_PLAYING;
    if (rx->buffer != NULL) {
        lm_secure_zero(rx->buffer, rx->buffer_cap);
    }
    lm_media_ops_t ops = rx->ops;
    lm_audio_task_t *audio = rx->audio;
    uint8_t *buffer = rx->buffer;
    size_t buffer_cap = rx->buffer_cap;
    uint32_t expected = rx->expected_request_id;
    memset(rx, 0, sizeof(*rx));
    rx->ops = ops;
    rx->audio = audio;
    rx->buffer = buffer;
    rx->buffer_cap = buffer_cap;
    rx->expected_request_id = expected;
    rx->state = LM_ANSWER_RX_IDLE;
    if (was_playing && audio != NULL &&
        (audio->state == LM_AUDIO_TASK_PLAYING ||
         audio->state == LM_AUDIO_TASK_DRAINING_PLAYBACK) &&
        audio->playback_kind == LM_AUDIO_PLAYBACK_ANSWER) {
        /* Silence on the glasses; never reroute anywhere else. */
        lm_audio_task_stop_all(audio);
    }
}

lm_err_t lm_answer_rx_on_metadata(lm_answer_rx_t *rx,
                                  const uint8_t *payload,
                                  size_t payload_len)
{
    if (rx == NULL || payload == NULL || rx->audio == NULL) {
        return LM_ERR_INVALID;
    }
    if (rx->state != LM_ANSWER_RX_IDLE) {
        return LM_ERR_INVALID; /* single-flight; current answer kept */
    }
    lm_err_t err = check_session(&rx->ops, false);
    if (err != LM_OK) {
        return err;
    }
    if (lm_json_validate_payload(LM_MSG_MEDIA_METADATA, payload,
                                 payload_len, NULL) != LM_CODEC_OK) {
        return LM_ERR_CORRUPT;
    }
    char kind[16];
    char mime[24];
    char sha_hex[80];
    uint32_t transfer_id = 0;
    uint32_t request_id = 0;
    uint32_t total_bytes = 0;
    uint32_t chunk_size = 0;
    uint32_t chunk_count = 0;
    uint32_t duration_ms = 0;
    if (!extract_string(payload, payload_len, "kind", kind,
                        sizeof(kind)) ||
        !extract_string(payload, payload_len, "mimeType", mime,
                        sizeof(mime)) ||
        !extract_string(payload, payload_len, "sha256Hex", sha_hex,
                        sizeof(sha_hex)) ||
        !extract_u32(payload, payload_len, "transferId", &transfer_id) ||
        !extract_u32(payload, payload_len, "requestId", &request_id) ||
        !extract_u32(payload, payload_len, "totalBytes", &total_bytes) ||
        !extract_u32(payload, payload_len, "chunkSize", &chunk_size) ||
        !extract_u32(payload, payload_len, "chunkCount", &chunk_count) ||
        !extract_u32(payload, payload_len, "durationMs", &duration_ms)) {
        return LM_ERR_CORRUPT;
    }
    if (strcmp(kind, "audio") != 0) {
        return LM_ERR_INVALID; /* glasses accept answer audio only */
    }
    if (strcmp(mime, "audio/wav") != 0) {
        /* audio/opus until a codec is integrated: refuse, never
         * mis-decode compressed bytes as PCM. */
        return LM_ERR_NOT_SUPPORTED;
    }
    if (rx->expected_request_id != 0 &&
        request_id != rx->expected_request_id) {
        return LM_ERR_INVALID; /* answer to some other request */
    }
    if (transfer_id == 0 || total_bytes <= LM_MEDIA_WAV_HEADER_BYTES ||
        total_bytes > LM_MEDIA_ANSWER_MAX_BYTES ||
        total_bytes > rx->buffer_cap || chunk_size == 0 ||
        chunk_size > LM_PROTOCOL_MAX_CHUNK_DATA_BYTES ||
        chunk_count == 0 || chunk_count > LM_MEDIA_ANSWER_MAX_CHUNKS ||
        chunk_count != (total_bytes + chunk_size - 1u) / chunk_size ||
        duration_ms == 0 ||
        duration_ms > LM_LOCAL_MAX_ANSWER_SECONDS * 1000u) {
        return LM_ERR_INVALID; /* oversize/malformed: store nothing */
    }
    uint8_t digest[32];
    if (!hex_decode_32(sha_hex, digest)) {
        lm_secure_zero(sha_hex, sizeof(sha_hex));
        return LM_ERR_CORRUPT;
    }
    lm_secure_zero(sha_hex, sizeof(sha_hex));
    lm_secure_zero(rx->buffer, rx->buffer_cap);
    memset(rx->received_bitmap, 0, sizeof(rx->received_bitmap));
    rx->transfer_id = transfer_id;
    rx->request_id = request_id;
    rx->total_bytes = total_bytes;
    rx->chunk_size = chunk_size;
    rx->chunk_count = chunk_count;
    rx->received_count = 0;
    rx->duration_ms = duration_ms;
    memcpy(rx->sha256, digest, sizeof(digest));
    lm_secure_zero(digest, sizeof(digest));
    rx->pcm_bytes = 0;
    rx->enqueue_offset = 0;
    rx->finish_sent = false;
    rx->state = LM_ANSWER_RX_RECEIVING;
    return LM_OK;
}

/* Verify the assembled item and start private playback. */
static lm_err_t answer_verify_and_start(lm_answer_rx_t *rx)
{
    uint8_t digest[32];
    lm_err_t err = rx->ops.sha256(rx->ops.ctx, rx->buffer,
                                  rx->total_bytes, digest);
    bool hash_ok = err == LM_OK;
    if (hash_ok) {
        uint8_t diff = 0;
        for (size_t i = 0; i < sizeof(digest); i++) {
            diff |= (uint8_t)(digest[i] ^ rx->sha256[i]);
        }
        hash_ok = diff == 0;
    }
    lm_secure_zero(digest, sizeof(digest));
    if (!hash_ok) {
        return LM_ERR_CORRUPT;
    }
    /* Canonical WAV only: RIFF/WAVE, PCM fmt, mono s16le at the
     * pipeline rate, data chunk covering exactly the rest. The
     * phone resamples; glasses never resample (audio-pipeline.md). */
    const uint8_t *b = rx->buffer;
    uint32_t rate = 0;
    uint32_t data_size = 0;
    uint16_t format = 0;
    uint16_t channels = 0;
    uint16_t bits = 0;
    memcpy(&format, b + 20, 2);
    memcpy(&channels, b + 22, 2);
    memcpy(&rate, b + 24, 4);
    memcpy(&bits, b + 34, 2);
    memcpy(&data_size, b + 40, 4);
    if (memcmp(b, "RIFF", 4) != 0 || memcmp(b + 8, "WAVE", 4) != 0 ||
        memcmp(b + 12, "fmt ", 4) != 0 ||
        memcmp(b + 36, "data", 4) != 0 || format != 1 ||
        channels != 1 || bits != 16 || rate != LM_AUDIO_SAMPLE_RATE_HZ ||
        data_size != rx->total_bytes - LM_MEDIA_WAV_HEADER_BYTES ||
        (data_size % 2u) != 0) {
        return LM_ERR_CORRUPT;
    }
    rx->pcm_bytes = data_size;
    /* Keep the audio task's link view current, then start ANSWER
     * playback on the private route -- the only route that exists. */
    lm_audio_task_set_link(rx->audio, true, true);
    err = lm_audio_task_start_playback(rx->audio, LM_AUDIO_PLAYBACK_ANSWER,
                                       LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                                       false);
    if (err != LM_OK) {
        return err;
    }
    rx->state = LM_ANSWER_RX_PLAYING;
    return LM_OK;
}

lm_err_t lm_answer_rx_on_chunk(lm_answer_rx_t *rx, uint32_t transfer_id,
                               uint32_t chunk_index, const uint8_t *data,
                               size_t data_len, bool *ready_out)
{
    if (ready_out != NULL) {
        *ready_out = false;
    }
    if (rx == NULL || data == NULL) {
        return LM_ERR_INVALID;
    }
    if (rx->state != LM_ANSWER_RX_RECEIVING ||
        transfer_id != rx->transfer_id ||
        chunk_index >= rx->chunk_count) {
        return LM_ERR_INVALID;
    }
    lm_err_t err = check_session(&rx->ops, false);
    if (err != LM_OK) {
        lm_answer_rx_abort(rx); /* session died mid-answer: discard */
        return err;
    }
    size_t offset = (size_t)chunk_index * rx->chunk_size;
    size_t expected = rx->chunk_size;
    if (offset + expected > rx->total_bytes) {
        expected = rx->total_bytes - offset;
    }
    if (data_len != expected) {
        return LM_ERR_INVALID; /* short/long chunks never padded */
    }
    uint8_t mask = (uint8_t)(1u << (chunk_index % 8u));
    if ((rx->received_bitmap[chunk_index / 8u] & mask) != 0) {
        if (memcmp(rx->buffer + offset, data, data_len) == 0) {
            return LM_OK; /* identical duplicate: harmless */
        }
        lm_answer_rx_abort(rx); /* conflicting duplicate: fail loudly */
        return LM_ERR_CORRUPT;
    }
    memcpy(rx->buffer + offset, data, data_len);
    rx->received_bitmap[chunk_index / 8u] |= mask;
    rx->received_count++;
    if (rx->received_count < rx->chunk_count) {
        return LM_OK;
    }
    err = answer_verify_and_start(rx);
    if (err != LM_OK) {
        lm_answer_rx_abort(rx);
        return err;
    }
    if (ready_out != NULL) {
        *ready_out = true;
    }
    return LM_OK;
}

lm_err_t lm_answer_rx_pump(lm_answer_rx_t *rx, bool *enqueued_all_out)
{
    if (enqueued_all_out != NULL) {
        *enqueued_all_out = false;
    }
    if (rx == NULL || rx->state != LM_ANSWER_RX_PLAYING) {
        return LM_ERR_INVALID;
    }
    if (rx->finish_sent) {
        if (enqueued_all_out != NULL) {
            *enqueued_all_out = true;
        }
        return LM_OK;
    }
    lm_err_t err = check_session(&rx->ops, false);
    if (err != LM_OK) {
        lm_answer_rx_abort(rx); /* stop speech, discard, no fallback */
        return err;
    }
    while (rx->enqueue_offset < rx->pcm_bytes &&
           lm_audio_ring_free_frames(&rx->audio->playback_ring) > 0) {
        int16_t frame[LM_AUDIO_FRAME_SAMPLES];
        memset(frame, 0, sizeof(frame));
        size_t remaining = rx->pcm_bytes - rx->enqueue_offset;
        size_t take = remaining < LM_AUDIO_FRAME_BYTES
                          ? remaining
                          : LM_AUDIO_FRAME_BYTES;
        memcpy(frame,
               rx->buffer + LM_MEDIA_WAV_HEADER_BYTES + rx->enqueue_offset,
               take);
        err = lm_audio_task_playback_enqueue(rx->audio, frame);
        lm_secure_zero(frame, sizeof(frame));
        if (err != LM_OK) {
            return err; /* backpressure raced us; retry next poll */
        }
        rx->enqueue_offset += take;
    }
    if (rx->enqueue_offset >= rx->pcm_bytes) {
        err = lm_audio_task_finish_playback(rx->audio);
        if (err != LM_OK) {
            return err;
        }
        rx->finish_sent = true;
        /* PCM now lives only in the playback ring; drop our copy. */
        lm_secure_zero(rx->buffer, rx->buffer_cap);
        if (enqueued_all_out != NULL) {
            *enqueued_all_out = true;
        }
    }
    return LM_OK;
}

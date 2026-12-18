/*
 * Host tests for the protocol v2 C codec + session crypto constructions.
 * Pure logic only: no crypto backend is linked here, so primitive-backed
 * paths must fail closed. Byte equality with the JS implementation is
 * pinned by vectors/protocol_vectors.h, generated from protocol/src by
 * vectors/generate-vectors.mjs (--check fails on drift). End-to-end
 * seal/open/sign/verify against the same vectors lives in
 * test_crypto_openssl.c (test-only OpenSSL backend, never in firmware).
 */
#include <stdio.h>
#include <string.h>

#include "lm_codec.h"
#include "lm_crc.h"
#include "lm_session_crypto.h"
#include "test_protocol.h"
#include "vectors/protocol_vectors.h"

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        g_checks++;                                                            \
        if (!(cond)) {                                                         \
            g_failures++;                                                      \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);             \
        }                                                                      \
    } while (0)

#define CHECK_ERR(expr, expected)                                              \
    do {                                                                       \
        g_checks++;                                                            \
        lm_codec_err_t got_ = (expr);                                          \
        if (got_ != (expected)) {                                              \
            g_failures++;                                                      \
            printf("FAIL %s:%d: %s -> %s, expected %s\n", __FILE__, __LINE__,  \
                   #expr, lm_codec_err_name(got_),                             \
                   lm_codec_err_name(expected));                               \
        }                                                                      \
    } while (0)

/* Recompute the CRC trailer after tampering, as an attacker would. */
static void fix_crc(uint8_t *frame, size_t len)
{
    uint32_t crc = lm_crc32(frame, len - 4);
    frame[len - 4] = (uint8_t)(crc >> 24);
    frame[len - 3] = (uint8_t)(crc >> 16);
    frame[len - 2] = (uint8_t)(crc >> 8);
    frame[len - 1] = (uint8_t)crc;
}

static const lm_frame_vector_t *find_vector(const char *name)
{
    for (size_t i = 0; i < LM_FRAME_VECTOR_COUNT; i++) {
        if (strcmp(LM_FRAME_VECTORS[i].name, name) == 0) {
            return &LM_FRAME_VECTORS[i];
        }
    }
    return NULL;
}

/* Every JS-produced frame must decode to the recorded fields and
 * re-encode byte-for-byte from its payload. */
static void test_vectors_round_trip(void)
{
    CHECK(LM_FRAME_VECTOR_COUNT == 17);
    for (size_t i = 0; i < LM_FRAME_VECTOR_COUNT; i++) {
        const lm_frame_vector_t *v = &LM_FRAME_VECTORS[i];
        lm_frame_t frame;
        CHECK_ERR(lm_codec_decode(v->frame, v->frame_len, &frame), LM_CODEC_OK);
        CHECK(frame.version == v->version);
        CHECK(frame.type == (lm_msg_type_t)v->type_code);
        CHECK(frame.flags == v->flags);
        CHECK(frame.session_id == v->session_id);
        CHECK(frame.sequence == v->sequence);
        CHECK(frame.payload_len == v->payload_len);
        CHECK(memcmp(frame.payload, v->payload, v->payload_len) == 0);

        uint8_t out[LM_PROTOCOL_MAX_FRAME_BYTES];
        size_t out_len = 0;
        CHECK_ERR(lm_codec_encode((lm_msg_type_t)v->type_code, v->version,
                                  v->flags, v->session_id, v->sequence,
                                  v->payload, v->payload_len, out,
                                  sizeof(out), &out_len),
                  LM_CODEC_OK);
        CHECK(out_len == v->frame_len);
        CHECK(memcmp(out, v->frame, v->frame_len) == 0);
    }
    /* The protocol/README.md inner vectors, pinned explicitly. */
    const lm_frame_vector_t *heartbeat = find_vector("heartbeat_inner");
    CHECK(heartbeat != NULL && heartbeat->frame_len == 36);
    CHECK(heartbeat->frame[heartbeat->frame_len - 1] == 0x1f);
    const lm_frame_vector_t *chunk = find_vector("media_chunk_inner");
    CHECK(chunk != NULL && chunk->frame_len == 34);
}

static void test_type_groups_and_versions(void)
{
    CHECK(lm_protocol_is_known_type(LM_MSG_SEALED_FRAME));
    CHECK(!lm_protocol_is_known_type(0));
    CHECK(lm_protocol_is_known_type(LM_MSG_PAIRING_CONFIRMATION));
    CHECK(lm_protocol_is_known_type(LM_MSG_PAIRING_REPEAT_REQUEST));
    CHECK(!lm_protocol_is_known_type(22)); /* first unassigned code */
    CHECK(lm_codec_default_version(LM_MSG_HELLO_REQUEST) == 1);
    CHECK(lm_codec_default_version(LM_MSG_PAIRING_RESPONSE) == 1);
    CHECK(lm_codec_default_version(LM_MSG_PAIRING_CONFIRMATION) == 1);
    CHECK(lm_codec_default_version(LM_MSG_AUTH_CHALLENGE) == 2);
    CHECK(lm_codec_default_version(LM_MSG_SEALED_FRAME) == 2);
    CHECK(lm_codec_default_version(LM_MSG_ERROR) == 2);
    CHECK(lm_codec_default_version((lm_msg_type_t)99) == 0);
    CHECK(lm_codec_is_bootstrap_type(LM_MSG_HELLO_REQUEST));
    CHECK(lm_codec_is_bootstrap_type(LM_MSG_PAIRING_CONFIRMATION));
    CHECK(lm_codec_is_pre_session_type(LM_MSG_PAIRING_CONFIRMATION));
    CHECK(lm_codec_default_version(LM_MSG_PAIRING_REPEAT_REQUEST) == 1);
    CHECK(lm_codec_is_bootstrap_type(LM_MSG_PAIRING_REPEAT_REQUEST));
    CHECK(lm_codec_is_pre_session_type(LM_MSG_PAIRING_REPEAT_REQUEST));
    CHECK(!lm_codec_is_sealed_inner_type(LM_MSG_PAIRING_REPEAT_REQUEST));
    CHECK(!lm_codec_is_sealed_inner_type(LM_MSG_PAIRING_CONFIRMATION));
    CHECK(!lm_codec_is_bootstrap_type(LM_MSG_AUTH_CHALLENGE));
    CHECK(lm_codec_is_auth_type(LM_MSG_AUTH_RESPONSE));
    CHECK(lm_codec_is_pre_session_type(LM_MSG_DISCONNECT));
    CHECK(!lm_codec_is_pre_session_type(LM_MSG_HEARTBEAT));
    CHECK(lm_codec_is_binary_payload_type(LM_MSG_MEDIA_CHUNK));
    CHECK(lm_codec_is_binary_payload_type(LM_MSG_SEALED_FRAME));
    CHECK(lm_codec_is_sealed_inner_type(LM_MSG_SESSION_READY));
    CHECK(lm_codec_is_sealed_inner_type(LM_MSG_ERROR));
    CHECK(!lm_codec_is_sealed_inner_type(LM_MSG_HELLO_REQUEST));
    CHECK(!lm_codec_is_sealed_inner_type(LM_MSG_AUTH_RESPONSE));
    CHECK(!lm_codec_is_sealed_inner_type(LM_MSG_SEALED_FRAME));

    uint8_t selected = 0;
    const uint8_t both[] = {1, 2};
    const uint8_t v1_only[] = {1};
    const uint8_t v2_only[] = {2};
    const uint8_t future[] = {2, 3};
    CHECK_ERR(lm_codec_negotiate_session_version(both, 2, both, 2, &selected),
              LM_CODEC_OK);
    CHECK(selected == 2);
    CHECK_ERR(lm_codec_negotiate_session_version(both, 2, future, 2, &selected),
              LM_CODEC_OK);
    CHECK(selected == 2);
    /* No version 1 session fallback, in either direction. */
    CHECK_ERR(lm_codec_negotiate_session_version(v1_only, 1, both, 2, &selected),
              LM_CODEC_ERR_UNSUPPORTED_VERSION);
    CHECK_ERR(lm_codec_negotiate_session_version(both, 2, v1_only, 1, &selected),
              LM_CODEC_ERR_UNSUPPORTED_VERSION);
    CHECK_ERR(lm_codec_negotiate_session_version(v2_only, 1, v1_only, 1, &selected),
              LM_CODEC_ERR_UNSUPPORTED_VERSION);
    const uint8_t dup[] = {2, 2};
    const uint8_t descending[] = {2, 1};
    const uint8_t zero[] = {0, 2};
    CHECK_ERR(lm_codec_negotiate_session_version(dup, 2, both, 2, &selected),
              LM_CODEC_ERR_VALIDATION);
    CHECK_ERR(lm_codec_negotiate_session_version(descending, 2, both, 2, &selected),
              LM_CODEC_ERR_VALIDATION);
    CHECK_ERR(lm_codec_negotiate_session_version(zero, 2, both, 2, &selected),
              LM_CODEC_ERR_VALIDATION);
    CHECK_ERR(lm_codec_negotiate_session_version(both, 0, both, 2, &selected),
              LM_CODEC_ERR_VALIDATION);
}

static void test_decode_rejections(void)
{
    const lm_frame_vector_t *heartbeat = find_vector("heartbeat_inner");
    const lm_frame_vector_t *hello = find_vector("hello_request");
    const lm_frame_vector_t *sealed = find_vector("sealed_heartbeat");
    uint8_t buf[512];
    lm_frame_t frame;

    /* Downgrade: version 1 session frame, CRC fixed by the attacker. */
    memcpy(buf, heartbeat->frame, heartbeat->frame_len);
    buf[2] = 1;
    fix_crc(buf, heartbeat->frame_len);
    CHECK_ERR(lm_codec_decode(buf, heartbeat->frame_len, &frame),
              LM_CODEC_ERR_UNSUPPORTED_VERSION);
    /* Version 2 bootstrap is equally illegal. */
    memcpy(buf, hello->frame, hello->frame_len);
    buf[2] = 2;
    fix_crc(buf, hello->frame_len);
    CHECK_ERR(lm_codec_decode(buf, hello->frame_len, &frame),
              LM_CODEC_ERR_UNSUPPORTED_VERSION);
    /* Unknown version. */
    memcpy(buf, heartbeat->frame, heartbeat->frame_len);
    buf[2] = 3;
    fix_crc(buf, heartbeat->frame_len);
    CHECK_ERR(lm_codec_decode(buf, heartbeat->frame_len, &frame),
              LM_CODEC_ERR_UNSUPPORTED_VERSION);
    /* Bad magic / unknown type / unknown flags / reserved byte. */
    memcpy(buf, heartbeat->frame, heartbeat->frame_len);
    buf[0] = 0x00;
    CHECK_ERR(lm_codec_decode(buf, heartbeat->frame_len, &frame),
              LM_CODEC_ERR_BAD_MAGIC);
    memcpy(buf, heartbeat->frame, heartbeat->frame_len);
    buf[3] = 99;
    fix_crc(buf, heartbeat->frame_len);
    CHECK_ERR(lm_codec_decode(buf, heartbeat->frame_len, &frame),
              LM_CODEC_ERR_UNKNOWN_TYPE);
    memcpy(buf, heartbeat->frame, heartbeat->frame_len);
    buf[4] = 0x04;
    fix_crc(buf, heartbeat->frame_len);
    CHECK_ERR(lm_codec_decode(buf, heartbeat->frame_len, &frame),
              LM_CODEC_ERR_UNKNOWN_FLAGS);
    memcpy(buf, heartbeat->frame, heartbeat->frame_len);
    buf[5] = 1;
    fix_crc(buf, heartbeat->frame_len);
    CHECK_ERR(lm_codec_decode(buf, heartbeat->frame_len, &frame),
              LM_CODEC_ERR_RESERVED_NONZERO);
    /* Sealed outer flags must be 0. */
    memcpy(buf, sealed->frame, sealed->frame_len);
    buf[4] = 1;
    fix_crc(buf, sealed->frame_len);
    CHECK_ERR(lm_codec_decode(buf, sealed->frame_len, &frame),
              LM_CODEC_ERR_UNKNOWN_FLAGS);
    /* Sequence 0 is reserved. */
    memcpy(buf, heartbeat->frame, heartbeat->frame_len);
    memset(buf + 10, 0, 4);
    fix_crc(buf, heartbeat->frame_len);
    CHECK_ERR(lm_codec_decode(buf, heartbeat->frame_len, &frame),
              LM_CODEC_ERR_VALIDATION);
    /* Bootstrap with a session id; session type without one. */
    memcpy(buf, hello->frame, hello->frame_len);
    buf[9] = 7;
    fix_crc(buf, hello->frame_len);
    CHECK_ERR(lm_codec_decode(buf, hello->frame_len, &frame),
              LM_CODEC_ERR_INVALID_SESSION);
    memcpy(buf, heartbeat->frame, heartbeat->frame_len);
    memset(buf + 6, 0, 4);
    fix_crc(buf, heartbeat->frame_len);
    CHECK_ERR(lm_codec_decode(buf, heartbeat->frame_len, &frame),
              LM_CODEC_ERR_INVALID_SESSION);
    /* CRC mismatch, truncation, trailing bytes, oversize declaration. */
    memcpy(buf, heartbeat->frame, heartbeat->frame_len);
    buf[20] ^= 0xff;
    CHECK_ERR(lm_codec_decode(buf, heartbeat->frame_len, &frame),
              LM_CODEC_ERR_CRC_MISMATCH);
    CHECK_ERR(lm_codec_decode(heartbeat->frame, heartbeat->frame_len - 1,
                              &frame),
              LM_CODEC_ERR_TRUNCATED);
    memcpy(buf, heartbeat->frame, heartbeat->frame_len);
    buf[heartbeat->frame_len] = 0;
    CHECK_ERR(lm_codec_decode(buf, heartbeat->frame_len + 1, &frame),
              LM_CODEC_ERR_TRAILING_BYTES);
    memcpy(buf, heartbeat->frame, heartbeat->frame_len);
    buf[14] = 0xff;
    buf[15] = 0xff;
    CHECK_ERR(lm_codec_decode(buf, heartbeat->frame_len, &frame),
              LM_CODEC_ERR_FRAME_TOO_LARGE);
    CHECK_ERR(lm_codec_decode(heartbeat->frame, 10, &frame),
              LM_CODEC_ERR_TRUNCATED);
    CHECK_ERR(lm_codec_decode(NULL, 0, &frame),
              LM_CODEC_ERR_INVALID_ARGUMENT);
}

static void test_encode_rejections_and_bounds(void)
{
    uint8_t out[LM_PROTOCOL_MAX_FRAME_BYTES];
    size_t out_len = 0;
    const char *heartbeat = "{\"uptimeMs\":1}";
    size_t heartbeat_len = strlen(heartbeat);

    CHECK_ERR(lm_codec_encode(LM_MSG_HEARTBEAT, 1, 0, 5, 1,
                              (const uint8_t *)heartbeat, heartbeat_len, out,
                              sizeof(out), &out_len),
              LM_CODEC_ERR_UNSUPPORTED_VERSION);
    CHECK_ERR(lm_codec_encode(LM_MSG_HELLO_REQUEST, 2, 0, 0, 1,
                              (const uint8_t *)heartbeat, heartbeat_len, out,
                              sizeof(out), &out_len),
              LM_CODEC_ERR_UNSUPPORTED_VERSION);
    CHECK_ERR(lm_codec_encode((lm_msg_type_t)99, 0, 0, 0, 1,
                              (const uint8_t *)heartbeat, heartbeat_len, out,
                              sizeof(out), &out_len),
              LM_CODEC_ERR_UNKNOWN_TYPE);
    CHECK_ERR(lm_codec_encode(LM_MSG_ACK, 0, LM_PROTOCOL_FLAG_ACK_REQUESTED, 5,
                              1, (const uint8_t *)heartbeat, heartbeat_len,
                              out, sizeof(out), &out_len),
              LM_CODEC_ERR_UNKNOWN_FLAGS);
    CHECK_ERR(lm_codec_encode(LM_MSG_HEARTBEAT, 0, 0, 0, 1,
                              (const uint8_t *)heartbeat, heartbeat_len, out,
                              sizeof(out), &out_len),
              LM_CODEC_ERR_INVALID_SESSION);
    CHECK_ERR(lm_codec_encode(LM_MSG_HEARTBEAT, 0, 0, 5, 0,
                              (const uint8_t *)heartbeat, heartbeat_len, out,
                              sizeof(out), &out_len),
              LM_CODEC_ERR_VALIDATION);
    /* Buffer too small reports the required length. */
    CHECK_ERR(lm_codec_encode(LM_MSG_HEARTBEAT, 0, 0, 5, 1,
                              (const uint8_t *)heartbeat, heartbeat_len, out,
                              10, &out_len),
              LM_CODEC_ERR_BUFFER_TOO_SMALL);
    CHECK(out_len == 22 + heartbeat_len);

    /* Control payload bound: 4096 ok structurally, 4097 too large. */
    static uint8_t big_json[4200];
    size_t pos = 0;
    memcpy(big_json, "{\"a\":\"", 6);
    pos = 6;
    memset(big_json + pos, 'x', 4088);
    pos += 4088;
    memcpy(big_json + pos, "\"}", 2);
    pos += 2; /* 4096 bytes */
    CHECK(pos == 4096);
    CHECK_ERR(lm_codec_encode(LM_MSG_HEARTBEAT, 0, 0, 5, 1, big_json, pos,
                              out, sizeof(out), &out_len),
              LM_CODEC_OK);
    big_json[pos - 2] = 'x';
    big_json[pos - 1] = '"';
    big_json[pos] = '}';
    CHECK_ERR(lm_codec_encode(LM_MSG_HEARTBEAT, 0, 0, 5, 1, big_json, pos + 1,
                              out, sizeof(out), &out_len),
              LM_CODEC_ERR_PAYLOAD_TOO_LARGE);

    /* Structural JSON rules. */
    const char *dup = "{\"uptimeMs\":1,\"uptimeMs\":2}";
    CHECK_ERR(lm_codec_encode(LM_MSG_HEARTBEAT, 0, 0, 5, 1,
                              (const uint8_t *)dup, strlen(dup), out,
                              sizeof(out), &out_len),
              LM_CODEC_ERR_INVALID_JSON);
    const char *dup_escaped = "{\"uptimeMs\":1,\"\\u0075ptimeMs\":2}";
    CHECK_ERR(lm_codec_encode(LM_MSG_HEARTBEAT, 0, 0, 5, 1,
                              (const uint8_t *)dup_escaped,
                              strlen(dup_escaped), out, sizeof(out), &out_len),
              LM_CODEC_ERR_INVALID_JSON);
    /* Nested objects are structurally valid (mediaCaps); field
     * validation rejects them where they do not belong. Duplicate
     * nested keys are invalid JSON at every level. */
    const char *nested = "{\"a\":{\"b\":1}}";
    CHECK_ERR(lm_codec_encode(LM_MSG_HEARTBEAT, 0, 0, 5, 1,
                              (const uint8_t *)nested, strlen(nested), out,
                              sizeof(out), &out_len),
              LM_CODEC_OK);
    const char *nested_dup = "{\"a\":{\"b\":1,\"b\":2}}";
    CHECK_ERR(lm_codec_encode(LM_MSG_HEARTBEAT, 0, 0, 5, 1,
                              (const uint8_t *)nested_dup,
                              strlen(nested_dup), out, sizeof(out),
                              &out_len),
              LM_CODEC_ERR_INVALID_JSON);
    const char *trailing = "{\"uptimeMs\":1} garbage";
    CHECK_ERR(lm_codec_encode(LM_MSG_HEARTBEAT, 0, 0, 5, 1,
                              (const uint8_t *)trailing, strlen(trailing),
                              out, sizeof(out), &out_len),
              LM_CODEC_ERR_INVALID_JSON);
    const char *array_ok = "{\"supportedVersions\":[1,2]}";
    CHECK_ERR(lm_codec_encode(LM_MSG_HELLO_REQUEST, 0, 0, 0, 1,
                              (const uint8_t *)array_ok, strlen(array_ok),
                              out, sizeof(out), &out_len),
              LM_CODEC_OK);
    const uint8_t bad_utf8[] = {'{', '"', 'a', '"', ':', '"', 0xc0, 0x80,
                                '"', '}'};
    CHECK_ERR(lm_codec_encode(LM_MSG_HEARTBEAT, 0, 0, 5, 1, bad_utf8,
                              sizeof(bad_utf8), out, sizeof(out), &out_len),
              LM_CODEC_ERR_INVALID_UTF8);
    const uint8_t surrogate_utf8[] = {'{', '"', 'a', '"', ':', '"', 0xed,
                                      0xa0, 0x80, '"', '}'};
    CHECK_ERR(lm_codec_encode(LM_MSG_HEARTBEAT, 0, 0, 5, 1, surrogate_utf8,
                              sizeof(surrogate_utf8), out, sizeof(out),
                              &out_len),
              LM_CODEC_ERR_INVALID_UTF8);

    /* Sealed payload bounds at the framing layer. */
    static uint8_t sealed_payload[LM_PROTOCOL_MAX_SEALED_PLAINTEXT_BYTES + 17];
    memset(sealed_payload, 0x5a, sizeof(sealed_payload));
    CHECK_ERR(lm_codec_encode(LM_MSG_SEALED_FRAME, 0, 0, 5, 1, sealed_payload,
                              38, out, sizeof(out), &out_len),
              LM_CODEC_ERR_TRUNCATED);
    CHECK_ERR(lm_codec_encode(LM_MSG_SEALED_FRAME, 0, 0, 5, 1, sealed_payload,
                              39, out, sizeof(out), &out_len),
              LM_CODEC_OK);
    CHECK_ERR(lm_codec_encode(
                  LM_MSG_SEALED_FRAME, 0, 0, 5, 1, sealed_payload,
                  LM_PROTOCOL_MAX_SEALED_PLAINTEXT_BYTES + 17, out,
                  sizeof(out), &out_len),
              LM_CODEC_ERR_VALIDATION);
}

static void test_media_chunk_and_bitmap(void)
{
    uint8_t payload[8200];
    size_t payload_len = 0;
    const uint8_t data[] = {0xde, 0xad, 0xbe, 0xef};
    CHECK_ERR(lm_codec_build_media_chunk_payload(99, 0, data, sizeof(data),
                                                 payload, sizeof(payload),
                                                 &payload_len),
              LM_CODEC_OK);
    CHECK(payload_len == 12);
    uint32_t transfer_id = 0;
    uint32_t chunk_index = 0;
    const uint8_t *parsed_data = NULL;
    size_t parsed_len = 0;
    CHECK_ERR(lm_codec_parse_media_chunk_payload(
                  payload, payload_len, &transfer_id, &chunk_index,
                  &parsed_data, &parsed_len),
              LM_CODEC_OK);
    CHECK(transfer_id == 99 && chunk_index == 0 && parsed_len == 4);
    CHECK(memcmp(parsed_data, data, 4) == 0);
    CHECK_ERR(lm_codec_build_media_chunk_payload(0, 0, data, 4, payload,
                                                 sizeof(payload), &payload_len),
              LM_CODEC_ERR_VALIDATION);
    CHECK_ERR(lm_codec_build_media_chunk_payload(
                  99, LM_PROTOCOL_MAX_CHUNKS_PER_TRANSFER, data, 4, payload,
                  sizeof(payload), &payload_len),
              LM_CODEC_ERR_VALIDATION);
    CHECK_ERR(lm_codec_build_media_chunk_payload(99, 0, data, 0, payload,
                                                 sizeof(payload), &payload_len),
              LM_CODEC_ERR_VALIDATION);
    static uint8_t big_data[8193];
    CHECK_ERR(lm_codec_build_media_chunk_payload(99, 0, big_data, 8192,
                                                 payload, sizeof(payload),
                                                 &payload_len),
              LM_CODEC_OK);
    CHECK_ERR(lm_codec_build_media_chunk_payload(99, 0, big_data, 8193,
                                                 payload, sizeof(payload),
                                                 &payload_len),
              LM_CODEC_ERR_VALIDATION);
    CHECK_ERR(lm_codec_parse_media_chunk_payload(payload, 8, &transfer_id,
                                                 &chunk_index, &parsed_data,
                                                 &parsed_len),
              LM_CODEC_ERR_TRUNCATED);

    uint8_t bitmap[1024];
    size_t bitmap_len = 0;
    const uint32_t received[] = {0, 1, 3, 9};
    CHECK_ERR(lm_codec_encode_resume_bitmap(received, 4, 10, bitmap,
                                            sizeof(bitmap), &bitmap_len),
              LM_CODEC_OK);
    CHECK(bitmap_len == 2 && bitmap[0] == 0x0b && bitmap[1] == 0x02);
    uint32_t next = 0;
    CHECK_ERR(lm_codec_check_resume_bitmap(bitmap, bitmap_len, 10, &next),
              LM_CODEC_OK);
    CHECK(next == 2);
    const uint32_t all[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
    CHECK_ERR(lm_codec_encode_resume_bitmap(all, 10, 10, bitmap,
                                            sizeof(bitmap), &bitmap_len),
              LM_CODEC_OK);
    CHECK_ERR(lm_codec_check_resume_bitmap(bitmap, bitmap_len, 10, &next),
              LM_CODEC_OK);
    CHECK(next == 10);
    bitmap[1] |= 0x80; /* padding bit beyond chunk 10 */
    CHECK_ERR(lm_codec_check_resume_bitmap(bitmap, bitmap_len, 10, &next),
              LM_CODEC_ERR_VALIDATION);
    CHECK_ERR(lm_codec_check_resume_bitmap(bitmap, 1, 10, &next),
              LM_CODEC_ERR_VALIDATION);
    const uint32_t out_of_range[] = {10};
    CHECK_ERR(lm_codec_encode_resume_bitmap(out_of_range, 1, 10, bitmap,
                                            sizeof(bitmap), &bitmap_len),
              LM_CODEC_ERR_VALIDATION);
    CHECK_ERR(lm_codec_encode_resume_bitmap(received, 4, 0, bitmap,
                                            sizeof(bitmap), &bitmap_len),
              LM_CODEC_ERR_VALIDATION);
    CHECK_ERR(lm_codec_encode_resume_bitmap(
                  received, 4, LM_PROTOCOL_MAX_CHUNKS_PER_TRANSFER + 1, bitmap,
                  sizeof(bitmap), &bitmap_len),
              LM_CODEC_ERR_VALIDATION);
}

static void test_replay_window(void)
{
    lm_replay_window_t window;
    lm_replay_window_init(&window, 42, true);
    CHECK(lm_replay_window_peek(&window, 2) == LM_REPLAY_BAD_START);
    CHECK(lm_replay_window_check(&window, 0) == LM_REPLAY_INVALID);
    CHECK(lm_replay_window_check_frame(&window, 43, 1) ==
          LM_REPLAY_WRONG_SESSION);
    CHECK(window.highest_accepted == 0); /* rejections never mutate */
    CHECK(lm_replay_window_check(&window, 1) == LM_REPLAY_ACCEPTED);
    CHECK(lm_replay_window_check(&window, 1) == LM_REPLAY_DUPLICATE);
    CHECK(lm_replay_window_check(&window, 3) == LM_REPLAY_ACCEPTED);
    CHECK(lm_replay_window_check(&window, 2) == LM_REPLAY_ACCEPTED);
    CHECK(lm_replay_window_check(&window, 2) == LM_REPLAY_DUPLICATE);
    CHECK(lm_replay_window_check(&window, 3 + 1048577) ==
          LM_REPLAY_JUMP_TOO_LARGE);
    CHECK(window.highest_accepted == 3);
    CHECK(lm_replay_window_check(&window, 100) == LM_REPLAY_ACCEPTED);
    CHECK(lm_replay_window_check(&window, 36) == LM_REPLAY_TOO_OLD);
    CHECK(lm_replay_window_check(&window, 37) == LM_REPLAY_ACCEPTED);
    CHECK(strcmp(lm_replay_status_name(LM_REPLAY_DUPLICATE), "replay") == 0);

    lm_replay_window_init(&window, 0, false); /* bootstrap space */
    CHECK(lm_replay_window_check(&window, 7) == LM_REPLAY_ACCEPTED);
}

typedef struct {
    int count;
    uint32_t sequences[4];
    lm_msg_type_t types[4];
} collect_t;

static void collect_frame(void *ctx, const lm_frame_t *frame)
{
    collect_t *collect = (collect_t *)ctx;
    if (collect->count < 4) {
        collect->sequences[collect->count] = frame->sequence;
        collect->types[collect->count] = frame->type;
    }
    collect->count++;
}

static void test_streaming_decoder(void)
{
    const lm_frame_vector_t *heartbeat = find_vector("heartbeat_inner");
    const lm_frame_vector_t *chunk = find_vector("media_chunk_inner");
    static lm_frame_decoder_t decoder;
    collect_t collect;

    /* Fragmented byte-by-byte. */
    lm_frame_decoder_init(&decoder);
    memset(&collect, 0, sizeof(collect));
    for (size_t i = 0; i < heartbeat->frame_len; i++) {
        CHECK_ERR(lm_frame_decoder_push(&decoder, heartbeat->frame + i, 1,
                                        collect_frame, &collect),
                  LM_CODEC_OK);
    }
    CHECK(collect.count == 1 && collect.types[0] == LM_MSG_HEARTBEAT);

    /* Coalesced frames in one push. */
    uint8_t both[128];
    memcpy(both, heartbeat->frame, heartbeat->frame_len);
    memcpy(both + heartbeat->frame_len, chunk->frame, chunk->frame_len);
    lm_frame_decoder_reset(&decoder);
    memset(&collect, 0, sizeof(collect));
    CHECK_ERR(lm_frame_decoder_push(
                  &decoder, both, heartbeat->frame_len + chunk->frame_len,
                  collect_frame, &collect),
              LM_CODEC_OK);
    CHECK(collect.count == 2 && collect.sequences[1] == 2);

    /* Oversize declared length fails at the header, then poisoned. */
    uint8_t header[18];
    memcpy(header, heartbeat->frame, sizeof(header));
    header[14] = 0x00;
    header[15] = 0x00;
    header[16] = 0x4e;
    header[17] = 0x20; /* payloadLength 20000 */
    lm_frame_decoder_reset(&decoder);
    memset(&collect, 0, sizeof(collect));
    CHECK_ERR(lm_frame_decoder_push(&decoder, header, sizeof(header),
                                    collect_frame, &collect),
              LM_CODEC_ERR_FRAME_TOO_LARGE);
    CHECK(collect.count == 0);
    CHECK_ERR(lm_frame_decoder_push(&decoder, heartbeat->frame,
                                    heartbeat->frame_len, collect_frame,
                                    &collect),
              LM_CODEC_ERR_DECODER_POISONED);
    lm_frame_decoder_reset(&decoder);
    CHECK_ERR(lm_frame_decoder_push(&decoder, heartbeat->frame,
                                    heartbeat->frame_len, collect_frame,
                                    &collect),
              LM_CODEC_OK);
    CHECK(collect.count == 1);

    /* Valid frame then garbage in one chunk: frame delivered, error. */
    memcpy(both, heartbeat->frame, heartbeat->frame_len);
    both[heartbeat->frame_len] = 0x00;
    both[heartbeat->frame_len + 1] = 0x00;
    lm_frame_decoder_reset(&decoder);
    memset(&collect, 0, sizeof(collect));
    CHECK_ERR(lm_frame_decoder_push(&decoder, both,
                                    heartbeat->frame_len + 2, collect_frame,
                                    &collect),
              LM_CODEC_ERR_BAD_MAGIC);
    CHECK(collect.count == 1);
}

/* Pure constructions must match the JS bytes exactly. */
static void test_session_constructions(void)
{
    lm_auth_transcript_params_t params = {
        .session_id = LM_VECTOR_SESSION_ID,
        .challenge_id = LM_VECTOR_CHALLENGE_ID,
        .expires_in_ms = LM_VECTOR_EXPIRES_IN_MS,
        .nonce = LM_VECTOR_AUTH_NONCE,
        .signer_fingerprint = LM_VECTOR_GLASSES_FINGERPRINT,
        .peer_fingerprint = LM_VECTOR_PHONE_FINGERPRINT,
        .signer_ephemeral_public = LM_VECTOR_GLASSES_EPHEMERAL_PUBLIC,
        .peer_ephemeral_public = LM_VECTOR_PHONE_EPHEMERAL_PUBLIC,
    };
    uint8_t transcript[LM_AUTH_TRANSCRIPT_BYTES];
    CHECK(lm_session_build_auth_transcript(&params, transcript) ==
          LM_SESSION_OK);
    CHECK(sizeof(LM_VECTOR_TRANSCRIPT) == LM_AUTH_TRANSCRIPT_BYTES);
    CHECK(memcmp(transcript, LM_VECTOR_TRANSCRIPT, sizeof(transcript)) == 0);
    params.peer_fingerprint = LM_VECTOR_GLASSES_FINGERPRINT;
    CHECK(lm_session_build_auth_transcript(&params, transcript) ==
          LM_SESSION_ERR_VALIDATION); /* reflection */
    params.peer_fingerprint = LM_VECTOR_PHONE_FINGERPRINT;
    params.expires_in_ms = 999;
    CHECK(lm_session_build_auth_transcript(&params, transcript) ==
          LM_SESSION_ERR_VALIDATION);

    uint8_t aad[LM_SESSION_AAD_BYTES];
    CHECK(lm_session_build_aad(LM_DIRECTION_GLASSES_TO_PHONE,
                               LM_VECTOR_SEALED_HEARTBEAT_FRAME, aad) ==
          LM_SESSION_OK);
    CHECK(memcmp(aad, LM_VECTOR_SEALED_HEARTBEAT_AAD, sizeof(aad)) == 0);
    uint8_t bad_header[18];
    memcpy(bad_header, LM_VECTOR_SEALED_HEARTBEAT_FRAME, sizeof(bad_header));
    bad_header[3] = LM_MSG_HEARTBEAT;
    CHECK(lm_session_build_aad(LM_DIRECTION_GLASSES_TO_PHONE, bad_header,
                               aad) == LM_SESSION_ERR_VALIDATION);

    uint8_t nonce[12];
    CHECK(lm_session_build_gcm_nonce(LM_DIRECTION_GLASSES_TO_PHONE, 1,
                                     nonce) == LM_SESSION_OK);
    CHECK(memcmp(nonce, LM_VECTOR_SEALED_HEARTBEAT_NONCE, sizeof(nonce)) ==
          0);
    CHECK(lm_session_build_gcm_nonce(LM_DIRECTION_GLASSES_TO_PHONE, 0,
                                     nonce) == LM_SESSION_ERR_VALIDATION);

    uint8_t salt_input[LM_HKDF_SALT_INPUT_BYTES];
    CHECK(lm_session_build_hkdf_salt_input(
              LM_VECTOR_SESSION_ID, LM_VECTOR_GLASSES_FINGERPRINT,
              LM_VECTOR_PHONE_FINGERPRINT, LM_VECTOR_GLASSES_EPHEMERAL_PUBLIC,
              LM_VECTOR_PHONE_EPHEMERAL_PUBLIC, salt_input) == LM_SESSION_OK);
    CHECK(memcmp(salt_input, LM_VECTOR_HKDF_SALT_INPUT,
                 sizeof(salt_input)) == 0);

    uint8_t pairing_input[LM_PAIRING_CODE_INPUT_BYTES];
    CHECK(lm_session_build_pairing_code_input(
              LM_VECTOR_GLASSES_FINGERPRINT, LM_VECTOR_PHONE_FINGERPRINT,
              LM_VECTOR_GLASSES_EPHEMERAL_PUBLIC,
              LM_VECTOR_PHONE_EPHEMERAL_PUBLIC, pairing_input) ==
          LM_SESSION_OK);
    CHECK(memcmp(pairing_input, LM_VECTOR_PAIRING_CODE_INPUT,
                 sizeof(pairing_input)) == 0);
    CHECK(lm_session_pairing_codes_match(LM_VECTOR_PAIRING_CODE,
                                         LM_VECTOR_PAIRING_CODE));
    CHECK(!lm_session_pairing_codes_match(LM_VECTOR_PAIRING_CODE, "00000000"));
    CHECK(!lm_session_pairing_codes_match("123", "123"));
    CHECK(!lm_session_pairing_codes_match(NULL, LM_VECTOR_PAIRING_CODE));
}

/* Without a platform backend everything primitive-backed fails closed. */
static void test_fail_closed_without_backend(void)
{
    CHECK(lm_crypto_platform_ops() == NULL);
    CHECK(lm_crypto_platform_init() == LM_ERR_NOT_SUPPORTED);
    CHECK(!lm_crypto_platform_ed25519_available());

    lm_session_t session;
    memset(&session, 0, sizeof(session));
    uint8_t scratch[256];
    uint8_t out[256];
    size_t out_len = 0;
    const char *payload = "{\"uptimeMs\":1}";
    CHECK(lm_session_seal_inner(&session, LM_MSG_HEARTBEAT, 0,
                                (const uint8_t *)payload, strlen(payload),
                                scratch, sizeof(scratch), out, sizeof(out),
                                &out_len) == LM_SESSION_ERR_CLOSED);

    lm_session_establish_params_t params = {
        .ops = NULL,
        .role = LM_ROLE_GLASSES,
        .session_id = LM_VECTOR_SESSION_ID,
        .local_ephemeral_private = LM_VECTOR_GLASSES_EPHEMERAL_PRIVATE,
        .local_ephemeral_public = LM_VECTOR_GLASSES_EPHEMERAL_PUBLIC,
        .peer_ephemeral_public = LM_VECTOR_PHONE_EPHEMERAL_PUBLIC,
        .local_fingerprint = LM_VECTOR_GLASSES_FINGERPRINT,
        .peer_fingerprint = LM_VECTOR_PHONE_FINGERPRINT,
        .max_frames = 0,
    };
    CHECK(lm_session_establish(&session, &params) ==
          LM_SESSION_ERR_NOT_SUPPORTED);
    CHECK(!session.established);

    lm_handshake_t handshake;
    lm_handshake_begin_params_t begin = {
        .ops = NULL,
        .role = LM_ROLE_GLASSES,
        .session_id = LM_VECTOR_SESSION_ID,
        .local_identity_public = LM_VECTOR_GLASSES_IDENTITY_PUBLIC,
        .peer_identity_public = LM_VECTOR_PHONE_IDENTITY_PUBLIC,
        .expected_peer_fingerprint = NULL,
    };
    CHECK(lm_handshake_begin(&handshake, &begin) ==
          LM_SESSION_ERR_NOT_SUPPORTED);

    uint8_t secret[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    lm_secure_zero(secret, sizeof(secret));
    for (size_t i = 0; i < sizeof(secret); i++) {
        CHECK(secret[i] == 0);
    }
}

int lm_test_protocol(void)
{
    test_vectors_round_trip();
    test_type_groups_and_versions();
    test_decode_rejections();
    test_encode_rejections_and_bounds();
    test_media_chunk_and_bitmap();
    test_replay_window();
    test_streaming_decoder();
    test_session_constructions();
    test_fail_closed_without_backend();
    printf("protocol: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures;
}

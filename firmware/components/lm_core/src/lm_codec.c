#include "lm_codec.h"

#include <string.h>

#include "lm_crc.h"

/* Header field offsets (protocol/README.md wire format). All multi-byte
 * integers are big-endian; fields are accessed by offset only. */
#define OFF_MAGIC 0u
#define OFF_VERSION 2u
#define OFF_TYPE 3u
#define OFF_FLAGS 4u
#define OFF_RESERVED 5u
#define OFF_SESSION_ID 6u
#define OFF_SEQUENCE 10u
#define OFF_PAYLOAD_LENGTH 14u

#define KNOWN_FLAGS_MASK                                                       \
    (LM_PROTOCOL_FLAG_ACK_REQUESTED | LM_PROTOCOL_FLAG_RETRANSMIT)
#define REPLAY_WINDOW_BITS 64u
#define REPLAY_MAX_FORWARD_JUMP 1048576u
#define STREAM_PUSH_MAX_BYTES 1048576u
/* Structural JSON caps: real payloads have at most ~12 fields and arrays
 * of at most 256 entries (missingChunks). Anything beyond that cannot be
 * a valid payload for any type and is rejected as a validation error
 * instead of being scanned without bound. */
#define JSON_MAX_MEMBERS 64u
#define JSON_MAX_ARRAY_ELEMENTS 256u

static uint32_t read_u32be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void write_u32be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

const char *lm_codec_err_name(lm_codec_err_t err)
{
    switch (err) {
    case LM_CODEC_OK:
        return "OK";
    case LM_CODEC_ERR_BAD_MAGIC:
        return "ERR_BAD_MAGIC";
    case LM_CODEC_ERR_UNSUPPORTED_VERSION:
        return "ERR_UNSUPPORTED_VERSION";
    case LM_CODEC_ERR_UNKNOWN_TYPE:
        return "ERR_UNKNOWN_TYPE";
    case LM_CODEC_ERR_UNKNOWN_FLAGS:
        return "ERR_UNKNOWN_FLAGS";
    case LM_CODEC_ERR_RESERVED_NONZERO:
        return "ERR_RESERVED_NONZERO";
    case LM_CODEC_ERR_TRUNCATED:
        return "ERR_TRUNCATED";
    case LM_CODEC_ERR_TRAILING_BYTES:
        return "ERR_TRAILING_BYTES";
    case LM_CODEC_ERR_FRAME_TOO_LARGE:
        return "ERR_FRAME_TOO_LARGE";
    case LM_CODEC_ERR_PAYLOAD_TOO_LARGE:
        return "ERR_PAYLOAD_TOO_LARGE";
    case LM_CODEC_ERR_CRC_MISMATCH:
        return "ERR_CRC_MISMATCH";
    case LM_CODEC_ERR_INVALID_SESSION:
        return "ERR_INVALID_SESSION";
    case LM_CODEC_ERR_VALIDATION:
        return "ERR_VALIDATION";
    case LM_CODEC_ERR_INVALID_JSON:
        return "ERR_INVALID_JSON";
    case LM_CODEC_ERR_INVALID_UTF8:
        return "ERR_INVALID_UTF8";
    case LM_CODEC_ERR_BUFFER_TOO_SMALL:
        return "ERR_BUFFER_TOO_SMALL";
    case LM_CODEC_ERR_DECODER_POISONED:
        return "ERR_DECODER_POISONED";
    case LM_CODEC_ERR_INVALID_ARGUMENT:
        return "ERR_INVALID_ARGUMENT";
    }
    return "ERR_VALIDATION";
}

static bool type_in_list(lm_msg_type_t type, const lm_msg_type_t *list,
                         size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if (list[i] == type) {
            return true;
        }
    }
    return false;
}

bool lm_codec_is_bootstrap_type(lm_msg_type_t type)
{
    return type_in_list(type, LM_PROTOCOL_BOOTSTRAP_TYPES,
                        LM_PROTOCOL_BOOTSTRAP_COUNT);
}

bool lm_codec_is_auth_type(lm_msg_type_t type)
{
    return type_in_list(type, LM_PROTOCOL_AUTH_TYPES, LM_PROTOCOL_AUTH_COUNT);
}

bool lm_codec_is_pre_session_type(lm_msg_type_t type)
{
    return type_in_list(type, LM_PROTOCOL_PRE_SESSION_TYPES,
                        LM_PROTOCOL_PRE_SESSION_COUNT);
}

bool lm_codec_is_binary_payload_type(lm_msg_type_t type)
{
    return type_in_list(type, LM_PROTOCOL_BINARY_PAYLOAD_TYPES,
                        LM_PROTOCOL_BINARY_PAYLOAD_COUNT);
}

bool lm_codec_is_sealed_inner_type(lm_msg_type_t type)
{
    return type_in_list(type, LM_PROTOCOL_SEALED_INNER_TYPES,
                        LM_PROTOCOL_SEALED_INNER_COUNT);
}

uint8_t lm_codec_default_version(lm_msg_type_t type)
{
    if (!lm_protocol_is_known_type((uint16_t)type)) {
        return 0;
    }
    return lm_codec_is_bootstrap_type(type)
               ? (uint8_t)LM_PROTOCOL_BOOTSTRAP_VERSION
               : (uint8_t)LM_PROTOCOL_VERSION;
}

/* Version-in-context: bootstrap always 1; auth/sealed/inner always 2;
 * error/disconnect either (pre-session). Anything else is a downgrade. */
static lm_codec_err_t check_frame_version(lm_msg_type_t type, uint8_t version)
{
    if (version != LM_PROTOCOL_BOOTSTRAP_VERSION &&
        version != LM_PROTOCOL_VERSION) {
        return LM_CODEC_ERR_UNSUPPORTED_VERSION;
    }
    if (lm_codec_is_bootstrap_type(type)) {
        return version == LM_PROTOCOL_BOOTSTRAP_VERSION
                   ? LM_CODEC_OK
                   : LM_CODEC_ERR_UNSUPPORTED_VERSION;
    }
    if (type == LM_MSG_ERROR || type == LM_MSG_DISCONNECT) {
        return LM_CODEC_OK;
    }
    return version == LM_PROTOCOL_VERSION ? LM_CODEC_OK
                                          : LM_CODEC_ERR_UNSUPPORTED_VERSION;
}

static lm_codec_err_t check_flags(lm_msg_type_t type, uint8_t flags)
{
    if ((flags & ~KNOWN_FLAGS_MASK) != 0) {
        return LM_CODEC_ERR_UNKNOWN_FLAGS;
    }
    if ((type == LM_MSG_ACK || type == LM_MSG_NACK) &&
        (flags & LM_PROTOCOL_FLAG_ACK_REQUESTED) != 0) {
        return LM_CODEC_ERR_UNKNOWN_FLAGS; /* ack loop */
    }
    if (type == LM_MSG_SEALED_FRAME && flags != 0) {
        /* Flag semantics live on the inner frame, where they are
         * encrypted and authenticated. */
        return LM_CODEC_ERR_UNKNOWN_FLAGS;
    }
    return LM_CODEC_OK;
}

static lm_codec_err_t check_session_and_sequence(lm_msg_type_t type,
                                                 uint32_t session_id,
                                                 uint32_t sequence)
{
    if (sequence == 0) {
        return LM_CODEC_ERR_VALIDATION; /* 0 is reserved */
    }
    if (lm_codec_is_bootstrap_type(type)) {
        return session_id == 0 ? LM_CODEC_OK : LM_CODEC_ERR_INVALID_SESSION;
    }
    if (type == LM_MSG_ERROR || type == LM_MSG_DISCONNECT) {
        return LM_CODEC_OK; /* pre-session or sealed-inner context */
    }
    return session_id != 0 ? LM_CODEC_OK : LM_CODEC_ERR_INVALID_SESSION;
}

/* ------------------------------------------------- payload structure */

/* Strict UTF-8: rejects overlong forms, surrogates, and values above
 * U+10FFFF, matching the JS fatal TextDecoder. */
static bool valid_utf8(const uint8_t *p, size_t len)
{
    size_t i = 0;
    while (i < len) {
        uint8_t c = p[i];
        if (c < 0x80u) {
            i++;
            continue;
        }
        uint32_t cp;
        size_t extra;
        uint32_t min_cp;
        if ((c & 0xE0u) == 0xC0u) {
            cp = c & 0x1Fu;
            extra = 1;
            min_cp = 0x80u;
        } else if ((c & 0xF0u) == 0xE0u) {
            cp = c & 0x0Fu;
            extra = 2;
            min_cp = 0x800u;
        } else if ((c & 0xF8u) == 0xF0u) {
            cp = c & 0x07u;
            extra = 3;
            min_cp = 0x10000u;
        } else {
            return false;
        }
        if (i + extra >= len) {
            return false;
        }
        for (size_t k = 1; k <= extra; k++) {
            uint8_t cc = p[i + k];
            if ((cc & 0xC0u) != 0x80u) {
                return false;
            }
            cp = (cp << 6) | (uint32_t)(cc & 0x3Fu);
        }
        if (cp < min_cp || cp > 0x10FFFFu ||
            (cp >= 0xD800u && cp <= 0xDFFFu)) {
            return false;
        }
        i += extra + 1;
    }
    return true;
}

typedef struct {
    const uint8_t *p;
    size_t len;
    size_t pos;
} json_scan_t;

static void json_skip_ws(json_scan_t *s)
{
    while (s->pos < s->len) {
        uint8_t c = s->p[s->pos];
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
            break;
        }
        s->pos++;
    }
}

static bool json_consume(json_scan_t *s, uint8_t c)
{
    if (s->pos < s->len && s->p[s->pos] == c) {
        s->pos++;
        return true;
    }
    return false;
}

static bool json_hex4(json_scan_t *s)
{
    if (s->pos + 4 > s->len) {
        return false;
    }
    for (size_t k = 0; k < 4; k++) {
        uint8_t c = s->p[s->pos + k];
        bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                   (c >= 'A' && c <= 'F');
        if (!hex) {
            return false;
        }
    }
    s->pos += 4;
    return true;
}

/* Scan a JSON string; on success span_out/span_len_out cover the raw
 * contents between the quotes (escapes undecoded). */
static bool json_scan_string(json_scan_t *s, const uint8_t **span_out,
                             size_t *span_len_out)
{
    if (!json_consume(s, '"')) {
        return false;
    }
    size_t start = s->pos;
    while (s->pos < s->len) {
        uint8_t c = s->p[s->pos];
        if (c == '"') {
            *span_out = s->p + start;
            *span_len_out = s->pos - start;
            s->pos++;
            return true;
        }
        if (c < 0x20u) {
            return false; /* raw control character */
        }
        if (c == '\\') {
            s->pos++;
            if (s->pos >= s->len) {
                return false;
            }
            uint8_t esc = s->p[s->pos];
            if (esc == 'u') {
                s->pos++;
                if (!json_hex4(s)) {
                    return false;
                }
                continue;
            }
            if (esc != '"' && esc != '\\' && esc != '/' && esc != 'b' &&
                esc != 'f' && esc != 'n' && esc != 'r' && esc != 't') {
                return false;
            }
            s->pos++;
            continue;
        }
        s->pos++;
    }
    return false;
}

static bool json_scan_number(json_scan_t *s)
{
    size_t i = s->pos;
    if (i < s->len && s->p[i] == '-') {
        i++;
    }
    if (i >= s->len) {
        return false;
    }
    if (s->p[i] == '0') {
        i++;
    } else if (s->p[i] >= '1' && s->p[i] <= '9') {
        while (i < s->len && s->p[i] >= '0' && s->p[i] <= '9') {
            i++;
        }
    } else {
        return false;
    }
    if (i < s->len && s->p[i] == '.') {
        i++;
        if (i >= s->len || s->p[i] < '0' || s->p[i] > '9') {
            return false;
        }
        while (i < s->len && s->p[i] >= '0' && s->p[i] <= '9') {
            i++;
        }
    }
    if (i < s->len && (s->p[i] == 'e' || s->p[i] == 'E')) {
        i++;
        if (i < s->len && (s->p[i] == '+' || s->p[i] == '-')) {
            i++;
        }
        if (i >= s->len || s->p[i] < '0' || s->p[i] > '9') {
            return false;
        }
        while (i < s->len && s->p[i] >= '0' && s->p[i] <= '9') {
            i++;
        }
    }
    s->pos = i;
    return true;
}

static bool json_scan_literal(json_scan_t *s, const char *word)
{
    size_t n = strlen(word);
    if (s->pos + n > s->len || memcmp(s->p + s->pos, word, n) != 0) {
        return false;
    }
    s->pos += n;
    return true;
}

static bool json_scan_scalar(json_scan_t *s)
{
    const uint8_t *span;
    size_t span_len;
    if (s->pos >= s->len) {
        return false;
    }
    uint8_t c = s->p[s->pos];
    if (c == '"') {
        return json_scan_string(s, &span, &span_len);
    }
    if (c == 't') {
        return json_scan_literal(s, "true");
    }
    if (c == 'f') {
        return json_scan_literal(s, "false");
    }
    if (c == 'n') {
        return json_scan_literal(s, "null");
    }
    return json_scan_number(s);
}

static bool keys_equal(const uint8_t *a, size_t a_len, const uint8_t *b,
                       size_t b_len);

/* Value: scalar, array, or nested object. mediaCaps in hello/pairing
 * is the one nested object in valid payloads; structure is still
 * bounded (depth, members, elements) and duplicate keys are invalid
 * JSON at every object level, decoded, matching the JS codec.
 * Field-level rules remain the caller's job (see header). */
#define JSON_MAX_DEPTH 8u
static lm_codec_err_t json_scan_value(json_scan_t *s, unsigned depth)
{
    if (depth > JSON_MAX_DEPTH || s->pos >= s->len) {
        return LM_CODEC_ERR_INVALID_JSON;
    }
    if (s->p[s->pos] == '[') {
        s->pos++;
        json_skip_ws(s);
        if (json_consume(s, ']')) {
            return LM_CODEC_OK;
        }
        size_t count = 0;
        for (;;) {
            json_skip_ws(s);
            lm_codec_err_t err = json_scan_value(s, depth + 1);
            if (err != LM_CODEC_OK) {
                return err;
            }
            count++;
            if (count > JSON_MAX_ARRAY_ELEMENTS) {
                return LM_CODEC_ERR_VALIDATION;
            }
            json_skip_ws(s);
            if (json_consume(s, ']')) {
                return LM_CODEC_OK;
            }
            if (!json_consume(s, ',')) {
                return LM_CODEC_ERR_INVALID_JSON;
            }
        }
    }
    if (s->p[s->pos] == '{') {
        s->pos++;
        const uint8_t *keys[JSON_MAX_MEMBERS];
        size_t key_lens[JSON_MAX_MEMBERS];
        size_t member_count = 0;
        json_skip_ws(s);
        if (json_consume(s, '}')) {
            return LM_CODEC_OK;
        }
        for (;;) {
            json_skip_ws(s);
            const uint8_t *key;
            size_t key_len;
            if (!json_scan_string(s, &key, &key_len)) {
                return LM_CODEC_ERR_INVALID_JSON;
            }
            if (member_count >= JSON_MAX_MEMBERS) {
                return LM_CODEC_ERR_VALIDATION;
            }
            for (size_t i = 0; i < member_count; i++) {
                if (keys_equal(keys[i], key_lens[i], key, key_len)) {
                    return LM_CODEC_ERR_INVALID_JSON; /* duplicate key */
                }
            }
            keys[member_count] = key;
            key_lens[member_count] = key_len;
            member_count++;
            json_skip_ws(s);
            if (!json_consume(s, ':')) {
                return LM_CODEC_ERR_INVALID_JSON;
            }
            json_skip_ws(s);
            lm_codec_err_t err = json_scan_value(s, depth + 1);
            if (err != LM_CODEC_OK) {
                return err;
            }
            json_skip_ws(s);
            if (json_consume(s, '}')) {
                return LM_CODEC_OK;
            }
            if (!json_consume(s, ',')) {
                return LM_CODEC_ERR_INVALID_JSON;
            }
        }
    }
    return json_scan_scalar(s) ? LM_CODEC_OK : LM_CODEC_ERR_INVALID_JSON;
}

/* Next decoded code unit of a raw key span, for duplicate detection.
 * Returns false at end of span. \uXXXX compares as its code unit and raw
 * characters as their code point; field names are ASCII, so this matches
 * the JS duplicate check for every key that could be a real field. */
static bool key_next(const uint8_t *span, size_t len, size_t *pos,
                     uint32_t *unit_out)
{
    if (*pos >= len) {
        return false;
    }
    uint8_t c = span[*pos];
    if (c == '\\' && *pos + 1 < len) {
        uint8_t esc = span[*pos + 1];
        *pos += 2;
        switch (esc) {
        case '"':
            *unit_out = '"';
            return true;
        case '\\':
            *unit_out = '\\';
            return true;
        case '/':
            *unit_out = '/';
            return true;
        case 'b':
            *unit_out = '\b';
            return true;
        case 'f':
            *unit_out = '\f';
            return true;
        case 'n':
            *unit_out = '\n';
            return true;
        case 'r':
            *unit_out = '\r';
            return true;
        case 't':
            *unit_out = '\t';
            return true;
        case 'u': {
            uint32_t v = 0;
            for (size_t k = 0; k < 4 && *pos < len; k++) {
                uint8_t h = span[*pos];
                v <<= 4;
                if (h >= '0' && h <= '9') {
                    v |= (uint32_t)(h - '0');
                } else if (h >= 'a' && h <= 'f') {
                    v |= (uint32_t)(h - 'a' + 10);
                } else {
                    v |= (uint32_t)(h - 'A' + 10);
                }
                (*pos)++;
            }
            *unit_out = v;
            return true;
        }
        default:
            *unit_out = esc;
            return true;
        }
    }
    if (c < 0x80u) {
        *pos += 1;
        *unit_out = c;
        return true;
    }
    /* Multi-byte UTF-8 (already validated): decode the code point. */
    uint32_t cp = 0;
    size_t extra = (c & 0xE0u) == 0xC0u ? 1 : (c & 0xF0u) == 0xE0u ? 2 : 3;
    cp = c & (extra == 1 ? 0x1Fu : extra == 2 ? 0x0Fu : 0x07u);
    for (size_t k = 1; k <= extra && *pos + k < len; k++) {
        cp = (cp << 6) | (uint32_t)(span[*pos + k] & 0x3Fu);
    }
    *pos += extra + 1;
    *unit_out = cp;
    return true;
}

static bool keys_equal(const uint8_t *a, size_t a_len, const uint8_t *b,
                       size_t b_len)
{
    size_t pa = 0;
    size_t pb = 0;
    for (;;) {
        uint32_t ua = 0;
        uint32_t ub = 0;
        bool ha = key_next(a, a_len, &pa, &ua);
        bool hb = key_next(b, b_len, &pb, &ub);
        if (!ha || !hb) {
            return ha == hb;
        }
        if (ua != ub) {
            return false;
        }
    }
}

static lm_codec_err_t check_control_payload(const uint8_t *payload,
                                            size_t payload_len)
{
    if (payload_len > LM_PROTOCOL_MAX_CONTROL_PAYLOAD_BYTES) {
        return LM_CODEC_ERR_PAYLOAD_TOO_LARGE;
    }
    if (!valid_utf8(payload, payload_len)) {
        return LM_CODEC_ERR_INVALID_UTF8;
    }
    json_scan_t s = {payload, payload_len, 0};
    const uint8_t *keys[JSON_MAX_MEMBERS];
    size_t key_lens[JSON_MAX_MEMBERS];
    size_t member_count = 0;

    json_skip_ws(&s);
    if (!json_consume(&s, '{')) {
        return LM_CODEC_ERR_INVALID_JSON;
    }
    json_skip_ws(&s);
    if (!json_consume(&s, '}')) {
        for (;;) {
            json_skip_ws(&s);
            const uint8_t *key;
            size_t key_len;
            if (!json_scan_string(&s, &key, &key_len)) {
                return LM_CODEC_ERR_INVALID_JSON;
            }
            if (member_count >= JSON_MAX_MEMBERS) {
                return LM_CODEC_ERR_VALIDATION;
            }
            for (size_t i = 0; i < member_count; i++) {
                if (keys_equal(keys[i], key_lens[i], key, key_len)) {
                    return LM_CODEC_ERR_INVALID_JSON; /* duplicate key */
                }
            }
            keys[member_count] = key;
            key_lens[member_count] = key_len;
            member_count++;
            json_skip_ws(&s);
            if (!json_consume(&s, ':')) {
                return LM_CODEC_ERR_INVALID_JSON;
            }
            json_skip_ws(&s);
            lm_codec_err_t err = json_scan_value(&s, 1);
            if (err != LM_CODEC_OK) {
                return err;
            }
            json_skip_ws(&s);
            if (json_consume(&s, '}')) {
                break;
            }
            if (!json_consume(&s, ',')) {
                return LM_CODEC_ERR_INVALID_JSON;
            }
        }
    }
    json_skip_ws(&s);
    return s.pos == s.len ? LM_CODEC_OK : LM_CODEC_ERR_INVALID_JSON;
}

static lm_codec_err_t check_payload(lm_msg_type_t type,
                                    const uint8_t *payload,
                                    size_t payload_len)
{
    if (type == LM_MSG_MEDIA_CHUNK) {
        uint32_t transfer_id;
        uint32_t chunk_index;
        const uint8_t *data;
        size_t data_len;
        return lm_codec_parse_media_chunk_payload(
            payload, payload_len, &transfer_id, &chunk_index, &data, &data_len);
    }
    if (type == LM_MSG_SEALED_FRAME) {
        if (payload_len <
            LM_PROTOCOL_MIN_SEALED_PLAINTEXT_BYTES + LM_PROTOCOL_GCM_TAG_BYTES) {
            return LM_CODEC_ERR_TRUNCATED;
        }
        if (payload_len >
            LM_PROTOCOL_MAX_SEALED_PLAINTEXT_BYTES + LM_PROTOCOL_GCM_TAG_BYTES) {
            return LM_CODEC_ERR_VALIDATION;
        }
        return LM_CODEC_OK;
    }
    return check_control_payload(payload, payload_len);
}

/* ------------------------------------------------------------ framing */

lm_codec_err_t lm_codec_encode(lm_msg_type_t type, uint8_t version,
                               uint8_t flags, uint32_t session_id,
                               uint32_t sequence, const uint8_t *payload,
                               size_t payload_len, uint8_t *out,
                               size_t out_cap, size_t *out_len)
{
    if (out_len != NULL) {
        *out_len = 0;
    }
    if (payload == NULL || out == NULL || out_len == NULL) {
        return LM_CODEC_ERR_INVALID_ARGUMENT;
    }
    if (!lm_protocol_is_known_type((uint16_t)type)) {
        return LM_CODEC_ERR_UNKNOWN_TYPE;
    }
    if (version == 0) {
        version = lm_codec_default_version(type);
    }
    lm_codec_err_t err = check_frame_version(type, version);
    if (err != LM_CODEC_OK) {
        return err;
    }
    err = check_flags(type, flags);
    if (err != LM_CODEC_OK) {
        return err;
    }
    err = check_session_and_sequence(type, session_id, sequence);
    if (err != LM_CODEC_OK) {
        return err;
    }
    err = check_payload(type, payload, payload_len);
    if (err != LM_CODEC_OK) {
        return err;
    }
    size_t frame_len = LM_PROTOCOL_FRAME_OVERHEAD_BYTES + payload_len;
    if (frame_len > LM_PROTOCOL_MAX_FRAME_BYTES) {
        return LM_CODEC_ERR_FRAME_TOO_LARGE;
    }
    if (out_cap < frame_len) {
        *out_len = frame_len;
        return LM_CODEC_ERR_BUFFER_TOO_SMALL;
    }
    out[OFF_MAGIC] = (uint8_t)(LM_PROTOCOL_MAGIC >> 8);
    out[OFF_MAGIC + 1] = (uint8_t)LM_PROTOCOL_MAGIC;
    out[OFF_VERSION] = version;
    out[OFF_TYPE] = (uint8_t)type;
    out[OFF_FLAGS] = flags;
    out[OFF_RESERVED] = 0;
    write_u32be(out + OFF_SESSION_ID, session_id);
    write_u32be(out + OFF_SEQUENCE, sequence);
    write_u32be(out + OFF_PAYLOAD_LENGTH, (uint32_t)payload_len);
    memcpy(out + LM_PROTOCOL_HEADER_BYTES, payload, payload_len);
    uint32_t crc = lm_crc32(out, frame_len - LM_PROTOCOL_CRC_BYTES);
    write_u32be(out + frame_len - LM_PROTOCOL_CRC_BYTES, crc);
    *out_len = frame_len;
    return LM_CODEC_OK;
}

lm_codec_err_t lm_codec_decode(const uint8_t *bytes, size_t len,
                               lm_frame_t *frame_out)
{
    if (bytes == NULL || frame_out == NULL) {
        return LM_CODEC_ERR_INVALID_ARGUMENT;
    }
    if (len > LM_PROTOCOL_MAX_FRAME_BYTES) {
        return LM_CODEC_ERR_FRAME_TOO_LARGE;
    }
    if (len < LM_PROTOCOL_FRAME_OVERHEAD_BYTES + 1u) {
        return LM_CODEC_ERR_TRUNCATED;
    }
    if (bytes[OFF_MAGIC] != (uint8_t)(LM_PROTOCOL_MAGIC >> 8) ||
        bytes[OFF_MAGIC + 1] != (uint8_t)LM_PROTOCOL_MAGIC) {
        return LM_CODEC_ERR_BAD_MAGIC;
    }
    uint8_t version = bytes[OFF_VERSION];
    lm_msg_type_t type = (lm_msg_type_t)bytes[OFF_TYPE];
    if (!lm_protocol_is_known_type((uint16_t)type)) {
        return LM_CODEC_ERR_UNKNOWN_TYPE;
    }
    /* Version-in-context before any payload parsing: rejects unknown
     * versions, version 2 bootstrap, and every version 1 session frame. */
    lm_codec_err_t err = check_frame_version(type, version);
    if (err != LM_CODEC_OK) {
        return err;
    }
    uint8_t flags = bytes[OFF_FLAGS];
    err = check_flags(type, flags);
    if (err != LM_CODEC_OK) {
        return err;
    }
    if (bytes[OFF_RESERVED] != 0) {
        return LM_CODEC_ERR_RESERVED_NONZERO;
    }
    uint32_t session_id = read_u32be(bytes + OFF_SESSION_ID);
    uint32_t sequence = read_u32be(bytes + OFF_SEQUENCE);
    uint32_t payload_len = read_u32be(bytes + OFF_PAYLOAD_LENGTH);
    uint64_t expected_len =
        (uint64_t)LM_PROTOCOL_FRAME_OVERHEAD_BYTES + payload_len;
    if (expected_len > LM_PROTOCOL_MAX_FRAME_BYTES) {
        return LM_CODEC_ERR_FRAME_TOO_LARGE;
    }
    if (len < expected_len) {
        return LM_CODEC_ERR_TRUNCATED;
    }
    if (len > expected_len) {
        return LM_CODEC_ERR_TRAILING_BYTES;
    }
    uint32_t expected_crc = read_u32be(bytes + len - LM_PROTOCOL_CRC_BYTES);
    uint32_t actual_crc = lm_crc32(bytes, len - LM_PROTOCOL_CRC_BYTES);
    if (actual_crc != expected_crc) {
        return LM_CODEC_ERR_CRC_MISMATCH;
    }
    err = check_session_and_sequence(type, session_id, sequence);
    if (err != LM_CODEC_OK) {
        return err;
    }
    const uint8_t *payload = bytes + LM_PROTOCOL_HEADER_BYTES;
    err = check_payload(type, payload, payload_len);
    if (err != LM_CODEC_OK) {
        return err;
    }
    frame_out->version = version;
    frame_out->type = type;
    frame_out->flags = flags;
    frame_out->session_id = session_id;
    frame_out->sequence = sequence;
    frame_out->payload = payload;
    frame_out->payload_len = payload_len;
    return LM_CODEC_OK;
}

static lm_codec_err_t check_version_list(const uint8_t *versions, size_t count)
{
    if (versions == NULL) {
        return LM_CODEC_ERR_INVALID_ARGUMENT;
    }
    if (count < 1 || count > 16) {
        return LM_CODEC_ERR_VALIDATION;
    }
    for (size_t i = 0; i < count; i++) {
        if (versions[i] < 1) {
            return LM_CODEC_ERR_VALIDATION;
        }
        if (i > 0 && versions[i] <= versions[i - 1]) {
            return LM_CODEC_ERR_VALIDATION; /* unique and ascending */
        }
    }
    return LM_CODEC_OK;
}

lm_codec_err_t lm_codec_negotiate_session_version(const uint8_t *local,
                                                  size_t local_count,
                                                  const uint8_t *remote,
                                                  size_t remote_count,
                                                  uint8_t *selected_out)
{
    if (selected_out == NULL) {
        return LM_CODEC_ERR_INVALID_ARGUMENT;
    }
    lm_codec_err_t err = check_version_list(local, local_count);
    if (err != LM_CODEC_OK) {
        return err;
    }
    err = check_version_list(remote, remote_count);
    if (err != LM_CODEC_OK) {
        return err;
    }
    bool local_has = false;
    bool remote_has = false;
    for (size_t i = 0; i < local_count; i++) {
        local_has = local_has || local[i] == LM_PROTOCOL_VERSION;
    }
    for (size_t i = 0; i < remote_count; i++) {
        remote_has = remote_has || remote[i] == LM_PROTOCOL_VERSION;
    }
    if (!local_has || !remote_has) {
        return LM_CODEC_ERR_UNSUPPORTED_VERSION; /* fail closed, no v1 */
    }
    *selected_out = (uint8_t)LM_PROTOCOL_VERSION;
    return LM_CODEC_OK;
}

/* -------------------------------------------------------- media chunk */

lm_codec_err_t lm_codec_build_media_chunk_payload(
    uint32_t transfer_id, uint32_t chunk_index, const uint8_t *data,
    size_t data_len, uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (out_len != NULL) {
        *out_len = 0;
    }
    if (data == NULL || out == NULL || out_len == NULL) {
        return LM_CODEC_ERR_INVALID_ARGUMENT;
    }
    if (transfer_id == 0 || chunk_index >= LM_PROTOCOL_MAX_CHUNKS_PER_TRANSFER) {
        return LM_CODEC_ERR_VALIDATION;
    }
    if (data_len < 1 || data_len > LM_PROTOCOL_MAX_CHUNK_DATA_BYTES) {
        return LM_CODEC_ERR_VALIDATION;
    }
    if (out_cap < 8 + data_len) {
        *out_len = 8 + data_len;
        return LM_CODEC_ERR_BUFFER_TOO_SMALL;
    }
    write_u32be(out, transfer_id);
    write_u32be(out + 4, chunk_index);
    memcpy(out + 8, data, data_len);
    *out_len = 8 + data_len;
    return LM_CODEC_OK;
}

lm_codec_err_t lm_codec_parse_media_chunk_payload(const uint8_t *payload,
                                                  size_t payload_len,
                                                  uint32_t *transfer_id_out,
                                                  uint32_t *chunk_index_out,
                                                  const uint8_t **data_out,
                                                  size_t *data_len_out)
{
    if (payload == NULL || transfer_id_out == NULL ||
        chunk_index_out == NULL || data_out == NULL || data_len_out == NULL) {
        return LM_CODEC_ERR_INVALID_ARGUMENT;
    }
    if (payload_len < 9) {
        return LM_CODEC_ERR_TRUNCATED;
    }
    if (payload_len - 8 > LM_PROTOCOL_MAX_CHUNK_DATA_BYTES) {
        return LM_CODEC_ERR_VALIDATION;
    }
    uint32_t transfer_id = read_u32be(payload);
    uint32_t chunk_index = read_u32be(payload + 4);
    if (transfer_id == 0 || chunk_index >= LM_PROTOCOL_MAX_CHUNKS_PER_TRANSFER) {
        return LM_CODEC_ERR_VALIDATION;
    }
    *transfer_id_out = transfer_id;
    *chunk_index_out = chunk_index;
    *data_out = payload + 8;
    *data_len_out = payload_len - 8;
    return LM_CODEC_OK;
}

/* ------------------------------------------------------- resume bitmap */

static lm_codec_err_t check_chunk_count(uint32_t chunk_count)
{
    return chunk_count >= 1 &&
                   chunk_count <= LM_PROTOCOL_MAX_CHUNKS_PER_TRANSFER
               ? LM_CODEC_OK
               : LM_CODEC_ERR_VALIDATION;
}

lm_codec_err_t lm_codec_encode_resume_bitmap(const uint32_t *received_indices,
                                             size_t received_count,
                                             uint32_t chunk_count,
                                             uint8_t *out, size_t out_cap,
                                             size_t *out_len)
{
    if (out_len != NULL) {
        *out_len = 0;
    }
    if (out == NULL || out_len == NULL ||
        (received_count > 0 && received_indices == NULL)) {
        return LM_CODEC_ERR_INVALID_ARGUMENT;
    }
    lm_codec_err_t err = check_chunk_count(chunk_count);
    if (err != LM_CODEC_OK) {
        return err;
    }
    size_t bitmap_len = (chunk_count + 7u) / 8u;
    if (out_cap < bitmap_len) {
        *out_len = bitmap_len;
        return LM_CODEC_ERR_BUFFER_TOO_SMALL;
    }
    memset(out, 0, bitmap_len);
    for (size_t i = 0; i < received_count; i++) {
        uint32_t index = received_indices[i];
        if (index >= chunk_count) {
            return LM_CODEC_ERR_VALIDATION;
        }
        out[index / 8u] |= (uint8_t)(1u << (index % 8u));
    }
    *out_len = bitmap_len;
    return LM_CODEC_OK;
}

lm_codec_err_t lm_codec_check_resume_bitmap(const uint8_t *bitmap,
                                            size_t bitmap_len,
                                            uint32_t chunk_count,
                                            uint32_t *next_expected_out)
{
    if (bitmap == NULL) {
        return LM_CODEC_ERR_INVALID_ARGUMENT;
    }
    lm_codec_err_t err = check_chunk_count(chunk_count);
    if (err != LM_CODEC_OK) {
        return err;
    }
    if (bitmap_len != (chunk_count + 7u) / 8u) {
        return LM_CODEC_ERR_VALIDATION;
    }
    uint32_t used_bits = chunk_count % 8u;
    if (used_bits != 0 &&
        (bitmap[bitmap_len - 1] >> used_bits) != 0) {
        return LM_CODEC_ERR_VALIDATION; /* padding bits must be zero */
    }
    if (next_expected_out != NULL) {
        uint32_t next = chunk_count;
        for (uint32_t i = 0; i < chunk_count; i++) {
            if ((bitmap[i / 8u] & (uint8_t)(1u << (i % 8u))) == 0) {
                next = i;
                break;
            }
        }
        *next_expected_out = next;
    }
    return LM_CODEC_OK;
}

/* ------------------------------------------------------------- replay */

const char *lm_replay_status_name(lm_replay_status_t status)
{
    switch (status) {
    case LM_REPLAY_ACCEPTED:
        return "accepted";
    case LM_REPLAY_DUPLICATE:
        return "replay";
    case LM_REPLAY_TOO_OLD:
        return "too_old";
    case LM_REPLAY_INVALID:
        return "invalid";
    case LM_REPLAY_JUMP_TOO_LARGE:
        return "jump_too_large";
    case LM_REPLAY_BAD_START:
        return "bad_start";
    case LM_REPLAY_WRONG_SESSION:
        return "wrong_session";
    }
    return "invalid";
}

void lm_replay_window_init(lm_replay_window_t *window, uint32_t session_id,
                           bool require_start_at_one)
{
    if (window == NULL) {
        return;
    }
    window->session_id = session_id;
    window->highest_accepted = 0;
    window->bitmap = 0;
    window->require_start_at_one = require_start_at_one;
}

lm_replay_status_t lm_replay_window_peek(const lm_replay_window_t *window,
                                         uint32_t sequence)
{
    if (window == NULL || sequence == 0) {
        return LM_REPLAY_INVALID;
    }
    if (window->highest_accepted == 0) {
        if (window->require_start_at_one && sequence != 1) {
            return LM_REPLAY_BAD_START;
        }
        return LM_REPLAY_ACCEPTED;
    }
    if (sequence > window->highest_accepted) {
        return sequence - window->highest_accepted > REPLAY_MAX_FORWARD_JUMP
                   ? LM_REPLAY_JUMP_TOO_LARGE
                   : LM_REPLAY_ACCEPTED;
    }
    uint32_t age = window->highest_accepted - sequence;
    if (age >= REPLAY_WINDOW_BITS) {
        return LM_REPLAY_TOO_OLD;
    }
    return (window->bitmap >> age) & 1u ? LM_REPLAY_DUPLICATE
                                        : LM_REPLAY_ACCEPTED;
}

lm_replay_status_t lm_replay_window_check(lm_replay_window_t *window,
                                          uint32_t sequence)
{
    lm_replay_status_t status = lm_replay_window_peek(window, sequence);
    if (status != LM_REPLAY_ACCEPTED) {
        return status; /* rejected sequences never mutate state */
    }
    if (window->highest_accepted == 0 || sequence > window->highest_accepted) {
        uint32_t shift = window->highest_accepted == 0
                             ? REPLAY_WINDOW_BITS
                             : sequence - window->highest_accepted;
        window->bitmap =
            shift >= REPLAY_WINDOW_BITS ? 1u : (window->bitmap << shift) | 1u;
        window->highest_accepted = sequence;
    } else {
        window->bitmap |= (uint64_t)1 << (window->highest_accepted - sequence);
    }
    return LM_REPLAY_ACCEPTED;
}

lm_replay_status_t lm_replay_window_check_frame(lm_replay_window_t *window,
                                                uint32_t session_id,
                                                uint32_t sequence)
{
    if (window == NULL) {
        return LM_REPLAY_INVALID;
    }
    if (session_id != window->session_id) {
        return LM_REPLAY_WRONG_SESSION;
    }
    return lm_replay_window_check(window, sequence);
}

/* ---------------------------------------------------- streaming decode */

void lm_frame_decoder_init(lm_frame_decoder_t *decoder)
{
    if (decoder != NULL) {
        decoder->buffered_len = 0;
        decoder->poisoned = false;
    }
}

void lm_frame_decoder_reset(lm_frame_decoder_t *decoder)
{
    lm_frame_decoder_init(decoder);
}

static lm_codec_err_t decoder_poison(lm_frame_decoder_t *decoder,
                                     lm_codec_err_t err)
{
    decoder->poisoned = true;
    decoder->buffered_len = 0;
    return err;
}

/* Deliver every complete frame currently buffered. Returns an error
 * (poisoning the decoder) or LM_CODEC_OK with a partial remainder. */
static lm_codec_err_t decoder_drain(lm_frame_decoder_t *decoder,
                                    lm_frame_callback_t callback, void *ctx)
{
    for (;;) {
        size_t available = decoder->buffered_len;
        if (available >= 2 &&
            (decoder->buffer[OFF_MAGIC] !=
                 (uint8_t)(LM_PROTOCOL_MAGIC >> 8) ||
             decoder->buffer[OFF_MAGIC + 1] != (uint8_t)LM_PROTOCOL_MAGIC)) {
            return decoder_poison(decoder, LM_CODEC_ERR_BAD_MAGIC);
        }
        if (available < LM_PROTOCOL_HEADER_BYTES) {
            return LM_CODEC_OK;
        }
        uint32_t payload_len =
            read_u32be(decoder->buffer + OFF_PAYLOAD_LENGTH);
        uint64_t frame_len =
            (uint64_t)LM_PROTOCOL_FRAME_OVERHEAD_BYTES + payload_len;
        if (frame_len > LM_PROTOCOL_MAX_FRAME_BYTES) {
            /* Fail as soon as the header arrives, not after buffering
             * the whole claim. */
            return decoder_poison(decoder, LM_CODEC_ERR_FRAME_TOO_LARGE);
        }
        if (available < frame_len) {
            return LM_CODEC_OK;
        }
        lm_frame_t frame;
        lm_codec_err_t err =
            lm_codec_decode(decoder->buffer, (size_t)frame_len, &frame);
        if (err != LM_CODEC_OK) {
            return decoder_poison(decoder, err);
        }
        callback(ctx, &frame);
        size_t remainder = available - (size_t)frame_len;
        memmove(decoder->buffer, decoder->buffer + frame_len, remainder);
        decoder->buffered_len = remainder;
    }
}

lm_codec_err_t lm_frame_decoder_push(lm_frame_decoder_t *decoder,
                                     const uint8_t *chunk, size_t chunk_len,
                                     lm_frame_callback_t callback, void *ctx)
{
    if (decoder == NULL || callback == NULL ||
        (chunk_len > 0 && chunk == NULL)) {
        return LM_CODEC_ERR_INVALID_ARGUMENT;
    }
    if (decoder->poisoned) {
        return LM_CODEC_ERR_DECODER_POISONED;
    }
    if (chunk_len > STREAM_PUSH_MAX_BYTES) {
        return decoder_poison(decoder, LM_CODEC_ERR_FRAME_TOO_LARGE);
    }
    size_t offset = 0;
    for (;;) {
        size_t space = LM_PROTOCOL_MAX_FRAME_BYTES - decoder->buffered_len;
        size_t take = chunk_len - offset;
        if (take > space) {
            take = space;
        }
        if (take > 0) {
            memcpy(decoder->buffer + decoder->buffered_len, chunk + offset,
                   take);
            decoder->buffered_len += take;
            offset += take;
        }
        lm_codec_err_t err = decoder_drain(decoder, callback, ctx);
        if (err != LM_CODEC_OK) {
            return err;
        }
        if (offset >= chunk_len) {
            return LM_CODEC_OK;
        }
        /* Buffer was full and drain made room (a full buffer always
         * holds a complete frame or an oversize header, handled above),
         * so the next iteration copies more. */
    }
}

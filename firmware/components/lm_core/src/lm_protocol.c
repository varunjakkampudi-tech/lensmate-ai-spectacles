#include "lm_protocol.h"

#include <stdio.h>
#include <string.h>

#include "lm_json_validate.h"

/*
 * Glasses-side protocol v2 wiring. See lm_protocol.h for the contract.
 * No allocation and no logging: payloads and key material never leave
 * through a side channel, and every failure path zeroizes the session
 * and handshake material before the SESSION_ENDED event fires.
 */

/* ------------------------------------------------------------ utilities */

static bool time_reached(uint32_t now_ms, uint32_t deadline_ms)
{
    /* Wraparound-safe for intervals below 2^31 ms. */
    return (int32_t)(now_ms - deadline_ms) >= 0;
}

static bool all_zero(const uint8_t *bytes, size_t len)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= bytes[i];
    }
    return acc == 0;
}

const char *lm_protocol_state_name(lm_protocol_state_t state)
{
    switch (state) {
    case LM_PROTOCOL_STATE_IDLE: return "idle";
    case LM_PROTOCOL_STATE_BOOTSTRAP: return "bootstrap";
    case LM_PROTOCOL_STATE_PAIRING: return "pairing";
    case LM_PROTOCOL_STATE_AUTH: return "auth";
    case LM_PROTOCOL_STATE_AWAITING_CONFIRMATION:
        return "awaiting_confirmation";
    case LM_PROTOCOL_STATE_AWAITING_SESSION_READY:
        return "awaiting_session_ready";
    case LM_PROTOCOL_STATE_READY: return "ready";
    case LM_PROTOCOL_STATE_TEARDOWN: return "teardown";
    }
    return "unknown";
}

const char *lm_protocol_end_reason_name(lm_protocol_end_reason_t reason)
{
    switch (reason) {
    case LM_PROTOCOL_END_LINK_DOWN: return "link_down";
    case LM_PROTOCOL_END_TRANSPORT_ERROR: return "transport_error";
    case LM_PROTOCOL_END_PEER_DISCONNECT: return "peer_disconnect";
    case LM_PROTOCOL_END_PEER_ERROR: return "peer_error";
    case LM_PROTOCOL_END_LOCAL_DISCONNECT: return "local_disconnect";
    case LM_PROTOCOL_END_PROTOCOL_VIOLATION: return "protocol_violation";
    case LM_PROTOCOL_END_AUTH_FAILED: return "auth_failed";
    case LM_PROTOCOL_END_REPLAY: return "replay";
    case LM_PROTOCOL_END_PAIRING_REJECTED: return "pairing_rejected";
    case LM_PROTOCOL_END_PAIRING_WINDOW: return "pairing_window";
    case LM_PROTOCOL_END_TIMEOUT: return "timeout";
    }
    return "unknown";
}

/* ------------------------------------------------- validated-JSON fields */
/*
 * Field extraction for payloads that have already passed
 * lm_json_validate_payload(): a flat JSON object with no duplicate
 * keys. The extractor still parses defensively (bounded, escape-aware,
 * exact-integer numbers) because "validated" must never become an
 * excuse for an unbounded scan. Escaped key spellings (e.g. a unicode
 * escape for one letter) decode before comparison, matching the
 * validator.
 */

typedef struct {
    const uint8_t *ptr;
    size_t len;
    char kind; /* 's' string, 'n' number, 'b' bool, 'a' array, 'o' object */
} json_value_t;

static void json_skip_ws(const uint8_t *p, size_t len, size_t *pos)
{
    while (*pos < len &&
           (p[*pos] == ' ' || p[*pos] == '\t' || p[*pos] == '\n' ||
            p[*pos] == '\r')) {
        (*pos)++;
    }
}

/* Decode one JSON string at *pos (pointing at '"') into out when out
 * is non-NULL. Only ASCII results are accepted for our fields: any
 * escape decoding above 0x7F, or a control character, fails. Returns
 * false on malformed input. Advances *pos past the closing quote. */
static bool json_parse_string(const uint8_t *p, size_t len, size_t *pos,
                              char *out, size_t out_cap, size_t *out_len)
{
    if (*pos >= len || p[*pos] != '"') {
        return false;
    }
    (*pos)++;
    size_t written = 0;
    while (*pos < len) {
        uint8_t c = p[(*pos)++];
        if (c == '"') {
            if (out != NULL) {
                if (written >= out_cap) {
                    return false;
                }
                out[written] = '\0';
            }
            if (out_len != NULL) {
                *out_len = written;
            }
            return true;
        }
        uint32_t decoded;
        if (c == '\\') {
            if (*pos >= len) {
                return false;
            }
            uint8_t esc = p[(*pos)++];
            switch (esc) {
            case '"': decoded = '"'; break;
            case '\\': decoded = '\\'; break;
            case '/': decoded = '/'; break;
            case 'b': decoded = '\b'; break;
            case 'f': decoded = '\f'; break;
            case 'n': decoded = '\n'; break;
            case 'r': decoded = '\r'; break;
            case 't': decoded = '\t'; break;
            case 'u': {
                if (*pos + 4 > len) {
                    return false;
                }
                uint32_t cp = 0;
                for (int i = 0; i < 4; i++) {
                    uint8_t h = p[(*pos)++];
                    cp <<= 4;
                    if (h >= '0' && h <= '9') {
                        cp |= (uint32_t)(h - '0');
                    } else if (h >= 'a' && h <= 'f') {
                        cp |= (uint32_t)(h - 'a' + 10);
                    } else if (h >= 'A' && h <= 'F') {
                        cp |= (uint32_t)(h - 'A' + 10);
                    } else {
                        return false;
                    }
                }
                decoded = cp;
                break;
            }
            default: return false;
            }
        } else {
            decoded = c;
        }
        if (decoded > 0x7Fu || decoded < 0x20u) {
            return false; /* our fields are plain ASCII, no controls */
        }
        if (out != NULL) {
            if (written + 1 >= out_cap) {
                return false;
            }
            out[written] = (char)decoded;
        }
        written++;
    }
    return false;
}

/* Skip one JSON value at *pos, recording its span and kind. Nesting
 * is depth-bounded; the validator has already strictly validated the
 * one nested object (mediaCaps), this is defence in depth. Field
 * lookup is top-level only, so nested caps fields can never shadow
 * a top-level field. */
static bool json_skip_value(const uint8_t *p, size_t len, size_t *pos,
                            json_value_t *value_out)
{
    json_skip_ws(p, len, pos);
    if (*pos >= len) {
        return false;
    }
    size_t start = *pos;
    uint8_t c = p[*pos];
    char kind;
    if (c == '"') {
        kind = 's';
        if (!json_parse_string(p, len, pos, NULL, 0, NULL)) {
            return false;
        }
    } else if (c == '{' || c == '[') {
        kind = c == '{' ? 'o' : 'a';
        int depth = 0;
        bool in_string = false;
        bool escaped = false;
        while (*pos < len) {
            uint8_t ch = p[(*pos)++];
            if (in_string) {
                if (escaped) {
                    escaped = false;
                } else if (ch == '\\') {
                    escaped = true;
                } else if (ch == '"') {
                    in_string = false;
                }
                continue;
            }
            if (ch == '"') {
                in_string = true;
            } else if (ch == '{' || ch == '[') {
                if (++depth > 32) {
                    return false;
                }
            } else if (ch == '}' || ch == ']') {
                if (--depth == 0) {
                    break;
                }
                if (depth < 0) {
                    return false;
                }
            }
        }
        if (depth != 0 || in_string) {
            return false;
        }
    } else if (c == 't' || c == 'f') {
        kind = 'b';
        const char *word = c == 't' ? "true" : "false";
        size_t word_len = strlen(word);
        if (*pos + word_len > len ||
            memcmp(p + *pos, word, word_len) != 0) {
            return false;
        }
        *pos += word_len;
    } else if (c == '-' || (c >= '0' && c <= '9')) {
        kind = 'n';
        while (*pos < len) {
            uint8_t ch = p[*pos];
            if ((ch >= '0' && ch <= '9') || ch == '-' || ch == '+' ||
                ch == '.' || ch == 'e' || ch == 'E') {
                (*pos)++;
            } else {
                break;
            }
        }
    } else {
        return false; /* null and anything else: not in our payloads */
    }
    if (value_out != NULL) {
        value_out->ptr = p + start;
        value_out->len = *pos - start;
        value_out->kind = kind;
    }
    return true;
}

static bool json_find_field(const uint8_t *payload, size_t payload_len,
                            const char *key, json_value_t *value_out)
{
    size_t pos = 0;
    json_skip_ws(payload, payload_len, &pos);
    if (pos >= payload_len || payload[pos] != '{') {
        return false;
    }
    pos++;
    json_skip_ws(payload, payload_len, &pos);
    if (pos < payload_len && payload[pos] == '}') {
        return false;
    }
    while (pos < payload_len) {
        char member_key[48];
        json_skip_ws(payload, payload_len, &pos);
        if (!json_parse_string(payload, payload_len, &pos, member_key,
                               sizeof(member_key), NULL)) {
            return false;
        }
        json_skip_ws(payload, payload_len, &pos);
        if (pos >= payload_len || payload[pos] != ':') {
            return false;
        }
        pos++;
        json_value_t value;
        if (!json_skip_value(payload, payload_len, &pos, &value)) {
            return false;
        }
        if (strcmp(member_key, key) == 0) {
            *value_out = value;
            return true;
        }
        json_skip_ws(payload, payload_len, &pos);
        if (pos < payload_len && payload[pos] == ',') {
            pos++;
            continue;
        }
        return false; /* '}' without the key, or malformed */
    }
    return false;
}

static bool json_field_string(const uint8_t *payload, size_t payload_len,
                              const char *key, char *out, size_t out_cap)
{
    json_value_t value;
    if (!json_find_field(payload, payload_len, key, &value) ||
        value.kind != 's') {
        return false;
    }
    size_t pos = 0;
    return json_parse_string(value.ptr, value.len, &pos, out, out_cap,
                             NULL) &&
           pos == value.len;
}

static bool json_field_bool(const uint8_t *payload, size_t payload_len,
                            const char *key, bool *out)
{
    json_value_t value;
    if (!json_find_field(payload, payload_len, key, &value) ||
        value.kind != 'b') {
        return false;
    }
    *out = value.ptr[0] == 't';
    return true;
}

/*
 * Exact unsigned-integer extraction. The validator accepts spellings
 * like 1.0 and 1e2 for integer fields, so parse the decimal exactly:
 * collect mantissa digits, apply the exponent as a power-of-ten shift,
 * reject anything that is not an exact non-negative integer in u64.
 * No floating point anywhere near a sessionId or a size limit.
 */
static bool json_field_u64(const uint8_t *payload, size_t payload_len,
                           const char *key, uint64_t *out)
{
    json_value_t value;
    if (!json_find_field(payload, payload_len, key, &value) ||
        value.kind != 'n') {
        return false;
    }
    const uint8_t *p = value.ptr;
    size_t len = value.len;
    size_t pos = 0;
    bool negative = false;
    if (pos < len && p[pos] == '-') {
        negative = true;
        pos++;
    }
    char digits[40];
    size_t digit_count = 0;
    size_t frac_digits = 0;
    bool seen_dot = false;
    bool any_digit = false;
    while (pos < len) {
        uint8_t c = p[pos];
        if (c >= '0' && c <= '9') {
            any_digit = true;
            if (digit_count >= sizeof(digits)) {
                return false;
            }
            digits[digit_count++] = (char)c;
            if (seen_dot) {
                frac_digits++;
            }
            pos++;
        } else if (c == '.' && !seen_dot) {
            seen_dot = true;
            pos++;
        } else {
            break;
        }
    }
    if (!any_digit) {
        return false;
    }
    int64_t exponent = 0;
    if (pos < len && (p[pos] == 'e' || p[pos] == 'E')) {
        pos++;
        bool exp_negative = false;
        if (pos < len && (p[pos] == '+' || p[pos] == '-')) {
            exp_negative = p[pos] == '-';
            pos++;
        }
        bool any_exp_digit = false;
        while (pos < len && p[pos] >= '0' && p[pos] <= '9') {
            any_exp_digit = true;
            exponent = exponent * 10 + (p[pos] - '0');
            if (exponent > 1000) {
                return false;
            }
            pos++;
        }
        if (!any_exp_digit) {
            return false;
        }
        if (exp_negative) {
            exponent = -exponent;
        }
    }
    if (pos != len) {
        return false;
    }
    /* Strip leading zeros; an all-zero mantissa is exactly 0. */
    size_t first = 0;
    while (first < digit_count && digits[first] == '0') {
        first++;
    }
    if (first == digit_count) {
        *out = 0;
        return true; /* -0 is 0, as the validator treats it */
    }
    if (negative) {
        return false;
    }
    int64_t shift = exponent - (int64_t)frac_digits;
    size_t significant = digit_count - first;
    if (shift < 0) {
        /* Exact only if the mantissa ends in enough zeros. */
        size_t need = (size_t)(-shift);
        if (need >= significant) {
            return false;
        }
        for (size_t i = 0; i < need; i++) {
            if (digits[digit_count - 1 - i] != '0') {
                return false;
            }
        }
        significant -= need;
        shift = 0;
    }
    if (significant + (size_t)shift > 20) {
        return false; /* cannot fit u64 */
    }
    uint64_t result = 0;
    for (size_t i = 0; i < significant; i++) {
        uint64_t digit = (uint64_t)(digits[first + i] - '0');
        if (result > (UINT64_MAX - digit) / 10u) {
            return false;
        }
        result = result * 10u + digit;
    }
    for (int64_t i = 0; i < shift; i++) {
        if (result > UINT64_MAX / 10u) {
            return false;
        }
        result *= 10u;
    }
    *out = result;
    return true;
}

static bool json_field_u32(const uint8_t *payload, size_t payload_len,
                           const char *key, uint32_t *out)
{
    uint64_t value = 0;
    if (!json_field_u64(payload, payload_len, key, &value) ||
        value > UINT32_MAX) {
        return false;
    }
    *out = (uint32_t)value;
    return true;
}

static int hex_nibble(uint8_t c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1; /* wire hex is lowercase only (validator enforces) */
}

/* Decode a lowercase-hex string field into exactly out_len bytes. */
static bool json_field_hex(const uint8_t *payload, size_t payload_len,
                           const char *key, uint8_t *out, size_t out_len)
{
    char hex[2 * LM_PROTOCOL_SIGNATURE_BYTES + 1];
    if (out_len > LM_PROTOCOL_SIGNATURE_BYTES) {
        return false;
    }
    if (!json_field_string(payload, payload_len, key, hex, sizeof(hex))) {
        return false;
    }
    if (strlen(hex) != out_len * 2) {
        return false;
    }
    for (size_t i = 0; i < out_len; i++) {
        int hi = hex_nibble((uint8_t)hex[2 * i]);
        int lo = hex_nibble((uint8_t)hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

/* ------------------------------------------------------- JSON building */
/* Payloads are built into proto->scratch and validated with
 * lm_json_validate_payload() before encoding, so a config string that
 * would produce invalid JSON fails closed instead of reaching the
 * wire. Config strings are additionally validated at init. */

typedef struct {
    char *buf;
    size_t cap;
    size_t len;
    bool ok;
} json_builder_t;

static void jb_raw(json_builder_t *jb, const char *text)
{
    size_t text_len = strlen(text);
    if (!jb->ok || jb->len + text_len >= jb->cap) {
        jb->ok = false;
        return;
    }
    memcpy(jb->buf + jb->len, text, text_len);
    jb->len += text_len;
    jb->buf[jb->len] = '\0';
}

static void jb_u32(json_builder_t *jb, uint32_t value)
{
    char tmp[16];
    (void)snprintf(tmp, sizeof(tmp), "%lu", (unsigned long)value);
    jb_raw(jb, tmp);
}

static void jb_u64(json_builder_t *jb, uint64_t value)
{
    char tmp[24];
    (void)snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)value);
    jb_raw(jb, tmp);
}

static void jb_hex(json_builder_t *jb, const uint8_t *bytes, size_t len)
{
    static const char k_hex[] = "0123456789abcdef";
    if (!jb->ok || jb->len + len * 2 >= jb->cap) {
        jb->ok = false;
        return;
    }
    for (size_t i = 0; i < len; i++) {
        jb->buf[jb->len++] = k_hex[bytes[i] >> 4];
        jb->buf[jb->len++] = k_hex[bytes[i] & 0x0Fu];
    }
    jb->buf[jb->len] = '\0';
}

static void jb_capabilities(json_builder_t *jb,
                            const lm_protocol_config_t *config)
{
    jb_raw(jb, "[");
    for (size_t i = 0; i < config->capability_count; i++) {
        if (i > 0) {
            jb_raw(jb, ",");
        }
        jb_raw(jb, "\"");
        jb_raw(jb, config->capabilities[i]);
        jb_raw(jb, "\"");
    }
    jb_raw(jb, "]");
}

/* Canonical mediaCaps JSON: version, photo, video, audio; offers in
 * preference order; codec first, then cap fields in schema order.
 * Config caps were validated at init and the built payload is
 * JSON-validated before encoding, so an invalid caps struct fails
 * closed instead of reaching the wire. */
static void jb_media_offer(json_builder_t *jb,
                           const lm_media_offer_t *offer)
{
    jb_raw(jb, "{\"codec\":\"");
    const char *name = lm_media_codec_name(offer->codec);
    jb_raw(jb, name != NULL ? name : "");
    jb_raw(jb, "\"");
    switch (offer->codec) {
    case LM_MEDIA_CODEC_JPEG:
    case LM_MEDIA_CODEC_PNG:
        jb_raw(jb, ",\"maxWidth\":");
        jb_u32(jb, offer->max_width);
        jb_raw(jb, ",\"maxHeight\":");
        jb_u32(jb, offer->max_height);
        jb_raw(jb, ",\"maxBytes\":");
        jb_u32(jb, offer->max_bytes);
        break;
    case LM_MEDIA_CODEC_MP4:
        jb_raw(jb, ",\"maxWidth\":");
        jb_u32(jb, offer->max_width);
        jb_raw(jb, ",\"maxHeight\":");
        jb_u32(jb, offer->max_height);
        jb_raw(jb, ",\"maxFps\":");
        jb_u32(jb, offer->max_fps);
        jb_raw(jb, ",\"maxDurationMs\":");
        jb_u32(jb, offer->max_duration_ms);
        jb_raw(jb, ",\"maxBitrateBps\":");
        jb_u32(jb, offer->max_bitrate_bps);
        jb_raw(jb, ",\"maxBytes\":");
        jb_u32(jb, offer->max_bytes);
        break;
    case LM_MEDIA_CODEC_OPUS:
        jb_raw(jb, ",\"sampleRateHz\":");
        jb_u32(jb, offer->sample_rate_hz);
        jb_raw(jb, ",\"channels\":");
        jb_u32(jb, offer->channels);
        jb_raw(jb, ",\"bitrateBps\":");
        jb_u32(jb, offer->bitrate_bps);
        break;
    case LM_MEDIA_CODEC_PCM_WAV:
        jb_raw(jb, ",\"sampleRateHz\":");
        jb_u32(jb, offer->sample_rate_hz);
        jb_raw(jb, ",\"channels\":");
        jb_u32(jb, offer->channels);
        jb_raw(jb, ",\"bitsPerSample\":");
        jb_u32(jb, offer->bits_per_sample);
        break;
    default:
        jb->ok = false;
        break;
    }
    jb_raw(jb, "}");
}

static void jb_media_caps(json_builder_t *jb, const lm_media_caps_t *caps)
{
    jb_raw(jb, "{\"version\":");
    jb_u32(jb, caps->version);
    const struct {
        const char *name;
        const lm_media_offer_t *offers;
        size_t count;
    } kinds[] = {
        {"photo", caps->photo, caps->photo_count},
        {"video", caps->video, caps->video_count},
        {"audio", caps->audio, caps->audio_count},
    };
    for (size_t k = 0; k < sizeof(kinds) / sizeof(kinds[0]); k++) {
        if (kinds[k].count == 0) {
            continue; /* absent kind, never an empty array */
        }
        jb_raw(jb, ",\"");
        jb_raw(jb, kinds[k].name);
        jb_raw(jb, "\":[");
        for (size_t i = 0; i < kinds[k].count; i++) {
            if (i > 0) {
                jb_raw(jb, ",");
            }
            jb_media_offer(jb, &kinds[k].offers[i]);
        }
        jb_raw(jb, "]");
    }
    jb_raw(jb, "}");
}

static void build_hello_request(const lm_protocol_config_t *config,
                                json_builder_t *jb)
{
    jb_raw(jb, "{\"deviceId\":\"");
    jb_raw(jb, config->device_id);
    jb_raw(jb, "\",\"supportedVersions\":[1,2],\"capabilities\":");
    jb_capabilities(jb, config);
    jb_raw(jb, ",\"firmwareVersion\":\"");
    jb_raw(jb, config->firmware_version);
    jb_raw(jb, "\",\"hardwareRevision\":\"");
    jb_raw(jb, config->hardware_revision);
    jb_raw(jb, "\",\"mediaCaps\":");
    jb_media_caps(jb, &config->local_media_caps);
    jb_raw(jb, "}");
}

static void build_pairing_request(const lm_protocol_config_t *config,
                                  const uint8_t local_fingerprint[32],
                                  json_builder_t *jb)
{
    jb_raw(jb, "{\"deviceId\":\"");
    jb_raw(jb, config->device_id);
    jb_raw(jb, "\",\"publicKeyHex\":\"");
    jb_hex(jb, config->local_public, LM_PROTOCOL_IDENTITY_PUBLIC_KEY_BYTES);
    jb_raw(jb, "\",\"fingerprintHex\":\"");
    jb_hex(jb, local_fingerprint, LM_PROTOCOL_FINGERPRINT_BYTES);
    jb_raw(jb, "\",\"keyAlgorithm\":\"ed25519\",\"pairingMethod\":\"");
    jb_raw(jb, config->pairing_method);
    jb_raw(jb, "\",\"requestedCapabilities\":");
    jb_capabilities(jb, config);
    jb_raw(jb, ",\"mediaCaps\":");
    jb_media_caps(jb, &config->local_media_caps);
    jb_raw(jb, "}");
}

static void build_auth_challenge(const lm_auth_challenge_params_t *challenge,
                                 json_builder_t *jb)
{
    jb_raw(jb, "{\"challengeId\":");
    jb_u32(jb, challenge->challenge_id);
    jb_raw(jb, ",\"nonceHex\":\"");
    jb_hex(jb, challenge->nonce, LM_PROTOCOL_AUTH_NONCE_BYTES);
    jb_raw(jb, "\",\"expiresInMs\":");
    jb_u32(jb, challenge->expires_in_ms);
    jb_raw(jb, ",\"keyAlgorithm\":\"ed25519\",\"ephemeralPublicKeyHex\":\"");
    jb_hex(jb, challenge->ephemeral_public,
           LM_PROTOCOL_EPHEMERAL_PUBLIC_KEY_BYTES);
    jb_raw(jb, "\",\"ephemeralKeyAlgorithm\":\"x25519\"}");
}

static void build_auth_response(const lm_auth_response_params_t *response,
                                json_builder_t *jb)
{
    jb_raw(jb, "{\"challengeId\":");
    jb_u32(jb, response->challenge_id);
    jb_raw(jb, ",\"signatureHex\":\"");
    jb_hex(jb, response->signature, LM_PROTOCOL_SIGNATURE_BYTES);
    jb_raw(jb, "\",\"keyAlgorithm\":\"ed25519\",\"ephemeralPublicKeyHex\":\"");
    jb_hex(jb, response->ephemeral_public,
           LM_PROTOCOL_EPHEMERAL_PUBLIC_KEY_BYTES);
    jb_raw(jb, "\",\"ephemeralKeyAlgorithm\":\"x25519\"}");
}

/* ------------------------------------------------------------ events */

static void emit_event(lm_protocol_t *proto,
                       const lm_protocol_event_t *event)
{
    if (proto->config.on_event == NULL) {
        return;
    }
    bool was_in_callback = proto->in_callback;
    proto->in_callback = true;
    proto->config.on_event(proto->config.event_ctx, event);
    proto->in_callback = was_in_callback;
}

static void base_event(const lm_protocol_t *proto,
                       lm_protocol_event_type_t type,
                       lm_protocol_event_t *event)
{
    memset(event, 0, sizeof(*event));
    event->type = type;
    event->state = proto->state;
    event->session_id = proto->session_id;
    event->codec_err = LM_CODEC_OK;
    event->session_err = LM_SESSION_OK;
    event->replay_status = LM_REPLAY_ACCEPTED;
    memcpy(event->peer_public, proto->peer_public,
           sizeof(event->peer_public));
    memcpy(event->peer_fingerprint, proto->peer_fingerprint,
           sizeof(event->peer_fingerprint));
}

static void set_session_ready_asserted(lm_protocol_t *proto, bool ready)
{
    if (proto->session_ready_asserted == ready) {
        return;
    }
    proto->session_ready_asserted = ready;
    if (proto->config.transport.set_session_ready != NULL) {
        proto->config.transport.set_session_ready(
            proto->config.transport.ctx, ready);
    }
}

static void close_pairing_window(lm_protocol_t *proto, bool notify)
{
    if (!proto->pairing_window_open) {
        return;
    }
    proto->pairing_window_open = false;
    proto->pairing_window_deadline_ms = 0;
    if (notify) {
        lm_protocol_event_t event;
        base_event(proto, LM_PROTOCOL_EVENT_PAIRING_WINDOW_CLOSED, &event);
        emit_event(proto, &event);
    }
}

/*
 * Fatal teardown of the current attempt/session. Keys and buffers are
 * zeroized and session_ready deasserted before SESSION_ENDED fires, so
 * an app reacting to the event can never observe a half-live session.
 * The pairing window is closed before the event too, so a window the
 * app opens from inside the callback is not closed underneath it.
 */
static void teardown(lm_protocol_t *proto,
                     lm_protocol_end_reason_t reason,
                     bool request_disconnect)
{
    bool was_active = proto->state != LM_PROTOCOL_STATE_IDLE &&
                      proto->state != LM_PROTOCOL_STATE_TEARDOWN;
    uint32_t session_id = proto->session_id;

    if (proto->handshake_active) {
        lm_handshake_abort(&proto->handshake);
        proto->handshake_active = false;
    }
    if (proto->session_established) {
        lm_session_close(&proto->session);
        proto->session_established = false;
    }
    lm_secure_zero(proto->scratch, sizeof(proto->scratch));
    lm_secure_zero(proto->wire, sizeof(proto->wire));
    lm_secure_zero(proto->inner, sizeof(proto->inner));
    set_session_ready_asserted(proto, false);
    close_pairing_window(proto, true);

    proto->state = proto->link_up ? LM_PROTOCOL_STATE_TEARDOWN
                                  : LM_PROTOCOL_STATE_IDLE;
    proto->session_id = 0;
    proto->peer_known = false;
    lm_secure_zero(proto->peer_public, sizeof(proto->peer_public));
    lm_secure_zero(proto->peer_fingerprint,
                   sizeof(proto->peer_fingerprint));
    proto->pairing_flow = false;
    proto->pairing_confirmed = false;
    proto->pairing_phone_confirmation_received = false;
    proto->pairing_repeat_requests_accepted = 0;
    proto->pairing_code_presented_ms = 0;
    proto->pairing_last_repeat_ms = 0;
    memset(&proto->peer_media_caps, 0, sizeof(proto->peer_media_caps));
    proto->media_negotiated = false;
    memset(&proto->media_negotiation, 0, sizeof(proto->media_negotiation));
    memset(&proto->media_negotiation_error, 0,
           sizeof(proto->media_negotiation_error));
    proto->challenge_issued = false;
    proto->negotiated_max_frame_bytes = 0;
    proto->negotiated_max_chunk_bytes = 0;
    proto->heartbeat_interval_ms = 0;

    if (was_active) {
        lm_protocol_event_t event;
        base_event(proto, LM_PROTOCOL_EVENT_SESSION_ENDED, &event);
        event.session_id = session_id;
        event.end_reason = reason;
        event.codec_err = proto->last_codec_err;
        event.session_err = proto->last_session_err;
        event.replay_status = proto->last_replay_status;
        emit_event(proto, &event);
    }
    if (request_disconnect && proto->link_up &&
        proto->config.transport.disconnect != NULL) {
        /* Best effort: the session is already dead locally whether or
         * not the radio acknowledges the drop. A synchronous
         * link-down from this call lands in TEARDOWN and is a no-op. */
        (void)proto->config.transport.disconnect(
            proto->config.transport.ctx);
    }
}

/* Teardown with a mapped return code for the calling entry point. */
static lm_err_t fail(lm_protocol_t *proto,
                     lm_protocol_end_reason_t reason, lm_err_t result)
{
    teardown(proto, reason, true);
    return result;
}

static lm_protocol_end_reason_t reason_for_session_err(
    lm_session_err_t err)
{
    switch (err) {
    case LM_SESSION_ERR_AUTH_FAILED:
    case LM_SESSION_ERR_KEY_AGREEMENT:
        return LM_PROTOCOL_END_AUTH_FAILED;
    case LM_SESSION_ERR_REPLAY:
        return LM_PROTOCOL_END_REPLAY;
    default:
        return LM_PROTOCOL_END_PROTOCOL_VIOLATION;
    }
}

static lm_err_t result_for_session_err(lm_session_err_t err)
{
    switch (err) {
    case LM_SESSION_ERR_AUTH_FAILED:
    case LM_SESSION_ERR_KEY_AGREEMENT:
    case LM_SESSION_ERR_REPLAY:
    case LM_SESSION_ERR_WRONG_SESSION:
        return LM_ERR_AUTH_FAILED;
    case LM_SESSION_ERR_NOT_SUPPORTED:
        return LM_ERR_NOT_SUPPORTED;
    case LM_SESSION_ERR_CRYPTO:
        return LM_ERR_HW;
    default:
        return LM_ERR_INVALID;
    }
}

/* ------------------------------------------------------------- sending */

/*
 * Encode and send one plaintext bootstrap/auth/error/disconnect frame
 * from the payload already built in scratch (payload_len bytes).
 * Validates the payload first: this layer never emits a frame its own
 * validator would reject. Transport failure is fatal to the attempt.
 */
static lm_err_t send_plaintext(lm_protocol_t *proto, lm_msg_type_t type,
                               uint8_t version, uint32_t session_id,
                               size_t payload_len)
{
    lm_codec_err_t codec_err = lm_json_validate_payload(
        type, proto->scratch, payload_len, NULL);
    if (codec_err != LM_CODEC_OK) {
        proto->last_codec_err = codec_err;
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    size_t wire_len = 0;
    codec_err = lm_codec_encode(type, version, 0, session_id,
                                proto->next_plaintext_sequence,
                                proto->scratch, payload_len, proto->wire,
                                sizeof(proto->wire), &wire_len);
    if (codec_err != LM_CODEC_OK) {
        proto->last_codec_err = codec_err;
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    if (proto->negotiated_max_frame_bytes != 0 &&
        wire_len > proto->negotiated_max_frame_bytes) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    lm_err_t err = proto->config.transport.send_frame(
        proto->config.transport.ctx, LM_BLE_CHANNEL_CONTROL, proto->wire,
        wire_len);
    if (err != LM_OK) {
        return fail(proto, LM_PROTOCOL_END_TRANSPORT_ERROR, err);
    }
    proto->next_plaintext_sequence++;
    return LM_OK;
}

/* Best-effort pre-session error hint before a teardown we initiate.
 * Never reveals more than the typed code and a generic message. */
static void send_error_hint(lm_protocol_t *proto, const char *code,
                            const char *message)
{
    json_builder_t jb = {(char *)proto->scratch, sizeof(proto->scratch),
                         0, true};
    jb_raw(&jb, "{\"code\":\"");
    jb_raw(&jb, code);
    jb_raw(&jb, "\",\"message\":\"");
    jb_raw(&jb, message);
    jb_raw(&jb, "\",\"retryable\":false}");
    if (!jb.ok) {
        return;
    }
    /* Inline encode+send without send_plaintext's teardown: the
     * caller is already tearing down. */
    size_t wire_len = 0;
    uint8_t version = proto->session_id != 0 ? LM_PROTOCOL_VERSION
                                             : LM_PROTOCOL_BOOTSTRAP_VERSION;
    if (lm_codec_encode(LM_MSG_ERROR, version, 0, proto->session_id,
                        proto->next_plaintext_sequence, proto->scratch,
                        jb.len, proto->wire, sizeof(proto->wire),
                        &wire_len) == LM_CODEC_OK) {
        (void)proto->config.transport.send_frame(
            proto->config.transport.ctx, LM_BLE_CHANNEL_CONTROL,
            proto->wire, wire_len);
        proto->next_plaintext_sequence++;
    }
}

/*
 * Seal and send one inner session frame. Caller has already checked
 * READY and the negotiated size limits (the session sequence is
 * consumed by sealing, so a size refusal must happen before this).
 * Transport failure tears the session down: the consumed sequence
 * must never be reused under the same keys.
 */
static lm_err_t send_sealed(lm_protocol_t *proto, lm_msg_type_t type,
                            uint8_t flags, const uint8_t *payload,
                            size_t payload_len)
{
    size_t wire_len = 0;
    lm_session_err_t session_err = lm_session_seal_inner(
        &proto->session, type, flags, payload, payload_len, proto->scratch,
        sizeof(proto->scratch), proto->wire, sizeof(proto->wire),
        &wire_len);
    if (session_err != LM_SESSION_OK) {
        proto->last_session_err = session_err;
        if (session_err == LM_SESSION_ERR_VALIDATION ||
            session_err == LM_SESSION_ERR_BUFFER_TOO_SMALL) {
            /* Caller-side payload problem; the sequence was not
             * consumed, the session is unharmed. */
            return LM_ERR_INVALID;
        }
        return fail(proto, reason_for_session_err(session_err),
                    result_for_session_err(session_err));
    }
    lm_ble_channel_t channel = type == LM_MSG_MEDIA_CHUNK
                                   ? LM_BLE_CHANNEL_BULK
                                   : LM_BLE_CHANNEL_CONTROL;
    lm_err_t err = proto->config.transport.send_frame(
        proto->config.transport.ctx, channel, proto->wire, wire_len);
    if (err != LM_OK) {
        return fail(proto, LM_PROTOCOL_END_TRANSPORT_ERROR, err);
    }
    return LM_OK;
}

/* ------------------------------------------------------------ lifecycle */

static bool crypto_ops_complete(const lm_crypto_ops_t *ops)
{
    return ops != NULL && ops->sha256 != NULL &&
           ops->hkdf_sha256 != NULL && ops->aes256_gcm_seal != NULL &&
           ops->aes256_gcm_open != NULL &&
           ops->x25519_public_from_private != NULL &&
           ops->x25519_shared != NULL && ops->ed25519_sign != NULL &&
           ops->ed25519_verify != NULL && ops->random != NULL;
}

static lm_err_t radio_send_frame(void *ctx, lm_ble_channel_t channel,
                                 const uint8_t *frame, size_t len)
{
    (void)ctx;
    return lm_radio_send_frame(channel, frame, len);
}

static lm_err_t radio_disconnect(void *ctx)
{
    (void)ctx;
    return lm_radio_disconnect();
}

static void radio_set_session_ready(void *ctx, bool ready)
{
    (void)ctx;
    lm_radio_set_session_ready(ready);
}

lm_protocol_transport_ops_t lm_protocol_radio_transport_ops(void)
{
    lm_protocol_transport_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.ctx = NULL;
    ops.send_frame = radio_send_frame;
    ops.disconnect = radio_disconnect;
    ops.set_session_ready = radio_set_session_ready;
    return ops;
}

lm_err_t lm_protocol_init(lm_protocol_t *proto,
                          const lm_protocol_config_t *config)
{
    if (proto == NULL || config == NULL) {
        return LM_ERR_INVALID;
    }
    memset(proto, 0, sizeof(*proto));
    proto->state = LM_PROTOCOL_STATE_IDLE;
    proto->last_codec_err = LM_CODEC_OK;
    proto->last_session_err = LM_SESSION_OK;
    proto->last_replay_status = LM_REPLAY_ACCEPTED;

    if (!crypto_ops_complete(config->crypto_ops) ||
        config->transport.send_frame == NULL ||
        config->identity.load_seed == NULL || config->device_id == NULL ||
        config->firmware_version == NULL ||
        config->hardware_revision == NULL ||
        config->pairing_method == NULL ||
        config->capability_count > LM_PROTOCOL_MAX_CAPABILITIES ||
        (config->capability_count > 0 && config->capabilities == NULL) ||
        all_zero(config->local_public, sizeof(config->local_public)) ||
        (config->has_peer &&
         (all_zero(config->peer_public, sizeof(config->peer_public)) ||
          memcmp(config->peer_public, config->local_public,
                 sizeof(config->peer_public)) == 0)) ||
        (config->challenge_expires_ms != 0 &&
         (config->challenge_expires_ms < 1000 ||
          config->challenge_expires_ms > 60000)) ||
        config->max_session_frames >
            LM_PROTOCOL_MAX_SESSION_FRAMES_PER_DIRECTION ||
        lm_media_caps_validate(&config->local_media_caps) != LM_OK ||
        lm_media_caps_kind_mask(&config->local_media_caps) == 0 ||
        (strcmp(config->pairing_method, "ble_oob") != 0 &&
         strcmp(config->pairing_method, "qr_code") != 0 &&
         strcmp(config->pairing_method, "numeric_comparison") != 0)) {
        return LM_ERR_INVALID;
    }
    for (size_t i = 0; i < config->capability_count; i++) {
        if (config->capabilities[i] == NULL) {
            return LM_ERR_INVALID;
        }
    }

    proto->config = *config;
    if (proto->config.auth_timeout_ms == 0) {
        proto->config.auth_timeout_ms =
            LM_PROTOCOL_DEFAULT_AUTH_TIMEOUT_MS;
    }
    if (proto->config.challenge_expires_ms == 0) {
        proto->config.challenge_expires_ms =
            LM_PROTOCOL_DEFAULT_CHALLENGE_EXPIRES_MS;
    }

    /* Prove the identity strings produce schema-valid bootstrap
     * payloads now, not mid-handshake on the wire. */
    uint8_t local_fingerprint[LM_PROTOCOL_FINGERPRINT_BYTES];
    lm_session_err_t session_err = lm_session_fingerprint(
        config->crypto_ops, config->local_public, local_fingerprint);
    if (session_err != LM_SESSION_OK) {
        proto->last_session_err = session_err;
        return result_for_session_err(session_err);
    }
    json_builder_t jb = {(char *)proto->scratch, sizeof(proto->scratch),
                         0, true};
    build_hello_request(config, &jb);
    if (!jb.ok ||
        lm_json_validate_payload(LM_MSG_HELLO_REQUEST, proto->scratch,
                                 jb.len, NULL) != LM_CODEC_OK) {
        return LM_ERR_INVALID;
    }
    jb.len = 0;
    jb.ok = true;
    build_pairing_request(config, local_fingerprint, &jb);
    if (!jb.ok ||
        lm_json_validate_payload(LM_MSG_PAIRING_REQUEST, proto->scratch,
                                 jb.len, NULL) != LM_CODEC_OK) {
        return LM_ERR_INVALID;
    }
    lm_secure_zero(proto->scratch, sizeof(proto->scratch));
    return LM_OK;
}

lm_err_t lm_protocol_set_peer_identity(
    lm_protocol_t *proto, bool has_peer,
    const uint8_t peer_public[LM_PROTOCOL_IDENTITY_PUBLIC_KEY_BYTES])
{
    if (proto == NULL ||
        (proto->state != LM_PROTOCOL_STATE_IDLE &&
         proto->state != LM_PROTOCOL_STATE_TEARDOWN) ||
        (has_peer && (peer_public == NULL ||
                      all_zero(peer_public,
                               LM_PROTOCOL_IDENTITY_PUBLIC_KEY_BYTES) ||
                      memcmp(peer_public, proto->config.local_public,
                             LM_PROTOCOL_IDENTITY_PUBLIC_KEY_BYTES) ==
                          0))) {
        return LM_ERR_INVALID;
    }
    proto->config.has_peer = has_peer;
    if (has_peer) {
        memcpy(proto->config.peer_public, peer_public,
               sizeof(proto->config.peer_public));
    } else {
        lm_secure_zero(proto->config.peer_public,
                       sizeof(proto->config.peer_public));
    }
    return LM_OK;
}

lm_protocol_state_t lm_protocol_state(const lm_protocol_t *proto)
{
    return proto == NULL ? LM_PROTOCOL_STATE_IDLE : proto->state;
}

bool lm_protocol_session_ready(const lm_protocol_t *proto)
{
    return proto != NULL && proto->state == LM_PROTOCOL_STATE_READY;
}

bool lm_protocol_pairing_window_open(const lm_protocol_t *proto)
{
    return proto != NULL && proto->pairing_window_open;
}

uint32_t lm_protocol_session_id(const lm_protocol_t *proto)
{
    return proto == NULL ? 0 : proto->session_id;
}

bool lm_protocol_media_negotiation(
    const lm_protocol_t *proto, lm_media_negotiation_result_t *out)
{
    if (out == NULL) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    if (proto == NULL || !proto->media_negotiated) {
        return false;
    }
    *out = proto->media_negotiation;
    return true;
}

lm_err_t lm_protocol_open_pairing_window(lm_protocol_t *proto,
                                         uint32_t now_ms,
                                         uint32_t duration_ms)
{
    if (proto == NULL || duration_ms == 0 || proto->in_callback ||
        proto->pairing_window_open ||
        (proto->state != LM_PROTOCOL_STATE_IDLE &&
         proto->state != LM_PROTOCOL_STATE_TEARDOWN &&
         proto->state != LM_PROTOCOL_STATE_BOOTSTRAP)) {
        return LM_ERR_INVALID;
    }
    proto->last_now_ms = now_ms;
    proto->pairing_window_open = true;
    proto->pairing_window_deadline_ms = now_ms + duration_ms;
    lm_protocol_event_t event;
    base_event(proto, LM_PROTOCOL_EVENT_PAIRING_WINDOW_OPENED, &event);
    emit_event(proto, &event);
    return LM_OK;
}

void lm_protocol_close_pairing_window(lm_protocol_t *proto)
{
    if (proto == NULL) {
        return;
    }
    /* Closing the window mid-pairing aborts the pairing attempt: the
     * owner gesture that opened it is gone. */
    if (proto->pairing_flow && !proto->pairing_confirmed &&
        proto->state != LM_PROTOCOL_STATE_IDLE &&
        proto->state != LM_PROTOCOL_STATE_TEARDOWN) {
        teardown(proto, LM_PROTOCOL_END_PAIRING_WINDOW, true);
        return;
    }
    close_pairing_window(proto, true);
}

/* ------------------------------------------------------- handshake steps */

static lm_err_t begin_handshake(lm_protocol_t *proto)
{
    lm_handshake_begin_params_t params = {
        .ops = proto->config.crypto_ops,
        .role = LM_ROLE_GLASSES,
        .session_id = proto->session_id,
        .local_identity_public = proto->config.local_public,
        .peer_identity_public = proto->peer_public,
        .expected_peer_fingerprint = proto->peer_fingerprint,
    };
    lm_session_err_t err = lm_handshake_begin(&proto->handshake, &params);
    if (err != LM_SESSION_OK) {
        proto->last_session_err = err;
        return fail(proto, reason_for_session_err(err),
                    result_for_session_err(err));
    }
    proto->handshake_active = true;
    return LM_OK;
}

/* Issue our auth challenge. In the pairing flow this is deliberately
 * withheld until owner confirmation, so mutual auth (and key
 * derivation) cannot complete before the owner compares codes. */
static lm_err_t issue_challenge(lm_protocol_t *proto, uint32_t now_ms)
{
    lm_auth_challenge_params_t challenge;
    lm_session_err_t err = lm_handshake_create_challenge(
        &proto->handshake, proto->config.challenge_expires_ms, &challenge);
    if (err != LM_SESSION_OK) {
        proto->last_session_err = err;
        return fail(proto, reason_for_session_err(err),
                    result_for_session_err(err));
    }
    json_builder_t jb = {(char *)proto->scratch, sizeof(proto->scratch),
                         0, true};
    build_auth_challenge(&challenge, &jb);
    lm_secure_zero(&challenge, sizeof(challenge));
    if (!jb.ok) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    proto->challenge_issued = true;
    proto->challenge_deadline_ms =
        now_ms + proto->config.challenge_expires_ms;
    return send_plaintext(proto, LM_MSG_AUTH_CHALLENGE,
                          LM_PROTOCOL_VERSION, proto->session_id, jb.len);
}

lm_err_t lm_protocol_confirm_pairing(lm_protocol_t *proto, bool accept,
                                     uint32_t now_ms)
{
    if (proto == NULL ||
        proto->state != LM_PROTOCOL_STATE_AWAITING_CONFIRMATION) {
        return LM_ERR_INVALID;
    }
    proto->last_now_ms = now_ms;
    if (!accept) {
        send_error_hint(proto, "pairing_rejected",
                        "pairing not confirmed");
        return fail(proto, LM_PROTOCOL_END_PAIRING_REJECTED,
                    LM_ERR_AUTH_FAILED);
    }
    if (!proto->pairing_window_open ||
        time_reached(now_ms, proto->pairing_window_deadline_ms)) {
        send_error_hint(proto, "pairing_rejected",
                        "pairing window expired");
        return fail(proto, LM_PROTOCOL_END_PAIRING_WINDOW,
                    LM_ERR_AUTH_FAILED);
    }
    if (!proto->pairing_phone_confirmation_received) {
        /* The physical glasses accept alone never completes pairing:
         * without the phone-side owner decision for this exact
         * attempt the dual gate cannot have been satisfied. */
        send_error_hint(proto, "pairing_rejected",
                        "pairing not confirmed");
        return fail(proto, LM_PROTOCOL_END_PAIRING_REJECTED,
                    LM_ERR_AUTH_FAILED);
    }
    proto->pairing_confirmed = true;
    close_pairing_window(proto, true); /* consumed: single attempt */
    proto->state = LM_PROTOCOL_STATE_AUTH;
    return issue_challenge(proto, now_ms);
}

/* --------------------------------------------------------- inbound steps */

static lm_err_t handle_hello_response(lm_protocol_t *proto,
                                      const lm_frame_t *frame,
                                      uint32_t now_ms)
{
    uint32_t selected = 0;
    uint32_t max_frame = 0;
    uint32_t max_chunk = 0;
    bool pairing_required = false;
    if (!json_field_u32(frame->payload, frame->payload_len,
                        "selectedVersion", &selected) ||
        selected != LM_PROTOCOL_VERSION ||
        !json_field_bool(frame->payload, frame->payload_len,
                         "pairingRequired", &pairing_required) ||
        !json_field_u32(frame->payload, frame->payload_len,
                        "maxFrameBytes", &max_frame) ||
        !json_field_u32(frame->payload, frame->payload_len,
                        "maxChunkBytes", &max_chunk)) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    proto->negotiated_max_frame_bytes =
        max_frame < LM_PROTOCOL_MAX_FRAME_BYTES
            ? max_frame
            : LM_PROTOCOL_MAX_FRAME_BYTES;
    proto->negotiated_max_chunk_bytes =
        max_chunk < LM_PROTOCOL_MAX_CHUNK_DATA_BYTES
            ? max_chunk
            : LM_PROTOCOL_MAX_CHUNK_DATA_BYTES;

    /* Media caps on the wire: negotiate now, before pairing/auth.
     * Glasses-offered kinds, glasses preference order, so both peers
     * compute the identical selection. Any failure -- unknown,
     * duplicate, irrelevant, or out-of-bounds caps (already refused
     * by JSON validation), no common codec, or a below-floor
     * intersection -- tears the attempt down. No silent downgrade,
     * no partial selection. */
    if (lm_json_extract_media_caps(LM_MSG_HELLO_RESPONSE, frame->payload,
                                   frame->payload_len,
                                   &proto->peer_media_caps,
                                   NULL) != LM_CODEC_OK) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    {
        lm_media_negotiation_request_t request;
        memset(&request, 0, sizeof(request));
        request.kind_mask =
            lm_media_caps_kind_mask(&proto->config.local_media_caps);
        lm_err_t negotiate_err = lm_media_negotiate(
            &proto->config.local_media_caps, &proto->peer_media_caps,
            &request, &proto->media_negotiation,
            &proto->media_negotiation_error);
        if (negotiate_err != LM_OK) {
            send_error_hint(proto, "protocol_violation",
                            "media negotiation failed");
            return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                        negotiate_err);
        }
        proto->media_negotiated = true;
    }

    if (!pairing_required) {
        if (!proto->config.has_peer) {
            /* The phone believes we are paired; we hold no pinned
             * identity for it. Never invent trust: refuse. */
            send_error_hint(proto, "unauthenticated",
                            "pairing required");
            return fail(proto, LM_PROTOCOL_END_AUTH_FAILED,
                        LM_ERR_AUTH_FAILED);
        }
        close_pairing_window(proto, true); /* not needed this attempt */
        memcpy(proto->peer_public, proto->config.peer_public,
               sizeof(proto->peer_public));
        lm_session_err_t err = lm_session_fingerprint(
            proto->config.crypto_ops, proto->peer_public,
            proto->peer_fingerprint);
        if (err != LM_SESSION_OK) {
            proto->last_session_err = err;
            return fail(proto, reason_for_session_err(err),
                        result_for_session_err(err));
        }
        proto->peer_known = true;
        proto->state = LM_PROTOCOL_STATE_AUTH;
        /* SessionId arrives in the phone's first auth_challenge
         * header (already-paired flow); the handshake begins then. */
        (void)now_ms;
        return LM_OK;
    }

    if (!proto->pairing_window_open ||
        time_reached(now_ms, proto->pairing_window_deadline_ms)) {
        send_error_hint(proto, "pairing_rejected",
                        "pairing window closed");
        return fail(proto, LM_PROTOCOL_END_PAIRING_WINDOW,
                    LM_ERR_AUTH_FAILED);
    }
    uint8_t local_fingerprint[LM_PROTOCOL_FINGERPRINT_BYTES];
    lm_session_err_t err = lm_session_fingerprint(
        proto->config.crypto_ops, proto->config.local_public,
        local_fingerprint);
    if (err != LM_SESSION_OK) {
        proto->last_session_err = err;
        return fail(proto, reason_for_session_err(err),
                    result_for_session_err(err));
    }
    json_builder_t jb = {(char *)proto->scratch, sizeof(proto->scratch),
                         0, true};
    build_pairing_request(&proto->config, local_fingerprint, &jb);
    if (!jb.ok) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    proto->pairing_flow = true;
    proto->state = LM_PROTOCOL_STATE_PAIRING;
    return send_plaintext(proto, LM_MSG_PAIRING_REQUEST,
                          LM_PROTOCOL_BOOTSTRAP_VERSION, 0, jb.len);
}

static lm_err_t handle_pairing_response(lm_protocol_t *proto,
                                        const lm_frame_t *frame,
                                        uint32_t now_ms)
{
    bool accepted = false;
    uint32_t session_id = 0;
    if (!json_field_bool(frame->payload, frame->payload_len, "accepted",
                         &accepted) ||
        !json_field_u32(frame->payload, frame->payload_len, "sessionId",
                        &session_id)) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    if (!accepted) {
        return fail(proto, LM_PROTOCOL_END_PAIRING_REJECTED,
                    LM_ERR_AUTH_FAILED);
    }
    char key_algorithm[32];
    uint8_t peer_public[LM_PROTOCOL_IDENTITY_PUBLIC_KEY_BYTES];
    uint8_t peer_fingerprint[LM_PROTOCOL_FINGERPRINT_BYTES];
    if (session_id == 0 ||
        !json_field_string(frame->payload, frame->payload_len,
                           "keyAlgorithm", key_algorithm,
                           sizeof(key_algorithm)) ||
        strcmp(key_algorithm, "ed25519") != 0 ||
        !json_field_hex(frame->payload, frame->payload_len,
                        "phonePublicKeyHex", peer_public,
                        sizeof(peer_public)) ||
        !json_field_hex(frame->payload, frame->payload_len,
                        "phoneFingerprintHex", peer_fingerprint,
                        sizeof(peer_fingerprint)) ||
        all_zero(peer_public, sizeof(peer_public)) ||
        memcmp(peer_public, proto->config.local_public,
               sizeof(peer_public)) == 0) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    /* The fingerprint must actually be the hash of the public key;
     * a mismatched pair is a substitution attempt, not a pairing. */
    uint8_t computed[LM_PROTOCOL_FINGERPRINT_BYTES];
    lm_session_err_t err = lm_session_fingerprint(
        proto->config.crypto_ops, peer_public, computed);
    if (err != LM_SESSION_OK) {
        proto->last_session_err = err;
        return fail(proto, reason_for_session_err(err),
                    result_for_session_err(err));
    }
    if (memcmp(computed, peer_fingerprint, sizeof(computed)) != 0) {
        return fail(proto, LM_PROTOCOL_END_AUTH_FAILED,
                    LM_ERR_AUTH_FAILED);
    }
    /* Caps must not change mid-attempt: the accepted pairing caps
     * must exactly repeat the hello caps already negotiated (offer
     * order included). A change is a downgrade/substitution attempt. */
    {
        lm_media_caps_t pairing_caps;
        if (lm_json_extract_media_caps(LM_MSG_PAIRING_RESPONSE,
                                       frame->payload,
                                       frame->payload_len, &pairing_caps,
                                       NULL) != LM_CODEC_OK ||
            !proto->media_negotiated ||
            !lm_media_caps_equal(&pairing_caps,
                                 &proto->peer_media_caps)) {
            return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                        LM_ERR_INVALID);
        }
    }
    if (!proto->pairing_window_open ||
        time_reached(now_ms, proto->pairing_window_deadline_ms)) {
        return fail(proto, LM_PROTOCOL_END_PAIRING_WINDOW,
                    LM_ERR_AUTH_FAILED);
    }
    memcpy(proto->peer_public, peer_public, sizeof(proto->peer_public));
    memcpy(proto->peer_fingerprint, peer_fingerprint,
           sizeof(proto->peer_fingerprint));
    proto->peer_known = true;
    proto->session_id = session_id;
    proto->state = LM_PROTOCOL_STATE_AUTH;
    /* Handshake (fresh ephemeral) begins now; the phone challenges
     * first, we answer, the owner confirms the pairing code, and only
     * then do we challenge back. The peer identity is not pinned
     * anywhere durable until SESSION_READY. */
    return begin_handshake(proto);
}

static bool constant_time_equal(const uint8_t *a, const uint8_t *b,
                                size_t len)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

/*
 * Phone-side owner decision (pairing_confirmation, bootstrap v1,
 * header sessionId 0). Fail closed on every check, in order:
 * duplicate (one per attempt; a verbatim replay already died in the
 * plaintext replay window, a re-sequenced copy dies here), live
 * attempt state, pairing-window and whole-auth deadlines, exact
 * binding to this attempt's session / both fingerprints / both
 * ephemerals, and the domain-separated attempt digest recomputed
 * from the claimed values (which must already equal the live ones).
 * Any failure tears the attempt down -- there is no "ignore and let
 * the owner retry inside the same window" path a prober could ride.
 * confirmed=false is an explicit owner rejection: the event is
 * delivered so the caller can abort/delete the bond, then the
 * attempt is torn down here regardless of what the caller does.
 * confirmed=true only records the phone side; our auth challenge
 * stays withheld until the caller's dual gate (physical glasses
 * accept + this decision) calls lm_protocol_confirm_pairing(true).
 * The 8-digit code is never on the wire and never checked here.
 */
static lm_err_t handle_pairing_confirmation(lm_protocol_t *proto,
                                            const lm_frame_t *frame,
                                            uint32_t now_ms)
{
    if (proto->pairing_phone_confirmation_received) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    if (!proto->pairing_flow || proto->pairing_confirmed ||
        !proto->handshake_active ||
        !proto->handshake.peer_ephemeral_pinned ||
        !proto->handshake.responded) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    /* Decided 2026-12-18: first pairing gets the full 60 s window
     * for owner code comparison; the 10 s auth timeout applies to
     * already-paired reconnect auth only. */
    uint32_t auth_deadline_ms = proto->pairing_window_deadline_ms;
    if (!proto->pairing_window_open ||
        time_reached(now_ms, proto->pairing_window_deadline_ms) ||
        time_reached(now_ms, auth_deadline_ms)) {
        send_error_hint(proto, "pairing_rejected",
                        "pairing window expired");
        return fail(proto, LM_PROTOCOL_END_PAIRING_WINDOW,
                    LM_ERR_AUTH_FAILED);
    }

    bool confirmed = false;
    uint32_t session_id = 0;
    uint32_t expires_in_ms = 0;
    uint8_t glasses_fingerprint[LM_PROTOCOL_FINGERPRINT_BYTES];
    uint8_t phone_fingerprint[LM_PROTOCOL_FINGERPRINT_BYTES];
    uint8_t glasses_ephemeral[LM_PROTOCOL_EPHEMERAL_PUBLIC_KEY_BYTES];
    uint8_t phone_ephemeral[LM_PROTOCOL_EPHEMERAL_PUBLIC_KEY_BYTES];
    uint8_t attempt_digest[LM_PROTOCOL_PAIRING_CONFIRMATION_ATTEMPT_DIGEST_BYTES];
    if (!json_field_bool(frame->payload, frame->payload_len, "confirmed",
                         &confirmed) ||
        !json_field_u32(frame->payload, frame->payload_len, "sessionId",
                        &session_id) ||
        !json_field_hex(frame->payload, frame->payload_len,
                        "glassesFingerprintHex", glasses_fingerprint,
                        sizeof(glasses_fingerprint)) ||
        !json_field_hex(frame->payload, frame->payload_len,
                        "phoneFingerprintHex", phone_fingerprint,
                        sizeof(phone_fingerprint)) ||
        !json_field_hex(frame->payload, frame->payload_len,
                        "glassesEphemeralPublicKeyHex", glasses_ephemeral,
                        sizeof(glasses_ephemeral)) ||
        !json_field_hex(frame->payload, frame->payload_len,
                        "phoneEphemeralPublicKeyHex", phone_ephemeral,
                        sizeof(phone_ephemeral)) ||
        !json_field_u32(frame->payload, frame->payload_len, "expiresInMs",
                        &expires_in_ms) ||
        !json_field_hex(frame->payload, frame->payload_len,
                        "attemptDigestHex", attempt_digest,
                        sizeof(attempt_digest))) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    /* Exact attempt binding. The handshake holds the glasses (local)
     * and phone (peer) values pinned for this attempt; anything else
     * is a wrong-attempt / substituted-identity decision. */
    if (session_id != proto->session_id ||
        expires_in_ms <
            LM_PROTOCOL_PAIRING_CONFIRMATION_MIN_EXPIRES_IN_MS ||
        expires_in_ms >
            LM_PROTOCOL_PAIRING_CONFIRMATION_MAX_EXPIRES_IN_MS ||
        !constant_time_equal(glasses_fingerprint,
                             proto->handshake.local_fingerprint,
                             sizeof(glasses_fingerprint)) ||
        !constant_time_equal(phone_fingerprint,
                             proto->handshake.peer_fingerprint,
                             sizeof(phone_fingerprint)) ||
        !constant_time_equal(glasses_ephemeral,
                             proto->handshake.local_ephemeral_public,
                             sizeof(glasses_ephemeral)) ||
        !constant_time_equal(phone_ephemeral,
                             proto->handshake.peer_ephemeral_public,
                             sizeof(phone_ephemeral))) {
        return fail(proto, LM_PROTOCOL_END_AUTH_FAILED,
                    LM_ERR_AUTH_FAILED);
    }

    /* Attempt digest: SHA-256(domain || confirmed u8 || sessionId
     * u32 BE || expiresInMs u32 BE || glassesFingerprint ||
     * phoneFingerprint || glassesEphemeral || phoneEphemeral).
     * Mirrors buildPairingConfirmationDigestInput in codec.mjs. */
    uint8_t digest_input[sizeof(LM_PROTOCOL_PAIRING_CONFIRMATION_DOMAIN) -
                         1 + 1 + 4 + 4 +
                         2 * LM_PROTOCOL_FINGERPRINT_BYTES +
                         2 * LM_PROTOCOL_EPHEMERAL_PUBLIC_KEY_BYTES];
    uint8_t *p = digest_input;
    size_t domain_len = sizeof(LM_PROTOCOL_PAIRING_CONFIRMATION_DOMAIN) - 1;
    memcpy(p, LM_PROTOCOL_PAIRING_CONFIRMATION_DOMAIN, domain_len);
    p += domain_len;
    *p++ = confirmed ? 1u : 0u;
    *p++ = (uint8_t)(session_id >> 24);
    *p++ = (uint8_t)(session_id >> 16);
    *p++ = (uint8_t)(session_id >> 8);
    *p++ = (uint8_t)session_id;
    *p++ = (uint8_t)(expires_in_ms >> 24);
    *p++ = (uint8_t)(expires_in_ms >> 16);
    *p++ = (uint8_t)(expires_in_ms >> 8);
    *p++ = (uint8_t)expires_in_ms;
    memcpy(p, glasses_fingerprint, sizeof(glasses_fingerprint));
    p += sizeof(glasses_fingerprint);
    memcpy(p, phone_fingerprint, sizeof(phone_fingerprint));
    p += sizeof(phone_fingerprint);
    memcpy(p, glasses_ephemeral, sizeof(glasses_ephemeral));
    p += sizeof(glasses_ephemeral);
    memcpy(p, phone_ephemeral, sizeof(phone_ephemeral));
    p += sizeof(phone_ephemeral);
    uint8_t computed_digest[LM_PROTOCOL_PAIRING_CONFIRMATION_ATTEMPT_DIGEST_BYTES];
    lm_err_t sha_err = proto->config.crypto_ops->sha256(
        proto->config.crypto_ops->ctx, digest_input,
        (size_t)(p - digest_input), computed_digest);
    lm_secure_zero(digest_input, sizeof(digest_input));
    if (sha_err != LM_OK) {
        return fail(proto, LM_PROTOCOL_END_AUTH_FAILED, sha_err);
    }
    bool digest_ok = constant_time_equal(
        computed_digest, attempt_digest, sizeof(attempt_digest));
    lm_secure_zero(computed_digest, sizeof(computed_digest));
    lm_secure_zero(attempt_digest, sizeof(attempt_digest));
    if (!digest_ok) {
        return fail(proto, LM_PROTOCOL_END_AUTH_FAILED,
                    LM_ERR_AUTH_FAILED);
    }

    proto->pairing_phone_confirmation_received = true;
    /* Effective deadline: the earliest of the decision's own expiry,
     * the pairing window, and the whole-auth deadline. All three are
     * in the future here and intervals are < 2^31 ms, so signed
     * differences order them safely across wraparound. */
    uint32_t deadline_ms = now_ms + expires_in_ms;
    if ((int32_t)(proto->pairing_window_deadline_ms - deadline_ms) < 0) {
        deadline_ms = proto->pairing_window_deadline_ms;
    }
    if ((int32_t)(auth_deadline_ms - deadline_ms) < 0) {
        deadline_ms = auth_deadline_ms;
    }
    lm_protocol_event_t event;
    base_event(proto, LM_PROTOCOL_EVENT_PAIRING_PHONE_CONFIRMATION,
               &event);
    event.pairing_phone_confirmed = confirmed;
    event.pairing_confirmation_deadline_ms = deadline_ms;
    emit_event(proto, &event);
    if (!confirmed) {
        /* Explicit owner rejection aborts even if the caller ignores
         * the event. The caller still owns bond deletion (its flow
         * abort on SESSION_ENDED); nothing here pins the peer. */
        if (proto->state == LM_PROTOCOL_STATE_AWAITING_CONFIRMATION) {
            return fail(proto, LM_PROTOCOL_END_PAIRING_REJECTED,
                        LM_ERR_AUTH_FAILED);
        }
        return LM_ERR_AUTH_FAILED; /* caller already tore it down */
    }
    return LM_OK;
}

/*
 * D3 repeat-code request (pairing_repeat_request, bootstrap v1,
 * header sessionId 0). Unlike a confirmation decision, an invalid
 * repeat does NOT tear the attempt down and does NOT confirm or
 * reject anything: it simply replays nothing. Garbage repeat traffic
 * must not be able to kill a legitimate pairing attempt, and must
 * never be able to extract an extra spoken code. A valid request --
 * live attempt awaiting confirmation, inside the pairing window,
 * exact session/fingerprint/ephemeral binding, recomputed request
 * digest, next requestId ordinal, per-attempt cap, minimum interval
 * since presentation/last repeat, unexpired -- is consumed exactly
 * once and emitted; the caller replays the digits only on the
 * private glasses speaker (never the phone speaker) through the
 * pairing flow, which enforces its own play cap and interval.
 * The 8-digit code is never on the wire and never checked here.
 */
static lm_err_t handle_pairing_repeat_request(lm_protocol_t *proto,
                                              const lm_frame_t *frame,
                                              uint32_t now_ms)
{
    if (!proto->pairing_flow || proto->pairing_confirmed ||
        proto->pairing_phone_confirmation_received ||
        !proto->handshake_active ||
        !proto->handshake.peer_ephemeral_pinned ||
        !proto->handshake.responded || !proto->pairing_window_open ||
        time_reached(now_ms, proto->pairing_window_deadline_ms)) {
        return LM_ERR_INVALID; /* replay nothing; attempt untouched */
    }
    uint32_t session_id = 0;
    uint32_t request_id = 0;
    uint32_t expires_in_ms = 0;
    uint8_t glasses_fingerprint[LM_PROTOCOL_FINGERPRINT_BYTES];
    uint8_t phone_fingerprint[LM_PROTOCOL_FINGERPRINT_BYTES];
    uint8_t glasses_ephemeral[LM_PROTOCOL_EPHEMERAL_PUBLIC_KEY_BYTES];
    uint8_t phone_ephemeral[LM_PROTOCOL_EPHEMERAL_PUBLIC_KEY_BYTES];
    uint8_t request_digest[LM_PROTOCOL_PAIRING_REPEAT_REQUEST_DIGEST_BYTES];
    if (!json_field_u32(frame->payload, frame->payload_len, "sessionId",
                        &session_id) ||
        !json_field_u32(frame->payload, frame->payload_len, "requestId",
                        &request_id) ||
        !json_field_hex(frame->payload, frame->payload_len,
                        "glassesFingerprintHex", glasses_fingerprint,
                        sizeof(glasses_fingerprint)) ||
        !json_field_hex(frame->payload, frame->payload_len,
                        "phoneFingerprintHex", phone_fingerprint,
                        sizeof(phone_fingerprint)) ||
        !json_field_hex(frame->payload, frame->payload_len,
                        "glassesEphemeralPublicKeyHex", glasses_ephemeral,
                        sizeof(glasses_ephemeral)) ||
        !json_field_hex(frame->payload, frame->payload_len,
                        "phoneEphemeralPublicKeyHex", phone_ephemeral,
                        sizeof(phone_ephemeral)) ||
        !json_field_u32(frame->payload, frame->payload_len, "expiresInMs",
                        &expires_in_ms) ||
        !json_field_hex(frame->payload, frame->payload_len,
                        "requestDigestHex", request_digest,
                        sizeof(request_digest))) {
        return LM_ERR_INVALID;
    }
    if (session_id != proto->session_id ||
        request_id != proto->pairing_repeat_requests_accepted + 1 ||
        request_id > LM_PROTOCOL_PAIRING_REPEAT_MAX_REQUESTS_PER_ATTEMPT ||
        expires_in_ms < LM_PROTOCOL_PAIRING_REPEAT_MIN_EXPIRES_IN_MS ||
        expires_in_ms > LM_PROTOCOL_PAIRING_REPEAT_MAX_EXPIRES_IN_MS ||
        (int32_t)(now_ms - proto->pairing_last_repeat_ms) <
            (int32_t)LM_PROTOCOL_PAIRING_REPEAT_MIN_INTERVAL_MS ||
        !constant_time_equal(glasses_fingerprint,
                             proto->handshake.local_fingerprint,
                             sizeof(glasses_fingerprint)) ||
        !constant_time_equal(phone_fingerprint,
                             proto->handshake.peer_fingerprint,
                             sizeof(phone_fingerprint)) ||
        !constant_time_equal(glasses_ephemeral,
                             proto->handshake.local_ephemeral_public,
                             sizeof(glasses_ephemeral)) ||
        !constant_time_equal(phone_ephemeral,
                             proto->handshake.peer_ephemeral_public,
                             sizeof(phone_ephemeral))) {
        lm_secure_zero(request_digest, sizeof(request_digest));
        return LM_ERR_INVALID;
    }
    /* Request digest: SHA-256(domain || sessionId u32 BE ||
     * requestId u32 BE || expiresInMs u32 BE || glassesFingerprint ||
     * phoneFingerprint || glassesEphemeral || phoneEphemeral).
     * Mirrors buildPairingRepeatRequestDigestInput in codec.mjs. */
    uint8_t digest_input[sizeof(LM_PROTOCOL_PAIRING_REPEAT_REQUEST_DOMAIN) -
                         1 + 4 + 4 + 4 +
                         2 * LM_PROTOCOL_FINGERPRINT_BYTES +
                         2 * LM_PROTOCOL_EPHEMERAL_PUBLIC_KEY_BYTES];
    uint8_t *p = digest_input;
    size_t domain_len =
        sizeof(LM_PROTOCOL_PAIRING_REPEAT_REQUEST_DOMAIN) - 1;
    memcpy(p, LM_PROTOCOL_PAIRING_REPEAT_REQUEST_DOMAIN, domain_len);
    p += domain_len;
    const uint32_t words[3] = {session_id, request_id, expires_in_ms};
    for (size_t i = 0; i < 3; i++) {
        *p++ = (uint8_t)(words[i] >> 24);
        *p++ = (uint8_t)(words[i] >> 16);
        *p++ = (uint8_t)(words[i] >> 8);
        *p++ = (uint8_t)words[i];
    }
    memcpy(p, glasses_fingerprint, sizeof(glasses_fingerprint));
    p += sizeof(glasses_fingerprint);
    memcpy(p, phone_fingerprint, sizeof(phone_fingerprint));
    p += sizeof(phone_fingerprint);
    memcpy(p, glasses_ephemeral, sizeof(glasses_ephemeral));
    p += sizeof(glasses_ephemeral);
    memcpy(p, phone_ephemeral, sizeof(phone_ephemeral));
    p += sizeof(phone_ephemeral);
    uint8_t computed_digest[LM_PROTOCOL_PAIRING_REPEAT_REQUEST_DIGEST_BYTES];
    lm_err_t sha_err = proto->config.crypto_ops->sha256(
        proto->config.crypto_ops->ctx, digest_input,
        (size_t)(p - digest_input), computed_digest);
    lm_secure_zero(digest_input, sizeof(digest_input));
    bool digest_ok =
        sha_err == LM_OK &&
        constant_time_equal(computed_digest, request_digest,
                            sizeof(request_digest));
    lm_secure_zero(computed_digest, sizeof(computed_digest));
    lm_secure_zero(request_digest, sizeof(request_digest));
    if (!digest_ok) {
        return LM_ERR_INVALID;
    }
    /* Consume before emitting: this ordinal can never replay twice,
     * even if the caller's private playback then fails. */
    proto->pairing_repeat_requests_accepted = request_id;
    proto->pairing_last_repeat_ms = now_ms;
    uint32_t deadline_ms = now_ms + expires_in_ms;
    if ((int32_t)(proto->pairing_window_deadline_ms - deadline_ms) < 0) {
        deadline_ms = proto->pairing_window_deadline_ms;
    }
    lm_protocol_event_t event;
    base_event(proto, LM_PROTOCOL_EVENT_PAIRING_REPEAT_REQUESTED, &event);
    event.pairing_repeat_request_id = request_id;
    event.pairing_repeat_deadline_ms = deadline_ms;
    emit_event(proto, &event);
    return LM_OK;
}

static lm_err_t handle_auth_challenge(lm_protocol_t *proto,
                                      const lm_frame_t *frame,
                                      uint32_t now_ms)
{
    if (!proto->handshake_active) {
        /* Already-paired flow: the phone's first challenge header
         * assigns the sessionId. */
        if (!proto->peer_known || frame->session_id == 0) {
            return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                        LM_ERR_INVALID);
        }
        proto->session_id = frame->session_id;
        lm_err_t err = begin_handshake(proto);
        if (err != LM_OK) {
            return err;
        }
    } else if (frame->session_id != proto->session_id) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }

    lm_auth_challenge_params_t challenge;
    memset(&challenge, 0, sizeof(challenge));
    if (!json_field_u32(frame->payload, frame->payload_len,
                        "challengeId", &challenge.challenge_id) ||
        !json_field_hex(frame->payload, frame->payload_len, "nonceHex",
                        challenge.nonce, sizeof(challenge.nonce)) ||
        !json_field_u32(frame->payload, frame->payload_len,
                        "expiresInMs", &challenge.expires_in_ms) ||
        !json_field_hex(frame->payload, frame->payload_len,
                        "ephemeralPublicKeyHex",
                        challenge.ephemeral_public,
                        sizeof(challenge.ephemeral_public))) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }

    uint8_t seed[LM_PROTOCOL_IDENTITY_PUBLIC_KEY_BYTES];
    lm_err_t load_err =
        proto->config.identity.load_seed(proto->config.identity.ctx, seed);
    if (load_err != LM_OK) {
        lm_secure_zero(seed, sizeof(seed));
        return fail(proto, LM_PROTOCOL_END_AUTH_FAILED, load_err);
    }
    lm_auth_response_params_t response;
    lm_session_err_t err =
        lm_handshake_respond(&proto->handshake, seed, &challenge,
                             &response);
    lm_secure_zero(seed, sizeof(seed));
    lm_secure_zero(&challenge, sizeof(challenge));
    if (err != LM_SESSION_OK) {
        proto->last_session_err = err;
        return fail(proto, reason_for_session_err(err),
                    result_for_session_err(err));
    }
    json_builder_t jb = {(char *)proto->scratch, sizeof(proto->scratch),
                         0, true};
    build_auth_response(&response, &jb);
    lm_secure_zero(&response, sizeof(response));
    if (!jb.ok) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    lm_err_t send_err = send_plaintext(proto, LM_MSG_AUTH_RESPONSE,
                                       LM_PROTOCOL_VERSION,
                                       proto->session_id, jb.len);
    if (send_err != LM_OK) {
        return send_err;
    }

    if (proto->pairing_flow && !proto->pairing_confirmed) {
        char code[9];
        err = lm_handshake_pairing_code(&proto->handshake, NULL, code);
        if (err != LM_SESSION_OK) {
            proto->last_session_err = err;
            return fail(proto, reason_for_session_err(err),
                        result_for_session_err(err));
        }
        proto->state = LM_PROTOCOL_STATE_AWAITING_CONFIRMATION;
        /* D3 repeat interval anchor: the initial private play
         * follows this presentation, so no repeat is accepted
         * within the minimum interval of it (the digit prompt
         * enforces the same bound from the actual play). */
        proto->pairing_code_presented_ms = now_ms;
        proto->pairing_last_repeat_ms = now_ms;
        lm_protocol_event_t event;
        base_event(proto,
                   LM_PROTOCOL_EVENT_PAIRING_CONFIRMATION_REQUIRED,
                   &event);
        memcpy(event.pairing_code, code, sizeof(event.pairing_code));
        lm_secure_zero(code, sizeof(code));
        emit_event(proto, &event);
        return LM_OK;
    }
    return issue_challenge(proto, now_ms);
}

static lm_err_t handle_auth_response(lm_protocol_t *proto,
                                     const lm_frame_t *frame,
                                     uint32_t now_ms)
{
    if (!proto->handshake_active ||
        frame->session_id != proto->session_id || !proto->challenge_issued) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    if (time_reached(now_ms, proto->challenge_deadline_ms)) {
        return fail(proto, LM_PROTOCOL_END_TIMEOUT, LM_ERR_AUTH_FAILED);
    }
    lm_auth_response_params_t response;
    memset(&response, 0, sizeof(response));
    if (!json_field_u32(frame->payload, frame->payload_len,
                        "challengeId", &response.challenge_id) ||
        !json_field_hex(frame->payload, frame->payload_len,
                        "signatureHex", response.signature,
                        sizeof(response.signature)) ||
        !json_field_hex(frame->payload, frame->payload_len,
                        "ephemeralPublicKeyHex",
                        response.ephemeral_public,
                        sizeof(response.ephemeral_public))) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    lm_session_err_t err =
        lm_handshake_verify_response(&proto->handshake, &response);
    lm_secure_zero(&response, sizeof(response));
    if (err != LM_SESSION_OK) {
        proto->last_session_err = err;
        return fail(proto, reason_for_session_err(err),
                    result_for_session_err(err));
    }
    proto->challenge_issued = false;
    /* Mutual auth is complete only now: peer verified AND peer
     * challenge answered. Deriving keys any earlier is refused by
     * the handshake itself; session_ready still needs the phone's
     * sealed proof before the app may send or capture. */
    err = lm_handshake_complete(&proto->handshake,
                                proto->config.max_session_frames,
                                &proto->session);
    proto->handshake_active = false;
    if (err != LM_SESSION_OK) {
        proto->last_session_err = err;
        return fail(proto, reason_for_session_err(err),
                    result_for_session_err(err));
    }
    proto->session_established = true;
    proto->state = LM_PROTOCOL_STATE_AWAITING_SESSION_READY;
    return LM_OK;
}

static lm_err_t handle_sealed(lm_protocol_t *proto, const uint8_t *bytes,
                              size_t len, uint32_t now_ms)
{
    if (proto->state != LM_PROTOCOL_STATE_AWAITING_SESSION_READY &&
        proto->state != LM_PROTOCOL_STATE_READY) {
        /* Sealed traffic before mutual auth completes: violation,
         * never a shortcut around the handshake. */
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    if (proto->negotiated_max_frame_bytes != 0 &&
        len > proto->negotiated_max_frame_bytes) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    size_t inner_len = 0;
    lm_frame_t inner_frame;
    lm_codec_err_t codec_err = LM_CODEC_OK;
    lm_replay_status_t replay = LM_REPLAY_ACCEPTED;
    lm_session_err_t err = lm_session_open_sealed(
        &proto->session, bytes, len, proto->inner, sizeof(proto->inner),
        &inner_len, &inner_frame, &codec_err, &replay);
    if (err != LM_SESSION_OK) {
        proto->last_session_err = err;
        proto->last_codec_err = codec_err;
        proto->last_replay_status = replay;
        return fail(proto, reason_for_session_err(err),
                    result_for_session_err(err));
    }

    /* Authenticated and replay-checked. Now field validation and
     * receiver direction/policy, before the app sees anything. */
    uint32_t transfer_id = 0;
    uint32_t chunk_index = 0;
    const uint8_t *chunk_data = NULL;
    size_t chunk_data_len = 0;
    if (inner_frame.type == LM_MSG_MEDIA_CHUNK) {
        codec_err = lm_codec_parse_media_chunk_payload(
            inner_frame.payload, inner_frame.payload_len, &transfer_id,
            &chunk_index, &chunk_data, &chunk_data_len);
        if (codec_err == LM_CODEC_OK &&
            proto->negotiated_max_chunk_bytes != 0 &&
            chunk_data_len > proto->negotiated_max_chunk_bytes) {
            codec_err = LM_CODEC_ERR_VALIDATION;
        }
    } else {
        codec_err = lm_json_validate_frame(&inner_frame, NULL);
    }
    if (codec_err != LM_CODEC_OK) {
        proto->last_codec_err = codec_err;
        lm_secure_zero(proto->inner, inner_len);
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }

    if (proto->state == LM_PROTOCOL_STATE_AWAITING_SESSION_READY) {
        if (inner_frame.type != LM_MSG_SESSION_READY) {
            lm_secure_zero(proto->inner, inner_len);
            return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                        LM_ERR_INVALID);
        }
        uint32_t heartbeat_ms = 0;
        uint32_t max_frame = 0;
        uint32_t max_chunk = 0;
        if (!json_field_u32(inner_frame.payload, inner_frame.payload_len,
                            "heartbeatIntervalMs", &heartbeat_ms) ||
            !json_field_u32(inner_frame.payload, inner_frame.payload_len,
                            "maxFrameBytes", &max_frame) ||
            !json_field_u32(inner_frame.payload, inner_frame.payload_len,
                            "maxChunkBytes", &max_chunk)) {
            lm_secure_zero(proto->inner, inner_len);
            return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                        LM_ERR_INVALID);
        }
        if (max_frame < proto->negotiated_max_frame_bytes) {
            proto->negotiated_max_frame_bytes = max_frame;
        }
        if (max_chunk < proto->negotiated_max_chunk_bytes) {
            proto->negotiated_max_chunk_bytes = max_chunk;
        }
        proto->heartbeat_interval_ms = heartbeat_ms;
        proto->last_sealed_rx_ms = now_ms;
        proto->state = LM_PROTOCOL_STATE_READY;
        set_session_ready_asserted(proto, true);
        lm_protocol_event_t event;
        base_event(proto, LM_PROTOCOL_EVENT_SESSION_READY, &event);
        event.new_pairing = proto->pairing_flow;
        event.heartbeat_interval_ms = heartbeat_ms;
        event.max_frame_bytes = proto->negotiated_max_frame_bytes;
        event.max_chunk_bytes = proto->negotiated_max_chunk_bytes;
        event.media_negotiated = proto->media_negotiated;
        event.media_negotiation = proto->media_negotiation;
        lm_secure_zero(proto->inner, inner_len);
        emit_event(proto, &event);
        return LM_OK;
    }

    /* READY: direction and receiver policy. */
    bool violation = false;
    switch (inner_frame.type) {
    case LM_MSG_HEARTBEAT:
    case LM_MSG_MEDIA_METADATA:
    case LM_MSG_MEDIA_CHUNK:
    case LM_MSG_ACK:
    case LM_MSG_NACK:
    case LM_MSG_CANCEL:
    case LM_MSG_ERROR:
    case LM_MSG_DISCONNECT:
        break;
    case LM_MSG_CONTROL_EVENT: {
        char control[24];
        if (!json_field_string(inner_frame.payload,
                               inner_frame.payload_len, "event", control,
                               sizeof(control)) ||
            (strcmp(control, "cancel") != 0 &&
             strcmp(control, "stop_speech") != 0)) {
            /* Capture starts only from the deliberate physical
             * control. A phone asking for ask/photo/video/remember
             * is a protocol violation, not a feature. */
            violation = true;
        }
        break;
    }
    default:
        /* session_ready again, device_status, capture_state, or any
         * non-inner type the opener already refused. */
        violation = true;
        break;
    }
    if (!violation && inner_frame.type == LM_MSG_MEDIA_METADATA) {
        uint32_t chunk_size = 0;
        if (!json_field_u32(inner_frame.payload, inner_frame.payload_len,
                            "chunkSize", &chunk_size) ||
            (proto->negotiated_max_chunk_bytes != 0 &&
             chunk_size > proto->negotiated_max_chunk_bytes)) {
            violation = true;
        }
    }
    if (violation) {
        lm_secure_zero(proto->inner, inner_len);
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }

    proto->last_sealed_rx_ms = now_ms;
    lm_protocol_event_t event;
    base_event(proto, LM_PROTOCOL_EVENT_SESSION_MESSAGE, &event);
    event.msg_type = inner_frame.type;
    event.flags = inner_frame.flags;
    event.sequence = inner_frame.sequence;
    event.payload = inner_frame.payload;
    event.payload_len = inner_frame.payload_len;
    event.transfer_id = transfer_id;
    event.chunk_index = chunk_index;
    event.chunk_data = chunk_data;
    event.chunk_data_len = chunk_data_len;
    bool peer_disconnect = inner_frame.type == LM_MSG_DISCONNECT;
    emit_event(proto, &event);
    lm_secure_zero(proto->inner, inner_len);
    if (peer_disconnect && proto->state == LM_PROTOCOL_STATE_READY) {
        /* The app may already have torn down from the callback. */
        teardown(proto, LM_PROTOCOL_END_PEER_DISCONNECT, true);
    }
    return LM_OK;
}

lm_err_t lm_protocol_on_frame(lm_protocol_t *proto,
                              lm_ble_channel_t channel,
                              const uint8_t *frame, size_t len,
                              uint32_t now_ms)
{
    (void)channel; /* scheduling hint only, never authorization */
    if (proto == NULL || frame == NULL || len == 0) {
        return LM_ERR_INVALID;
    }
    if (proto->in_callback) {
        return LM_ERR_INVALID; /* no reentrant frame delivery */
    }
    proto->last_now_ms = now_ms;
    if (proto->state == LM_PROTOCOL_STATE_IDLE ||
        proto->state == LM_PROTOCOL_STATE_TEARDOWN) {
        return LM_ERR_DISCONNECTED; /* fresh link required */
    }
    proto->last_codec_err = LM_CODEC_OK;
    proto->last_session_err = LM_SESSION_OK;
    proto->last_replay_status = LM_REPLAY_ACCEPTED;

    lm_frame_t decoded;
    lm_codec_err_t codec_err = lm_codec_decode(frame, len, &decoded);
    if (codec_err != LM_CODEC_OK) {
        proto->last_codec_err = codec_err;
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    if (decoded.type == LM_MSG_SEALED_FRAME) {
        return handle_sealed(proto, frame, len, now_ms);
    }

    /* Plaintext from here. After auth begins the only legal plaintext
     * is auth_challenge/auth_response (until mutual auth completes)
     * and pre-session error/disconnect teardown hints. A plaintext
     * session frame is always a violation. */
    if (proto->state == LM_PROTOCOL_STATE_READY ||
        proto->state == LM_PROTOCOL_STATE_AWAITING_SESSION_READY ||
        lm_codec_is_sealed_inner_type(decoded.type)) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    bool allowed = false;
    switch (proto->state) {
    case LM_PROTOCOL_STATE_BOOTSTRAP:
        allowed = decoded.type == LM_MSG_HELLO_RESPONSE;
        break;
    case LM_PROTOCOL_STATE_PAIRING:
        allowed = decoded.type == LM_MSG_PAIRING_RESPONSE;
        break;
    case LM_PROTOCOL_STATE_AUTH:
        allowed = decoded.type == LM_MSG_AUTH_CHALLENGE ||
                  decoded.type == LM_MSG_AUTH_RESPONSE;
        break;
    case LM_PROTOCOL_STATE_AWAITING_CONFIRMATION:
        allowed = decoded.type == LM_MSG_PAIRING_CONFIRMATION ||
                  decoded.type == LM_MSG_PAIRING_REPEAT_REQUEST;
        break;
    default:
        allowed = false;
        break;
    }
    bool teardown_hint = decoded.type == LM_MSG_ERROR ||
                         decoded.type == LM_MSG_DISCONNECT;
    if (!allowed && !teardown_hint) {
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    codec_err = lm_json_validate_frame(&decoded, NULL);
    if (codec_err != LM_CODEC_OK) {
        proto->last_codec_err = codec_err;
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    /* Bootstrap/auth sequence space: one window per connection,
     * starting at 1, checked only after framing/JSON/state policy so
     * forged frames cannot burn sequence slots. Any rejection is
     * fatal -- there is no resynchronisation. */
    lm_replay_status_t replay = lm_replay_window_check(
        &proto->plaintext_rx_window, decoded.sequence);
    if (replay != LM_REPLAY_ACCEPTED) {
        proto->last_replay_status = replay;
        return fail(proto, LM_PROTOCOL_END_REPLAY, LM_ERR_AUTH_FAILED);
    }

    if (teardown_hint) {
        teardown(proto,
                 decoded.type == LM_MSG_DISCONNECT
                     ? LM_PROTOCOL_END_PEER_DISCONNECT
                     : LM_PROTOCOL_END_PEER_ERROR,
                 true);
        return LM_OK;
    }
    switch (decoded.type) {
    case LM_MSG_HELLO_RESPONSE:
        return handle_hello_response(proto, &decoded, now_ms);
    case LM_MSG_PAIRING_RESPONSE:
        return handle_pairing_response(proto, &decoded, now_ms);
    case LM_MSG_PAIRING_CONFIRMATION:
        return handle_pairing_confirmation(proto, &decoded, now_ms);
    case LM_MSG_PAIRING_REPEAT_REQUEST:
        return handle_pairing_repeat_request(proto, &decoded, now_ms);
    case LM_MSG_AUTH_CHALLENGE:
        return handle_auth_challenge(proto, &decoded, now_ms);
    case LM_MSG_AUTH_RESPONSE:
        return handle_auth_response(proto, &decoded, now_ms);
    default:
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
}

lm_err_t lm_protocol_on_link_encrypted(lm_protocol_t *proto,
                                       uint32_t now_ms)
{
    if (proto == NULL || proto->in_callback ||
        proto->state != LM_PROTOCOL_STATE_IDLE) {
        return LM_ERR_INVALID;
    }
    proto->last_now_ms = now_ms;
    proto->link_up = true;
    proto->attempt_started_ms = now_ms;
    proto->session_id = 0;
    proto->peer_known = false;
    proto->pairing_flow = false;
    proto->pairing_confirmed = false;
    proto->pairing_phone_confirmation_received = false;
    proto->pairing_repeat_requests_accepted = 0;
    proto->pairing_code_presented_ms = 0;
    proto->pairing_last_repeat_ms = 0;
    memset(&proto->peer_media_caps, 0, sizeof(proto->peer_media_caps));
    proto->media_negotiated = false;
    memset(&proto->media_negotiation, 0, sizeof(proto->media_negotiation));
    memset(&proto->media_negotiation_error, 0,
           sizeof(proto->media_negotiation_error));
    proto->challenge_issued = false;
    proto->handshake_active = false;
    proto->session_established = false;
    proto->negotiated_max_frame_bytes = 0;
    proto->negotiated_max_chunk_bytes = 0;
    proto->heartbeat_interval_ms = 0;
    proto->next_plaintext_sequence = 1;
    lm_replay_window_init(&proto->plaintext_rx_window, 0, true);
    proto->last_codec_err = LM_CODEC_OK;
    proto->last_session_err = LM_SESSION_OK;
    proto->last_replay_status = LM_REPLAY_ACCEPTED;
    set_session_ready_asserted(proto, false);

    json_builder_t jb = {(char *)proto->scratch, sizeof(proto->scratch),
                         0, true};
    build_hello_request(&proto->config, &jb);
    if (!jb.ok) {
        proto->state = LM_PROTOCOL_STATE_BOOTSTRAP;
        return fail(proto, LM_PROTOCOL_END_PROTOCOL_VIOLATION,
                    LM_ERR_INVALID);
    }
    proto->state = LM_PROTOCOL_STATE_BOOTSTRAP;
    return send_plaintext(proto, LM_MSG_HELLO_REQUEST,
                          LM_PROTOCOL_BOOTSTRAP_VERSION, 0, jb.len);
}

void lm_protocol_on_link_down(lm_protocol_t *proto, uint32_t now_ms)
{
    if (proto == NULL) {
        return;
    }
    proto->last_now_ms = now_ms;
    proto->link_up = false;
    teardown(proto, LM_PROTOCOL_END_LINK_DOWN, false);
}

void lm_protocol_on_transport_error(lm_protocol_t *proto, uint32_t now_ms)
{
    if (proto == NULL) {
        return;
    }
    proto->last_now_ms = now_ms;
    if (proto->state == LM_PROTOCOL_STATE_IDLE ||
        proto->state == LM_PROTOCOL_STATE_TEARDOWN) {
        return;
    }
    teardown(proto, LM_PROTOCOL_END_TRANSPORT_ERROR, true);
}

void lm_protocol_poll(lm_protocol_t *proto, uint32_t now_ms)
{
    if (proto == NULL || proto->in_callback) {
        return;
    }
    proto->last_now_ms = now_ms;

    if (proto->pairing_window_open &&
        time_reached(now_ms, proto->pairing_window_deadline_ms)) {
        if (proto->pairing_flow && !proto->pairing_confirmed &&
            proto->state != LM_PROTOCOL_STATE_IDLE &&
            proto->state != LM_PROTOCOL_STATE_TEARDOWN) {
            teardown(proto, LM_PROTOCOL_END_PAIRING_WINDOW, true);
            return;
        }
        close_pairing_window(proto, true);
    }

    switch (proto->state) {
    case LM_PROTOCOL_STATE_BOOTSTRAP:
    case LM_PROTOCOL_STATE_PAIRING:
    case LM_PROTOCOL_STATE_AUTH:
    case LM_PROTOCOL_STATE_AWAITING_CONFIRMATION:
    case LM_PROTOCOL_STATE_AWAITING_SESSION_READY:
        uint32_t attempt_deadline_ms =
            (proto->pairing_flow && !proto->pairing_confirmed &&
             proto->pairing_window_open)
                ? proto->pairing_window_deadline_ms
                : proto->attempt_started_ms +
                      proto->config.auth_timeout_ms;
        if (time_reached(now_ms, attempt_deadline_ms)) {
            teardown(proto, LM_PROTOCOL_END_TIMEOUT, true);
            return;
        }
        break;
    default:
        break;
    }
    if (proto->state == LM_PROTOCOL_STATE_AUTH &&
        proto->challenge_issued &&
        time_reached(now_ms, proto->challenge_deadline_ms)) {
        teardown(proto, LM_PROTOCOL_END_TIMEOUT, true);
        return;
    }
    if (proto->state == LM_PROTOCOL_STATE_READY &&
        proto->config.heartbeat_timeout_ms != 0 &&
        time_reached(now_ms, proto->last_sealed_rx_ms +
                                 proto->config.heartbeat_timeout_ms)) {
        teardown(proto, LM_PROTOCOL_END_TIMEOUT, true);
    }
}

/* ---------------------------------------------------------- app sends */

static bool sealed_frame_fits(const lm_protocol_t *proto,
                              size_t payload_len)
{
    /* Inner frame (overhead + payload) + sealed overhead (outer
     * header/CRC/tag): payload + 22 + 38. */
    size_t outer_len = payload_len + LM_PROTOCOL_FRAME_OVERHEAD_BYTES +
                       LM_PROTOCOL_SEALED_FRAME_OVERHEAD_BYTES;
    if (outer_len > LM_PROTOCOL_MAX_FRAME_BYTES) {
        return false;
    }
    return proto->negotiated_max_frame_bytes == 0 ||
           outer_len <= proto->negotiated_max_frame_bytes;
}

lm_err_t lm_protocol_send_json(lm_protocol_t *proto, lm_msg_type_t type,
                               uint8_t flags, const uint8_t *payload,
                               size_t payload_len)
{
    if (proto == NULL || payload == NULL) {
        return LM_ERR_INVALID;
    }
    if (proto->state != LM_PROTOCOL_STATE_READY) {
        return LM_ERR_DISCONNECTED; /* fail closed before session_ready */
    }
    switch (type) {
    case LM_MSG_HEARTBEAT:
    case LM_MSG_DEVICE_STATUS:
    case LM_MSG_CONTROL_EVENT:
    case LM_MSG_CAPTURE_STATE:
    case LM_MSG_MEDIA_METADATA:
    case LM_MSG_ACK:
    case LM_MSG_NACK:
    case LM_MSG_CANCEL:
    case LM_MSG_ERROR:
    case LM_MSG_DISCONNECT:
        break;
    default:
        /* session_ready is phone-to-glasses; media_chunk is binary;
         * bootstrap/auth/sealed are never app-sent plaintext. */
        return LM_ERR_INVALID;
    }
    lm_codec_err_t codec_err =
        lm_json_validate_payload(type, payload, payload_len, NULL);
    if (codec_err != LM_CODEC_OK) {
        proto->last_codec_err = codec_err;
        return LM_ERR_INVALID;
    }
    if (type == LM_MSG_MEDIA_METADATA) {
        uint32_t chunk_size = 0;
        if (!json_field_u32(payload, payload_len, "chunkSize",
                            &chunk_size) ||
            (proto->negotiated_max_chunk_bytes != 0 &&
             chunk_size > proto->negotiated_max_chunk_bytes)) {
            return LM_ERR_INVALID;
        }
    }
    if (!sealed_frame_fits(proto, payload_len)) {
        return LM_ERR_INVALID;
    }
    return send_sealed(proto, type, flags, payload, payload_len);
}

lm_err_t lm_protocol_send_media_chunk(lm_protocol_t *proto,
                                      uint32_t transfer_id,
                                      uint32_t chunk_index, uint8_t flags,
                                      const uint8_t *data, size_t data_len)
{
    if (proto == NULL || data == NULL) {
        return LM_ERR_INVALID;
    }
    if (proto->state != LM_PROTOCOL_STATE_READY) {
        return LM_ERR_DISCONNECTED;
    }
    if (proto->negotiated_max_chunk_bytes != 0 &&
        data_len > proto->negotiated_max_chunk_bytes) {
        return LM_ERR_INVALID;
    }
    /* Chunk payload is built in inner (send_sealed uses scratch+wire,
     * so a caller payload borrowing the SESSION_MESSAGE span in inner
     * must be copied by the caller before sending a chunk -- the same
     * copy-to-retain rule as the event contract). */
    size_t payload_len = 0;
    lm_codec_err_t codec_err = lm_codec_build_media_chunk_payload(
        transfer_id, chunk_index, data, data_len, proto->inner,
        sizeof(proto->inner), &payload_len);
    if (codec_err != LM_CODEC_OK) {
        proto->last_codec_err = codec_err;
        return LM_ERR_INVALID;
    }
    if (!sealed_frame_fits(proto, payload_len)) {
        lm_secure_zero(proto->inner, payload_len);
        return LM_ERR_INVALID;
    }
    lm_err_t err = send_sealed(proto, LM_MSG_MEDIA_CHUNK, flags,
                               proto->inner, payload_len);
    lm_secure_zero(proto->inner, payload_len);
    return err;
}

lm_err_t lm_protocol_send_heartbeat(lm_protocol_t *proto,
                                    uint64_t uptime_ms)
{
    if (proto == NULL) {
        return LM_ERR_INVALID;
    }
    if (proto->state != LM_PROTOCOL_STATE_READY) {
        return LM_ERR_DISCONNECTED;
    }
    json_builder_t jb = {(char *)proto->inner, sizeof(proto->inner), 0,
                         true};
    jb_raw(&jb, "{\"uptimeMs\":");
    jb_u64(&jb, uptime_ms);
    jb_raw(&jb, "}");
    if (!jb.ok) {
        return LM_ERR_INVALID;
    }
    return lm_protocol_send_json(proto, LM_MSG_HEARTBEAT, 0, proto->inner,
                                 jb.len);
}

static const char *valid_disconnect_reason(const char *reason)
{
    static const char *const k_reasons[] = {
        "user_requested", "session_expired", "auth_failed",
        "protocol_error", "low_battery",     "shutdown",
        "transport_lost",
    };
    if (reason != NULL) {
        for (size_t i = 0; i < sizeof(k_reasons) / sizeof(k_reasons[0]);
             i++) {
            if (strcmp(reason, k_reasons[i]) == 0) {
                return reason;
            }
        }
    }
    return "user_requested";
}

void lm_protocol_disconnect(lm_protocol_t *proto, const char *reason,
                            bool will_reconnect)
{
    if (proto == NULL || proto->state == LM_PROTOCOL_STATE_IDLE ||
        proto->state == LM_PROTOCOL_STATE_TEARDOWN) {
        return;
    }
    json_builder_t jb = {(char *)proto->inner, sizeof(proto->inner), 0,
                         true};
    jb_raw(&jb, "{\"reason\":\"");
    jb_raw(&jb, valid_disconnect_reason(reason));
    jb_raw(&jb, will_reconnect ? "\",\"willReconnect\":true}"
                               : "\",\"willReconnect\":false}");
    if (jb.ok && proto->state == LM_PROTOCOL_STATE_READY) {
        /* Best effort sealed disconnect; teardown proceeds regardless
         * of the transport result, so bypass send_sealed's own
         * teardown-on-failure. */
        size_t wire_len = 0;
        if (lm_session_seal_inner(&proto->session, LM_MSG_DISCONNECT, 0,
                                  proto->inner, jb.len, proto->scratch,
                                  sizeof(proto->scratch), proto->wire,
                                  sizeof(proto->wire),
                                  &wire_len) == LM_SESSION_OK) {
            (void)proto->config.transport.send_frame(
                proto->config.transport.ctx, LM_BLE_CHANNEL_CONTROL,
                proto->wire, wire_len);
        }
    } else if (jb.ok) {
        size_t wire_len = 0;
        uint8_t version = proto->session_id != 0
                              ? LM_PROTOCOL_VERSION
                              : LM_PROTOCOL_BOOTSTRAP_VERSION;
        if (lm_codec_encode(LM_MSG_DISCONNECT, version, 0,
                            proto->session_id,
                            proto->next_plaintext_sequence, proto->inner,
                            jb.len, proto->wire, sizeof(proto->wire),
                            &wire_len) == LM_CODEC_OK) {
            (void)proto->config.transport.send_frame(
                proto->config.transport.ctx, LM_BLE_CHANNEL_CONTROL,
                proto->wire, wire_len);
            proto->next_plaintext_sequence++;
        }
    }
    teardown(proto, LM_PROTOCOL_END_LOCAL_DISCONNECT, true);
}

/* ------------------------------------------------------- radio adapter */

static uint32_t adapter_now(const lm_protocol_radio_adapter_t *adapter)
{
    if (adapter->clock != NULL) {
        return adapter->clock(adapter->clock_ctx);
    }
    return adapter->proto->last_now_ms;
}

void lm_protocol_radio_on_event(lm_radio_event_t event, void *ctx)
{
    lm_protocol_radio_adapter_t *adapter = ctx;
    if (adapter == NULL || adapter->proto == NULL) {
        return;
    }
    uint32_t now_ms = adapter_now(adapter);
    switch (event) {
    case LM_RADIO_EVENT_LINK_ENCRYPTED:
        (void)lm_protocol_on_link_encrypted(adapter->proto, now_ms);
        break;
    case LM_RADIO_EVENT_LINK_DOWN:
        lm_protocol_on_link_down(adapter->proto, now_ms);
        break;
    case LM_RADIO_EVENT_TRANSPORT_ERROR:
        lm_protocol_on_transport_error(adapter->proto, now_ms);
        break;
    case LM_RADIO_EVENT_MTU_CHANGED:
        break; /* fragmentation follows the MTU in radio.c */
    }
}

void lm_protocol_radio_on_frame(lm_ble_channel_t channel,
                                const uint8_t *frame, size_t len,
                                void *ctx)
{
    lm_protocol_radio_adapter_t *adapter = ctx;
    if (adapter == NULL || adapter->proto == NULL) {
        return;
    }
    (void)lm_protocol_on_frame(adapter->proto, channel, frame, len,
                               adapter_now(adapter));
}

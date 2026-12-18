#include "lm_json_validate.h"

#include <stddef.h>
#include <string.h>

/*
 * Implementation notes (see lm_json_validate.h for the contract):
 *
 * Two phases. Phase 1 scans the whole payload once: strict UTF-8,
 * strict JSON grammar, duplicate top-level keys, and records each
 * top-level member's value span/kind against the type's field table
 * (unknown members are recorded, not yet reported, so malformed JSON
 * and duplicate keys keep the JS codec's error precedence). Phase 2
 * runs the per-type validator over the recorded spans in the same
 * order as protocol/src/codec.mjs VALIDATORS, decoding strings and
 * exact-decimal numbers on demand. Nothing is copied or allocated;
 * spans are 16-bit offsets into the caller's payload (<= 4096 bytes).
 */

#define JSON_MAX_MEMBERS 64u
#define JSON_MAX_DEPTH 32u
#define JSON_MAX_FIELDS 12u /* media_metadata, the widest payload */

#define UINT32_MAX_I64 4294967295LL
#define MAX_UPTIME_MS 315576000000LL
#define MAX_EPOCH_MS 4102444800000LL
#define MAX_STORAGE_BYTES 1099511627776LL
#define MAX_PIXELS 100000000LL

/* ------------------------------------------------------------ UTF-8 */

/* Strict UTF-8: rejects overlong forms, surrogates, and values above
 * U+10FFFF, matching the JS fatal TextDecoder (same rule as lm_codec.c,
 * duplicated because that helper is file-local there). */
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

/* --------------------------------------------------------- JSON scan */

typedef enum {
    V_STRING,
    V_NUMBER,
    V_BOOL,
    V_NULL,
    V_ARRAY,
    V_OBJECT
} vkind_t;

typedef struct {
    const uint8_t *p;
    size_t len;
    size_t pos;
} scan_t;

static void scan_skip_ws(scan_t *s)
{
    while (s->pos < s->len) {
        uint8_t c = s->p[s->pos];
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
            break;
        }
        s->pos++;
    }
}

static bool scan_consume(scan_t *s, uint8_t c)
{
    if (s->pos < s->len && s->p[s->pos] == c) {
        s->pos++;
        return true;
    }
    return false;
}

static bool scan_hex4(scan_t *s)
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

/* Scan a JSON string; on success the span covers the raw contents
 * between the quotes (escapes undecoded). */
static bool scan_string(scan_t *s, size_t *span_off, size_t *span_len)
{
    if (!scan_consume(s, '"')) {
        return false;
    }
    size_t start = s->pos;
    while (s->pos < s->len) {
        uint8_t c = s->p[s->pos];
        if (c == '"') {
            *span_off = start;
            *span_len = s->pos - start;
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
                if (!scan_hex4(s)) {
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

static bool scan_number(scan_t *s)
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

static bool scan_literal(scan_t *s, const char *word)
{
    size_t n = strlen(word);
    if (s->pos + n > s->len || memcmp(s->p + s->pos, word, n) != 0) {
        return false;
    }
    s->pos += n;
    return true;
}

static bool strings_equal(const uint8_t *a, size_t a_len, const uint8_t *b,
                          size_t b_len);

/* Scan one complete JSON value, recording its kind and span (quotes /
 * brackets included). Nested values are scanned only to prove the
 * payload is well-formed; every valid field is a scalar or a flat
 * array of scalars, so nesting is rejected later as a type error. */
static bool scan_value(scan_t *s, unsigned depth, vkind_t *kind_out,
                       size_t *off_out, size_t *len_out)
{
    if (depth > JSON_MAX_DEPTH || s->pos >= s->len) {
        return false;
    }
    size_t start = s->pos;
    uint8_t c = s->p[s->pos];
    vkind_t kind;
    if (c == '"') {
        size_t span_off, span_len;
        if (!scan_string(s, &span_off, &span_len)) {
            return false;
        }
        kind = V_STRING;
    } else if (c == '{') {
        kind = V_OBJECT;
        s->pos++;
        /* Duplicate keys are invalid JSON at every object level
         * (mediaCaps and its offer objects included), decoded, so an
         * escaped spelling of an earlier key is the same key --
         * matching the JS codec. Bounded: no valid nested object has
         * anywhere near 64 members. */
        size_t key_offs[64];
        size_t key_lens[64];
        size_t key_count = 0;
        scan_skip_ws(s);
        if (!scan_consume(s, '}')) {
            for (;;) {
                size_t key_off, key_len;
                scan_skip_ws(s);
                if (!scan_string(s, &key_off, &key_len)) {
                    return false;
                }
                if (key_count >= 64) {
                    return false;
                }
                for (size_t i = 0; i < key_count; i++) {
                    if (strings_equal(s->p + key_offs[i], key_lens[i],
                                      s->p + key_off, key_len)) {
                        return false;
                    }
                }
                key_offs[key_count] = key_off;
                key_lens[key_count] = key_len;
                key_count++;
                scan_skip_ws(s);
                if (!scan_consume(s, ':')) {
                    return false;
                }
                scan_skip_ws(s);
                vkind_t inner_kind;
                size_t inner_off, inner_len;
                if (!scan_value(s, depth + 1, &inner_kind, &inner_off,
                                &inner_len)) {
                    return false;
                }
                scan_skip_ws(s);
                if (scan_consume(s, '}')) {
                    break;
                }
                if (!scan_consume(s, ',')) {
                    return false;
                }
            }
        }
    } else if (c == '[') {
        kind = V_ARRAY;
        s->pos++;
        scan_skip_ws(s);
        if (!scan_consume(s, ']')) {
            for (;;) {
                vkind_t inner_kind;
                size_t inner_off, inner_len;
                scan_skip_ws(s);
                if (!scan_value(s, depth + 1, &inner_kind, &inner_off,
                                &inner_len)) {
                    return false;
                }
                scan_skip_ws(s);
                if (scan_consume(s, ']')) {
                    break;
                }
                if (!scan_consume(s, ',')) {
                    return false;
                }
            }
        }
    } else if (c == 't') {
        if (!scan_literal(s, "true")) {
            return false;
        }
        kind = V_BOOL;
    } else if (c == 'f') {
        if (!scan_literal(s, "false")) {
            return false;
        }
        kind = V_BOOL;
    } else if (c == 'n') {
        if (!scan_literal(s, "null")) {
            return false;
        }
        kind = V_NULL;
    } else {
        if (!scan_number(s)) {
            return false;
        }
        kind = V_NUMBER;
    }
    *kind_out = kind;
    *off_out = start;
    *len_out = s->pos - start;
    return true;
}

/* --------------------------------------------------- decoded strings */

/* Iterator over the raw contents of a JSON string, yielding decoded
 * code points. A high-surrogate escape followed by a low-surrogate
 * escape combines into one astral code point (2 UTF-16 units), a lone
 * surrogate yields itself (1 unit), exactly as a JS string sees it.
 * Input was already proven well-formed by scan_string + valid_utf8. */
typedef struct {
    const uint8_t *p;
    size_t len;
    size_t pos;
} str_iter_t;

static uint32_t hex4_value(const uint8_t *p)
{
    uint32_t v = 0;
    for (size_t k = 0; k < 4; k++) {
        uint8_t h = p[k];
        v <<= 4;
        if (h >= '0' && h <= '9') {
            v |= (uint32_t)(h - '0');
        } else if (h >= 'a' && h <= 'f') {
            v |= (uint32_t)(h - 'a' + 10);
        } else {
            v |= (uint32_t)(h - 'A' + 10);
        }
    }
    return v;
}

static bool str_next(str_iter_t *it, uint32_t *cp_out, size_t *units_out)
{
    if (it->pos >= it->len) {
        return false;
    }
    uint8_t c = it->p[it->pos];
    if (c == '\\') {
        uint8_t esc = it->p[it->pos + 1];
        if (esc == 'u') {
            uint32_t v = hex4_value(it->p + it->pos + 2);
            it->pos += 6;
            if (v >= 0xD800u && v <= 0xDBFFu && it->pos + 6 <= it->len &&
                it->p[it->pos] == '\\' && it->p[it->pos + 1] == 'u') {
                uint32_t low = hex4_value(it->p + it->pos + 2);
                if (low >= 0xDC00u && low <= 0xDFFFu) {
                    it->pos += 6;
                    *cp_out = 0x10000u + ((v - 0xD800u) << 10) +
                              (low - 0xDC00u);
                    *units_out = 2;
                    return true;
                }
            }
            *cp_out = v;
            *units_out = 1;
            return true;
        }
        it->pos += 2;
        switch (esc) {
        case '"':
            *cp_out = '"';
            break;
        case '\\':
            *cp_out = '\\';
            break;
        case '/':
            *cp_out = '/';
            break;
        case 'b':
            *cp_out = '\b';
            break;
        case 'f':
            *cp_out = '\f';
            break;
        case 'n':
            *cp_out = '\n';
            break;
        case 'r':
            *cp_out = '\r';
            break;
        default: /* 't' */
            *cp_out = '\t';
            break;
        }
        *units_out = 1;
        return true;
    }
    if (c < 0x80u) {
        it->pos += 1;
        *cp_out = c;
        *units_out = 1;
        return true;
    }
    size_t extra = (c & 0xE0u) == 0xC0u ? 1 : (c & 0xF0u) == 0xE0u ? 2 : 3;
    uint32_t cp = c & (extra == 1 ? 0x1Fu : extra == 2 ? 0x0Fu : 0x07u);
    for (size_t k = 1; k <= extra; k++) {
        cp = (cp << 6) | (uint32_t)(it->p[it->pos + k] & 0x3Fu);
    }
    it->pos += extra + 1;
    *cp_out = cp;
    *units_out = cp > 0xFFFFu ? 2 : 1;
    return true;
}

/* Raw string-content span (quotes excluded) for a V_STRING value span
 * (quotes included). */
static void string_contents(const uint8_t *payload, size_t val_off,
                            size_t val_len, const uint8_t **out,
                            size_t *out_len)
{
    *out = payload + val_off + 1;
    *out_len = val_len - 2;
}

/* Decoded string equals an ASCII C string. */
static bool string_equals(const uint8_t *raw, size_t raw_len,
                          const char *word)
{
    str_iter_t it = {raw, raw_len, 0};
    size_t i = 0;
    uint32_t cp;
    size_t units;
    while (str_next(&it, &cp, &units)) {
        if (word[i] == '\0' || cp != (uint32_t)(uint8_t)word[i]) {
            return false;
        }
        i++;
    }
    return word[i] == '\0';
}

/* Two decoded strings are equal (capability uniqueness, dup keys). */
static bool strings_equal(const uint8_t *a, size_t a_len, const uint8_t *b,
                          size_t b_len)
{
    str_iter_t ia = {a, a_len, 0};
    str_iter_t ib = {b, b_len, 0};
    for (;;) {
        uint32_t ca = 0, cb = 0;
        size_t ua = 0, ub = 0;
        bool ha = str_next(&ia, &ca, &ua);
        bool hb = str_next(&ib, &cb, &ub);
        if (!ha || !hb) {
            return ha == hb;
        }
        if (ca != cb) {
            return false;
        }
    }
}

/* ---------------------------------------------------- exact decimals */

/*
 * A JSON number as an exact decimal: value = D * 10^e, where D is the
 * concatenated integer+fraction digit sequence. No floating point is
 * involved, so bounds and integer checks are exact (see header for
 * the deliberate divergence from JS double rounding).
 */
typedef struct {
    const uint8_t *span;
    bool negative;
    bool zero;
    size_t int_off, int_len;   /* digit run before '.' */
    size_t frac_off, frac_len; /* digit run after '.', may be empty */
    int64_t exp10;             /* e = exponent - frac_len, clamped */
    size_t first_sig;          /* first non-zero digit in D */
    size_t last_sig;           /* last non-zero digit in D */
    int64_t msb_place;         /* decimal place of first_sig digit */
} num_t;

static size_t num_digit_count(const num_t *n)
{
    return n->int_len + n->frac_len;
}

static uint8_t num_digit_at(const num_t *n, size_t i)
{
    if (i < n->int_len) {
        return n->span[n->int_off + i];
    }
    return n->span[n->frac_off + (i - n->int_len)];
}

static bool num_parse(const uint8_t *span, size_t len, num_t *n)
{
    size_t i = 0;
    memset(n, 0, sizeof(*n));
    n->span = span;
    if (i < len && span[i] == '-') {
        n->negative = true;
        i++;
    }
    n->int_off = i;
    while (i < len && span[i] >= '0' && span[i] <= '9') {
        i++;
    }
    n->int_len = i - n->int_off;
    if (n->int_len == 0) {
        return false;
    }
    n->frac_off = i;
    n->frac_len = 0;
    if (i < len && span[i] == '.') {
        i++;
        n->frac_off = i;
        while (i < len && span[i] >= '0' && span[i] <= '9') {
            i++;
        }
        n->frac_len = i - n->frac_off;
        if (n->frac_len == 0) {
            return false;
        }
    }
    int64_t exponent = 0;
    if (i < len && (span[i] == 'e' || span[i] == 'E')) {
        i++;
        bool exp_negative = false;
        if (i < len && (span[i] == '+' || span[i] == '-')) {
            exp_negative = span[i] == '-';
            i++;
        }
        if (i >= len) {
            return false;
        }
        /* Clamp: digit runs are <= 4096 long, so any |exponent| past
         * 100000 decides every comparison the same way. */
        int64_t value = 0;
        bool any = false;
        while (i < len && span[i] >= '0' && span[i] <= '9') {
            any = true;
            if (value < 100000) {
                value = value * 10 + (span[i] - '0');
                if (value > 100000) {
                    value = 100000;
                }
            }
            i++;
        }
        if (!any) {
            return false;
        }
        exponent = exp_negative ? -value : value;
    }
    if (i != len) {
        return false;
    }
    n->exp10 = exponent - (int64_t)n->frac_len;
    size_t count = num_digit_count(n);
    n->zero = true;
    n->first_sig = 0;
    n->last_sig = 0;
    for (size_t k = 0; k < count; k++) {
        if (num_digit_at(n, k) != '0') {
            if (n->zero) {
                n->first_sig = k;
            }
            n->zero = false;
            n->last_sig = k;
        }
    }
    if (n->zero) {
        n->negative = false; /* -0 is 0 */
        n->msb_place = 0;
    } else {
        n->msb_place =
            (int64_t)(count - 1 - n->first_sig) + n->exp10;
    }
    return true;
}

/* Compare |value| with a positive integer bound: -1, 0, or 1. */
static int num_cmp_magnitude(const num_t *n, uint64_t bound)
{
    if (n->zero) {
        return bound == 0 ? 0 : -1;
    }
    if (bound == 0) {
        return 1;
    }
    char bound_digits[20];
    size_t bound_len = 0;
    uint64_t rest = bound;
    char reversed[20];
    size_t rev_len = 0;
    while (rest > 0) {
        reversed[rev_len++] = (char)('0' + (rest % 10u));
        rest /= 10u;
    }
    while (rev_len > 0) {
        bound_digits[bound_len++] = reversed[--rev_len];
    }
    int64_t bound_msb = (int64_t)bound_len - 1;
    if (n->msb_place != bound_msb) {
        return n->msb_place > bound_msb ? 1 : -1;
    }
    /* Same magnitude decade: compare digit by digit from the top
     * place down to units, then any fractional remainder. */
    size_t count = num_digit_count(n);
    for (int64_t place = bound_msb; place >= 0; place--) {
        /* Digit of D at this place: D index = count-1-(place-exp10). */
        int64_t index = (int64_t)count - 1 - (place - n->exp10);
        uint8_t digit = '0';
        if (index >= 0 && index < (int64_t)count) {
            digit = num_digit_at(n, (size_t)index);
        }
        uint8_t bound_digit =
            (uint8_t)bound_digits[bound_len - 1 - (size_t)place];
        if (digit != bound_digit) {
            return digit > bound_digit ? 1 : -1;
        }
    }
    /* Equal down to units: a non-zero digit below units makes the
     * magnitude strictly larger than the integer bound. */
    int64_t units_index = (int64_t)count - 1 - (0 - n->exp10);
    if ((int64_t)n->last_sig > units_index) {
        return 1;
    }
    return 0;
}

/* Compare the exact value with an integer bound: -1, 0, or 1. */
static int num_cmp_int64(const num_t *n, int64_t bound)
{
    if (n->zero) {
        return bound == 0 ? 0 : bound > 0 ? -1 : 1;
    }
    if (bound == 0) {
        return n->negative ? -1 : 1;
    }
    if (n->negative != (bound < 0)) {
        return n->negative ? -1 : 1;
    }
    uint64_t magnitude =
        bound < 0 ? (uint64_t)(-(bound + 1)) + 1u : (uint64_t)bound;
    int cmp = num_cmp_magnitude(n, magnitude);
    return n->negative ? -cmp : cmp;
}

static bool num_is_integer(const num_t *n)
{
    if (n->zero) {
        return true;
    }
    if (n->msb_place < 0) {
        return false; /* 0 < |value| < 1 */
    }
    /* No non-zero digit below the units place. */
    int64_t units_index =
        (int64_t)num_digit_count(n) - 1 - (0 - n->exp10);
    return (int64_t)n->last_sig <= units_index;
}

/* Exact integer in [min, max]; on success *out receives it. Callers
 * keep |min|,|max| far inside int64, so conversion cannot overflow
 * once the bounds check has passed. */
static bool num_as_int64_in_range(const uint8_t *span, size_t len,
                                  int64_t min, int64_t max, int64_t *out)
{
    num_t n;
    if (!num_parse(span, len, &n) || !num_is_integer(&n)) {
        return false;
    }
    if (num_cmp_int64(&n, min) < 0 || num_cmp_int64(&n, max) > 0) {
        return false;
    }
    if (n.zero) {
        *out = 0;
        return true;
    }
    int64_t value = 0;
    size_t count = num_digit_count(&n);
    for (int64_t place = n.msb_place; place >= 0; place--) {
        int64_t index = (int64_t)count - 1 - (place - n.exp10);
        uint8_t digit = '0';
        if (index >= 0 && index < (int64_t)count) {
            digit = num_digit_at(&n, (size_t)index);
        }
        value = value * 10 + (digit - '0');
    }
    *out = n.negative ? -value : value;
    return true;
}

/* ------------------------------------------------------ field tables */

typedef struct {
    const char *name;
    bool required;
} field_spec_t;

typedef struct {
    uint16_t val_off;
    uint16_t val_len;
    uint8_t kind; /* vkind_t */
    bool present;
} field_val_t;

typedef struct validator_ctx validator_ctx_t;
typedef bool (*validator_fn_t)(validator_ctx_t *ctx);

struct validator_ctx {
    const uint8_t *payload;
    const field_spec_t *fields;
    size_t field_count;
    field_val_t values[JSON_MAX_FIELDS];
    uint32_t checked_mask;
    const char *err_field;
};

typedef struct {
    const field_spec_t *fields;
    size_t field_count;
    validator_fn_t validate;
} type_spec_t;

#define FIELD(name_, required_) {name_, required_}
#define REQ(name_) FIELD(name_, true)
#define OPT(name_) FIELD(name_, false)

/* Closed enums from protocol/constants.json. Order is documentation
 * only; membership is what matters, plus media kind/MIME pairing. */
static const char *const ENUM_KEY_ALGORITHM[] = {"ed25519",
                                                 "ecdsa_p256_sha256"};
static const char *const ENUM_PAIRING_METHOD[] = {
    "ble_oob", "qr_code", "numeric_comparison"};
static const char *const ENUM_PAIRING_REJECT[] = {
    "user_rejected", "timeout", "unsupported_key", "already_paired",
    "internal_error"};
static const char *const ENUM_MUTE_STATE[] = {"muted", "unmuted"};
static const char *const ENUM_CAPTURE_STATE[] = {
    "idle",         "listening",     "capturing_photo", "recording_video",
    "recording_audio", "processing", "playing_answer",  "error"};
static const char *const ENUM_CONTROL_EVENT[] = {
    "ask", "photo", "video_start", "video_stop",
    "cancel", "stop_speech", "remember"};
static const char *const ENUM_MEDIA_KIND[] = {"photo", "video", "audio"};
static const char *const ENUM_MIME_TYPE[] = {
    "image/jpeg", "image/png", "video/mp4", "audio/wav", "audio/opus"};
/* MIME index -> media kind index (photo, video, audio). */
static const int MIME_KIND_INDEX[] = {0, 0, 1, 2, 2};
static const char *const ENUM_ACK_STATUS[] = {"ok", "complete"};
static const char *const ENUM_NACK_REASON[] = {
    "missing_chunk", "hash_mismatch", "busy",        "unsupported",
    "invalid_payload", "expired",     "resource_limit"};
static const char *const ENUM_CANCEL_TARGET[] = {
    "transfer", "request", "capture", "playback", "session"};
static const char *const ENUM_CANCEL_REASON[] = {
    "user_cancelled", "timeout", "disconnect",
    "muted",          "superseded", "error"};
static const char *const ENUM_ERROR_CODE[] = {
    "unsupported_version", "invalid_frame",   "crc_mismatch",
    "replay_detected",     "unauthenticated", "pairing_rejected",
    "muted",               "busy",            "capture_failed",
    "transfer_failed",     "hash_mismatch",   "resource_limit",
    "protocol_violation",  "internal_error"};
static const char *const ENUM_DISCONNECT_REASON[] = {
    "user_requested", "session_expired", "auth_failed", "protocol_error",
    "low_battery",    "shutdown",        "transport_lost"};

#define ENUM_COUNT(list) (sizeof(list) / sizeof((list)[0]))

/* ---------------------------------------------------- field helpers */

/* Every helper marks its field checked (even when absent-optional), so
 * the dispatcher can fail closed if a validator ever forgets a field
 * that is present in the payload. Helpers return false and set
 * ctx->err_field on the first problem, mirroring the JS validators
 * throwing on the first failure. */

static bool fail_field(validator_ctx_t *ctx, const char *name)
{
    ctx->err_field = name;
    return false;
}

static int field_index(validator_ctx_t *ctx, const char *name)
{
    for (size_t i = 0; i < ctx->field_count; i++) {
        if (strcmp(ctx->fields[i].name, name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

/* Recorded value for a field, marking it checked. NULL when absent
 * (or, defensively, when the name is not in the table). */
static const field_val_t *field_value(validator_ctx_t *ctx,
                                      const char *name)
{
    int index = field_index(ctx, name);
    if (index < 0) {
        return NULL;
    }
    ctx->checked_mask |= (uint32_t)1 << index;
    const field_val_t *value = &ctx->values[index];
    return value->present ? value : NULL;
}

static bool field_present(validator_ctx_t *ctx, const char *name)
{
    int index = field_index(ctx, name);
    return index >= 0 && ctx->values[index].present;
}

static bool check_int(validator_ctx_t *ctx, const char *name, int64_t min,
                      int64_t max, bool optional, int64_t *out)
{
    const field_val_t *value = field_value(ctx, name);
    if (value == NULL) {
        if (optional) {
            if (out != NULL) {
                *out = 0;
            }
            return true;
        }
        return fail_field(ctx, name);
    }
    int64_t parsed = 0;
    if (value->kind != V_NUMBER ||
        !num_as_int64_in_range(ctx->payload + value->val_off,
                               value->val_len, min, max, &parsed)) {
        return fail_field(ctx, name);
    }
    if (out != NULL) {
        *out = parsed;
    }
    return true;
}

static bool check_bool(validator_ctx_t *ctx, const char *name, bool *out)
{
    const field_val_t *value = field_value(ctx, name);
    if (value == NULL || value->kind != V_BOOL) {
        return fail_field(ctx, name);
    }
    if (out != NULL) {
        *out = ctx->payload[value->val_off] == 't';
    }
    return true;
}

/* String contents span of a field, or NULL after failing the field. */
static bool field_string(validator_ctx_t *ctx, const char *name,
                         bool optional, const uint8_t **raw_out,
                         size_t *raw_len_out, bool *present_out)
{
    const field_val_t *value = field_value(ctx, name);
    *present_out = value != NULL;
    if (value == NULL) {
        return optional ? true : fail_field(ctx, name);
    }
    if (value->kind != V_STRING) {
        return fail_field(ctx, name);
    }
    string_contents(ctx->payload, value->val_off, value->val_len, raw_out,
                    raw_len_out);
    return true;
}

static bool check_enum(validator_ctx_t *ctx, const char *name,
                       const char *const *values, size_t value_count,
                       bool optional, int *index_out)
{
    const uint8_t *raw = NULL;
    size_t raw_len = 0;
    bool present = false;
    if (!field_string(ctx, name, optional, &raw, &raw_len, &present)) {
        return false;
    }
    if (!present) {
        if (index_out != NULL) {
            *index_out = -1;
        }
        return true;
    }
    for (size_t i = 0; i < value_count; i++) {
        if (string_equals(raw, raw_len, values[i])) {
            if (index_out != NULL) {
                *index_out = (int)i;
            }
            return true;
        }
    }
    return fail_field(ctx, name);
}

static bool check_const_string(validator_ctx_t *ctx, const char *name,
                               const char *expected)
{
    const char *const values[] = {expected};
    return check_enum(ctx, name, values, 1, false, NULL);
}

typedef enum {
    PAT_DEVICE_ID,
    PAT_VERSION_STRING,
    PAT_HARDWARE_REVISION,
    PAT_CAPABILITY
} pattern_t;

static bool is_alnum(uint32_t cp)
{
    return (cp >= '0' && cp <= '9') || (cp >= 'a' && cp <= 'z') ||
           (cp >= 'A' && cp <= 'Z');
}

/* Decoded string matches a protocol pattern and length bounds. All
 * patterns are ASCII-only, so any non-ASCII code point fails. */
static bool string_matches_pattern(const uint8_t *raw, size_t raw_len,
                                   pattern_t pattern, size_t min_len,
                                   size_t max_len)
{
    str_iter_t it = {raw, raw_len, 0};
    size_t length = 0;
    /* Version-string state: component 0..2, digits seen in it, and
     * suffix characters seen after a [-.+] separator. */
    int component = 0;
    size_t component_digits = 0;
    bool in_suffix = false;
    size_t suffix_chars = 0;
    uint32_t cp;
    size_t units;
    while (str_next(&it, &cp, &units)) {
        length += units;
        if (length > max_len) {
            return false;
        }
        switch (pattern) {
        case PAT_DEVICE_ID:
        case PAT_HARDWARE_REVISION:
            if (length == 1) {
                if (!is_alnum(cp)) {
                    return false;
                }
            } else if (!is_alnum(cp) && cp != '.' && cp != '_' &&
                       cp != '-') {
                return false;
            }
            break;
        case PAT_CAPABILITY:
            if (length == 1) {
                if (cp < 'a' || cp > 'z') {
                    return false;
                }
            } else if (!((cp >= 'a' && cp <= 'z') ||
                         (cp >= '0' && cp <= '9') || cp == '_')) {
                return false;
            }
            break;
        case PAT_VERSION_STRING:
            if (in_suffix) {
                if (!is_alnum(cp) && cp != '.' && cp != '-') {
                    return false;
                }
                suffix_chars++;
            } else if (cp >= '0' && cp <= '9') {
                component_digits++;
            } else if (cp == '.' && component < 2) {
                if (component_digits == 0) {
                    return false;
                }
                component++;
                component_digits = 0;
            } else if ((cp == '-' || cp == '.' || cp == '+') &&
                       component == 2 && component_digits > 0) {
                in_suffix = true;
            } else {
                return false;
            }
            break;
        }
    }
    if (length < min_len || length > max_len) {
        return false;
    }
    if (pattern == PAT_VERSION_STRING) {
        if (in_suffix) {
            return suffix_chars > 0;
        }
        return component == 2 && component_digits > 0;
    }
    return true;
}

static bool check_pattern_string(validator_ctx_t *ctx, const char *name,
                                 pattern_t pattern, size_t min_len,
                                 size_t max_len)
{
    const uint8_t *raw = NULL;
    size_t raw_len = 0;
    bool present = false;
    if (!field_string(ctx, name, false, &raw, &raw_len, &present)) {
        return false;
    }
    if (!string_matches_pattern(raw, raw_len, pattern, min_len, max_len)) {
        return fail_field(ctx, name);
    }
    return true;
}

/* Lowercase hex only, even length: one value, one wire spelling. */
static bool check_hex(validator_ctx_t *ctx, const char *name,
                      size_t min_chars, size_t max_chars, bool optional)
{
    const uint8_t *raw = NULL;
    size_t raw_len = 0;
    bool present = false;
    if (!field_string(ctx, name, optional, &raw, &raw_len, &present)) {
        return false;
    }
    if (!present) {
        return true;
    }
    str_iter_t it = {raw, raw_len, 0};
    size_t length = 0;
    uint32_t cp;
    size_t units;
    while (str_next(&it, &cp, &units)) {
        length += units;
        bool hex = (cp >= '0' && cp <= '9') || (cp >= 'a' && cp <= 'f');
        if (!hex || length > max_chars) {
            return fail_field(ctx, name);
        }
    }
    if (length < min_chars || length % 2 != 0) {
        return fail_field(ctx, name);
    }
    return true;
}

/* Two required string fields must decode to different values
 * (pairing_confirmation reflection check: glasses vs phone
 * fingerprints/ephemerals). Comparison is on decoded strings, so an
 * escaped spelling of the same value still counts as equal. The
 * second field is reported, mirroring codec.mjs. */
static bool check_string_fields_differ(validator_ctx_t *ctx,
                                       const char *first,
                                       const char *second)
{
    const uint8_t *first_raw = NULL;
    const uint8_t *second_raw = NULL;
    size_t first_len = 0;
    size_t second_len = 0;
    bool present = false;
    if (!field_string(ctx, first, false, &first_raw, &first_len,
                      &present) ||
        !field_string(ctx, second, false, &second_raw, &second_len,
                      &present)) {
        return false;
    }
    if (strings_equal(first_raw, first_len, second_raw, second_len)) {
        return fail_field(ctx, second);
    }
    return true;
}

/* Iterate the elements of an array field. The payload was already
 * proven well-formed, so re-scanning elements cannot fail; the
 * callback returns false to stop with the field failed. */
typedef bool (*element_fn_t)(validator_ctx_t *ctx, const char *name,
                             vkind_t kind, size_t val_off, size_t val_len,
                             void *state);

static bool check_array(validator_ctx_t *ctx, const char *name,
                        element_fn_t element_fn, void *state,
                        size_t *count_out)
{
    const field_val_t *value = field_value(ctx, name);
    if (value == NULL || value->kind != V_ARRAY) {
        return fail_field(ctx, name);
    }
    scan_t s = {ctx->payload, (size_t)value->val_off + value->val_len,
                (size_t)value->val_off + 1}; /* past '[' */
    size_t count = 0;
    scan_skip_ws(&s);
    if (!scan_consume(&s, ']')) {
        for (;;) {
            vkind_t kind;
            size_t off, len;
            scan_skip_ws(&s);
            if (!scan_value(&s, 2, &kind, &off, &len)) {
                return fail_field(ctx, name); /* unreachable: pre-scanned */
            }
            count++;
            if (!element_fn(ctx, name, kind, off, len, state)) {
                return false;
            }
            scan_skip_ws(&s);
            if (scan_consume(&s, ']')) {
                break;
            }
            if (!scan_consume(&s, ',')) {
                return fail_field(ctx, name); /* unreachable: pre-scanned */
            }
        }
    }
    *count_out = count;
    return true;
}

typedef struct {
    uint16_t offs[16];
    uint16_t lens[16];
    size_t count;
} capability_state_t;

static bool capability_element(validator_ctx_t *ctx, const char *name,
                               vkind_t kind, size_t val_off, size_t val_len,
                               void *state_ptr)
{
    capability_state_t *state = state_ptr;
    if (state->count >= 16 || kind != V_STRING) {
        return fail_field(ctx, name);
    }
    const uint8_t *raw;
    size_t raw_len;
    string_contents(ctx->payload, val_off, val_len, &raw, &raw_len);
    if (!string_matches_pattern(raw, raw_len, PAT_CAPABILITY, 1, 32)) {
        return fail_field(ctx, name);
    }
    for (size_t i = 0; i < state->count; i++) {
        const uint8_t *other;
        size_t other_len;
        string_contents(ctx->payload, state->offs[i], state->lens[i],
                        &other, &other_len);
        if (strings_equal(raw, raw_len, other, other_len)) {
            return fail_field(ctx, name); /* capabilities must be unique */
        }
    }
    state->offs[state->count] = (uint16_t)val_off;
    state->lens[state->count] = (uint16_t)val_len;
    state->count++;
    return true;
}

static bool check_capabilities(validator_ctx_t *ctx, const char *name)
{
    capability_state_t state;
    memset(&state, 0, sizeof(state));
    size_t count = 0;
    return check_array(ctx, name, capability_element, &state, &count);
}

typedef struct {
    int64_t previous;
    size_t count;
    size_t max_count;
    int64_t min;
    int64_t max;
} ascending_state_t;

static bool ascending_element(validator_ctx_t *ctx, const char *name,
                              vkind_t kind, size_t val_off, size_t val_len,
                              void *state_ptr)
{
    ascending_state_t *state = state_ptr;
    int64_t parsed = 0;
    if (state->count >= state->max_count || kind != V_NUMBER ||
        !num_as_int64_in_range(ctx->payload + val_off, val_len, state->min,
                               state->max, &parsed)) {
        return fail_field(ctx, name);
    }
    if (state->count > 0 && parsed <= state->previous) {
        return fail_field(ctx, name); /* unique and ascending */
    }
    state->previous = parsed;
    state->count++;
    return true;
}

static bool check_version_list(validator_ctx_t *ctx, const char *name)
{
    ascending_state_t state = {0, 0, 16, 1, 255};
    size_t count = 0;
    if (!check_array(ctx, name, ascending_element, &state, &count)) {
        return false;
    }
    if (count < 1) {
        return fail_field(ctx, name);
    }
    return true;
}

static bool check_missing_chunks(validator_ctx_t *ctx, const char *name)
{
    ascending_state_t state = {
        0, 0, 256, 0, (int64_t)LM_PROTOCOL_MAX_CHUNKS_PER_TRANSFER - 1};
    size_t count = 0;
    return check_array(ctx, name, ascending_element, &state, &count);
}

/* Negotiated sizes: maxFrameBytes is the outer sealed wire frame; a
 * media chunk plus chunk sub-header, inner framing, and sealed
 * overhead must fit inside it. */
static bool check_negotiated_chunk_fits(validator_ctx_t *ctx,
                                        int64_t max_frame_bytes,
                                        int64_t max_chunk_bytes)
{
    int64_t needed = max_chunk_bytes + 8 +
                     (int64_t)LM_PROTOCOL_FRAME_OVERHEAD_BYTES +
                     (int64_t)LM_PROTOCOL_SEALED_FRAME_OVERHEAD_BYTES;
    if (needed > max_frame_bytes) {
        return fail_field(ctx, "maxChunkBytes");
    }
    return true;
}

static bool check_negotiated_sizes(validator_ctx_t *ctx)
{
    int64_t max_frame = 0;
    int64_t max_chunk = 0;
    if (!check_int(ctx, "maxFrameBytes", 1024, LM_PROTOCOL_MAX_FRAME_BYTES,
                   false, &max_frame) ||
        !check_int(ctx, "maxChunkBytes", 256,
                   LM_PROTOCOL_MAX_CHUNK_DATA_BYTES, false, &max_chunk)) {
        return false;
    }
    return check_negotiated_chunk_fits(ctx, max_frame, max_chunk);
}

/* Resume fields shared by ack and nack: transferId is present exactly
 * when resume state (nextExpectedChunk and/or receivedBitmapHex) is. */
static bool check_resume_fields(validator_ctx_t *ctx)
{
    bool has_transfer = field_present(ctx, "transferId");
    if (!check_int(ctx, "transferId", 1, UINT32_MAX_I64, true, NULL) ||
        !check_int(ctx, "nextExpectedChunk", 0,
                   LM_PROTOCOL_MAX_CHUNKS_PER_TRANSFER, true, NULL) ||
        !check_hex(ctx, "receivedBitmapHex", 2,
                   LM_PROTOCOL_MAX_RESUME_BITMAP_BYTES * 2u, true)) {
        return false;
    }
    bool has_resume = field_present(ctx, "nextExpectedChunk") ||
                      field_present(ctx, "receivedBitmapHex");
    if (has_resume && !has_transfer) {
        return fail_field(ctx, "transferId");
    }
    if (has_transfer && !has_resume) {
        return fail_field(ctx, "nextExpectedChunk");
    }
    return true;
}

/* ------------------------------------------------------- media caps */
/*
 * mediaCaps (hello/pairing): the one nested object in the protocol.
 * Parsed strictly into lm_media_caps_t: unknown kind/codec/field,
 * duplicate codec offers, missing or irrelevant cap fields, empty or
 * oversize offer lists, a version other than the current one, and
 * out-of-bounds caps all fail closed (bounds via
 * lm_media_caps_validate, the same table as media/negotiation.mjs).
 * Duplicate keys at this level -- and inside each offer object --
 * were already rejected as invalid JSON by the phase-1 scan, exactly
 * like the JS codec. Absent caps are never defaulted: hello and
 * pairing require the field, a rejected pairing_response forbids it.
 */

typedef struct {
    const uint8_t *key; /* decoded-compare raw contents span */
    size_t key_len;
    vkind_t kind;
    size_t val_off;
    size_t val_len;
} member_t;

/* Members of one already-scanned object span. Defensive: returns
 * false on any surprise or more than max_members members. */
static bool parse_members(const uint8_t *payload, size_t off, size_t len,
                          member_t *members, size_t max_members,
                          size_t *count_out)
{
    scan_t s = {payload, off + len, off};
    size_t count = 0;
    scan_skip_ws(&s);
    if (!scan_consume(&s, '{')) {
        return false;
    }
    scan_skip_ws(&s);
    if (scan_consume(&s, '}')) {
        *count_out = 0;
        return true;
    }
    for (;;) {
        size_t key_off, key_len;
        scan_skip_ws(&s);
        if (!scan_string(&s, &key_off, &key_len)) {
            return false;
        }
        scan_skip_ws(&s);
        if (!scan_consume(&s, ':')) {
            return false;
        }
        scan_skip_ws(&s);
        vkind_t kind;
        size_t val_off, val_len;
        if (!scan_value(&s, 3, &kind, &val_off, &val_len)) {
            return false;
        }
        if (count >= max_members) {
            return false;
        }
        members[count].key = payload + key_off;
        members[count].key_len = key_len;
        members[count].kind = kind;
        members[count].val_off = val_off;
        members[count].val_len = val_len;
        count++;
        scan_skip_ws(&s);
        if (scan_consume(&s, '}')) {
            break;
        }
        if (!scan_consume(&s, ',')) {
            return false;
        }
    }
    *count_out = count;
    return true;
}

static const member_t *find_member(const member_t *members, size_t count,
                                   const char *name)
{
    for (size_t i = 0; i < count; i++) {
        if (string_equals(members[i].key, members[i].key_len, name)) {
            return &members[i];
        }
    }
    return NULL;
}

static bool member_int(const uint8_t *payload, const member_t *member,
                       int64_t min, int64_t max, uint32_t *out)
{
    int64_t parsed = 0;
    if (member == NULL || member->kind != V_NUMBER ||
        !num_as_int64_in_range(payload + member->val_off, member->val_len,
                               min, max, &parsed)) {
        return false;
    }
    *out = (uint32_t)parsed;
    return true;
}

/* Exact cap fields per codec, mirroring MEDIA_CAP_FIELDS in
 * protocol/src/codec.mjs. */
typedef struct {
    const char *name;
    size_t offset; /* uint32_t field offset in lm_media_offer_t */
} cap_field_t;

#define CAP_FIELD(name_, member_)                                          \
    {name_, offsetof(lm_media_offer_t, member_)}
static const cap_field_t CAP_FIELDS_PHOTO[] = {
    CAP_FIELD("maxWidth", max_width), CAP_FIELD("maxHeight", max_height),
    CAP_FIELD("maxBytes", max_bytes)};
static const cap_field_t CAP_FIELDS_VIDEO[] = {
    CAP_FIELD("maxWidth", max_width), CAP_FIELD("maxHeight", max_height),
    CAP_FIELD("maxFps", max_fps),
    CAP_FIELD("maxDurationMs", max_duration_ms),
    CAP_FIELD("maxBitrateBps", max_bitrate_bps),
    CAP_FIELD("maxBytes", max_bytes)};
static const cap_field_t CAP_FIELDS_OPUS[] = {
    CAP_FIELD("sampleRateHz", sample_rate_hz),
    CAP_FIELD("bitrateBps", bitrate_bps)};
static const cap_field_t CAP_FIELDS_PCM[] = {
    CAP_FIELD("sampleRateHz", sample_rate_hz)};

static bool parse_media_offer(const uint8_t *payload, size_t off, size_t len,
                              lm_media_kind_t kind, lm_media_offer_t *out)
{
    member_t members[8];
    size_t count = 0;
    if (!parse_members(payload, off, len, members, ENUM_COUNT(members),
                       &count)) {
        return false;
    }
    const member_t *codec_member = find_member(members, count, "codec");
    if (codec_member == NULL || codec_member->kind != V_STRING) {
        return false;
    }
    const uint8_t *raw;
    size_t raw_len;
    string_contents(payload, codec_member->val_off, codec_member->val_len,
                    &raw, &raw_len);
    lm_media_codec_t codec = LM_MEDIA_CODEC_NONE;
    const cap_field_t *fields = NULL;
    size_t field_count = 0;
    bool has_channels = false;
    bool has_bits = false;
    if (kind == LM_MEDIA_KIND_PHOTO &&
        (string_equals(raw, raw_len, "jpeg") ||
         string_equals(raw, raw_len, "png"))) {
        codec = string_equals(raw, raw_len, "jpeg") ? LM_MEDIA_CODEC_JPEG
                                                    : LM_MEDIA_CODEC_PNG;
        fields = CAP_FIELDS_PHOTO;
        field_count = ENUM_COUNT(CAP_FIELDS_PHOTO);
    } else if (kind == LM_MEDIA_KIND_VIDEO &&
               string_equals(raw, raw_len, "mp4")) {
        codec = LM_MEDIA_CODEC_MP4;
        fields = CAP_FIELDS_VIDEO;
        field_count = ENUM_COUNT(CAP_FIELDS_VIDEO);
    } else if (kind == LM_MEDIA_KIND_AUDIO &&
               string_equals(raw, raw_len, "opus")) {
        codec = LM_MEDIA_CODEC_OPUS;
        fields = CAP_FIELDS_OPUS;
        field_count = ENUM_COUNT(CAP_FIELDS_OPUS);
        has_channels = true;
    } else if (kind == LM_MEDIA_KIND_AUDIO &&
               string_equals(raw, raw_len, "pcm-wav")) {
        codec = LM_MEDIA_CODEC_PCM_WAV;
        fields = CAP_FIELDS_PCM;
        field_count = ENUM_COUNT(CAP_FIELDS_PCM);
        has_channels = true;
        has_bits = true;
    } else {
        return false; /* unknown codec, or codec for the wrong kind */
    }
    /* Exact field set: codec + this codec's cap fields, no more. */
    size_t expected = 1 + field_count + (has_channels ? 1u : 0u) +
                      (has_bits ? 1u : 0u);
    if (count != expected) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->codec = codec;
    for (size_t i = 0; i < field_count; i++) {
        uint32_t *slot =
            (uint32_t *)((uint8_t *)out + fields[i].offset);
        if (!member_int(payload, find_member(members, count, fields[i].name),
                        0, UINT32_MAX_I64, slot)) {
            return false;
        }
    }
    if (has_channels) {
        uint32_t channels = 0;
        if (!member_int(payload, find_member(members, count, "channels"), 0,
                        255, &channels)) {
            return false;
        }
        out->channels = (uint8_t)channels;
    }
    if (has_bits) {
        uint32_t bits = 0;
        if (!member_int(payload,
                        find_member(members, count, "bitsPerSample"), 0, 255,
                        &bits)) {
            return false;
        }
        out->bits_per_sample = (uint8_t)bits;
    }
    return true;
}

static bool parse_media_caps(const uint8_t *payload, size_t off, size_t len,
                             lm_media_caps_t *out)
{
    member_t members[4];
    size_t count = 0;
    if (!parse_members(payload, off, len, members, ENUM_COUNT(members),
                       &count)) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    bool have_version = false;
    for (size_t i = 0; i < count; i++) {
        const member_t *member = &members[i];
        if (string_equals(member->key, member->key_len, "version")) {
            uint32_t version = 0;
            if (!member_int(payload, member,
                            LM_PROTOCOL_MEDIA_CAPS_VERSION,
                            LM_PROTOCOL_MEDIA_CAPS_VERSION, &version)) {
                return false; /* unknown version refused, never guessed */
            }
            out->version = version;
            have_version = true;
            continue;
        }
        lm_media_kind_t kind;
        lm_media_offer_t *offers;
        size_t *offer_count;
        if (string_equals(member->key, member->key_len, "photo")) {
            kind = LM_MEDIA_KIND_PHOTO;
            offers = out->photo;
            offer_count = &out->photo_count;
        } else if (string_equals(member->key, member->key_len, "video")) {
            kind = LM_MEDIA_KIND_VIDEO;
            offers = out->video;
            offer_count = &out->video_count;
        } else if (string_equals(member->key, member->key_len, "audio")) {
            kind = LM_MEDIA_KIND_AUDIO;
            offers = out->audio;
            offer_count = &out->audio_count;
        } else {
            return false; /* unknown kind field */
        }
        if (member->kind != V_ARRAY) {
            return false;
        }
        scan_t s = {payload, member->val_off + member->val_len,
                    member->val_off + 1}; /* past '[' */
        size_t offers_seen = 0;
        scan_skip_ws(&s);
        if (scan_consume(&s, ']')) {
            return false; /* empty offer list: absent kind, never [] */
        }
        for (;;) {
            vkind_t elem_kind;
            size_t elem_off, elem_len;
            scan_skip_ws(&s);
            if (!scan_value(&s, 3, &elem_kind, &elem_off, &elem_len) ||
                elem_kind != V_OBJECT ||
                offers_seen >= LM_PROTOCOL_MEDIA_CAPS_MAX_OFFERS_PER_KIND ||
                !parse_media_offer(payload, elem_off, elem_len, kind,
                                   &offers[offers_seen])) {
                return false;
            }
            offers_seen++;
            scan_skip_ws(&s);
            if (scan_consume(&s, ']')) {
                break;
            }
            if (!scan_consume(&s, ',')) {
                return false;
            }
        }
        *offer_count = offers_seen;
    }
    if (!have_version) {
        return false;
    }
    return lm_media_caps_validate(out) == LM_OK;
}

static bool check_media_caps(validator_ctx_t *ctx)
{
    const field_val_t *value = field_value(ctx, "mediaCaps");
    if (value == NULL || value->kind != V_OBJECT) {
        return fail_field(ctx, "mediaCaps");
    }
    lm_media_caps_t caps;
    if (!parse_media_caps(ctx->payload, value->val_off, value->val_len,
                          &caps)) {
        return fail_field(ctx, "mediaCaps");
    }
    return true;
}

/* --------------------------------------------------------- validators */
/* Each mirrors its protocol/src/codec.mjs counterpart check by check,
 * in the same order, so the first reported field matches. */

static const field_spec_t HELLO_REQUEST_FIELDS[] = {
    REQ("deviceId"), REQ("supportedVersions"), REQ("capabilities"),
    REQ("firmwareVersion"), REQ("hardwareRevision"), REQ("mediaCaps")};

static bool validate_hello_request(validator_ctx_t *ctx)
{
    return check_pattern_string(ctx, "deviceId", PAT_DEVICE_ID, 8, 64) &&
           check_version_list(ctx, "supportedVersions") &&
           check_capabilities(ctx, "capabilities") &&
           check_pattern_string(ctx, "firmwareVersion", PAT_VERSION_STRING,
                                5, 32) &&
           check_pattern_string(ctx, "hardwareRevision",
                                PAT_HARDWARE_REVISION, 1, 32) &&
           check_media_caps(ctx);
}

static const field_spec_t HELLO_RESPONSE_FIELDS[] = {
    REQ("selectedVersion"), REQ("appVersion"), REQ("capabilities"),
    REQ("pairingRequired"), REQ("maxFrameBytes"), REQ("maxChunkBytes"),
    REQ("mediaCaps")};

static bool validate_hello_response(validator_ctx_t *ctx)
{
    /* selectedVersion is exactly 2: version 1 has no session fallback. */
    if (!check_int(ctx, "selectedVersion", LM_PROTOCOL_VERSION,
                   LM_PROTOCOL_VERSION, false, NULL) ||
        !check_pattern_string(ctx, "appVersion", PAT_VERSION_STRING, 5,
                              32) ||
        !check_capabilities(ctx, "capabilities") ||
        !check_bool(ctx, "pairingRequired", NULL)) {
        return false;
    }
    return check_negotiated_sizes(ctx) && check_media_caps(ctx);
}

static const field_spec_t PAIRING_REQUEST_FIELDS[] = {
    REQ("deviceId"), REQ("publicKeyHex"), REQ("fingerprintHex"),
    REQ("keyAlgorithm"), REQ("pairingMethod"),
    REQ("requestedCapabilities"), REQ("mediaCaps")};

static bool validate_pairing_request(validator_ctx_t *ctx)
{
    /* Public key and fingerprint only; no secret has a field here. */
    return check_pattern_string(ctx, "deviceId", PAT_DEVICE_ID, 8, 64) &&
           check_hex(ctx, "publicKeyHex", 64, 256, false) &&
           check_hex(ctx, "fingerprintHex", 64, 64, false) &&
           check_enum(ctx, "keyAlgorithm", ENUM_KEY_ALGORITHM,
                      ENUM_COUNT(ENUM_KEY_ALGORITHM), false, NULL) &&
           check_enum(ctx, "pairingMethod", ENUM_PAIRING_METHOD,
                      ENUM_COUNT(ENUM_PAIRING_METHOD), false, NULL) &&
           check_capabilities(ctx, "requestedCapabilities") &&
           check_media_caps(ctx);
}

static const field_spec_t PAIRING_RESPONSE_FIELDS[] = {
    REQ("accepted"), REQ("sessionId"), OPT("phonePublicKeyHex"),
    OPT("phoneFingerprintHex"), OPT("keyAlgorithm"), OPT("reason"),
    OPT("mediaCaps")};

static bool validate_pairing_response(validator_ctx_t *ctx)
{
    bool accepted = false;
    int64_t session_id = 0;
    if (!check_bool(ctx, "accepted", &accepted) ||
        !check_int(ctx, "sessionId", 0, UINT32_MAX_I64, false,
                   &session_id)) {
        return false;
    }
    if (accepted) {
        if (session_id == 0) {
            return fail_field(ctx, "sessionId");
        }
        if (!check_hex(ctx, "phonePublicKeyHex", 64, 256, false) ||
            !check_hex(ctx, "phoneFingerprintHex", 64, 64, false) ||
            !check_enum(ctx, "keyAlgorithm", ENUM_KEY_ALGORITHM,
                        ENUM_COUNT(ENUM_KEY_ALGORITHM), false, NULL) ||
            !check_media_caps(ctx)) {
            return false;
        }
        if (field_present(ctx, "reason")) {
            return fail_field(ctx, "reason");
        }
        /* Mark reason checked: present-but-absent logic above already
         * decided it; the dispatcher's unchecked-field guard must not
         * re-report it. */
        (void)field_value(ctx, "reason");
        return true;
    }
    if (session_id != 0) {
        return fail_field(ctx, "sessionId");
    }
    if (!check_enum(ctx, "reason", ENUM_PAIRING_REJECT,
                    ENUM_COUNT(ENUM_PAIRING_REJECT), false, NULL)) {
        return false;
    }
    static const char *const forbidden[] = {"phonePublicKeyHex",
                                            "phoneFingerprintHex",
                                            "keyAlgorithm", "mediaCaps"};
    for (size_t i = 0; i < ENUM_COUNT(forbidden); i++) {
        if (field_present(ctx, forbidden[i])) {
            return fail_field(ctx, forbidden[i]);
        }
        (void)field_value(ctx, forbidden[i]);
    }
    return true;
}

static const field_spec_t PAIRING_CONFIRMATION_FIELDS[] = {
    REQ("confirmed"), REQ("sessionId"), REQ("glassesFingerprintHex"),
    REQ("phoneFingerprintHex"), REQ("glassesEphemeralPublicKeyHex"),
    REQ("phoneEphemeralPublicKeyHex"), REQ("expiresInMs"),
    REQ("attemptDigestHex")};

static bool validate_pairing_confirmation(validator_ctx_t *ctx)
{
    /* Owner decision bound to one attempt; the 8-digit code has no
     * field here. Shape only: lm_protocol must match every bound
     * value against the live attempt, recompute the attempt digest,
     * enforce expiry, and abort on duplicate/replay/rejection. */
    return check_bool(ctx, "confirmed", NULL) &&
           check_int(ctx, "sessionId", 1, UINT32_MAX_I64, false, NULL) &&
           check_hex(ctx, "glassesFingerprintHex", 64, 64, false) &&
           check_hex(ctx, "phoneFingerprintHex", 64, 64, false) &&
           check_hex(ctx, "glassesEphemeralPublicKeyHex", 64, 64,
                     false) &&
           check_hex(ctx, "phoneEphemeralPublicKeyHex", 64, 64, false) &&
           check_int(ctx, "expiresInMs",
                     LM_PROTOCOL_PAIRING_CONFIRMATION_MIN_EXPIRES_IN_MS,
                     LM_PROTOCOL_PAIRING_CONFIRMATION_MAX_EXPIRES_IN_MS,
                     false, NULL) &&
           check_hex(ctx, "attemptDigestHex", 64, 64, false) &&
           check_string_fields_differ(ctx, "glassesFingerprintHex",
                                      "phoneFingerprintHex") &&
           check_string_fields_differ(ctx,
                                      "glassesEphemeralPublicKeyHex",
                                      "phoneEphemeralPublicKeyHex");
}

static const field_spec_t PAIRING_REPEAT_REQUEST_FIELDS[] = {
    REQ("sessionId"), REQ("requestId"), REQ("glassesFingerprintHex"),
    REQ("phoneFingerprintHex"), REQ("glassesEphemeralPublicKeyHex"),
    REQ("phoneEphemeralPublicKeyHex"), REQ("expiresInMs"),
    REQ("requestDigestHex")};

static bool validate_pairing_repeat_request(validator_ctx_t *ctx)
{
    /* D3 repeat-code request bound to one attempt; the 8-digit code
     * has no field here. Shape only: lm_protocol must match every
     * bound value against the live attempt, recompute the request
     * digest, enforce the next requestId, the per-attempt cap, the
     * minimum interval, and the pairing-window deadline, replaying
     * the digits only on the private glasses speaker and replaying
     * nothing at all on any failure. */
    return check_int(ctx, "sessionId", 1, UINT32_MAX_I64, false, NULL) &&
           check_int(ctx, "requestId", 1,
                     LM_PROTOCOL_PAIRING_REPEAT_MAX_REQUESTS_PER_ATTEMPT,
                     false, NULL) &&
           check_hex(ctx, "glassesFingerprintHex", 64, 64, false) &&
           check_hex(ctx, "phoneFingerprintHex", 64, 64, false) &&
           check_hex(ctx, "glassesEphemeralPublicKeyHex", 64, 64,
                     false) &&
           check_hex(ctx, "phoneEphemeralPublicKeyHex", 64, 64, false) &&
           check_int(ctx, "expiresInMs",
                     LM_PROTOCOL_PAIRING_REPEAT_MIN_EXPIRES_IN_MS,
                     LM_PROTOCOL_PAIRING_REPEAT_MAX_EXPIRES_IN_MS, false,
                     NULL) &&
           check_hex(ctx, "requestDigestHex", 64, 64, false) &&
           check_string_fields_differ(ctx, "glassesFingerprintHex",
                                      "phoneFingerprintHex") &&
           check_string_fields_differ(ctx,
                                      "glassesEphemeralPublicKeyHex",
                                      "phoneEphemeralPublicKeyHex");
}

static const field_spec_t AUTH_CHALLENGE_FIELDS[] = {
    REQ("challengeId"), REQ("nonceHex"), REQ("expiresInMs"),
    REQ("keyAlgorithm"), REQ("ephemeralPublicKeyHex"),
    REQ("ephemeralKeyAlgorithm")};

static bool validate_auth_challenge(validator_ctx_t *ctx)
{
    /* Version 2 auth is exactly Ed25519 identity + X25519 ephemeral. */
    return check_int(ctx, "challengeId", 1, UINT32_MAX_I64, false, NULL) &&
           check_hex(ctx, "nonceHex", 64, 64, false) &&
           check_int(ctx, "expiresInMs", 1000, 60000, false, NULL) &&
           check_const_string(ctx, "keyAlgorithm", "ed25519") &&
           check_hex(ctx, "ephemeralPublicKeyHex", 64, 64, false) &&
           check_const_string(ctx, "ephemeralKeyAlgorithm", "x25519");
}

static const field_spec_t AUTH_RESPONSE_FIELDS[] = {
    REQ("challengeId"), REQ("signatureHex"), REQ("keyAlgorithm"),
    REQ("ephemeralPublicKeyHex"), REQ("ephemeralKeyAlgorithm")};

static bool validate_auth_response(validator_ctx_t *ctx)
{
    return check_int(ctx, "challengeId", 1, UINT32_MAX_I64, false, NULL) &&
           check_hex(ctx, "signatureHex", 128, 128, false) &&
           check_const_string(ctx, "keyAlgorithm", "ed25519") &&
           check_hex(ctx, "ephemeralPublicKeyHex", 64, 64, false) &&
           check_const_string(ctx, "ephemeralKeyAlgorithm", "x25519");
}

static const field_spec_t SESSION_READY_FIELDS[] = {
    REQ("heartbeatIntervalMs"), REQ("maxFrameBytes"), REQ("maxChunkBytes"),
    REQ("authMethod")};

static bool validate_session_ready(validator_ctx_t *ctx)
{
    int64_t max_frame = 0;
    int64_t max_chunk = 0;
    if (!check_int(ctx, "heartbeatIntervalMs", 1000, 60000, false, NULL) ||
        !check_int(ctx, "maxFrameBytes", 1024,
                   LM_PROTOCOL_MAX_FRAME_BYTES, false, &max_frame) ||
        !check_int(ctx, "maxChunkBytes", 256,
                   LM_PROTOCOL_MAX_CHUNK_DATA_BYTES, false, &max_chunk) ||
        !check_const_string(ctx, "authMethod",
                            "signed_ephemeral_x25519")) {
        return false;
    }
    return check_negotiated_chunk_fits(ctx, max_frame, max_chunk);
}

static const field_spec_t HEARTBEAT_FIELDS[] = {REQ("uptimeMs")};

static bool validate_heartbeat(validator_ctx_t *ctx)
{
    return check_int(ctx, "uptimeMs", 0, MAX_UPTIME_MS, false, NULL);
}

static const field_spec_t DEVICE_STATUS_FIELDS[] = {
    REQ("batteryPercent"), REQ("charging"), REQ("muteState"),
    REQ("captureState"), REQ("storageFreeBytes"),
    OPT("temperatureCelsius"), OPT("lastErrorCode")};

static bool check_temperature(validator_ctx_t *ctx)
{
    const field_val_t *value = field_value(ctx, "temperatureCelsius");
    if (value == NULL) {
        return true; /* optional */
    }
    if (value->kind != V_NUMBER) {
        return fail_field(ctx, "temperatureCelsius");
    }
    num_t number;
    if (!num_parse(ctx->payload + value->val_off, value->val_len,
                   &number) ||
        num_cmp_int64(&number, -20) < 0 ||
        num_cmp_int64(&number, 80) > 0) {
        return fail_field(ctx, "temperatureCelsius");
    }
    return true;
}

static bool validate_device_status(validator_ctx_t *ctx)
{
    return check_int(ctx, "batteryPercent", 0, 100, false, NULL) &&
           check_bool(ctx, "charging", NULL) &&
           check_enum(ctx, "muteState", ENUM_MUTE_STATE,
                      ENUM_COUNT(ENUM_MUTE_STATE), false, NULL) &&
           check_enum(ctx, "captureState", ENUM_CAPTURE_STATE,
                      ENUM_COUNT(ENUM_CAPTURE_STATE), false, NULL) &&
           check_int(ctx, "storageFreeBytes", 0, MAX_STORAGE_BYTES, false,
                     NULL) &&
           check_temperature(ctx) &&
           check_enum(ctx, "lastErrorCode", ENUM_ERROR_CODE,
                      ENUM_COUNT(ENUM_ERROR_CODE), true, NULL);
}

static const field_spec_t CONTROL_EVENT_FIELDS[] = {
    REQ("event"), REQ("requestId"), REQ("uptimeMs")};

static bool validate_control_event(validator_ctx_t *ctx)
{
    /* Shape only: origin/mute policy is the receiver's job. */
    return check_enum(ctx, "event", ENUM_CONTROL_EVENT,
                      ENUM_COUNT(ENUM_CONTROL_EVENT), false, NULL) &&
           check_int(ctx, "requestId", 1, UINT32_MAX_I64, false, NULL) &&
           check_int(ctx, "uptimeMs", 0, MAX_UPTIME_MS, false, NULL);
}

static const field_spec_t CAPTURE_STATE_FIELDS[] = {
    REQ("state"), REQ("requestId"), REQ("muteState"), OPT("mediaKind"),
    OPT("startedAtUptimeMs")};

static bool validate_capture_state(validator_ctx_t *ctx)
{
    int state = -1;
    int media_kind = -1;
    int64_t request_id = 0;
    if (!check_enum(ctx, "state", ENUM_CAPTURE_STATE,
                    ENUM_COUNT(ENUM_CAPTURE_STATE), false, &state) ||
        !check_int(ctx, "requestId", 0, UINT32_MAX_I64, false,
                   &request_id) ||
        !check_enum(ctx, "muteState", ENUM_MUTE_STATE,
                    ENUM_COUNT(ENUM_MUTE_STATE), false, NULL) ||
        !check_enum(ctx, "mediaKind", ENUM_MEDIA_KIND,
                    ENUM_COUNT(ENUM_MEDIA_KIND), true, &media_kind) ||
        !check_int(ctx, "startedAtUptimeMs", 0, MAX_UPTIME_MS, true,
                   NULL)) {
        return false;
    }
    /* capturing_photo / recording_video / recording_audio are enum
     * indexes 2 / 3 / 4 and require mediaKind photo / video / audio. */
    if (state >= 2 && state <= 4 && media_kind != state - 2) {
        return fail_field(ctx, "mediaKind");
    }
    if (state == 0 && request_id != 0) { /* idle */
        return fail_field(ctx, "requestId");
    }
    if (state != 0 && state != 7 && request_id == 0) { /* not idle/error */
        return fail_field(ctx, "requestId");
    }
    return true;
}

static const field_spec_t MEDIA_METADATA_FIELDS[] = {
    REQ("transferId"), REQ("requestId"), REQ("kind"), REQ("mimeType"),
    REQ("totalBytes"), REQ("chunkSize"), REQ("chunkCount"),
    REQ("sha256Hex"), OPT("width"), OPT("height"), OPT("durationMs"),
    OPT("capturedAtEpochMs")};

static bool validate_media_metadata(validator_ctx_t *ctx)
{
    int kind = -1;
    int mime = -1;
    int64_t total_bytes = 0;
    int64_t chunk_size = 0;
    int64_t chunk_count = 0;
    if (!check_int(ctx, "transferId", 1, UINT32_MAX_I64, false, NULL) ||
        !check_int(ctx, "requestId", 1, UINT32_MAX_I64, false, NULL) ||
        !check_enum(ctx, "kind", ENUM_MEDIA_KIND,
                    ENUM_COUNT(ENUM_MEDIA_KIND), false, &kind) ||
        !check_enum(ctx, "mimeType", ENUM_MIME_TYPE,
                    ENUM_COUNT(ENUM_MIME_TYPE), false, &mime)) {
        return false;
    }
    if (MIME_KIND_INDEX[mime] != kind) {
        return fail_field(ctx, "mimeType");
    }
    static const int64_t max_by_kind[] = {LM_PROTOCOL_MAX_PHOTO_BYTES,
                                          LM_PROTOCOL_MAX_VIDEO_BYTES,
                                          LM_PROTOCOL_MAX_AUDIO_BYTES};
    if (!check_int(ctx, "totalBytes", 1, max_by_kind[kind], false,
                   &total_bytes) ||
        !check_int(ctx, "chunkSize", 1, LM_PROTOCOL_MAX_CHUNK_DATA_BYTES,
                   false, &chunk_size) ||
        !check_int(ctx, "chunkCount", 1,
                   LM_PROTOCOL_MAX_CHUNKS_PER_TRANSFER, false,
                   &chunk_count)) {
        return false;
    }
    if (chunk_count != (total_bytes + chunk_size - 1) / chunk_size) {
        return fail_field(ctx, "chunkCount");
    }
    if (!check_hex(ctx, "sha256Hex", 64, 64, false) ||
        !check_int(ctx, "capturedAtEpochMs", 0, MAX_EPOCH_MS, true,
                   NULL)) {
        return false;
    }
    if (kind == 2) { /* audio carries no dimensions */
        if (field_present(ctx, "width") || field_present(ctx, "height")) {
            return fail_field(ctx, "width");
        }
        (void)field_value(ctx, "width");
        (void)field_value(ctx, "height");
    } else {
        int64_t width = 0;
        int64_t height = 0;
        if (!check_int(ctx, "width", 16, 16384, false, &width) ||
            !check_int(ctx, "height", 16, 16384, false, &height)) {
            return false;
        }
        if (width * height > MAX_PIXELS) {
            return fail_field(ctx, "width");
        }
    }
    if (kind == 0) { /* photo carries no duration */
        if (field_present(ctx, "durationMs")) {
            return fail_field(ctx, "durationMs");
        }
        (void)field_value(ctx, "durationMs");
        return true;
    }
    return check_int(ctx, "durationMs", 1, LM_PROTOCOL_MAX_DURATION_MS,
                     false, NULL);
}

static const field_spec_t ACK_FIELDS[] = {
    REQ("ackedSequence"), REQ("status"), OPT("transferId"),
    OPT("nextExpectedChunk"), OPT("receivedBitmapHex")};

static bool validate_ack(validator_ctx_t *ctx)
{
    return check_int(ctx, "ackedSequence", 1, UINT32_MAX_I64, false,
                     NULL) &&
           check_enum(ctx, "status", ENUM_ACK_STATUS,
                      ENUM_COUNT(ENUM_ACK_STATUS), false, NULL) &&
           check_resume_fields(ctx);
}

static const field_spec_t NACK_FIELDS[] = {
    REQ("nackedSequence"), REQ("reason"), OPT("transferId"),
    OPT("nextExpectedChunk"), OPT("receivedBitmapHex"),
    OPT("missingChunks"), OPT("retryAfterMs")};

static bool validate_nack(validator_ctx_t *ctx)
{
    if (!check_int(ctx, "nackedSequence", 1, UINT32_MAX_I64, false,
                   NULL) ||
        !check_enum(ctx, "reason", ENUM_NACK_REASON,
                    ENUM_COUNT(ENUM_NACK_REASON), false, NULL) ||
        !check_resume_fields(ctx)) {
        return false;
    }
    if (field_present(ctx, "missingChunks")) {
        if (!field_present(ctx, "transferId")) {
            return fail_field(ctx, "transferId");
        }
        if (!check_missing_chunks(ctx, "missingChunks")) {
            return false;
        }
    } else {
        (void)field_value(ctx, "missingChunks");
    }
    return check_int(ctx, "retryAfterMs", 0, 60000, true, NULL);
}

static const field_spec_t CANCEL_FIELDS[] = {
    REQ("target"), REQ("reason"), OPT("transferId"), OPT("requestId")};

static bool validate_cancel(validator_ctx_t *ctx)
{
    int target = -1;
    if (!check_enum(ctx, "target", ENUM_CANCEL_TARGET,
                    ENUM_COUNT(ENUM_CANCEL_TARGET), false, &target) ||
        !check_enum(ctx, "reason", ENUM_CANCEL_REASON,
                    ENUM_COUNT(ENUM_CANCEL_REASON), false, NULL) ||
        !check_int(ctx, "transferId", 1, UINT32_MAX_I64, true, NULL) ||
        !check_int(ctx, "requestId", 1, UINT32_MAX_I64, true, NULL)) {
        return false;
    }
    bool has_transfer = field_present(ctx, "transferId");
    bool has_request = field_present(ctx, "requestId");
    if (target == 0) { /* transfer */
        if (!has_transfer) {
            return fail_field(ctx, "transferId");
        }
        if (has_request) {
            return fail_field(ctx, "requestId");
        }
    } else if (target == 4) { /* session carries no ids */
        if (has_transfer || has_request) {
            return fail_field(ctx, "target");
        }
    } else { /* request / capture / playback */
        if (!has_request) {
            return fail_field(ctx, "requestId");
        }
        if (has_transfer) {
            return fail_field(ctx, "transferId");
        }
    }
    return true;
}

static const field_spec_t ERROR_FIELDS[] = {
    REQ("code"), REQ("message"), REQ("retryable"),
    OPT("relatedSequence")};

static bool check_error_message(validator_ctx_t *ctx)
{
    const uint8_t *raw = NULL;
    size_t raw_len = 0;
    bool present = false;
    if (!field_string(ctx, "message", false, &raw, &raw_len, &present)) {
        return false;
    }
    /* Diagnostics only: bounded, no control characters, and senders
     * must never put personal data or secrets in it. */
    str_iter_t it = {raw, raw_len, 0};
    size_t length = 0;
    uint32_t cp;
    size_t units;
    while (str_next(&it, &cp, &units)) {
        length += units;
        if (length > 256 || cp <= 0x1Fu || cp == 0x7Fu) {
            return fail_field(ctx, "message");
        }
    }
    if (length < 1) {
        return fail_field(ctx, "message");
    }
    return true;
}

static bool validate_error(validator_ctx_t *ctx)
{
    return check_enum(ctx, "code", ENUM_ERROR_CODE,
                      ENUM_COUNT(ENUM_ERROR_CODE), false, NULL) &&
           check_error_message(ctx) &&
           check_bool(ctx, "retryable", NULL) &&
           check_int(ctx, "relatedSequence", 1, UINT32_MAX_I64, true,
                     NULL);
}

static const field_spec_t DISCONNECT_FIELDS[] = {
    REQ("reason"), REQ("willReconnect"), OPT("retryAfterMs")};

static bool validate_disconnect(validator_ctx_t *ctx)
{
    bool will_reconnect = false;
    if (!check_enum(ctx, "reason", ENUM_DISCONNECT_REASON,
                    ENUM_COUNT(ENUM_DISCONNECT_REASON), false, NULL) ||
        !check_bool(ctx, "willReconnect", &will_reconnect) ||
        !check_int(ctx, "retryAfterMs", 0, 3600000, true, NULL)) {
        return false;
    }
    if (!will_reconnect && field_present(ctx, "retryAfterMs")) {
        return fail_field(ctx, "retryAfterMs");
    }
    return true;
}

/* Indexed by type code - 1. Binary types have no JSON spec. */
static const type_spec_t TYPE_SPECS[] = {
    [LM_MSG_HELLO_REQUEST - 1] = {HELLO_REQUEST_FIELDS,
                                  ENUM_COUNT(HELLO_REQUEST_FIELDS),
                                  validate_hello_request},
    [LM_MSG_HELLO_RESPONSE - 1] = {HELLO_RESPONSE_FIELDS,
                                   ENUM_COUNT(HELLO_RESPONSE_FIELDS),
                                   validate_hello_response},
    [LM_MSG_PAIRING_REQUEST - 1] = {PAIRING_REQUEST_FIELDS,
                                    ENUM_COUNT(PAIRING_REQUEST_FIELDS),
                                    validate_pairing_request},
    [LM_MSG_PAIRING_RESPONSE - 1] = {PAIRING_RESPONSE_FIELDS,
                                     ENUM_COUNT(PAIRING_RESPONSE_FIELDS),
                                     validate_pairing_response},
    [LM_MSG_AUTH_CHALLENGE - 1] = {AUTH_CHALLENGE_FIELDS,
                                   ENUM_COUNT(AUTH_CHALLENGE_FIELDS),
                                   validate_auth_challenge},
    [LM_MSG_AUTH_RESPONSE - 1] = {AUTH_RESPONSE_FIELDS,
                                  ENUM_COUNT(AUTH_RESPONSE_FIELDS),
                                  validate_auth_response},
    [LM_MSG_SESSION_READY - 1] = {SESSION_READY_FIELDS,
                                  ENUM_COUNT(SESSION_READY_FIELDS),
                                  validate_session_ready},
    [LM_MSG_HEARTBEAT - 1] = {HEARTBEAT_FIELDS,
                              ENUM_COUNT(HEARTBEAT_FIELDS),
                              validate_heartbeat},
    [LM_MSG_DEVICE_STATUS - 1] = {DEVICE_STATUS_FIELDS,
                                  ENUM_COUNT(DEVICE_STATUS_FIELDS),
                                  validate_device_status},
    [LM_MSG_CONTROL_EVENT - 1] = {CONTROL_EVENT_FIELDS,
                                  ENUM_COUNT(CONTROL_EVENT_FIELDS),
                                  validate_control_event},
    [LM_MSG_CAPTURE_STATE - 1] = {CAPTURE_STATE_FIELDS,
                                  ENUM_COUNT(CAPTURE_STATE_FIELDS),
                                  validate_capture_state},
    [LM_MSG_MEDIA_METADATA - 1] = {MEDIA_METADATA_FIELDS,
                                   ENUM_COUNT(MEDIA_METADATA_FIELDS),
                                   validate_media_metadata},
    [LM_MSG_MEDIA_CHUNK - 1] = {NULL, 0, NULL},
    [LM_MSG_ACK - 1] = {ACK_FIELDS, ENUM_COUNT(ACK_FIELDS), validate_ack},
    [LM_MSG_NACK - 1] = {NACK_FIELDS, ENUM_COUNT(NACK_FIELDS),
                         validate_nack},
    [LM_MSG_CANCEL - 1] = {CANCEL_FIELDS, ENUM_COUNT(CANCEL_FIELDS),
                           validate_cancel},
    [LM_MSG_ERROR - 1] = {ERROR_FIELDS, ENUM_COUNT(ERROR_FIELDS),
                          validate_error},
    [LM_MSG_DISCONNECT - 1] = {DISCONNECT_FIELDS,
                               ENUM_COUNT(DISCONNECT_FIELDS),
                               validate_disconnect},
    [LM_MSG_SEALED_FRAME - 1] = {NULL, 0, NULL},
    [LM_MSG_PAIRING_CONFIRMATION - 1] = {
        PAIRING_CONFIRMATION_FIELDS,
        ENUM_COUNT(PAIRING_CONFIRMATION_FIELDS),
        validate_pairing_confirmation},
    [LM_MSG_PAIRING_REPEAT_REQUEST - 1] = {
        PAIRING_REPEAT_REQUEST_FIELDS,
        ENUM_COUNT(PAIRING_REPEAT_REQUEST_FIELDS),
        validate_pairing_repeat_request},
};

/* ------------------------------------------------------------ dispatch */

lm_codec_err_t lm_json_validate_payload(lm_msg_type_t type,
                                        const uint8_t *payload,
                                        size_t payload_len,
                                        const char **field_out)
{
    if (field_out != NULL) {
        *field_out = NULL;
    }
    if (payload == NULL) {
        return LM_CODEC_ERR_INVALID_ARGUMENT;
    }
    if (!lm_protocol_is_known_type((uint16_t)type)) {
        return LM_CODEC_ERR_UNKNOWN_TYPE;
    }
    const type_spec_t *spec = &TYPE_SPECS[type - 1];
    if (spec->validate == NULL) {
        return LM_CODEC_ERR_VALIDATION; /* binary payload, not JSON */
    }
    if (payload_len > LM_PROTOCOL_MAX_CONTROL_PAYLOAD_BYTES) {
        return LM_CODEC_ERR_PAYLOAD_TOO_LARGE;
    }
    if (!valid_utf8(payload, payload_len)) {
        return LM_CODEC_ERR_INVALID_UTF8;
    }

    validator_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.payload = payload;
    ctx.fields = spec->fields;
    ctx.field_count = spec->field_count;

    /* Phase 1: scan the whole payload. */
    scan_t s = {payload, payload_len, 0};
    scan_skip_ws(&s);
    if (s.pos >= s.len) {
        return LM_CODEC_ERR_INVALID_JSON;
    }
    if (s.p[s.pos] != '{') {
        /* Well-formed non-object JSON is a validation failure (the JS
         * payload must be a plain object); malformed is invalid JSON. */
        vkind_t kind;
        size_t off, len;
        if (!scan_value(&s, 0, &kind, &off, &len)) {
            return LM_CODEC_ERR_INVALID_JSON;
        }
        scan_skip_ws(&s);
        return s.pos == s.len ? LM_CODEC_ERR_VALIDATION
                              : LM_CODEC_ERR_INVALID_JSON;
    }
    s.pos++; /* '{' */
    uint16_t key_offs[JSON_MAX_MEMBERS];
    uint16_t key_lens[JSON_MAX_MEMBERS];
    size_t member_count = 0;
    bool has_unknown = false;
    bool too_many_members = false;
    scan_skip_ws(&s);
    if (!scan_consume(&s, '}')) {
        for (;;) {
            size_t key_off, key_len;
            scan_skip_ws(&s);
            if (!scan_string(&s, &key_off, &key_len)) {
                return LM_CODEC_ERR_INVALID_JSON;
            }
            /* Duplicate keys, decoded: an escaped spelling of an
             * earlier key is the same key. */
            size_t stored = member_count < JSON_MAX_MEMBERS
                                ? member_count
                                : JSON_MAX_MEMBERS;
            for (size_t i = 0; i < stored; i++) {
                if (strings_equal(payload + key_offs[i], key_lens[i],
                                  payload + key_off, key_len)) {
                    return LM_CODEC_ERR_INVALID_JSON;
                }
            }
            if (member_count < JSON_MAX_MEMBERS) {
                key_offs[member_count] = (uint16_t)key_off;
                key_lens[member_count] = (uint16_t)key_len;
            } else {
                too_many_members = true;
            }
            member_count++;
            scan_skip_ws(&s);
            if (!scan_consume(&s, ':')) {
                return LM_CODEC_ERR_INVALID_JSON;
            }
            scan_skip_ws(&s);
            vkind_t kind;
            size_t val_off, val_len;
            if (!scan_value(&s, 1, &kind, &val_off, &val_len)) {
                return LM_CODEC_ERR_INVALID_JSON;
            }
            int index = -1;
            for (size_t i = 0; i < spec->field_count; i++) {
                if (string_equals(payload + key_off, key_len,
                                  spec->fields[i].name)) {
                    index = (int)i;
                    break;
                }
            }
            if (index < 0) {
                has_unknown = true;
            } else {
                ctx.values[index].val_off = (uint16_t)val_off;
                ctx.values[index].val_len = (uint16_t)val_len;
                ctx.values[index].kind = (uint8_t)kind;
                ctx.values[index].present = true;
            }
            scan_skip_ws(&s);
            if (scan_consume(&s, '}')) {
                break;
            }
            if (!scan_consume(&s, ',')) {
                return LM_CODEC_ERR_INVALID_JSON;
            }
        }
    }
    scan_skip_ws(&s);
    if (s.pos != s.len) {
        return LM_CODEC_ERR_INVALID_JSON; /* trailing bytes */
    }

    /* Phase 2: field rules. Unknown fields first, then missing
     * required, then the per-type checks -- the JS checkFields order. */
    if (has_unknown || too_many_members) {
        return LM_CODEC_ERR_VALIDATION;
    }
    for (size_t i = 0; i < spec->field_count; i++) {
        if (spec->fields[i].required && !ctx.values[i].present) {
            if (field_out != NULL) {
                *field_out = spec->fields[i].name;
            }
            return LM_CODEC_ERR_VALIDATION;
        }
    }
    if (!spec->validate(&ctx)) {
        if (field_out != NULL) {
            *field_out = ctx.err_field;
        }
        return LM_CODEC_ERR_VALIDATION;
    }
    /* Fail closed if a validator ever forgets a present field: an
     * unchecked field must never pass silently. */
    for (size_t i = 0; i < spec->field_count; i++) {
        if (ctx.values[i].present &&
            (ctx.checked_mask & ((uint32_t)1 << i)) == 0) {
            if (field_out != NULL) {
                *field_out = spec->fields[i].name;
            }
            return LM_CODEC_ERR_VALIDATION;
        }
    }
    return LM_CODEC_OK;
}

lm_codec_err_t lm_json_validate_frame(const lm_frame_t *frame,
                                      const char **field_out)
{
    if (field_out != NULL) {
        *field_out = NULL;
    }
    if (frame == NULL) {
        return LM_CODEC_ERR_INVALID_ARGUMENT;
    }
    return lm_json_validate_payload(frame->type, frame->payload,
                                    frame->payload_len, field_out);
}

lm_codec_err_t lm_json_extract_media_caps(lm_msg_type_t type,
                                          const uint8_t *payload,
                                          size_t payload_len,
                                          lm_media_caps_t *caps_out,
                                          const char **field_out)
{
    if (field_out != NULL) {
        *field_out = NULL;
    }
    if (caps_out == NULL) {
        return LM_CODEC_ERR_INVALID_ARGUMENT;
    }
    memset(caps_out, 0, sizeof(*caps_out));
    if (type != LM_MSG_HELLO_REQUEST && type != LM_MSG_HELLO_RESPONSE &&
        type != LM_MSG_PAIRING_REQUEST && type != LM_MSG_PAIRING_RESPONSE) {
        if (field_out != NULL) {
            *field_out = "mediaCaps";
        }
        return LM_CODEC_ERR_VALIDATION;
    }
    lm_codec_err_t err =
        lm_json_validate_payload(type, payload, payload_len, field_out);
    if (err != LM_CODEC_OK) {
        return err;
    }
    /* Validated: locate the top-level mediaCaps member (never a
     * nested namesake) and parse it again into the output. A
     * rejected pairing_response has no mediaCaps and fails here. */
    member_t members[JSON_MAX_FIELDS];
    size_t count = 0;
    if (!parse_members(payload, 0, payload_len, members,
                       ENUM_COUNT(members), &count)) {
        if (field_out != NULL) {
            *field_out = "mediaCaps";
        }
        return LM_CODEC_ERR_VALIDATION;
    }
    const member_t *caps_member = find_member(members, count, "mediaCaps");
    if (caps_member == NULL || caps_member->kind != V_OBJECT ||
        !parse_media_caps(payload, caps_member->val_off,
                          caps_member->val_len, caps_out)) {
        memset(caps_out, 0, sizeof(*caps_out));
        if (field_out != NULL) {
            *field_out = "mediaCaps";
        }
        return LM_CODEC_ERR_VALIDATION;
    }
    return LM_CODEC_OK;
}

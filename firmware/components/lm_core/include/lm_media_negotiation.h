#ifndef LM_MEDIA_NEGOTIATION_H
#define LM_MEDIA_NEGOTIATION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "lm_err.h"

/*
 * Media codec negotiation structure (docs/media-negotiation.md).
 *
 * Pure, deterministic selection of photo/video/audio codecs and caps
 * between the glasses and the phone. Mirrors media/negotiation.mjs;
 * media/negotiation-vectors.json is the shared vector set both sides
 * are tested against (transcribed in
 * firmware/host-tests/test_media_negotiation.c). This module
 * negotiates only: it does not capture, encode, decode, or transport
 * anything, and it never starts a capture. Capture stays deliberate
 * and user-initiated in the layers above, microphone mute stays a
 * physical product requirement, and private glasses audio never
 * falls back to a phone speaker.
 *
 * Fail-closed rules (same as the JS mirror):
 *   - Unknown codecs, codecs offered for the wrong kind, duplicate
 *     offers, irrelevant cap fields set, and out-of-bounds caps are
 *     invalid, never ignored.
 *   - A caps version this build does not understand is refused, not
 *     guessed at: the meaning of its cap fields is unknown.
 *   - No common codec, an unavailable required codec, or an
 *     intersection below the quality floor refuses the whole
 *     negotiation and zeroes the result. There is no partial
 *     selection and no substitution.
 *   - No silent downgrade: offer array order is preference order,
 *     and the result reports the preference rank, how many preferred
 *     codecs were unavailable, how many candidates were skipped
 *     below the floor, and whether caps were reduced by
 *     intersection. A caller that needs one exact codec sets
 *     `required` and gets a refusal instead of a substitute. The
 *     caller must accept the reported result before capture starts.
 *
 * No allocation, no logging, no hardware. One owner at a time.
 */

#define LM_MEDIA_NEGOTIATION_VERSION 1u
#define LM_MEDIA_MAX_OFFERS_PER_KIND 4u

/* Bounds and floors; identical values in media/negotiation.mjs. */
#define LM_MEDIA_MIN_DIMENSION 16u
#define LM_MEDIA_MAX_DIMENSION 8192u
#define LM_MEDIA_MAX_PIXELS (8192u * 4096u)
#define LM_MEDIA_MIN_PHOTO_BYTES 1024u
#define LM_MEDIA_MAX_PHOTO_BYTES (64u * 1024u * 1024u)
#define LM_MEDIA_MIN_VIDEO_BYTES 1024u
#define LM_MEDIA_MAX_VIDEO_BYTES (512u * 1024u * 1024u)
#define LM_MEDIA_MIN_FPS 1u
#define LM_MEDIA_MAX_FPS 60u
#define LM_MEDIA_MIN_DURATION_MS 100u
#define LM_MEDIA_MAX_DURATION_MS 600000u
#define LM_MEDIA_MIN_VIDEO_BITRATE_BPS 50000u
#define LM_MEDIA_MAX_VIDEO_BITRATE_BPS 50000000u
/* The internal audio pipeline is 16 kHz mono s16 PCM
 * (docs/audio-pipeline.md); negotiation never resamples or
 * re-channels to make an offer fit. */
#define LM_MEDIA_AUDIO_SAMPLE_RATE_HZ 16000u
#define LM_MEDIA_AUDIO_CHANNELS 1u
#define LM_MEDIA_PCM_BITS_PER_SAMPLE 16u

/* Quality floors: an intersection below a floor is not a usable
 * format, so the candidate is skipped (and reported) rather than
 * silently degraded. Proposals to confirm on hardware, not quality
 * claims. */
#define LM_MEDIA_FLOOR_PHOTO_WIDTH 640u
#define LM_MEDIA_FLOOR_PHOTO_HEIGHT 480u
#define LM_MEDIA_FLOOR_PHOTO_BYTES 65536u
#define LM_MEDIA_FLOOR_VIDEO_WIDTH 640u
#define LM_MEDIA_FLOOR_VIDEO_HEIGHT 360u
#define LM_MEDIA_FLOOR_VIDEO_FPS 15u
#define LM_MEDIA_FLOOR_VIDEO_DURATION_MS 1000u
#define LM_MEDIA_FLOOR_VIDEO_BITRATE_BPS 400000u
#define LM_MEDIA_FLOOR_VIDEO_BYTES 262144u
#define LM_MEDIA_FLOOR_OPUS_BITRATE_BPS 16000u

typedef enum {
    LM_MEDIA_KIND_PHOTO = 0,
    LM_MEDIA_KIND_VIDEO,
    LM_MEDIA_KIND_AUDIO,
    LM_MEDIA_KIND_COUNT
} lm_media_kind_t;

#define LM_MEDIA_KIND_MASK(kind) (1u << (kind))
#define LM_MEDIA_KIND_MASK_ALL                                             \
    (LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_PHOTO) |                             \
     LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_VIDEO) |                             \
     LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_AUDIO))

typedef enum {
    LM_MEDIA_CODEC_NONE = 0,
    LM_MEDIA_CODEC_JPEG,    /* photo */
    LM_MEDIA_CODEC_PNG,     /* photo */
    LM_MEDIA_CODEC_MP4,     /* video */
    LM_MEDIA_CODEC_OPUS,    /* audio */
    LM_MEDIA_CODEC_PCM_WAV  /* audio */
} lm_media_codec_t;

/*
 * One codec offer. Only the cap fields for the codec may be set;
 * every other field must be zero (strict, like the JS mirror's exact
 * field set):
 *   jpeg/png: max_width, max_height, max_bytes
 *   mp4:      max_width, max_height, max_fps, max_duration_ms,
 *             max_bitrate_bps, max_bytes
 *   opus:     sample_rate_hz, channels, bitrate_bps
 *   pcm-wav:  sample_rate_hz, channels, bits_per_sample
 */
typedef struct {
    lm_media_codec_t codec;
    uint32_t max_width;
    uint32_t max_height;
    uint32_t max_bytes;
    uint32_t max_fps;
    uint32_t max_duration_ms;
    uint32_t max_bitrate_bps;
    uint32_t sample_rate_hz;
    uint32_t bitrate_bps; /* opus only */
    uint8_t channels;
    uint8_t bits_per_sample; /* pcm-wav only */
} lm_media_offer_t;

/* One peer's caps. Offer arrays are in preference order; a count of
 * zero means the kind is not offered. */
typedef struct {
    uint32_t version; /* LM_MEDIA_NEGOTIATION_VERSION */
    lm_media_offer_t photo[LM_MEDIA_MAX_OFFERS_PER_KIND];
    size_t photo_count;
    lm_media_offer_t video[LM_MEDIA_MAX_OFFERS_PER_KIND];
    size_t video_count;
    lm_media_offer_t audio[LM_MEDIA_MAX_OFFERS_PER_KIND];
    size_t audio_count;
} lm_media_caps_t;

typedef struct {
    uint32_t kind_mask; /* kinds to negotiate; must be non-zero */
    /* Exact codec required per kind, LM_MEDIA_CODEC_NONE for no
     * requirement. A requirement for an unrequested kind, or a codec
     * of the wrong kind, is invalid. */
    lm_media_codec_t required[LM_MEDIA_KIND_COUNT];
} lm_media_negotiation_request_t;

typedef struct {
    bool selected; /* false for unrequested kinds */
    lm_media_codec_t codec;
    lm_media_offer_t caps; /* intersected caps; codec field repeats */
    uint8_t preference_rank; /* index in the local offer order */
    uint8_t preferred_unavailable; /* preferred codecs peer lacks */
    uint8_t skipped_below_floor;   /* candidates under the floor */
    bool caps_reduced; /* intersection below the local offer */
} lm_media_selection_t;

typedef struct {
    uint32_t version; /* negotiated caps version */
    lm_media_selection_t by_kind[LM_MEDIA_KIND_COUNT];
} lm_media_negotiation_result_t;

/* Error detail, mirroring the JS error codes. */
typedef enum {
    LM_MEDIA_NEGOTIATION_ERROR_NONE = 0,
    LM_MEDIA_NEGOTIATION_ERROR_INVALID_REQUEST,
    LM_MEDIA_NEGOTIATION_ERROR_INVALID_CAPS,
    LM_MEDIA_NEGOTIATION_ERROR_UNSUPPORTED_VERSION,
    LM_MEDIA_NEGOTIATION_ERROR_NO_COMMON_CODEC,
    LM_MEDIA_NEGOTIATION_ERROR_REQUIRED_UNAVAILABLE,
    LM_MEDIA_NEGOTIATION_ERROR_CAPS_BELOW_FLOOR
} lm_media_negotiation_error_t;

typedef struct {
    lm_media_negotiation_error_t code;
    lm_media_kind_t kind; /* meaningful for kind-scoped errors */
} lm_media_negotiation_error_detail_t;

/* JS spelling of a codec ("jpeg", "png", "mp4", "opus", "pcm-wav"),
 * or NULL for LM_MEDIA_CODEC_NONE / out of range. */
const char *lm_media_codec_name(lm_media_codec_t codec);

/*
 * Validate one peer's caps: version, per-kind offer counts, codec /
 * kind match, no duplicates, exact cap fields, and bounds.
 * LM_OK, LM_ERR_NOT_SUPPORTED (unknown version), or LM_ERR_INVALID.
 */
lm_err_t lm_media_caps_validate(const lm_media_caps_t *caps);

/* Kinds a caps object offers, as an LM_MEDIA_KIND_MASK bitmask
 * (0 when it offers nothing / is NULL). Wire negotiation negotiates
 * exactly the glasses-offered kinds: the glasses are the producer. */
uint32_t lm_media_caps_kind_mask(const lm_media_caps_t *caps);

/*
 * Exact caps equality for the hello -> pairing consistency rule:
 * same version, same kinds, same offers in the same (preference)
 * order with identical cap values. Any change -- including a
 * reordered offer list -- is not equal: caps must not change
 * mid-attempt. Invalid caps are never equal, even to themselves.
 */
bool lm_media_caps_equal(const lm_media_caps_t *a, const lm_media_caps_t *b);

/*
 * Negotiate local against remote caps. Preference order is the local
 * offer order. On success *out holds one selection per requested
 * kind. On any failure *out is zeroed (no partial selection),
 * *error_out (when non-null) holds the detail, and the return is
 * LM_ERR_INVALID for a bad request/caps or LM_ERR_NOT_SUPPORTED for
 * an unknown version / no usable common codec. Inputs are not
 * modified. Pure.
 */
lm_err_t lm_media_negotiate(const lm_media_caps_t *local,
                            const lm_media_caps_t *remote,
                            const lm_media_negotiation_request_t *request,
                            lm_media_negotiation_result_t *out,
                            lm_media_negotiation_error_detail_t *error_out);

#endif /* LM_MEDIA_NEGOTIATION_H */

/*
 * Media codec negotiation (lm_media_negotiation.h). Mirrors
 * media/negotiation.mjs exactly: same bounds, floors, preference
 * order, skip/report rules, and error codes. Shared vectors:
 * media/negotiation-vectors.json.
 */
#include "lm_media_negotiation.h"

#include <string.h>

static bool in_range(uint32_t value, uint32_t min, uint32_t max)
{
    return value >= min && value <= max;
}

static lm_media_kind_t codec_kind(lm_media_codec_t codec, bool *known)
{
    switch (codec) {
    case LM_MEDIA_CODEC_JPEG:
    case LM_MEDIA_CODEC_PNG:
        *known = true;
        return LM_MEDIA_KIND_PHOTO;
    case LM_MEDIA_CODEC_MP4:
        *known = true;
        return LM_MEDIA_KIND_VIDEO;
    case LM_MEDIA_CODEC_OPUS:
    case LM_MEDIA_CODEC_PCM_WAV:
        *known = true;
        return LM_MEDIA_KIND_AUDIO;
    default:
        *known = false;
        return LM_MEDIA_KIND_PHOTO;
    }
}

const char *lm_media_codec_name(lm_media_codec_t codec)
{
    switch (codec) {
    case LM_MEDIA_CODEC_JPEG:
        return "jpeg";
    case LM_MEDIA_CODEC_PNG:
        return "png";
    case LM_MEDIA_CODEC_MP4:
        return "mp4";
    case LM_MEDIA_CODEC_OPUS:
        return "opus";
    case LM_MEDIA_CODEC_PCM_WAV:
        return "pcm-wav";
    default:
        return NULL;
    }
}

static const lm_media_offer_t *offers_for(const lm_media_caps_t *caps,
                                          lm_media_kind_t kind,
                                          size_t *count_out)
{
    switch (kind) {
    case LM_MEDIA_KIND_PHOTO:
        *count_out = caps->photo_count;
        return caps->photo;
    case LM_MEDIA_KIND_VIDEO:
        *count_out = caps->video_count;
        return caps->video;
    default:
        *count_out = caps->audio_count;
        return caps->audio;
    }
}

static bool validate_offer(lm_media_kind_t kind, const lm_media_offer_t *offer)
{
    bool known = false;
    if (codec_kind(offer->codec, &known) != kind || !known) {
        return false;
    }
    /* Irrelevant fields must be zero (strict exact-field rule). */
    switch (offer->codec) {
    case LM_MEDIA_CODEC_JPEG:
    case LM_MEDIA_CODEC_PNG:
        if (offer->max_fps != 0 || offer->max_duration_ms != 0 ||
            offer->max_bitrate_bps != 0 || offer->sample_rate_hz != 0 ||
            offer->bitrate_bps != 0 || offer->channels != 0 ||
            offer->bits_per_sample != 0) {
            return false;
        }
        break;
    case LM_MEDIA_CODEC_MP4:
        if (offer->sample_rate_hz != 0 || offer->bitrate_bps != 0 ||
            offer->channels != 0 || offer->bits_per_sample != 0) {
            return false;
        }
        break;
    case LM_MEDIA_CODEC_OPUS:
        if (offer->max_width != 0 || offer->max_height != 0 ||
            offer->max_bytes != 0 || offer->max_fps != 0 ||
            offer->max_duration_ms != 0 || offer->max_bitrate_bps != 0 ||
            offer->bits_per_sample != 0) {
            return false;
        }
        break;
    case LM_MEDIA_CODEC_PCM_WAV:
        if (offer->max_width != 0 || offer->max_height != 0 ||
            offer->max_bytes != 0 || offer->max_fps != 0 ||
            offer->max_duration_ms != 0 || offer->max_bitrate_bps != 0 ||
            offer->bitrate_bps != 0) {
            return false;
        }
        break;
    default:
        return false;
    }

    if (kind == LM_MEDIA_KIND_PHOTO || kind == LM_MEDIA_KIND_VIDEO) {
        if (!in_range(offer->max_width, LM_MEDIA_MIN_DIMENSION,
                      LM_MEDIA_MAX_DIMENSION) ||
            !in_range(offer->max_height, LM_MEDIA_MIN_DIMENSION,
                      LM_MEDIA_MAX_DIMENSION) ||
            (uint64_t)offer->max_width * offer->max_height >
                LM_MEDIA_MAX_PIXELS) {
            return false;
        }
    }
    if (kind == LM_MEDIA_KIND_PHOTO &&
        !in_range(offer->max_bytes, LM_MEDIA_MIN_PHOTO_BYTES,
                  LM_MEDIA_MAX_PHOTO_BYTES)) {
        return false;
    }
    if (kind == LM_MEDIA_KIND_VIDEO &&
        (!in_range(offer->max_fps, LM_MEDIA_MIN_FPS, LM_MEDIA_MAX_FPS) ||
         !in_range(offer->max_duration_ms, LM_MEDIA_MIN_DURATION_MS,
                   LM_MEDIA_MAX_DURATION_MS) ||
         !in_range(offer->max_bitrate_bps, LM_MEDIA_MIN_VIDEO_BITRATE_BPS,
                   LM_MEDIA_MAX_VIDEO_BITRATE_BPS) ||
         !in_range(offer->max_bytes, LM_MEDIA_MIN_VIDEO_BYTES,
                   LM_MEDIA_MAX_VIDEO_BYTES))) {
        return false;
    }
    if (kind == LM_MEDIA_KIND_AUDIO) {
        if (offer->sample_rate_hz != LM_MEDIA_AUDIO_SAMPLE_RATE_HZ ||
            offer->channels != LM_MEDIA_AUDIO_CHANNELS) {
            return false;
        }
        if (offer->codec == LM_MEDIA_CODEC_OPUS &&
            offer->bitrate_bps != 16000u && offer->bitrate_bps != 24000u &&
            offer->bitrate_bps != 32000u) {
            return false;
        }
        if (offer->codec == LM_MEDIA_CODEC_PCM_WAV &&
            offer->bits_per_sample != LM_MEDIA_PCM_BITS_PER_SAMPLE) {
            return false;
        }
    }
    return true;
}

lm_err_t lm_media_caps_validate(const lm_media_caps_t *caps)
{
    if (caps == NULL) {
        return LM_ERR_INVALID;
    }
    if (caps->version > LM_MEDIA_NEGOTIATION_VERSION) {
        return LM_ERR_NOT_SUPPORTED;
    }
    if (caps->version < 1u) {
        return LM_ERR_INVALID;
    }
    for (int k = 0; k < (int)LM_MEDIA_KIND_COUNT; k++) {
        size_t count = 0;
        const lm_media_offer_t *offers =
            offers_for(caps, (lm_media_kind_t)k, &count);
        if (count > LM_MEDIA_MAX_OFFERS_PER_KIND) {
            return LM_ERR_INVALID;
        }
        for (size_t i = 0; i < count; i++) {
            if (!validate_offer((lm_media_kind_t)k, &offers[i])) {
                return LM_ERR_INVALID;
            }
            for (size_t j = 0; j < i; j++) {
                if (offers[j].codec == offers[i].codec) {
                    return LM_ERR_INVALID; /* duplicate offer */
                }
            }
        }
    }
    return LM_OK;
}

uint32_t lm_media_caps_kind_mask(const lm_media_caps_t *caps)
{
    if (caps == NULL) {
        return 0;
    }
    uint32_t mask = 0;
    if (caps->photo_count > 0) {
        mask |= LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_PHOTO);
    }
    if (caps->video_count > 0) {
        mask |= LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_VIDEO);
    }
    if (caps->audio_count > 0) {
        mask |= LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_AUDIO);
    }
    return mask;
}

bool lm_media_caps_equal(const lm_media_caps_t *a, const lm_media_caps_t *b)
{
    if (lm_media_caps_validate(a) != LM_OK ||
        lm_media_caps_validate(b) != LM_OK || a->version != b->version) {
        return false;
    }
    for (int k = 0; k < (int)LM_MEDIA_KIND_COUNT; k++) {
        size_t a_count = 0;
        size_t b_count = 0;
        const lm_media_offer_t *a_offers =
            offers_for(a, (lm_media_kind_t)k, &a_count);
        const lm_media_offer_t *b_offers =
            offers_for(b, (lm_media_kind_t)k, &b_count);
        if (a_count != b_count) {
            return false;
        }
        for (size_t i = 0; i < a_count; i++) {
            const lm_media_offer_t *x = &a_offers[i];
            const lm_media_offer_t *y = &b_offers[i];
            if (x->codec != y->codec || x->max_width != y->max_width ||
                x->max_height != y->max_height ||
                x->max_bytes != y->max_bytes || x->max_fps != y->max_fps ||
                x->max_duration_ms != y->max_duration_ms ||
                x->max_bitrate_bps != y->max_bitrate_bps ||
                x->sample_rate_hz != y->sample_rate_hz ||
                x->bitrate_bps != y->bitrate_bps ||
                x->channels != y->channels ||
                x->bits_per_sample != y->bits_per_sample) {
                return false;
            }
        }
    }
    return true;
}

static uint32_t min_u32(uint32_t a, uint32_t b)
{
    return a < b ? a : b;
}

static void intersect_caps(const lm_media_offer_t *local,
                           const lm_media_offer_t *remote,
                           lm_media_offer_t *out, bool *reduced_out)
{
    memset(out, 0, sizeof(*out));
    out->codec = local->codec;
    out->max_width = min_u32(local->max_width, remote->max_width);
    out->max_height = min_u32(local->max_height, remote->max_height);
    out->max_bytes = min_u32(local->max_bytes, remote->max_bytes);
    out->max_fps = min_u32(local->max_fps, remote->max_fps);
    out->max_duration_ms =
        min_u32(local->max_duration_ms, remote->max_duration_ms);
    out->max_bitrate_bps =
        min_u32(local->max_bitrate_bps, remote->max_bitrate_bps);
    /* Exact-match fields were pinned by validation, so min() is the
     * common value; bounded fields intersect at the smaller cap. */
    out->sample_rate_hz = min_u32(local->sample_rate_hz, remote->sample_rate_hz);
    out->bitrate_bps = min_u32(local->bitrate_bps, remote->bitrate_bps);
    out->channels =
        local->channels < remote->channels ? local->channels : remote->channels;
    out->bits_per_sample = local->bits_per_sample < remote->bits_per_sample
                               ? local->bits_per_sample
                               : remote->bits_per_sample;
    *reduced_out = out->max_width < local->max_width ||
                   out->max_height < local->max_height ||
                   out->max_bytes < local->max_bytes ||
                   out->max_fps < local->max_fps ||
                   out->max_duration_ms < local->max_duration_ms ||
                   out->max_bitrate_bps < local->max_bitrate_bps ||
                   out->bitrate_bps < local->bitrate_bps;
}

static bool meets_floor(lm_media_kind_t kind, const lm_media_offer_t *caps)
{
    switch (kind) {
    case LM_MEDIA_KIND_PHOTO:
        return caps->max_width >= LM_MEDIA_FLOOR_PHOTO_WIDTH &&
               caps->max_height >= LM_MEDIA_FLOOR_PHOTO_HEIGHT &&
               caps->max_bytes >= LM_MEDIA_FLOOR_PHOTO_BYTES;
    case LM_MEDIA_KIND_VIDEO:
        return caps->max_width >= LM_MEDIA_FLOOR_VIDEO_WIDTH &&
               caps->max_height >= LM_MEDIA_FLOOR_VIDEO_HEIGHT &&
               caps->max_fps >= LM_MEDIA_FLOOR_VIDEO_FPS &&
               caps->max_duration_ms >= LM_MEDIA_FLOOR_VIDEO_DURATION_MS &&
               caps->max_bitrate_bps >= LM_MEDIA_FLOOR_VIDEO_BITRATE_BPS &&
               caps->max_bytes >= LM_MEDIA_FLOOR_VIDEO_BYTES;
    default:
        return caps->codec != LM_MEDIA_CODEC_OPUS ||
               caps->bitrate_bps >= LM_MEDIA_FLOOR_OPUS_BITRATE_BPS;
    }
}

static lm_err_t fail(lm_media_negotiation_result_t *out,
                     lm_media_negotiation_error_detail_t *error_out,
                     lm_media_negotiation_error_t code, lm_media_kind_t kind,
                     lm_err_t err)
{
    if (out != NULL) {
        memset(out, 0, sizeof(*out)); /* no partial selection */
    }
    if (error_out != NULL) {
        error_out->code = code;
        error_out->kind = kind;
    }
    return err;
}

lm_err_t lm_media_negotiate(const lm_media_caps_t *local,
                            const lm_media_caps_t *remote,
                            const lm_media_negotiation_request_t *request,
                            lm_media_negotiation_result_t *out,
                            lm_media_negotiation_error_detail_t *error_out)
{
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (error_out != NULL) {
        error_out->code = LM_MEDIA_NEGOTIATION_ERROR_NONE;
        error_out->kind = LM_MEDIA_KIND_PHOTO;
    }
    if (local == NULL || remote == NULL || request == NULL || out == NULL) {
        return fail(out, error_out, LM_MEDIA_NEGOTIATION_ERROR_INVALID_REQUEST,
                    LM_MEDIA_KIND_PHOTO, LM_ERR_INVALID);
    }
    if (request->kind_mask == 0 ||
        (request->kind_mask & ~LM_MEDIA_KIND_MASK_ALL) != 0) {
        return fail(out, error_out, LM_MEDIA_NEGOTIATION_ERROR_INVALID_REQUEST,
                    LM_MEDIA_KIND_PHOTO, LM_ERR_INVALID);
    }
    for (int k = 0; k < (int)LM_MEDIA_KIND_COUNT; k++) {
        lm_media_codec_t required = request->required[k];
        if (required == LM_MEDIA_CODEC_NONE) {
            continue;
        }
        bool known = false;
        if ((request->kind_mask & LM_MEDIA_KIND_MASK(k)) == 0 ||
            codec_kind(required, &known) != (lm_media_kind_t)k || !known) {
            return fail(out, error_out,
                        LM_MEDIA_NEGOTIATION_ERROR_INVALID_REQUEST,
                        (lm_media_kind_t)k, LM_ERR_INVALID);
        }
    }

    const lm_media_caps_t *peers[2] = {local, remote};
    for (int p = 0; p < 2; p++) {
        lm_err_t err = lm_media_caps_validate(peers[p]);
        if (err == LM_ERR_NOT_SUPPORTED) {
            return fail(out, error_out,
                        LM_MEDIA_NEGOTIATION_ERROR_UNSUPPORTED_VERSION,
                        LM_MEDIA_KIND_PHOTO, LM_ERR_NOT_SUPPORTED);
        }
        if (err != LM_OK) {
            return fail(out, error_out, LM_MEDIA_NEGOTIATION_ERROR_INVALID_CAPS,
                        LM_MEDIA_KIND_PHOTO, LM_ERR_INVALID);
        }
    }

    lm_media_negotiation_result_t result;
    memset(&result, 0, sizeof(result));
    result.version = local->version < remote->version ? local->version
                                                       : remote->version;

    for (int k = 0; k < (int)LM_MEDIA_KIND_COUNT; k++) {
        lm_media_kind_t kind = (lm_media_kind_t)k;
        if ((request->kind_mask & LM_MEDIA_KIND_MASK(kind)) == 0) {
            continue;
        }
        size_t local_count = 0;
        size_t remote_count = 0;
        const lm_media_offer_t *local_offers =
            offers_for(local, kind, &local_count);
        const lm_media_offer_t *remote_offers =
            offers_for(remote, kind, &remote_count);
        lm_media_codec_t required = request->required[k];

        if (required != LM_MEDIA_CODEC_NONE) {
            bool local_has = false;
            bool remote_has = false;
            for (size_t i = 0; i < local_count; i++) {
                local_has = local_has || local_offers[i].codec == required;
            }
            for (size_t i = 0; i < remote_count; i++) {
                remote_has = remote_has || remote_offers[i].codec == required;
            }
            if (!local_has || !remote_has) {
                return fail(out, error_out,
                            LM_MEDIA_NEGOTIATION_ERROR_REQUIRED_UNAVAILABLE,
                            kind, LM_ERR_NOT_SUPPORTED);
            }
        }

        lm_media_selection_t selection;
        memset(&selection, 0, sizeof(selection));
        for (size_t rank = 0; rank < local_count; rank++) {
            const lm_media_offer_t *offer = &local_offers[rank];
            if (required != LM_MEDIA_CODEC_NONE && offer->codec != required) {
                continue;
            }
            const lm_media_offer_t *remote_offer = NULL;
            for (size_t i = 0; i < remote_count; i++) {
                if (remote_offers[i].codec == offer->codec) {
                    remote_offer = &remote_offers[i];
                    break;
                }
            }
            if (remote_offer == NULL) {
                selection.preferred_unavailable++;
                continue;
            }
            bool reduced = false;
            lm_media_offer_t caps;
            intersect_caps(offer, remote_offer, &caps, &reduced);
            if (!meets_floor(kind, &caps)) {
                selection.skipped_below_floor++;
                continue;
            }
            selection.selected = true;
            selection.codec = offer->codec;
            selection.caps = caps;
            selection.preference_rank = (uint8_t)rank;
            selection.caps_reduced = reduced;
            break;
        }
        if (!selection.selected) {
            return fail(out, error_out,
                        selection.skipped_below_floor > 0
                            ? LM_MEDIA_NEGOTIATION_ERROR_CAPS_BELOW_FLOOR
                            : LM_MEDIA_NEGOTIATION_ERROR_NO_COMMON_CODEC,
                        kind, LM_ERR_NOT_SUPPORTED);
        }
        result.by_kind[k] = selection;
    }

    *out = result;
    return LM_OK;
}

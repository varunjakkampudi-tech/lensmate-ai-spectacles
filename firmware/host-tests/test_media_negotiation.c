/*
 * Media codec negotiation host tests. Each case transcribes one
 * shared vector from media/negotiation-vectors.json (the JS test
 * asserts every vector id appears here, so the tables cannot drift
 * silently). Pure logic: no capture, codec, or hardware is claimed.
 */
#include <stdio.h>
#include <string.h>

#include "lm_media_negotiation.h"
#include "test_media_negotiation.h"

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

static lm_media_offer_t photo_offer(lm_media_codec_t codec, uint32_t width,
                                    uint32_t height, uint32_t bytes)
{
    lm_media_offer_t offer;
    memset(&offer, 0, sizeof(offer));
    offer.codec = codec;
    offer.max_width = width;
    offer.max_height = height;
    offer.max_bytes = bytes;
    return offer;
}

static lm_media_offer_t mp4_offer(uint32_t width, uint32_t height,
                                  uint32_t fps, uint32_t duration_ms,
                                  uint32_t bitrate_bps, uint32_t bytes)
{
    lm_media_offer_t offer;
    memset(&offer, 0, sizeof(offer));
    offer.codec = LM_MEDIA_CODEC_MP4;
    offer.max_width = width;
    offer.max_height = height;
    offer.max_fps = fps;
    offer.max_duration_ms = duration_ms;
    offer.max_bitrate_bps = bitrate_bps;
    offer.max_bytes = bytes;
    return offer;
}

static lm_media_offer_t opus_offer(uint32_t bitrate_bps)
{
    lm_media_offer_t offer;
    memset(&offer, 0, sizeof(offer));
    offer.codec = LM_MEDIA_CODEC_OPUS;
    offer.sample_rate_hz = 16000;
    offer.channels = 1;
    offer.bitrate_bps = bitrate_bps;
    return offer;
}

static lm_media_offer_t pcm_offer(void)
{
    lm_media_offer_t offer;
    memset(&offer, 0, sizeof(offer));
    offer.codec = LM_MEDIA_CODEC_PCM_WAV;
    offer.sample_rate_hz = 16000;
    offer.channels = 1;
    offer.bits_per_sample = 16;
    return offer;
}

static lm_media_caps_t empty_caps(void)
{
    lm_media_caps_t caps;
    memset(&caps, 0, sizeof(caps));
    caps.version = LM_MEDIA_NEGOTIATION_VERSION;
    return caps;
}

static lm_media_negotiation_request_t request_for(uint32_t kind_mask)
{
    lm_media_negotiation_request_t request;
    memset(&request, 0, sizeof(request));
    request.kind_mask = kind_mask;
    return request;
}

/* A failed negotiation must leave no partial selection behind. */
static void check_zeroed(const lm_media_negotiation_result_t *result)
{
    CHECK(result->version == 0);
    for (int k = 0; k < (int)LM_MEDIA_KIND_COUNT; k++) {
        CHECK(!result->by_kind[k].selected);
        CHECK(result->by_kind[k].codec == LM_MEDIA_CODEC_NONE);
    }
}

int lm_test_media_negotiation(void)
{
    lm_media_negotiation_result_t result;
    lm_media_negotiation_error_detail_t detail;

    /* vector: full-preferred */
    {
        lm_media_caps_t local = empty_caps();
        local.photo[0] = photo_offer(LM_MEDIA_CODEC_JPEG, 1920, 1440, 2097152);
        local.photo[1] = photo_offer(LM_MEDIA_CODEC_PNG, 1280, 960, 4194304);
        local.photo_count = 2;
        local.video[0] = mp4_offer(1280, 720, 30, 60000, 4000000, 33554432);
        local.video_count = 1;
        local.audio[0] = opus_offer(24000);
        local.audio[1] = pcm_offer();
        local.audio_count = 2;
        lm_media_caps_t remote = empty_caps();
        remote.photo[0] = photo_offer(LM_MEDIA_CODEC_JPEG, 1600, 1200, 1048576);
        remote.photo_count = 1;
        remote.video[0] = mp4_offer(1280, 720, 24, 30000, 2000000, 16777216);
        remote.video_count = 1;
        remote.audio[0] = opus_offer(24000);
        remote.audio_count = 1;
        lm_media_negotiation_request_t request =
            request_for(LM_MEDIA_KIND_MASK_ALL);
        CHECK(lm_media_negotiate(&local, &remote, &request, &result,
                                 &detail) == LM_OK);
        CHECK(detail.code == LM_MEDIA_NEGOTIATION_ERROR_NONE);
        CHECK(result.version == 1);
        const lm_media_selection_t *photo = &result.by_kind[LM_MEDIA_KIND_PHOTO];
        CHECK(photo->selected && photo->codec == LM_MEDIA_CODEC_JPEG);
        CHECK(photo->preference_rank == 0);
        CHECK(photo->preferred_unavailable == 0);
        CHECK(photo->skipped_below_floor == 0);
        CHECK(photo->caps_reduced);
        CHECK(photo->caps.max_width == 1600 && photo->caps.max_height == 1200);
        CHECK(photo->caps.max_bytes == 1048576);
        const lm_media_selection_t *video = &result.by_kind[LM_MEDIA_KIND_VIDEO];
        CHECK(video->selected && video->codec == LM_MEDIA_CODEC_MP4);
        CHECK(video->caps_reduced);
        CHECK(video->caps.max_fps == 24 && video->caps.max_duration_ms == 30000);
        CHECK(video->caps.max_bitrate_bps == 2000000);
        CHECK(video->caps.max_bytes == 16777216);
        const lm_media_selection_t *audio = &result.by_kind[LM_MEDIA_KIND_AUDIO];
        CHECK(audio->selected && audio->codec == LM_MEDIA_CODEC_OPUS);
        CHECK(!audio->caps_reduced);
        CHECK(audio->caps.sample_rate_hz == 16000 && audio->caps.channels == 1);
        CHECK(audio->caps.bitrate_bps == 24000);
    }

    /* vector: fallback-is-reported */
    {
        lm_media_caps_t local = empty_caps();
        local.photo[0] = photo_offer(LM_MEDIA_CODEC_JPEG, 1920, 1440, 2097152);
        local.photo[1] = photo_offer(LM_MEDIA_CODEC_PNG, 1280, 960, 4194304);
        local.photo_count = 2;
        lm_media_caps_t remote = empty_caps();
        remote.photo[0] = photo_offer(LM_MEDIA_CODEC_PNG, 1280, 960, 4194304);
        remote.photo_count = 1;
        lm_media_negotiation_request_t request =
            request_for(LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_PHOTO));
        CHECK(lm_media_negotiate(&local, &remote, &request, &result,
                                 &detail) == LM_OK);
        const lm_media_selection_t *photo = &result.by_kind[LM_MEDIA_KIND_PHOTO];
        CHECK(photo->codec == LM_MEDIA_CODEC_PNG);
        CHECK(photo->preference_rank == 1);
        CHECK(photo->preferred_unavailable == 1); /* jpeg */
        CHECK(photo->skipped_below_floor == 0);
        CHECK(!photo->caps_reduced);
        CHECK(!result.by_kind[LM_MEDIA_KIND_VIDEO].selected);
        CHECK(!result.by_kind[LM_MEDIA_KIND_AUDIO].selected);
    }

    /* vector: required-codec-never-substituted */
    {
        lm_media_caps_t local = empty_caps();
        local.photo[0] = photo_offer(LM_MEDIA_CODEC_JPEG, 1920, 1440, 2097152);
        local.photo[1] = photo_offer(LM_MEDIA_CODEC_PNG, 1280, 960, 4194304);
        local.photo_count = 2;
        lm_media_caps_t remote = empty_caps();
        remote.photo[0] = photo_offer(LM_MEDIA_CODEC_JPEG, 1920, 1440, 2097152);
        remote.photo_count = 1;
        lm_media_negotiation_request_t request =
            request_for(LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_PHOTO));
        request.required[LM_MEDIA_KIND_PHOTO] = LM_MEDIA_CODEC_PNG;
        CHECK(lm_media_negotiate(&local, &remote, &request, &result,
                                 &detail) == LM_ERR_NOT_SUPPORTED);
        CHECK(detail.code == LM_MEDIA_NEGOTIATION_ERROR_REQUIRED_UNAVAILABLE);
        CHECK(detail.kind == LM_MEDIA_KIND_PHOTO);
        check_zeroed(&result);
    }

    /* vector: required-codec-satisfied */
    {
        lm_media_caps_t local = empty_caps();
        local.audio[0] = opus_offer(24000);
        local.audio[1] = pcm_offer();
        local.audio_count = 2;
        lm_media_caps_t remote = empty_caps();
        remote.audio[0] = pcm_offer();
        remote.audio_count = 1;
        lm_media_negotiation_request_t request =
            request_for(LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_AUDIO));
        request.required[LM_MEDIA_KIND_AUDIO] = LM_MEDIA_CODEC_PCM_WAV;
        CHECK(lm_media_negotiate(&local, &remote, &request, &result,
                                 &detail) == LM_OK);
        const lm_media_selection_t *audio = &result.by_kind[LM_MEDIA_KIND_AUDIO];
        CHECK(audio->codec == LM_MEDIA_CODEC_PCM_WAV);
        CHECK(audio->preference_rank == 1);
        CHECK(audio->preferred_unavailable == 0);
        CHECK(audio->caps.bits_per_sample == 16);
    }

    /* vector: no-common-audio-codec */
    {
        lm_media_caps_t local = empty_caps();
        local.audio[0] = opus_offer(24000);
        local.audio_count = 1;
        lm_media_caps_t remote = empty_caps();
        remote.audio[0] = pcm_offer();
        remote.audio_count = 1;
        lm_media_negotiation_request_t request =
            request_for(LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_AUDIO));
        CHECK(lm_media_negotiate(&local, &remote, &request, &result,
                                 &detail) == LM_ERR_NOT_SUPPORTED);
        CHECK(detail.code == LM_MEDIA_NEGOTIATION_ERROR_NO_COMMON_CODEC);
        CHECK(detail.kind == LM_MEDIA_KIND_AUDIO);
        check_zeroed(&result);
    }

    /* vector: below-floor-candidate-skipped-and-reported */
    {
        lm_media_caps_t local = empty_caps();
        local.photo[0] = photo_offer(LM_MEDIA_CODEC_JPEG, 1920, 1440, 2097152);
        local.photo[1] = photo_offer(LM_MEDIA_CODEC_PNG, 1280, 960, 4194304);
        local.photo_count = 2;
        lm_media_caps_t remote = empty_caps();
        remote.photo[0] = photo_offer(LM_MEDIA_CODEC_JPEG, 320, 240, 65536);
        remote.photo[1] = photo_offer(LM_MEDIA_CODEC_PNG, 1280, 960, 4194304);
        remote.photo_count = 2;
        lm_media_negotiation_request_t request =
            request_for(LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_PHOTO));
        CHECK(lm_media_negotiate(&local, &remote, &request, &result,
                                 &detail) == LM_OK);
        const lm_media_selection_t *photo = &result.by_kind[LM_MEDIA_KIND_PHOTO];
        CHECK(photo->codec == LM_MEDIA_CODEC_PNG);
        CHECK(photo->preference_rank == 1);
        CHECK(photo->preferred_unavailable == 0);
        CHECK(photo->skipped_below_floor == 1); /* jpeg */
        CHECK(!photo->caps_reduced);
    }

    /* vector: below-floor-only-candidate-fails-closed */
    {
        lm_media_caps_t local = empty_caps();
        local.video[0] = mp4_offer(1280, 720, 30, 60000, 4000000, 33554432);
        local.video_count = 1;
        lm_media_caps_t remote = empty_caps();
        remote.video[0] = mp4_offer(320, 240, 10, 5000, 200000, 1048576);
        remote.video_count = 1;
        lm_media_negotiation_request_t request =
            request_for(LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_VIDEO));
        CHECK(lm_media_negotiate(&local, &remote, &request, &result,
                                 &detail) == LM_ERR_NOT_SUPPORTED);
        CHECK(detail.code == LM_MEDIA_NEGOTIATION_ERROR_CAPS_BELOW_FLOOR);
        CHECK(detail.kind == LM_MEDIA_KIND_VIDEO);
        check_zeroed(&result);
    }

    /* vector: opus-bitrate-intersection-reported */
    {
        lm_media_caps_t local = empty_caps();
        local.audio[0] = opus_offer(32000);
        local.audio_count = 1;
        lm_media_caps_t remote = empty_caps();
        remote.audio[0] = opus_offer(16000);
        remote.audio_count = 1;
        lm_media_negotiation_request_t request =
            request_for(LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_AUDIO));
        CHECK(lm_media_negotiate(&local, &remote, &request, &result,
                                 &detail) == LM_OK);
        const lm_media_selection_t *audio = &result.by_kind[LM_MEDIA_KIND_AUDIO];
        CHECK(audio->codec == LM_MEDIA_CODEC_OPUS);
        CHECK(audio->caps.bitrate_bps == 16000);
        CHECK(audio->caps_reduced);
    }

    /* vector: pcm-wav-explicit-preference */
    {
        lm_media_caps_t local = empty_caps();
        local.audio[0] = pcm_offer();
        local.audio[1] = opus_offer(24000);
        local.audio_count = 2;
        lm_media_caps_t remote = empty_caps();
        remote.audio[0] = opus_offer(24000);
        remote.audio[1] = pcm_offer();
        remote.audio_count = 2;
        lm_media_negotiation_request_t request =
            request_for(LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_AUDIO));
        CHECK(lm_media_negotiate(&local, &remote, &request, &result,
                                 &detail) == LM_OK);
        const lm_media_selection_t *audio = &result.by_kind[LM_MEDIA_KIND_AUDIO];
        CHECK(audio->codec == LM_MEDIA_CODEC_PCM_WAV);
        CHECK(audio->preference_rank == 0);
        CHECK(!audio->caps_reduced);
    }

    /* vector: unsupported-version-fails-closed */
    {
        lm_media_caps_t local = empty_caps();
        local.photo[0] = photo_offer(LM_MEDIA_CODEC_JPEG, 1920, 1440, 2097152);
        local.photo_count = 1;
        lm_media_caps_t remote = local;
        remote.version = 2;
        lm_media_negotiation_request_t request =
            request_for(LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_PHOTO));
        CHECK(lm_media_negotiate(&local, &remote, &request, &result,
                                 &detail) == LM_ERR_NOT_SUPPORTED);
        CHECK(detail.code == LM_MEDIA_NEGOTIATION_ERROR_UNSUPPORTED_VERSION);
        check_zeroed(&result);
        CHECK(lm_media_caps_validate(&remote) == LM_ERR_NOT_SUPPORTED);
    }

    /* vector: unknown-codec-is-invalid-not-ignored */
    {
        /* The JS vector offers "webp"; the C spelling of an unknown
         * codec is an out-of-range enum value. */
        lm_media_caps_t local = empty_caps();
        local.photo[0] = photo_offer(LM_MEDIA_CODEC_JPEG, 1920, 1440, 2097152);
        local.photo_count = 1;
        lm_media_caps_t remote = empty_caps();
        remote.photo[0] =
            photo_offer((lm_media_codec_t)99, 1920, 1440, 2097152);
        remote.photo_count = 1;
        lm_media_negotiation_request_t request =
            request_for(LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_PHOTO));
        CHECK(lm_media_negotiate(&local, &remote, &request, &result,
                                 &detail) == LM_ERR_INVALID);
        CHECK(detail.code == LM_MEDIA_NEGOTIATION_ERROR_INVALID_CAPS);
        check_zeroed(&result);
    }

    /* vector: out-of-bounds-caps-are-invalid */
    {
        lm_media_caps_t local = empty_caps();
        local.video[0] = mp4_offer(1280, 720, 240, 60000, 4000000, 33554432);
        local.video_count = 1;
        lm_media_caps_t remote = empty_caps();
        remote.video[0] = mp4_offer(1280, 720, 30, 60000, 4000000, 33554432);
        remote.video_count = 1;
        lm_media_negotiation_request_t request =
            request_for(LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_VIDEO));
        CHECK(lm_media_negotiate(&local, &remote, &request, &result,
                                 &detail) == LM_ERR_INVALID);
        CHECK(detail.code == LM_MEDIA_NEGOTIATION_ERROR_INVALID_CAPS);
        check_zeroed(&result);
    }

    /* vector: duplicate-offer-is-invalid */
    {
        lm_media_caps_t local = empty_caps();
        local.audio[0] = opus_offer(24000);
        local.audio[1] = opus_offer(16000);
        local.audio_count = 2;
        lm_media_caps_t remote = empty_caps();
        remote.audio[0] = opus_offer(24000);
        remote.audio_count = 1;
        lm_media_negotiation_request_t request =
            request_for(LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_AUDIO));
        CHECK(lm_media_negotiate(&local, &remote, &request, &result,
                                 &detail) == LM_ERR_INVALID);
        CHECK(detail.code == LM_MEDIA_NEGOTIATION_ERROR_INVALID_CAPS);
        check_zeroed(&result);
    }

    /* vector: missing-kind-fails-closed */
    {
        lm_media_caps_t local = empty_caps();
        local.photo[0] = photo_offer(LM_MEDIA_CODEC_JPEG, 1920, 1440, 2097152);
        local.photo_count = 1;
        lm_media_caps_t remote = empty_caps();
        lm_media_negotiation_request_t request =
            request_for(LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_PHOTO));
        CHECK(lm_media_negotiate(&local, &remote, &request, &result,
                                 &detail) == LM_ERR_NOT_SUPPORTED);
        CHECK(detail.code == LM_MEDIA_NEGOTIATION_ERROR_NO_COMMON_CODEC);
        CHECK(detail.kind == LM_MEDIA_KIND_PHOTO);
        check_zeroed(&result);
    }

    /* vector: wire-irrelevant-cap-field-is-invalid */
    {
        lm_media_caps_t local = empty_caps();
        local.photo[0] = photo_offer(LM_MEDIA_CODEC_JPEG, 1920, 1440, 2097152);
        local.photo_count = 1;
        lm_media_caps_t remote = local;
        remote.photo[0].max_fps = 30; /* jpeg has no maxFps field */
        lm_media_negotiation_request_t request =
            request_for(LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_PHOTO));
        CHECK(lm_media_negotiate(&local, &remote, &request, &result,
                                 &detail) == LM_ERR_INVALID);
        CHECK(detail.code == LM_MEDIA_NEGOTIATION_ERROR_INVALID_CAPS);
        check_zeroed(&result);
    }

    /* vector: wire-producer-subset-negotiates-only-offered-kinds */
    {
        /* Glasses offer photo+audio; phone also offers video. Wire
         * negotiation requests exactly the glasses kinds. */
        lm_media_caps_t local = empty_caps();
        local.photo[0] = photo_offer(LM_MEDIA_CODEC_JPEG, 1920, 1440, 2097152);
        local.photo_count = 1;
        local.audio[0] = opus_offer(24000);
        local.audio_count = 1;
        lm_media_caps_t remote = empty_caps();
        remote.photo[0] = photo_offer(LM_MEDIA_CODEC_JPEG, 1920, 1440, 2097152);
        remote.photo_count = 1;
        remote.video[0] = mp4_offer(1280, 720, 30, 60000, 4000000, 33554432);
        remote.video_count = 1;
        remote.audio[0] = pcm_offer();
        remote.audio[1] = opus_offer(16000);
        remote.audio_count = 2;
        CHECK(lm_media_caps_kind_mask(&local) ==
              (LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_PHOTO) |
               LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_AUDIO)));
        lm_media_negotiation_request_t request =
            request_for(lm_media_caps_kind_mask(&local));
        CHECK(lm_media_negotiate(&local, &remote, &request, &result,
                                 &detail) == LM_OK);
        CHECK(result.by_kind[LM_MEDIA_KIND_PHOTO].selected &&
              result.by_kind[LM_MEDIA_KIND_PHOTO].codec ==
                  LM_MEDIA_CODEC_JPEG &&
              !result.by_kind[LM_MEDIA_KIND_PHOTO].caps_reduced);
        CHECK(!result.by_kind[LM_MEDIA_KIND_VIDEO].selected);
        CHECK(result.by_kind[LM_MEDIA_KIND_AUDIO].selected &&
              result.by_kind[LM_MEDIA_KIND_AUDIO].codec ==
                  LM_MEDIA_CODEC_OPUS &&
              result.by_kind[LM_MEDIA_KIND_AUDIO].caps.bitrate_bps ==
                  16000 &&
              result.by_kind[LM_MEDIA_KIND_AUDIO].caps_reduced);
        /* Exact-equality: order and values matter, invalid != itself. */
        CHECK(lm_media_caps_equal(&local, &local));
        CHECK(!lm_media_caps_equal(&local, &remote));
        lm_media_caps_t reordered = remote;
        reordered.audio[0] = opus_offer(16000);
        reordered.audio[1] = pcm_offer();
        CHECK(!lm_media_caps_equal(&remote, &reordered));
        reordered.audio[0].max_fps = 30;
        CHECK(!lm_media_caps_equal(&reordered, &reordered));
    }

    /* Beyond the vectors: request validation, strict fields, names. */
    {
        lm_media_caps_t caps = empty_caps();
        caps.photo[0] = photo_offer(LM_MEDIA_CODEC_JPEG, 1920, 1440, 2097152);
        caps.photo_count = 1;
        lm_media_negotiation_request_t request = request_for(0);
        CHECK(lm_media_negotiate(&caps, &caps, &request, &result, &detail) ==
              LM_ERR_INVALID);
        CHECK(detail.code == LM_MEDIA_NEGOTIATION_ERROR_INVALID_REQUEST);
        request = request_for(LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_PHOTO));
        request.required[LM_MEDIA_KIND_AUDIO] = LM_MEDIA_CODEC_OPUS;
        CHECK(lm_media_negotiate(&caps, &caps, &request, &result, &detail) ==
              LM_ERR_INVALID);
        request = request_for(LM_MEDIA_KIND_MASK(LM_MEDIA_KIND_PHOTO));
        request.required[LM_MEDIA_KIND_PHOTO] = LM_MEDIA_CODEC_OPUS;
        CHECK(lm_media_negotiate(&caps, &caps, &request, &result, &detail) ==
              LM_ERR_INVALID);
        CHECK(lm_media_negotiate(NULL, &caps, &request, &result, &detail) ==
              LM_ERR_INVALID);
        check_zeroed(&result);

        /* Irrelevant cap field set: strict exact-field rule. */
        caps.photo[0].max_fps = 30;
        CHECK(lm_media_caps_validate(&caps) == LM_ERR_INVALID);
        caps.photo[0].max_fps = 0;
        caps.photo_count = LM_MEDIA_MAX_OFFERS_PER_KIND + 1;
        CHECK(lm_media_caps_validate(&caps) == LM_ERR_INVALID);
        caps.photo_count = 1;
        CHECK(lm_media_caps_validate(&caps) == LM_OK);
        CHECK(lm_media_caps_validate(NULL) == LM_ERR_INVALID);

        CHECK(strcmp(lm_media_codec_name(LM_MEDIA_CODEC_JPEG), "jpeg") == 0);
        CHECK(strcmp(lm_media_codec_name(LM_MEDIA_CODEC_PCM_WAV),
                     "pcm-wav") == 0);
        CHECK(lm_media_codec_name(LM_MEDIA_CODEC_NONE) == NULL);
    }

    printf("media negotiation: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures;
}

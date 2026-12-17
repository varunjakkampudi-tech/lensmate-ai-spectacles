#include "audio_frame.h"

#include <string.h>

int16_t lm_audio_slot_to_sample(int32_t slot)
{
    /* Floor-divide by 2^16: portable arithmetic shift for negatives
     * (right-shifting a negative is implementation-defined in C11). */
    if (slot >= 0) {
        return (int16_t)(slot / 65536);
    }
    return (int16_t)(-((-(int64_t)slot + 65535) / 65536));
}

int32_t lm_audio_sample_to_slot(int16_t sample)
{
    return (int32_t)sample * 65536;
}

bool lm_audio_extract_slot(const int32_t *interleaved, size_t frames,
                           unsigned slot_index, int16_t *out_mono)
{
    if (interleaved == NULL || out_mono == NULL || slot_index > 1u) {
        return false;
    }
    for (size_t i = 0; i < frames; i++) {
        out_mono[i] =
            lm_audio_slot_to_sample(interleaved[i * 2u + slot_index]);
    }
    return true;
}

bool lm_audio_duplicate_to_slots(const int16_t *mono, size_t frames,
                                 int32_t *out_interleaved)
{
    if (mono == NULL || out_interleaved == NULL) {
        return false;
    }
    for (size_t i = 0; i < frames; i++) {
        int32_t slot = lm_audio_sample_to_slot(mono[i]);
        out_interleaved[i * 2u] = slot;
        out_interleaved[i * 2u + 1u] = slot;
    }
    return true;
}

uint64_t lm_audio_pcm_bytes(uint32_t duration_ms)
{
    /* 16 kHz * 16 bit * mono = 32 bytes per millisecond, exact. */
    return (uint64_t)duration_ms * LM_AUDIO_SAMPLE_RATE_HZ *
           (LM_AUDIO_BITS_PER_SAMPLE / 8u) * LM_AUDIO_CHANNELS / 1000u;
}

uint64_t lm_audio_opus_payload_bytes(uint32_t bitrate_bps,
                                     uint32_t duration_ms)
{
    uint64_t bits = (uint64_t)bitrate_bps * duration_ms / 1000u;
    return (bits + 7u) / 8u;
}

uint32_t lm_audio_frame_count(uint32_t duration_ms)
{
    return (duration_ms + LM_AUDIO_FRAME_MS - 1u) / LM_AUDIO_FRAME_MS;
}

static void bump(uint32_t *counter)
{
    if (*counter != UINT32_MAX) {
        (*counter)++; /* saturate: diagnostics must never wrap to "clean" */
    }
}

bool lm_audio_ring_init(lm_audio_ring_t *ring, int16_t *storage,
                        size_t capacity_samples)
{
    if (ring == NULL || storage == NULL || capacity_samples == 0 ||
        capacity_samples % LM_AUDIO_FRAME_SAMPLES != 0) {
        return false;
    }
    memset(storage, 0, capacity_samples * sizeof(int16_t));
    ring->storage = storage;
    ring->capacity_samples = capacity_samples;
    ring->head = 0;
    ring->tail = 0;
    ring->count_samples = 0;
    ring->high_watermark_samples = 0;
    ring->overrun_frames = 0;
    ring->underrun_frames = 0;
    ring->discarded_frames = 0;
    return true;
}

static bool ring_usable(const lm_audio_ring_t *ring)
{
    return ring != NULL && ring->storage != NULL &&
           ring->capacity_samples >= LM_AUDIO_FRAME_SAMPLES;
}

bool lm_audio_ring_push_frame(lm_audio_ring_t *ring,
                              const int16_t frame[LM_AUDIO_FRAME_SAMPLES])
{
    if (!ring_usable(ring) || frame == NULL) {
        return false;
    }
    if (ring->capacity_samples - ring->count_samples <
        LM_AUDIO_FRAME_SAMPLES) {
        bump(&ring->overrun_frames); /* refuse; never overwrite unsent audio */
        return false;
    }
    size_t first = ring->capacity_samples - ring->head;
    if (first > LM_AUDIO_FRAME_SAMPLES) {
        first = LM_AUDIO_FRAME_SAMPLES;
    }
    memcpy(ring->storage + ring->head, frame, first * sizeof(int16_t));
    if (first < LM_AUDIO_FRAME_SAMPLES) {
        memcpy(ring->storage, frame + first,
               (LM_AUDIO_FRAME_SAMPLES - first) * sizeof(int16_t));
    }
    ring->head = (ring->head + LM_AUDIO_FRAME_SAMPLES) % ring->capacity_samples;
    ring->count_samples += LM_AUDIO_FRAME_SAMPLES;
    if (ring->count_samples > ring->high_watermark_samples) {
        ring->high_watermark_samples = ring->count_samples;
    }
    return true;
}

bool lm_audio_ring_pop_frame(lm_audio_ring_t *ring,
                             int16_t frame_out[LM_AUDIO_FRAME_SAMPLES])
{
    if (!ring_usable(ring) || frame_out == NULL) {
        return false;
    }
    if (ring->count_samples < LM_AUDIO_FRAME_SAMPLES) {
        memset(frame_out, 0, LM_AUDIO_FRAME_BYTES); /* silence, not stale audio */
        bump(&ring->underrun_frames);
        return false;
    }
    size_t first = ring->capacity_samples - ring->tail;
    if (first > LM_AUDIO_FRAME_SAMPLES) {
        first = LM_AUDIO_FRAME_SAMPLES;
    }
    memcpy(frame_out, ring->storage + ring->tail, first * sizeof(int16_t));
    if (first < LM_AUDIO_FRAME_SAMPLES) {
        memcpy(frame_out + first, ring->storage,
               (LM_AUDIO_FRAME_SAMPLES - first) * sizeof(int16_t));
    }
    /* Zero the consumed region so popped question/answer audio does not
     * linger in RAM until overwritten. */
    memset(ring->storage + ring->tail, 0, first * sizeof(int16_t));
    if (first < LM_AUDIO_FRAME_SAMPLES) {
        memset(ring->storage, 0,
               (LM_AUDIO_FRAME_SAMPLES - first) * sizeof(int16_t));
    }
    ring->tail = (ring->tail + LM_AUDIO_FRAME_SAMPLES) % ring->capacity_samples;
    ring->count_samples -= LM_AUDIO_FRAME_SAMPLES;
    return true;
}

size_t lm_audio_ring_available_frames(const lm_audio_ring_t *ring)
{
    if (!ring_usable(ring)) {
        return 0;
    }
    return ring->count_samples / LM_AUDIO_FRAME_SAMPLES;
}

size_t lm_audio_ring_free_frames(const lm_audio_ring_t *ring)
{
    if (!ring_usable(ring)) {
        return 0;
    }
    return (ring->capacity_samples - ring->count_samples) /
           LM_AUDIO_FRAME_SAMPLES;
}

size_t lm_audio_ring_discard_zeroize(lm_audio_ring_t *ring)
{
    if (!ring_usable(ring)) {
        return 0;
    }
    size_t discarded = ring->count_samples / LM_AUDIO_FRAME_SAMPLES;
    /* Volatile writes so the compiler cannot elide zeroing storage that
     * is about to be reused or go out of scope. */
    volatile int16_t *p = ring->storage;
    for (size_t i = 0; i < ring->capacity_samples; i++) {
        p[i] = 0;
    }
    ring->head = 0;
    ring->tail = 0;
    ring->count_samples = 0;
    for (size_t i = 0; i < discarded; i++) {
        bump(&ring->discarded_frames);
    }
    return discarded;
}

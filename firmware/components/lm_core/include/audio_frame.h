#ifndef LM_AUDIO_FRAME_H
#define LM_AUDIO_FRAME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "board_config.h"

/*
 * Pure audio frame logic: the boundary between the I2S wire format and the
 * rest of the firmware. Everything above audio_bus speaks signed 16-bit
 * mono PCM frames at LM_AUDIO_SAMPLE_RATE_HZ; everything below it speaks
 * 32-bit stereo I2S slots (see docs/audio-pipeline.md for why: the INMP441
 * requires 64 SCK cycles per frame, i.e. two 32-bit slots, even though
 * only one slot carries the microphone).
 *
 * No hardware, no allocation, no locking. A ring has exactly one owner at a
 * time: if a producer task and a consumer task ever share one, the caller
 * provides the synchronisation. Nothing here is claimed ISR-safe.
 * TODO(bench): frame/ring sizes below are provisional until DMA underrun /
 * overrun counters and radio stall times are measured on hardware.
 */

/* One frame = one codec/transport quantum. 20 ms matches the provisional
 * Opus frame size, so PCM and Opus paths share framing. */
#define LM_AUDIO_FRAME_MS 20u
#define LM_AUDIO_FRAME_SAMPLES \
    (LM_AUDIO_SAMPLE_RATE_HZ * LM_AUDIO_FRAME_MS / 1000u) /* 320 @ 16 kHz */
#define LM_AUDIO_FRAME_BYTES (LM_AUDIO_FRAME_SAMPLES * 2u) /* 640, int16 mono */

/* Provisional ring depths (caller allocates the storage):
 * capture absorbs a 1 s encoder/radio stall before dropping; playback
 * holds 500 ms and starts after a 100 ms prebuffer. TODO(bench): retune
 * from measured stall/jitter distributions, not from these guesses. */
#define LM_AUDIO_CAPTURE_RING_FRAMES 50u  /* 1 s, 32 KiB of int16 */
#define LM_AUDIO_PLAYBACK_RING_FRAMES 25u /* 500 ms, 16 KiB of int16 */
#define LM_AUDIO_PLAYBACK_PREBUFFER_FRAMES 5u /* 100 ms before first play */

/* Provisional codec operating point; decision analysis and the bench
 * measurements that can overturn it are in docs/audio-pipeline.md. The
 * internal pipeline stays PCM either way; a codec sits at the transport
 * edge only. */
#define LM_AUDIO_OPUS_BITRATE_BPS 24000u

_Static_assert(LM_AUDIO_SAMPLE_RATE_HZ * LM_AUDIO_FRAME_MS % 1000u == 0,
               "frame must hold a whole number of samples");
_Static_assert(LM_AUDIO_FRAME_SAMPLES == 320u, "20 ms at 16 kHz is 320 samples");
_Static_assert(LM_AUDIO_PLAYBACK_PREBUFFER_FRAMES <=
                   LM_AUDIO_PLAYBACK_RING_FRAMES,
               "prebuffer cannot exceed the playback ring");

/* ---- Wire-format conversion (pure, host-tested) ------------------------- */

/* INMP441 word: 24-bit two's complement, MSB-aligned in a 32-bit slot.
 * Keeping the top 16 bits is the whole conversion; the low 8 slot bits
 * are padding/tri-state noise and are discarded. */
int16_t lm_audio_slot_to_sample(int32_t slot);

/* MAX98357A word: int16 sample MSB-aligned in a 32-bit slot. */
int32_t lm_audio_sample_to_slot(int16_t sample);

/* Extract one slot (0 = left, 1 = right) from interleaved stereo slots
 * into mono samples. The other slot is the tri-stated half of the frame
 * and must never be averaged in. Returns false on bad arguments. */
bool lm_audio_extract_slot(const int32_t *interleaved, size_t frames,
                           unsigned slot_index, int16_t *out_mono);

/* Duplicate mono samples into both stereo slots. The MAX98357A channel
 * select (SD_MODE wiring on the actual module) is unverified; identical
 * left/right makes left-only, right-only and (L+R)/2 all play the same
 * signal at the same level. Only shutdown differs, and that is a wiring
 * check, not a data-format choice. TODO(bench): confirm SD_MODE/GAIN
 * wiring on the delivered module. */
bool lm_audio_duplicate_to_slots(const int16_t *mono, size_t frames,
                                 int32_t *out_interleaved);

/* ---- Bandwidth arithmetic (payload only, no protocol overhead) ---------- */

/* Exact PCM payload bytes for a duration at the pipeline format. */
uint64_t lm_audio_pcm_bytes(uint32_t duration_ms);

/* Opus payload bytes at a target bitrate, rounded up. An estimate of the
 * codec payload only: container, protocol framing, retransmission and
 * VBR variation are excluded and must be measured on the real link. */
uint64_t lm_audio_opus_payload_bytes(uint32_t bitrate_bps,
                                     uint32_t duration_ms);

/* Whole frames needed to cover a duration, rounded up. */
uint32_t lm_audio_frame_count(uint32_t duration_ms);

/* ---- Frame ring buffer --------------------------------------------------- */

/*
 * Fixed-capacity ring of whole frames over caller-owned storage.
 *
 * Overflow policy is deliberately neutral and lossless-by-refusal: a push
 * into a full ring stores nothing and returns false, so the caller decides
 * (capture: count the gap and fail the session rather than send holed
 * audio; playback: apply backpressure and keep the frame). It never
 * overwrites unsent audio. An empty pop zero-fills the output frame
 * (silence, never stale speech) and returns false.
 */
typedef struct {
    int16_t *storage;        /* caller-owned, capacity_samples long */
    size_t capacity_samples; /* whole number of frames */
    size_t head;             /* next write offset, in samples */
    size_t tail;             /* next read offset, in samples */
    size_t count_samples;    /* samples currently stored */
    size_t high_watermark_samples;
    uint32_t overrun_frames;  /* pushes refused: ring full */
    uint32_t underrun_frames; /* pops refused: ring empty */
    uint32_t discarded_frames; /* frames dropped by discard_zeroize */
} lm_audio_ring_t;

/* capacity_samples must be a non-zero whole number of frames. Storage is
 * zeroed so no previous session's audio can leak into this one. */
bool lm_audio_ring_init(lm_audio_ring_t *ring, int16_t *storage,
                        size_t capacity_samples);

bool lm_audio_ring_push_frame(lm_audio_ring_t *ring,
                              const int16_t frame[LM_AUDIO_FRAME_SAMPLES]);
bool lm_audio_ring_pop_frame(lm_audio_ring_t *ring,
                             int16_t frame_out[LM_AUDIO_FRAME_SAMPLES]);

size_t lm_audio_ring_available_frames(const lm_audio_ring_t *ring);
size_t lm_audio_ring_free_frames(const lm_audio_ring_t *ring);

/* Drop everything and overwrite the whole storage with zeros. This is the
 * mute-on / disconnect / cancel path for buffered question and answer
 * audio. It only covers this ring: DMA buffers, codec state and any
 * copies already handed to the transport are the caller's to discard.
 * Returns the number of frames discarded. */
size_t lm_audio_ring_discard_zeroize(lm_audio_ring_t *ring);

#endif /* LM_AUDIO_FRAME_H */

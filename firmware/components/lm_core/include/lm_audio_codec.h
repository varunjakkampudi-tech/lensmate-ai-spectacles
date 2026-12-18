#ifndef LM_AUDIO_CODEC_H
#define LM_AUDIO_CODEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "audio_frame.h"
#include "lm_err.h"

/*
 * Audio codec boundary at the transport edge (docs/audio-pipeline.md).
 *
 * The internal pipeline is always 16 kHz mono s16 PCM in 20 ms frames
 * (audio_frame.h, lm_audio_task.h). This module is the single place a
 * transport codec may sit: Opus (provisional product default, not yet
 * integrated) or the PCM fallback that lm_media_transfer.h wraps as
 * WAV today. It owns no radio, ring, mute pin, or speaker; the caller
 * (audio task / media transfer) pumps frames and owns transport.
 *
 * Fail-closed rules enforced here:
 *   - Requesting Opus without an opted-in, complete backend vtable is
 *     LM_ERR_NOT_SUPPORTED. It never silently downgrades to PCM: the
 *     peer negotiated a format, so a silent format swap would be a
 *     protocol lie. PCM fallback is preserved as an explicit caller
 *     choice (LM_AUDIO_CODEC_KIND_PCM_S16LE), which is what the WAV
 *     path uses until an Opus component is integrated and measured.
 *   - No vendored codec code lives in this repo. The Opus backend
 *     adapter (src/lm_opus_backend.c, libopus behind this vtable)
 *     is compile-guarded and disabled by default: it activates only
 *     when the build explicitly opts in AND the libopus header is
 *     reachable, which committed build config never does today
 *     because no ESP-IDF registry component has been verified yet
 *     (licence + exact verification steps: docs/opus-backend.md;
 *     decision: docs/audio-pipeline.md). Until then
 *     lm_audio_codec_opus_component_available() is false and the
 *     built-in Opus init path refuses.
 *   - Frame/buffer bounds are checked before the backend is called,
 *     and backend outputs are re-validated after: an encode that
 *     reports 0, more than the caller's capacity, or more than the
 *     Opus single-frame maximum poisons the instance (zeroized,
 *     LM_ERR_CORRUPT) instead of handing a bad packet to transport.
 *     A decode that does not produce exactly one frame does the same.
 *   - Mic mute stops capture encoding and zeroizes encoder state;
 *     it does NOT stop decoding/playback (the speaker is not the mic:
 *     lm_audio_task.h, docs/audio-pipeline.md). Disconnect zeroizes
 *     both directions and requires a fresh init before reuse, so no
 *     stale codec state survives into a new session. Unmute never
 *     auto-resumes anything; it only clears the capture block.
 *
 * Pure logic, no allocation, no locking, no logging of audio. One
 * owner at a time, same contract as lm_audio_task.h.
 */

/* Provisional Opus operating point (docs/audio-pipeline.md): 16 kHz
 * mono, 20 ms, 24 kbit/s, VoIP application, DTX/FEC off. The bench
 * alternatives are 16 and 32 kbit/s; validation below accepts exactly
 * those three bitrates so a typo cannot invent a fourth operating
 * point. Complexity is the encoder CPU knob (0..10 in libopus). */
#define LM_AUDIO_CODEC_OPUS_DEFAULT_BITRATE_BPS LM_AUDIO_OPUS_BITRATE_BPS
#define LM_AUDIO_CODEC_OPUS_DEFAULT_COMPLEXITY 5u
/* Largest legal single Opus frame (RFC 6716: 1275 bytes). Encode
 * buffers must hold this much so a VBR packet can never be truncated
 * by a buffer sized only for the 60-byte average at 24 kbit/s. */
#define LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES 1275u
/* Average packet size at the provisional point: 24000*20/8000 = 60. */
#define LM_AUDIO_CODEC_OPUS_TARGET_PACKET_BYTES \
    (LM_AUDIO_CODEC_OPUS_DEFAULT_BITRATE_BPS * LM_AUDIO_FRAME_MS / 8000u)

_Static_assert(LM_AUDIO_CODEC_OPUS_TARGET_PACKET_BYTES == 60u,
               "24 kbit/s x 20 ms is a 60-byte average packet");
_Static_assert(LM_AUDIO_FRAME_SAMPLES == 320u,
               "codec frame is the shared 20 ms pipeline frame");

typedef enum {
    LM_AUDIO_CODEC_KIND_NONE = 0,
    LM_AUDIO_CODEC_KIND_PCM_S16LE, /* explicit fallback; WAV-wrapped
                                      by lm_media_transfer.h */
    LM_AUDIO_CODEC_KIND_OPUS
} lm_audio_codec_kind_t;

typedef enum {
    LM_AUDIO_CODEC_APPLICATION_VOIP = 0 /* only mode this product
                                           validates; see config */
} lm_audio_codec_application_t;

typedef struct {
    uint32_t sample_rate_hz; /* must be LM_AUDIO_SAMPLE_RATE_HZ */
    uint8_t channels;        /* must be 1 (mono pipeline) */
    uint8_t frame_ms;        /* must be LM_AUDIO_FRAME_MS */
    uint32_t bitrate_bps;    /* Opus: 16000, 24000, or 32000 */
    uint8_t complexity;      /* Opus: 0..10 */
    lm_audio_codec_application_t application; /* VOIP only */
    bool dtx_enabled;        /* must be false (docs/audio-pipeline.md:
                                local authenticated transfer, not RTP) */
    bool inband_fec_enabled; /* must be false, same reason */
} lm_audio_codec_config_t;

/* The provisional default above. Pure. */
lm_audio_codec_config_t lm_audio_codec_default_config(void);

/*
 * Validate a config for a kind. PCM ignores the Opus-only fields
 * (bitrate/complexity/application/DTX/FEC) but still pins rate,
 * channels, and frame size to the pipeline format. Opus pins every
 * field. Returns LM_ERR_INVALID on any mismatch, LM_OK when usable.
 */
lm_err_t lm_audio_codec_validate_config(lm_audio_codec_kind_t kind,
                                        const lm_audio_codec_config_t *config);

/* Derived bounds for a validated config (0 on invalid config). */
size_t lm_audio_codec_pcm_frame_bytes(const lm_audio_codec_config_t *config);
size_t lm_audio_codec_target_packet_bytes(
    const lm_audio_codec_config_t *config);
size_t lm_audio_codec_max_packet_bytes(lm_audio_codec_kind_t kind,
                                       const lm_audio_codec_config_t *config);

/*
 * Backend vtable: the adapter seam for a future Opus component.
 * All callbacks are required for Opus. The backend owns its ctx
 * (encoder/decoder state); this module never allocates it.
 *
 * Contract for implementers (future ESP component adapter):
 *   - init(ctx, config): create encoder+decoder at the validated
 *     config. On failure leave no half-created state behind.
 *   - encode: exactly LM_AUDIO_FRAME_SAMPLES in, one packet out;
 *     *packet_len_out <= packet_cap or return an error. Never write
 *     past packet_cap.
 *   - decode: one packet in, exactly LM_AUDIO_FRAME_SAMPLES out;
 *     *samples_out must report the true count (this module rejects
 *     anything but a full frame).
 *   - reset(ctx, capture, playback): zeroize the named direction's
 *     state (libopus: OPUS_RESET_STATE). Called on mute (capture),
 *     disconnect (both), and after a poisoned output (both).
 *   - deinit(ctx): destroy state and zeroize ctx-owned buffers.
 *   - No callback may log audio samples or packets.
 */
typedef struct {
    void *ctx;
    lm_err_t (*init)(void *ctx, const lm_audio_codec_config_t *config);
    lm_err_t (*encode)(void *ctx,
                       const int16_t pcm[LM_AUDIO_FRAME_SAMPLES],
                       uint8_t *packet_out, size_t packet_cap,
                       size_t *packet_len_out);
    lm_err_t (*decode)(void *ctx, const uint8_t *packet, size_t packet_len,
                       int16_t pcm_out[LM_AUDIO_FRAME_SAMPLES],
                       size_t *samples_out);
    lm_err_t (*reset)(void *ctx, bool capture, bool playback);
    void (*deinit)(void *ctx);
} lm_audio_codec_ops_t;

/*
 * Opaque storage for the built-in Opus backend adapter
 * (src/lm_opus_backend.c). Embedded here so the backend state has
 * exactly the codec instance's lifetime and is covered by its
 * zeroize paths; only the adapter may read or write these fields.
 * Zeroed whenever Opus is not the active kind. Do not copy a codec
 * instance after init: ops.ctx points at this storage.
 */
typedef struct {
    void *encoder; /* libopus encoder state, adapter-owned */
    void *decoder; /* libopus decoder state, adapter-owned */
    lm_audio_codec_config_t config; /* config the state was built at */
    bool initialized;
} lm_audio_codec_opus_state_t;

typedef struct {
    lm_audio_codec_kind_t kind;
    lm_audio_codec_config_t config;
    lm_audio_codec_ops_t ops; /* Opus only; zeroed for PCM */
    lm_audio_codec_opus_state_t opus_state; /* built-in backend only */
    bool ready;               /* init succeeded, not poisoned/dead */
    bool backend_initialized; /* ops.init ran; deinit still owed even
                                 after poison/disconnect */
    bool capture_blocked;     /* muted: encode refuses, decode runs */
    /* Scratch is zeroized on mute/disconnect/poison. Audio is never
     * retained here beyond a single call. */
    int16_t scratch_pcm[LM_AUDIO_FRAME_SAMPLES];
    uint8_t scratch_packet[LM_AUDIO_CODEC_OPUS_MAX_PACKET_BYTES];
} lm_audio_codec_t;

typedef struct {
    lm_audio_codec_kind_t kind;
    lm_audio_codec_config_t config;
    const lm_audio_codec_ops_t *ops; /* required for Opus, must be
                                        NULL for PCM (built-in) */
    /* Explicit opt-in to the Opus component. False (the default in a
     * zeroed params struct) refuses Opus even if ops are supplied, so
     * merely linking a component can never enable it by accident. */
    bool opus_component_opted_in;
} lm_audio_codec_params_t;

/*
 * Initialise (or re-initialise after disconnect/poison). Boots with
 * capture blocked until lm_audio_codec_set_muted(codec, false) is
 * called from a real mute-sense read: boot = muted, fail closed.
 * On any failure the instance is zeroized and not ready.
 */
lm_err_t lm_audio_codec_init(lm_audio_codec_t *codec,
                             const lm_audio_codec_params_t *params);

/* True only when the built-in Opus backend adapter is compiled in
 * with both gates open (explicit build opt-in macro AND libopus
 * header reachable; src/lm_opus_backend.h). False in every
 * committed build configuration today: no ESP-IDF component is
 * pinned yet (docs/opus-backend.md). Host tests use a fake vtable,
 * plus a system-libopus binary when one is installed, instead of
 * pretending otherwise. */
bool lm_audio_codec_opus_component_available(void);

/* Built-in Opus path: wires the libopus adapter behind the vtable
 * when it is compiled in and opted into; refuses
 * LM_ERR_NOT_SUPPORTED otherwise. Exists so callers wire the real
 * entry point now and get an honest refusal, not a PCM surprise. */
lm_err_t lm_audio_codec_init_opus_builtin(
    lm_audio_codec_t *codec, const lm_audio_codec_config_t *config,
    bool opus_component_opted_in);

/*
 * Encode one capture frame. Refuses when not ready
 * (LM_ERR_NOT_SUPPORTED), muted (LM_ERR_MUTED; backend untouched), or
 * packet_cap below the kind's maximum packet size (LM_ERR_INVALID;
 * nothing written). On success *packet_len_out is the packet length
 * (PCM: LM_AUDIO_FRAME_BYTES; Opus: 1..1275).
 */
lm_err_t lm_audio_codec_encode_frame(
    lm_audio_codec_t *codec, const int16_t pcm[LM_AUDIO_FRAME_SAMPLES],
    uint8_t *packet_out, size_t packet_cap, size_t *packet_len_out);

/*
 * Decode one packet to exactly one playback frame. Works while muted
 * (mute is capture-only). Packet length bounds: PCM exactly
 * LM_AUDIO_FRAME_BYTES, Opus 1..1275; anything else is LM_ERR_INVALID
 * with pcm_out zeroized. Backend misbehaviour poisons the instance.
 */
lm_err_t lm_audio_codec_decode_frame(
    lm_audio_codec_t *codec, const uint8_t *packet, size_t packet_len,
    int16_t pcm_out[LM_AUDIO_FRAME_SAMPLES]);

/*
 * Mute sense level. Mute-on: capture blocked, encoder state reset,
 * scratch zeroized; decode/playback continue. Mute-off: capture
 * unblocked only -- nothing resumes by itself. Safe before init.
 */
void lm_audio_codec_set_muted(lm_audio_codec_t *codec, bool muted);

/*
 * Disconnect/cancel/error: reset both directions, zeroize scratch,
 * mark not ready. A fresh lm_audio_codec_init is required before
 * reuse, so codec state never crosses sessions. Safe in any state.
 */
void lm_audio_codec_on_disconnect(lm_audio_codec_t *codec);

/* Deinit backend (if any) and zeroize the whole instance. */
void lm_audio_codec_deinit(lm_audio_codec_t *codec);

#endif /* LM_AUDIO_CODEC_H */

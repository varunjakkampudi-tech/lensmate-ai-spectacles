#ifndef LM_AUDIO_TASK_H
#define LM_AUDIO_TASK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "audio_frame.h"
#include "lm_err.h"

/*
 * Audio task boundary: frame pumping policy over the capture and
 * playback rings (audio_frame.h), plus a compile-guarded ESP-IDF
 * task skeleton. Design context: docs/audio-pipeline.md.
 *
 * The pure core (everything except lm_audio_task_start_esp/stop_esp)
 * is caller-owned state with caller-owned ring storage: no
 * allocation, no locking, no hardware. One owner at a time; if a
 * producer and consumer task ever share an instance the caller
 * provides synchronisation (see the ESP skeleton note in the .c).
 *
 * Privacy invariants enforced here:
 *   - Playback route is glasses-private or nothing. The route enum
 *     deliberately has no phone-speaker value, so no caller can
 *     request that fallback through this boundary; any other value
 *     is refused. Disconnect stops playback and discards the ring;
 *     reconnect never resumes stale speech (a fresh start is
 *     required, and the ring was zeroized).
 *   - Capture starts only unmuted, connected, and authenticated.
 *     Mute-on mid-capture stops and discards (zeroized); unmute
 *     never auto-resumes. The INMP441 startup-zero priming frames
 *     (board_config.h) are discarded before question audio is kept.
 *   - Capture overrun fails the session (discard + LM_ERR_HW)
 *     rather than sending a holed question. Playback underrun
 *     yields a silence frame, never stale speech.
 *   - Mic mute does NOT stop playback: the speaker is not the mic
 *     (state_machine.c, docs/audio-pipeline.md). Whether wearers
 *     expect mute to also silence answers is an open UX question,
 *     not a silent change here.
 *
 * Playback kinds: ANSWER audio arrives over the authenticated
 * session and requires it. LOCAL_PROMPT is glasses-generated speech
 * with no session yet — the pairing confirmation code
 * (lm_pairing.h, docs/pairing-ux.md) — and requires an explicit
 * authorisation flag from the owning module plus the private route.
 * A local prompt is still stopped by lm_audio_task_stop_all(), which
 * the pairing flow must call on abort/timeout/disconnect.
 */

typedef enum {
    LM_AUDIO_ROUTE_NONE = 0,
    LM_AUDIO_ROUTE_GLASSES_PRIVATE = 1
    /* No phone-speaker value exists on purpose. Do not add one:
     * AGENTS.md forbids that fallback in code, not just in policy. */
} lm_audio_route_t;

typedef enum {
    LM_AUDIO_TASK_IDLE = 0,
    LM_AUDIO_TASK_CAPTURING,
    LM_AUDIO_TASK_DRAINING_CAPTURE, /* question done; transport drains */
    LM_AUDIO_TASK_PLAYING,
    LM_AUDIO_TASK_DRAINING_PLAYBACK, /* answer done; play out ring */
    LM_AUDIO_TASK_FAILED             /* overrun/error; stop_all to reset */
} lm_audio_task_state_t;

typedef enum {
    LM_AUDIO_PLAYBACK_ANSWER = 0,   /* needs authenticated session */
    LM_AUDIO_PLAYBACK_LOCAL_PROMPT  /* needs explicit local grant */
} lm_audio_playback_kind_t;

typedef struct {
    lm_audio_ring_t capture_ring;
    lm_audio_ring_t playback_ring;
    lm_audio_task_state_t state;
    lm_audio_playback_kind_t playback_kind;
    bool connected;
    bool session_authenticated;
    bool muted; /* boot value must be true until the pin is read */
    bool playback_started; /* prebuffer gate passed */
    uint32_t priming_frames_remaining;
    uint32_t priming_frames_discarded;
    uint32_t playback_refused_frames; /* enqueue into a full ring */
} lm_audio_task_t;

/* Ring storage is caller-owned; sizes should be
 * LM_AUDIO_CAPTURE_RING_FRAMES / LM_AUDIO_PLAYBACK_RING_FRAMES worth
 * of samples (audio_frame.h). Boots muted + disconnected. */
bool lm_audio_task_init(lm_audio_task_t *task, int16_t *capture_storage,
                        size_t capture_samples, int16_t *playback_storage,
                        size_t playback_samples);

/* Link/session levels from the caller. Losing either stops answer
 * playback and capture immediately and zeroizes both rings. A local
 * prompt is left to its owner (pairing abort calls stop_all). */
void lm_audio_task_set_link(lm_audio_task_t *task, bool connected,
                            bool session_authenticated);

/* Mute sense level. Mute-on stops+discards capture only (see header
 * note); mute-off never resumes anything. */
void lm_audio_task_set_muted(lm_audio_task_t *task, bool muted);

/* Start capturing a deliberate question. Refuses muted
 * (LM_ERR_MUTED), disconnected/unauthenticated
 * (LM_ERR_DISCONNECTED), or busy (LM_ERR_INVALID). */
lm_err_t lm_audio_task_start_capture(lm_audio_task_t *task);

/* Push one captured frame from the mic side. Priming frames are
 * discarded (counted). A full ring fails the session: state becomes
 * FAILED, the ring is zeroized, LM_ERR_HW is returned, and the
 * caller must discard the question and stop_all() before reuse. */
lm_err_t lm_audio_task_capture_push(
    lm_audio_task_t *task, const int16_t frame[LM_AUDIO_FRAME_SAMPLES]);

/* Question finished deliberately: no more pushes; pops drain. */
lm_err_t lm_audio_task_finish_capture(lm_audio_task_t *task);

/* Pop one frame for the transport/codec. Returns false (silence in
 * frame_out) when nothing is buffered; draining to empty returns
 * the task to IDLE. */
bool lm_audio_task_capture_pop(lm_audio_task_t *task,
                               int16_t frame_out[LM_AUDIO_FRAME_SAMPLES]);

/* Start private playback. route must be LM_AUDIO_ROUTE_GLASSES_PRIVATE.
 * ANSWER requires connected+authenticated; LOCAL_PROMPT requires
 * local_prompt_authorized (the pairing window grant). */
lm_err_t lm_audio_task_start_playback(lm_audio_task_t *task,
                                      lm_audio_playback_kind_t kind,
                                      lm_audio_route_t route,
                                      bool local_prompt_authorized);

/* Enqueue one answer/prompt frame. Full ring: LM_ERR_INVALID and
 * the frame stays with the caller (backpressure, never overwrite). */
lm_err_t lm_audio_task_playback_enqueue(
    lm_audio_task_t *task, const int16_t frame[LM_AUDIO_FRAME_SAMPLES]);

/* No more frames coming: play out what is buffered (prebuffer gate
 * no longer applies, so a short prompt still plays), then IDLE. */
lm_err_t lm_audio_task_finish_playback(lm_audio_task_t *task);

/*
 * Pop one frame for the glasses speaker. Before the prebuffer gate
 * (LM_AUDIO_PLAYBACK_PREBUFFER_FRAMES) passes, returns false and the
 * caller writes nothing. After it, an empty ring returns true with
 * a silence frame (underrun counted in the ring), never stale audio.
 */
bool lm_audio_task_playback_pop(lm_audio_task_t *task,
                                int16_t frame_out[LM_AUDIO_FRAME_SAMPLES]);

/* Stop everything now and zeroize both rings: disconnect, cancel,
 * error, pairing abort. The only way out of FAILED. */
void lm_audio_task_stop_all(lm_audio_task_t *task);

/* True only for the private glasses route. */
bool lm_audio_route_is_private(lm_audio_route_t route);

/*
 * ESP-IDF task skeleton (compile-guarded; LM_ERR_NOT_SUPPORTED on
 * host). NOT wired into app_main and NOT hardware-proven: it exists
 * so the task shape (one pump task, 20 ms cadence, mic->ring and
 * ring->speaker) is reviewable before bench bring-up.
 * TODO(bench): stack/priority, DMA underrun/overrun counters under
 * radio+camera load, stop latency, amp pop (docs/audio-pipeline.md
 * measurements plan). Control calls and the pump task sharing the
 * rings need a queue/mutex design before this is wired in.
 */
lm_err_t lm_audio_task_start_esp(void);
lm_err_t lm_audio_task_stop_esp(void);

#endif /* LM_AUDIO_TASK_H */

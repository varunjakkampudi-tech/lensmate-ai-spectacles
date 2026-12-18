#ifndef LM_MEDIA_TRANSFER_H
#define LM_MEDIA_TRANSFER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "audio_frame.h"
#include "lm_audio_task.h"
#include "lm_capture_pipeline.h"
#include "lm_err.h"
#include "protocol_consts.h"

/*
 * Request/media payload assembly + answer playback boundary.
 *
 * This is the wiring that was missing between the capture/audio
 * boundaries and the sealed protocol session:
 *
 *   outbound (glasses -> phone), all sealed by the injected ops
 *   (lm_protocol_send_json / lm_protocol_send_media_chunk in
 *   app_main.c; fakes in host tests):
 *     ask:   control_event{event:"ask"} ->
 *            media_metadata(kind:"audio", audio/wav) + media_chunk*
 *            (question PCM drained from lm_audio_task, WAV-wrapped) ->
 *            media_metadata(kind:"photo", image/jpeg) + media_chunk*
 *            (JPEG sliced by lm_capture_transfer, gate re-checked
 *            before every chunk)
 *     photo: control_event{event:"photo"} -> photo transfer as above
 *            (allowed while muted: no microphone involved)
 *
 *   inbound (phone -> glasses):
 *     media_metadata(kind:"audio", audio/wav) + media_chunk* ->
 *     whole-item SHA-256 verify -> WAV header check ->
 *     lm_audio_task private playback (ANSWER kind,
 *     LM_AUDIO_ROUTE_GLASSES_PRIVATE only). Store-and-forward on
 *     purpose: nothing is played until the complete item verifies,
 *     so a truncated/forged answer is silence, never partial speech.
 *     There is no phone-speaker route anywhere in this path.
 *
 * Fail-closed rules enforced here, re-sampled through the gate op
 * before the first frame and before every chunk:
 *   - no connected + session_ready (mutual auth + sealed
 *     session_ready, lm_protocol.h) -> LM_ERR_DISCONNECTED, nothing
 *     sent / nothing accepted;
 *   - muted ask (question audio) -> LM_ERR_MUTED; mute flipping on
 *     mid-ask-transfer aborts it;
 *   - oversize (JPEG over the capture-plan cap, question over
 *     LM_LOCAL_MAX_QUESTION_SECONDS / scratch, answer over
 *     LM_LOCAL_MAX_ANSWER_SECONDS / reassembly buffer) ->
 *     LM_ERR_INVALID before anything is sent or stored;
 *   - single-flight: one outbound assembly and one inbound answer at
 *     a time; a concurrent attempt is refused, never queued.
 * On any abort the owned JPEG copy / question scratch / answer
 * buffer is zeroized. Owned buffers are also zeroized after a
 * successful send: unsaved media is not retained in glasses RAM
 * (storage_none.h). Nothing here persists anything.
 *
 * Audio format honesty: Opus at the transport edge is the product
 * decision (docs/audio-pipeline.md) but no Opus codec is integrated
 * yet, so question/answer audio travels as WAV-wrapped 16 kHz mono
 * s16le PCM -- the schema's audio/wav kind and the document's stated
 * PCM fallback. An inbound audio/opus answer is refused
 * (LM_ERR_NOT_SUPPORTED) rather than mis-decoded. TODO(bench):
 * Opus encode/decode + measured throughput; PCM needs ~256 kbit/s
 * sustained, which the BLE link may not have.
 *
 * Threading: not thread-safe, same contract as lm_protocol.h. The
 * caller serialises sender/rx/audio-task access (app_main poll loop;
 * the radio-callback marshalling TODO there applies to the inbound
 * calls too).
 */

/* WAV wrapping of the internal PCM format (audio_frame.h). */
#define LM_MEDIA_WAV_HEADER_BYTES 44u
#define LM_MEDIA_QUESTION_MAX_BYTES                                      \
    (LM_MEDIA_WAV_HEADER_BYTES + LM_LOCAL_MAX_QUESTION_SECONDS *         \
                                     LM_AUDIO_SAMPLE_RATE_HZ * 2u)
#define LM_MEDIA_ANSWER_MAX_BYTES                                        \
    (LM_MEDIA_WAV_HEADER_BYTES + LM_LOCAL_MAX_ANSWER_SECONDS *           \
                                     LM_AUDIO_SAMPLE_RATE_HZ * 2u)
/* Inbound chunk-count ceiling for the fixed received-bitmap. A
 * maximum-length answer therefore needs chunkSize >= ~3750 bytes;
 * the phone is expected to use the negotiated chunk size (4096
 * recommended, docs/ble-gatt.md). Smaller chunks for a long answer
 * fail closed instead of growing state. */
#define LM_MEDIA_ANSWER_MAX_CHUNKS 512u

/* Live gate levels, sampled by the caller at decision time. Boot
 * values must be fail-closed (muted, disconnected, not ready). */
typedef struct {
    bool connected;     /* radio link up */
    bool session_ready; /* sealed session_ready accepted */
    bool muted;         /* physical mic mute sense */
    uint32_t now_ms;
} lm_media_gate_t;

/*
 * Injected sealed-session boundary. send_json/send_chunk must seal
 * (lm_protocol_send_json / lm_protocol_send_media_chunk); this
 * module never emits a plaintext session frame itself. sha256 is
 * the platform primitive (lm_crypto_ops_t.sha256). gate samples the
 * live levels and returns false when they are unavailable (treated
 * as disconnected + muted).
 */
typedef struct {
    void *ctx;
    lm_err_t (*send_json)(void *ctx, lm_msg_type_t type,
                          const uint8_t *payload, size_t payload_len);
    lm_err_t (*send_chunk)(void *ctx, uint32_t transfer_id,
                           uint32_t chunk_index, const uint8_t *data,
                           size_t data_len);
    lm_err_t (*sha256)(void *ctx, const uint8_t *data, size_t len,
                       uint8_t out[32]);
    bool (*gate)(void *ctx, lm_media_gate_t *gate_out);
} lm_media_ops_t;

/* ------------------------------------------------------- outbound */

typedef struct {
    lm_media_ops_t ops;
    bool busy; /* single-flight assembly in progress */
    uint32_t next_request_id;
    uint32_t next_transfer_id;
} lm_media_sender_t;

/* All four ops are required; missing ops fail init (fail closed). */
lm_err_t lm_media_sender_init(lm_media_sender_t *sender,
                              const lm_media_ops_t *ops);

/*
 * Assemble and send one ask request: control_event ask, question
 * audio transfer, vision-photo transfer, all under one requestId
 * (returned in *request_id_out when non-NULL, for answer matching).
 *
 * audio must be DRAINING_CAPTURE (lm_audio_task_finish_capture
 * called) or CAPTURING with frames buffered; frames are drained
 * into scratch (caller-owned, >= 44 + frames*640 bytes; use
 * LM_MEDIA_QUESTION_MAX_BYTES for a full-length question). An empty
 * question, a question over the local cap, or scratch too small
 * fails before anything is sent and leaves the ring untouched where
 * possible (size is computed from the ring before draining).
 * jpeg/config come from lm_capture_plan + the camera; the JPEG is
 * re-inspected here. ask_session_id is the capture-pipeline session
 * id the plan was authorised under. owned_jpeg=true means jpeg is a
 * mutable caller copy that is zeroized on abort and after send.
 * scratch is always zeroized before returning.
 */
lm_err_t lm_media_send_ask_request(lm_media_sender_t *sender,
                                   lm_audio_task_t *audio,
                                   uint8_t *scratch, size_t scratch_cap,
                                   const uint8_t *jpeg, size_t jpeg_len,
                                   const lm_capture_config_t *config,
                                   uint32_t ask_session_id,
                                   bool owned_jpeg, uint32_t uptime_ms,
                                   uint32_t *request_id_out);

/*
 * Assemble and send one deliberate standalone photo:
 * control_event photo + photo transfer. Allowed while muted (no
 * microphone), refused disconnected/not-ready/oversize/busy.
 */
lm_err_t lm_media_send_photo_media(lm_media_sender_t *sender,
                                   const uint8_t *jpeg, size_t jpeg_len,
                                   const lm_capture_config_t *config,
                                   bool owned_jpeg, uint32_t uptime_ms,
                                   uint32_t *request_id_out);

/* -------------------------------------------------------- inbound */

typedef enum {
    LM_ANSWER_RX_IDLE = 0,
    LM_ANSWER_RX_RECEIVING, /* metadata accepted, chunks arriving */
    LM_ANSWER_RX_PLAYING    /* verified; pumping into playback ring */
} lm_answer_rx_state_t;

typedef struct {
    lm_media_ops_t ops; /* sha256 + gate required; send ops unused */
    lm_audio_task_t *audio;
    uint8_t *buffer; /* caller-owned reassembly buffer */
    size_t buffer_cap;
    lm_answer_rx_state_t state;
    uint32_t expected_request_id; /* 0 = accept any (tests/bench) */
    uint32_t transfer_id;
    uint32_t request_id;
    size_t total_bytes;
    size_t chunk_size;
    size_t chunk_count;
    size_t received_count;
    uint32_t duration_ms;
    uint8_t sha256[32];
    uint8_t received_bitmap[LM_MEDIA_ANSWER_MAX_CHUNKS / 8u];
    size_t pcm_bytes;       /* verified WAV data bytes */
    size_t enqueue_offset;  /* PCM bytes handed to the playback ring */
    bool finish_sent;       /* lm_audio_task_finish_playback called */
} lm_answer_rx_t;

lm_err_t lm_answer_rx_init(lm_answer_rx_t *rx, const lm_media_ops_t *ops,
                           lm_audio_task_t *audio, uint8_t *buffer,
                           size_t buffer_cap);

/* Bind the next answer to the ask that requested it. Metadata for a
 * different requestId is refused. 0 clears the expectation. */
void lm_answer_rx_expect(lm_answer_rx_t *rx, uint32_t request_id);

/*
 * One sealed media_metadata payload from the phone (already opened
 * + JSON-validated by lm_protocol; re-validated here). Only
 * kind:"audio" / mimeType:"audio/wav" within the local answer caps
 * and the reassembly buffer is accepted, only while connected +
 * session_ready, and only single-flight. Anything else fails closed
 * and stores nothing.
 */
lm_err_t lm_answer_rx_on_metadata(lm_answer_rx_t *rx,
                                  const uint8_t *payload,
                                  size_t payload_len);

/*
 * One sealed media_chunk for the accepted transfer. Exact chunk
 * lengths only; an identical duplicate is harmless, a conflicting
 * duplicate aborts + zeroizes (protocol/README.md). On the final
 * chunk the whole item is SHA-256-verified and WAV-checked, private
 * ANSWER playback is started on the audio task, and *ready_out (when
 * non-NULL) is set true exactly once -- the caller's cue to feed
 * LM_EVENT_ANSWER_START. Verification failure aborts + zeroizes and
 * returns LM_ERR_CORRUPT; nothing is played.
 */
lm_err_t lm_answer_rx_on_chunk(lm_answer_rx_t *rx, uint32_t transfer_id,
                               uint32_t chunk_index, const uint8_t *data,
                               size_t data_len, bool *ready_out);

/*
 * Move verified PCM into the playback ring as space allows (call
 * every poll while PLAYING). When every frame is enqueued,
 * lm_audio_task_finish_playback is called, the reassembly buffer is
 * zeroized, and *enqueued_all_out is set true. Playback itself
 * drains through lm_audio_task_playback_pop; the caller stops the
 * speaker when that reports the ring played out. Session loss
 * mid-playback aborts (silence; never a phone-speaker fallback).
 */
lm_err_t lm_answer_rx_pump(lm_answer_rx_t *rx, bool *enqueued_all_out);

/* Abort now: zeroize the reassembly buffer and, if answer playback
 * is active on the audio task, stop_all it. Disconnect / cancel /
 * stop_speech / session-ended path. Safe in any state. */
void lm_answer_rx_abort(lm_answer_rx_t *rx);

#endif /* LM_MEDIA_TRANSFER_H */

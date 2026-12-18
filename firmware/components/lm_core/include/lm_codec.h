#ifndef LM_CODEC_H
#define LM_CODEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "protocol_consts.h"

/*
 * LensMate glasses-to-phone protocol v2 framing codec (C port).
 *
 * Mirrors protocol/src/codec.mjs framing rules: 18-byte big-endian header,
 * payload, 4-byte CRC-32 trailer; bootstrap (hello/pairing) is version 1
 * with sessionId 0, auth/sealed/inner session frames are version 2, and
 * pre-session error/disconnect may use either. There is no version 1
 * session fallback: a version 1 session frame is rejected as a downgrade
 * before any payload parsing. Unknown flag bits, a non-zero reserved
 * byte, unknown types, oversize frames/payloads, and bad CRCs are all
 * rejected; nothing is truncated, padded, or ignored.
 *
 * Scope boundary: this is the framing layer. For JSON control payloads it
 * enforces the size bound, strict UTF-8, and bounded JSON structure
 * (mediaCaps is the one nested object; duplicate keys at any level
 * are invalid), matching the JS codec's
 * structural checks. Per-type field validation (required/unknown fields,
 * enums, ranges, cross-field rules in codec.mjs VALIDATORS) is NOT done
 * here: the caller must run lm_json_validate_payload() (lm_json_validate.h)
 * before acting on a payload, and
 * must never treat "framing-valid" as "authenticated" or "authorised".
 * Session traffic must additionally arrive sealed (lm_session_crypto.h);
 * a plaintext inner session frame parsed by this codec is not acceptable
 * on the wire after auth begins.
 *
 * Pure logic, no allocation, host-testable. Fields are read/written by
 * offset, never by casting a packed struct. Cross-language byte equality
 * with the JS encoder is pinned by firmware/host-tests/vectors/.
 */

/* Error codes mirror the JS ProtocolError `code` strings;
 * lm_codec_err_name() returns the exact JS spelling. The last three are
 * C-only (buffer/argument/streaming state) and have no JS counterpart. */
typedef enum {
    LM_CODEC_OK = 0,
    LM_CODEC_ERR_BAD_MAGIC,
    LM_CODEC_ERR_UNSUPPORTED_VERSION,
    LM_CODEC_ERR_UNKNOWN_TYPE,
    LM_CODEC_ERR_UNKNOWN_FLAGS,
    LM_CODEC_ERR_RESERVED_NONZERO,
    LM_CODEC_ERR_TRUNCATED,
    LM_CODEC_ERR_TRAILING_BYTES,
    LM_CODEC_ERR_FRAME_TOO_LARGE,
    LM_CODEC_ERR_PAYLOAD_TOO_LARGE,
    LM_CODEC_ERR_CRC_MISMATCH,
    LM_CODEC_ERR_INVALID_SESSION,
    LM_CODEC_ERR_VALIDATION,
    LM_CODEC_ERR_INVALID_JSON,
    LM_CODEC_ERR_INVALID_UTF8,
    LM_CODEC_ERR_BUFFER_TOO_SMALL, /* C-only */
    LM_CODEC_ERR_DECODER_POISONED, /* C-only */
    LM_CODEC_ERR_INVALID_ARGUMENT  /* C-only: NULL pointer */
} lm_codec_err_t;

const char *lm_codec_err_name(lm_codec_err_t err);

/* One frame. On decode, `payload` borrows into the caller's input buffer
 * and is valid only while that buffer lives unmodified; copy it (and
 * zeroize the source afterwards if it held media/audio) to retain it. */
typedef struct {
    uint8_t version;
    lm_msg_type_t type;
    uint8_t flags;
    uint32_t session_id;
    uint32_t sequence;
    const uint8_t *payload;
    size_t payload_len;
} lm_frame_t;

/* Type-group membership, from the generated protocol_consts.h lists. */
bool lm_codec_is_bootstrap_type(lm_msg_type_t type);
bool lm_codec_is_auth_type(lm_msg_type_t type);
bool lm_codec_is_pre_session_type(lm_msg_type_t type);
bool lm_codec_is_binary_payload_type(lm_msg_type_t type);
bool lm_codec_is_sealed_inner_type(lm_msg_type_t type);

/* The only legal version for a type when the caller does not choose one:
 * bootstrap 1, everything else 2 (error/disconnect default to 2 and may
 * explicitly use 1 pre-session). Returns 0 for an unknown type. */
uint8_t lm_codec_default_version(lm_msg_type_t type);

/*
 * Encode one frame into `out` (capacity `out_cap`). `version` 0 selects
 * lm_codec_default_version(type); any other value must be legal for the
 * type or LM_CODEC_ERR_UNSUPPORTED_VERSION is returned. On success
 * *out_len is the frame length (header + payload + CRC). On failure
 * *out_len is set to the required length when it is known
 * (LM_CODEC_ERR_BUFFER_TOO_SMALL) and to 0 otherwise.
 *
 * Encoding a session type produces the inner plaintext frame: it must be
 * sealed via lm_session_seal_inner() before transmission, never sent
 * as-is. media_chunk payloads are built with
 * lm_codec_build_media_chunk_payload(); sealed_frame payloads are
 * ciphertext || tag from the session layer.
 */
lm_codec_err_t lm_codec_encode(lm_msg_type_t type, uint8_t version,
                               uint8_t flags, uint32_t session_id,
                               uint32_t sequence, const uint8_t *payload,
                               size_t payload_len, uint8_t *out,
                               size_t out_cap, size_t *out_len);

/*
 * Decode exactly one complete frame. Trailing or missing bytes are
 * errors. Validation order mirrors the JS codec: size, magic, type,
 * version-in-context, flags, reserved byte, declared length, CRC,
 * session/sequence rules, then payload bounds/structure.
 */
lm_codec_err_t lm_codec_decode(const uint8_t *bytes, size_t len,
                               lm_frame_t *frame_out);

/*
 * Select the session version, fail-closed against downgrade (mirrors JS
 * negotiateSessionVersion): returns LM_CODEC_OK with *selected_out == 2
 * only when both lists contain version 2; otherwise
 * LM_CODEC_ERR_UNSUPPORTED_VERSION and the caller must send
 * error/unsupported_version in bootstrap framing and disconnect. Lists
 * must hold 1..16 unique ascending versions in [1, 255], as on the wire.
 */
lm_codec_err_t lm_codec_negotiate_session_version(const uint8_t *local,
                                                  size_t local_count,
                                                  const uint8_t *remote,
                                                  size_t remote_count,
                                                  uint8_t *selected_out);

/* media_chunk payload: transferId u32 BE || chunkIndex u32 BE || data
 * (1..LM_PROTOCOL_MAX_CHUNK_DATA_BYTES bytes). transferId must be
 * non-zero and chunkIndex < LM_PROTOCOL_MAX_CHUNKS_PER_TRANSFER, as in
 * the JS validator. */
lm_codec_err_t lm_codec_build_media_chunk_payload(
    uint32_t transfer_id, uint32_t chunk_index, const uint8_t *data,
    size_t data_len, uint8_t *out, size_t out_cap, size_t *out_len);
lm_codec_err_t lm_codec_parse_media_chunk_payload(const uint8_t *payload,
                                                  size_t payload_len,
                                                  uint32_t *transfer_id_out,
                                                  uint32_t *chunk_index_out,
                                                  const uint8_t **data_out,
                                                  size_t *data_len_out);

/*
 * Resume bitmaps (ack/nack receivedBitmapHex carries these bytes as hex;
 * the hex spelling is the JSON layer's job). Chunk i is byte i/8, bit
 * i%8, LSB first; padding bits beyond chunk_count must be zero.
 */
lm_codec_err_t lm_codec_encode_resume_bitmap(const uint32_t *received_indices,
                                             size_t received_count,
                                             uint32_t chunk_count,
                                             uint8_t *out, size_t out_cap,
                                             size_t *out_len);
/* Validate a bitmap for chunk_count and report the first missing chunk
 * (chunk_count when complete) via *next_expected_out when non-NULL. */
lm_codec_err_t lm_codec_check_resume_bitmap(const uint8_t *bitmap,
                                            size_t bitmap_len,
                                            uint32_t chunk_count,
                                            uint32_t *next_expected_out);

/* ------------------------------------------------------------------ */
/* Replay window (mirrors protocol/src/replay.mjs with the firmware    */
/* parameters: 64-frame window, max forward jump 2^20, first sequence  */
/* must be 1 unless require_start_at_one is false for bootstrap).      */
/* Rejected sequences never mutate state, so forged frames cannot burn */
/* sequence slots. One window per (direction, session); reset only for */
/* a brand-new sessionId.                                              */

typedef enum {
    LM_REPLAY_ACCEPTED = 0,
    LM_REPLAY_DUPLICATE,     /* JS "replay" */
    LM_REPLAY_TOO_OLD,       /* JS "too_old" */
    LM_REPLAY_INVALID,       /* JS "invalid" (sequence 0) */
    LM_REPLAY_JUMP_TOO_LARGE,/* JS "jump_too_large" */
    LM_REPLAY_BAD_START,     /* JS "bad_start" */
    LM_REPLAY_WRONG_SESSION  /* JS "wrong_session" */
} lm_replay_status_t;

const char *lm_replay_status_name(lm_replay_status_t status);

typedef struct {
    uint32_t session_id;
    uint32_t highest_accepted; /* 0 before the first frame */
    uint64_t bitmap;           /* bit i: sequence (highest - i) accepted */
    bool require_start_at_one;
} lm_replay_window_t;

void lm_replay_window_init(lm_replay_window_t *window, uint32_t session_id,
                           bool require_start_at_one);
/* Classify without mutating state. */
lm_replay_status_t lm_replay_window_peek(const lm_replay_window_t *window,
                                         uint32_t sequence);
/* Check and record if accepted. */
lm_replay_status_t lm_replay_window_check(lm_replay_window_t *window,
                                          uint32_t sequence);
lm_replay_status_t lm_replay_window_check_frame(lm_replay_window_t *window,
                                                uint32_t session_id,
                                                uint32_t sequence);

/* ------------------------------------------------------------------ */
/* Streaming decoder for transports that fragment or coalesce frames.  */
/* The struct embeds one maximum frame: allocate it statically or in   */
/* PSRAM, not on a small task stack. There is deliberately no          */
/* resynchronisation scanning: on any error the decoder is poisoned    */
/* and the caller must drop the connection (or reset() after a         */
/* deliberate, authenticated reconnect). Scanning attacker-controlled  */
/* bytes for magic would invite frame smuggling.                       */

typedef struct {
    uint8_t buffer[LM_PROTOCOL_MAX_FRAME_BYTES];
    size_t buffered_len;
    bool poisoned;
} lm_frame_decoder_t;

/* Called once per complete frame, in order. `frame->payload` borrows
 * the decoder buffer and is valid only during the callback; copy to
 * retain. The callback must not call lm_frame_decoder_push/reset on the
 * same decoder. */
typedef void (*lm_frame_callback_t)(void *ctx, const lm_frame_t *frame);

void lm_frame_decoder_init(lm_frame_decoder_t *decoder);
void lm_frame_decoder_reset(lm_frame_decoder_t *decoder);

/*
 * Feed transport bytes (any size up to 1 MiB, mirroring the JS cap).
 * Complete frames are delivered via `callback` before returning.
 * Returns LM_CODEC_OK when all complete frames were delivered (a partial
 * remainder may stay buffered), or the first error encountered, which
 * also poisons the decoder. Frames already delivered before an error in
 * the same chunk stay delivered, as in the JS decoder.
 */
lm_codec_err_t lm_frame_decoder_push(lm_frame_decoder_t *decoder,
                                     const uint8_t *chunk, size_t chunk_len,
                                     lm_frame_callback_t callback, void *ctx);

#endif /* LM_CODEC_H */

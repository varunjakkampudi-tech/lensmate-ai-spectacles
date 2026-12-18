#ifndef LM_CAPTURE_PIPELINE_H
#define LM_CAPTURE_PIPELINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "board_config.h"
#include "lm_chunk.h"
#include "lm_err.h"
#include "protocol_consts.h"

/*
 * Camera capture boundary: pure policy + JPEG inspection + chunk plan.
 *
 * This module never touches the sensor (camera.c does), never stores
 * media (storage_none.h: there is no local save path in v1), and never
 * sends anything (the sealed session transport does). It answers three
 * questions for the caller, fail-closed:
 *
 *   1. May this deliberate capture start, and with what capped config?
 *      (lm_capture_plan)
 *   2. Is the JPEG the driver handed back inside those caps?
 *      (lm_capture_inspect_jpeg)
 *   3. How is it sliced for transfer, re-checking the session before
 *      every chunk? (lm_capture_transfer_*)
 *
 * Deliberate capture only: a plan requires a physical trigger bound to
 * its purpose (long press for a photo, the ask session the owner
 * started with a short press for the vision photo). There is no
 * timer, wake-word, remote-command, or background trigger value, so
 * none can be requested through this boundary. No capture light
 * exists or is driven (board_config.h LM_CAPTURE_LIGHT_PRESENT == 0).
 *
 * Mute: the ask flow uses the microphone, so a muted ask capture is
 * refused (LM_ERR_MUTED), matching state_machine.c. A deliberate
 * photo uses no microphone and stays allowed while muted, also
 * matching the state machine. Disconnect / unauthenticated session
 * refuses both: with no local storage there is nowhere for an
 * unsaved capture to go.
 *
 * Caps below are provisional ceilings, not measured quality claims.
 * TODO(bench): frame size / JPEG quality vs sign-reading accuracy,
 * transfer time at the negotiated BLE MTU, and PSRAM use on the
 * delivered sensor (OV5640/OV3660/OV2640) must be measured before
 * these numbers are quoted as a product property. The ask ceiling
 * matches camera.c's current UXGA / quality-10 configuration so the
 * boundary does not silently widen what the driver already does.
 */

/* esp32-camera jpeg_quality scale: lower is higher quality (0..63).
 * The floor stops a caller requesting near-lossless frames that blow
 * the byte cap; the ceiling stops unreadable sign photos. */
#define LM_CAPTURE_ASK_MAX_WIDTH 1600u   /* UXGA, as camera.c today */
#define LM_CAPTURE_ASK_MAX_HEIGHT 1200u
#define LM_CAPTURE_ASK_MAX_JPEG_BYTES (1024u * 1024u)       /* 1 MiB */
#define LM_CAPTURE_ASK_MIN_QUALITY 10u   /* highest quality allowed */
#define LM_CAPTURE_PHOTO_MAX_WIDTH 2048u /* QXGA ceiling, TODO(bench) */
#define LM_CAPTURE_PHOTO_MAX_HEIGHT 1536u
#define LM_CAPTURE_PHOTO_MAX_JPEG_BYTES (2u * 1024u * 1024u) /* 2 MiB */
#define LM_CAPTURE_PHOTO_MIN_QUALITY 8u
#define LM_CAPTURE_MAX_QUALITY 24u       /* lowest quality allowed */
#define LM_CAPTURE_DEFAULT_QUALITY 12u

/* Chunking: protocol cap is LM_PROTOCOL_MAX_CHUNK_DATA_BYTES (8192);
 * docs/ble-gatt.md recommends 4096 data bytes per media_chunk so a
 * control frame can overtake promptly. TODO(bench): retune from
 * measured throughput/loss; never above the protocol cap. */
#define LM_CAPTURE_DEFAULT_CHUNK_BYTES 4096u
#define LM_CAPTURE_MIN_CHUNK_BYTES 512u

/* A long press authorises one photo promptly, not indefinitely: if
 * the capture has not started within this window the press is stale
 * (e.g. queued behind a busy session) and must be repeated. The ask
 * vision photo is authorised by the ask session itself, bounded by
 * the max question length plus margin for capture setup. */
#define LM_CAPTURE_PHOTO_TRIGGER_WINDOW_MS 5000u
#define LM_CAPTURE_ASK_TRIGGER_WINDOW_MS \
    ((LM_LOCAL_MAX_QUESTION_SECONDS + 15u) * 1000u)

_Static_assert(LM_CAPTURE_DEFAULT_CHUNK_BYTES <=
                   LM_PROTOCOL_MAX_CHUNK_DATA_BYTES,
               "default chunk must fit the protocol media_chunk cap");
_Static_assert(LM_CAPTURE_PHOTO_MAX_JPEG_BYTES <=
                   LM_PROTOCOL_MAX_PHOTO_BYTES,
               "photo byte cap must fit the protocol photo cap");
_Static_assert(LM_CAPTURE_PHOTO_MAX_JPEG_BYTES /
                       LM_CAPTURE_MIN_CHUNK_BYTES <=
                   LM_PROTOCOL_MAX_CHUNKS_PER_TRANSFER,
               "worst-case chunk count must fit the protocol cap");
_Static_assert(LM_LOCAL_MEDIA_STORAGE_ENABLED == 0,
               "capture pipeline assumes no local media storage");
_Static_assert(LM_CAPTURE_LIGHT_PRESENT == 0,
               "no capture light exists to drive");

typedef enum {
    LM_CAPTURE_PURPOSE_NONE = 0,
    LM_CAPTURE_PURPOSE_ASK_VISION, /* one photo for an ask session */
    LM_CAPTURE_PURPOSE_PHOTO       /* deliberate standalone photo */
    /* Video is deliberately absent: camera.c returns
     * LM_ERR_NOT_SUPPORTED until bench frame-rate/thermal/transfer
     * data exists, so this boundary must not plan video either. */
} lm_capture_purpose_t;

typedef enum {
    LM_CAPTURE_TRIGGER_NONE = 0,
    LM_CAPTURE_TRIGGER_BUTTON_LONG, /* photo: deliberate long press */
    LM_CAPTURE_TRIGGER_ASK_SESSION  /* ask: owner-started session */
} lm_capture_trigger_t;

typedef struct {
    lm_capture_purpose_t purpose;
    lm_capture_trigger_t trigger;
    uint32_t session_id;       /* ask: must match the active session */
    uint32_t authorized_at_ms; /* press / ask-start time (monotonic) */
    uint16_t requested_width;  /* 0 = purpose ceiling */
    uint16_t requested_height; /* 0 = purpose ceiling */
    uint8_t requested_quality; /* 0 = default; clamped to the caps */
    size_t requested_chunk_bytes; /* 0 = default; clamped to caps */
} lm_capture_request_t;

/* Live gate inputs, sampled by the caller at decision time. Boot
 * values must be fail-closed (muted, disconnected, unauthenticated)
 * until the real pins/link are read, as in state_machine.c. */
typedef struct {
    bool connected;
    bool session_authenticated; /* sealed session_ready reached */
    bool muted;                 /* physical mic mute sense */
    bool busy;                  /* another capture/transfer in flight */
    uint32_t active_session_id; /* 0 = no ask session */
    uint32_t now_ms;
} lm_capture_gate_t;

/* Effective, capped configuration the caller may hand to camera.c.
 * Every field is within the purpose ceilings by construction. */
typedef struct {
    lm_capture_purpose_t purpose;
    uint16_t max_width;
    uint16_t max_height;
    uint8_t jpeg_quality;
    size_t max_jpeg_bytes;
    size_t chunk_bytes;
} lm_capture_config_t;

/*
 * Decide whether a deliberate capture may start. On LM_OK, *out holds
 * the clamped config. Refusals, in order: malformed request or
 * purpose/trigger mismatch or stale trigger (LM_ERR_INVALID), muted
 * ask (LM_ERR_MUTED), disconnected/unauthenticated
 * (LM_ERR_DISCONNECTED), busy (LM_ERR_INVALID). *out is zeroed on
 * any refusal so a stale config cannot be reused by mistake.
 */
lm_err_t lm_capture_plan(const lm_capture_request_t *request,
                         const lm_capture_gate_t *gate,
                         lm_capture_config_t *out);

typedef struct {
    uint16_t width;
    uint16_t height;
    size_t bytes;
} lm_jpeg_info_t;

/*
 * Inspect a driver JPEG buffer against a planned config before any
 * chunk is sent: SOI/EOI markers, a parseable segment walk, an SOF
 * (baseline/extended/progressive) with dimensions inside the caps,
 * an SOS scan header, and total size inside max_jpeg_bytes.
 * Malformed/truncated data is LM_ERR_CORRUPT; well-formed but over
 * a cap is LM_ERR_INVALID. This is a bounds check, not a decoder:
 * entropy data is not validated, and the phone must still treat the
 * image as untrusted input. The buffer is not modified or retained.
 */
lm_err_t lm_capture_inspect_jpeg(const uint8_t *jpeg, size_t len,
                                 const lm_capture_config_t *config,
                                 lm_jpeg_info_t *info_out);

/*
 * In-RAM transfer cursor over a caller-owned JPEG buffer. No copy is
 * made and nothing is persisted; the caller owns the buffer (driver
 * frame buffer or a copy it zeroizes on abort). One transfer at a
 * time per instance; begin() on an active transfer is refused.
 */
typedef struct {
    lm_chunk_plan_t chunks; /* via lm_chunk: offsets/lengths agree */
    size_t next_index;
    uint32_t session_id;
    lm_capture_purpose_t purpose;
    bool active;
    bool complete;
} lm_capture_transfer_t;

void lm_capture_transfer_init(lm_capture_transfer_t *transfer);

/* Start slicing jpeg_len bytes per config. Refuses empty/oversize
 * payloads and a second concurrent transfer. */
lm_err_t lm_capture_transfer_begin(lm_capture_transfer_t *transfer,
                                   const lm_capture_config_t *config,
                                   size_t jpeg_len, uint32_t session_id);

/*
 * Next chunk offset/length, re-checking the gate first: disconnect,
 * session change, or mute-on during an ask transfer aborts the
 * transfer (active = false) and returns the refusal instead of a
 * chunk, so unsaved media is discarded rather than sent into a dead
 * or unauthorised session. LM_OK with *len_out == 0 means every
 * chunk has been handed out (complete = true); the caller still
 * waits for the phone ack before calling the media saved.
 */
lm_err_t lm_capture_transfer_next(lm_capture_transfer_t *transfer,
                                  const lm_capture_gate_t *gate,
                                  size_t *offset_out, size_t *len_out);

/*
 * Abort and zeroize. If the caller owns a mutable copy of the JPEG,
 * pass it and it is overwritten; pass NULL/0 for a driver-owned
 * buffer the caller cannot write (camera.c returns its frame buffer
 * to the driver without zeroizing — TODO(bench/security): confirm
 * the driver/PSRAM reuse story before claiming unsaved captures are
 * erased from glasses RAM).
 */
void lm_capture_transfer_abort(lm_capture_transfer_t *transfer,
                               uint8_t *owned_jpeg, size_t owned_len);

#endif /* LM_CAPTURE_PIPELINE_H */

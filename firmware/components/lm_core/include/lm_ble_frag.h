#ifndef LM_BLE_FRAG_H
#define LM_BLE_FRAG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "protocol_consts.h"

/*
 * BLE GATT transport fragmentation: pure logic, host-testable.
 *
 * Slices one opaque protocol frame (<= LM_PROTOCOL_MAX_FRAME_BYTES) into
 * ATT-sized fragments with an 8-byte header, and reassembles fragments
 * back into exactly one frame. Design: docs/ble-gatt.md. The radio
 * (radio.c, NimBLE) and the iOS central (LensMateBLE/GATTProfile.swift)
 * mirror this layout; if they disagree, this header and the doc win.
 *
 * Channels: control frames (bootstrap/auth/sealed control) may interleave
 * between fragments of a bulk frame (sealed media_chunk) so cancel and
 * stop_speech are never stuck behind a whole media chunk. Channel is a
 * scheduling hint only, never an authorization signal.
 *
 * Fragment header (8 bytes, big-endian fields):
 *   [0] bits 7-6 version (=01), bits 5-4 channel, bits 3-2 reserved (0),
 *       bit 1 FIRST, bit 0 LAST
 *   [1] reserved, must be 0
 *   [2..3] frame_id u16 (per-direction per-connection counter)
 *   [4..5] fragment_index u16 (0-based)
 *   [6..7] total_frame_len u16 (1..LM_PROTOCOL_MAX_FRAME_BYTES)
 *   [8..]  frame slice, <= ATT_MTU - 3 - 8 bytes
 */

/* GATT profile UUIDs (docs/ble-gatt.md). Canonical text form is what iOS
 * CBUUID(string:) takes. NimBLE BLE_UUID128_INIT takes the same bytes
 * fully reversed; LM_BLE_UUID_*_NIMBLE below is that reversed form and a
 * host test pins the relationship. Never reuse these UUIDs. */
#define LM_BLE_SERVICE_UUID_TEXT "212dbe3e-a9b0-4235-9ccc-4ee6e546084b"
#define LM_BLE_PHONE_TO_GLASSES_UUID_TEXT \
    "409f2979-8423-401f-9800-16d50333ce2e"
#define LM_BLE_GLASSES_TO_PHONE_UUID_TEXT \
    "366d8ddd-309a-4296-ba2d-d9f7d43deded"

#define LM_BLE_SERVICE_UUID_NIMBLE_BYTES                                   \
    0x4b, 0x08, 0x46, 0xe5, 0xe6, 0x4e, 0xcc, 0x9c, 0x35, 0x42, 0xb0,      \
        0xa9, 0x3e, 0xbe, 0x2d, 0x21
#define LM_BLE_PHONE_TO_GLASSES_UUID_NIMBLE_BYTES                          \
    0x2e, 0xce, 0x33, 0x03, 0xd5, 0x16, 0x00, 0x98, 0x1f, 0x40, 0x23,      \
        0x84, 0x79, 0x29, 0x9f, 0x40
#define LM_BLE_GLASSES_TO_PHONE_UUID_NIMBLE_BYTES                          \
    0xed, 0xed, 0x3d, 0xd4, 0xf7, 0xd9, 0x2d, 0xba, 0x96, 0x42, 0x9a,      \
        0x30, 0xdd, 0x8d, 0x6d, 0x36

#define LM_BLE_FRAG_HEADER_BYTES 8u
#define LM_BLE_FRAG_VERSION 1u
#define LM_BLE_ATT_MIN_MTU 23u /* BLE minimum; design is correct, just slow */
#define LM_BLE_ATT_PREFERRED_MTU 512u /* requested; peer may negotiate less */

/* Recommended media_chunk data size to negotiate in media_metadata
 * (protocol cap is LM_PROTOCOL_MAX_CHUNK_DATA_BYTES). Distinct from the
 * fragment payload capacity, which follows the negotiated MTU.
 * TODO(bench): tune chunk size / ack cadence from measured throughput. */
#define LM_BLE_RECOMMENDED_CHUNK_DATA_BYTES 4096u

typedef enum {
    LM_BLE_CHANNEL_CONTROL = 0,
    LM_BLE_CHANNEL_BULK = 1
} lm_ble_channel_t;

/* Payload capacity of one fragment at a negotiated ATT MTU.
 * 0 when mtu is below the BLE minimum or leaves no payload room. */
size_t lm_ble_frag_payload_capacity(uint16_t att_mtu);

/* ---- Transmit planning ---- */

typedef struct {
    lm_ble_channel_t channel;
    uint16_t frame_id;
    size_t frame_len;
    size_t payload_capacity;
    size_t fragment_count;
} lm_ble_frag_plan_t;

/* False on bad channel, frame_len outside 1..max frame, or unusable MTU. */
bool lm_ble_frag_plan_init(lm_ble_frag_plan_t *plan, lm_ble_channel_t channel,
                           uint16_t frame_id, size_t frame_len,
                           uint16_t att_mtu);

/* Header + slice for fragment index. header_out must hold
 * LM_BLE_FRAG_HEADER_BYTES. False if index is out of range. */
bool lm_ble_frag_plan_get(const lm_ble_frag_plan_t *plan, size_t index,
                          uint8_t header_out[LM_BLE_FRAG_HEADER_BYTES],
                          size_t *offset_out, size_t *len_out);

/* ---- Receive reassembly (one instance per channel) ---- */

typedef enum {
    LM_BLE_RX_IN_PROGRESS = 0, /* fragment accepted, frame incomplete */
    LM_BLE_RX_COMPLETE,        /* frame reassembled; *frame_len_out set */
    LM_BLE_RX_DUPLICATE,       /* already-received fragment, ignored */
    LM_BLE_RX_RESTARTED,       /* FIRST of a new frame dropped a partial */
    LM_BLE_RX_ERROR            /* violation/gap; partial frame dropped */
} lm_ble_rx_status_t;

typedef struct {
    lm_ble_channel_t channel;
    uint8_t *buffer;      /* caller-owned, capacity bytes */
    size_t capacity;      /* <= LM_PROTOCOL_MAX_FRAME_BYTES */
    bool active;          /* a partial frame is being assembled */
    uint16_t frame_id;    /* frame being assembled (when active) */
    size_t total_len;     /* declared frame length (when active) */
    size_t received_len;  /* bytes assembled so far */
    size_t next_index;    /* next expected fragment_index */
    size_t fragment_len;  /* payload len of non-last fragments */
    uint32_t dropped_frames; /* partial frames dropped (restart/error) */
} lm_ble_rx_t;

/* buffer/capacity bound every frame this channel will accept; a frame
 * declaring more is LM_BLE_RX_ERROR, never truncated. */
bool lm_ble_rx_init(lm_ble_rx_t *rx, lm_ble_channel_t channel,
                    uint8_t *buffer, size_t capacity);

/* Forget any partial frame (disconnect/session teardown). */
void lm_ble_rx_reset(lm_ble_rx_t *rx);

/* Feed one ATT value (header + payload) received on this channel.
 * On LM_BLE_RX_COMPLETE the frame is in rx->buffer and *frame_len_out
 * (if non-NULL) is its length; the caller must copy it before the next
 * feed. LM_BLE_RX_ERROR means a gap or violation on a link that should
 * be reliable and ordered: the caller tears the session down instead of
 * resynchronising (docs/ble-gatt.md). */
lm_ble_rx_status_t lm_ble_rx_feed(lm_ble_rx_t *rx, const uint8_t *att_value,
                                  size_t att_len, size_t *frame_len_out);

#endif /* LM_BLE_FRAG_H */

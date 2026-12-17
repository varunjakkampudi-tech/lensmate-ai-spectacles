#ifndef LM_CAMERA_H
#define LM_CAMERA_H

#include <stddef.h>
#include <stdint.h>

#include "lm_err.h"

/*
 * Camera: deliberate capture only. The sensor is initialised for one
 * capture and deinitialised immediately after, so it is never streaming
 * or warm in the background. No capture light exists or is driven.
 * TODO(bench): measure init latency; if per-capture init is too slow for
 * the ask flow, revisit with measured data, not assumptions. Video on
 * ESP32-S3 is the main quality risk (docs/hardware.md) and is NOT
 * implemented here beyond the state-machine/session plumbing.
 *
 * WARNING: camera GPIO numbers in board_config.h are unverified. Verify
 * against the Seeed schematic before enabling on hardware.
 */

/* Called with one JPEG frame. The buffer is owned by the camera driver and
 * is only valid during the callback; copy or transmit inside it. */
typedef void (*lm_camera_frame_cb_t)(const uint8_t *jpeg, size_t len,
                                     void *ctx);

/* Capture one JPEG photo. LM_ERR_NOT_SUPPORTED on host. */
lm_err_t lm_camera_capture_photo(lm_camera_frame_cb_t cb, void *ctx);

/* Video capture is deliberately not implemented in this skeleton: it needs
 * measured frame rate / thermal / transfer data from the bench first.
 * Always returns LM_ERR_NOT_SUPPORTED so callers fail closed. */
lm_err_t lm_camera_start_video(void);
lm_err_t lm_camera_stop_video(void);

#endif /* LM_CAMERA_H */

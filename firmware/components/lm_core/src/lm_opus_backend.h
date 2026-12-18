#ifndef LM_OPUS_BACKEND_H
#define LM_OPUS_BACKEND_H

#include <stdbool.h>

#include "lm_audio_codec.h"
#include "lm_err.h"

/*
 * Private Opus backend glue (not a public lm_core API): the adapter
 * that maps the lm_audio_codec_ops_t vtable onto libopus. This is
 * the same shape as lm_ed25519_sodium.h -- a thin, auditable seam
 * over an external library, with no codec code vendored, copied, or
 * hand-rolled in this repo.
 *
 * DISABLED BY DEFAULT, fail closed. Availability needs BOTH gates:
 *   1. LM_OPUS_USE_COMPONENT defined to 1 by the build (the lm_core
 *      ESP-IDF CMakeLists deliberately does NOT define it today, and
 *      firmware/scripts/check-invariants.sh fails if committed
 *      config defines it), and
 *   2. the libopus header reachable as <opus/opus.h> or <opus.h>.
 * With either gate missing, lm_opus_backend_available() is false,
 * lm_opus_backend_make_ops() refuses with LM_ERR_NOT_SUPPORTED, and
 * the built-in Opus init path in lm_audio_codec.c refuses. There is
 * never a silent PCM downgrade: PCM stays an explicit caller choice.
 *
 * Why still disabled: no ESP-IDF registry component for Opus has
 * been verified for this repo yet (exact namespace/name/version,
 * ESP32-S3 + ESP-IDF 5.x support, header path, licence file, and
 * flash/RAM footprint are all unverified offline). Guessing a
 * component name into idf_component.yml would break the build to
 * prove nothing. docs/opus-backend.md records the licence position
 * (libopus: BSD-3-Clause) and the exact verification steps that
 * must pass before the dependency is pinned and gate 1 is flipped.
 *
 * State ownership: lm_audio_codec_opus_state_t is embedded in
 * lm_audio_codec_t (lm_audio_codec.h) and is opaque outside this
 * adapter. The encoder/decoder pointers are libopus-owned heap
 * state; this adapter creates them at the validated config
 * (16 kHz mono, 20 ms frames, VoIP, DTX/FEC off -- enforced by
 * lm_audio_codec_validate_config before init is called, and
 * re-checked here), resets them on mute/disconnect, and destroys
 * them on deinit. Nothing here logs audio samples or packets.
 */

/* True only when both gates above are satisfied in this build. */
bool lm_opus_backend_available(void);

/*
 * Fill `ops_out` with the libopus vtable bound to `state`.
 * LM_ERR_NOT_SUPPORTED (and `ops_out` zeroed) when the backend is
 * unavailable; LM_ERR_INVALID on NULL arguments. Making ops does
 * not create encoder/decoder state: that happens in ops.init, so a
 * refused or never-initialised codec holds no codec state at all.
 */
lm_err_t lm_opus_backend_make_ops(lm_audio_codec_opus_state_t *state,
                                  lm_audio_codec_ops_t *ops_out);

#endif /* LM_OPUS_BACKEND_H */

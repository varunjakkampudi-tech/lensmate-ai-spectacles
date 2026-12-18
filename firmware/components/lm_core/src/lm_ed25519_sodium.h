#ifndef LM_ED25519_SODIUM_H
#define LM_ED25519_SODIUM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "lm_err.h"

/*
 * Private Ed25519 backend glue (not a public lm_core API).
 *
 * The only implementation is libsodium (espressif/libsodium managed
 * component on ESP-IDF; system libsodium in host tests when present).
 * See docs/ed25519-decision.md. No Ed25519 code is vendored or
 * hand-rolled in this repo.
 *
 * When <sodium.h> is not on the include path (component manager
 * disabled, component not downloaded, or host without libsodium),
 * lm_ed25519_sodium_available() is false and every operation fails
 * closed with LM_ERR_NOT_SUPPORTED. There is no fallback signature
 * scheme: protocol v2 fixes Ed25519.
 *
 * The private key is the 32-byte RFC 8032 seed. libsodium's 64-byte
 * secret key (seed || public key) exists only on the stack inside
 * sign and is zeroized before returning. Nothing here logs, persists,
 * or transmits key material, and libsodium's RNG is never used:
 * signing is deterministic and randomness stays with the platform
 * CSPRNG in lm_session_crypto.c.
 */

bool lm_ed25519_sodium_available(void);

/* sodium_init() wrapper: LM_OK when libsodium is ready (including
 * already-initialized), LM_ERR_NOT_SUPPORTED when absent,
 * LM_ERR_HW when initialization fails. Call once before first use;
 * sign/verify also call it defensively (idempotent upstream). */
lm_err_t lm_ed25519_sodium_init(void);

/* Derive the public key from a seed (identity provisioning,
 * lm_provisioning.h). The derived 64-byte secret key is zeroized
 * before return; only the public key leaves. */
lm_err_t lm_ed25519_sodium_public_from_seed(const uint8_t seed[32],
                                            uint8_t public_out[32]);

lm_err_t lm_ed25519_sodium_sign(const uint8_t seed[32],
                                const uint8_t *message, size_t message_len,
                                uint8_t signature_out[64]);

/* LM_ERR_AUTH_FAILED on any signature failure (generic, no oracle). */
lm_err_t lm_ed25519_sodium_verify(const uint8_t public_key[32],
                                  const uint8_t *message, size_t message_len,
                                  const uint8_t signature[64]);

#endif /* LM_ED25519_SODIUM_H */

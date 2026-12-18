#include "lm_ed25519_sodium.h"

/*
 * Availability needs BOTH opt-in and the header:
 *  - LM_ED25519_USE_LIBSODIUM is defined by the lm_core ESP-IDF
 *    CMakeLists and by the host libsodium test target only. Without
 *    it this file is always the fail-closed stub, so a host that
 *    merely has libsodium installed never gains a production backend
 *    (and host binaries never need -lsodium unless they opt in).
 *  - <sodium.h> must be reachable. On ESP-IDF that happens only when
 *    the espressif/libsodium dependency in idf_component.yml was
 *    resolved by the component manager (it adds the component as a
 *    private requirement of lm_core). Libsodium is deliberately NOT
 *    in CMake REQUIRES: a build without the component must still
 *    compile and fail closed at runtime with LM_ERR_NOT_SUPPORTED
 *    instead of silently linking something else.
 */
#if defined(LM_ED25519_USE_LIBSODIUM) && LM_ED25519_USE_LIBSODIUM && \
    defined(__has_include)
#if __has_include(<sodium.h>)
#define LM_HAVE_LIBSODIUM 1
#endif
#endif
#ifndef LM_HAVE_LIBSODIUM
#define LM_HAVE_LIBSODIUM 0
#endif

#if LM_HAVE_LIBSODIUM

#include <sodium.h>

/* The wire format fixes these sizes (protocol/constants.json). If a
 * future libsodium ever changed them, fail the build, not the wire. */
_Static_assert(crypto_sign_SEEDBYTES == 32, "Ed25519 seed must be 32 bytes");
_Static_assert(crypto_sign_PUBLICKEYBYTES == 32,
               "Ed25519 public key must be 32 bytes");
_Static_assert(crypto_sign_SECRETKEYBYTES == 64,
               "libsodium secret key must be seed || public key");
_Static_assert(crypto_sign_BYTES == 64, "Ed25519 signature must be 64 bytes");

bool lm_ed25519_sodium_available(void)
{
    return true;
}

lm_err_t lm_ed25519_sodium_init(void)
{
    /* 0 = initialized now, 1 = already initialized, -1 = failure. */
    return sodium_init() < 0 ? LM_ERR_HW : LM_OK;
}

lm_err_t lm_ed25519_sodium_public_from_seed(const uint8_t seed[32],
                                            uint8_t public_out[32])
{
    if (seed == NULL || public_out == NULL) {
        return LM_ERR_INVALID;
    }
    if (lm_ed25519_sodium_init() != LM_OK) {
        return LM_ERR_HW;
    }
    uint8_t secret_key[crypto_sign_SECRETKEYBYTES];
    lm_err_t err = crypto_sign_seed_keypair(public_out, secret_key, seed) == 0
                       ? LM_OK
                       : LM_ERR_HW;
    sodium_memzero(secret_key, sizeof(secret_key));
    if (err != LM_OK) {
        sodium_memzero(public_out, crypto_sign_PUBLICKEYBYTES);
    }
    return err;
}

lm_err_t lm_ed25519_sodium_sign(const uint8_t seed[32],
                                const uint8_t *message, size_t message_len,
                                uint8_t signature_out[64])
{
    if (seed == NULL || signature_out == NULL ||
        (message == NULL && message_len != 0)) {
        return LM_ERR_INVALID;
    }
    if (lm_ed25519_sodium_init() != LM_OK) {
        return LM_ERR_HW;
    }
    uint8_t public_key[crypto_sign_PUBLICKEYBYTES];
    uint8_t secret_key[crypto_sign_SECRETKEYBYTES];
    lm_err_t err = LM_ERR_HW;
    if (crypto_sign_seed_keypair(public_key, secret_key, seed) == 0 &&
        crypto_sign_detached(signature_out, NULL, message, message_len,
                             secret_key) == 0) {
        err = LM_OK;
    }
    /* The derived 64-byte secret key never outlives this call. The
     * caller still owns (and must zeroize) its copy of the seed. */
    sodium_memzero(secret_key, sizeof(secret_key));
    sodium_memzero(public_key, sizeof(public_key));
    if (err != LM_OK) {
        sodium_memzero(signature_out, crypto_sign_BYTES);
    }
    return err;
}

lm_err_t lm_ed25519_sodium_verify(const uint8_t public_key[32],
                                  const uint8_t *message, size_t message_len,
                                  const uint8_t signature[64])
{
    if (public_key == NULL || signature == NULL ||
        (message == NULL && message_len != 0)) {
        return LM_ERR_INVALID;
    }
    if (lm_ed25519_sodium_init() != LM_OK) {
        return LM_ERR_HW;
    }
    /* libsodium verification is strict (canonical S, small-order
     * rejection); any failure is the same generic auth error. */
    return crypto_sign_verify_detached(signature, message, message_len,
                                       public_key) == 0
               ? LM_OK
               : LM_ERR_AUTH_FAILED;
}

#else /* no libsodium: fail closed, never fall back */

bool lm_ed25519_sodium_available(void)
{
    return false;
}

lm_err_t lm_ed25519_sodium_init(void)
{
    return LM_ERR_NOT_SUPPORTED;
}

lm_err_t lm_ed25519_sodium_public_from_seed(const uint8_t seed[32],
                                            uint8_t public_out[32])
{
    (void)seed;
    (void)public_out;
    return LM_ERR_NOT_SUPPORTED;
}

lm_err_t lm_ed25519_sodium_sign(const uint8_t seed[32],
                                const uint8_t *message, size_t message_len,
                                uint8_t signature_out[64])
{
    (void)seed;
    (void)message;
    (void)message_len;
    (void)signature_out;
    return LM_ERR_NOT_SUPPORTED;
}

lm_err_t lm_ed25519_sodium_verify(const uint8_t public_key[32],
                                  const uint8_t *message, size_t message_len,
                                  const uint8_t signature[64])
{
    (void)public_key;
    (void)message;
    (void)message_len;
    (void)signature;
    return LM_ERR_NOT_SUPPORTED;
}

#endif /* LM_HAVE_LIBSODIUM */

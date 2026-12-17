/*
 * Host proof for the production Ed25519 glue
 * (components/lm_core/src/lm_ed25519_sodium.c) against a system
 * libsodium, when one is installed. This is the same translation
 * unit ESP-IDF builds with espressif/libsodium; here it links the
 * host library instead. Built only when <sodium.h> + -lsodium are
 * present (see Makefile / CMakeLists.txt); otherwise skipped loudly.
 * The OpenSSL vector binary (test_crypto_openssl.c) remains the
 * always-available sign/verify proof.
 *
 * Vectors: RFC 8032 section 7.1 TEST 1 (empty message, published
 * test key) and the LensMate JS transcript vector. No real keys.
 */
#include <stdio.h>
#include <string.h>

#include "../components/lm_core/src/lm_ed25519_sodium.h"
#include "lm_session_crypto.h"
#include "vectors/protocol_vectors.h"

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        g_checks++;                                                            \
        if (!(cond)) {                                                         \
            g_failures++;                                                      \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);             \
        }                                                                      \
    } while (0)

/* RFC 8032 TEST 1. */
static const uint8_t k_rfc8032_seed[32] = {
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a,
    0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32,
    0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
};
static const uint8_t k_rfc8032_public[32] = {
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe,
    0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6,
    0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
};
static const uint8_t k_rfc8032_signature[64] = {
    0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2,
    0xcc, 0x80, 0x6e, 0x82, 0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5,
    0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55, 0x5f,
    0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70,
    0x1c, 0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe,
    0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
};

int main(void)
{
    /* This binary is only built when libsodium was detected, so the
     * glue must report available -- a stub here means the build
     * wiring regressed and device Ed25519 would fail closed. */
    CHECK(lm_ed25519_sodium_available());
    CHECK(lm_ed25519_sodium_init() == LM_OK);
    CHECK(lm_ed25519_sodium_init() == LM_OK); /* idempotent */

    uint8_t signature[64];
    CHECK(lm_ed25519_sodium_sign(k_rfc8032_seed, NULL, 0, signature) ==
          LM_OK);
    CHECK(memcmp(signature, k_rfc8032_signature, 64) == 0);
    CHECK(lm_ed25519_sodium_verify(k_rfc8032_public, NULL, 0, signature) ==
          LM_OK);
    signature[63] ^= 0x01;
    CHECK(lm_ed25519_sodium_verify(k_rfc8032_public, NULL, 0, signature) ==
          LM_ERR_AUTH_FAILED);

    /* LensMate transcript: libsodium must reproduce the JS/OpenSSL
     * signature byte-for-byte from the 32-byte seed (this is what
     * proves the seed -> 64-byte secret-key expansion matches the
     * protocol, not just that sign/verify round-trip). */
    CHECK(lm_ed25519_sodium_sign(LM_VECTOR_GLASSES_IDENTITY_SEED,
                                 LM_VECTOR_TRANSCRIPT,
                                 sizeof(LM_VECTOR_TRANSCRIPT), signature) ==
          LM_OK);
    CHECK(memcmp(signature, LM_VECTOR_SIGNATURE, 64) == 0);
    CHECK(lm_ed25519_sodium_verify(LM_VECTOR_GLASSES_IDENTITY_PUBLIC,
                                   LM_VECTOR_TRANSCRIPT,
                                   sizeof(LM_VECTOR_TRANSCRIPT),
                                   signature) == LM_OK);
    /* Wrong identity key and tampered message both fail generically. */
    CHECK(lm_ed25519_sodium_verify(LM_VECTOR_PHONE_IDENTITY_PUBLIC,
                                   LM_VECTOR_TRANSCRIPT,
                                   sizeof(LM_VECTOR_TRANSCRIPT),
                                   signature) == LM_ERR_AUTH_FAILED);
    uint8_t tampered[sizeof(LM_VECTOR_TRANSCRIPT)];
    memcpy(tampered, LM_VECTOR_TRANSCRIPT, sizeof(tampered));
    tampered[20] ^= 0x01;
    CHECK(lm_ed25519_sodium_verify(LM_VECTOR_GLASSES_IDENTITY_PUBLIC,
                                   tampered, sizeof(tampered), signature) ==
          LM_ERR_AUTH_FAILED);

    /* Argument validation fails closed, never crashes. */
    CHECK(lm_ed25519_sodium_sign(NULL, tampered, sizeof(tampered),
                                 signature) == LM_ERR_INVALID);
    CHECK(lm_ed25519_sodium_sign(k_rfc8032_seed, NULL, 1, signature) ==
          LM_ERR_INVALID);
    CHECK(lm_ed25519_sodium_verify(NULL, tampered, sizeof(tampered),
                                   signature) == LM_ERR_INVALID);
    CHECK(lm_ed25519_sodium_verify(k_rfc8032_public, tampered,
                                   sizeof(tampered), NULL) == LM_ERR_INVALID);

    /* Host has no platform backend even when libsodium is present:
     * availability for device pairing is an ESP_PLATFORM property. */
    CHECK(lm_crypto_platform_ops() == NULL);
    CHECK(!lm_crypto_platform_ed25519_available());

    printf("ed25519-libsodium (host glue): %d checks, %d failures\n", g_checks,
           g_failures);
    if (g_failures == 0) {
        printf("PASS\n");
        return 0;
    }
    printf("FAIL\n");
    return 1;
}

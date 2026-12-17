/*
 * TEST-ONLY OpenSSL backend for the session crypto boundary.
 *
 * This file exists so host tests can prove byte equality with the JS
 * protocol implementation (vectors/) through real standard primitives:
 * SHA-256, HKDF-SHA256, AES-256-GCM, X25519, Ed25519. It is never
 * linked into firmware: on device the backend is ESP-IDF/mbedTLS PSA
 * plus libsodium Ed25519 (lm_session_crypto.c, ESP_PLATFORM;
 * docs/ed25519-decision.md), and there is no host production backend.
 * All keys are the fixed published test vectors.
 *
 * Built only when OpenSSL development headers are present (see
 * Makefile / CMakeLists.txt); otherwise the pure-logic tests in
 * test_protocol.c still run and this binary is skipped loudly.
 */
#include <stdio.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include "lm_codec.h"
#include "lm_crc.h"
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

/* ------------------------------------------------ OpenSSL test ops */

static lm_err_t ossl_sha256(void *ctx, const uint8_t *data, size_t len,
                            uint8_t out[32])
{
    (void)ctx;
    unsigned int out_len = 0;
    return EVP_Digest(data, len, out, &out_len, EVP_sha256(), NULL) == 1 &&
                   out_len == 32
               ? LM_OK
               : LM_ERR_HW;
}

static lm_err_t ossl_hkdf_sha256(void *ctx, const uint8_t *salt,
                                 size_t salt_len, const uint8_t *ikm,
                                 size_t ikm_len, const uint8_t *info,
                                 size_t info_len, uint8_t *out,
                                 size_t out_len)
{
    (void)ctx;
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (kdf == NULL) {
        return LM_ERR_HW;
    }
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (kctx == NULL) {
        return LM_ERR_HW;
    }
    OSSL_PARAM params[5];
    size_t i = 0;
    params[i++] = OSSL_PARAM_construct_utf8_string(
        OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0);
    params[i++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_KEY, (void *)ikm, ikm_len);
    params[i++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_SALT, (void *)salt, salt_len);
    params[i++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_INFO, (void *)info, info_len);
    params[i] = OSSL_PARAM_construct_end();
    int ok = EVP_KDF_derive(kctx, out, out_len, params);
    EVP_KDF_CTX_free(kctx);
    return ok == 1 ? LM_OK : LM_ERR_HW;
}

static lm_err_t ossl_aes256_gcm_seal(void *ctx, const uint8_t key[32],
                                     const uint8_t nonce[12],
                                     const uint8_t *aad, size_t aad_len,
                                     const uint8_t *plaintext,
                                     size_t plaintext_len,
                                     uint8_t *ciphertext_and_tag_out)
{
    (void)ctx;
    EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
    if (cctx == NULL) {
        return LM_ERR_HW;
    }
    int len = 0;
    int ok = EVP_EncryptInit_ex(cctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
             EVP_EncryptInit_ex(cctx, NULL, NULL, key, nonce) == 1 &&
             EVP_EncryptUpdate(cctx, NULL, &len, aad, (int)aad_len) == 1 &&
             EVP_EncryptUpdate(cctx, ciphertext_and_tag_out, &len, plaintext,
                               (int)plaintext_len) == 1 &&
             EVP_EncryptFinal_ex(cctx, ciphertext_and_tag_out + plaintext_len,
                                 &len) == 1 &&
             EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_GET_TAG, 16,
                                 ciphertext_and_tag_out + plaintext_len) == 1;
    EVP_CIPHER_CTX_free(cctx);
    return ok ? LM_OK : LM_ERR_HW;
}

static lm_err_t ossl_aes256_gcm_open(void *ctx, const uint8_t key[32],
                                     const uint8_t nonce[12],
                                     const uint8_t *aad, size_t aad_len,
                                     const uint8_t *ciphertext_and_tag,
                                     size_t ciphertext_and_tag_len,
                                     uint8_t *plaintext_out)
{
    (void)ctx;
    if (ciphertext_and_tag_len < 16) {
        return LM_ERR_AUTH_FAILED;
    }
    size_t plaintext_len = ciphertext_and_tag_len - 16;
    EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
    if (cctx == NULL) {
        return LM_ERR_HW;
    }
    int len = 0;
    int ok = EVP_DecryptInit_ex(cctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
             EVP_DecryptInit_ex(cctx, NULL, NULL, key, nonce) == 1 &&
             EVP_DecryptUpdate(cctx, NULL, &len, aad, (int)aad_len) == 1 &&
             EVP_DecryptUpdate(cctx, plaintext_out, &len, ciphertext_and_tag,
                               (int)plaintext_len) == 1 &&
             EVP_CIPHER_CTX_ctrl(
                 cctx, EVP_CTRL_GCM_SET_TAG, 16,
                 (void *)(ciphertext_and_tag + plaintext_len)) == 1;
    int final_ok = ok && EVP_DecryptFinal_ex(cctx, plaintext_out + plaintext_len,
                                             &len) == 1;
    EVP_CIPHER_CTX_free(cctx);
    if (!ok) {
        return LM_ERR_HW;
    }
    return final_ok ? LM_OK : LM_ERR_AUTH_FAILED;
}

static EVP_PKEY *raw_private_key(int type, const uint8_t private_key[32])
{
    return EVP_PKEY_new_raw_private_key(type, NULL, private_key, 32);
}

static lm_err_t ossl_x25519_public_from_private(void *ctx,
                                                const uint8_t private_key[32],
                                                uint8_t public_out[32])
{
    (void)ctx;
    EVP_PKEY *pkey = raw_private_key(EVP_PKEY_X25519, private_key);
    if (pkey == NULL) {
        return LM_ERR_HW;
    }
    size_t out_len = 32;
    int ok = EVP_PKEY_get_raw_public_key(pkey, public_out, &out_len) == 1 &&
             out_len == 32;
    EVP_PKEY_free(pkey);
    return ok ? LM_OK : LM_ERR_HW;
}

static lm_err_t ossl_x25519_shared(void *ctx, const uint8_t private_key[32],
                                   const uint8_t peer_public[32],
                                   uint8_t shared_out[32])
{
    (void)ctx;
    EVP_PKEY *pkey = raw_private_key(EVP_PKEY_X25519, private_key);
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                                 peer_public, 32);
    if (pkey == NULL || peer == NULL) {
        EVP_PKEY_free(pkey);
        EVP_PKEY_free(peer);
        return LM_ERR_HW;
    }
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new(pkey, NULL);
    size_t out_len = 32;
    int ok = pctx != NULL && EVP_PKEY_derive_init(pctx) == 1 &&
             EVP_PKEY_derive_set_peer(pctx, peer) == 1 &&
             EVP_PKEY_derive(pctx, shared_out, &out_len) == 1 && out_len == 32;
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(peer);
    return ok ? LM_OK : LM_ERR_HW;
}

static lm_err_t ossl_ed25519_sign(void *ctx, const uint8_t seed[32],
                                  const uint8_t *message, size_t message_len,
                                  uint8_t signature_out[64])
{
    (void)ctx;
    EVP_PKEY *pkey = raw_private_key(EVP_PKEY_ED25519, seed);
    if (pkey == NULL) {
        return LM_ERR_HW;
    }
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    size_t sig_len = 64;
    int ok = mctx != NULL &&
             EVP_DigestSignInit(mctx, NULL, NULL, NULL, pkey) == 1 &&
             EVP_DigestSign(mctx, signature_out, &sig_len, message,
                            message_len) == 1 &&
             sig_len == 64;
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return ok ? LM_OK : LM_ERR_HW;
}

static lm_err_t ossl_ed25519_verify(void *ctx, const uint8_t public_key[32],
                                    const uint8_t *message,
                                    size_t message_len,
                                    const uint8_t signature[64])
{
    (void)ctx;
    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL,
                                                 public_key, 32);
    if (pkey == NULL) {
        return LM_ERR_HW;
    }
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int ok = mctx != NULL &&
             EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pkey) == 1;
    int verified = ok ? EVP_DigestVerify(mctx, signature, 64, message,
                                         message_len)
                      : 0;
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    if (!ok) {
        return LM_ERR_HW;
    }
    return verified == 1 ? LM_OK : LM_ERR_AUTH_FAILED;
}

static lm_err_t ossl_random(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    return RAND_bytes(out, (int)len) == 1 ? LM_OK : LM_ERR_HW;
}

static const lm_crypto_ops_t k_openssl_ops = {
    .ctx = NULL,
    .sha256 = ossl_sha256,
    .hkdf_sha256 = ossl_hkdf_sha256,
    .aes256_gcm_seal = ossl_aes256_gcm_seal,
    .aes256_gcm_open = ossl_aes256_gcm_open,
    .x25519_public_from_private = ossl_x25519_public_from_private,
    .x25519_shared = ossl_x25519_shared,
    .ed25519_sign = ossl_ed25519_sign,
    .ed25519_verify = ossl_ed25519_verify,
    .random = ossl_random,
};

/* ------------------------------------------------------------ tests */

static void fix_crc(uint8_t *frame, size_t len)
{
    uint32_t crc = lm_crc32(frame, len - 4);
    frame[len - 4] = (uint8_t)(crc >> 24);
    frame[len - 3] = (uint8_t)(crc >> 16);
    frame[len - 2] = (uint8_t)(crc >> 8);
    frame[len - 1] = (uint8_t)crc;
}

static lm_session_err_t establish_vector_session(lm_session_t *session,
                                                 lm_role_t role,
                                                 uint32_t max_frames)
{
    bool glasses = role == LM_ROLE_GLASSES;
    lm_session_establish_params_t params = {
        .ops = &k_openssl_ops,
        .role = role,
        .session_id = LM_VECTOR_SESSION_ID,
        .local_ephemeral_private = glasses
                                       ? LM_VECTOR_GLASSES_EPHEMERAL_PRIVATE
                                       : LM_VECTOR_PHONE_EPHEMERAL_PRIVATE,
        .local_ephemeral_public = glasses ? LM_VECTOR_GLASSES_EPHEMERAL_PUBLIC
                                          : LM_VECTOR_PHONE_EPHEMERAL_PUBLIC,
        .peer_ephemeral_public = glasses ? LM_VECTOR_PHONE_EPHEMERAL_PUBLIC
                                         : LM_VECTOR_GLASSES_EPHEMERAL_PUBLIC,
        .local_fingerprint =
            glasses ? LM_VECTOR_GLASSES_FINGERPRINT : LM_VECTOR_PHONE_FINGERPRINT,
        .peer_fingerprint =
            glasses ? LM_VECTOR_PHONE_FINGERPRINT : LM_VECTOR_GLASSES_FINGERPRINT,
        .max_frames = max_frames,
    };
    return lm_session_establish(session, &params);
}

/* RFC 8032 section 7.1 TEST 1: pins the raw seed/public/signature
 * byte conventions independently of the JS vectors, so a future
 * on-device backend (libsodium, docs/ed25519-decision.md) and this
 * test backend are both checked against the RFC, not just each
 * other. Published test key only. */
static void test_ed25519_rfc8032(void)
{
    static const uint8_t seed[32] = {
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a,
        0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32,
        0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
    };
    static const uint8_t public_key[32] = {
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe,
        0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6,
        0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
    };
    static const uint8_t expected[64] = {
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2,
        0xcc, 0x80, 0x6e, 0x82, 0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5,
        0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55, 0x5f,
        0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70,
        0x1c, 0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe,
        0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
    };
    uint8_t signature[64];
    CHECK(k_openssl_ops.ed25519_sign(NULL, seed, (const uint8_t *)"", 0,
                                     signature) == LM_OK);
    CHECK(memcmp(signature, expected, 64) == 0);
    CHECK(k_openssl_ops.ed25519_verify(NULL, public_key,
                                       (const uint8_t *)"", 0, signature) ==
          LM_OK);
    signature[0] ^= 0x01;
    CHECK(k_openssl_ops.ed25519_verify(NULL, public_key,
                                       (const uint8_t *)"", 0, signature) ==
          LM_ERR_AUTH_FAILED);
}

static void test_fingerprint_pairing_signature(void)
{
    uint8_t fingerprint[32];
    CHECK(lm_session_fingerprint(&k_openssl_ops,
                                 LM_VECTOR_GLASSES_IDENTITY_PUBLIC,
                                 fingerprint) == LM_SESSION_OK);
    CHECK(memcmp(fingerprint, LM_VECTOR_GLASSES_FINGERPRINT, 32) == 0);
    CHECK(lm_session_fingerprint(&k_openssl_ops,
                                 LM_VECTOR_PHONE_IDENTITY_PUBLIC,
                                 fingerprint) == LM_SESSION_OK);
    CHECK(memcmp(fingerprint, LM_VECTOR_PHONE_FINGERPRINT, 32) == 0);

    char code[9];
    CHECK(lm_session_pairing_code(
              &k_openssl_ops, LM_VECTOR_GLASSES_FINGERPRINT,
              LM_VECTOR_PHONE_FINGERPRINT, LM_VECTOR_GLASSES_EPHEMERAL_PUBLIC,
              LM_VECTOR_PHONE_EPHEMERAL_PUBLIC, code) == LM_SESSION_OK);
    CHECK(strcmp(code, LM_VECTOR_PAIRING_CODE) == 0);

    lm_auth_transcript_params_t params = {
        .session_id = LM_VECTOR_SESSION_ID,
        .challenge_id = LM_VECTOR_CHALLENGE_ID,
        .expires_in_ms = LM_VECTOR_EXPIRES_IN_MS,
        .nonce = LM_VECTOR_AUTH_NONCE,
        .signer_fingerprint = LM_VECTOR_GLASSES_FINGERPRINT,
        .peer_fingerprint = LM_VECTOR_PHONE_FINGERPRINT,
        .signer_ephemeral_public = LM_VECTOR_GLASSES_EPHEMERAL_PUBLIC,
        .peer_ephemeral_public = LM_VECTOR_PHONE_EPHEMERAL_PUBLIC,
    };
    uint8_t signature[64];
    CHECK(lm_session_sign_transcript(&k_openssl_ops,
                                     LM_VECTOR_GLASSES_IDENTITY_SEED, &params,
                                     signature) == LM_SESSION_OK);
    CHECK(memcmp(signature, LM_VECTOR_SIGNATURE, 64) == 0);
    CHECK(lm_session_verify_transcript(&k_openssl_ops,
                                       LM_VECTOR_GLASSES_IDENTITY_PUBLIC,
                                       &params, signature) == LM_SESSION_OK);
    signature[0] ^= 0xff;
    CHECK(lm_session_verify_transcript(&k_openssl_ops,
                                       LM_VECTOR_GLASSES_IDENTITY_PUBLIC,
                                       &params, signature) ==
          LM_SESSION_ERR_AUTH_FAILED);
    /* Ephemeral substitution invalidates the genuine signature. */
    params.signer_ephemeral_public = LM_VECTOR_PHONE_EPHEMERAL_PUBLIC;
    params.peer_ephemeral_public = LM_VECTOR_GLASSES_EPHEMERAL_PUBLIC;
    CHECK(lm_session_verify_transcript(&k_openssl_ops,
                                       LM_VECTOR_GLASSES_IDENTITY_PUBLIC,
                                       &params, LM_VECTOR_SIGNATURE) ==
          LM_SESSION_ERR_AUTH_FAILED);
}

static void test_establish_seal_open_vectors(void)
{
    lm_session_t glasses;
    CHECK(establish_vector_session(&glasses, LM_ROLE_GLASSES, 0) ==
          LM_SESSION_OK);
    CHECK(memcmp(glasses.send_key, LM_VECTOR_GLASSES_TO_PHONE_KEY, 32) == 0);
    CHECK(memcmp(glasses.receive_key, LM_VECTOR_PHONE_TO_GLASSES_KEY, 32) ==
          0);
    CHECK(glasses.next_send_sequence == 1);

    static uint8_t scratch[LM_PROTOCOL_MAX_SEALED_PLAINTEXT_BYTES];
    uint8_t out[512];
    size_t out_len = 0;
    const char *heartbeat = "{\"uptimeMs\":42000}";
    CHECK(lm_session_seal_inner(&glasses, LM_MSG_HEARTBEAT, 0,
                                (const uint8_t *)heartbeat, strlen(heartbeat),
                                scratch, sizeof(scratch), out, sizeof(out),
                                &out_len) == LM_SESSION_OK);
    CHECK(out_len == sizeof(LM_VECTOR_SEALED_HEARTBEAT_FRAME));
    CHECK(memcmp(out, LM_VECTOR_SEALED_HEARTBEAT_FRAME, out_len) == 0);
    CHECK(glasses.next_send_sequence == 2);
    /* Scratch plaintext is zeroized after sealing. */
    bool scratch_zero = true;
    for (size_t i = 0; i < sizeof(scratch); i++) {
        scratch_zero = scratch_zero && scratch[i] == 0;
    }
    CHECK(scratch_zero);
    /* Bootstrap/auth/sealed types must not be sealed. */
    CHECK(lm_session_seal_inner(&glasses, LM_MSG_HELLO_REQUEST, 0,
                                (const uint8_t *)heartbeat, strlen(heartbeat),
                                scratch, sizeof(scratch), out, sizeof(out),
                                &out_len) == LM_SESSION_ERR_VALIDATION);
    CHECK(glasses.next_send_sequence == 2); /* not consumed on failure */

    lm_session_t phone;
    CHECK(establish_vector_session(&phone, LM_ROLE_PHONE, 0) ==
          LM_SESSION_OK);
    uint8_t inner[512];
    size_t inner_len = 0;
    lm_frame_t inner_frame;
    CHECK(lm_session_open_sealed(&phone, LM_VECTOR_SEALED_HEARTBEAT_FRAME,
                                 sizeof(LM_VECTOR_SEALED_HEARTBEAT_FRAME),
                                 inner, sizeof(inner), &inner_len,
                                 &inner_frame, NULL, NULL) == LM_SESSION_OK);
    CHECK(inner_len == sizeof(LM_VECTOR_SEALED_HEARTBEAT_INNER));
    CHECK(memcmp(inner, LM_VECTOR_SEALED_HEARTBEAT_INNER, inner_len) == 0);
    CHECK(inner_frame.type == LM_MSG_HEARTBEAT &&
          inner_frame.sequence == 1);
    /* Replay of the genuine frame is rejected and plaintext discarded. */
    lm_replay_status_t replay = LM_REPLAY_ACCEPTED;
    CHECK(lm_session_open_sealed(&phone, LM_VECTOR_SEALED_HEARTBEAT_FRAME,
                                 sizeof(LM_VECTOR_SEALED_HEARTBEAT_FRAME),
                                 inner, sizeof(inner), &inner_len,
                                 &inner_frame, NULL, &replay) ==
          LM_SESSION_ERR_REPLAY);
    CHECK(replay == LM_REPLAY_DUPLICATE);
    bool inner_zero = true;
    for (size_t i = 0; i < sizeof(inner); i++) {
        inner_zero = inner_zero && inner[i] == 0;
    }
    CHECK(inner_zero);

    /* Phone -> glasses: sealed session_ready vector. */
    lm_session_t phone_fresh;
    CHECK(establish_vector_session(&phone_fresh, LM_ROLE_PHONE, 0) ==
          LM_SESSION_OK);
    const char *ready =
        "{\"heartbeatIntervalMs\":5000,\"maxFrameBytes\":16384,"
        "\"maxChunkBytes\":8192,\"authMethod\":\"signed_ephemeral_x25519\"}";
    CHECK(lm_session_seal_inner(&phone_fresh, LM_MSG_SESSION_READY, 0,
                                (const uint8_t *)ready, strlen(ready),
                                scratch, sizeof(scratch), out, sizeof(out),
                                &out_len) == LM_SESSION_OK);
    CHECK(out_len == sizeof(LM_VECTOR_SEALED_SESSION_READY_FRAME));
    CHECK(memcmp(out, LM_VECTOR_SEALED_SESSION_READY_FRAME, out_len) == 0);
    lm_session_t glasses_fresh;
    CHECK(establish_vector_session(&glasses_fresh, LM_ROLE_GLASSES, 0) ==
          LM_SESSION_OK);
    CHECK(lm_session_open_sealed(&glasses_fresh, out, out_len, inner,
                                 sizeof(inner), &inner_len, &inner_frame,
                                 NULL, NULL) == LM_SESSION_OK);
    CHECK(inner_frame.type == LM_MSG_SESSION_READY);
    CHECK(memcmp(inner, LM_VECTOR_SEALED_SESSION_READY_INNER, inner_len) ==
          0);

    lm_session_close(&glasses);
    CHECK(glasses.closed && !glasses.established);
    bool keys_zero = true;
    for (size_t i = 0; i < 32; i++) {
        keys_zero = keys_zero && glasses.send_key[i] == 0 &&
                    glasses.receive_key[i] == 0;
    }
    CHECK(keys_zero);
    CHECK(lm_session_seal_inner(&glasses, LM_MSG_HEARTBEAT, 0,
                                (const uint8_t *)heartbeat, strlen(heartbeat),
                                scratch, sizeof(scratch), out, sizeof(out),
                                &out_len) == LM_SESSION_ERR_CLOSED);
    lm_session_close(&phone);
    lm_session_close(&phone_fresh);
    lm_session_close(&glasses_fresh);
}

static void test_open_tamper_and_cap(void)
{
    static uint8_t scratch[LM_PROTOCOL_MAX_SEALED_PLAINTEXT_BYTES];
    uint8_t inner[512];
    size_t inner_len = 0;
    lm_frame_t inner_frame;
    uint8_t tampered[sizeof(LM_VECTOR_SEALED_HEARTBEAT_FRAME)];

    /* Ciphertext tamper with recomputed CRC: tag failure. */
    lm_session_t phone;
    CHECK(establish_vector_session(&phone, LM_ROLE_PHONE, 0) ==
          LM_SESSION_OK);
    memcpy(tampered, LM_VECTOR_SEALED_HEARTBEAT_FRAME, sizeof(tampered));
    tampered[30] ^= 0x01;
    fix_crc(tampered, sizeof(tampered));
    CHECK(lm_session_open_sealed(&phone, tampered, sizeof(tampered), inner,
                                 sizeof(inner), &inner_len, &inner_frame,
                                 NULL, NULL) == LM_SESSION_ERR_AUTH_FAILED);
    /* Renumbering the outer header breaks AAD/nonce. */
    memcpy(tampered, LM_VECTOR_SEALED_HEARTBEAT_FRAME, sizeof(tampered));
    tampered[13] = 2; /* sequence 1 -> 2 */
    fix_crc(tampered, sizeof(tampered));
    CHECK(lm_session_open_sealed(&phone, tampered, sizeof(tampered), inner,
                                 sizeof(inner), &inner_len, &inner_frame,
                                 NULL, NULL) == LM_SESSION_ERR_AUTH_FAILED);
    /* Genuine frame still accepted afterwards: forged frames did not
     * burn the sequence slot. */
    CHECK(lm_session_open_sealed(&phone, LM_VECTOR_SEALED_HEARTBEAT_FRAME,
                                 sizeof(LM_VECTOR_SEALED_HEARTBEAT_FRAME),
                                 inner, sizeof(inner), &inner_len,
                                 &inner_frame, NULL, NULL) == LM_SESSION_OK);
    lm_session_close(&phone);

    /* Plaintext inner frame on the wire is refused. */
    CHECK(establish_vector_session(&phone, LM_ROLE_PHONE, 0) ==
          LM_SESSION_OK);
    CHECK(lm_session_open_sealed(&phone, LM_VECTOR_SEALED_HEARTBEAT_INNER,
                                 sizeof(LM_VECTOR_SEALED_HEARTBEAT_INNER),
                                 inner, sizeof(inner), &inner_len,
                                 &inner_frame, NULL, NULL) ==
          LM_SESSION_ERR_VALIDATION);
    lm_session_close(&phone);

    /* Frame cap: seal fails closed instead of wrapping the nonce. */
    lm_session_t capped;
    CHECK(establish_vector_session(&capped, LM_ROLE_GLASSES, 1) ==
          LM_SESSION_OK);
    uint8_t out[512];
    size_t out_len = 0;
    const char *heartbeat = "{\"uptimeMs\":1}";
    CHECK(lm_session_seal_inner(&capped, LM_MSG_HEARTBEAT, 0,
                                (const uint8_t *)heartbeat, strlen(heartbeat),
                                scratch, sizeof(scratch), out, sizeof(out),
                                &out_len) == LM_SESSION_OK);
    CHECK(lm_session_seal_inner(&capped, LM_MSG_HEARTBEAT, 0,
                                (const uint8_t *)heartbeat, strlen(heartbeat),
                                scratch, sizeof(scratch), out, sizeof(out),
                                &out_len) == LM_SESSION_ERR_EXHAUSTED);
    lm_session_close(&capped);

    /* Establish rejections. */
    lm_session_t session;
    lm_session_establish_params_t params = {
        .ops = &k_openssl_ops,
        .role = LM_ROLE_GLASSES,
        .session_id = LM_VECTOR_SESSION_ID,
        .local_ephemeral_private = LM_VECTOR_GLASSES_EPHEMERAL_PRIVATE,
        .local_ephemeral_public = LM_VECTOR_GLASSES_EPHEMERAL_PUBLIC,
        .peer_ephemeral_public = LM_VECTOR_GLASSES_EPHEMERAL_PUBLIC,
        .local_fingerprint = LM_VECTOR_GLASSES_FINGERPRINT,
        .peer_fingerprint = LM_VECTOR_PHONE_FINGERPRINT,
        .max_frames = 0,
    };
    CHECK(lm_session_establish(&session, &params) ==
          LM_SESSION_ERR_KEY_AGREEMENT); /* reflected ephemeral */
    /* Claimed local public key is the phone's, private key is ours. */
    params.local_ephemeral_public = LM_VECTOR_PHONE_EPHEMERAL_PUBLIC;
    CHECK(lm_session_establish(&session, &params) ==
          LM_SESSION_ERR_VALIDATION); /* public/private mismatch */
    params.local_ephemeral_public = LM_VECTOR_GLASSES_EPHEMERAL_PUBLIC;
    params.peer_ephemeral_public = LM_VECTOR_PHONE_EPHEMERAL_PUBLIC;
    static const uint8_t zero_key[32] = {0};
    params.peer_ephemeral_public = zero_key;
    CHECK(lm_session_establish(&session, &params) ==
          LM_SESSION_ERR_KEY_AGREEMENT); /* low-order peer key */
    params.peer_ephemeral_public = LM_VECTOR_PHONE_EPHEMERAL_PUBLIC;
    params.max_frames = LM_PROTOCOL_MAX_SESSION_FRAMES_PER_DIRECTION + 1;
    CHECK(lm_session_establish(&session, &params) ==
          LM_SESSION_ERR_VALIDATION);
    CHECK(!session.established);
}

static void test_handshake_mutual(void)
{
    lm_handshake_t glasses;
    lm_handshake_t phone;
    lm_handshake_begin_params_t glasses_begin = {
        .ops = &k_openssl_ops,
        .role = LM_ROLE_GLASSES,
        .session_id = LM_VECTOR_SESSION_ID,
        .local_identity_public = LM_VECTOR_GLASSES_IDENTITY_PUBLIC,
        .peer_identity_public = LM_VECTOR_PHONE_IDENTITY_PUBLIC,
        .expected_peer_fingerprint = LM_VECTOR_PHONE_FINGERPRINT,
    };
    lm_handshake_begin_params_t phone_begin = {
        .ops = &k_openssl_ops,
        .role = LM_ROLE_PHONE,
        .session_id = LM_VECTOR_SESSION_ID,
        .local_identity_public = LM_VECTOR_PHONE_IDENTITY_PUBLIC,
        .peer_identity_public = LM_VECTOR_GLASSES_IDENTITY_PUBLIC,
        .expected_peer_fingerprint = LM_VECTOR_GLASSES_FINGERPRINT,
    };
    CHECK(lm_handshake_begin(&glasses, &glasses_begin) == LM_SESSION_OK);
    CHECK(lm_handshake_begin(&phone, &phone_begin) == LM_SESSION_OK);
    CHECK(memcmp(glasses.local_fingerprint, LM_VECTOR_GLASSES_FINGERPRINT,
                 32) == 0);

    /* Keys must not derive before mutual auth. */
    lm_session_t early;
    lm_handshake_t impatient;
    CHECK(lm_handshake_begin(&impatient, &glasses_begin) == LM_SESSION_OK);
    CHECK(lm_handshake_complete(&impatient, 0, &early) == LM_SESSION_ERR_STATE);
    CHECK(impatient.state == LM_HANDSHAKE_ABORTED);
    bool eph_zero = true;
    for (size_t i = 0; i < 32; i++) {
        eph_zero = eph_zero && impatient.local_ephemeral_private[i] == 0;
    }
    CHECK(eph_zero);

    lm_auth_challenge_params_t glasses_challenge;
    lm_auth_challenge_params_t phone_challenge;
    CHECK(lm_handshake_create_challenge(&glasses, 30000, &glasses_challenge) ==
          LM_SESSION_OK);
    CHECK(lm_handshake_create_challenge(&phone, 30000, &phone_challenge) ==
          LM_SESSION_OK);
    CHECK(glasses_challenge.challenge_id != 0);
    /* One outstanding challenge per attempt. */
    lm_auth_challenge_params_t extra;
    CHECK(lm_handshake_create_challenge(&glasses, 30000, &extra) ==
          LM_SESSION_ERR_STATE);

    lm_auth_response_params_t glasses_response;
    lm_auth_response_params_t phone_response;
    CHECK(lm_handshake_respond(&glasses, LM_VECTOR_GLASSES_IDENTITY_SEED,
                               &phone_challenge, &glasses_response) ==
          LM_SESSION_OK);
    CHECK(lm_handshake_respond(&phone, LM_VECTOR_PHONE_IDENTITY_SEED,
                               &glasses_challenge, &phone_response) ==
          LM_SESSION_OK);

    /* Owner pairing comparison agrees on both sides. */
    char glasses_code[9];
    char phone_code[9];
    CHECK(lm_handshake_pairing_code(&glasses, NULL, glasses_code) ==
          LM_SESSION_OK);
    CHECK(lm_handshake_pairing_code(&phone, NULL, phone_code) ==
          LM_SESSION_OK);
    CHECK(lm_session_pairing_codes_match(glasses_code, phone_code));

    CHECK(lm_handshake_verify_response(&glasses, &phone_response) ==
          LM_SESSION_OK);
    CHECK(lm_handshake_verify_response(&phone, &glasses_response) ==
          LM_SESSION_OK);

    lm_session_t glasses_session;
    lm_session_t phone_session;
    CHECK(lm_handshake_complete(&glasses, 0, &glasses_session) ==
          LM_SESSION_OK);
    CHECK(lm_handshake_complete(&phone, 0, &phone_session) == LM_SESSION_OK);
    CHECK(glasses.state == LM_HANDSHAKE_COMPLETED);
    CHECK(memcmp(glasses_session.send_key, phone_session.receive_key, 32) ==
          0);
    CHECK(memcmp(phone_session.send_key, glasses_session.receive_key, 32) ==
          0);

    static uint8_t scratch[LM_PROTOCOL_MAX_SEALED_PLAINTEXT_BYTES];
    uint8_t wire[512];
    size_t wire_len = 0;
    uint8_t inner[512];
    size_t inner_len = 0;
    lm_frame_t inner_frame;
    const char *heartbeat = "{\"uptimeMs\":7}";
    CHECK(lm_session_seal_inner(&glasses_session, LM_MSG_HEARTBEAT, 0,
                                (const uint8_t *)heartbeat, strlen(heartbeat),
                                scratch, sizeof(scratch), wire, sizeof(wire),
                                &wire_len) == LM_SESSION_OK);
    CHECK(lm_session_open_sealed(&phone_session, wire, wire_len, inner,
                                 sizeof(inner), &inner_len, &inner_frame,
                                 NULL, NULL) == LM_SESSION_OK);
    CHECK(inner_frame.type == LM_MSG_HEARTBEAT);
    lm_session_close(&glasses_session);
    lm_session_close(&phone_session);
}

static void test_handshake_failures(void)
{
    lm_handshake_begin_params_t glasses_begin = {
        .ops = &k_openssl_ops,
        .role = LM_ROLE_GLASSES,
        .session_id = LM_VECTOR_SESSION_ID,
        .local_identity_public = LM_VECTOR_GLASSES_IDENTITY_PUBLIC,
        .peer_identity_public = LM_VECTOR_PHONE_IDENTITY_PUBLIC,
        .expected_peer_fingerprint = LM_VECTOR_GLASSES_FINGERPRINT, /* wrong */
    };
    lm_handshake_t handshake;
    CHECK(lm_handshake_begin(&handshake, &glasses_begin) ==
          LM_SESSION_ERR_AUTH_FAILED);
    glasses_begin.expected_peer_fingerprint = LM_VECTOR_PHONE_FINGERPRINT;

    /* Reflected challenge aborts. */
    CHECK(lm_handshake_begin(&handshake, &glasses_begin) == LM_SESSION_OK);
    lm_auth_challenge_params_t own_challenge;
    CHECK(lm_handshake_create_challenge(&handshake, 30000, &own_challenge) ==
          LM_SESSION_OK);
    lm_auth_response_params_t response;
    CHECK(lm_handshake_respond(&handshake, LM_VECTOR_GLASSES_IDENTITY_SEED,
                               &own_challenge, &response) ==
          LM_SESSION_ERR_AUTH_FAILED);
    CHECK(handshake.state == LM_HANDSHAKE_ABORTED);

    /* Tampered response signature aborts; challenge is single-use. */
    lm_handshake_t phone;
    lm_handshake_begin_params_t phone_begin = {
        .ops = &k_openssl_ops,
        .role = LM_ROLE_PHONE,
        .session_id = LM_VECTOR_SESSION_ID,
        .local_identity_public = LM_VECTOR_PHONE_IDENTITY_PUBLIC,
        .peer_identity_public = LM_VECTOR_GLASSES_IDENTITY_PUBLIC,
        .expected_peer_fingerprint = NULL,
    };
    CHECK(lm_handshake_begin(&handshake, &glasses_begin) == LM_SESSION_OK);
    CHECK(lm_handshake_begin(&phone, &phone_begin) == LM_SESSION_OK);
    lm_auth_challenge_params_t challenge;
    CHECK(lm_handshake_create_challenge(&handshake, 30000, &challenge) ==
          LM_SESSION_OK);
    CHECK(lm_handshake_respond(&phone, LM_VECTOR_PHONE_IDENTITY_SEED,
                               &challenge, &response) == LM_SESSION_OK);
    response.signature[10] ^= 0x01;
    CHECK(lm_handshake_verify_response(&handshake, &response) ==
          LM_SESSION_ERR_AUTH_FAILED);
    CHECK(handshake.state == LM_HANDSHAKE_ABORTED);
    lm_handshake_abort(&phone);

    /* Verify with no outstanding challenge is a state error. */
    CHECK(lm_handshake_begin(&handshake, &glasses_begin) == LM_SESSION_OK);
    CHECK(lm_handshake_verify_response(&handshake, &response) ==
          LM_SESSION_ERR_STATE);
    lm_handshake_abort(&handshake);
    CHECK(handshake.state == LM_HANDSHAKE_ABORTED);

    /* Generated ids/ephemerals are usable and consistent. */
    uint32_t id = 0;
    CHECK(lm_session_generate_id(&k_openssl_ops, &id) == LM_SESSION_OK);
    CHECK(id != 0);
    uint8_t ephemeral_private[32];
    uint8_t ephemeral_public[32];
    uint8_t derived_public[32];
    CHECK(lm_session_generate_ephemeral(&k_openssl_ops, ephemeral_private,
                                        ephemeral_public) == LM_SESSION_OK);
    CHECK(k_openssl_ops.x25519_public_from_private(
              NULL, ephemeral_private, derived_public) == LM_OK);
    CHECK(memcmp(ephemeral_public, derived_public, 32) == 0);
    lm_secure_zero(ephemeral_private, sizeof(ephemeral_private));
}

int main(void)
{
    test_ed25519_rfc8032();
    test_fingerprint_pairing_signature();
    test_establish_seal_open_vectors();
    test_open_tamper_and_cap();
    test_handshake_mutual();
    test_handshake_failures();
    printf("crypto-vectors (OpenSSL test backend): %d checks, %d failures\n",
           g_checks, g_failures);
    if (g_failures == 0) {
        printf("PASS\n");
        return 0;
    }
    printf("FAIL\n");
    return 1;
}

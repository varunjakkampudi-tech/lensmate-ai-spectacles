/*
 * Host integration tests for the firmware protocol layer
 * (lm_protocol.h): a simulated phone peer drives the glasses-side
 * state machine over a fake transport, through hello / pairing /
 * signed-ephemeral mutual auth / sealed session_ready, using the
 * TEST-ONLY OpenSSL crypto backend pattern from
 * test_crypto_openssl.c and the published deterministic identity
 * vectors. Never linked into firmware.
 *
 * The phone peer is built from the same public primitives a real
 * phone uses (lm_handshake_t in the phone role, lm_session_seal_inner)
 * rather than recorded frames, so these tests prove the two sides
 * actually interoperate -- including that session_ready, and therefore
 * any app send, is impossible before mutual auth completes.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include "lm_codec.h"
#include "lm_json_validate.h"
#include "lm_protocol.h"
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
/* Same test-only backend as test_crypto_openssl.c (static there, so
 * repeated here; production firmware uses ESP-IDF/mbedTLS PSA +
 * libsodium Ed25519 and has no host backend). */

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
    int ok = EVP_EncryptInit_ex(cctx, EVP_aes_256_gcm(), NULL, NULL,
                                NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_IVLEN, 12,
                                 NULL) == 1 &&
             EVP_EncryptInit_ex(cctx, NULL, NULL, key, nonce) == 1 &&
             EVP_EncryptUpdate(cctx, NULL, &len, aad, (int)aad_len) == 1 &&
             EVP_EncryptUpdate(cctx, ciphertext_and_tag_out, &len,
                               plaintext, (int)plaintext_len) == 1 &&
             EVP_EncryptFinal_ex(cctx,
                                 ciphertext_and_tag_out + plaintext_len,
                                 &len) == 1 &&
             EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_GET_TAG, 16,
                                 ciphertext_and_tag_out +
                                     plaintext_len) == 1;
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
    int ok = EVP_DecryptInit_ex(cctx, EVP_aes_256_gcm(), NULL, NULL,
                                NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_IVLEN, 12,
                                 NULL) == 1 &&
             EVP_DecryptInit_ex(cctx, NULL, NULL, key, nonce) == 1 &&
             EVP_DecryptUpdate(cctx, NULL, &len, aad, (int)aad_len) == 1 &&
             EVP_DecryptUpdate(cctx, plaintext_out, &len,
                               ciphertext_and_tag,
                               (int)plaintext_len) == 1 &&
             EVP_CIPHER_CTX_ctrl(
                 cctx, EVP_CTRL_GCM_SET_TAG, 16,
                 (void *)(ciphertext_and_tag + plaintext_len)) == 1 &&
             EVP_DecryptFinal_ex(cctx, plaintext_out + plaintext_len,
                                 &len) == 1;
    EVP_CIPHER_CTX_free(cctx);
    return ok ? LM_OK : LM_ERR_AUTH_FAILED;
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
             EVP_PKEY_derive(pctx, shared_out, &out_len) == 1 &&
             out_len == 32;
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
             EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pkey) == 1 &&
             EVP_DigestVerify(mctx, signature, 64, message,
                              message_len) == 1;
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return ok ? LM_OK : LM_ERR_AUTH_FAILED;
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

/* ------------------------------------------------------------ fixture */

#define MAX_QUEUED_FRAMES 24

typedef struct {
    uint8_t bytes[LM_PROTOCOL_MAX_FRAME_BYTES];
    size_t len;
    lm_ble_channel_t channel;
} queued_frame_t;

typedef struct {
    queued_frame_t queue[MAX_QUEUED_FRAMES];
    size_t head;
    size_t count;
    int disconnect_requests;
    bool session_ready_mirror;
    bool fail_next_send;
} fake_transport_t;

typedef struct {
    int window_opened;
    int window_closed;
    int confirmation_required;
    char pairing_code[9];
    int phone_confirmations;
    bool last_phone_confirmed;
    uint32_t last_phone_deadline_ms;
    int repeat_requests;
    uint32_t last_repeat_request_id;
    bool ready_media_negotiated;
    lm_media_negotiation_result_t ready_media;
    uint8_t confirm_peer_public[32];
    int session_ready;
    bool ready_new_pairing;
    uint8_t ready_peer_public[32];
    uint32_t ready_max_frame;
    uint32_t ready_max_chunk;
    int messages;
    lm_msg_type_t last_msg_type;
    uint8_t last_payload[1024];
    size_t last_payload_len;
    uint32_t last_transfer_id;
    uint32_t last_chunk_index;
    uint8_t last_chunk_data[512];
    size_t last_chunk_data_len;
    int ended;
    lm_protocol_end_reason_t last_end_reason;
    lm_replay_status_t last_replay;
} event_log_t;

/* Simulated phone peer. */
typedef struct {
    lm_handshake_t handshake;
    bool handshake_active;
    lm_session_t session;
    bool session_active;
    uint32_t session_id;
    uint32_t next_plaintext_sequence;
    size_t last_plaintext_wire_len;
    uint8_t scratch[LM_PROTOCOL_MAX_SEALED_PLAINTEXT_BYTES];
    uint8_t wire[LM_PROTOCOL_MAX_FRAME_BYTES];
    uint8_t inner[LM_PROTOCOL_MAX_FRAME_BYTES];
} phone_t;

typedef struct {
    lm_protocol_t proto;
    fake_transport_t transport;
    event_log_t events;
    phone_t phone;
    uint32_t now_ms;
} fixture_t;

static lm_err_t fake_send(void *ctx, lm_ble_channel_t channel,
                          const uint8_t *frame, size_t len)
{
    fake_transport_t *transport = ctx;
    if (transport->fail_next_send) {
        transport->fail_next_send = false;
        return LM_ERR_HW;
    }
    if (transport->count >= MAX_QUEUED_FRAMES ||
        len > LM_PROTOCOL_MAX_FRAME_BYTES) {
        return LM_ERR_HW;
    }
    size_t index = (transport->head + transport->count) % MAX_QUEUED_FRAMES;
    memcpy(transport->queue[index].bytes, frame, len);
    transport->queue[index].len = len;
    transport->queue[index].channel = channel;
    transport->count++;
    return LM_OK;
}

static lm_err_t fake_disconnect(void *ctx)
{
    fake_transport_t *transport = ctx;
    transport->disconnect_requests++;
    return LM_OK;
}

static void fake_set_session_ready(void *ctx, bool ready)
{
    fake_transport_t *transport = ctx;
    transport->session_ready_mirror = ready;
}

static lm_err_t fake_load_seed(void *ctx, uint8_t seed_out[32])
{
    (void)ctx;
    memcpy(seed_out, LM_VECTOR_GLASSES_IDENTITY_SEED, 32);
    return LM_OK;
}

static void record_event(void *ctx, const lm_protocol_event_t *event)
{
    event_log_t *log = ctx;
    switch (event->type) {
    case LM_PROTOCOL_EVENT_PAIRING_WINDOW_OPENED:
        log->window_opened++;
        break;
    case LM_PROTOCOL_EVENT_PAIRING_WINDOW_CLOSED:
        log->window_closed++;
        break;
    case LM_PROTOCOL_EVENT_PAIRING_PHONE_CONFIRMATION:
        log->phone_confirmations++;
        log->last_phone_confirmed = event->pairing_phone_confirmed;
        log->last_phone_deadline_ms =
            event->pairing_confirmation_deadline_ms;
        break;
    case LM_PROTOCOL_EVENT_PAIRING_CONFIRMATION_REQUIRED:
        log->confirmation_required++;
        memcpy(log->pairing_code, event->pairing_code,
               sizeof(log->pairing_code));
        memcpy(log->confirm_peer_public, event->peer_public, 32);
        break;
    case LM_PROTOCOL_EVENT_PAIRING_REPEAT_REQUESTED:
        log->repeat_requests++;
        log->last_repeat_request_id = event->pairing_repeat_request_id;
        break;
    case LM_PROTOCOL_EVENT_SESSION_READY:
        log->session_ready++;
        log->ready_media_negotiated = event->media_negotiated;
        log->ready_media = event->media_negotiation;
        log->ready_new_pairing = event->new_pairing;
        memcpy(log->ready_peer_public, event->peer_public, 32);
        log->ready_max_frame = event->max_frame_bytes;
        log->ready_max_chunk = event->max_chunk_bytes;
        break;
    case LM_PROTOCOL_EVENT_SESSION_MESSAGE:
        log->messages++;
        log->last_msg_type = event->msg_type;
        log->last_payload_len = event->payload_len <
                                        sizeof(log->last_payload)
                                    ? event->payload_len
                                    : sizeof(log->last_payload);
        memcpy(log->last_payload, event->payload, log->last_payload_len);
        log->last_transfer_id = event->transfer_id;
        log->last_chunk_index = event->chunk_index;
        log->last_chunk_data_len =
            event->chunk_data_len < sizeof(log->last_chunk_data)
                ? event->chunk_data_len
                : sizeof(log->last_chunk_data);
        if (event->chunk_data != NULL) {
            memcpy(log->last_chunk_data, event->chunk_data,
                   log->last_chunk_data_len);
        }
        break;
    case LM_PROTOCOL_EVENT_SESSION_ENDED:
        log->ended++;
        log->last_end_reason = event->end_reason;
        log->last_replay = event->replay_status;
        break;
    }
}

static const char *const k_capabilities[] = {"photo", "video",
                                             "audio_request", "remember"};

static void fixture_init(fixture_t *f, bool paired)
{
    memset(f, 0, sizeof(*f));
    f->now_ms = 1000;
    lm_protocol_config_t config;
    memset(&config, 0, sizeof(config));
    config.crypto_ops = &k_openssl_ops;
    config.transport.ctx = &f->transport;
    config.transport.send_frame = fake_send;
    config.transport.disconnect = fake_disconnect;
    config.transport.set_session_ready = fake_set_session_ready;
    config.identity.ctx = NULL;
    config.identity.load_seed = fake_load_seed;
    memcpy(config.local_public, LM_VECTOR_GLASSES_IDENTITY_PUBLIC, 32);
    config.has_peer = paired;
    if (paired) {
        memcpy(config.peer_public, LM_VECTOR_PHONE_IDENTITY_PUBLIC, 32);
    }
    config.device_id = "device-0001";
    config.firmware_version = "0.1.0";
    config.hardware_revision = "bench-1";
    config.capabilities = k_capabilities;
    config.capability_count = 4;
    config.pairing_method = "numeric_comparison";
    config.local_media_caps.version = LM_MEDIA_NEGOTIATION_VERSION;
    config.local_media_caps.photo_count = 2;
    config.local_media_caps.photo[0].codec = LM_MEDIA_CODEC_PNG;
    config.local_media_caps.photo[0].max_width = 1920;
    config.local_media_caps.photo[0].max_height = 1440;
    config.local_media_caps.photo[0].max_bytes = 4194304;
    config.local_media_caps.photo[1].codec = LM_MEDIA_CODEC_JPEG;
    config.local_media_caps.photo[1].max_width = 1920;
    config.local_media_caps.photo[1].max_height = 1440;
    config.local_media_caps.photo[1].max_bytes = 2097152;
    config.local_media_caps.audio_count = 1;
    config.local_media_caps.audio[0].codec = LM_MEDIA_CODEC_OPUS;
    config.local_media_caps.audio[0].sample_rate_hz = 16000;
    config.local_media_caps.audio[0].channels = 1;
    config.local_media_caps.audio[0].bitrate_bps = 24000;
    config.on_event = record_event;
    config.event_ctx = &f->events;
    CHECK(lm_protocol_init(&f->proto, &config) == LM_OK);
    f->phone.next_plaintext_sequence = 1;
}

/* Pop one glasses-to-phone frame; returns false when the queue is
 * empty. frame_out borrows the queue slot (copy before popping more
 * than MAX_QUEUED_FRAMES frames). */
static bool pop_glasses_frame(fixture_t *f, const uint8_t **bytes_out,
                              size_t *len_out,
                              lm_ble_channel_t *channel_out)
{
    if (f->transport.count == 0) {
        return false;
    }
    queued_frame_t *frame = &f->transport.queue[f->transport.head];
    *bytes_out = frame->bytes;
    *len_out = frame->len;
    if (channel_out != NULL) {
        *channel_out = frame->channel;
    }
    f->transport.head = (f->transport.head + 1) % MAX_QUEUED_FRAMES;
    f->transport.count--;
    return true;
}

static lm_msg_type_t pop_glasses_type(fixture_t *f)
{
    const uint8_t *bytes = NULL;
    size_t len = 0;
    if (!pop_glasses_frame(f, &bytes, &len, NULL)) {
        return (lm_msg_type_t)0;
    }
    lm_frame_t decoded;
    CHECK(lm_codec_decode(bytes, len, &decoded) == LM_CODEC_OK);
    return decoded.type;
}

/* ------------------------------------------------------- phone helpers */

static void to_hex(const uint8_t *bytes, size_t len, char *out)
{
    static const char k_hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = k_hex[bytes[i] >> 4];
        out[2 * i + 1] = k_hex[bytes[i] & 0x0Fu];
    }
    out[2 * len] = '\0';
}

static lm_err_t phone_send_plaintext(fixture_t *f, lm_msg_type_t type,
                                     uint8_t version, uint32_t session_id,
                                     const char *payload)
{
    size_t wire_len = 0;
    lm_codec_err_t err = lm_codec_encode(
        type, version, 0, session_id, f->phone.next_plaintext_sequence,
        (const uint8_t *)payload, strlen(payload), f->phone.wire,
        sizeof(f->phone.wire), &wire_len);
    CHECK(err == LM_CODEC_OK);
    f->phone.last_plaintext_wire_len = wire_len;
    f->phone.next_plaintext_sequence++;
    return lm_protocol_on_frame(&f->proto, LM_BLE_CHANNEL_CONTROL,
                                f->phone.wire, wire_len, f->now_ms);
}

/* Phone caps: jpeg only (glasses prefer png -> reported fallback),
 * opus at 16k (glasses offer 24k -> reported caps reduction). */
static const char k_phone_caps[] =
    "{\"version\":1,\"photo\":[{\"codec\":\"jpeg\",\"maxWidth\":1920,"
    "\"maxHeight\":1440,\"maxBytes\":2097152}],\"audio\":[{\"codec\":"
    "\"opus\",\"sampleRateHz\":16000,\"channels\":1,\"bitrateBps\":"
    "16000}]}";

static lm_err_t phone_hello_response_caps(fixture_t *f,
                                          bool pairing_required,
                                          uint32_t max_frame,
                                          uint32_t max_chunk,
                                          const char *caps_json)
{
    char payload[1024];
    (void)snprintf(payload, sizeof(payload),
                   "{\"selectedVersion\":2,\"appVersion\":\"0.1.0\","
                   "\"capabilities\":[\"photo\",\"remember\"],"
                   "\"pairingRequired\":%s,\"maxFrameBytes\":%lu,"
                   "\"maxChunkBytes\":%lu,\"mediaCaps\":%s}",
                   pairing_required ? "true" : "false",
                   (unsigned long)max_frame, (unsigned long)max_chunk,
                   caps_json);
    return phone_send_plaintext(f, LM_MSG_HELLO_RESPONSE, 1, 0, payload);
}

static lm_err_t phone_hello_response(fixture_t *f, bool pairing_required,
                                     uint32_t max_frame, uint32_t max_chunk)
{
    return phone_hello_response_caps(f, pairing_required, max_frame,
                                     max_chunk, k_phone_caps);
}

static lm_err_t phone_pairing_response_caps(fixture_t *f, bool accepted,
                                            uint32_t session_id,
                                            const char *caps_json)
{
    char payload[1280];
    if (accepted) {
        char public_hex[65];
        char fingerprint_hex[65];
        to_hex(LM_VECTOR_PHONE_IDENTITY_PUBLIC, 32, public_hex);
        to_hex(LM_VECTOR_PHONE_FINGERPRINT, 32, fingerprint_hex);
        (void)snprintf(payload, sizeof(payload),
                       "{\"accepted\":true,\"sessionId\":%lu,"
                       "\"phonePublicKeyHex\":\"%s\","
                       "\"phoneFingerprintHex\":\"%s\","
                       "\"keyAlgorithm\":\"ed25519\","
                       "\"mediaCaps\":%s}",
                       (unsigned long)session_id, public_hex,
                       fingerprint_hex, caps_json);
    } else {
        (void)snprintf(payload, sizeof(payload),
                       "{\"accepted\":false,\"sessionId\":0,"
                       "\"reason\":\"user_rejected\"}");
    }
    return phone_send_plaintext(f, LM_MSG_PAIRING_RESPONSE, 1, 0, payload);
}

static lm_err_t phone_pairing_response(fixture_t *f, bool accepted,
                                       uint32_t session_id)
{
    return phone_pairing_response_caps(f, accepted, session_id,
                                       k_phone_caps);
}

static void phone_begin_handshake(fixture_t *f, uint32_t session_id)
{
    lm_handshake_begin_params_t params = {
        .ops = &k_openssl_ops,
        .role = LM_ROLE_PHONE,
        .session_id = session_id,
        .local_identity_public = LM_VECTOR_PHONE_IDENTITY_PUBLIC,
        .peer_identity_public = LM_VECTOR_GLASSES_IDENTITY_PUBLIC,
        .expected_peer_fingerprint = LM_VECTOR_GLASSES_FINGERPRINT,
    };
    CHECK(lm_handshake_begin(&f->phone.handshake, &params) ==
          LM_SESSION_OK);
    f->phone.handshake_active = true;
    f->phone.session_id = session_id;
}

static lm_err_t phone_send_challenge(fixture_t *f)
{
    lm_auth_challenge_params_t challenge;
    CHECK(lm_handshake_create_challenge(&f->phone.handshake, 30000,
                                        &challenge) == LM_SESSION_OK);
    char nonce_hex[65];
    char ephemeral_hex[65];
    char payload[640];
    to_hex(challenge.nonce, 32, nonce_hex);
    to_hex(challenge.ephemeral_public, 32, ephemeral_hex);
    (void)snprintf(payload, sizeof(payload),
                   "{\"challengeId\":%lu,\"nonceHex\":\"%s\","
                   "\"expiresInMs\":%lu,\"keyAlgorithm\":\"ed25519\","
                   "\"ephemeralPublicKeyHex\":\"%s\","
                   "\"ephemeralKeyAlgorithm\":\"x25519\"}",
                   (unsigned long)challenge.challenge_id, nonce_hex,
                   (unsigned long)challenge.expires_in_ms, ephemeral_hex);
    return phone_send_plaintext(f, LM_MSG_AUTH_CHALLENGE, 2,
                                f->phone.session_id, payload);
}

/* Minimal field extraction for glasses payloads in tests (canonical
 * JSON built by the protocol layer, no escapes to worry about). */
static bool extract_u32(const uint8_t *payload, size_t len, const char *key,
                        uint32_t *out)
{
    char needle[64];
    (void)snprintf(needle, sizeof(needle), "\"%s\":", key);
    size_t needle_len = strlen(needle);
    for (size_t i = 0; i + needle_len <= len; i++) {
        if (memcmp(payload + i, needle, needle_len) == 0) {
            char tmp[32];
            size_t j = 0;
            while (i + needle_len + j < len && j < sizeof(tmp) - 1 &&
                   payload[i + needle_len + j] >= '0' &&
                   payload[i + needle_len + j] <= '9') {
                tmp[j] = (char)payload[i + needle_len + j];
                j++;
            }
            tmp[j] = '\0';
            *out = (uint32_t)strtoul(tmp, NULL, 10);
            return j > 0;
        }
    }
    return false;
}

static bool extract_hex(const uint8_t *payload, size_t len, const char *key,
                        uint8_t *out, size_t out_len)
{
    char needle[64];
    (void)snprintf(needle, sizeof(needle), "\"%s\":\"", key);
    size_t needle_len = strlen(needle);
    for (size_t i = 0; i + needle_len + out_len * 2 <= len; i++) {
        if (memcmp(payload + i, needle, needle_len) == 0) {
            const uint8_t *hex = payload + i + needle_len;
            for (size_t b = 0; b < out_len; b++) {
                unsigned int value = 0;
                char tmp[3] = {(char)hex[2 * b], (char)hex[2 * b + 1],
                               '\0'};
                if (sscanf(tmp, "%2x", &value) != 1) {
                    return false;
                }
                out[b] = (uint8_t)value;
            }
            return true;
        }
    }
    return false;
}

/* Phone answers the glasses' auth_challenge (next queued frame). */
static lm_err_t phone_respond_to_glasses_challenge(fixture_t *f,
                                                   bool tamper_signature)
{
    const uint8_t *bytes = NULL;
    size_t len = 0;
    CHECK(pop_glasses_frame(f, &bytes, &len, NULL));
    lm_frame_t decoded;
    CHECK(lm_codec_decode(bytes, len, &decoded) == LM_CODEC_OK);
    CHECK(decoded.type == LM_MSG_AUTH_CHALLENGE);
    lm_auth_challenge_params_t challenge;
    memset(&challenge, 0, sizeof(challenge));
    CHECK(extract_u32(decoded.payload, decoded.payload_len, "challengeId",
                      &challenge.challenge_id));
    CHECK(extract_hex(decoded.payload, decoded.payload_len, "nonceHex",
                      challenge.nonce, 32));
    CHECK(extract_u32(decoded.payload, decoded.payload_len, "expiresInMs",
                      &challenge.expires_in_ms));
    CHECK(extract_hex(decoded.payload, decoded.payload_len,
                      "ephemeralPublicKeyHex", challenge.ephemeral_public,
                      32));
    lm_auth_response_params_t response;
    CHECK(lm_handshake_respond(&f->phone.handshake,
                               LM_VECTOR_PHONE_IDENTITY_SEED, &challenge,
                               &response) == LM_SESSION_OK);
    if (tamper_signature) {
        response.signature[0] ^= 0x01;
    }
    char signature_hex[129];
    char ephemeral_hex[65];
    char payload[768];
    to_hex(response.signature, 64, signature_hex);
    to_hex(response.ephemeral_public, 32, ephemeral_hex);
    (void)snprintf(payload, sizeof(payload),
                   "{\"challengeId\":%lu,\"signatureHex\":\"%s\","
                   "\"keyAlgorithm\":\"ed25519\","
                   "\"ephemeralPublicKeyHex\":\"%s\","
                   "\"ephemeralKeyAlgorithm\":\"x25519\"}",
                   (unsigned long)response.challenge_id, signature_hex,
                   ephemeral_hex);
    return phone_send_plaintext(f, LM_MSG_AUTH_RESPONSE, 2,
                                f->phone.session_id, payload);
}

/* Phone verifies the glasses' auth_response (next queued frame). */
static void phone_verify_glasses_response(fixture_t *f)
{
    const uint8_t *bytes = NULL;
    size_t len = 0;
    CHECK(pop_glasses_frame(f, &bytes, &len, NULL));
    lm_frame_t decoded;
    CHECK(lm_codec_decode(bytes, len, &decoded) == LM_CODEC_OK);
    CHECK(decoded.type == LM_MSG_AUTH_RESPONSE);
    lm_auth_response_params_t response;
    memset(&response, 0, sizeof(response));
    CHECK(extract_u32(decoded.payload, decoded.payload_len, "challengeId",
                      &response.challenge_id));
    CHECK(extract_hex(decoded.payload, decoded.payload_len, "signatureHex",
                      response.signature, 64));
    CHECK(extract_hex(decoded.payload, decoded.payload_len,
                      "ephemeralPublicKeyHex", response.ephemeral_public,
                      32));
    CHECK(lm_handshake_verify_response(&f->phone.handshake, &response) ==
          LM_SESSION_OK);
}

/* Phone-side owner decision (pairing_confirmation). Builds the exact
 * domain-separated attempt digest from the phone handshake's view:
 * peer = glasses, local = phone. Tamper flags isolate one failure:
 * wrong_session / wrong_fingerprint recompute the digest for the
 * claimed (wrong) values so only the binding check can catch them;
 * bad_digest flips the digest itself. */
typedef struct {
    bool confirmed;
    uint32_t session_id; /* 0 = use the attempt session */
    uint32_t expires_in_ms;
    bool wrong_fingerprint;
    bool wrong_ephemeral;
    bool bad_digest;
    bool include_code_field;
} phone_confirmation_opts_t;

static lm_err_t phone_send_pairing_confirmation(
    fixture_t *f, const phone_confirmation_opts_t *opts)
{
    uint32_t session_id = opts->session_id != 0 ? opts->session_id
                                                : f->phone.session_id;
    uint8_t glasses_fp[32];
    uint8_t phone_fp[32];
    uint8_t glasses_eph[32];
    uint8_t phone_eph[32];
    memcpy(glasses_fp, f->phone.handshake.peer_fingerprint, 32);
    memcpy(phone_fp, f->phone.handshake.local_fingerprint, 32);
    memcpy(glasses_eph, f->phone.handshake.peer_ephemeral_public, 32);
    memcpy(phone_eph, f->phone.handshake.local_ephemeral_public, 32);
    if (opts->wrong_fingerprint) {
        phone_fp[0] ^= 0x01;
    }
    if (opts->wrong_ephemeral) {
        phone_eph[0] ^= 0x01;
    }
    uint8_t input[169];
    uint8_t *p = input;
    size_t domain_len = strlen(LM_PROTOCOL_PAIRING_CONFIRMATION_DOMAIN);
    memcpy(p, LM_PROTOCOL_PAIRING_CONFIRMATION_DOMAIN, domain_len);
    p += domain_len;
    *p++ = opts->confirmed ? 1u : 0u;
    *p++ = (uint8_t)(session_id >> 24);
    *p++ = (uint8_t)(session_id >> 16);
    *p++ = (uint8_t)(session_id >> 8);
    *p++ = (uint8_t)session_id;
    *p++ = (uint8_t)(opts->expires_in_ms >> 24);
    *p++ = (uint8_t)(opts->expires_in_ms >> 16);
    *p++ = (uint8_t)(opts->expires_in_ms >> 8);
    *p++ = (uint8_t)opts->expires_in_ms;
    memcpy(p, glasses_fp, 32);
    p += 32;
    memcpy(p, phone_fp, 32);
    p += 32;
    memcpy(p, glasses_eph, 32);
    p += 32;
    memcpy(p, phone_eph, 32);
    p += 32;
    CHECK((size_t)(p - input) == sizeof(input));
    uint8_t digest[32];
    CHECK(k_openssl_ops.sha256(NULL, input, sizeof(input), digest) ==
          LM_OK);
    if (opts->bad_digest) {
        digest[0] ^= 0x01;
    }
    char glasses_fp_hex[65];
    char phone_fp_hex[65];
    char glasses_eph_hex[65];
    char phone_eph_hex[65];
    char digest_hex[65];
    to_hex(glasses_fp, 32, glasses_fp_hex);
    to_hex(phone_fp, 32, phone_fp_hex);
    to_hex(glasses_eph, 32, glasses_eph_hex);
    to_hex(phone_eph, 32, phone_eph_hex);
    to_hex(digest, 32, digest_hex);
    char payload[1024];
    (void)snprintf(
        payload, sizeof(payload),
        "{\"confirmed\":%s,\"sessionId\":%lu,"
        "\"glassesFingerprintHex\":\"%s\","
        "\"phoneFingerprintHex\":\"%s\","
        "\"glassesEphemeralPublicKeyHex\":\"%s\","
        "\"phoneEphemeralPublicKeyHex\":\"%s\","
        "\"expiresInMs\":%lu,\"attemptDigestHex\":\"%s\"%s}",
        opts->confirmed ? "true" : "false", (unsigned long)session_id,
        glasses_fp_hex, phone_fp_hex, glasses_eph_hex, phone_eph_hex,
        (unsigned long)opts->expires_in_ms, digest_hex,
        opts->include_code_field ? ",\"code\":\"12345678\"" : "");
    return phone_send_plaintext(f, LM_MSG_PAIRING_CONFIRMATION, 1, 0,
                                payload);
}

static phone_confirmation_opts_t confirmation_opts(bool confirmed)
{
    phone_confirmation_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.confirmed = confirmed;
    opts.expires_in_ms = 30000;
    return opts;
}

/* Drive an unpaired attempt to AWAITING_CONFIRMATION (code derived,
 * glasses challenge withheld, transport queue drained). */
static void drive_pairing_to_awaiting_confirmation(fixture_t *f,
                                                   uint32_t session_id)
{
    CHECK(lm_protocol_open_pairing_window(&f->proto, f->now_ms, 60000) ==
          LM_OK);
    CHECK(lm_protocol_on_link_encrypted(&f->proto, f->now_ms) == LM_OK);
    CHECK(pop_glasses_type(f) == LM_MSG_HELLO_REQUEST);
    CHECK(phone_hello_response(f, true, 16384, 8192) == LM_OK);
    CHECK(pop_glasses_type(f) == LM_MSG_PAIRING_REQUEST);
    phone_begin_handshake(f, session_id);
    CHECK(phone_pairing_response(f, true, session_id) == LM_OK);
    CHECK(phone_send_challenge(f) == LM_OK);
    phone_verify_glasses_response(f);
    CHECK(f->transport.count == 0);
    CHECK(lm_protocol_state(&f->proto) ==
          LM_PROTOCOL_STATE_AWAITING_CONFIRMATION);
    CHECK(f->events.confirmation_required == 1);
}

static void phone_complete(fixture_t *f)
{
    CHECK(lm_handshake_complete(&f->phone.handshake, 0,
                                &f->phone.session) == LM_SESSION_OK);
    f->phone.handshake_active = false;
    f->phone.session_active = true;
}

/* Phone seals one inner frame and delivers it; also returns the wire
 * bytes via f->phone.wire for replay tests. */
static lm_err_t phone_send_sealed(fixture_t *f, lm_msg_type_t type,
                                  const char *payload, size_t *wire_len_out)
{
    size_t wire_len = 0;
    CHECK(lm_session_seal_inner(
              &f->phone.session, type, 0, (const uint8_t *)payload,
              strlen(payload), f->phone.scratch, sizeof(f->phone.scratch),
              f->phone.wire, sizeof(f->phone.wire),
              &wire_len) == LM_SESSION_OK);
    if (wire_len_out != NULL) {
        *wire_len_out = wire_len;
    }
    return lm_protocol_on_frame(&f->proto, LM_BLE_CHANNEL_CONTROL,
                                f->phone.wire, wire_len, f->now_ms);
}

static lm_err_t phone_send_session_ready(fixture_t *f, uint32_t max_frame,
                                         uint32_t max_chunk)
{
    char payload[256];
    (void)snprintf(payload, sizeof(payload),
                   "{\"heartbeatIntervalMs\":5000,\"maxFrameBytes\":%lu,"
                   "\"maxChunkBytes\":%lu,"
                   "\"authMethod\":\"signed_ephemeral_x25519\"}",
                   (unsigned long)max_frame, (unsigned long)max_chunk);
    return phone_send_sealed(f, LM_MSG_SESSION_READY, payload, NULL);
}

/* Phone opens the next queued glasses frame as a sealed inner frame. */
static lm_msg_type_t phone_open_glasses_sealed(fixture_t *f,
                                               lm_frame_t *inner_out)
{
    const uint8_t *bytes = NULL;
    size_t len = 0;
    CHECK(pop_glasses_frame(f, &bytes, &len, NULL));
    size_t inner_len = 0;
    CHECK(lm_session_open_sealed(&f->phone.session, bytes, len,
                                 f->phone.inner, sizeof(f->phone.inner),
                                 &inner_len, inner_out, NULL,
                                 NULL) == LM_SESSION_OK);
    return inner_out->type;
}

static void check_sends_fail_closed(fixture_t *f)
{
    const char *heartbeat = "{\"uptimeMs\":1}";
    CHECK(lm_protocol_send_json(&f->proto, LM_MSG_HEARTBEAT, 0,
                                (const uint8_t *)heartbeat,
                                strlen(heartbeat)) == LM_ERR_DISCONNECTED);
    uint8_t data[4] = {1, 2, 3, 4};
    CHECK(lm_protocol_send_media_chunk(&f->proto, 99, 0, 0, data,
                                       sizeof(data)) ==
          LM_ERR_DISCONNECTED);
    CHECK(!lm_protocol_session_ready(&f->proto));
    CHECK(!f->transport.session_ready_mirror);
}

/* Drive an already-paired attempt to AWAITING_SESSION_READY. */
static void drive_paired_to_awaiting_ready(fixture_t *f,
                                           uint32_t session_id)
{
    CHECK(lm_protocol_on_link_encrypted(&f->proto, f->now_ms) == LM_OK);
    CHECK(pop_glasses_type(f) == LM_MSG_HELLO_REQUEST);
    check_sends_fail_closed(f);
    CHECK(phone_hello_response(f, false, 16384, 8192) == LM_OK);
    CHECK(lm_protocol_state(&f->proto) == LM_PROTOCOL_STATE_AUTH);
    phone_begin_handshake(f, session_id);
    CHECK(phone_send_challenge(f) == LM_OK);
    /* Glasses answered and challenged back. */
    phone_verify_glasses_response(f);
    check_sends_fail_closed(f);
    CHECK(phone_respond_to_glasses_challenge(f, false) == LM_OK);
    CHECK(lm_protocol_state(&f->proto) ==
          LM_PROTOCOL_STATE_AWAITING_SESSION_READY);
    /* Mutual auth is done and keys exist, but session_ready has not
     * arrived: sends must still fail closed. */
    check_sends_fail_closed(f);
    phone_complete(f);
}

static void drive_paired_to_ready(fixture_t *f, uint32_t session_id)
{
    drive_paired_to_awaiting_ready(f, session_id);
    CHECK(phone_send_session_ready(f, 16384, 8192) == LM_OK);
    CHECK(lm_protocol_state(&f->proto) == LM_PROTOCOL_STATE_READY);
    CHECK(lm_protocol_session_ready(&f->proto));
    CHECK(f->transport.session_ready_mirror);
    CHECK(f->events.session_ready == 1);
    CHECK(!f->events.ready_new_pairing);
}

/* -------------------------------------------------------------- tests */

static void test_paired_session_and_traffic(void)
{
    static fixture_t f;
    fixture_init(&f, true);
    check_sends_fail_closed(&f); /* IDLE */
    drive_paired_to_ready(&f, 0x11223344u);
    CHECK(lm_protocol_session_id(&f.proto) == 0x11223344u);
    CHECK(memcmp(f.events.ready_peer_public,
                 LM_VECTOR_PHONE_IDENTITY_PUBLIC, 32) == 0);

    /* Outbound sealed traffic the phone can actually open. */
    CHECK(lm_protocol_send_heartbeat(&f.proto, 42000) == LM_OK);
    lm_frame_t inner;
    CHECK(phone_open_glasses_sealed(&f, &inner) == LM_MSG_HEARTBEAT);
    const char *status =
        "{\"batteryPercent\":87,\"charging\":false,"
        "\"muteState\":\"muted\",\"captureState\":\"idle\","
        "\"storageFreeBytes\":0}";
    CHECK(lm_protocol_send_json(&f.proto, LM_MSG_DEVICE_STATUS, 0,
                                (const uint8_t *)status,
                                strlen(status)) == LM_OK);
    CHECK(phone_open_glasses_sealed(&f, &inner) == LM_MSG_DEVICE_STATUS);
    uint8_t chunk[8] = {0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4};
    CHECK(lm_protocol_send_media_chunk(&f.proto, 99, 0, 0, chunk,
                                       sizeof(chunk)) == LM_OK);
    lm_ble_channel_t channel = LM_BLE_CHANNEL_CONTROL;
    const uint8_t *bytes = NULL;
    size_t len = 0;
    CHECK(pop_glasses_frame(&f, &bytes, &len, &channel));
    CHECK(channel == LM_BLE_CHANNEL_BULK);
    size_t inner_len = 0;
    CHECK(lm_session_open_sealed(&f.phone.session, bytes, len,
                                 f.phone.inner, sizeof(f.phone.inner),
                                 &inner_len, &inner, NULL,
                                 NULL) == LM_SESSION_OK);
    CHECK(inner.type == LM_MSG_MEDIA_CHUNK);
    uint32_t transfer_id = 0;
    uint32_t chunk_index = 0;
    const uint8_t *data = NULL;
    size_t data_len = 0;
    CHECK(lm_codec_parse_media_chunk_payload(
              inner.payload, inner.payload_len, &transfer_id,
              &chunk_index, &data, &data_len) == LM_CODEC_OK);
    CHECK(transfer_id == 99 && chunk_index == 0 && data_len == 8 &&
          memcmp(data, chunk, 8) == 0);

    /* App may not send session_ready or plaintext bootstrap types. */
    const char *ready =
        "{\"heartbeatIntervalMs\":5000,\"maxFrameBytes\":16384,"
        "\"maxChunkBytes\":8192,"
        "\"authMethod\":\"signed_ephemeral_x25519\"}";
    CHECK(lm_protocol_send_json(&f.proto, LM_MSG_SESSION_READY, 0,
                                (const uint8_t *)ready,
                                strlen(ready)) == LM_ERR_INVALID);
    CHECK(lm_protocol_state(&f.proto) == LM_PROTOCOL_STATE_READY);

    /* Inbound sealed traffic reaches the app callback. */
    CHECK(phone_send_sealed(&f, LM_MSG_HEARTBEAT, "{\"uptimeMs\":7}",
                            NULL) == LM_OK);
    CHECK(f.events.messages == 1 &&
          f.events.last_msg_type == LM_MSG_HEARTBEAT);
    CHECK(phone_send_sealed(
              &f, LM_MSG_CONTROL_EVENT,
              "{\"event\":\"stop_speech\",\"requestId\":7,"
              "\"uptimeMs\":42000}",
              NULL) == LM_OK);
    CHECK(f.events.last_msg_type == LM_MSG_CONTROL_EVENT);
    /* Media metadata + binary chunk from the phone (answer audio). */
    CHECK(phone_send_sealed(
              &f, LM_MSG_MEDIA_METADATA,
              "{\"transferId\":5,\"requestId\":7,\"kind\":\"audio\","
              "\"mimeType\":\"audio/wav\",\"totalBytes\":4,"
              "\"chunkSize\":4,\"chunkCount\":1,"
              "\"sha256Hex\":\"5f78c33274e43fa9de5659265c1d917e25c037"
              "22dcb0b8d27db8d5feaa813953\",\"durationMs\":1000}",
              NULL) == LM_OK);
    CHECK(f.events.last_msg_type == LM_MSG_MEDIA_METADATA);
    uint8_t chunk_payload[12];
    size_t chunk_payload_len = 0;
    uint8_t audio[4] = {9, 8, 7, 6};
    CHECK(lm_codec_build_media_chunk_payload(
              5, 0, audio, sizeof(audio), chunk_payload,
              sizeof(chunk_payload), &chunk_payload_len) == LM_CODEC_OK);
    size_t wire_len = 0;
    CHECK(lm_session_seal_inner(&f.phone.session, LM_MSG_MEDIA_CHUNK, 0,
                                chunk_payload, chunk_payload_len,
                                f.phone.scratch, sizeof(f.phone.scratch),
                                f.phone.wire, sizeof(f.phone.wire),
                                &wire_len) == LM_SESSION_OK);
    CHECK(lm_protocol_on_frame(&f.proto, LM_BLE_CHANNEL_BULK,
                               f.phone.wire, wire_len, f.now_ms) == LM_OK);
    CHECK(f.events.last_msg_type == LM_MSG_MEDIA_CHUNK);
    CHECK(f.events.last_transfer_id == 5 &&
          f.events.last_chunk_data_len == 4 &&
          memcmp(f.events.last_chunk_data, audio, 4) == 0);
    CHECK(f.events.ended == 0);
}

static void test_pairing_flow_with_confirmation(void)
{
    static fixture_t f;
    fixture_init(&f, false);
    CHECK(lm_protocol_open_pairing_window(&f.proto, f.now_ms, 60000) ==
          LM_OK);
    CHECK(f.events.window_opened == 1);
    /* A second open cannot extend/ride the window. */
    CHECK(lm_protocol_open_pairing_window(&f.proto, f.now_ms, 60000) ==
          LM_ERR_INVALID);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    CHECK(phone_hello_response(&f, true, 16384, 8192) == LM_OK);
    CHECK(lm_protocol_state(&f.proto) == LM_PROTOCOL_STATE_PAIRING);
    /* pairing_request carries the glasses public key + fingerprint. */
    const uint8_t *bytes = NULL;
    size_t len = 0;
    CHECK(pop_glasses_frame(&f, &bytes, &len, NULL));
    lm_frame_t decoded;
    CHECK(lm_codec_decode(bytes, len, &decoded) == LM_CODEC_OK);
    CHECK(decoded.type == LM_MSG_PAIRING_REQUEST);
    uint8_t public_key[32];
    uint8_t fingerprint[32];
    CHECK(extract_hex(decoded.payload, decoded.payload_len,
                      "publicKeyHex", public_key, 32));
    CHECK(memcmp(public_key, LM_VECTOR_GLASSES_IDENTITY_PUBLIC, 32) == 0);
    CHECK(extract_hex(decoded.payload, decoded.payload_len,
                      "fingerprintHex", fingerprint, 32));
    CHECK(memcmp(fingerprint, LM_VECTOR_GLASSES_FINGERPRINT, 32) == 0);

    phone_begin_handshake(&f, 0xAABBCCDDu);
    CHECK(phone_pairing_response(&f, true, 0xAABBCCDDu) == LM_OK);
    CHECK(lm_protocol_state(&f.proto) == LM_PROTOCOL_STATE_AUTH);
    CHECK(phone_send_challenge(&f) == LM_OK);
    /* Glasses answered, then stopped: our challenge is withheld until
     * the owner confirms the pairing code. */
    phone_verify_glasses_response(&f);
    CHECK(f.transport.count == 0);
    CHECK(lm_protocol_state(&f.proto) ==
          LM_PROTOCOL_STATE_AWAITING_CONFIRMATION);
    CHECK(f.events.confirmation_required == 1);
    CHECK(memcmp(f.events.confirm_peer_public,
                 LM_VECTOR_PHONE_IDENTITY_PUBLIC, 32) == 0);
    char phone_code[9];
    CHECK(lm_handshake_pairing_code(&f.phone.handshake, NULL,
                                    phone_code) == LM_SESSION_OK);
    CHECK(strcmp(phone_code, f.events.pairing_code) == 0);
    check_sends_fail_closed(&f);

    /* Phone-side owner decision first: recorded, deadline capped by
     * the auth timeout, but our challenge stays withheld until the
     * glasses-side gate also completes (confirm_pairing below). */
    phone_confirmation_opts_t opts = confirmation_opts(true);
    CHECK(phone_send_pairing_confirmation(&f, &opts) == LM_OK);
    CHECK(f.events.phone_confirmations == 1);
    CHECK(f.events.last_phone_confirmed);
    CHECK(f.events.last_phone_deadline_ms > f.now_ms);
    CHECK(f.transport.count == 0);
    CHECK(lm_protocol_state(&f.proto) ==
          LM_PROTOCOL_STATE_AWAITING_CONFIRMATION);
    check_sends_fail_closed(&f);

    CHECK(lm_protocol_confirm_pairing(&f.proto, true, f.now_ms) == LM_OK);
    CHECK(f.events.window_closed == 1);
    CHECK(!lm_protocol_pairing_window_open(&f.proto));
    CHECK(phone_respond_to_glasses_challenge(&f, false) == LM_OK);
    CHECK(lm_protocol_state(&f.proto) ==
          LM_PROTOCOL_STATE_AWAITING_SESSION_READY);
    phone_complete(&f);
    CHECK(phone_send_session_ready(&f, 16384, 8192) == LM_OK);
    CHECK(lm_protocol_session_ready(&f.proto));
    CHECK(f.events.ready_new_pairing);
    CHECK(memcmp(f.events.ready_peer_public,
                 LM_VECTOR_PHONE_IDENTITY_PUBLIC, 32) == 0);
    /* Parent persists the peer now, then updates the pinned identity. */
    CHECK(lm_protocol_set_peer_identity(
              &f.proto, true, LM_VECTOR_PHONE_IDENTITY_PUBLIC) ==
          LM_ERR_INVALID); /* never mid-session */
    lm_protocol_on_link_down(&f.proto, f.now_ms);
    CHECK(f.events.ended == 1 &&
          f.events.last_end_reason == LM_PROTOCOL_END_LINK_DOWN);
    CHECK(lm_protocol_set_peer_identity(
              &f.proto, true, LM_VECTOR_PHONE_IDENTITY_PUBLIC) == LM_OK);
}

/* pairing_confirmation fail-closed matrix: rejection, missing phone
 * signal, wrong attempt binding, digest mismatch, duplicate, verbatim
 * replay, expiry, wrong state, and a smuggled code field. Every case
 * must abort with no glasses challenge and no session. */
static void test_pairing_phone_confirmation_fail_closed(void)
{
    static fixture_t f;
    phone_confirmation_opts_t opts;

    /* Explicit phone rejection aborts; event delivered, then ended. */
    fixture_init(&f, false);
    drive_pairing_to_awaiting_confirmation(&f, 0x11111111u);
    opts = confirmation_opts(false);
    CHECK(phone_send_pairing_confirmation(&f, &opts) ==
          LM_ERR_AUTH_FAILED);
    CHECK(f.events.phone_confirmations == 1);
    CHECK(!f.events.last_phone_confirmed);
    CHECK(f.events.ended == 1 &&
          f.events.last_end_reason == LM_PROTOCOL_END_PAIRING_REJECTED);
    CHECK(f.events.session_ready == 0);
    CHECK(f.transport.count == 0); /* no challenge issued */
    check_sends_fail_closed(&f);

    /* Glasses-side accept alone (no phone signal) is refused. */
    fixture_init(&f, false);
    drive_pairing_to_awaiting_confirmation(&f, 0x22222222u);
    CHECK(lm_protocol_confirm_pairing(&f.proto, true, f.now_ms) ==
          LM_ERR_AUTH_FAILED);
    CHECK(f.events.ended == 1 &&
          f.events.last_end_reason == LM_PROTOCOL_END_PAIRING_REJECTED);
    /* Error hint only; our challenge was never issued. */
    CHECK(pop_glasses_type(&f) == LM_MSG_ERROR);
    CHECK(f.transport.count == 0);
    check_sends_fail_closed(&f);

    /* Wrong attempt session, digest recomputed for the claimed value:
     * only the live-attempt binding can catch it. */
    fixture_init(&f, false);
    drive_pairing_to_awaiting_confirmation(&f, 0x33333333u);
    opts = confirmation_opts(true);
    opts.session_id = 0x33333334u;
    CHECK(phone_send_pairing_confirmation(&f, &opts) ==
          LM_ERR_AUTH_FAILED);
    CHECK(f.events.phone_confirmations == 0);
    CHECK(f.events.last_end_reason == LM_PROTOCOL_END_AUTH_FAILED);
    CHECK(f.transport.count == 0);

    /* Wrong phone fingerprint / ephemeral, digest recomputed. */
    fixture_init(&f, false);
    drive_pairing_to_awaiting_confirmation(&f, 0x44444444u);
    opts = confirmation_opts(true);
    opts.wrong_fingerprint = true;
    CHECK(phone_send_pairing_confirmation(&f, &opts) ==
          LM_ERR_AUTH_FAILED);
    CHECK(f.events.last_end_reason == LM_PROTOCOL_END_AUTH_FAILED);

    fixture_init(&f, false);
    drive_pairing_to_awaiting_confirmation(&f, 0x55555555u);
    opts = confirmation_opts(true);
    opts.wrong_ephemeral = true;
    CHECK(phone_send_pairing_confirmation(&f, &opts) ==
          LM_ERR_AUTH_FAILED);
    CHECK(f.events.last_end_reason == LM_PROTOCOL_END_AUTH_FAILED);

    /* Correct binding, tampered digest. */
    fixture_init(&f, false);
    drive_pairing_to_awaiting_confirmation(&f, 0x66666666u);
    opts = confirmation_opts(true);
    opts.bad_digest = true;
    CHECK(phone_send_pairing_confirmation(&f, &opts) ==
          LM_ERR_AUTH_FAILED);
    CHECK(f.events.phone_confirmations == 0);
    CHECK(f.events.last_end_reason == LM_PROTOCOL_END_AUTH_FAILED);
    CHECK(f.transport.count == 0);

    /* Smuggled 8-digit code field: strict JSON validation refuses. */
    fixture_init(&f, false);
    drive_pairing_to_awaiting_confirmation(&f, 0x77777777u);
    opts = confirmation_opts(true);
    opts.include_code_field = true;
    CHECK(phone_send_pairing_confirmation(&f, &opts) != LM_OK);
    CHECK(f.events.phone_confirmations == 0);
    CHECK(f.events.session_ready == 0);
    CHECK(f.transport.count == 0);

    /* Duplicate: second decision (fresh sequence) tears down. */
    fixture_init(&f, false);
    drive_pairing_to_awaiting_confirmation(&f, 0x11112222u);
    opts = confirmation_opts(true);
    CHECK(phone_send_pairing_confirmation(&f, &opts) == LM_OK);
    CHECK(phone_send_pairing_confirmation(&f, &opts) == LM_ERR_INVALID);
    CHECK(f.events.phone_confirmations == 1);
    CHECK(f.events.last_end_reason ==
          LM_PROTOCOL_END_PROTOCOL_VIOLATION);
    CHECK(f.transport.count == 0);
    check_sends_fail_closed(&f);

    /* Verbatim replay: same wire bytes / sequence again. */
    fixture_init(&f, false);
    drive_pairing_to_awaiting_confirmation(&f, 0x33334444u);
    opts = confirmation_opts(true);
    CHECK(phone_send_pairing_confirmation(&f, &opts) == LM_OK);
    /* phone.wire still holds the exact confirmation frame (same
     * plaintext sequence): verbatim replay must tear down. */
    CHECK(lm_protocol_on_frame(&f.proto, LM_BLE_CHANNEL_CONTROL,
                               f.phone.wire,
                               f.phone.last_plaintext_wire_len,
                               f.now_ms) != LM_OK);
    CHECK(f.events.phone_confirmations == 1);
    CHECK(f.events.session_ready == 0);
    CHECK(f.transport.count == 0);
    check_sends_fail_closed(&f);

    /* Expired: decision arrives after the auth deadline. */
    fixture_init(&f, false);
    drive_pairing_to_awaiting_confirmation(&f, 0x55556666u);
    f.now_ms += 60000u; /* past window and auth deadline */
    opts = confirmation_opts(true);
    CHECK(phone_send_pairing_confirmation(&f, &opts) ==
          LM_ERR_AUTH_FAILED);
    CHECK(f.events.phone_confirmations == 0);
    CHECK(f.events.session_ready == 0);
    CHECK(pop_glasses_type(&f) == LM_MSG_ERROR);
    CHECK(f.transport.count == 0);

    /* Wrong state: confirmation before awaiting-confirmation. */
    fixture_init(&f, false);
    CHECK(lm_protocol_open_pairing_window(&f.proto, f.now_ms, 60000) ==
          LM_OK);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    CHECK(phone_hello_response(&f, true, 16384, 8192) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_PAIRING_REQUEST);
    phone_begin_handshake(&f, 0x77778888u);
    CHECK(phone_pairing_response(&f, true, 0x77778888u) == LM_OK);
    /* Still AUTH (no challenge yet): a confirmation here is a
     * protocol violation even with a well-formed payload shape. */
    opts = confirmation_opts(true);
    CHECK(phone_send_pairing_confirmation(&f, &opts) != LM_OK);
    CHECK(f.events.phone_confirmations == 0);
    CHECK(f.events.session_ready == 0);
    check_sends_fail_closed(&f);
}

static void test_pairing_refused_without_window(void)
{
    static fixture_t f;
    fixture_init(&f, false);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    CHECK(phone_hello_response(&f, true, 16384, 8192) ==
          LM_ERR_AUTH_FAILED);
    CHECK(f.events.ended == 1 &&
          f.events.last_end_reason == LM_PROTOCOL_END_PAIRING_WINDOW);
    CHECK(f.events.session_ready == 0);
    CHECK(f.transport.disconnect_requests == 1);
    /* An error hint went out, then nothing else is accepted. */
    CHECK(pop_glasses_type(&f) == LM_MSG_ERROR);
    CHECK(lm_protocol_state(&f.proto) == LM_PROTOCOL_STATE_TEARDOWN);
    CHECK(phone_hello_response(&f, false, 16384, 8192) ==
          LM_ERR_DISCONNECTED);
    lm_protocol_on_link_down(&f.proto, f.now_ms);
    CHECK(lm_protocol_state(&f.proto) == LM_PROTOCOL_STATE_IDLE);
    CHECK(f.events.ended == 1); /* no duplicate ended event */
}

static void test_pairing_owner_rejects(void)
{
    static fixture_t f;
    fixture_init(&f, false);
    CHECK(lm_protocol_open_pairing_window(&f.proto, f.now_ms, 60000) ==
          LM_OK);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    CHECK(phone_hello_response(&f, true, 16384, 8192) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_PAIRING_REQUEST);
    phone_begin_handshake(&f, 0x01020304u);
    CHECK(phone_pairing_response(&f, true, 0x01020304u) == LM_OK);
    CHECK(phone_send_challenge(&f) == LM_OK);
    phone_verify_glasses_response(&f);
    CHECK(lm_protocol_state(&f.proto) ==
          LM_PROTOCOL_STATE_AWAITING_CONFIRMATION);
    CHECK(lm_protocol_confirm_pairing(&f.proto, false, f.now_ms) ==
          LM_ERR_AUTH_FAILED);
    CHECK(f.events.ended == 1 &&
          f.events.last_end_reason == LM_PROTOCOL_END_PAIRING_REJECTED);
    CHECK(f.events.session_ready == 0);
    /* Error hint only; our challenge was never issued. */
    CHECK(pop_glasses_type(&f) == LM_MSG_ERROR);
    CHECK(f.transport.count == 0);
    check_sends_fail_closed(&f);
}

static void test_pairing_response_rejected_and_bad_fingerprint(void)
{
    static fixture_t f;
    fixture_init(&f, false);
    CHECK(lm_protocol_open_pairing_window(&f.proto, f.now_ms, 60000) ==
          LM_OK);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    CHECK(phone_hello_response(&f, true, 16384, 8192) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_PAIRING_REQUEST);
    CHECK(phone_pairing_response(&f, false, 0) == LM_ERR_AUTH_FAILED);
    CHECK(f.events.last_end_reason == LM_PROTOCOL_END_PAIRING_REJECTED);

    /* Fingerprint that is not the hash of the public key: refuse. */
    fixture_init(&f, false);
    CHECK(lm_protocol_open_pairing_window(&f.proto, f.now_ms, 60000) ==
          LM_OK);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    CHECK(phone_hello_response(&f, true, 16384, 8192) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_PAIRING_REQUEST);
    char public_hex[65];
    char wrong_fingerprint_hex[65];
    to_hex(LM_VECTOR_PHONE_IDENTITY_PUBLIC, 32, public_hex);
    to_hex(LM_VECTOR_GLASSES_FINGERPRINT, 32, wrong_fingerprint_hex);
    char payload[1280];
    (void)snprintf(payload, sizeof(payload),
                   "{\"accepted\":true,\"sessionId\":77,"
                   "\"phonePublicKeyHex\":\"%s\","
                   "\"phoneFingerprintHex\":\"%s\","
                   "\"keyAlgorithm\":\"ed25519\",\"mediaCaps\":%s}",
                   public_hex, wrong_fingerprint_hex, k_phone_caps);
    CHECK(phone_send_plaintext(&f, LM_MSG_PAIRING_RESPONSE, 1, 0,
                               payload) == LM_ERR_AUTH_FAILED);
    CHECK(f.events.last_end_reason == LM_PROTOCOL_END_AUTH_FAILED);
    CHECK(f.events.session_ready == 0);
}

static void test_unpaired_phone_claims_paired(void)
{
    static fixture_t f;
    fixture_init(&f, false);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    CHECK(phone_hello_response(&f, false, 16384, 8192) ==
          LM_ERR_AUTH_FAILED);
    CHECK(f.events.last_end_reason == LM_PROTOCOL_END_AUTH_FAILED);
    CHECK(pop_glasses_type(&f) == LM_MSG_ERROR);
}

static void test_auth_signature_failure_tears_down(void)
{
    static fixture_t f;
    fixture_init(&f, true);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    CHECK(phone_hello_response(&f, false, 16384, 8192) == LM_OK);
    phone_begin_handshake(&f, 0x22223333u);
    CHECK(phone_send_challenge(&f) == LM_OK);
    phone_verify_glasses_response(&f);
    CHECK(phone_respond_to_glasses_challenge(&f, true) ==
          LM_ERR_AUTH_FAILED);
    CHECK(f.events.ended == 1 &&
          f.events.last_end_reason == LM_PROTOCOL_END_AUTH_FAILED);
    CHECK(f.events.session_ready == 0);
    CHECK(f.transport.disconnect_requests == 1);
    check_sends_fail_closed(&f);
}

static void test_sealed_replay_tears_down(void)
{
    static fixture_t f;
    fixture_init(&f, true);
    drive_paired_to_ready(&f, 0x33334444u);
    size_t wire_len = 0;
    CHECK(phone_send_sealed(&f, LM_MSG_HEARTBEAT, "{\"uptimeMs\":1}",
                            &wire_len) == LM_OK);
    uint8_t replay[512];
    CHECK(wire_len <= sizeof(replay));
    memcpy(replay, f.phone.wire, wire_len);
    CHECK(lm_protocol_on_frame(&f.proto, LM_BLE_CHANNEL_CONTROL, replay,
                               wire_len, f.now_ms) == LM_ERR_AUTH_FAILED);
    CHECK(f.events.ended == 1 &&
          f.events.last_end_reason == LM_PROTOCOL_END_REPLAY);
    CHECK(f.events.last_replay == LM_REPLAY_DUPLICATE);
    CHECK(!f.transport.session_ready_mirror);
    check_sends_fail_closed(&f);
}

static void test_plaintext_replay_tears_down(void)
{
    static fixture_t f;
    fixture_init(&f, true);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    CHECK(phone_hello_response(&f, false, 16384, 8192) == LM_OK);
    phone_begin_handshake(&f, 0x44445555u);
    /* Capture the phone challenge frame, then replay it verbatim. */
    lm_auth_challenge_params_t challenge;
    CHECK(lm_handshake_create_challenge(&f.phone.handshake, 30000,
                                        &challenge) == LM_SESSION_OK);
    char nonce_hex[65];
    char ephemeral_hex[65];
    char payload[640];
    to_hex(challenge.nonce, 32, nonce_hex);
    to_hex(challenge.ephemeral_public, 32, ephemeral_hex);
    (void)snprintf(payload, sizeof(payload),
                   "{\"challengeId\":%lu,\"nonceHex\":\"%s\","
                   "\"expiresInMs\":30000,\"keyAlgorithm\":\"ed25519\","
                   "\"ephemeralPublicKeyHex\":\"%s\","
                   "\"ephemeralKeyAlgorithm\":\"x25519\"}",
                   (unsigned long)challenge.challenge_id, nonce_hex,
                   ephemeral_hex);
    size_t wire_len = 0;
    CHECK(lm_codec_encode(LM_MSG_AUTH_CHALLENGE, 2, 0, f.phone.session_id,
                          f.phone.next_plaintext_sequence,
                          (const uint8_t *)payload, strlen(payload),
                          f.phone.wire, sizeof(f.phone.wire),
                          &wire_len) == LM_CODEC_OK);
    f.phone.next_plaintext_sequence++;
    uint8_t captured[1024];
    CHECK(wire_len <= sizeof(captured));
    memcpy(captured, f.phone.wire, wire_len);
    CHECK(lm_protocol_on_frame(&f.proto, LM_BLE_CHANNEL_CONTROL, captured,
                               wire_len, f.now_ms) == LM_OK);
    phone_verify_glasses_response(&f);
    CHECK(pop_glasses_type(&f) == LM_MSG_AUTH_CHALLENGE);
    CHECK(lm_protocol_on_frame(&f.proto, LM_BLE_CHANNEL_CONTROL, captured,
                               wire_len, f.now_ms) == LM_ERR_AUTH_FAILED);
    CHECK(f.events.last_end_reason == LM_PROTOCOL_END_REPLAY);
    CHECK(f.events.session_ready == 0);
}

static void test_plaintext_and_early_sealed_violations(void)
{
    /* Plaintext heartbeat during auth. */
    static fixture_t f;
    fixture_init(&f, true);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    CHECK(phone_hello_response(&f, false, 16384, 8192) == LM_OK);
    CHECK(phone_send_plaintext(&f, LM_MSG_HEARTBEAT, 2, 0x55556666u,
                               "{\"uptimeMs\":1}") == LM_ERR_INVALID);
    CHECK(f.events.last_end_reason ==
          LM_PROTOCOL_END_PROTOCOL_VIOLATION);

    /* Sealed frame before mutual auth. */
    fixture_init(&f, true);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    CHECK(phone_hello_response(&f, false, 16384, 8192) == LM_OK);
    uint8_t sealed_payload[39];
    memset(sealed_payload, 0x5A, sizeof(sealed_payload));
    size_t wire_len = 0;
    CHECK(lm_codec_encode(LM_MSG_SEALED_FRAME, 2, 0, 0x55556666u, 1,
                          sealed_payload, sizeof(sealed_payload),
                          f.phone.wire, sizeof(f.phone.wire),
                          &wire_len) == LM_CODEC_OK);
    CHECK(lm_protocol_on_frame(&f.proto, LM_BLE_CHANNEL_CONTROL,
                               f.phone.wire, wire_len, f.now_ms) ==
          LM_ERR_INVALID);
    CHECK(f.events.last_end_reason ==
          LM_PROTOCOL_END_PROTOCOL_VIOLATION);
    CHECK(f.events.session_ready == 0);

    /* Plaintext heartbeat after session_ready. */
    fixture_init(&f, true);
    drive_paired_to_ready(&f, 0x55556666u);
    f.phone.next_plaintext_sequence = 99;
    CHECK(phone_send_plaintext(&f, LM_MSG_HEARTBEAT, 2, 0x55556666u,
                               "{\"uptimeMs\":1}") == LM_ERR_INVALID);
    CHECK(f.events.last_end_reason ==
          LM_PROTOCOL_END_PROTOCOL_VIOLATION);
    CHECK(!f.transport.session_ready_mirror);
}

static void test_session_ready_must_be_first_sealed(void)
{
    static fixture_t f;
    fixture_init(&f, true);
    drive_paired_to_awaiting_ready(&f, 0x66667777u);
    CHECK(phone_send_sealed(&f, LM_MSG_HEARTBEAT, "{\"uptimeMs\":1}",
                            NULL) == LM_ERR_INVALID);
    CHECK(f.events.session_ready == 0);
    CHECK(f.events.last_end_reason ==
          LM_PROTOCOL_END_PROTOCOL_VIOLATION);
    check_sends_fail_closed(&f);
}

static void test_remote_capture_control_refused(void)
{
    static fixture_t f;
    fixture_init(&f, true);
    drive_paired_to_ready(&f, 0x77778888u);
    /* The phone may cancel/stop speech, never start capture. */
    CHECK(phone_send_sealed(
              &f, LM_MSG_CONTROL_EVENT,
              "{\"event\":\"ask\",\"requestId\":7,\"uptimeMs\":1}",
              NULL) == LM_ERR_INVALID);
    CHECK(f.events.messages == 0);
    CHECK(f.events.last_end_reason ==
          LM_PROTOCOL_END_PROTOCOL_VIOLATION);
    check_sends_fail_closed(&f);
}

static void test_second_session_ready_and_wrong_direction(void)
{
    static fixture_t f;
    fixture_init(&f, true);
    drive_paired_to_ready(&f, 0x88889999u);
    CHECK(phone_send_session_ready(&f, 16384, 8192) == LM_ERR_INVALID);
    CHECK(f.events.last_end_reason ==
          LM_PROTOCOL_END_PROTOCOL_VIOLATION);

    fixture_init(&f, true);
    drive_paired_to_ready(&f, 0x88889999u);
    CHECK(phone_send_sealed(
              &f, LM_MSG_DEVICE_STATUS,
              "{\"batteryPercent\":50,\"charging\":false,"
              "\"muteState\":\"unmuted\",\"captureState\":\"idle\","
              "\"storageFreeBytes\":0}",
              NULL) == LM_ERR_INVALID);
    CHECK(f.events.last_end_reason ==
          LM_PROTOCOL_END_PROTOCOL_VIOLATION);
}

static void test_link_down_and_reconnect_fresh_session(void)
{
    static fixture_t f;
    fixture_init(&f, true);
    drive_paired_to_ready(&f, 0x9999AAAAu);
    CHECK(lm_protocol_send_heartbeat(&f.proto, 1) == LM_OK);
    lm_frame_t inner;
    CHECK(phone_open_glasses_sealed(&f, &inner) == LM_MSG_HEARTBEAT);
    lm_protocol_on_link_down(&f.proto, f.now_ms);
    CHECK(f.events.ended == 1 &&
          f.events.last_end_reason == LM_PROTOCOL_END_LINK_DOWN);
    CHECK(!f.transport.session_ready_mirror);
    CHECK(lm_protocol_state(&f.proto) == LM_PROTOCOL_STATE_IDLE);
    check_sends_fail_closed(&f);
    if (f.phone.session_active) {
        lm_session_close(&f.phone.session);
        f.phone.session_active = false;
    }
    /* A reconnect is a brand-new attempt: fresh sessionId, fresh
     * ephemerals, sequence spaces restart. */
    f.phone.next_plaintext_sequence = 1;
    f.events.session_ready = 0;
    f.now_ms += 5000;
    drive_paired_to_ready(&f, 0xAAAABBBBu);
    CHECK(lm_protocol_send_heartbeat(&f.proto, 2) == LM_OK);
    CHECK(phone_open_glasses_sealed(&f, &inner) == LM_MSG_HEARTBEAT);
    CHECK(inner.sequence == 1); /* new session sequence space */
}

static void test_transport_error_and_tx_failure(void)
{
    static fixture_t f;
    fixture_init(&f, true);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    lm_protocol_on_transport_error(&f.proto, f.now_ms);
    CHECK(f.events.last_end_reason == LM_PROTOCOL_END_TRANSPORT_ERROR);
    CHECK(f.transport.disconnect_requests == 1);

    /* TX failure in READY tears down (sequence already consumed). */
    fixture_init(&f, true);
    drive_paired_to_ready(&f, 0xBBBBCCCCu);
    f.transport.fail_next_send = true;
    CHECK(lm_protocol_send_heartbeat(&f.proto, 1) == LM_ERR_HW);
    CHECK(f.events.last_end_reason == LM_PROTOCOL_END_TRANSPORT_ERROR);
    CHECK(!f.transport.session_ready_mirror);
    check_sends_fail_closed(&f);
}

static void test_timeouts(void)
{
    /* Whole-auth timeout. */
    static fixture_t f;
    fixture_init(&f, true);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    lm_protocol_poll(&f.proto, f.now_ms + 9999);
    CHECK(f.events.ended == 0);
    lm_protocol_poll(&f.proto, f.now_ms + 10000);
    CHECK(f.events.ended == 1 &&
          f.events.last_end_reason == LM_PROTOCOL_END_TIMEOUT);
    CHECK(f.transport.disconnect_requests == 1);

    /* Pairing window expiry while awaiting confirmation. */
    fixture_init(&f, false);
    CHECK(lm_protocol_open_pairing_window(&f.proto, f.now_ms, 5000) ==
          LM_OK);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    CHECK(phone_hello_response(&f, true, 16384, 8192) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_PAIRING_REQUEST);
    phone_begin_handshake(&f, 0xCCCCDDDDu);
    CHECK(phone_pairing_response(&f, true, 0xCCCCDDDDu) == LM_OK);
    CHECK(phone_send_challenge(&f) == LM_OK);
    phone_verify_glasses_response(&f);
    CHECK(lm_protocol_state(&f.proto) ==
          LM_PROTOCOL_STATE_AWAITING_CONFIRMATION);
    lm_protocol_poll(&f.proto, f.now_ms + 5000);
    CHECK(f.events.last_end_reason == LM_PROTOCOL_END_PAIRING_WINDOW);
    /* Late confirmation is refused; the attempt is already dead. */
    CHECK(lm_protocol_confirm_pairing(&f.proto, true, f.now_ms + 5000) ==
          LM_ERR_INVALID);
    CHECK(f.events.session_ready == 0);
}

static void test_negotiated_limits_enforced(void)
{
    static fixture_t f;
    fixture_init(&f, true);
    /* Negotiate a small chunk limit through hello + session_ready. */
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    CHECK(phone_hello_response(&f, false, 4096, 256) == LM_OK);
    phone_begin_handshake(&f, 0xDDDDEEEEu);
    CHECK(phone_send_challenge(&f) == LM_OK);
    phone_verify_glasses_response(&f);
    CHECK(phone_respond_to_glasses_challenge(&f, false) == LM_OK);
    phone_complete(&f);
    CHECK(phone_send_session_ready(&f, 4096, 256) == LM_OK);
    CHECK(f.events.ready_max_frame == 4096);
    CHECK(f.events.ready_max_chunk == 256);

    static uint8_t data[512];
    memset(data, 0xA5, sizeof(data));
    CHECK(lm_protocol_send_media_chunk(&f.proto, 1, 0, 0, data, 257) ==
          LM_ERR_INVALID);
    CHECK(lm_protocol_state(&f.proto) == LM_PROTOCOL_STATE_READY);
    CHECK(lm_protocol_send_media_chunk(&f.proto, 1, 0, 0, data, 256) ==
          LM_OK);
    lm_frame_t inner;
    CHECK(phone_open_glasses_sealed(&f, &inner) == LM_MSG_MEDIA_CHUNK);
    /* media_metadata declaring an over-limit chunkSize is refused
     * before sealing; the session survives caller-side errors. */
    const char *metadata =
        "{\"transferId\":1,\"requestId\":1,\"kind\":\"photo\","
        "\"mimeType\":\"image/jpeg\",\"totalBytes\":512,"
        "\"chunkSize\":512,\"chunkCount\":1,"
        "\"sha256Hex\":\"5f78c33274e43fa9de5659265c1d917e25c03722dcb0"
        "b8d27db8d5feaa813953\",\"width\":640,\"height\":480}";
    CHECK(lm_protocol_send_json(&f.proto, LM_MSG_MEDIA_METADATA, 0,
                                (const uint8_t *)metadata,
                                strlen(metadata)) == LM_ERR_INVALID);
    CHECK(lm_protocol_state(&f.proto) == LM_PROTOCOL_STATE_READY);
    CHECK(lm_protocol_send_heartbeat(&f.proto, 1) == LM_OK);
    CHECK(phone_open_glasses_sealed(&f, &inner) == LM_MSG_HEARTBEAT);
}

static void test_peer_disconnect_and_local_disconnect(void)
{
    static fixture_t f;
    fixture_init(&f, true);
    drive_paired_to_ready(&f, 0xEEEEFFFFu);
    CHECK(phone_send_sealed(
              &f, LM_MSG_DISCONNECT,
              "{\"reason\":\"user_requested\",\"willReconnect\":true}",
              NULL) == LM_OK);
    CHECK(f.events.messages == 1 &&
          f.events.last_msg_type == LM_MSG_DISCONNECT);
    CHECK(f.events.ended == 1 &&
          f.events.last_end_reason == LM_PROTOCOL_END_PEER_DISCONNECT);
    CHECK(!f.transport.session_ready_mirror);
    check_sends_fail_closed(&f);

    fixture_init(&f, true);
    drive_paired_to_ready(&f, 0xEEEEFFFFu);
    lm_protocol_disconnect(&f.proto, "shutdown", false);
    lm_frame_t inner;
    CHECK(phone_open_glasses_sealed(&f, &inner) == LM_MSG_DISCONNECT);
    CHECK(f.events.last_end_reason == LM_PROTOCOL_END_LOCAL_DISCONNECT);
    CHECK(f.transport.disconnect_requests == 1);
    check_sends_fail_closed(&f);
    /* Idempotent in TEARDOWN. */
    lm_protocol_disconnect(&f.proto, "shutdown", false);
    CHECK(f.events.ended == 1);
}

static void test_malformed_frames_tear_down(void)
{
    static fixture_t f;
    fixture_init(&f, true);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    /* Valid framing, invalid JSON payload for hello_response. */
    const char *bad = "{\"selectedVersion\":2}";
    size_t wire_len = 0;
    CHECK(lm_codec_encode(LM_MSG_HELLO_RESPONSE, 1, 0, 0, 1,
                          (const uint8_t *)bad, strlen(bad), f.phone.wire,
                          sizeof(f.phone.wire),
                          &wire_len) == LM_CODEC_OK);
    CHECK(lm_protocol_on_frame(&f.proto, LM_BLE_CHANNEL_CONTROL,
                               f.phone.wire, wire_len, f.now_ms) ==
          LM_ERR_INVALID);
    CHECK(f.events.last_end_reason ==
          LM_PROTOCOL_END_PROTOCOL_VIOLATION);

    /* Corrupted CRC. */
    fixture_init(&f, true);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    const char *good =
        "{\"selectedVersion\":2,\"appVersion\":\"0.1.0\","
        "\"capabilities\":[],\"pairingRequired\":false,"
        "\"maxFrameBytes\":16384,\"maxChunkBytes\":8192}";
    CHECK(lm_codec_encode(LM_MSG_HELLO_RESPONSE, 1, 0, 0, 1,
                          (const uint8_t *)good, strlen(good),
                          f.phone.wire, sizeof(f.phone.wire),
                          &wire_len) == LM_CODEC_OK);
    f.phone.wire[wire_len - 1] ^= 0xFF;
    CHECK(lm_protocol_on_frame(&f.proto, LM_BLE_CHANNEL_CONTROL,
                               f.phone.wire, wire_len, f.now_ms) ==
          LM_ERR_INVALID);
    CHECK(f.events.last_end_reason ==
          LM_PROTOCOL_END_PROTOCOL_VIOLATION);
    CHECK(f.events.session_ready == 0);
}

static void test_init_validation(void)
{
    static fixture_t f;
    memset(&f, 0, sizeof(f));
    lm_protocol_config_t config;
    memset(&config, 0, sizeof(config));
    config.crypto_ops = &k_openssl_ops;
    config.transport.ctx = &f.transport;
    config.transport.send_frame = fake_send;
    config.identity.load_seed = fake_load_seed;
    memcpy(config.local_public, LM_VECTOR_GLASSES_IDENTITY_PUBLIC, 32);
    config.device_id = "x"; /* too short for the schema */
    config.firmware_version = "0.1.0";
    config.hardware_revision = "bench-1";
    config.pairing_method = "numeric_comparison";
    CHECK(lm_protocol_init(&f.proto, &config) == LM_ERR_INVALID);
    config.device_id = "device-0001";
    config.pairing_method = "just_works";
    CHECK(lm_protocol_init(&f.proto, &config) == LM_ERR_INVALID);
    config.pairing_method = "numeric_comparison";
    config.crypto_ops = NULL;
    CHECK(lm_protocol_init(&f.proto, &config) == LM_ERR_INVALID);
    config.crypto_ops = &k_openssl_ops;
    config.has_peer = true;
    memcpy(config.peer_public, LM_VECTOR_GLASSES_IDENTITY_PUBLIC, 32);
    CHECK(lm_protocol_init(&f.proto, &config) ==
          LM_ERR_INVALID); /* reflected identity */
    config.has_peer = false;
    /* No media caps: init must refuse (absent caps never default). */
    CHECK(lm_protocol_init(&f.proto, &config) == LM_ERR_INVALID);
    config.local_media_caps.version = LM_MEDIA_NEGOTIATION_VERSION;
    config.local_media_caps.photo_count = 1;
    config.local_media_caps.photo[0].codec = LM_MEDIA_CODEC_JPEG;
    config.local_media_caps.photo[0].max_width = 1920;
    config.local_media_caps.photo[0].max_height = 1440;
    config.local_media_caps.photo[0].max_bytes = 2097152;
    CHECK(lm_protocol_init(&f.proto, &config) == LM_OK);
    CHECK(lm_protocol_state(&f.proto) == LM_PROTOCOL_STATE_IDLE);
}

/* Phone-side D3 repeat request. Same binding values as the
 * confirmation helper; digest domain/words differ. */
static lm_err_t phone_send_pairing_repeat(fixture_t *f, uint32_t request_id,
                                          bool bad_digest)
{
    uint32_t session_id = f->phone.session_id;
    uint32_t expires_in_ms = 30000;
    uint8_t input[sizeof(LM_PROTOCOL_PAIRING_REPEAT_REQUEST_DOMAIN) - 1 +
                  12 + 128];
    uint8_t *p = input;
    size_t domain_len = strlen(LM_PROTOCOL_PAIRING_REPEAT_REQUEST_DOMAIN);
    memcpy(p, LM_PROTOCOL_PAIRING_REPEAT_REQUEST_DOMAIN, domain_len);
    p += domain_len;
    const uint32_t words[3] = {session_id, request_id, expires_in_ms};
    for (size_t i = 0; i < 3; i++) {
        *p++ = (uint8_t)(words[i] >> 24);
        *p++ = (uint8_t)(words[i] >> 16);
        *p++ = (uint8_t)(words[i] >> 8);
        *p++ = (uint8_t)words[i];
    }
    memcpy(p, f->phone.handshake.peer_fingerprint, 32);
    p += 32;
    memcpy(p, f->phone.handshake.local_fingerprint, 32);
    p += 32;
    memcpy(p, f->phone.handshake.peer_ephemeral_public, 32);
    p += 32;
    memcpy(p, f->phone.handshake.local_ephemeral_public, 32);
    p += 32;
    CHECK((size_t)(p - input) == sizeof(input));
    uint8_t digest[32];
    CHECK(k_openssl_ops.sha256(NULL, input, sizeof(input), digest) ==
          LM_OK);
    if (bad_digest) {
        digest[0] ^= 0x01;
    }
    char glasses_fp_hex[65];
    char phone_fp_hex[65];
    char glasses_eph_hex[65];
    char phone_eph_hex[65];
    char digest_hex[65];
    to_hex(f->phone.handshake.peer_fingerprint, 32, glasses_fp_hex);
    to_hex(f->phone.handshake.local_fingerprint, 32, phone_fp_hex);
    to_hex(f->phone.handshake.peer_ephemeral_public, 32, glasses_eph_hex);
    to_hex(f->phone.handshake.local_ephemeral_public, 32, phone_eph_hex);
    to_hex(digest, 32, digest_hex);
    char payload[1024];
    (void)snprintf(
        payload, sizeof(payload),
        "{\"sessionId\":%lu,\"requestId\":%lu,"
        "\"glassesFingerprintHex\":\"%s\","
        "\"phoneFingerprintHex\":\"%s\","
        "\"glassesEphemeralPublicKeyHex\":\"%s\","
        "\"phoneEphemeralPublicKeyHex\":\"%s\","
        "\"expiresInMs\":%lu,\"requestDigestHex\":\"%s\"}",
        (unsigned long)session_id, (unsigned long)request_id,
        glasses_fp_hex, phone_fp_hex, glasses_eph_hex, phone_eph_hex,
        (unsigned long)expires_in_ms, digest_hex);
    return phone_send_plaintext(f, LM_MSG_PAIRING_REPEAT_REQUEST, 1, 0,
                                payload);
}

static void test_pairing_repeat_request(void)
{
    static fixture_t f;
    fixture_init(&f, false);
    drive_pairing_to_awaiting_confirmation(&f, 0x11223344u);
    /* Presented at now=1000: an immediate repeat is too soon, replays
     * nothing, and leaves the attempt alive. */
    CHECK(phone_send_pairing_repeat(&f, 1, false) == LM_ERR_INVALID);
    CHECK(f.events.repeat_requests == 0);
    CHECK(lm_protocol_state(&f.proto) ==
          LM_PROTOCOL_STATE_AWAITING_CONFIRMATION);
    /* Bad digest at a valid time: still nothing, attempt alive. */
    f.now_ms = 2000;
    CHECK(phone_send_pairing_repeat(&f, 1, true) == LM_ERR_INVALID);
    CHECK(f.events.repeat_requests == 0);
    /* Valid repeat 1, then duplicate ordinal and too-soon repeat 2. */
    CHECK(phone_send_pairing_repeat(&f, 1, false) == LM_OK);
    CHECK(f.events.repeat_requests == 1 &&
          f.events.last_repeat_request_id == 1);
    f.now_ms = 3000;
    CHECK(phone_send_pairing_repeat(&f, 1, false) == LM_ERR_INVALID);
    CHECK(f.events.repeat_requests == 1);
    CHECK(phone_send_pairing_repeat(&f, 2, false) == LM_OK);
    CHECK(f.events.repeat_requests == 2 &&
          f.events.last_repeat_request_id == 2);
    /* Owner decision still works after repeats. */
    phone_confirmation_opts_t opts = confirmation_opts(true);
    f.now_ms = 4000;
    CHECK(phone_send_pairing_confirmation(&f, &opts) == LM_OK);
    CHECK(f.events.phone_confirmations == 1);
    /* No repeat after the phone decision. */
    f.now_ms = 5000;
    CHECK(phone_send_pairing_repeat(&f, 2, false) == LM_ERR_INVALID);
    CHECK(f.events.repeat_requests == 2);
}

static void test_media_caps_wire(void)
{
    static fixture_t f;
    /* Negotiated selection is reported, never silently downgraded:
     * png preferred but unavailable, opus caps reduced. */
    fixture_init(&f, true);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    lm_media_negotiation_result_t result;
    CHECK(!lm_protocol_media_negotiation(&f.proto, &result));
    CHECK(phone_hello_response(&f, false, 16384, 8192) == LM_OK);
    CHECK(lm_protocol_media_negotiation(&f.proto, &result));
    CHECK(result.by_kind[LM_MEDIA_KIND_PHOTO].selected &&
          result.by_kind[LM_MEDIA_KIND_PHOTO].codec ==
              LM_MEDIA_CODEC_JPEG &&
          result.by_kind[LM_MEDIA_KIND_PHOTO].preference_rank == 1 &&
          result.by_kind[LM_MEDIA_KIND_PHOTO].preferred_unavailable ==
              1);
    CHECK(result.by_kind[LM_MEDIA_KIND_AUDIO].selected &&
          result.by_kind[LM_MEDIA_KIND_AUDIO].caps_reduced &&
          result.by_kind[LM_MEDIA_KIND_AUDIO].caps.bitrate_bps == 16000);
    CHECK(!result.by_kind[LM_MEDIA_KIND_VIDEO].selected);

    /* No common codec: teardown, no session. */
    fixture_init(&f, true);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    static const char no_common_caps[] =
        "{\"version\":1,\"audio\":[{\"codec\":\"pcm-wav\","
        "\"sampleRateHz\":16000,\"channels\":1,\"bitsPerSample\":16}]}";
    CHECK(phone_hello_response_caps(&f, false, 16384, 8192,
                                    no_common_caps) ==
          LM_ERR_NOT_SUPPORTED);
    CHECK(lm_protocol_state(&f.proto) == LM_PROTOCOL_STATE_TEARDOWN);
    CHECK(f.events.session_ready == 0);
    CHECK(!lm_protocol_media_negotiation(&f.proto, &result));

    /* Caps changed between hello and pairing: teardown. */
    fixture_init(&f, false);
    CHECK(lm_protocol_open_pairing_window(&f.proto, f.now_ms, 60000) ==
          LM_OK);
    CHECK(lm_protocol_on_link_encrypted(&f.proto, f.now_ms) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_HELLO_REQUEST);
    CHECK(phone_hello_response(&f, true, 16384, 8192) == LM_OK);
    CHECK(pop_glasses_type(&f) == LM_MSG_PAIRING_REQUEST);
    phone_begin_handshake(&f, 0x55667788u);
    static const char changed_caps[] =
        "{\"version\":1,\"photo\":[{\"codec\":\"jpeg\",\"maxWidth\":1280,"
        "\"maxHeight\":960,\"maxBytes\":1048576}],\"audio\":[{\"codec\":"
        "\"opus\",\"sampleRateHz\":16000,\"channels\":1,\"bitrateBps\":"
        "16000}]}";
    CHECK(phone_pairing_response_caps(&f, true, 0x55667788u,
                                      changed_caps) == LM_ERR_INVALID);
    CHECK(lm_protocol_state(&f.proto) == LM_PROTOCOL_STATE_TEARDOWN);
    CHECK(f.events.session_ready == 0);
}

int main(void)
{
    test_paired_session_and_traffic();
    test_pairing_flow_with_confirmation();
    test_pairing_phone_confirmation_fail_closed();
    test_pairing_refused_without_window();
    test_pairing_owner_rejects();
    test_pairing_response_rejected_and_bad_fingerprint();
    test_unpaired_phone_claims_paired();
    test_auth_signature_failure_tears_down();
    test_sealed_replay_tears_down();
    test_plaintext_replay_tears_down();
    test_plaintext_and_early_sealed_violations();
    test_session_ready_must_be_first_sealed();
    test_remote_capture_control_refused();
    test_second_session_ready_and_wrong_direction();
    test_link_down_and_reconnect_fresh_session();
    test_transport_error_and_tx_failure();
    test_timeouts();
    test_negotiated_limits_enforced();
    test_peer_disconnect_and_local_disconnect();
    test_malformed_frames_tear_down();
    test_init_validation();
    test_pairing_repeat_request();
    test_media_caps_wire();
    printf("protocol-layer (OpenSSL test backend): %d checks, %d "
           "failures\n",
           g_checks, g_failures);
    if (g_failures == 0) {
        printf("PASS\n");
        return 0;
    }
    printf("FAIL\n");
    return 1;
}

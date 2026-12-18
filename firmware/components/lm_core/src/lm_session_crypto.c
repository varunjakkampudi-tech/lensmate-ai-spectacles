#include "lm_session_crypto.h"

#include <string.h>

#include "lm_crc.h"
#include "lm_ed25519_sodium.h"

/* Domain strings are wire constants (protocol/src/session.mjs). Changing
 * any of them is a protocol version change. */
static const char k_auth_domain[] = "lensmate-auth-v2";
static const char k_pairing_code_domain[] = "lensmate-pairing-code-v1";
static const char k_aad_domain[] = "lensmate-session-frame-v2";
static const char k_hkdf_info_prefix[] = "lensmate-session-v2";
static const char k_hkdf_salt_domain[] = "lensmate-session-salt-v2";

const char *lm_session_err_name(lm_session_err_t err)
{
    switch (err) {
    case LM_SESSION_OK:
        return "OK";
    case LM_SESSION_ERR_VALIDATION:
        return "ERR_SESSION_VALIDATION";
    case LM_SESSION_ERR_STATE:
        return "ERR_SESSION_STATE";
    case LM_SESSION_ERR_AUTH_FAILED:
        return "ERR_SESSION_AUTH_FAILED";
    case LM_SESSION_ERR_REPLAY:
        return "ERR_SESSION_REPLAY";
    case LM_SESSION_ERR_WRONG_SESSION:
        return "ERR_SESSION_WRONG_SESSION";
    case LM_SESSION_ERR_EXHAUSTED:
        return "ERR_SESSION_EXHAUSTED";
    case LM_SESSION_ERR_CLOSED:
        return "ERR_SESSION_CLOSED";
    case LM_SESSION_ERR_KEY_AGREEMENT:
        return "ERR_SESSION_KEY_AGREEMENT";
    case LM_SESSION_ERR_CODEC:
        return "ERR_SESSION_CODEC";
    case LM_SESSION_ERR_NOT_SUPPORTED:
        return "ERR_SESSION_NOT_SUPPORTED";
    case LM_SESSION_ERR_CRYPTO:
        return "ERR_SESSION_CRYPTO";
    case LM_SESSION_ERR_BUFFER_TOO_SMALL:
        return "ERR_SESSION_BUFFER_TOO_SMALL";
    case LM_SESSION_ERR_INVALID_ARGUMENT:
        return "ERR_SESSION_INVALID_ARGUMENT";
    }
    return "ERR_SESSION_VALIDATION";
}

void lm_secure_zero(void *ptr, size_t len)
{
    if (ptr == NULL) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
}

static lm_session_err_t map_ops_err(lm_err_t err)
{
    switch (err) {
    case LM_OK:
        return LM_SESSION_OK;
    case LM_ERR_NOT_SUPPORTED:
        return LM_SESSION_ERR_NOT_SUPPORTED;
    case LM_ERR_AUTH_FAILED:
        return LM_SESSION_ERR_AUTH_FAILED;
    case LM_ERR_INVALID:
        return LM_SESSION_ERR_VALIDATION;
    default:
        return LM_SESSION_ERR_CRYPTO;
    }
}

static void write_u32be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t read_u32be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static bool all_zero(const uint8_t *p, size_t len)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= p[i];
    }
    return acc == 0;
}

static lm_direction_t send_direction(lm_role_t role)
{
    return role == LM_ROLE_GLASSES ? LM_DIRECTION_GLASSES_TO_PHONE
                                   : LM_DIRECTION_PHONE_TO_GLASSES;
}

static lm_direction_t receive_direction(lm_role_t role)
{
    return role == LM_ROLE_GLASSES ? LM_DIRECTION_PHONE_TO_GLASSES
                                   : LM_DIRECTION_GLASSES_TO_PHONE;
}

static const char *direction_name(lm_direction_t direction)
{
    return direction == LM_DIRECTION_GLASSES_TO_PHONE ? "glasses_to_phone"
                                                      : "phone_to_glasses";
}

static bool valid_direction(lm_direction_t direction)
{
    return direction == LM_DIRECTION_GLASSES_TO_PHONE ||
           direction == LM_DIRECTION_PHONE_TO_GLASSES;
}

/* ------------------------------------------- pure byte constructions */

lm_session_err_t lm_session_build_auth_transcript(
    const lm_auth_transcript_params_t *params,
    uint8_t out[LM_AUTH_TRANSCRIPT_BYTES])
{
    if (params == NULL || out == NULL || params->nonce == NULL ||
        params->signer_fingerprint == NULL ||
        params->peer_fingerprint == NULL ||
        params->signer_ephemeral_public == NULL ||
        params->peer_ephemeral_public == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    if (params->session_id == 0 || params->challenge_id == 0 ||
        params->expires_in_ms < 1000 || params->expires_in_ms > 60000) {
        return LM_SESSION_ERR_VALIDATION;
    }
    if (memcmp(params->signer_fingerprint, params->peer_fingerprint, 32) ==
            0 ||
        memcmp(params->signer_ephemeral_public,
               params->peer_ephemeral_public, 32) == 0) {
        return LM_SESSION_ERR_VALIDATION; /* reflection */
    }
    uint8_t *p = out;
    memcpy(p, k_auth_domain, sizeof(k_auth_domain) - 1);
    p += sizeof(k_auth_domain) - 1;
    write_u32be(p, params->session_id);
    p += 4;
    write_u32be(p, params->challenge_id);
    p += 4;
    write_u32be(p, params->expires_in_ms);
    p += 4;
    memcpy(p, params->nonce, 32);
    p += 32;
    memcpy(p, params->signer_fingerprint, 32);
    p += 32;
    memcpy(p, params->peer_fingerprint, 32);
    p += 32;
    memcpy(p, params->signer_ephemeral_public, 32);
    p += 32;
    memcpy(p, params->peer_ephemeral_public, 32);
    return LM_SESSION_OK;
}

/* Mirror of JS parseSealedHeader: refuse anything that is not a
 * well-formed sealed_frame header before it reaches the AEAD. */
static lm_session_err_t check_sealed_header(const uint8_t header[18],
                                            uint32_t *session_id_out,
                                            uint32_t *sequence_out,
                                            uint32_t *payload_len_out)
{
    if (header[0] != (uint8_t)(LM_PROTOCOL_MAGIC >> 8) ||
        header[1] != (uint8_t)LM_PROTOCOL_MAGIC ||
        header[2] != LM_PROTOCOL_VERSION ||
        header[3] != LM_MSG_SEALED_FRAME || header[4] != 0 ||
        header[5] != 0) {
        return LM_SESSION_ERR_VALIDATION;
    }
    uint32_t session_id = read_u32be(header + 6);
    uint32_t sequence = read_u32be(header + 10);
    uint32_t payload_len = read_u32be(header + 14);
    if (session_id == 0 || sequence == 0 ||
        payload_len < LM_PROTOCOL_GCM_TAG_BYTES + 1u ||
        payload_len > LM_PROTOCOL_MAX_SEALED_PLAINTEXT_BYTES +
                          LM_PROTOCOL_GCM_TAG_BYTES) {
        return LM_SESSION_ERR_VALIDATION;
    }
    *session_id_out = session_id;
    *sequence_out = sequence;
    *payload_len_out = payload_len;
    return LM_SESSION_OK;
}

lm_session_err_t lm_session_build_aad(lm_direction_t direction,
                                      const uint8_t outer_header[18],
                                      uint8_t out[LM_SESSION_AAD_BYTES])
{
    if (outer_header == NULL || out == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    if (!valid_direction(direction)) {
        return LM_SESSION_ERR_VALIDATION;
    }
    uint32_t session_id;
    uint32_t sequence;
    uint32_t payload_len;
    lm_session_err_t err = check_sealed_header(
        outer_header, &session_id, &sequence, &payload_len);
    if (err != LM_SESSION_OK) {
        return err;
    }
    memcpy(out, k_aad_domain, sizeof(k_aad_domain) - 1);
    out[sizeof(k_aad_domain) - 1] = (uint8_t)direction;
    memcpy(out + sizeof(k_aad_domain), outer_header,
           LM_PROTOCOL_HEADER_BYTES);
    return LM_SESSION_OK;
}

lm_session_err_t lm_session_build_gcm_nonce(lm_direction_t direction,
                                            uint32_t sequence,
                                            uint8_t out[12])
{
    if (out == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    if (!valid_direction(direction) || sequence == 0) {
        return LM_SESSION_ERR_VALIDATION;
    }
    memset(out, 0, 12);
    out[0] = (uint8_t)direction;
    /* sequence as u64 BE at offset 4; high word stays zero. */
    write_u32be(out + 8, sequence);
    return LM_SESSION_OK;
}

lm_session_err_t lm_session_build_hkdf_salt_input(
    uint32_t session_id, const uint8_t glasses_fingerprint[32],
    const uint8_t phone_fingerprint[32],
    const uint8_t glasses_ephemeral_public[32],
    const uint8_t phone_ephemeral_public[32],
    uint8_t out[LM_HKDF_SALT_INPUT_BYTES])
{
    if (glasses_fingerprint == NULL || phone_fingerprint == NULL ||
        glasses_ephemeral_public == NULL ||
        phone_ephemeral_public == NULL || out == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    if (session_id == 0) {
        return LM_SESSION_ERR_VALIDATION;
    }
    uint8_t *p = out;
    memcpy(p, k_hkdf_salt_domain, sizeof(k_hkdf_salt_domain) - 1);
    p += sizeof(k_hkdf_salt_domain) - 1;
    write_u32be(p, session_id);
    p += 4;
    memcpy(p, glasses_fingerprint, 32);
    p += 32;
    memcpy(p, phone_fingerprint, 32);
    p += 32;
    memcpy(p, glasses_ephemeral_public, 32);
    p += 32;
    memcpy(p, phone_ephemeral_public, 32);
    return LM_SESSION_OK;
}

lm_session_err_t lm_session_build_pairing_code_input(
    const uint8_t glasses_fingerprint[32],
    const uint8_t phone_fingerprint[32],
    const uint8_t glasses_ephemeral_public[32],
    const uint8_t phone_ephemeral_public[32],
    uint8_t out[LM_PAIRING_CODE_INPUT_BYTES])
{
    if (glasses_fingerprint == NULL || phone_fingerprint == NULL ||
        glasses_ephemeral_public == NULL ||
        phone_ephemeral_public == NULL || out == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    uint8_t *p = out;
    memcpy(p, k_pairing_code_domain, sizeof(k_pairing_code_domain) - 1);
    p += sizeof(k_pairing_code_domain) - 1;
    memcpy(p, glasses_fingerprint, 32);
    p += 32;
    memcpy(p, phone_fingerprint, 32);
    p += 32;
    memcpy(p, glasses_ephemeral_public, 32);
    p += 32;
    memcpy(p, phone_ephemeral_public, 32);
    return LM_SESSION_OK;
}

/* ---------------------------------------------- ops-backed helpers */

lm_session_err_t lm_session_fingerprint(const lm_crypto_ops_t *ops,
                                        const uint8_t public_key[32],
                                        uint8_t fingerprint_out[32])
{
    if (ops == NULL || public_key == NULL || fingerprint_out == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    if (ops->sha256 == NULL) {
        return LM_SESSION_ERR_NOT_SUPPORTED;
    }
    return map_ops_err(ops->sha256(ops->ctx, public_key, 32, fingerprint_out));
}

lm_session_err_t lm_session_pairing_code(
    const lm_crypto_ops_t *ops, const uint8_t glasses_fingerprint[32],
    const uint8_t phone_fingerprint[32],
    const uint8_t glasses_ephemeral_public[32],
    const uint8_t phone_ephemeral_public[32], char code_out[9])
{
    if (ops == NULL || code_out == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    if (ops->sha256 == NULL) {
        return LM_SESSION_ERR_NOT_SUPPORTED;
    }
    uint8_t input[LM_PAIRING_CODE_INPUT_BYTES];
    lm_session_err_t err = lm_session_build_pairing_code_input(
        glasses_fingerprint, phone_fingerprint, glasses_ephemeral_public,
        phone_ephemeral_public, input);
    if (err != LM_SESSION_OK) {
        return err;
    }
    uint8_t digest[32];
    err = map_ops_err(ops->sha256(ops->ctx, input, sizeof(input), digest));
    if (err != LM_SESSION_OK) {
        return err;
    }
    uint64_t value = 0;
    for (size_t i = 0; i < 8; i++) {
        value = (value << 8) | digest[i];
    }
    lm_secure_zero(digest, sizeof(digest));
    uint32_t code = (uint32_t)(value % 100000000u);
    for (int i = 7; i >= 0; i--) {
        code_out[i] = (char)('0' + (code % 10u));
        code /= 10u;
    }
    code_out[8] = '\0';
    return LM_SESSION_OK;
}

bool lm_session_pairing_codes_match(const char *a, const char *b)
{
    if (a == NULL || b == NULL || strlen(a) != 8 || strlen(b) != 8) {
        return false;
    }
    uint8_t diff = 0;
    bool malformed = false;
    for (size_t i = 0; i < 8; i++) {
        if (a[i] < '0' || a[i] > '9' || b[i] < '0' || b[i] > '9') {
            malformed = true;
        }
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return !malformed && diff == 0;
}

lm_session_err_t lm_session_generate_id(const lm_crypto_ops_t *ops,
                                        uint32_t *id_out)
{
    if (ops == NULL || id_out == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    if (ops->random == NULL) {
        return LM_SESSION_ERR_NOT_SUPPORTED;
    }
    for (int attempt = 0; attempt < 8; attempt++) {
        uint8_t bytes[4];
        lm_session_err_t err =
            map_ops_err(ops->random(ops->ctx, bytes, sizeof(bytes)));
        if (err != LM_SESSION_OK) {
            return err;
        }
        uint32_t id = read_u32be(bytes);
        if (id != 0) {
            *id_out = id;
            return LM_SESSION_OK;
        }
    }
    return LM_SESSION_ERR_CRYPTO; /* CSPRNG returning only zeros: broken */
}

lm_session_err_t lm_session_generate_ephemeral(
    const lm_crypto_ops_t *ops, uint8_t private_out[32],
    uint8_t public_out[32])
{
    if (ops == NULL || private_out == NULL || public_out == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    if (ops->random == NULL || ops->x25519_public_from_private == NULL) {
        return LM_SESSION_ERR_NOT_SUPPORTED;
    }
    lm_session_err_t err =
        map_ops_err(ops->random(ops->ctx, private_out, 32));
    if (err != LM_SESSION_OK) {
        lm_secure_zero(private_out, 32);
        return err;
    }
    /* The raw 32 random bytes are the X25519 private scalar input;
     * clamping is applied inside the platform X25519 (RFC 7748), the
     * same convention as the JS/node:crypto ephemeral keys. */
    err = map_ops_err(ops->x25519_public_from_private(ops->ctx, private_out,
                                                      public_out));
    if (err != LM_SESSION_OK) {
        lm_secure_zero(private_out, 32);
    }
    return err;
}

lm_session_err_t lm_session_sign_transcript(
    const lm_crypto_ops_t *ops, const uint8_t identity_seed[32],
    const lm_auth_transcript_params_t *params, uint8_t signature_out[64])
{
    if (ops == NULL || identity_seed == NULL || signature_out == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    if (ops->ed25519_sign == NULL) {
        return LM_SESSION_ERR_NOT_SUPPORTED;
    }
    uint8_t transcript[LM_AUTH_TRANSCRIPT_BYTES];
    lm_session_err_t err = lm_session_build_auth_transcript(params, transcript);
    if (err != LM_SESSION_OK) {
        return err;
    }
    return map_ops_err(ops->ed25519_sign(ops->ctx, identity_seed, transcript,
                                         sizeof(transcript), signature_out));
}

lm_session_err_t lm_session_verify_transcript(
    const lm_crypto_ops_t *ops, const uint8_t identity_public[32],
    const lm_auth_transcript_params_t *params, const uint8_t signature[64])
{
    if (ops == NULL || identity_public == NULL || signature == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    if (ops->ed25519_verify == NULL) {
        return LM_SESSION_ERR_NOT_SUPPORTED;
    }
    uint8_t transcript[LM_AUTH_TRANSCRIPT_BYTES];
    lm_session_err_t err = lm_session_build_auth_transcript(params, transcript);
    if (err != LM_SESSION_OK) {
        return err;
    }
    return map_ops_err(ops->ed25519_verify(
        ops->ctx, identity_public, transcript, sizeof(transcript), signature));
}

/* --------------------------------------------------------- session */

static bool session_ops_complete(const lm_crypto_ops_t *ops)
{
    return ops != NULL && ops->sha256 != NULL && ops->hkdf_sha256 != NULL &&
           ops->aes256_gcm_seal != NULL && ops->aes256_gcm_open != NULL &&
           ops->x25519_public_from_private != NULL &&
           ops->x25519_shared != NULL;
}

lm_session_err_t lm_session_establish(
    lm_session_t *session, const lm_session_establish_params_t *params)
{
    if (session == NULL || params == NULL ||
        params->local_ephemeral_private == NULL ||
        params->local_ephemeral_public == NULL ||
        params->peer_ephemeral_public == NULL ||
        params->local_fingerprint == NULL ||
        params->peer_fingerprint == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    memset(session, 0, sizeof(*session));
    if (params->ops == NULL) {
        return LM_SESSION_ERR_NOT_SUPPORTED;
    }
    if (!session_ops_complete(params->ops)) {
        return LM_SESSION_ERR_NOT_SUPPORTED;
    }
    if (params->role != LM_ROLE_GLASSES && params->role != LM_ROLE_PHONE) {
        return LM_SESSION_ERR_VALIDATION;
    }
    if (params->session_id == 0) {
        return LM_SESSION_ERR_VALIDATION;
    }
    uint32_t max_frames = params->max_frames == 0
                              ? LM_PROTOCOL_MAX_SESSION_FRAMES_PER_DIRECTION
                              : params->max_frames;
    if (max_frames > LM_PROTOCOL_MAX_SESSION_FRAMES_PER_DIRECTION) {
        return LM_SESSION_ERR_VALIDATION;
    }
    if (memcmp(params->local_ephemeral_public, params->peer_ephemeral_public,
               32) == 0) {
        return LM_SESSION_ERR_KEY_AGREEMENT; /* reflection */
    }
    if (memcmp(params->local_fingerprint, params->peer_fingerprint, 32) ==
        0) {
        return LM_SESSION_ERR_VALIDATION;
    }
    /* The public key we claim must match our private key, otherwise the
     * two sides derive keys over different transcripts. */
    uint8_t derived_public[32];
    lm_session_err_t err = map_ops_err(params->ops->x25519_public_from_private(
        params->ops->ctx, params->local_ephemeral_private, derived_public));
    if (err != LM_SESSION_OK) {
        return err;
    }
    if (memcmp(derived_public, params->local_ephemeral_public, 32) != 0) {
        return LM_SESSION_ERR_VALIDATION;
    }

    uint8_t shared[32];
    err = map_ops_err(params->ops->x25519_shared(
        params->ops->ctx, params->local_ephemeral_private,
        params->peer_ephemeral_public, shared));
    if (err != LM_SESSION_OK) {
        lm_secure_zero(shared, sizeof(shared));
        return err == LM_SESSION_ERR_NOT_SUPPORTED ? err
                                                    : LM_SESSION_ERR_KEY_AGREEMENT;
    }
    if (all_zero(shared, sizeof(shared))) {
        /* Low-order peer public key: never derive from a known secret. */
        lm_secure_zero(shared, sizeof(shared));
        return LM_SESSION_ERR_KEY_AGREEMENT;
    }

    bool glasses = params->role == LM_ROLE_GLASSES;
    uint8_t salt_input[LM_HKDF_SALT_INPUT_BYTES];
    err = lm_session_build_hkdf_salt_input(
        params->session_id,
        glasses ? params->local_fingerprint : params->peer_fingerprint,
        glasses ? params->peer_fingerprint : params->local_fingerprint,
        glasses ? params->local_ephemeral_public
                : params->peer_ephemeral_public,
        glasses ? params->peer_ephemeral_public
                : params->local_ephemeral_public,
        salt_input);
    uint8_t salt[32];
    if (err == LM_SESSION_OK) {
        err = map_ops_err(params->ops->sha256(params->ops->ctx, salt_input,
                                              sizeof(salt_input), salt));
    }
    if (err != LM_SESSION_OK) {
        lm_secure_zero(shared, sizeof(shared));
        lm_secure_zero(salt, sizeof(salt));
        return err;
    }

    uint8_t keys[2][32];
    const lm_direction_t directions[2] = {LM_DIRECTION_GLASSES_TO_PHONE,
                                          LM_DIRECTION_PHONE_TO_GLASSES};
    for (size_t i = 0; i < 2; i++) {
        char info[48];
        size_t info_len = 0;
        memcpy(info, k_hkdf_info_prefix, sizeof(k_hkdf_info_prefix) - 1);
        info_len += sizeof(k_hkdf_info_prefix) - 1;
        info[info_len++] = ':';
        const char *name = direction_name(directions[i]);
        size_t name_len = strlen(name);
        memcpy(info + info_len, name, name_len);
        info_len += name_len;
        err = map_ops_err(params->ops->hkdf_sha256(
            params->ops->ctx, salt, sizeof(salt), shared, sizeof(shared),
            (const uint8_t *)info, info_len, keys[i], 32));
        if (err != LM_SESSION_OK) {
            break;
        }
    }
    lm_secure_zero(shared, sizeof(shared));
    lm_secure_zero(salt, sizeof(salt));
    if (err != LM_SESSION_OK) {
        lm_secure_zero(keys, sizeof(keys));
        return err;
    }

    session->ops = params->ops;
    session->role = params->role;
    session->session_id = params->session_id;
    session->max_frames = max_frames;
    session->next_send_sequence = 1;
    lm_replay_window_init(&session->receive_window, params->session_id, true);
    memcpy(session->send_key,
           keys[send_direction(params->role) == LM_DIRECTION_GLASSES_TO_PHONE
                    ? 0
                    : 1],
           32);
    memcpy(session->receive_key,
           keys[receive_direction(params->role) ==
                        LM_DIRECTION_GLASSES_TO_PHONE
                    ? 0
                    : 1],
           32);
    lm_secure_zero(keys, sizeof(keys));
    session->established = true;
    session->closed = false;
    return LM_SESSION_OK;
}

lm_session_err_t lm_session_seal_inner(lm_session_t *session,
                                       lm_msg_type_t type, uint8_t flags,
                                       const uint8_t *payload,
                                       size_t payload_len, uint8_t *scratch,
                                       size_t scratch_cap, uint8_t *out,
                                       size_t out_cap, size_t *out_len)
{
    if (out_len != NULL) {
        *out_len = 0;
    }
    if (session == NULL || payload == NULL || scratch == NULL ||
        out == NULL || out_len == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    if (!session->established || session->closed) {
        return LM_SESSION_ERR_CLOSED;
    }
    if (!lm_codec_is_sealed_inner_type(type)) {
        return LM_SESSION_ERR_VALIDATION;
    }
    if (session->next_send_sequence > session->max_frames) {
        return LM_SESSION_ERR_EXHAUSTED;
    }
    size_t inner_len = 0;
    lm_codec_err_t codec_err = lm_codec_encode(
        type, LM_PROTOCOL_VERSION, flags, session->session_id,
        session->next_send_sequence, payload, payload_len, scratch,
        scratch_cap, &inner_len);
    if (codec_err == LM_CODEC_ERR_BUFFER_TOO_SMALL) {
        lm_secure_zero(scratch, scratch_cap);
        return LM_SESSION_ERR_BUFFER_TOO_SMALL;
    }
    if (codec_err != LM_CODEC_OK) {
        lm_secure_zero(scratch, scratch_cap);
        return LM_SESSION_ERR_VALIDATION;
    }
    if (inner_len > LM_PROTOCOL_MAX_SEALED_PLAINTEXT_BYTES) {
        lm_secure_zero(scratch, scratch_cap);
        return LM_SESSION_ERR_VALIDATION;
    }
    size_t outer_payload_len = inner_len + LM_PROTOCOL_GCM_TAG_BYTES;
    size_t outer_len = LM_PROTOCOL_FRAME_OVERHEAD_BYTES + outer_payload_len;
    if (out_cap < outer_len) {
        *out_len = outer_len;
        lm_secure_zero(scratch, scratch_cap);
        return LM_SESSION_ERR_BUFFER_TOO_SMALL;
    }

    /* Outer header, built exactly as transmitted and authenticated as
     * AAD; outer flags are 0 (semantics live on the inner frame). */
    uint8_t header[LM_PROTOCOL_HEADER_BYTES];
    header[0] = (uint8_t)(LM_PROTOCOL_MAGIC >> 8);
    header[1] = (uint8_t)LM_PROTOCOL_MAGIC;
    header[2] = LM_PROTOCOL_VERSION;
    header[3] = LM_MSG_SEALED_FRAME;
    header[4] = 0;
    header[5] = 0;
    write_u32be(header + 6, session->session_id);
    write_u32be(header + 10, session->next_send_sequence);
    write_u32be(header + 14, (uint32_t)outer_payload_len);

    uint8_t aad[LM_SESSION_AAD_BYTES];
    uint8_t nonce[12];
    lm_session_err_t err =
        lm_session_build_aad(send_direction(session->role), header, aad);
    if (err == LM_SESSION_OK) {
        err = lm_session_build_gcm_nonce(send_direction(session->role),
                                         session->next_send_sequence, nonce);
    }
    if (err == LM_SESSION_OK) {
        err = map_ops_err(session->ops->aes256_gcm_seal(
            session->ops->ctx, session->send_key, nonce, aad, sizeof(aad),
            scratch, inner_len, out + LM_PROTOCOL_HEADER_BYTES));
    }
    lm_secure_zero(scratch, scratch_cap);
    if (err != LM_SESSION_OK) {
        lm_secure_zero(out, outer_len);
        return err;
    }
    memcpy(out, header, sizeof(header));
    uint32_t crc = lm_crc32(out, outer_len - LM_PROTOCOL_CRC_BYTES);
    write_u32be(out + outer_len - LM_PROTOCOL_CRC_BYTES, crc);
    /* Consume the sequence only after successful encryption, so a
     * failure can never seal two plaintexts under one (key, nonce). */
    session->next_send_sequence++;
    *out_len = outer_len;
    return LM_SESSION_OK;
}

lm_session_err_t lm_session_open_sealed(lm_session_t *session,
                                        const uint8_t *outer_bytes,
                                        size_t outer_len, uint8_t *inner_out,
                                        size_t inner_cap,
                                        size_t *inner_len_out,
                                        lm_frame_t *inner_frame_out,
                                        lm_codec_err_t *codec_err_out,
                                        lm_replay_status_t *replay_status_out)
{
    if (inner_len_out != NULL) {
        *inner_len_out = 0;
    }
    if (codec_err_out != NULL) {
        *codec_err_out = LM_CODEC_OK;
    }
    if (session == NULL || outer_bytes == NULL || inner_out == NULL ||
        inner_len_out == NULL || inner_frame_out == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    if (!session->established || session->closed) {
        return LM_SESSION_ERR_CLOSED;
    }
    lm_frame_t outer;
    lm_codec_err_t codec_err = lm_codec_decode(outer_bytes, outer_len, &outer);
    if (codec_err != LM_CODEC_OK) {
        if (codec_err_out != NULL) {
            *codec_err_out = codec_err;
        }
        return LM_SESSION_ERR_CODEC;
    }
    if (outer.type != LM_MSG_SEALED_FRAME) {
        /* Plaintext session traffic is a protocol violation. */
        return LM_SESSION_ERR_VALIDATION;
    }
    if (outer.session_id != session->session_id) {
        return LM_SESSION_ERR_WRONG_SESSION;
    }
    if (outer.sequence > session->max_frames) {
        return LM_SESSION_ERR_EXHAUSTED;
    }
    size_t inner_len = outer.payload_len - LM_PROTOCOL_GCM_TAG_BYTES;
    if (inner_cap < inner_len) {
        *inner_len_out = inner_len;
        return LM_SESSION_ERR_BUFFER_TOO_SMALL;
    }

    uint8_t aad[LM_SESSION_AAD_BYTES];
    uint8_t nonce[12];
    lm_session_err_t err = lm_session_build_aad(
        receive_direction(session->role), outer_bytes, aad);
    if (err == LM_SESSION_OK) {
        err = lm_session_build_gcm_nonce(receive_direction(session->role),
                                         outer.sequence, nonce);
    }
    if (err == LM_SESSION_OK) {
        err = map_ops_err(session->ops->aes256_gcm_open(
            session->ops->ctx, session->receive_key, nonce, aad, sizeof(aad),
            outer.payload, outer.payload_len, inner_out));
    }
    if (err != LM_SESSION_OK) {
        lm_secure_zero(inner_out, inner_cap);
        return err == LM_SESSION_ERR_AUTH_FAILED ? err
                                                 : LM_SESSION_ERR_CRYPTO;
    }
    /* Tag verified before the replay window is consulted, so forged
     * frames cannot burn sequence slots. A replayed genuine frame
     * decrypts but is rejected and its plaintext discarded. */
    lm_replay_status_t replay =
        lm_replay_window_check(&session->receive_window, outer.sequence);
    if (replay != LM_REPLAY_ACCEPTED) {
        if (replay_status_out != NULL) {
            *replay_status_out = replay;
        }
        lm_secure_zero(inner_out, inner_cap);
        return LM_SESSION_ERR_REPLAY;
    }
    lm_frame_t inner;
    codec_err = lm_codec_decode(inner_out, inner_len, &inner);
    if (codec_err != LM_CODEC_OK) {
        if (codec_err_out != NULL) {
            *codec_err_out = codec_err;
        }
        lm_secure_zero(inner_out, inner_cap);
        return LM_SESSION_ERR_CODEC;
    }
    if (inner.version != LM_PROTOCOL_VERSION ||
        !lm_codec_is_sealed_inner_type(inner.type) ||
        inner.sequence != outer.sequence) {
        lm_secure_zero(inner_out, inner_cap);
        return LM_SESSION_ERR_VALIDATION;
    }
    if (inner.session_id != outer.session_id) {
        lm_secure_zero(inner_out, inner_cap);
        return LM_SESSION_ERR_WRONG_SESSION;
    }
    *inner_frame_out = inner;
    *inner_len_out = inner_len;
    return LM_SESSION_OK;
}

void lm_session_close(lm_session_t *session)
{
    if (session == NULL) {
        return;
    }
    lm_secure_zero(session->send_key, sizeof(session->send_key));
    lm_secure_zero(session->receive_key, sizeof(session->receive_key));
    session->closed = true;
    session->established = false;
}

/* ------------------------------------------------------- handshake */

static lm_session_err_t handshake_abort_with(lm_handshake_t *handshake,
                                             lm_session_err_t err)
{
    lm_handshake_abort(handshake);
    return err;
}

static lm_session_err_t handshake_require_pending(lm_handshake_t *handshake)
{
    return handshake->state == LM_HANDSHAKE_PENDING ? LM_SESSION_OK
                                                    : LM_SESSION_ERR_STATE;
}

/* Pin the peer ephemeral key on first sight; a later change or a
 * reflection of our own key aborts the attempt (fail closed). */
static lm_session_err_t handshake_pin_peer_ephemeral(
    lm_handshake_t *handshake, const uint8_t peer_ephemeral_public[32])
{
    if (memcmp(peer_ephemeral_public, handshake->local_ephemeral_public,
               32) == 0) {
        return handshake_abort_with(handshake, LM_SESSION_ERR_AUTH_FAILED);
    }
    if (handshake->peer_ephemeral_pinned &&
        memcmp(peer_ephemeral_public, handshake->peer_ephemeral_public,
               32) != 0) {
        return handshake_abort_with(handshake, LM_SESSION_ERR_AUTH_FAILED);
    }
    memcpy(handshake->peer_ephemeral_public, peer_ephemeral_public, 32);
    handshake->peer_ephemeral_pinned = true;
    return LM_SESSION_OK;
}

lm_session_err_t lm_handshake_begin(
    lm_handshake_t *handshake, const lm_handshake_begin_params_t *params)
{
    if (handshake == NULL || params == NULL ||
        params->local_identity_public == NULL ||
        params->peer_identity_public == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    memset(handshake, 0, sizeof(*handshake));
    handshake->state = LM_HANDSHAKE_ABORTED;
    if (params->ops == NULL) {
        return LM_SESSION_ERR_NOT_SUPPORTED;
    }
    if (params->role != LM_ROLE_GLASSES && params->role != LM_ROLE_PHONE) {
        return LM_SESSION_ERR_VALIDATION;
    }
    if (params->session_id == 0) {
        return LM_SESSION_ERR_VALIDATION;
    }
    if (memcmp(params->local_identity_public, params->peer_identity_public,
               32) == 0) {
        return LM_SESSION_ERR_VALIDATION;
    }
    handshake->ops = params->ops;
    handshake->role = params->role;
    handshake->session_id = params->session_id;
    memcpy(handshake->peer_identity_public, params->peer_identity_public, 32);

    /* Fingerprints are derived from the keys themselves, never trusted
     * from caller-supplied strings. */
    lm_session_err_t err = lm_session_fingerprint(
        params->ops, params->local_identity_public,
        handshake->local_fingerprint);
    if (err == LM_SESSION_OK) {
        err = lm_session_fingerprint(params->ops,
                                     params->peer_identity_public,
                                     handshake->peer_fingerprint);
    }
    if (err != LM_SESSION_OK) {
        return err;
    }
    if (params->expected_peer_fingerprint != NULL &&
        memcmp(params->expected_peer_fingerprint,
               handshake->peer_fingerprint, 32) != 0) {
        return LM_SESSION_ERR_AUTH_FAILED; /* abort pairing */
    }
    err = lm_session_generate_ephemeral(
        params->ops, handshake->local_ephemeral_private,
        handshake->local_ephemeral_public);
    if (err != LM_SESSION_OK) {
        lm_secure_zero(handshake->local_ephemeral_private,
                       sizeof(handshake->local_ephemeral_private));
        return err;
    }
    handshake->state = LM_HANDSHAKE_PENDING;
    return LM_SESSION_OK;
}

lm_session_err_t lm_handshake_create_challenge(
    lm_handshake_t *handshake, uint32_t expires_in_ms,
    lm_auth_challenge_params_t *challenge_out)
{
    if (handshake == NULL || challenge_out == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    lm_session_err_t err = handshake_require_pending(handshake);
    if (err != LM_SESSION_OK) {
        return err;
    }
    if (handshake->challenge_outstanding || handshake->peer_authenticated) {
        return LM_SESSION_ERR_STATE;
    }
    if (expires_in_ms < 1000 || expires_in_ms > 60000) {
        return LM_SESSION_ERR_VALIDATION;
    }
    if (handshake->ops->random == NULL) {
        return LM_SESSION_ERR_NOT_SUPPORTED;
    }
    lm_auth_challenge_params_t challenge;
    err = lm_session_generate_id(handshake->ops, &challenge.challenge_id);
    if (err == LM_SESSION_OK) {
        err = map_ops_err(handshake->ops->random(
            handshake->ops->ctx, challenge.nonce, sizeof(challenge.nonce)));
    }
    if (err != LM_SESSION_OK) {
        return err;
    }
    challenge.expires_in_ms = expires_in_ms;
    memcpy(challenge.ephemeral_public, handshake->local_ephemeral_public, 32);
    handshake->outstanding_challenge = challenge;
    handshake->challenge_outstanding = true;
    *challenge_out = challenge;
    return LM_SESSION_OK;
}

lm_session_err_t lm_handshake_respond(
    lm_handshake_t *handshake, const uint8_t local_identity_seed[32],
    const lm_auth_challenge_params_t *peer_challenge,
    lm_auth_response_params_t *response_out)
{
    if (handshake == NULL || local_identity_seed == NULL ||
        peer_challenge == NULL || response_out == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    lm_session_err_t err = handshake_require_pending(handshake);
    if (err != LM_SESSION_OK) {
        return err;
    }
    if (peer_challenge->challenge_id == 0 ||
        peer_challenge->expires_in_ms < 1000 ||
        peer_challenge->expires_in_ms > 60000) {
        return handshake_abort_with(handshake, LM_SESSION_ERR_VALIDATION);
    }
    if (handshake->challenge_outstanding &&
        peer_challenge->challenge_id ==
            handshake->outstanding_challenge.challenge_id &&
        memcmp(peer_challenge->nonce, handshake->outstanding_challenge.nonce,
               sizeof(peer_challenge->nonce)) == 0) {
        return handshake_abort_with(handshake,
                                    LM_SESSION_ERR_AUTH_FAILED); /* reflected */
    }
    if (handshake->responded) {
        /* One response per attempt; a second challenge is a replay or a
         * restart that must use a fresh attempt. Stricter than the JS
         * set-of-ids, deliberately fail-closed on firmware. */
        return handshake_abort_with(handshake, LM_SESSION_ERR_AUTH_FAILED);
    }
    err = handshake_pin_peer_ephemeral(handshake,
                                       peer_challenge->ephemeral_public);
    if (err != LM_SESSION_OK) {
        return err;
    }
    lm_auth_transcript_params_t transcript = {
        .session_id = handshake->session_id,
        .challenge_id = peer_challenge->challenge_id,
        .expires_in_ms = peer_challenge->expires_in_ms,
        .nonce = peer_challenge->nonce,
        .signer_fingerprint = handshake->local_fingerprint,
        .peer_fingerprint = handshake->peer_fingerprint,
        .signer_ephemeral_public = handshake->local_ephemeral_public,
        .peer_ephemeral_public = handshake->peer_ephemeral_public,
    };
    err = lm_session_sign_transcript(handshake->ops, local_identity_seed,
                                     &transcript, response_out->signature);
    if (err != LM_SESSION_OK) {
        return handshake_abort_with(handshake, err);
    }
    response_out->challenge_id = peer_challenge->challenge_id;
    memcpy(response_out->ephemeral_public, handshake->local_ephemeral_public,
           32);
    handshake->responded = true;
    handshake->responded_challenge_id = peer_challenge->challenge_id;
    return LM_SESSION_OK;
}

lm_session_err_t lm_handshake_verify_response(
    lm_handshake_t *handshake,
    const lm_auth_response_params_t *peer_response)
{
    if (handshake == NULL || peer_response == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    lm_session_err_t err = handshake_require_pending(handshake);
    if (err != LM_SESSION_OK) {
        return err;
    }
    if (!handshake->challenge_outstanding) {
        return LM_SESSION_ERR_STATE;
    }
    lm_auth_challenge_params_t challenge = handshake->outstanding_challenge;
    handshake->challenge_outstanding = false; /* single-use, pass or fail */
    if (peer_response->challenge_id != challenge.challenge_id) {
        return handshake_abort_with(handshake, LM_SESSION_ERR_AUTH_FAILED);
    }
    err = handshake_pin_peer_ephemeral(handshake,
                                       peer_response->ephemeral_public);
    if (err != LM_SESSION_OK) {
        return err;
    }
    lm_auth_transcript_params_t transcript = {
        .session_id = handshake->session_id,
        .challenge_id = challenge.challenge_id,
        .expires_in_ms = challenge.expires_in_ms,
        .nonce = challenge.nonce,
        .signer_fingerprint = handshake->peer_fingerprint,
        .peer_fingerprint = handshake->local_fingerprint,
        .signer_ephemeral_public = handshake->peer_ephemeral_public,
        .peer_ephemeral_public = handshake->local_ephemeral_public,
    };
    err = lm_session_verify_transcript(handshake->ops,
                                       handshake->peer_identity_public,
                                       &transcript, peer_response->signature);
    if (err != LM_SESSION_OK) {
        return handshake_abort_with(handshake, err);
    }
    handshake->peer_authenticated = true;
    return LM_SESSION_OK;
}

lm_session_err_t lm_handshake_pairing_code(
    lm_handshake_t *handshake, const uint8_t *peer_ephemeral_public,
    char code_out[9])
{
    if (handshake == NULL || code_out == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    lm_session_err_t err = handshake_require_pending(handshake);
    if (err != LM_SESSION_OK) {
        return err;
    }
    if (peer_ephemeral_public != NULL) {
        err = handshake_pin_peer_ephemeral(handshake, peer_ephemeral_public);
        if (err != LM_SESSION_OK) {
            return err;
        }
    }
    if (!handshake->peer_ephemeral_pinned) {
        return LM_SESSION_ERR_VALIDATION;
    }
    bool glasses = handshake->role == LM_ROLE_GLASSES;
    return lm_session_pairing_code(
        handshake->ops,
        glasses ? handshake->local_fingerprint : handshake->peer_fingerprint,
        glasses ? handshake->peer_fingerprint : handshake->local_fingerprint,
        glasses ? handshake->local_ephemeral_public
                : handshake->peer_ephemeral_public,
        glasses ? handshake->peer_ephemeral_public
                : handshake->local_ephemeral_public,
        code_out);
}

lm_session_err_t lm_handshake_complete(lm_handshake_t *handshake,
                                       uint32_t max_frames,
                                       lm_session_t *session_out)
{
    if (handshake == NULL || session_out == NULL) {
        return LM_SESSION_ERR_INVALID_ARGUMENT;
    }
    lm_session_err_t err = handshake_require_pending(handshake);
    if (err != LM_SESSION_OK) {
        return err;
    }
    if (!handshake->peer_authenticated || !handshake->responded) {
        return handshake_abort_with(handshake, LM_SESSION_ERR_STATE);
    }
    lm_session_establish_params_t params = {
        .ops = handshake->ops,
        .role = handshake->role,
        .session_id = handshake->session_id,
        .local_ephemeral_private = handshake->local_ephemeral_private,
        .local_ephemeral_public = handshake->local_ephemeral_public,
        .peer_ephemeral_public = handshake->peer_ephemeral_public,
        .local_fingerprint = handshake->local_fingerprint,
        .peer_fingerprint = handshake->peer_fingerprint,
        .max_frames = max_frames,
    };
    err = lm_session_establish(session_out, &params);
    /* Single-use: the ephemeral private key is discarded whether this
     * succeeded or failed. */
    lm_secure_zero(handshake->local_ephemeral_private,
                   sizeof(handshake->local_ephemeral_private));
    handshake->state =
        err == LM_SESSION_OK ? LM_HANDSHAKE_COMPLETED : LM_HANDSHAKE_ABORTED;
    return err;
}

void lm_handshake_abort(lm_handshake_t *handshake)
{
    if (handshake == NULL) {
        return;
    }
    if (handshake->state == LM_HANDSHAKE_PENDING) {
        handshake->state = LM_HANDSHAKE_ABORTED;
    }
    handshake->challenge_outstanding = false;
    lm_secure_zero(handshake->local_ephemeral_private,
                   sizeof(handshake->local_ephemeral_private));
}

/* -------------------------------------------------- platform backend */
/*
 * ESP_PLATFORM: ESP-IDF/mbedTLS PSA Crypto + libsodium Ed25519.
 * Standard primitives only; nothing hand-rolled or vendored. mbedTLS
 * provides SHA-256, HKDF-SHA256, AES-256-GCM, X25519 (Montgomery
 * ECDH) and a CSPRNG seeded from the ESP32-S3 hardware RNG by
 * ESP-IDF. It does NOT provide Ed25519, so that one primitive binds
 * to libsodium (espressif/libsodium managed component, pinned in
 * idf_component.yml; docs/ed25519-decision.md) through
 * lm_ed25519_sodium.c. Libsodium is used for deterministic
 * sign/verify only -- never its RNG. If the component is absent from
 * the build, those two ops fail closed with LM_ERR_NOT_SUPPORTED and
 * the handshake cannot complete. Do not substitute another signature
 * scheme: the protocol fixes Ed25519.
 *
 * Host: no platform backend. lm_crypto_platform_ops() returns NULL and
 * callers must inject ops (host tests use an OpenSSL backend that lives
 * in firmware/host-tests/ and is never linked into firmware).
 *
 * TODO(idf-build): this block is compile-unverified until the first
 * ESP-IDF build (firmware/scripts/build-idf.sh). PSA algorithm/config
 * availability (CONFIG_MBEDTLS_PSA_CRYPTO_C and friends) must be
 * confirmed there, then on hardware with the vectors in host-tests/.
 */
#ifdef ESP_PLATFORM

#include "psa/crypto.h"

static lm_err_t psa_map(psa_status_t status)
{
    if (status == PSA_SUCCESS) {
        return LM_OK;
    }
    if (status == PSA_ERROR_INVALID_SIGNATURE) {
        return LM_ERR_AUTH_FAILED;
    }
    if (status == PSA_ERROR_NOT_SUPPORTED) {
        return LM_ERR_NOT_SUPPORTED;
    }
    return LM_ERR_HW;
}

static lm_err_t esp_sha256(void *ctx, const uint8_t *data, size_t len,
                           uint8_t out[32])
{
    (void)ctx;
    size_t out_len = 0;
    return psa_map(psa_hash_compute(PSA_ALG_SHA_256, data, len, out, 32,
                                    &out_len));
}

static lm_err_t esp_hkdf_sha256(void *ctx, const uint8_t *salt,
                                size_t salt_len, const uint8_t *ikm,
                                size_t ikm_len, const uint8_t *info,
                                size_t info_len, uint8_t *out, size_t out_len)
{
    (void)ctx;
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_status_t status =
        psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256));
    if (status == PSA_SUCCESS) {
        status = psa_key_derivation_input_bytes(
            &op, PSA_KEY_DERIVATION_INPUT_SALT, salt, salt_len);
    }
    if (status == PSA_SUCCESS) {
        status = psa_key_derivation_input_bytes(
            &op, PSA_KEY_DERIVATION_INPUT_SECRET, ikm, ikm_len);
    }
    if (status == PSA_SUCCESS) {
        status = psa_key_derivation_input_bytes(
            &op, PSA_KEY_DERIVATION_INPUT_INFO, info, info_len);
    }
    if (status == PSA_SUCCESS) {
        status = psa_key_derivation_output_bytes(&op, out, out_len);
    }
    psa_key_derivation_abort(&op);
    return psa_map(status);
}

static lm_err_t esp_import_aes_key(const uint8_t key[32],
                                   psa_key_usage_t usage,
                                   psa_key_id_t *key_id_out)
{
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attrs, 256);
    psa_set_key_usage_flags(&attrs, usage);
    psa_set_key_algorithm(&attrs, PSA_ALG_GCM);
    psa_status_t status = psa_import_key(&attrs, key, 32, key_id_out);
    psa_reset_key_attributes(&attrs);
    return psa_map(status);
}

static lm_err_t esp_aes256_gcm_seal(void *ctx, const uint8_t key[32],
                                    const uint8_t nonce[12],
                                    const uint8_t *aad, size_t aad_len,
                                    const uint8_t *plaintext,
                                    size_t plaintext_len,
                                    uint8_t *ciphertext_and_tag_out)
{
    (void)ctx;
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    lm_err_t err = esp_import_aes_key(key, PSA_KEY_USAGE_ENCRYPT, &key_id);
    if (err != LM_OK) {
        return err;
    }
    size_t out_len = 0;
    psa_status_t status = psa_aead_encrypt(
        key_id, PSA_ALG_GCM, nonce, 12, aad, aad_len, plaintext,
        plaintext_len, ciphertext_and_tag_out, plaintext_len + 16, &out_len);
    psa_destroy_key(key_id);
    if (status == PSA_SUCCESS && out_len != plaintext_len + 16) {
        return LM_ERR_HW;
    }
    return psa_map(status);
}

static lm_err_t esp_aes256_gcm_open(void *ctx, const uint8_t key[32],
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
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    lm_err_t err = esp_import_aes_key(key, PSA_KEY_USAGE_DECRYPT, &key_id);
    if (err != LM_OK) {
        return err;
    }
    size_t out_len = 0;
    psa_status_t status = psa_aead_decrypt(
        key_id, PSA_ALG_GCM, nonce, 12, aad, aad_len, ciphertext_and_tag,
        ciphertext_and_tag_len, plaintext_out, ciphertext_and_tag_len - 16,
        &out_len);
    psa_destroy_key(key_id);
    if (status == PSA_SUCCESS && out_len != ciphertext_and_tag_len - 16) {
        return LM_ERR_HW;
    }
    return psa_map(status);
}

static lm_err_t esp_import_x25519_private(const uint8_t private_key[32],
                                          psa_key_id_t *key_id_out)
{
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs,
                     PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
    psa_set_key_bits(&attrs, 255);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attrs, PSA_ALG_ECDH);
    psa_status_t status =
        psa_import_key(&attrs, private_key, 32, key_id_out);
    psa_reset_key_attributes(&attrs);
    return psa_map(status);
}

static lm_err_t esp_x25519_public_from_private(void *ctx,
                                               const uint8_t private_key[32],
                                               uint8_t public_out[32])
{
    (void)ctx;
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    lm_err_t err = esp_import_x25519_private(private_key, &key_id);
    if (err != LM_OK) {
        return err;
    }
    size_t out_len = 0;
    psa_status_t status =
        psa_export_public_key(key_id, public_out, 32, &out_len);
    psa_destroy_key(key_id);
    if (status == PSA_SUCCESS && out_len != 32) {
        return LM_ERR_HW;
    }
    return psa_map(status);
}

static lm_err_t esp_x25519_shared(void *ctx, const uint8_t private_key[32],
                                  const uint8_t peer_public[32],
                                  uint8_t shared_out[32])
{
    (void)ctx;
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    lm_err_t err = esp_import_x25519_private(private_key, &key_id);
    if (err != LM_OK) {
        return err;
    }
    size_t out_len = 0;
    psa_status_t status = psa_raw_key_agreement(
        PSA_ALG_ECDH, key_id, peer_public, 32, shared_out, 32, &out_len);
    psa_destroy_key(key_id);
    if (status == PSA_SUCCESS && out_len != 32) {
        return LM_ERR_HW;
    }
    return psa_map(status);
}

static lm_err_t esp_ed25519_sign(void *ctx, const uint8_t seed[32],
                                 const uint8_t *message, size_t message_len,
                                 uint8_t signature_out[64])
{
    (void)ctx;
    return lm_ed25519_sodium_sign(seed, message, message_len, signature_out);
}

static lm_err_t esp_ed25519_verify(void *ctx, const uint8_t public_key[32],
                                   const uint8_t *message, size_t message_len,
                                   const uint8_t signature[64])
{
    (void)ctx;
    return lm_ed25519_sodium_verify(public_key, message, message_len,
                                    signature);
}

static lm_err_t esp_random(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    return psa_map(psa_generate_random(out, len));
}

static const lm_crypto_ops_t k_platform_ops = {
    .ctx = NULL,
    .sha256 = esp_sha256,
    .hkdf_sha256 = esp_hkdf_sha256,
    .aes256_gcm_seal = esp_aes256_gcm_seal,
    .aes256_gcm_open = esp_aes256_gcm_open,
    .x25519_public_from_private = esp_x25519_public_from_private,
    .x25519_shared = esp_x25519_shared,
    .ed25519_sign = esp_ed25519_sign,
    .ed25519_verify = esp_ed25519_verify,
    .random = esp_random,
};

const lm_crypto_ops_t *lm_crypto_platform_ops(void)
{
    return &k_platform_ops;
}

lm_err_t lm_crypto_platform_init(void)
{
    lm_err_t err = psa_map(psa_crypto_init());
    if (err != LM_OK) {
        return err;
    }
    /* Absent libsodium is not an init failure: PSA ops still work and
     * Ed25519 fails closed per-op. A present-but-broken libsodium is. */
    err = lm_ed25519_sodium_init();
    return err == LM_ERR_NOT_SUPPORTED ? LM_OK : err;
}

bool lm_crypto_platform_ed25519_available(void)
{
    return lm_ed25519_sodium_available();
}

lm_err_t lm_crypto_platform_ed25519_public_from_seed(
    const uint8_t seed[32], uint8_t public_out[32])
{
    return lm_ed25519_sodium_public_from_seed(seed, public_out);
}

#else /* host: no production backend, fail closed */

const lm_crypto_ops_t *lm_crypto_platform_ops(void)
{
    return NULL;
}

lm_err_t lm_crypto_platform_init(void)
{
    return LM_ERR_NOT_SUPPORTED;
}

bool lm_crypto_platform_ed25519_available(void)
{
    return false;
}

lm_err_t lm_crypto_platform_ed25519_public_from_seed(
    const uint8_t seed[32], uint8_t public_out[32])
{
    (void)seed;
    (void)public_out;
    return LM_ERR_NOT_SUPPORTED;
}

#endif /* ESP_PLATFORM */

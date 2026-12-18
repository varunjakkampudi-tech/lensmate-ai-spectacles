#ifndef LM_SESSION_CRYPTO_H
#define LM_SESSION_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "lm_codec.h"
#include "lm_err.h"
#include "protocol_consts.h"

/*
 * LensMate protocol v2 session crypto boundary (C port).
 *
 * Mirrors protocol/src/session.mjs + wire.mjs constructions exactly:
 * Ed25519 identity signatures over the signed-ephemeral auth transcript,
 * X25519 ephemeral agreement, HKDF-SHA256 directional AES-256-GCM keys,
 * deterministic counter nonces, header-bound AAD, replay window, and the
 * 2^20-frame per-direction cap. Byte equality with the JS implementation
 * is pinned by firmware/host-tests/vectors/ (deterministic test-only
 * keys; the host test backend is OpenSSL and exists only in host-tests/).
 *
 * No cryptography is implemented in this module. Every primitive goes
 * through lm_crypto_ops_t, a vtable the platform supplies:
 *  - ESP_PLATFORM: lm_crypto_platform_ops() binds ESP-IDF/mbedTLS PSA
 *    Crypto (SHA-256, HKDF-SHA256, AES-256-GCM, X25519, CSPRNG) plus
 *    libsodium for Ed25519 only (mbedTLS has none; decision and
 *    evidence in docs/ed25519-decision.md). If the
 *    espressif/libsodium managed component is absent from the build,
 *    ed25519_sign/verify fail closed with LM_ERR_NOT_SUPPORTED and
 *    the handshake cannot complete -- never a fallback scheme.
 *  - Host: lm_crypto_platform_ops() returns NULL. There is no host
 *    production backend; host tests inject their own ops.
 *
 * Key-material rules: private keys and session keys are never logged,
 * transmitted, or persisted by this module. Identity private-key storage
 * (secure element / NVS encryption / flash encryption) is a separate,
 * still-open decision; callers pass the 32-byte Ed25519 seed in only to
 * sign and zeroize their copy afterwards. Ephemeral private keys are
 * single-attempt and zeroized on complete/abort. Session keys live in
 * lm_session_t and are zeroized by lm_session_close(). Any error from
 * open/handshake verification is fatal to the attempt/session: stop
 * capture and speech, close, drop the connection, re-authenticate with
 * a fresh sessionId and fresh ephemeral keys. Never fall back to
 * plaintext session traffic or to the phone speaker.
 */

typedef enum {
    LM_SESSION_OK = 0,
    LM_SESSION_ERR_VALIDATION,      /* ERR_SESSION_VALIDATION */
    LM_SESSION_ERR_STATE,           /* ERR_SESSION_STATE */
    LM_SESSION_ERR_AUTH_FAILED,     /* ERR_SESSION_AUTH_FAILED */
    LM_SESSION_ERR_REPLAY,          /* ERR_SESSION_REPLAY */
    LM_SESSION_ERR_WRONG_SESSION,   /* ERR_SESSION_WRONG_SESSION */
    LM_SESSION_ERR_EXHAUSTED,       /* ERR_SESSION_EXHAUSTED */
    LM_SESSION_ERR_CLOSED,          /* ERR_SESSION_CLOSED */
    LM_SESSION_ERR_KEY_AGREEMENT,   /* ERR_SESSION_KEY_AGREEMENT */
    LM_SESSION_ERR_CODEC,           /* framing error; see codec_err out */
    LM_SESSION_ERR_NOT_SUPPORTED,   /* C-only: primitive unavailable */
    LM_SESSION_ERR_CRYPTO,          /* C-only: platform primitive failed */
    LM_SESSION_ERR_BUFFER_TOO_SMALL,/* C-only */
    LM_SESSION_ERR_INVALID_ARGUMENT /* C-only: NULL pointer */
} lm_session_err_t;

const char *lm_session_err_name(lm_session_err_t err);

typedef enum {
    LM_ROLE_GLASSES = 0,
    LM_ROLE_PHONE = 1
} lm_role_t;

/* Direction codes are wire constants (nonce + AAD); never renumber. */
typedef enum {
    LM_DIRECTION_GLASSES_TO_PHONE = 1,
    LM_DIRECTION_PHONE_TO_GLASSES = 2
} lm_direction_t;

/* Best-effort secure zeroization (volatile writes, not elided). */
void lm_secure_zero(void *ptr, size_t len);

/* ------------------------------------------------------ primitive ops */

/*
 * Platform crypto primitives. All functions return LM_OK on success.
 * aes256_gcm_open and ed25519_verify return LM_ERR_AUTH_FAILED on tag /
 * signature failure (generic: no oracle distinguishing causes) and other
 * lm_err_t values for platform failures. Buffers may not overlap except
 * where a backend explicitly allows it; this module never overlaps them.
 * A NULL function pointer means "not available" and fails closed with
 * LM_SESSION_ERR_NOT_SUPPORTED at the call site.
 */
typedef struct {
    void *ctx;
    lm_err_t (*sha256)(void *ctx, const uint8_t *data, size_t len,
                       uint8_t out[32]);
    lm_err_t (*hkdf_sha256)(void *ctx, const uint8_t *salt, size_t salt_len,
                            const uint8_t *ikm, size_t ikm_len,
                            const uint8_t *info, size_t info_len,
                            uint8_t *out, size_t out_len);
    /* Sealed output/input is ciphertext || 16-byte tag, contiguous,
     * exactly as carried in the sealed_frame payload. */
    lm_err_t (*aes256_gcm_seal)(void *ctx, const uint8_t key[32],
                                const uint8_t nonce[12], const uint8_t *aad,
                                size_t aad_len, const uint8_t *plaintext,
                                size_t plaintext_len,
                                uint8_t *ciphertext_and_tag_out);
    lm_err_t (*aes256_gcm_open)(void *ctx, const uint8_t key[32],
                                const uint8_t nonce[12], const uint8_t *aad,
                                size_t aad_len,
                                const uint8_t *ciphertext_and_tag,
                                size_t ciphertext_and_tag_len,
                                uint8_t *plaintext_out);
    lm_err_t (*x25519_public_from_private)(void *ctx,
                                           const uint8_t private_key[32],
                                           uint8_t public_out[32]);
    lm_err_t (*x25519_shared)(void *ctx, const uint8_t private_key[32],
                              const uint8_t peer_public[32],
                              uint8_t shared_out[32]);
    /* Ed25519 private key is the 32-byte seed (RFC 8032). */
    lm_err_t (*ed25519_sign)(void *ctx, const uint8_t seed[32],
                             const uint8_t *message, size_t message_len,
                             uint8_t signature_out[64]);
    lm_err_t (*ed25519_verify)(void *ctx, const uint8_t public_key[32],
                               const uint8_t *message, size_t message_len,
                               const uint8_t signature[64]);
    /* CSPRNG. Must fail rather than return predictable bytes. */
    lm_err_t (*random)(void *ctx, uint8_t *out, size_t len);
} lm_crypto_ops_t;

/* Platform ops: ESP-IDF/mbedTLS PSA + libsodium Ed25519 under
 * ESP_PLATFORM, NULL on host. */
const lm_crypto_ops_t *lm_crypto_platform_ops(void);
/* One-time platform crypto initialisation (PSA + sodium_init on
 * ESP-IDF). Call before using lm_crypto_platform_ops().
 * LM_ERR_NOT_SUPPORTED on host. On ESP-IDF this still returns LM_OK
 * when libsodium is absent (PSA primitives work); check
 * lm_crypto_platform_ed25519_available() before pairing, and note the
 * handshake fails closed either way. A libsodium initialisation
 * failure is LM_ERR_HW. */
lm_err_t lm_crypto_platform_init(void);
/* True only when this build can actually sign/verify Ed25519
 * (ESP_PLATFORM with the libsodium component linked). False on host
 * and in component-less ESP builds. */
bool lm_crypto_platform_ed25519_available(void);
/* Derive the Ed25519 public key from a seed for identity
 * provisioning (lm_provisioning.h). LM_ERR_NOT_SUPPORTED when
 * libsodium is absent; never a fallback derivation. */
lm_err_t lm_crypto_platform_ed25519_public_from_seed(
    const uint8_t seed[32], uint8_t public_out[32]);

/* ------------------------------------------- pure byte constructions */
/* These build the exact byte strings the JS implementation signs,
 * hashes, or authenticates. They need no primitives and are host-tested
 * against the JS vectors directly. */

#define LM_AUTH_TRANSCRIPT_BYTES 188u
#define LM_SESSION_AAD_BYTES 44u
#define LM_HKDF_SALT_INPUT_BYTES 156u
#define LM_PAIRING_CODE_INPUT_BYTES 152u

typedef struct {
    uint32_t session_id;
    uint32_t challenge_id;
    uint32_t expires_in_ms; /* 1000..60000 */
    const uint8_t *nonce;   /* 32 bytes */
    const uint8_t *signer_fingerprint;    /* 32 bytes */
    const uint8_t *peer_fingerprint;      /* 32 bytes, != signer */
    const uint8_t *signer_ephemeral_public; /* 32 bytes */
    const uint8_t *peer_ephemeral_public;   /* 32 bytes, != signer */
} lm_auth_transcript_params_t;

/* "lensmate-auth-v2" || sessionId || challengeId || expiresInMs (u32 BE)
 * || nonce || signerFingerprint || peerFingerprint ||
 * signerEphemeralPublic || peerEphemeralPublic. */
lm_session_err_t lm_session_build_auth_transcript(
    const lm_auth_transcript_params_t *params,
    uint8_t out[LM_AUTH_TRANSCRIPT_BYTES]);

/* "lensmate-session-frame-v2" || directionCode(u8) || outerHeader(18).
 * The header must be a well-formed sealed_frame header (checked here,
 * mirroring JS parseSealedHeader). */
lm_session_err_t lm_session_build_aad(lm_direction_t direction,
                                      const uint8_t outer_header[18],
                                      uint8_t out[LM_SESSION_AAD_BYTES]);

/* directionCode(u8) || 0x000000 || sequence(u64 BE). Uniqueness rests on
 * per-direction keys, fresh ephemerals per session, and the send counter
 * never resetting or wrapping inside a session (enforced below). */
lm_session_err_t lm_session_build_gcm_nonce(lm_direction_t direction,
                                            uint32_t sequence,
                                            uint8_t out[12]);

/* HKDF salt input: "lensmate-session-salt-v2" || sessionId(u32 BE) ||
 * glassesFingerprint || phoneFingerprint || glassesEphemeralPublic ||
 * phoneEphemeralPublic (fixed glasses-then-phone order). The salt is
 * SHA-256 of this; info is "lensmate-session-v2:" || direction name. */
lm_session_err_t lm_session_build_hkdf_salt_input(
    uint32_t session_id, const uint8_t glasses_fingerprint[32],
    const uint8_t phone_fingerprint[32],
    const uint8_t glasses_ephemeral_public[32],
    const uint8_t phone_ephemeral_public[32],
    uint8_t out[LM_HKDF_SALT_INPUT_BYTES]);

/* Pairing-code hash input: "lensmate-pairing-code-v1" ||
 * glassesFingerprint || phoneFingerprint || glassesEphemeralPublic ||
 * phoneEphemeralPublic. */
lm_session_err_t lm_session_build_pairing_code_input(
    const uint8_t glasses_fingerprint[32],
    const uint8_t phone_fingerprint[32],
    const uint8_t glasses_ephemeral_public[32],
    const uint8_t phone_ephemeral_public[32],
    uint8_t out[LM_PAIRING_CODE_INPUT_BYTES]);

/* ---------------------------------------------- ops-backed helpers */

/* SHA-256 fingerprint of a 32-byte identity public key. */
lm_session_err_t lm_session_fingerprint(const lm_crypto_ops_t *ops,
                                        const uint8_t public_key[32],
                                        uint8_t fingerprint_out[32]);

/* 8-digit pairing confirmation code (zero-padded, NUL-terminated) from
 * SHA-256 of the pairing-code input, first 8 bytes BE mod 10^8. The
 * code is public; it only helps if the owner compares it on both
 * devices and aborts on mismatch. */
lm_session_err_t lm_session_pairing_code(
    const lm_crypto_ops_t *ops, const uint8_t glasses_fingerprint[32],
    const uint8_t phone_fingerprint[32],
    const uint8_t glasses_ephemeral_public[32],
    const uint8_t phone_ephemeral_public[32], char code_out[9]);

/* Constant-time pairing-code comparison. Malformed codes never match. */
bool lm_session_pairing_codes_match(const char *a, const char *b);

/* Fresh non-zero unpredictable u32 (sessionId / challengeId) via ops
 * CSPRNG. Retries a bounded number of times on a zero draw. */
lm_session_err_t lm_session_generate_id(const lm_crypto_ops_t *ops,
                                        uint32_t *id_out);

/* Fresh X25519 ephemeral pair for one attempt. Never reuse across
 * sessions or peers; zeroize the private key after establish/abort.
 * Prefer the handshake API, which keeps it inside the attempt. */
lm_session_err_t lm_session_generate_ephemeral(
    const lm_crypto_ops_t *ops, uint8_t private_out[32],
    uint8_t public_out[32]);

/* Sign / verify the auth transcript with the Ed25519 identity key.
 * Verification failure is LM_SESSION_ERR_AUTH_FAILED. */
lm_session_err_t lm_session_sign_transcript(
    const lm_crypto_ops_t *ops, const uint8_t identity_seed[32],
    const lm_auth_transcript_params_t *params, uint8_t signature_out[64]);
lm_session_err_t lm_session_verify_transcript(
    const lm_crypto_ops_t *ops, const uint8_t identity_public[32],
    const lm_auth_transcript_params_t *params, const uint8_t signature[64]);

/* --------------------------------------------------------- session */

typedef struct {
    const lm_crypto_ops_t *ops;
    lm_role_t role;
    uint32_t session_id;
    uint32_t max_frames;       /* per direction, 1..2^20 */
    uint32_t next_send_sequence; /* assigned by the session, from 1 */
    lm_replay_window_t receive_window;
    bool established;
    bool closed;
    /* Directional keys. Never log or copy out; zeroized on close. */
    uint8_t send_key[LM_PROTOCOL_SESSION_KEY_BYTES];
    uint8_t receive_key[LM_PROTOCOL_SESSION_KEY_BYTES];
} lm_session_t;

typedef struct {
    const lm_crypto_ops_t *ops;
    lm_role_t role;
    uint32_t session_id; /* non-zero */
    const uint8_t *local_ephemeral_private;  /* 32 bytes */
    const uint8_t *local_ephemeral_public;   /* 32 bytes */
    const uint8_t *peer_ephemeral_public;    /* 32 bytes */
    const uint8_t *local_fingerprint;        /* 32 bytes */
    const uint8_t *peer_fingerprint;         /* 32 bytes */
    uint32_t max_frames; /* 0 = protocol cap; never above it */
} lm_session_establish_params_t;

/*
 * Low-level session establishment from an ephemeral pair. The peer
 * ephemeral key MUST already be authenticated by a verified signed auth
 * transcript (the handshake API below enforces this; this function
 * cannot). Derives both directional keys and zeroizes the shared secret
 * and salt. Rejects reflected ephemerals/fingerprints, a local public
 * key that does not match the private key, and an all-zero X25519
 * shared secret (low-order peer key).
 */
lm_session_err_t lm_session_establish(
    lm_session_t *session, const lm_session_establish_params_t *params);

/*
 * Seal one inner session message into an outer sealed_frame wire frame.
 * `type` must be a sealed-inner type; the sequence is assigned by the
 * session counter and is identical on inner and outer headers.
 * `scratch` (capacity >= inner frame length, at most
 * LM_PROTOCOL_MAX_SEALED_PLAINTEXT_BYTES) holds the inner plaintext and
 * is zeroized before returning. The sequence is consumed only after
 * successful encryption, so a failure can never reuse a (key, nonce)
 * pair. Fails with LM_SESSION_ERR_EXHAUSTED at the frame cap: tear down
 * and re-authenticate instead of wrapping.
 */
lm_session_err_t lm_session_seal_inner(lm_session_t *session,
                                       lm_msg_type_t type, uint8_t flags,
                                       const uint8_t *payload,
                                       size_t payload_len, uint8_t *scratch,
                                       size_t scratch_cap, uint8_t *out,
                                       size_t out_cap, size_t *out_len);

/*
 * Open one outer sealed_frame wire frame. Checks, in order: outer
 * framing, session match, frame cap, AES-GCM tag over direction + exact
 * outer header, replay window, then inner framing with version/session/
 * sequence identical to the outer header and an allowed inner type.
 * Plaintext session frames are refused. On success the inner frame
 * bytes are in `inner_out` (*inner_len_out set) and `inner_frame_out`
 * borrows into it; the caller zeroizes inner_out when done. On any
 * failure inner_out is zeroized and the session must be closed (see
 * header contract). `codec_err_out` / `replay_status_out` may be NULL.
 */
lm_session_err_t lm_session_open_sealed(lm_session_t *session,
                                        const uint8_t *outer_bytes,
                                        size_t outer_len, uint8_t *inner_out,
                                        size_t inner_cap,
                                        size_t *inner_len_out,
                                        lm_frame_t *inner_frame_out,
                                        lm_codec_err_t *codec_err_out,
                                        lm_replay_status_t *replay_status_out);

/* Close and zeroize both directional keys. Idempotent. */
void lm_session_close(lm_session_t *session);

/* ------------------------------------------------------- handshake */
/*
 * Mutual signed-ephemeral auth attempt, mirroring JS SessionHandshake.
 * One ephemeral pair per attempt, peer ephemeral pinned on first sight
 * (change or reflection aborts), challenges single-use, and
 * lm_handshake_complete() refuses to derive keys until the peer's
 * response is verified AND the peer's challenge is answered. Challenge
 * expiry timing and attempt rate limiting are the caller's job; any
 * failure aborts the attempt and retry means a fresh sessionId and
 * fresh ephemeral keys.
 *
 * Payload structs are the binary form of the auth_challenge /
 * auth_response JSON payloads; JSON field encode/decode is the caller's
 * layer (the codec validates framing/structure only).
 */

typedef struct {
    uint32_t challenge_id;
    uint8_t nonce[LM_PROTOCOL_AUTH_NONCE_BYTES];
    uint32_t expires_in_ms;
    uint8_t ephemeral_public[LM_PROTOCOL_EPHEMERAL_PUBLIC_KEY_BYTES];
} lm_auth_challenge_params_t;

typedef struct {
    uint32_t challenge_id;
    uint8_t signature[LM_PROTOCOL_SIGNATURE_BYTES];
    uint8_t ephemeral_public[LM_PROTOCOL_EPHEMERAL_PUBLIC_KEY_BYTES];
} lm_auth_response_params_t;

typedef enum {
    LM_HANDSHAKE_PENDING = 0,
    LM_HANDSHAKE_COMPLETED,
    LM_HANDSHAKE_ABORTED
} lm_handshake_state_t;

typedef struct {
    const lm_crypto_ops_t *ops;
    lm_role_t role;
    uint32_t session_id;
    lm_handshake_state_t state;
    uint8_t local_fingerprint[LM_PROTOCOL_FINGERPRINT_BYTES];
    uint8_t peer_fingerprint[LM_PROTOCOL_FINGERPRINT_BYTES];
    uint8_t peer_identity_public[LM_PROTOCOL_IDENTITY_PUBLIC_KEY_BYTES];
    uint8_t local_ephemeral_public[LM_PROTOCOL_EPHEMERAL_PUBLIC_KEY_BYTES];
    uint8_t peer_ephemeral_public[LM_PROTOCOL_EPHEMERAL_PUBLIC_KEY_BYTES];
    bool peer_ephemeral_pinned;
    bool responded;
    bool peer_authenticated;
    bool challenge_outstanding;
    lm_auth_challenge_params_t outstanding_challenge;
    uint32_t responded_challenge_id; /* 0 = none yet */
    /* Single-attempt ephemeral private key; zeroized on complete/abort.
     * Never log or copy out. */
    uint8_t local_ephemeral_private[LM_PROTOCOL_EPHEMERAL_PUBLIC_KEY_BYTES];
} lm_handshake_t;

typedef struct {
    const lm_crypto_ops_t *ops;
    lm_role_t role;
    uint32_t session_id; /* non-zero, fresh per attempt */
    const uint8_t *local_identity_public;  /* 32 bytes */
    const uint8_t *peer_identity_public;   /* 32 bytes */
    /* Expected peer fingerprint from pairing, or NULL. When given, a
     * mismatch with the peer public key is refused before any traffic. */
    const uint8_t *expected_peer_fingerprint;
} lm_handshake_begin_params_t;

/* Begin an attempt: derives fingerprints from the identity public keys
 * themselves and generates a fresh ephemeral pair. */
lm_session_err_t lm_handshake_begin(
    lm_handshake_t *handshake, const lm_handshake_begin_params_t *params);

/* Issue this side's challenge (one outstanding per attempt). */
lm_session_err_t lm_handshake_create_challenge(
    lm_handshake_t *handshake, uint32_t expires_in_ms,
    lm_auth_challenge_params_t *challenge_out);

/* Answer the peer's challenge, signing with the local identity seed
 * (passed in only for this call; the caller zeroizes its copy). */
lm_session_err_t lm_handshake_respond(
    lm_handshake_t *handshake, const uint8_t local_identity_seed[32],
    const lm_auth_challenge_params_t *peer_challenge,
    lm_auth_response_params_t *response_out);

/* Verify the peer's response to our outstanding challenge. The
 * challenge is consumed pass or fail; any failure aborts the attempt.
 * Enforce expiry before calling. */
lm_session_err_t lm_handshake_verify_response(
    lm_handshake_t *handshake, const lm_auth_response_params_t *peer_response);

/* Pairing confirmation code for owner comparison at first pairing.
 * `peer_ephemeral_public` may be NULL once a peer ephemeral is pinned;
 * passing it pins it (change/reflection aborts). */
lm_session_err_t lm_handshake_pairing_code(
    lm_handshake_t *handshake, const uint8_t *peer_ephemeral_public,
    char code_out[9]);

/* Complete into an established session. Requires mutual auth; the
 * ephemeral private key is zeroized whether this succeeds or fails. */
lm_session_err_t lm_handshake_complete(lm_handshake_t *handshake,
                                       uint32_t max_frames,
                                       lm_session_t *session_out);

/* Abort the attempt and zeroize the ephemeral private key. Idempotent. */
void lm_handshake_abort(lm_handshake_t *handshake);

#endif /* LM_SESSION_CRYPTO_H */

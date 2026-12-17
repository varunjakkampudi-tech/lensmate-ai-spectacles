#ifndef LM_IDENTITY_STORE_H
#define LM_IDENTITY_STORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "lm_err.h"
#include "protocol_consts.h"

/* Deliberately no lm_session_crypto.h include needed here. The
 * verified-save API below takes the two Ed25519 function
 * pointers directly (signatures match lm_crypto_ops_t in
 * lm_session_crypto.h, so callers pass ops->ed25519_sign/verify). */

/*
 * Identity key storage boundary: the glasses' long-term Ed25519 identity
 * (32-byte seed + public key) and the paired phone's identity public key.
 * Design, threat model, NVS/flash-encryption implications, eFuse plan,
 * and the factory-reset procedure: docs/identity-key-storage.md.
 *
 * Rules enforced here, not left to callers:
 *  - The seed is persisted only through a backend that attests
 *    encrypted-at-rest storage (ESP-IDF NVS encryption), unless the
 *    caller explicitly opts into the bench-only plaintext allowance at
 *    init. There is no silent plaintext fallback: on the current bench
 *    config (no NVS encryption, no flash encryption, no eFuse burned)
 *    saving an identity is refused, so a bench identity can never be
 *    mistaken for a production one. Flash encryption alone does NOT
 *    encrypt NVS; see the design doc.
 *  - One versioned blob record (magic, version, flags, seed, local
 *    public, peer public, CRC32). A single blob avoids torn multi-key
 *    updates; the CRC detects corruption/torn writes only -- it is not
 *    a MAC and gives no authenticity against an attacker who can write
 *    flash. Authenticity must come from NVS encryption + secure boot.
 *  - Load fails closed: missing record -> LM_ERR_NOT_FOUND with the
 *    output zeroized; corrupt/inconsistent record -> LM_ERR_CORRUPT
 *    with the output zeroized. A corrupt record is never "repaired"
 *    into a usable identity and never auto-erased (that is an owner
 *    factory-reset decision, so evidence is not destroyed by a glitch).
 *  - The seed is never logged, never exported, and every serialized
 *    buffer this module creates is zeroized before return. Callers
 *    zeroize their record copy with lm_identity_record_zeroize() as
 *    soon as signing/pairing is done; the seed must not sit in RAM for
 *    the whole session.
 *  - Unpair (clear peer, keep local identity) and factory reset
 *    (destroy local identity + peer + BLE bonds) are different
 *    operations with different zeroization levels; see below.
 *
 * Key generation is NOT here: the pairing layer generates the seed
 * on-device from the platform CSPRNG, derives the public key (libsodium
 * seed keypair; lm_session_crypto.h), and hands the pair to
 * lm_identity_store_save_verified(), which proves seed<->public match
 * by sign/verify before anything is persisted. A seed imported from a
 * phone, a file, or the repo must never be saved.
 */

#define LM_IDENTITY_SEED_BYTES 32u
#define LM_IDENTITY_PUBLIC_BYTES LM_PROTOCOL_IDENTITY_PUBLIC_KEY_BYTES
#define LM_IDENTITY_RECORD_VERSION 1u
/* Serialized record size: magic(4) version(1) flags(1) reserved(2)
 * seed(32) local_public(32) peer_public(32) crc32(4). Fixed size so a
 * truncated or padded blob is corruption, not a variant to accept. */
#define LM_IDENTITY_RECORD_BYTES 108u

typedef struct {
    bool has_local; /* seed + local_public valid */
    uint8_t seed[LM_IDENTITY_SEED_BYTES]; /* secret: see rules above */
    uint8_t local_public[LM_IDENTITY_PUBLIC_BYTES];
    bool has_peer; /* peer_public valid (paired phone identity) */
    uint8_t peer_public[LM_IDENTITY_PUBLIC_BYTES];
} lm_identity_record_t;

/* Zeroize a record (seed included). Idempotent; NULL-safe. */
void lm_identity_record_zeroize(lm_identity_record_t *record);

/*
 * Storage backend vtable. The ESP_PLATFORM backend below uses NVS
 * (namespace "lm_identity", one blob key) in the default NVS partition;
 * host tests inject a fake. A future dedicated partition or secure
 * element is a new backend, not a change to callers.
 *
 * Contract: write_blob/erase_key return only after the change is
 * committed to flash (NVS commit). read_blob returns LM_ERR_NOT_FOUND
 * when the key is absent and LM_ERR_INVALID when the caller's buffer is
 * too small (with *len_inout set to the stored size).
 */
typedef struct {
    void *ctx;
    lm_err_t (*read_blob)(void *ctx, const char *key, uint8_t *buf,
                          size_t *len_inout);
    lm_err_t (*write_blob)(void *ctx, const char *key, const uint8_t *data,
                           size_t len);
    lm_err_t (*erase_key)(void *ctx, const char *key); /* absent = LM_OK */
    /* Erase the whole backing store (ESP: the default NVS partition,
     * which also destroys NimBLE BLE bonds -- intended for factory
     * reset). May be NULL if the backend cannot. Precondition: storage
     * is quiesced (radio stopped or not started, no open handles) and
     * the caller reboots afterwards; a running BLE stack must never
     * have its bond storage erased under it. */
    lm_err_t (*erase_all)(void *ctx);
    /* True only when the backend's storage is encrypted at rest with a
     * key the flash contents alone do not reveal (ESP: built with
     * CONFIG_NVS_ENCRYPTION and its key-protection scheme provisioned).
     * This is an attestation by the platform build, not something this
     * module can probe; the design doc lists what must be true before
     * a build may set it. */
    bool encrypted_at_rest;
} lm_identity_backend_t;

typedef struct {
    lm_identity_backend_t backend;
    /* Bench-only escape hatch: allow persisting the seed to plaintext
     * storage. Default false. A bench build that sets this must log it
     * loudly and treat the identity as disposable (docs/
     * identity-key-storage.md). Never set in a wearable/release build;
     * check-invariants.sh fails if the enabling macro appears in
     * committed config. */
    bool allow_plaintext_bench;
} lm_identity_store_t;

/* Bind a store to a backend. LM_ERR_INVALID on NULL backend/functions. */
lm_err_t lm_identity_store_init(lm_identity_store_t *store,
                                const lm_identity_backend_t *backend,
                                bool allow_plaintext_bench);

/* Load the record. LM_ERR_NOT_FOUND (no identity yet: first pairing)
 * and LM_ERR_CORRUPT both leave *record_out zeroized. */
lm_err_t lm_identity_store_load(const lm_identity_store_t *store,
                                lm_identity_record_t *record_out);

/* Persist a record. Validates shape (local identity required, non-zero
 * seed/public, peer != local public, peer requires local) and refuses
 * plaintext storage unless the bench allowance was given at init
 * (LM_ERR_NOT_SUPPORTED). Prefer save_verified at pairing time. */
lm_err_t lm_identity_store_save(const lm_identity_store_t *store,
                                const lm_identity_record_t *record);

/* Ed25519 sign/verify function pointers, signature-compatible with
 * lm_crypto_ops_t (lm_session_crypto.h). */
typedef lm_err_t (*lm_identity_sign_fn)(void *ctx, const uint8_t seed[32],
                                        const uint8_t *message,
                                        size_t message_len,
                                        uint8_t signature_out[64]);
typedef lm_err_t (*lm_identity_verify_fn)(void *ctx,
                                          const uint8_t public_key[32],
                                          const uint8_t *message,
                                          size_t message_len,
                                          const uint8_t signature[64]);

/* Save after proving seed<->local_public match via sign/verify over a
 * fixed domain string. Mismatch -> LM_ERR_AUTH_FAILED, nothing
 * written. NULL/unavailable Ed25519 functions fail closed. */
lm_err_t lm_identity_store_save_verified(const lm_identity_store_t *store,
                                         const lm_identity_record_t *record,
                                         lm_identity_sign_fn sign_fn,
                                         lm_identity_verify_fn verify_fn,
                                         void *crypto_ctx);

/* Pin/replace the paired peer public key (load-modify-save; the local
 * identity must already exist). Replacing a peer is re-pairing: the
 * caller must already have owner confirmation and must delete BLE
 * bonds for the old peer (radio.h) in the same flow. */
lm_err_t lm_identity_store_set_peer(const lm_identity_store_t *store,
                                    const uint8_t peer_public[32]);

/* Unpair: drop the peer, keep the local identity. The caller must also
 * forget BLE bonds (lm_radio_forget_bonds); either alone is not an
 * unpair (docs/ble-gatt.md). No-op success when no peer is pinned. */
lm_err_t lm_identity_store_clear_peer(const lm_identity_store_t *store);

/* How thoroughly factory reset destroyed the stored identity. Reported
 * honestly because NVS is log-structured: erasing a key marks entries
 * erased but old bytes can remain in flash pages until compaction, so
 * key-erase alone is NOT zeroization of the medium. */
typedef enum {
    LM_IDENTITY_RESET_NONE = 0,      /* reset did not complete */
    LM_IDENTITY_RESET_KEY_ERASED,    /* overwrite + key erase + verified
                                        absent; old flash pages may still
                                        hold bytes until compaction */
    LM_IDENTITY_RESET_STORE_ERASED   /* whole store/partition erased
                                        (sector erase) + verified absent;
                                        strongest this firmware can do */
} lm_identity_reset_level_t;

/*
 * Factory reset: destroy local identity + peer. Steps: overwrite the
 * blob with zeros and commit (best effort), erase the key and commit,
 * then erase the whole store when the backend supports it, then verify
 * the record reads back absent. *level_out (may be NULL) reports the
 * level actually reached even on failure. The caller must quiesce the
 * radio first, zeroize any RAM record copy, forget BLE bonds if the
 * store erase did not already destroy them, and reboot before pairing
 * again. eFuse keys (flash/NVS encryption) are NOT erased -- they
 * cannot be; they protect future data, and with the partition erased
 * there is no old ciphertext left for them to decrypt. Flash
 * remanence beyond sector erase (wear-leveling, bad blocks) is outside
 * firmware control; see the design doc before claiming more.
 */
lm_err_t lm_identity_store_factory_reset(
    const lm_identity_store_t *store,
    lm_identity_reset_level_t *level_out);

/*
 * Platform backend: ESP-IDF NVS under ESP_PLATFORM (precondition:
 * nvs_flash_init() already called by app_main, the single owner);
 * NULL on host -- there is no host production backend, tests inject a
 * fake. encrypted_at_rest reflects CONFIG_NVS_ENCRYPTION in the build.
 */
const lm_identity_backend_t *lm_identity_store_platform_backend(void);

#endif /* LM_IDENTITY_STORE_H */

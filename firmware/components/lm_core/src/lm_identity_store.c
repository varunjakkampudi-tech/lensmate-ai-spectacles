#include "lm_identity_store.h"

#include <string.h>

#include "lm_crc.h"

/* See lm_identity_store.h for the rules and docs/identity-key-storage.md
 * for the design. Pure logic above the backend vtable; the ESP-IDF NVS
 * backend is at the bottom behind ESP_PLATFORM. */

static const char k_record_key[] = "record_v1";
static const uint8_t k_magic[4] = {'L', 'M', 'I', 'D'};
#define FLAG_HAS_LOCAL 0x01u
#define FLAG_HAS_PEER 0x02u
#define FLAGS_KNOWN (FLAG_HAS_LOCAL | FLAG_HAS_PEER)

/* Field offsets in the serialized record (fixed layout, no struct
 * padding on flash; a layout change is a version bump). */
enum {
    OFF_MAGIC = 0,
    OFF_VERSION = 4,
    OFF_FLAGS = 5,
    OFF_RESERVED = 6, /* 2 bytes, must be zero in v1 */
    OFF_SEED = 8,
    OFF_LOCAL_PUBLIC = 40,
    OFF_PEER_PUBLIC = 72,
    /* v2 failure accounting (u32 BE each), before the CRC. */
    OFF_PAIRING_FAILURE_COUNT = 104,
    OFF_PAIRING_LOCKOUT_REMAINING_MS = 108,
    OFF_CRC = 112,   /* v2 CRC32 of bytes [0, OFF_CRC), big-endian */
    OFF_CRC_V1 = 104 /* v1 CRC offset (no failure fields) */
};

/* Best-effort secure zeroization (volatile writes, not elided).
 * Local copy: including lm_session_crypto.h here would collide its
 * lm_session_t with state_machine.h's (see lm_identity_store.h). */
static void secure_zero(void *ptr, size_t len)
{
    if (ptr == NULL) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
}

void lm_identity_record_zeroize(lm_identity_record_t *record)
{
    if (record != NULL) {
        secure_zero(record, sizeof(*record));
    }
}

static bool all_zero(const uint8_t *data, size_t len)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= data[i];
    }
    return acc == 0;
}

/* Shape rules shared by save and load. A record that breaks them is
 * invalid to write and corrupt to read: both fail closed. */
static bool record_shape_valid(const lm_identity_record_t *record)
{
    if (!record->has_local) {
        return false; /* a peer without a local identity is meaningless */
    }
    if (all_zero(record->seed, sizeof(record->seed)) ||
        all_zero(record->local_public, sizeof(record->local_public))) {
        return false; /* zero key material is a bug or an erased record */
    }
    if (record->pairing_lockout_remaining_ms >
        LM_IDENTITY_MAX_PAIRING_LOCKOUT_MS) {
        return false; /* above the D4 cap: corrupt, never honoured */
    }
    if (record->has_peer) {
        if (all_zero(record->peer_public, sizeof(record->peer_public))) {
            return false;
        }
        /* Reflection: the paired peer can never be ourselves. */
        if (memcmp(record->peer_public, record->local_public,
                   sizeof(record->peer_public)) == 0) {
            return false;
        }
    }
    return true;
}

static void serialize(const lm_identity_record_t *record,
                      uint8_t out[LM_IDENTITY_RECORD_BYTES])
{
    memset(out, 0, LM_IDENTITY_RECORD_BYTES);
    memcpy(out + OFF_MAGIC, k_magic, sizeof(k_magic));
    out[OFF_VERSION] = LM_IDENTITY_RECORD_VERSION;
    out[OFF_FLAGS] = (uint8_t)(FLAG_HAS_LOCAL |
                               (record->has_peer ? FLAG_HAS_PEER : 0u));
    memcpy(out + OFF_SEED, record->seed, sizeof(record->seed));
    memcpy(out + OFF_LOCAL_PUBLIC, record->local_public,
           sizeof(record->local_public));
    if (record->has_peer) {
        memcpy(out + OFF_PEER_PUBLIC, record->peer_public,
               sizeof(record->peer_public));
    }
    uint32_t failure_count = record->pairing_failure_count;
    uint32_t lockout_remaining = record->pairing_lockout_remaining_ms;
    out[OFF_PAIRING_FAILURE_COUNT] = (uint8_t)(failure_count >> 24);
    out[OFF_PAIRING_FAILURE_COUNT + 1] = (uint8_t)(failure_count >> 16);
    out[OFF_PAIRING_FAILURE_COUNT + 2] = (uint8_t)(failure_count >> 8);
    out[OFF_PAIRING_FAILURE_COUNT + 3] = (uint8_t)failure_count;
    out[OFF_PAIRING_LOCKOUT_REMAINING_MS] =
        (uint8_t)(lockout_remaining >> 24);
    out[OFF_PAIRING_LOCKOUT_REMAINING_MS + 1] =
        (uint8_t)(lockout_remaining >> 16);
    out[OFF_PAIRING_LOCKOUT_REMAINING_MS + 2] =
        (uint8_t)(lockout_remaining >> 8);
    out[OFF_PAIRING_LOCKOUT_REMAINING_MS + 3] = (uint8_t)lockout_remaining;
    uint32_t crc = lm_crc32(out, OFF_CRC);
    out[OFF_CRC] = (uint8_t)(crc >> 24);
    out[OFF_CRC + 1] = (uint8_t)(crc >> 16);
    out[OFF_CRC + 2] = (uint8_t)(crc >> 8);
    out[OFF_CRC + 3] = (uint8_t)crc;
}

/* Parse into *record_out (zeroized first). Any inconsistency is
 * LM_ERR_CORRUPT and leaves the output zeroized. A v1 record loads
 * with failure fields 0 (migration source); loading never rewrites
 * storage, so a v1 record on plaintext bench storage is never
 * silently rewritten -- migration is an explicit save. */
static lm_err_t deserialize(const uint8_t *buf, size_t len,
                            lm_identity_record_t *record_out)
{
    lm_identity_record_zeroize(record_out);
    bool is_v1 = len == LM_IDENTITY_RECORD_V1_BYTES &&
                 buf[OFF_VERSION] == 1u;
    bool is_v2 = len == LM_IDENTITY_RECORD_BYTES &&
                 buf[OFF_VERSION] == LM_IDENTITY_RECORD_VERSION;
    if ((!is_v1 && !is_v2) ||
        memcmp(buf + OFF_MAGIC, k_magic, sizeof(k_magic)) != 0 ||
        (buf[OFF_FLAGS] & (uint8_t)~FLAGS_KNOWN) != 0 ||
        buf[OFF_RESERVED] != 0 || buf[OFF_RESERVED + 1] != 0) {
        return LM_ERR_CORRUPT;
    }
    size_t crc_off = is_v1 ? OFF_CRC_V1 : OFF_CRC;
    uint32_t stored_crc = ((uint32_t)buf[crc_off] << 24) |
                          ((uint32_t)buf[crc_off + 1] << 16) |
                          ((uint32_t)buf[crc_off + 2] << 8) |
                          (uint32_t)buf[crc_off + 3];
    if (lm_crc32(buf, crc_off) != stored_crc) {
        return LM_ERR_CORRUPT;
    }
    record_out->has_local = (buf[OFF_FLAGS] & FLAG_HAS_LOCAL) != 0;
    record_out->has_peer = (buf[OFF_FLAGS] & FLAG_HAS_PEER) != 0;
    memcpy(record_out->seed, buf + OFF_SEED, sizeof(record_out->seed));
    memcpy(record_out->local_public, buf + OFF_LOCAL_PUBLIC,
           sizeof(record_out->local_public));
    if (record_out->has_peer) {
        memcpy(record_out->peer_public, buf + OFF_PEER_PUBLIC,
               sizeof(record_out->peer_public));
    } else if (!all_zero(buf + OFF_PEER_PUBLIC,
                         sizeof(record_out->peer_public))) {
        /* Peer bytes present but flag clear: inconsistent record. */
        lm_identity_record_zeroize(record_out);
        return LM_ERR_CORRUPT;
    }
    if (is_v2) {
        record_out->pairing_failure_count =
            ((uint32_t)buf[OFF_PAIRING_FAILURE_COUNT] << 24) |
            ((uint32_t)buf[OFF_PAIRING_FAILURE_COUNT + 1] << 16) |
            ((uint32_t)buf[OFF_PAIRING_FAILURE_COUNT + 2] << 8) |
            (uint32_t)buf[OFF_PAIRING_FAILURE_COUNT + 3];
        record_out->pairing_lockout_remaining_ms =
            ((uint32_t)buf[OFF_PAIRING_LOCKOUT_REMAINING_MS] << 24) |
            ((uint32_t)buf[OFF_PAIRING_LOCKOUT_REMAINING_MS + 1] << 16) |
            ((uint32_t)buf[OFF_PAIRING_LOCKOUT_REMAINING_MS + 2] << 8) |
            (uint32_t)buf[OFF_PAIRING_LOCKOUT_REMAINING_MS + 3];
    }
    if (!record_shape_valid(record_out)) {
        lm_identity_record_zeroize(record_out);
        return LM_ERR_CORRUPT;
    }
    return LM_OK;
}

lm_err_t lm_identity_store_init(lm_identity_store_t *store,
                                const lm_identity_backend_t *backend,
                                bool allow_plaintext_bench)
{
    if (store == NULL || backend == NULL || backend->read_blob == NULL ||
        backend->write_blob == NULL || backend->erase_key == NULL) {
        return LM_ERR_INVALID;
    }
    store->backend = *backend;
    store->allow_plaintext_bench = allow_plaintext_bench;
    return LM_OK;
}

static bool store_usable(const lm_identity_store_t *store)
{
    return store != NULL && store->backend.read_blob != NULL &&
           store->backend.write_blob != NULL &&
           store->backend.erase_key != NULL;
}

lm_err_t lm_identity_store_load(const lm_identity_store_t *store,
                                lm_identity_record_t *record_out)
{
    if (!store_usable(store) || record_out == NULL) {
        return LM_ERR_INVALID;
    }
    lm_identity_record_zeroize(record_out);
    uint8_t buf[LM_IDENTITY_RECORD_BYTES];
    size_t len = sizeof(buf);
    lm_err_t err = store->backend.read_blob(store->backend.ctx,
                                            k_record_key, buf, &len);
    if (err == LM_OK) {
        err = deserialize(buf, len, record_out);
    } else if (err == LM_ERR_INVALID && len > sizeof(buf)) {
        err = LM_ERR_CORRUPT; /* oversized blob is not our record */
    }
    secure_zero(buf, sizeof(buf));
    if (err != LM_OK) {
        lm_identity_record_zeroize(record_out);
    }
    return err;
}

lm_err_t lm_identity_store_save(const lm_identity_store_t *store,
                                const lm_identity_record_t *record)
{
    if (!store_usable(store) || record == NULL ||
        !record_shape_valid(record)) {
        return LM_ERR_INVALID;
    }
    if (!store->backend.encrypted_at_rest &&
        !store->allow_plaintext_bench) {
        /* No silent plaintext seed storage. Bench builds opt in
         * explicitly at init and treat the identity as disposable. */
        return LM_ERR_NOT_SUPPORTED;
    }
    uint8_t buf[LM_IDENTITY_RECORD_BYTES];
    serialize(record, buf);
    lm_err_t err = store->backend.write_blob(store->backend.ctx,
                                             k_record_key, buf, sizeof(buf));
    secure_zero(buf, sizeof(buf));
    return err;
}

lm_err_t lm_identity_store_save_verified(const lm_identity_store_t *store,
                                         const lm_identity_record_t *record,
                                         lm_identity_sign_fn sign_fn,
                                         lm_identity_verify_fn verify_fn,
                                         void *crypto_ctx)
{
    if (record == NULL || sign_fn == NULL || verify_fn == NULL) {
        return LM_ERR_NOT_SUPPORTED; /* fail closed, write nothing */
    }
    static const char k_domain[] = "lensmate-identity-store-v1";
    uint8_t signature[LM_PROTOCOL_SIGNATURE_BYTES];
    lm_err_t err = sign_fn(crypto_ctx, record->seed,
                                     (const uint8_t *)k_domain,
                                     sizeof(k_domain) - 1, signature);
    if (err == LM_OK) {
        err = verify_fn(crypto_ctx, record->local_public,
                                  (const uint8_t *)k_domain,
                                  sizeof(k_domain) - 1, signature);
    }
    secure_zero(signature, sizeof(signature));
    if (err != LM_OK) {
        return err == LM_ERR_AUTH_FAILED ? LM_ERR_AUTH_FAILED
                                         : LM_ERR_NOT_SUPPORTED;
    }
    return lm_identity_store_save(store, record);
}

lm_err_t lm_identity_store_set_peer(const lm_identity_store_t *store,
                                    const uint8_t peer_public[32])
{
    if (peer_public == NULL) {
        return LM_ERR_INVALID;
    }
    lm_identity_record_t record;
    lm_err_t err = lm_identity_store_load(store, &record);
    if (err != LM_OK) {
        return err; /* no local identity (or corrupt): cannot pin peer */
    }
    memcpy(record.peer_public, peer_public, sizeof(record.peer_public));
    record.has_peer = true;
    err = lm_identity_store_save(store, &record);
    lm_identity_record_zeroize(&record);
    return err;
}

lm_err_t lm_identity_store_migrate(const lm_identity_store_t *store)
{
    lm_identity_record_t record;
    lm_err_t err = lm_identity_store_load(store, &record);
    if (err != LM_OK) {
        return err; /* NOT_FOUND / CORRUPT: nothing written */
    }
    /* Explicit save: v2 bytes, same no-silent-plaintext rule. */
    err = lm_identity_store_save(store, &record);
    lm_identity_record_zeroize(&record);
    return err;
}

lm_err_t lm_identity_store_record_pairing_failure(
    const lm_identity_store_t *store, uint32_t failure_count,
    uint32_t lockout_remaining_ms)
{
    if (lockout_remaining_ms > LM_IDENTITY_MAX_PAIRING_LOCKOUT_MS) {
        return LM_ERR_INVALID;
    }
    lm_identity_record_t record;
    lm_err_t err = lm_identity_store_load(store, &record);
    if (err != LM_OK) {
        return err;
    }
    record.pairing_failure_count = failure_count;
    record.pairing_lockout_remaining_ms = lockout_remaining_ms;
    err = lm_identity_store_save(store, &record);
    lm_identity_record_zeroize(&record);
    return err;
}

lm_err_t lm_identity_store_clear_pairing_failures(
    const lm_identity_store_t *store)
{
    lm_identity_record_t record;
    lm_err_t err = lm_identity_store_load(store, &record);
    if (err != LM_OK) {
        return err;
    }
    if (record.pairing_failure_count == 0 &&
        record.pairing_lockout_remaining_ms == 0) {
        lm_identity_record_zeroize(&record);
        return LM_OK;
    }
    record.pairing_failure_count = 0;
    record.pairing_lockout_remaining_ms = 0;
    err = lm_identity_store_save(store, &record);
    lm_identity_record_zeroize(&record);
    return err;
}

lm_err_t lm_identity_store_mark_pairing_lockout_served(
    const lm_identity_store_t *store)
{
    lm_identity_record_t record;
    lm_err_t err = lm_identity_store_load(store, &record);
    if (err != LM_OK) {
        return err;
    }
    if (record.pairing_lockout_remaining_ms == 0) {
        lm_identity_record_zeroize(&record);
        return LM_OK;
    }
    record.pairing_lockout_remaining_ms = 0; /* count preserved */
    err = lm_identity_store_save(store, &record);
    lm_identity_record_zeroize(&record);
    return err;
}

lm_err_t lm_identity_store_clear_peer(const lm_identity_store_t *store)
{
    lm_identity_record_t record;
    lm_err_t err = lm_identity_store_load(store, &record);
    if (err == LM_ERR_NOT_FOUND) {
        return LM_OK; /* nothing pinned, nothing to clear */
    }
    if (err != LM_OK) {
        return err;
    }
    if (!record.has_peer) {
        lm_identity_record_zeroize(&record);
        return LM_OK;
    }
    record.has_peer = false;
    secure_zero(record.peer_public, sizeof(record.peer_public));
    err = lm_identity_store_save(store, &record);
    lm_identity_record_zeroize(&record);
    return err;
}

lm_err_t lm_identity_store_factory_reset(
    const lm_identity_store_t *store,
    lm_identity_reset_level_t *level_out)
{
    if (level_out != NULL) {
        *level_out = LM_IDENTITY_RESET_NONE;
    }
    if (!store_usable(store)) {
        return LM_ERR_INVALID;
    }
    /* 1. Overwrite with zeros + commit (best effort). In log-structured
     *    NVS this writes a new entry; the old entry's bytes may persist
     *    until page compaction, which is why step 3 exists and why the
     *    level is reported instead of a blanket "zeroized" claim. */
    uint8_t zeros[LM_IDENTITY_RECORD_BYTES];
    memset(zeros, 0, sizeof(zeros));
    (void)store->backend.write_blob(store->backend.ctx, k_record_key,
                                    zeros, sizeof(zeros));
    /* 2. Erase the key + commit. */
    lm_err_t err = store->backend.erase_key(store->backend.ctx,
                                            k_record_key);
    if (err != LM_OK) {
        return err;
    }
    lm_identity_reset_level_t level = LM_IDENTITY_RESET_KEY_ERASED;
    /* 3. Erase the whole store when possible: sector erase of the NVS
     *    partition, including NimBLE bonds in the same partition. */
    if (store->backend.erase_all != NULL) {
        err = store->backend.erase_all(store->backend.ctx);
        if (err != LM_OK) {
            if (level_out != NULL) {
                *level_out = level; /* key erased, store erase failed */
            }
            return err;
        }
        level = LM_IDENTITY_RESET_STORE_ERASED;
    }
    /* 4. Verify absent. A record that still loads after reset is a
     *    failure, whatever the backend claimed. Note: after a whole-
     *    partition erase the ESP backend re-reads only after the caller
     *    reboots/re-initialises NVS, so its read path reports
     *    NOT_FOUND for an uninitialised partition (see backend). */
    uint8_t buf[LM_IDENTITY_RECORD_BYTES];
    size_t len = sizeof(buf);
    err = store->backend.read_blob(store->backend.ctx, k_record_key, buf,
                                   &len);
    secure_zero(buf, sizeof(buf));
    if (err != LM_ERR_NOT_FOUND) {
        if (level_out != NULL) {
            *level_out = level;
        }
        return err == LM_OK ? LM_ERR_HW : err;
    }
    if (level_out != NULL) {
        *level_out = level;
    }
    return LM_OK;
}

/* ------------------------------------------------ ESP-IDF NVS backend */

#ifndef ESP_PLATFORM

const lm_identity_backend_t *lm_identity_store_platform_backend(void)
{
    return NULL; /* no host production backend; tests inject a fake */
}

#else /* ESP_PLATFORM */

#include "esp_err.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "sdkconfig.h"

/*
 * NVS namespace "lm_identity" in the default NVS partition (shared with
 * NimBLE bond storage, which is why factory-reset store erase also
 * destroys bonds). Precondition: app_main has called nvs_flash_init()
 * (single owner; radio.c no longer does). Compile-unverified until the
 * first ESP-IDF build, like every ESP_PLATFORM path in this repo.
 */
#define LM_IDENTITY_NVS_NAMESPACE "lm_identity"

static lm_err_t esp_read_blob(void *ctx, const char *key, uint8_t *buf,
                              size_t *len_inout)
{
    (void)ctx;
    nvs_handle_t handle;
    esp_err_t err = nvs_open(LM_IDENTITY_NVS_NAMESPACE, NVS_READONLY,
                             &handle);
    if (err == ESP_ERR_NVS_NOT_FOUND ||
        err == ESP_ERR_NVS_NOT_INITIALIZED) {
        return LM_ERR_NOT_FOUND; /* incl. just-erased partition */
    }
    if (err != ESP_OK) {
        return LM_ERR_HW;
    }
    size_t stored_len = 0;
    err = nvs_get_blob(handle, key, NULL, &stored_len);
    if (err == ESP_OK && stored_len > *len_inout) {
        *len_inout = stored_len;
        nvs_close(handle);
        return LM_ERR_INVALID; /* caller maps oversize to CORRUPT */
    }
    if (err == ESP_OK) {
        err = nvs_get_blob(handle, key, buf, &stored_len);
    }
    nvs_close(handle);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return LM_ERR_NOT_FOUND;
    }
    if (err != ESP_OK) {
        return LM_ERR_HW;
    }
    *len_inout = stored_len;
    return LM_OK;
}

static lm_err_t esp_write_blob(void *ctx, const char *key,
                               const uint8_t *data, size_t len)
{
    (void)ctx;
    nvs_handle_t handle;
    if (nvs_open(LM_IDENTITY_NVS_NAMESPACE, NVS_READWRITE, &handle) !=
        ESP_OK) {
        return LM_ERR_HW;
    }
    esp_err_t err = nvs_set_blob(handle, key, data, len);
    if (err == ESP_OK) {
        err = nvs_commit(handle); /* committed before we report success */
    }
    nvs_close(handle);
    return err == ESP_OK ? LM_OK : LM_ERR_HW;
}

static lm_err_t esp_erase_key(void *ctx, const char *key)
{
    (void)ctx;
    nvs_handle_t handle;
    esp_err_t err = nvs_open(LM_IDENTITY_NVS_NAMESPACE, NVS_READWRITE,
                             &handle);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return LM_OK; /* namespace never created: already absent */
    }
    if (err != ESP_OK) {
        return LM_ERR_HW;
    }
    err = nvs_erase_key(handle, key);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        err = ESP_OK; /* idempotent */
    }
    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }
    nvs_close(handle);
    return err == ESP_OK ? LM_OK : LM_ERR_HW;
}

static lm_err_t esp_erase_all(void *ctx)
{
    (void)ctx;
    /* Whole default NVS partition: identity, NimBLE bonds, and any
     * future NVS user. Caller quiesced the radio and reboots after;
     * NVS must be re-initialised before any further use. */
    return nvs_flash_erase() == ESP_OK ? LM_OK : LM_ERR_HW;
}

static const lm_identity_backend_t k_esp_backend = {
    .ctx = NULL,
    .read_blob = esp_read_blob,
    .write_blob = esp_write_blob,
    .erase_key = esp_erase_key,
    .erase_all = esp_erase_all,
    /* Attested by the build config only. CONFIG_NVS_ENCRYPTION without
     * a provisioned key-protection scheme (HMAC eFuse key or nvs_keys
     * partition under flash encryption) does not initialise, so a
     * build that boots with it has the scheme in place; the design
     * doc lists the provisioning steps that must precede enabling it.
     * Flash encryption alone does not set this: it does not encrypt
     * NVS partitions. */
#if defined(CONFIG_NVS_ENCRYPTION)
    .encrypted_at_rest = true,
#else
    .encrypted_at_rest = false,
#endif
};

const lm_identity_backend_t *lm_identity_store_platform_backend(void)
{
    return &k_esp_backend;
}

#endif /* ESP_PLATFORM */

#include "lm_provisioning.h"

#include <string.h>

/* See lm_provisioning.h and docs/identity-key-storage.md. Pure
 * policy above lm_identity_store; no radio, no logging, no seed
 * ever leaves this module. */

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

static bool all_zero(const uint8_t *buf, size_t len)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= buf[i];
    }
    return acc == 0;
}

void lm_provisioning_init(lm_provisioning_t *prov)
{
    if (prov != NULL) {
        memset(prov, 0, sizeof(*prov));
        prov->state = LM_PROVISIONING_UNPROVISIONED;
    }
}

lm_err_t lm_provisioning_probe(lm_provisioning_t *prov,
                               const lm_identity_store_t *store)
{
    if (prov == NULL || store == NULL) {
        return LM_ERR_INVALID;
    }
    if (prov->state == LM_PROVISIONING_RESET_PENDING_REBOOT) {
        return LM_ERR_INVALID; /* reboot first, then probe */
    }
    lm_identity_record_t record;
    lm_err_t err = lm_identity_store_load(store, &record);
    secure_zero(prov->local_public, sizeof(prov->local_public));
    secure_zero(prov->peer_public, sizeof(prov->peer_public));
    prov->bench_plaintext_identity = false;
    if (err == LM_ERR_NOT_FOUND) {
        prov->state = LM_PROVISIONING_UNPROVISIONED;
        lm_identity_record_zeroize(&record);
        return LM_OK;
    }
    if (err != LM_OK || !record.has_local) {
        /* Corrupt/unreadable/inconsistent: fail closed, never
         * auto-erase or repair. Owner factory reset is recovery. */
        prov->state = LM_PROVISIONING_CORRUPT_LOCKED;
        lm_identity_record_zeroize(&record);
        return err != LM_OK ? err : LM_ERR_CORRUPT;
    }
    memcpy(prov->local_public, record.local_public,
           sizeof(prov->local_public));
    prov->bench_plaintext_identity = !store->backend.encrypted_at_rest;
    if (record.has_peer) {
        memcpy(prov->peer_public, record.peer_public,
               sizeof(prov->peer_public));
        prov->state = LM_PROVISIONING_PAIRED;
    } else {
        prov->state = LM_PROVISIONING_IDENTITY_UNPAIRED;
    }
    lm_identity_record_zeroize(&record); /* seed copy never kept */
    return LM_OK;
}

lm_err_t lm_provisioning_generate_identity(
    lm_provisioning_t *prov, const lm_identity_store_t *store,
    const lm_provisioning_ops_t *ops, bool bench_plaintext_ack,
    uint8_t local_public_out[LM_IDENTITY_PUBLIC_BYTES])
{
    if (local_public_out != NULL) {
        secure_zero(local_public_out, LM_IDENTITY_PUBLIC_BYTES);
    }
    if (prov == NULL || store == NULL || ops == NULL ||
        ops->random == NULL || ops->ed25519_public_from_seed == NULL ||
        ops->sign == NULL || ops->verify == NULL) {
        return LM_ERR_NOT_SUPPORTED; /* fail closed, generate nothing */
    }
    if (prov->state != LM_PROVISIONING_UNPROVISIONED) {
        return LM_ERR_INVALID;
    }
    /* Storage lawfulness BEFORE generation: never create a secret
     * that has nowhere lawful to be stored. Plaintext needs both
     * the store-init bench allowance and this call's explicit ack. */
    if (!store->backend.encrypted_at_rest &&
        !(store->allow_plaintext_bench && bench_plaintext_ack)) {
        return LM_ERR_NOT_SUPPORTED;
    }
    lm_identity_record_t record;
    memset(&record, 0, sizeof(record));
    lm_err_t err = ops->random(ops->ctx, record.seed, sizeof(record.seed));
    if (err == LM_OK && all_zero(record.seed, sizeof(record.seed))) {
        err = LM_ERR_HW; /* CSPRNG returned zeros: do not trust it */
    }
    if (err == LM_OK) {
        err = ops->ed25519_public_from_seed(ops->ctx, record.seed,
                                            record.local_public);
    }
    if (err == LM_OK &&
        all_zero(record.local_public, sizeof(record.local_public))) {
        err = LM_ERR_HW;
    }
    if (err == LM_OK) {
        record.has_local = true;
        record.has_peer = false;
        /* Proves seed<->public match before persisting; the store
         * re-checks the encrypted-at-rest rule itself. */
        err = lm_identity_store_save_verified(store, &record, ops->sign,
                                              ops->verify, ops->ctx);
    }
    if (err == LM_OK) {
        memcpy(prov->local_public, record.local_public,
               sizeof(prov->local_public));
        if (local_public_out != NULL) {
            memcpy(local_public_out, record.local_public,
                   sizeof(record.local_public));
        }
        secure_zero(prov->peer_public, sizeof(prov->peer_public));
        prov->bench_plaintext_identity =
            !store->backend.encrypted_at_rest;
        prov->state = LM_PROVISIONING_IDENTITY_UNPAIRED;
    }
    lm_identity_record_zeroize(&record); /* every path */
    return err;
}

lm_err_t lm_provisioning_pin_peer(lm_provisioning_t *prov,
                                  const lm_identity_store_t *store,
                                  const uint8_t peer_public[32],
                                  bool dual_confirmation_consumed,
                                  bool allow_replace)
{
    if (prov == NULL || store == NULL || peer_public == NULL) {
        return LM_ERR_INVALID;
    }
    if (!dual_confirmation_consumed) {
        /* No pinning before the owner compared the code on both
         * sides (lm_digit_prompt gate). Never on response alone. */
        return LM_ERR_AUTH_FAILED;
    }
    if (all_zero(peer_public, LM_IDENTITY_PUBLIC_BYTES) ||
        memcmp(peer_public, prov->local_public,
               LM_IDENTITY_PUBLIC_BYTES) == 0) {
        return LM_ERR_INVALID; /* zero key / reflection */
    }
    if (prov->state == LM_PROVISIONING_PAIRED) {
        if (memcmp(peer_public, prov->peer_public,
                   LM_IDENTITY_PUBLIC_BYTES) == 0) {
            return LM_OK; /* already pinned: idempotent */
        }
        if (!allow_replace) {
            return LM_ERR_INVALID; /* re-pairing must be explicit */
        }
    } else if (prov->state != LM_PROVISIONING_IDENTITY_UNPAIRED) {
        return LM_ERR_INVALID;
    }
    lm_err_t err = lm_identity_store_set_peer(store, peer_public);
    if (err != LM_OK) {
        return err; /* state unchanged; caller aborts pairing */
    }
    memcpy(prov->peer_public, peer_public, sizeof(prov->peer_public));
    prov->state = LM_PROVISIONING_PAIRED;
    return LM_OK;
}

lm_err_t lm_provisioning_unpair(lm_provisioning_t *prov,
                                const lm_identity_store_t *store,
                                bool radio_bonds_forgotten)
{
    if (prov == NULL || store == NULL) {
        return LM_ERR_INVALID;
    }
    if (prov->state != LM_PROVISIONING_PAIRED) {
        return LM_ERR_INVALID;
    }
    if (!radio_bonds_forgotten) {
        return LM_ERR_INVALID; /* peer-clear alone is not an unpair */
    }
    lm_err_t err = lm_identity_store_clear_peer(store);
    if (err != LM_OK) {
        return err;
    }
    secure_zero(prov->peer_public, sizeof(prov->peer_public));
    prov->state = LM_PROVISIONING_IDENTITY_UNPAIRED;
    return LM_OK;
}

lm_err_t lm_provisioning_factory_reset(
    lm_provisioning_t *prov, const lm_identity_store_t *store,
    lm_provisioning_reset_confirmation_t confirmation,
    bool radio_quiesced, lm_identity_reset_level_t *level_out)
{
    if (level_out != NULL) {
        *level_out = LM_IDENTITY_RESET_NONE;
    }
    if (prov == NULL || store == NULL) {
        return LM_ERR_INVALID;
    }
    if (confirmation != LM_PROVISIONING_RESET_OWNER_CONFIRMED ||
        !radio_quiesced) {
        return LM_ERR_INVALID;
    }
    if (prov->state == LM_PROVISIONING_RESET_PENDING_REBOOT) {
        return LM_ERR_INVALID;
    }
    lm_err_t err = lm_identity_store_factory_reset(store, level_out);
    secure_zero(prov->local_public, sizeof(prov->local_public));
    secure_zero(prov->peer_public, sizeof(prov->peer_public));
    prov->bench_plaintext_identity = false;
    if (err != LM_OK) {
        prov->state = LM_PROVISIONING_CORRUPT_LOCKED; /* fail closed */
        return err;
    }
    prov->state = LM_PROVISIONING_RESET_PENDING_REBOOT;
    return LM_OK;
}

lm_err_t lm_provisioning_note_reboot(lm_provisioning_t *prov)
{
    if (prov == NULL ||
        prov->state != LM_PROVISIONING_RESET_PENDING_REBOOT) {
        return LM_ERR_INVALID;
    }
    prov->state = LM_PROVISIONING_UNPROVISIONED;
    return LM_OK;
}

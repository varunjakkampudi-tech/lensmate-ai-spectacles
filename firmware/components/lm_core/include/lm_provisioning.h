#ifndef LM_PROVISIONING_H
#define LM_PROVISIONING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "lm_err.h"
#include "lm_identity_store.h"

/*
 * Identity provisioning state machine: the lifecycle policy above
 * lm_identity_store.h. Design/threat model: docs/identity-key-storage.md;
 * pairing confirmation: docs/pairing-ux.md + lm_digit_prompt.h.
 *
 * States (fail-closed; every refusal leaves the state unchanged unless
 * noted):
 *
 *   UNPROVISIONED --generate_identity--> IDENTITY_UNPAIRED
 *   IDENTITY_UNPAIRED --pin_peer(dual-confirmed)--> PAIRED
 *   PAIRED --unpair(bonds forgotten)--> IDENTITY_UNPAIRED
 *   PAIRED --pin_peer(dual-confirmed, allow_replace)--> PAIRED (re-pair)
 *   any state --factory_reset(confirmed, radio quiesced)-->
 *       RESET_PENDING_REBOOT --note_reboot + probe--> UNPROVISIONED
 *   probe finds a corrupt/unreadable record --> CORRUPT_LOCKED
 *       (only factory reset leaves it; never auto-erase/repair)
 *
 * Rules enforced here, not left to callers:
 *  - A seed is generated only in UNPROVISIONED, only on-device from
 *    the injected platform CSPRNG, and only when it can be stored
 *    lawfully: backend attests encrypted_at_rest, or BOTH the store
 *    was initialised with the bench plaintext allowance AND the
 *    caller passes an explicit bench acknowledgement for this call.
 *    The storage check runs BEFORE generation, so no secret is ever
 *    created that then has nowhere lawful to go. There is no API
 *    that accepts an imported seed, and no API that returns the
 *    seed: generation zeroizes its record copy on every path.
 *  - Peer pinning requires the owner dual confirmation (glasses
 *    button + phone, lm_digit_prompt.h) to have been consumed for
 *    this attempt. Pinning on pairing_response alone is refused.
 *  - Unpair requires the caller to attest BLE bonds were forgotten;
 *    clearing the peer alone is not an unpair (docs/ble-gatt.md).
 *  - Factory reset requires an explicit confirmation token and a
 *    quiesced radio, reports the honest reset level from the store,
 *    and blocks re-provisioning until a reboot is noted (the store
 *    contract requires reboot before pairing again).
 *
 * Not here: eFuse/NVS-encryption provisioning itself (one-way bench
 * decision, docs/identity-key-storage.md), the factory-reset gesture
 * (owner decision, not wired), radio/bond execution, and lockout
 * persistence across reboot (pairing-ux.md recommends persisting the
 * failure count with the identity record; that needs a record-format
 * version bump in lm_identity_store, deliberately not improvised
 * here). Nothing in this module logs keys or codes.
 */

typedef enum {
    LM_PROVISIONING_UNPROVISIONED = 0,
    LM_PROVISIONING_IDENTITY_UNPAIRED, /* local identity, no peer */
    LM_PROVISIONING_PAIRED,            /* local identity + peer pinned */
    LM_PROVISIONING_CORRUPT_LOCKED,    /* record corrupt/unreadable */
    LM_PROVISIONING_RESET_PENDING_REBOOT
} lm_provisioning_state_t;

/* Injected platform primitives. random must be the platform CSPRNG
 * and must fail rather than return predictable bytes.
 * ed25519_public_from_seed derives the public key from the seed
 * (libsodium crypto_sign_seed_keypair on device).
 * TODO(bench): lm_crypto_ops_t (lm_session_crypto.h) has no
 * public-from-seed slot yet; wiring this to the libsodium glue
 * (lm_ed25519_sodium.c) is part of first-pairing bring-up. Until
 * then any NULL slot fails generation closed. */
typedef struct {
    void *ctx;
    lm_err_t (*random)(void *ctx, uint8_t *out, size_t len);
    lm_err_t (*ed25519_public_from_seed)(void *ctx,
                                         const uint8_t seed[32],
                                         uint8_t public_out[32]);
    lm_identity_sign_fn sign;     /* matches lm_crypto_ops_t */
    lm_identity_verify_fn verify; /* matches lm_crypto_ops_t */
} lm_provisioning_ops_t;

typedef struct {
    lm_provisioning_state_t state;
    /* True when the stored identity lives in plaintext bench storage
     * (disposable; must never be treated as, or migrated into, a
     * production identity). Set at probe/generation time from the
     * backend attestation, so callers can surface it loudly. */
    bool bench_plaintext_identity;
    uint8_t local_public[LM_IDENTITY_PUBLIC_BYTES]; /* public, not secret */
    uint8_t peer_public[LM_IDENTITY_PUBLIC_BYTES];  /* valid when PAIRED */
} lm_provisioning_t;

void lm_provisioning_init(lm_provisioning_t *prov);

/*
 * Boot probe: load the store and classify. NOT_FOUND ->
 * UNPROVISIONED (LM_OK); local only -> IDENTITY_UNPAIRED; local+peer
 * -> PAIRED; corrupt or any other load failure -> CORRUPT_LOCKED
 * (error returned, pairing stays disabled, record untouched).
 * Refused in RESET_PENDING_REBOOT: note the reboot first.
 * The seed copy from the load is zeroized before return.
 */
lm_err_t lm_provisioning_probe(lm_provisioning_t *prov,
                               const lm_identity_store_t *store);

/*
 * Generate + store a fresh local identity. UNPROVISIONED only.
 * bench_plaintext_ack must be true to use plaintext bench storage
 * (and the store must also have been initialised allowing it);
 * it is ignored when the backend attests encrypted_at_rest.
 * On success *local_public_out (may be NULL) receives the public
 * key and the state is IDENTITY_UNPAIRED. On any failure nothing is
 * persisted by this call and the state stays UNPROVISIONED.
 */
lm_err_t lm_provisioning_generate_identity(
    lm_provisioning_t *prov, const lm_identity_store_t *store,
    const lm_provisioning_ops_t *ops, bool bench_plaintext_ack,
    uint8_t local_public_out[LM_IDENTITY_PUBLIC_BYTES]);

/*
 * Pin the paired phone identity after owner dual confirmation.
 * dual_confirmation_consumed must be true (the one-shot gate from
 * lm_digit_prompt_consume_auth_gate() for this attempt).
 * From IDENTITY_UNPAIRED this is first pairing. From PAIRED, the
 * same peer is an idempotent no-op; a different peer additionally
 * requires allow_replace (re-pairing; caller deletes old bonds).
 */
lm_err_t lm_provisioning_pin_peer(lm_provisioning_t *prov,
                                  const lm_identity_store_t *store,
                                  const uint8_t peer_public[32],
                                  bool dual_confirmation_consumed,
                                  bool allow_replace);

/* Unpair: clear the pinned peer, keep the local identity.
 * radio_bonds_forgotten must attest lm_radio_forget_bonds() ran. */
lm_err_t lm_provisioning_unpair(lm_provisioning_t *prov,
                                const lm_identity_store_t *store,
                                bool radio_bonds_forgotten);

/* Deliberate confirmation token for factory reset. The gesture that
 * produces it is an open owner decision; no radio/phone event may
 * mint this token. */
typedef enum {
    LM_PROVISIONING_RESET_NOT_CONFIRMED = 0,
    LM_PROVISIONING_RESET_OWNER_CONFIRMED
} lm_provisioning_reset_confirmation_t;

/*
 * Factory reset from any state except RESET_PENDING_REBOOT.
 * Requires owner confirmation + quiesced radio. *level_out (may be
 * NULL) reports the store's honest reset level. Success ->
 * RESET_PENDING_REBOOT; failure -> CORRUPT_LOCKED (fail closed).
 * Caller zeroizes RAM copies, forgets bonds if the store erase did
 * not, reboots, then calls lm_provisioning_note_reboot() + probe.
 */
lm_err_t lm_provisioning_factory_reset(
    lm_provisioning_t *prov, const lm_identity_store_t *store,
    lm_provisioning_reset_confirmation_t confirmation,
    bool radio_quiesced, lm_identity_reset_level_t *level_out);

/* After the post-reset reboot: RESET_PENDING_REBOOT -> UNPROVISIONED
 * (probe then re-reads the store and must confirm absence). */
lm_err_t lm_provisioning_note_reboot(lm_provisioning_t *prov);

#endif /* LM_PROVISIONING_H */

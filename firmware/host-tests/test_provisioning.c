/*
 * Host tests for identity provisioning (lm_provisioning) and the
 * first-pairing digit prompt (lm_digit_prompt). Pure logic only:
 * fake identity backend, fake crypto, recording prompt sink. No
 * hardware, radio, speaker, TTS, or real Ed25519 is exercised or
 * claimed. See test_provisioning.h for how to run standalone.
 *
 * The fake crypto below is a deterministic stand-in (public =
 * seed XOR constant, signature = seed-derived bytes) solely to
 * exercise save_verified's sign/verify gate. It is not cryptography
 * and must never be linked into firmware.
 */
#include <stdio.h>
#include <string.h>

#include "lm_digit_prompt.h"
#include "lm_provisioning.h"
#include "test_provisioning.h"

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        g_checks++;                                                        \
        if (!(cond)) {                                                     \
            g_failures++;                                                  \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
        }                                                                  \
    } while (0)

/* ---- fake identity backend --------------------------------------- */

typedef struct {
    uint8_t blob[LM_IDENTITY_RECORD_BYTES];
    size_t len;
    bool present;
    int writes;
    int erase_alls;
} fake_store_t;

static lm_err_t fake_read(void *ctx, const char *key, uint8_t *buf,
                          size_t *len_inout)
{
    (void)key;
    fake_store_t *fake = (fake_store_t *)ctx;
    if (!fake->present) {
        return LM_ERR_NOT_FOUND;
    }
    if (fake->len > *len_inout) {
        *len_inout = fake->len;
        return LM_ERR_INVALID;
    }
    memcpy(buf, fake->blob, fake->len);
    *len_inout = fake->len;
    return LM_OK;
}

static lm_err_t fake_write(void *ctx, const char *key, const uint8_t *data,
                           size_t len)
{
    (void)key;
    fake_store_t *fake = (fake_store_t *)ctx;
    if (len > sizeof(fake->blob)) {
        return LM_ERR_INVALID;
    }
    memcpy(fake->blob, data, len);
    fake->len = len;
    fake->present = true;
    fake->writes++;
    return LM_OK;
}

static lm_err_t fake_erase_key(void *ctx, const char *key)
{
    (void)key;
    ((fake_store_t *)ctx)->present = false;
    return LM_OK;
}

static lm_err_t fake_erase_all(void *ctx)
{
    fake_store_t *fake = (fake_store_t *)ctx;
    memset(fake->blob, 0xFF, sizeof(fake->blob));
    fake->present = false;
    fake->erase_alls++;
    return LM_OK;
}

static lm_identity_backend_t fake_backend(fake_store_t *fake, bool encrypted)
{
    lm_identity_backend_t backend = {
        .ctx = fake,
        .read_blob = fake_read,
        .write_blob = fake_write,
        .erase_key = fake_erase_key,
        .erase_all = fake_erase_all,
        .encrypted_at_rest = encrypted,
    };
    return backend;
}

static lm_identity_store_t make_store(fake_store_t *fake, bool encrypted,
                                      bool allow_plaintext)
{
    lm_identity_store_t store;
    lm_identity_backend_t backend = fake_backend(fake, encrypted);
    CHECK(lm_identity_store_init(&store, &backend, allow_plaintext) ==
          LM_OK);
    return store;
}

/* ---- fake crypto (test-only stand-in, not cryptography) ---------- */

typedef struct {
    uint8_t counter;
    bool fail_random;
    bool zero_random;
    bool corrupt_public;
    int random_calls;
} fake_crypto_t;

static lm_err_t fake_random(void *ctx, uint8_t *out, size_t len)
{
    fake_crypto_t *fake = (fake_crypto_t *)ctx;
    fake->random_calls++;
    if (fake->fail_random) {
        return LM_ERR_HW;
    }
    for (size_t i = 0; i < len; i++) {
        out[i] = fake->zero_random ? 0 : (uint8_t)(fake->counter + i + 1);
    }
    fake->counter = (uint8_t)(fake->counter + 0x40);
    return LM_OK;
}

static lm_err_t fake_public_from_seed(void *ctx, const uint8_t seed[32],
                                      uint8_t public_out[32])
{
    fake_crypto_t *fake = (fake_crypto_t *)ctx;
    for (size_t i = 0; i < 32; i++) {
        public_out[i] = (uint8_t)(seed[i] ^ 0xA5);
    }
    if (fake->corrupt_public) {
        public_out[0] ^= 0xFF; /* seed<->public mismatch */
    }
    return LM_OK;
}

static lm_err_t fake_sign(void *ctx, const uint8_t seed[32],
                          const uint8_t *message, size_t message_len,
                          uint8_t signature_out[64])
{
    (void)ctx;
    (void)message;
    (void)message_len;
    for (size_t i = 0; i < 64; i++) {
        signature_out[i] = (uint8_t)(seed[i % 32] ^ 0xA5);
    }
    return LM_OK;
}

static lm_err_t fake_verify(void *ctx, const uint8_t public_key[32],
                            const uint8_t *message, size_t message_len,
                            const uint8_t signature[64])
{
    (void)ctx;
    (void)message;
    (void)message_len;
    for (size_t i = 0; i < 64; i++) {
        if (signature[i] != public_key[i % 32]) {
            return LM_ERR_AUTH_FAILED;
        }
    }
    return LM_OK;
}

static lm_provisioning_ops_t fake_ops(fake_crypto_t *fake)
{
    lm_provisioning_ops_t ops = {
        .ctx = fake,
        .random = fake_random,
        .ed25519_public_from_seed = fake_public_from_seed,
        .sign = fake_sign,
        .verify = fake_verify,
    };
    return ops;
}

static bool all_zero_bytes(const uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != 0) {
            return false;
        }
    }
    return true;
}

/* ---- provisioning ------------------------------------------------- */

static void test_provisioning_generate_gates(void)
{
    fake_store_t fake;
    fake_crypto_t crypto;
    lm_provisioning_t prov;
    uint8_t public_out[32];

    /* Plaintext backend, no bench allowance anywhere: refused
     * BEFORE generation (CSPRNG never called, nothing written). */
    memset(&fake, 0, sizeof(fake));
    memset(&crypto, 0, sizeof(crypto));
    lm_identity_store_t store = make_store(&fake, false, false);
    lm_provisioning_ops_t ops = fake_ops(&crypto);
    lm_provisioning_init(&prov);
    CHECK(lm_provisioning_probe(&prov, &store) == LM_OK);
    CHECK(prov.state == LM_PROVISIONING_UNPROVISIONED);
    CHECK(lm_provisioning_generate_identity(&prov, &store, &ops, false,
                                            public_out) ==
          LM_ERR_NOT_SUPPORTED);
    CHECK(crypto.random_calls == 0);
    CHECK(fake.writes == 0 && !fake.present);
    CHECK(prov.state == LM_PROVISIONING_UNPROVISIONED);
    CHECK(all_zero_bytes(public_out, sizeof(public_out)));

    /* Store allows bench plaintext but this call does not ack it. */
    store = make_store(&fake, false, true);
    CHECK(lm_provisioning_generate_identity(&prov, &store, &ops, false,
                                            NULL) == LM_ERR_NOT_SUPPORTED);
    CHECK(crypto.random_calls == 0 && fake.writes == 0);

    /* Both gates open: bench identity stored and flagged disposable. */
    CHECK(lm_provisioning_generate_identity(&prov, &store, &ops, true,
                                            public_out) == LM_OK);
    CHECK(prov.state == LM_PROVISIONING_IDENTITY_UNPAIRED);
    CHECK(prov.bench_plaintext_identity);
    CHECK(fake.present && fake.len == LM_IDENTITY_RECORD_BYTES);
    CHECK(!all_zero_bytes(public_out, sizeof(public_out)));
    CHECK(memcmp(public_out, prov.local_public, 32) == 0);

    /* No regeneration over an existing identity. */
    CHECK(lm_provisioning_generate_identity(&prov, &store, &ops, true,
                                            NULL) == LM_ERR_INVALID);

    /* Probe reclassifies from storage; bench flag survives probe. */
    lm_provisioning_init(&prov);
    CHECK(lm_provisioning_probe(&prov, &store) == LM_OK);
    CHECK(prov.state == LM_PROVISIONING_IDENTITY_UNPAIRED);
    CHECK(prov.bench_plaintext_identity);

    /* Encrypted backend: no bench ack needed, not flagged. */
    memset(&fake, 0, sizeof(fake));
    memset(&crypto, 0, sizeof(crypto));
    store = make_store(&fake, true, false);
    ops = fake_ops(&crypto);
    lm_provisioning_init(&prov);
    CHECK(lm_provisioning_generate_identity(&prov, &store, &ops, false,
                                            NULL) == LM_OK);
    CHECK(!prov.bench_plaintext_identity);

    /* Missing ops slot fails closed before generation. */
    memset(&fake, 0, sizeof(fake));
    memset(&crypto, 0, sizeof(crypto));
    store = make_store(&fake, true, false);
    ops = fake_ops(&crypto);
    ops.ed25519_public_from_seed = NULL;
    lm_provisioning_init(&prov);
    CHECK(lm_provisioning_generate_identity(&prov, &store, &ops, false,
                                            NULL) == LM_ERR_NOT_SUPPORTED);
    CHECK(crypto.random_calls == 0 && !fake.present);

    /* CSPRNG failure and all-zero CSPRNG output: nothing stored. */
    ops = fake_ops(&crypto);
    crypto.fail_random = true;
    CHECK(lm_provisioning_generate_identity(&prov, &store, &ops, false,
                                            NULL) == LM_ERR_HW);
    crypto.fail_random = false;
    crypto.zero_random = true;
    CHECK(lm_provisioning_generate_identity(&prov, &store, &ops, false,
                                            NULL) == LM_ERR_HW);
    CHECK(!fake.present);
    CHECK(prov.state == LM_PROVISIONING_UNPROVISIONED);

    /* Seed<->public mismatch: save_verified refuses, nothing stored. */
    crypto.zero_random = false;
    crypto.corrupt_public = true;
    CHECK(lm_provisioning_generate_identity(&prov, &store, &ops, false,
                                            NULL) == LM_ERR_AUTH_FAILED);
    CHECK(!fake.present);
    CHECK(prov.state == LM_PROVISIONING_UNPROVISIONED);
}

static void test_provisioning_pin_unpair_reset(void)
{
    fake_store_t fake;
    fake_crypto_t crypto;
    memset(&fake, 0, sizeof(fake));
    memset(&crypto, 0, sizeof(crypto));
    lm_identity_store_t store = make_store(&fake, true, false);
    lm_provisioning_ops_t ops = fake_ops(&crypto);
    lm_provisioning_t prov;
    lm_provisioning_init(&prov);
    CHECK(lm_provisioning_generate_identity(&prov, &store, &ops, false,
                                            NULL) == LM_OK);

    uint8_t peer[32];
    uint8_t peer2[32];
    memset(peer, 0x11, sizeof(peer));
    memset(peer2, 0x22, sizeof(peer2));

    /* Pinning before dual confirmation is refused. */
    CHECK(lm_provisioning_pin_peer(&prov, &store, peer, false, false) ==
          LM_ERR_AUTH_FAILED);
    CHECK(prov.state == LM_PROVISIONING_IDENTITY_UNPAIRED);
    /* Reflection (peer == local) and zero peer refused. */
    CHECK(lm_provisioning_pin_peer(&prov, &store, prov.local_public, true,
                                   false) == LM_ERR_INVALID);
    uint8_t zero_peer[32] = {0};
    CHECK(lm_provisioning_pin_peer(&prov, &store, zero_peer, true, false) ==
          LM_ERR_INVALID);

    CHECK(lm_provisioning_pin_peer(&prov, &store, peer, true, false) ==
          LM_OK);
    CHECK(prov.state == LM_PROVISIONING_PAIRED);
    /* Same peer again: idempotent. Different peer needs replace. */
    CHECK(lm_provisioning_pin_peer(&prov, &store, peer, true, false) ==
          LM_OK);
    CHECK(lm_provisioning_pin_peer(&prov, &store, peer2, true, false) ==
          LM_ERR_INVALID);
    CHECK(lm_provisioning_pin_peer(&prov, &store, peer2, true, true) ==
          LM_OK);
    CHECK(memcmp(prov.peer_public, peer2, 32) == 0);

    /* Probe sees the pinned peer. */
    lm_provisioning_init(&prov);
    CHECK(lm_provisioning_probe(&prov, &store) == LM_OK);
    CHECK(prov.state == LM_PROVISIONING_PAIRED);
    CHECK(memcmp(prov.peer_public, peer2, 32) == 0);

    /* Unpair needs bonds-forgotten attestation. */
    CHECK(lm_provisioning_unpair(&prov, &store, false) == LM_ERR_INVALID);
    CHECK(prov.state == LM_PROVISIONING_PAIRED);
    CHECK(lm_provisioning_unpair(&prov, &store, true) == LM_OK);
    CHECK(prov.state == LM_PROVISIONING_IDENTITY_UNPAIRED);
    CHECK(all_zero_bytes(prov.peer_public, sizeof(prov.peer_public)));

    /* Factory reset gates: confirmation + quiesced radio. */
    lm_identity_reset_level_t level = LM_IDENTITY_RESET_NONE;
    CHECK(lm_provisioning_factory_reset(
              &prov, &store, LM_PROVISIONING_RESET_NOT_CONFIRMED, true,
              &level) == LM_ERR_INVALID);
    CHECK(lm_provisioning_factory_reset(
              &prov, &store, LM_PROVISIONING_RESET_OWNER_CONFIRMED, false,
              &level) == LM_ERR_INVALID);
    CHECK(fake.present); /* untouched by refused resets */
    CHECK(lm_provisioning_factory_reset(
              &prov, &store, LM_PROVISIONING_RESET_OWNER_CONFIRMED, true,
              &level) == LM_OK);
    CHECK(level == LM_IDENTITY_RESET_STORE_ERASED);
    CHECK(prov.state == LM_PROVISIONING_RESET_PENDING_REBOOT);
    CHECK(!fake.present && fake.erase_alls == 1);

    /* No re-provisioning or probe until the reboot is noted. */
    CHECK(lm_provisioning_generate_identity(&prov, &store, &ops, false,
                                            NULL) == LM_ERR_INVALID);
    CHECK(lm_provisioning_probe(&prov, &store) == LM_ERR_INVALID);
    CHECK(lm_provisioning_note_reboot(&prov) == LM_OK);
    CHECK(lm_provisioning_probe(&prov, &store) == LM_OK);
    CHECK(prov.state == LM_PROVISIONING_UNPROVISIONED);
    /* Fresh identity after reset is a new identity, not the old. */
    uint8_t old_public[32];
    memcpy(old_public, prov.local_public, 32);
    CHECK(lm_provisioning_generate_identity(&prov, &store, &ops, false,
                                            NULL) == LM_OK);
    CHECK(memcmp(old_public, prov.local_public, 32) != 0 ||
          all_zero_bytes(old_public, 32));
}

static void test_provisioning_corrupt_locked(void)
{
    fake_store_t fake;
    fake_crypto_t crypto;
    memset(&fake, 0, sizeof(fake));
    memset(&crypto, 0, sizeof(crypto));
    lm_identity_store_t store = make_store(&fake, true, false);
    lm_provisioning_ops_t ops = fake_ops(&crypto);
    lm_provisioning_t prov;
    lm_provisioning_init(&prov);
    CHECK(lm_provisioning_generate_identity(&prov, &store, &ops, false,
                                            NULL) == LM_OK);

    fake.blob[20] ^= 0xFF; /* corrupt the stored record */
    lm_provisioning_init(&prov);
    CHECK(lm_provisioning_probe(&prov, &store) == LM_ERR_CORRUPT);
    CHECK(prov.state == LM_PROVISIONING_CORRUPT_LOCKED);
    CHECK(fake.present); /* never auto-erased */
    /* Generation and pinning refused while locked. */
    CHECK(lm_provisioning_generate_identity(&prov, &store, &ops, false,
                                            NULL) == LM_ERR_INVALID);
    uint8_t peer[32];
    memset(peer, 0x33, sizeof(peer));
    CHECK(lm_provisioning_pin_peer(&prov, &store, peer, true, true) ==
          LM_ERR_INVALID);
    /* Owner factory reset is the recovery path. */
    CHECK(lm_provisioning_factory_reset(
              &prov, &store, LM_PROVISIONING_RESET_OWNER_CONFIRMED, true,
              NULL) == LM_OK);
    CHECK(lm_provisioning_note_reboot(&prov) == LM_OK);
    CHECK(lm_provisioning_probe(&prov, &store) == LM_OK);
    CHECK(prov.state == LM_PROVISIONING_UNPROVISIONED);
}

/* ---- digit prompt -------------------------------------------------- */

typedef struct {
    lm_digit_prompt_token_t tokens[32];
    size_t count;
    int fail_on_call; /* 1-based sink call to fail; 0 = never */
} recording_sink_t;

static lm_err_t recording_sink(void *ctx,
                               const lm_digit_prompt_token_t *token)
{
    recording_sink_t *sink = (recording_sink_t *)ctx;
    sink->count++;
    if (sink->fail_on_call != 0 &&
        sink->count == (size_t)sink->fail_on_call) {
        return LM_ERR_HW;
    }
    if (sink->count <= sizeof(sink->tokens) / sizeof(sink->tokens[0])) {
        sink->tokens[sink->count - 1] = *token;
    }
    return LM_OK;
}

static bool sequence_is_zeroized(const lm_digit_prompt_t *prompt)
{
    const uint8_t *bytes = (const uint8_t *)&prompt->sequence;
    return all_zero_bytes(bytes, sizeof(prompt->sequence));
}

static lm_digit_prompt_t open_prompt(uint32_t now_ms, const char *code)
{
    lm_digit_prompt_t prompt;
    uint32_t actions = 0;
    lm_digit_prompt_init(&prompt);
    CHECK(lm_digit_prompt_open_window(&prompt,
                                      LM_PAIRING_GESTURE_PHYSICAL_HOLD,
                                      false, now_ms, &actions) == LM_OK);
    CHECK(lm_digit_prompt_begin_attempt(&prompt, code, now_ms + 100,
                                        &actions) == LM_OK);
    CHECK((actions & LM_PAIRING_ACTION_SPEAK_CODE) != 0);
    return prompt;
}

static void test_digit_prompt_sequence_and_route(void)
{
    /* Pure sequence shape: 4 digits, group pause, 4 digits, end. */
    uint8_t digits[LM_PAIRING_CODE_DIGITS] = {0, 1, 2, 3, 4, 5, 6, 7};
    lm_digit_prompt_sequence_t seq;
    CHECK(lm_digit_prompt_build_sequence(digits, &seq) == LM_OK);
    CHECK(seq.count == LM_DIGIT_PROMPT_SEQUENCE_TOKENS);
    CHECK(seq.tokens[0].kind == LM_DIGIT_PROMPT_TOKEN_DIGIT &&
          seq.tokens[0].digit == 0);
    CHECK(seq.tokens[4].kind == LM_DIGIT_PROMPT_TOKEN_GROUP_PAUSE);
    CHECK(seq.tokens[5].kind == LM_DIGIT_PROMPT_TOKEN_DIGIT &&
          seq.tokens[5].digit == 4);
    CHECK(seq.tokens[9].kind == LM_DIGIT_PROMPT_TOKEN_END);
    digits[3] = 10; /* out of range */
    CHECK(lm_digit_prompt_build_sequence(digits, &seq) == LM_ERR_INVALID);
    CHECK(all_zero_bytes((const uint8_t *)&seq, sizeof(seq)));

    /* Wrong route: refused, sink untouched, attempt unharmed and
     * still playable privately. No phone-speaker fallback exists. */
    lm_digit_prompt_t prompt = open_prompt(0, "01234567");
    recording_sink_t sink;
    memset(&sink, 0, sizeof(sink));
    uint32_t actions = 0;
    CHECK(lm_digit_prompt_play(&prompt, LM_AUDIO_ROUTE_NONE,
                               recording_sink, &sink, 200, &actions) ==
          LM_ERR_INVALID);
    CHECK(lm_digit_prompt_play(&prompt, (lm_audio_route_t)99,
                               recording_sink, &sink, 200, &actions) ==
          LM_ERR_INVALID);
    CHECK(sink.count == 0);
    CHECK(lm_digit_prompt_state(&prompt) ==
          LM_PAIRING_AWAITING_CONFIRM);
    CHECK(!lm_digit_prompt_auth_gate_open(&prompt));

    /* Confirmation before any delivery counts for neither side. */
    CHECK(lm_digit_prompt_button(&prompt, LM_BUTTON_SHORT, 200,
                                 &actions) == LM_ERR_INVALID);
    CHECK(lm_digit_prompt_phone_confirm(&prompt, true, 200, &actions) ==
          LM_ERR_INVALID);
    CHECK(lm_digit_prompt_state(&prompt) ==
          LM_PAIRING_AWAITING_CONFIRM);

    /* Private delivery: grouped tokens in order, sequence zeroized
     * after delivery, gate still shut until both sides confirm. */
    CHECK(lm_digit_prompt_play(&prompt, LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                               recording_sink, &sink, 300, &actions) ==
          LM_OK);
    CHECK((actions & LM_PAIRING_ACTION_SPEAK_CODE) != 0);
    CHECK(sink.count == LM_DIGIT_PROMPT_SEQUENCE_TOKENS);
    CHECK(sink.tokens[0].digit == 0 && sink.tokens[3].digit == 3);
    CHECK(sink.tokens[4].kind == LM_DIGIT_PROMPT_TOKEN_GROUP_PAUSE);
    CHECK(sink.tokens[5].digit == 4 && sink.tokens[8].digit == 7);
    CHECK(sequence_is_zeroized(&prompt));
    CHECK(!lm_digit_prompt_auth_gate_open(&prompt));
}

static void test_digit_prompt_dual_confirm_gate(void)
{
    recording_sink_t sink;
    uint32_t actions = 0;

    /* Glasses first, then phone: gate opens only after both. */
    lm_digit_prompt_t prompt = open_prompt(0, "12345678");
    memset(&sink, 0, sizeof(sink));
    CHECK(lm_digit_prompt_play(&prompt, LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                               recording_sink, &sink, 200, &actions) ==
          LM_OK);
    CHECK(lm_digit_prompt_button(&prompt, LM_BUTTON_EXTRA_LONG, 300,
                                 &actions) == LM_ERR_INVALID);
    CHECK(lm_digit_prompt_button(&prompt, LM_BUTTON_SHORT, 300,
                                 &actions) == LM_OK);
    CHECK(!lm_digit_prompt_auth_gate_open(&prompt)); /* phone pending */
    CHECK(lm_digit_prompt_consume_auth_gate(&prompt) ==
          LM_ERR_AUTH_FAILED);
    CHECK(lm_digit_prompt_phone_confirm(&prompt, true, 400, &actions) ==
          LM_OK);
    CHECK((actions & LM_PAIRING_ACTION_ACCEPTED) != 0);
    CHECK(lm_digit_prompt_auth_gate_open(&prompt));
    /* One-shot consumption zeroizes code + sequence. */
    CHECK(lm_digit_prompt_consume_auth_gate(&prompt) == LM_OK);
    CHECK(!lm_digit_prompt_auth_gate_open(&prompt));
    CHECK(lm_digit_prompt_consume_auth_gate(&prompt) ==
          LM_ERR_AUTH_FAILED);
    CHECK(prompt.pairing.code[0] == 0);
    CHECK(sequence_is_zeroized(&prompt));
    CHECK(lm_digit_prompt_state(&prompt) == LM_PAIRING_IDLE);

    /* Phone first, then glasses: same gate. */
    prompt = open_prompt(0, "12345678");
    memset(&sink, 0, sizeof(sink));
    CHECK(lm_digit_prompt_play(&prompt, LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                               recording_sink, &sink, 200, &actions) ==
          LM_OK);
    CHECK(lm_digit_prompt_phone_confirm(&prompt, true, 300, &actions) ==
          LM_OK);
    CHECK(!lm_digit_prompt_auth_gate_open(&prompt));
    CHECK(lm_digit_prompt_button(&prompt, LM_BUTTON_SHORT, 400,
                                 &actions) == LM_OK);
    CHECK(lm_digit_prompt_auth_gate_open(&prompt));

    /* Abort after dual confirmation but before consumption kills
     * the gate and demands bond deletion. */
    actions = lm_digit_prompt_abort(&prompt, 500);
    CHECK((actions & LM_PAIRING_ACTION_DELETE_BOND) != 0);
    CHECK((actions & LM_PAIRING_ACTION_DISCONNECT) != 0);
    CHECK(!lm_digit_prompt_auth_gate_open(&prompt));
    CHECK(prompt.pairing.code[0] == 0);
}

static void test_digit_prompt_abort_paths(void)
{
    recording_sink_t sink;
    uint32_t actions = 0;

    /* Reject (long press): failure counted, code zeroized, bond
     * deletion + disconnect demanded. */
    lm_digit_prompt_t prompt = open_prompt(0, "12345678");
    memset(&sink, 0, sizeof(sink));
    CHECK(lm_digit_prompt_play(&prompt, LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                               recording_sink, &sink, 200, &actions) ==
          LM_OK);
    CHECK(lm_digit_prompt_button(&prompt, LM_BUTTON_LONG, 300, &actions) ==
          LM_ERR_AUTH_FAILED);
    CHECK((actions & LM_PAIRING_ACTION_DELETE_BOND) != 0);
    CHECK((actions & LM_PAIRING_ACTION_STOP_SPEECH) != 0);
    CHECK(prompt.pairing.consecutive_failures == 1);
    CHECK(prompt.pairing.code[0] == 0);
    CHECK(sequence_is_zeroized(&prompt));
    CHECK(!lm_digit_prompt_auth_gate_open(&prompt));

    /* Phone mismatch: same abort accounting. */
    prompt = open_prompt(0, "12345678");
    memset(&sink, 0, sizeof(sink));
    CHECK(lm_digit_prompt_play(&prompt, LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                               recording_sink, &sink, 200, &actions) ==
          LM_OK);
    CHECK(lm_digit_prompt_phone_confirm(&prompt, false, 300, &actions) ==
          LM_ERR_AUTH_FAILED);
    CHECK(prompt.pairing.consecutive_failures == 1);
    CHECK(prompt.pairing.code[0] == 0);

    /* Second attempt in one window aborts; no fresh code accepted. */
    prompt = open_prompt(0, "12345678");
    CHECK(lm_digit_prompt_begin_attempt(&prompt, "87654321", 200,
                                        &actions) == LM_ERR_AUTH_FAILED);
    CHECK(prompt.pairing.consecutive_failures == 1);
    CHECK(prompt.pairing.code[0] == 0);
    CHECK(lm_digit_prompt_state(&prompt) == LM_PAIRING_IDLE);

    /* Timeout via poll: failure counted, zeroized. */
    prompt = open_prompt(0, "12345678");
    memset(&sink, 0, sizeof(sink));
    CHECK(lm_digit_prompt_play(&prompt, LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                               recording_sink, &sink, 200, &actions) ==
          LM_OK);
    actions = lm_digit_prompt_poll(&prompt, LM_PAIRING_WINDOW_MS);
    CHECK((actions & LM_PAIRING_ACTION_DELETE_BOND) != 0);
    CHECK(prompt.pairing.consecutive_failures == 1);
    CHECK(prompt.pairing.code[0] == 0);
    CHECK(sequence_is_zeroized(&prompt));

    /* Play after expiry aborts with failure accounting. */
    prompt = open_prompt(0, "12345678");
    memset(&sink, 0, sizeof(sink));
    CHECK(lm_digit_prompt_play(&prompt, LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                               recording_sink, &sink,
                               LM_PAIRING_WINDOW_MS, &actions) ==
          LM_ERR_AUTH_FAILED);
    CHECK(sink.count == 0);
    CHECK(prompt.pairing.consecutive_failures == 1);
    CHECK(prompt.pairing.code[0] == 0);

    /* Sink failure mid-sequence aborts the whole attempt. */
    prompt = open_prompt(0, "12345678");
    memset(&sink, 0, sizeof(sink));
    sink.fail_on_call = 3;
    CHECK(lm_digit_prompt_play(&prompt, LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                               recording_sink, &sink, 200, &actions) ==
          LM_ERR_HW);
    CHECK((actions & LM_PAIRING_ACTION_DELETE_BOND) != 0);
    CHECK((actions & LM_PAIRING_ACTION_DISCONNECT) != 0);
    CHECK(prompt.pairing.consecutive_failures == 1);
    CHECK(prompt.pairing.code[0] == 0);
    CHECK(sequence_is_zeroized(&prompt));
    CHECK(!prompt.delivered_once);
}

static void test_digit_prompt_plays_and_lockout(void)
{
    recording_sink_t sink;
    uint32_t actions = 0;

    /* Repeats inside the window: same attempt, capped. */
    lm_digit_prompt_t prompt = open_prompt(0, "12345678");
    memset(&sink, 0, sizeof(sink));
    for (uint32_t i = 0; i < LM_DIGIT_PROMPT_MAX_PLAYS; i++) {
        CHECK(lm_digit_prompt_play(&prompt,
                                   LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                                   recording_sink, &sink, 200 + i * 1000,
                                   &actions) == LM_OK);
    }
    CHECK(prompt.plays == LM_DIGIT_PROMPT_MAX_PLAYS);
    size_t delivered = sink.count;
    CHECK(lm_digit_prompt_play(&prompt, LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                               recording_sink, &sink, 600, &actions) ==
          LM_ERR_INVALID);
    CHECK(sink.count == delivered); /* cap: nothing more spoken */
    /* Confirmation still possible after the cap. */
    CHECK(lm_digit_prompt_button(&prompt, LM_BUTTON_SHORT, 700,
                                 &actions) == LM_OK);
    CHECK(lm_digit_prompt_phone_confirm(&prompt, true, 800, &actions) ==
          LM_OK);
    CHECK(lm_digit_prompt_auth_gate_open(&prompt));

    /* Lockout backoff: 3 failures lock the window out; opening is
     * refused during lockout and allowed after it is served. */
    lm_digit_prompt_init(&prompt);
    uint32_t now = 0;
    for (int attempt = 0; attempt < 3; attempt++) {
        CHECK(lm_digit_prompt_open_window(
                  &prompt, LM_PAIRING_GESTURE_PHYSICAL_HOLD, false, now,
                  &actions) == LM_OK);
        CHECK(lm_digit_prompt_begin_attempt(&prompt, "12345678", now + 100,
                                            &actions) == LM_OK);
        actions = lm_digit_prompt_abort(&prompt, now + 200);
        now += 1000;
    }
    CHECK(lm_digit_prompt_state(&prompt) == LM_PAIRING_LOCKED_OUT);
    CHECK(prompt.pairing.consecutive_failures == 3);
    CHECK(lm_digit_prompt_lockout_remaining_ms(&prompt, now) > 0);
    CHECK(lm_digit_prompt_open_window(&prompt,
                                      LM_PAIRING_GESTURE_PHYSICAL_HOLD,
                                      false, now, &actions) ==
          LM_ERR_INVALID);
    uint32_t after = now + LM_PAIRING_LOCKOUT_BASE_MS + 1000;
    CHECK(lm_digit_prompt_lockout_remaining_ms(&prompt, after) == 0);
    CHECK(lm_digit_prompt_open_window(&prompt,
                                      LM_PAIRING_GESTURE_PHYSICAL_HOLD,
                                      false, after, &actions) == LM_OK);
}

int lm_test_provisioning(void)
{
    g_checks = 0;
    g_failures = 0;
    test_provisioning_generate_gates();
    test_provisioning_pin_unpair_reset();
    test_provisioning_corrupt_locked();
    test_digit_prompt_sequence_and_route();
    test_digit_prompt_dual_confirm_gate();
    test_digit_prompt_abort_paths();
    test_digit_prompt_plays_and_lockout();
    printf("provisioning/digit-prompt: %d checks, %d failures\n", g_checks,
           g_failures);
    return g_failures;
}

#ifdef LM_TEST_PROVISIONING_MAIN
int main(void)
{
    int failures = lm_test_provisioning();
    printf("%s\n", failures == 0 ? "PASS" : "FAIL");
    return failures == 0 ? 0 : 1;
}
#endif

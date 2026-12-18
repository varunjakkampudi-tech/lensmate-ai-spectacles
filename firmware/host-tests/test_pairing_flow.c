/*
 * Host tests for lm_pairing_flow (app_main pairing wiring logic).
 * Fake ops record every call in order; assertions pin the fail-closed
 * sequencing: no window without gesture+prerequisites, rollback on
 * partial open, no protocol accept before dual confirmation, bond
 * deletion + disconnect on every abort. The fake play_digits stands
 * in for the private digit player; no assets or hardware exist here.
 */
#include "test_pairing_flow.h"

#include <stdio.h>
#include <string.h>

#include "lm_pairing_flow.h"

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

typedef struct {
    char log[512]; /* call-order trace, one letter per op */
    lm_err_t open_protocol_err;
    lm_err_t advertising_err;
    lm_err_t confirm_err;
    lm_err_t play_err;
    int confirm_accept_calls;
    int confirm_reject_calls;
    uint32_t open_duration_ms;
} fake_ops_t;

static void trace(fake_ops_t *fake, char mark)
{
    size_t len = strlen(fake->log);
    if (len + 1 < sizeof(fake->log)) {
        fake->log[len] = mark;
        fake->log[len + 1] = '\0';
    }
}

static lm_err_t fake_open_protocol(void *ctx, uint32_t now_ms,
                                   uint32_t duration_ms)
{
    (void)now_ms;
    fake_ops_t *fake = (fake_ops_t *)ctx;
    trace(fake, 'O');
    fake->open_duration_ms = duration_ms;
    return fake->open_protocol_err;
}

static void fake_close_protocol(void *ctx)
{
    trace((fake_ops_t *)ctx, 'C');
}

static lm_err_t fake_advertising(void *ctx, bool pairing_window)
{
    fake_ops_t *fake = (fake_ops_t *)ctx;
    trace(fake, pairing_window ? 'A' : 'a');
    return pairing_window ? fake->advertising_err : LM_OK;
}

static lm_err_t fake_confirm(void *ctx, bool accept, uint32_t now_ms)
{
    (void)now_ms;
    fake_ops_t *fake = (fake_ops_t *)ctx;
    trace(fake, accept ? 'Y' : 'N');
    if (accept) {
        fake->confirm_accept_calls++;
    } else {
        fake->confirm_reject_calls++;
    }
    return fake->confirm_err;
}

/* Stand-in for the private digit player: delivers through
 * lm_digit_prompt_play with a sink that only counts tokens, on the
 * private route. The code itself is never inspected here. */
static lm_err_t counting_sink(void *ctx,
                              const lm_digit_prompt_token_t *token)
{
    (void)token;
    (*(int *)ctx)++;
    return LM_OK;
}

static lm_err_t fake_play(void *ctx, lm_digit_prompt_t *prompt,
                          uint32_t now_ms)
{
    fake_ops_t *fake = (fake_ops_t *)ctx;
    trace(fake, 'P');
    if (fake->play_err != LM_OK) {
        return fake->play_err;
    }
    int tokens = 0;
    uint32_t actions = 0;
    lm_err_t err = lm_digit_prompt_play(prompt,
                                        LM_AUDIO_ROUTE_GLASSES_PRIVATE,
                                        counting_sink, &tokens, now_ms,
                                        &actions);
    CHECK(err == LM_OK || err == LM_ERR_INVALID); /* INVALID = play cap */
    if (err == LM_OK) {
        CHECK(tokens == (int)LM_DIGIT_PROMPT_SEQUENCE_TOKENS);
    }
    return err;
}

static void fake_stop_speech(void *ctx) { trace((fake_ops_t *)ctx, 'S'); }
static void fake_delete_bond(void *ctx) { trace((fake_ops_t *)ctx, 'D'); }
static void fake_disconnect(void *ctx) { trace((fake_ops_t *)ctx, 'X'); }

static lm_pairing_flow_t make_flow(fake_ops_t *fake)
{
    memset(fake, 0, sizeof(*fake));
    lm_pairing_flow_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.ctx = fake;
    ops.open_protocol_window = fake_open_protocol;
    ops.close_protocol_window = fake_close_protocol;
    ops.set_advertising_pairing = fake_advertising;
    ops.confirm_protocol = fake_confirm;
    ops.play_digits = fake_play;
    ops.stop_speech = fake_stop_speech;
    ops.delete_bond = fake_delete_bond;
    ops.disconnect = fake_disconnect;
    lm_pairing_flow_t flow;
    lm_pairing_flow_init(&flow, &ops, LM_PAIRING_GESTURE_KIND_EXTRA_LONG);
    return flow;
}

static lm_pairing_flow_context_t ready_context(void)
{
    lm_pairing_flow_context_t context;
    memset(&context, 0, sizeof(context));
    context.protocol_ready = true;
    context.digit_player_ready = true;
    context.capture_idle = true;
    return context;
}

static void test_gesture_refusals_open_nothing(void)
{
    fake_ops_t fake;
    lm_pairing_flow_t flow = make_flow(&fake);
    lm_pairing_flow_context_t context = ready_context();

    /* Short/long presses are not the gesture. */
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_SHORT, &context,
                                    1000) == LM_OK);
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_LONG, &context,
                                    2000) == LM_OK);
    /* Extra-long while connected means video, never pairing. */
    context.connected = true;
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_EXTRA_LONG, &context,
                                    3000) == LM_OK);
    context.connected = false;
    context.bonded_session_active = true;
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_EXTRA_LONG, &context,
                                    4000) == LM_OK);
    context.bonded_session_active = false;

    /* Completed gesture but a prerequisite is missing: refused before
     * any layer opens. This is today's build (no digit assets). */
    context.digit_player_ready = false;
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_EXTRA_LONG, &context,
                                    5000) == LM_ERR_NOT_SUPPORTED);
    context.digit_player_ready = true;
    context.protocol_ready = false;
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_EXTRA_LONG, &context,
                                    6000) == LM_ERR_NOT_SUPPORTED);
    context.protocol_ready = true;
    context.capture_idle = false;
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_EXTRA_LONG, &context,
                                    7000) == LM_ERR_NOT_SUPPORTED);

    CHECK(fake.log[0] == '\0'); /* no op was ever called */
    CHECK(!lm_pairing_flow_window_open(&flow));
    CHECK(lm_pairing_flow_state(&flow) == LM_PAIRING_IDLE);
}

static void test_open_rollback(void)
{
    fake_ops_t fake;
    lm_pairing_flow_t flow = make_flow(&fake);
    lm_pairing_flow_context_t context = ready_context();

    /* Protocol window refuses: policy window rolled back, nothing
     * advertised, no bond/disconnect (none exists yet). */
    fake.open_protocol_err = LM_ERR_INVALID;
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_EXTRA_LONG, &context,
                                    1000) == LM_ERR_INVALID);
    CHECK(!lm_pairing_flow_window_open(&flow));
    CHECK(lm_pairing_flow_state(&flow) == LM_PAIRING_IDLE);
    CHECK(strchr(fake.log, 'A') == NULL);
    CHECK(strchr(fake.log, 'D') == NULL);

    /* Advertising refuses: protocol window closed again. */
    flow = make_flow(&fake);
    fake.advertising_err = LM_ERR_HW;
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_EXTRA_LONG, &context,
                                    1000) == LM_ERR_HW);
    CHECK(!lm_pairing_flow_window_open(&flow));
    CHECK(lm_pairing_flow_state(&flow) == LM_PAIRING_IDLE);
    CHECK(strstr(fake.log, "OASCa") != NULL); /* open, adv fail, rollback */
}

static void test_full_flow_dual_confirmation(void)
{
    fake_ops_t fake;
    lm_pairing_flow_t flow = make_flow(&fake);
    lm_pairing_flow_context_t context = ready_context();

    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_EXTRA_LONG, &context,
                                    1000) == LM_OK);
    CHECK(lm_pairing_flow_window_open(&flow));
    CHECK(fake.open_duration_ms == LM_PAIRING_WINDOW_MS);
    CHECK(strcmp(fake.log, "OA") == 0);

    /* Second gesture inside the window does not extend it. */
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_EXTRA_LONG, &context,
                                    2000) == LM_OK);
    CHECK(strcmp(fake.log, "OA") == 0);

    CHECK(lm_pairing_flow_on_confirmation_required(&flow, "12345678", true,
                                                   3000) == LM_OK);
    CHECK(lm_pairing_flow_state(&flow) == LM_PAIRING_AWAITING_CONFIRM);

    /* Glasses accept alone never confirms to the protocol: the phone
     * side is still outstanding. */
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_SHORT, &context,
                                    4000) == LM_OK);
    CHECK(fake.confirm_accept_calls == 0);
    CHECK(!lm_pairing_flow_take_dual_confirmation(&flow));

    /* Phone side lands: gate consumed once, protocol confirmed. */
    CHECK(lm_pairing_flow_phone_confirm(&flow, true, 5000) == LM_OK);
    CHECK(fake.confirm_accept_calls == 1);
    CHECK(fake.confirm_reject_calls == 0);
    CHECK(!lm_pairing_flow_window_open(&flow));
    CHECK(lm_pairing_flow_take_dual_confirmation(&flow));
    CHECK(!lm_pairing_flow_take_dual_confirmation(&flow)); /* one-shot */
    /* Protocol window was consumed by confirm, never closed first. */
    CHECK(strchr(fake.log, 'C') == NULL);
}

static void test_reject_and_play_failure_abort(void)
{
    fake_ops_t fake;
    lm_pairing_flow_context_t context = ready_context();

    /* Owner rejects on the glasses: protocol rejected, bond deleted,
     * disconnected, advertising back to bonded idle. */
    lm_pairing_flow_t flow = make_flow(&fake);
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_EXTRA_LONG, &context,
                                    1000) == LM_OK);
    CHECK(lm_pairing_flow_on_confirmation_required(&flow, "12345678", true,
                                                   2000) == LM_OK);
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_LONG, &context,
                                    3000) == LM_ERR_AUTH_FAILED);
    CHECK(fake.confirm_reject_calls == 1);
    CHECK(fake.confirm_accept_calls == 0);
    CHECK(strchr(fake.log, 'D') != NULL);
    CHECK(strchr(fake.log, 'X') != NULL);
    CHECK(!lm_pairing_flow_window_open(&flow));
    CHECK(lm_pairing_flow_state(&flow) == LM_PAIRING_IDLE);

    /* Speaker path fails mid-code: same abort, never confirm. */
    flow = make_flow(&fake);
    fake.play_err = LM_ERR_HW;
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_EXTRA_LONG, &context,
                                    1000) == LM_OK);
    CHECK(lm_pairing_flow_on_confirmation_required(&flow, "12345678", true,
                                                   2000) == LM_ERR_HW);
    CHECK(fake.confirm_reject_calls == 1);
    CHECK(fake.confirm_accept_calls == 0);
    CHECK(strchr(fake.log, 'D') != NULL);
    CHECK(strchr(fake.log, 'X') != NULL);

    /* Confirmation with no window open (protocol should prevent it;
     * fail closed anyway): rejected + bond deleted + disconnect. */
    flow = make_flow(&fake);
    CHECK(lm_pairing_flow_on_confirmation_required(&flow, "12345678", true,
                                                   1000) ==
          LM_ERR_NOT_SUPPORTED);
    CHECK(fake.confirm_reject_calls == 1);
    CHECK(strchr(fake.log, 'D') != NULL);
    CHECK(strchr(fake.log, 'X') != NULL);
}

static void test_expiry_and_abort(void)
{
    fake_ops_t fake;
    lm_pairing_flow_context_t context = ready_context();

    /* Unused window expires: closes, advertising restored, no bond
     * deletion and no protocol reject (no attempt existed). */
    lm_pairing_flow_t flow = make_flow(&fake);
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_EXTRA_LONG, &context,
                                    1000) == LM_OK);
    lm_pairing_flow_poll(&flow, 1000 + LM_PAIRING_WINDOW_MS);
    CHECK(!lm_pairing_flow_window_open(&flow));
    CHECK(fake.confirm_reject_calls == 0);
    CHECK(strchr(fake.log, 'D') == NULL);
    CHECK(strchr(fake.log, 'a') != NULL);

    /* Pending attempt expires: protocol rejected, bond deleted. */
    flow = make_flow(&fake);
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_EXTRA_LONG, &context,
                                    1000) == LM_OK);
    CHECK(lm_pairing_flow_on_confirmation_required(&flow, "12345678", true,
                                                   2000) == LM_OK);
    lm_pairing_flow_poll(&flow, 1000 + LM_PAIRING_WINDOW_MS);
    CHECK(fake.confirm_reject_calls == 1);
    CHECK(strchr(fake.log, 'D') != NULL);
    CHECK(strchr(fake.log, 'X') != NULL);

    /* Link-down abort during confirmation: same teardown, and any
     * dual confirmation is cleared. */
    flow = make_flow(&fake);
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_EXTRA_LONG, &context,
                                    1000) == LM_OK);
    CHECK(lm_pairing_flow_on_confirmation_required(&flow, "12345678", true,
                                                   2000) == LM_OK);
    lm_pairing_flow_abort(&flow, 3000);
    CHECK(fake.confirm_reject_calls == 1);
    CHECK(strchr(fake.log, 'D') != NULL);
    CHECK(!lm_pairing_flow_take_dual_confirmation(&flow));
    CHECK(lm_pairing_flow_state(&flow) == LM_PAIRING_IDLE);
}

static void test_repeat_code_capped(void)
{
    /* DECIDED D3: phone-requested repeats re-speak in the same
     * attempt, capped at LM_DIGIT_PROMPT_MAX_PLAYS total; cap
     * refusal leaves the attempt alive for confirmation. */
    fake_ops_t fake;
    lm_pairing_flow_t flow = make_flow(&fake);
    lm_pairing_flow_context_t context = ready_context();
    CHECK(lm_pairing_flow_repeat_code(&flow, 500) == LM_ERR_INVALID);
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_EXTRA_LONG, &context,
                                    1000) == LM_OK);
    CHECK(lm_pairing_flow_on_confirmation_required(&flow, "12345678", true,
                                                   2000) == LM_OK);
    /* Initial play done; repeats 2 and 3 succeed, 4th is capped. */
    CHECK(lm_pairing_flow_repeat_code(&flow, 3000) == LM_OK);
    CHECK(lm_pairing_flow_repeat_code(&flow, 4000) == LM_OK);
    CHECK(lm_pairing_flow_repeat_code(&flow, 5000) == LM_ERR_INVALID);
    CHECK(lm_pairing_flow_state(&flow) == LM_PAIRING_AWAITING_CONFIRM);
    CHECK(fake.confirm_reject_calls == 0);
    CHECK(strchr(fake.log, 'D') == NULL);
    /* Dual confirmation still completes after capped repeats. */
    CHECK(lm_pairing_flow_on_button(&flow, LM_BUTTON_SHORT, &context,
                                    6000) == LM_OK);
    CHECK(lm_pairing_flow_phone_confirm(&flow, true, 7000) == LM_OK);
    CHECK(fake.confirm_accept_calls == 1);
}

int lm_test_pairing_flow(void)
{
    g_checks = 0;
    g_failures = 0;
    test_gesture_refusals_open_nothing();
    test_open_rollback();
    test_full_flow_dual_confirmation();
    test_reject_and_play_failure_abort();
    test_expiry_and_abort();
    test_repeat_code_capped();
    printf("pairing-flow wiring: %d checks, %d failures\n", g_checks,
           g_failures);
    return g_failures;
}

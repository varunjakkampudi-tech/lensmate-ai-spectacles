#ifndef LM_PAIRING_FLOW_H
#define LM_PAIRING_FLOW_H

#include <stdbool.h>
#include <stdint.h>

#include "button.h"
#include "lm_digit_prompt.h"
#include "lm_err.h"
#include "lm_pairing_gesture.h"

/*
 * Pairing-flow coordinator: the host-testable sequencing app_main
 * executes between the physical gesture (lm_pairing_gesture.h), the
 * digit-prompt policy (lm_digit_prompt.h / lm_pairing.h), the
 * protocol pairing window (lm_protocol.h), radio advertising/bonds,
 * and the private digit player (lm_digit_assets.h). app_main owns
 * only the ESP-IDF ops below; every ordering/rollback decision lives
 * here so it is proven with fake ops in firmware/host-tests.
 *
 * Fail-closed rules enforced here:
 *   - The window opens only on the classified physical gesture while
 *     disconnected, with no bonded session active, not locked out,
 *     the protocol layer ready, the digit player ready (a window
 *     whose confirmation code cannot be spoken must never open: it
 *     would create a bond that can only be deleted again), and the
 *     capture state machine idle. Any refusal leaves every layer
 *     shut; a partial open (policy ok, protocol/advertising failed)
 *     is rolled back in reverse order.
 *   - Confirmation is possible only after the code was delivered on
 *     the private glasses route (lm_digit_prompt enforces) AND both
 *     sides confirmed. The auth gate is consumed exactly once here,
 *     and only then is confirm_protocol(accept=true) called. The
 *     consumed-dual-confirmation fact is retained for the caller's
 *     peer pinning (lm_provisioning_pin_peer) until taken or the
 *     session ends.
 *   - Every abort path (reject, mismatch, play failure, expiry,
 *     disconnect) executes the policy action flags: stop speech,
 *     close window, delete bond, disconnect -- and rejects the
 *     protocol confirmation when one is pending. Nothing is
 *     warn-and-continue.
 *   - The phone side arrives as the pairing_confirmation /
 *     pairing_repeat_request bootstrap
 *     frame, bound to the attempt by lm_protocol; app_main latches
 *     it and calls lm_pairing_flow_phone_confirm() from the poll
 *     loop only after the code was spoken and before the decision
 *     deadline. The glasses button alone still cannot open the
 *     gate, and neither can the phone signal alone.
 *
 * Gesture/accept mappings are DECIDED (docs/pairing-ux.md D1/D2,
 * 2026-12-18): extra-long opens, SHORT accepts, LONG rejects.
 * Nothing here has run on hardware, and with no
 * recorded digit assets the player is never ready, so in the
 * current build the gesture is classified and refused and pairing
 * cannot complete end to end.
 */

typedef struct {
    void *ctx;
    /* Open/close the protocol layer's single-attempt pairing window
     * (lm_protocol_open/close_pairing_window). */
    lm_err_t (*open_protocol_window)(void *ctx, uint32_t now_ms,
                                     uint32_t duration_ms);
    void (*close_protocol_window)(void *ctx);
    /* Radio advertising: true = pairing window, false = bonded idle. */
    lm_err_t (*set_advertising_pairing)(void *ctx, bool pairing_window);
    /* lm_protocol_confirm_pairing. accept=true is called only after
     * the one-shot dual-confirmation gate was consumed here. */
    lm_err_t (*confirm_protocol)(void *ctx, bool accept, uint32_t now_ms);
    /* Speak the pending code: lm_digit_prompt_play over the private
     * digit-player sink, drained to the glasses speaker. Must refuse
     * (not fall back) when the private route is unavailable. The
     * prompt is borrowed; the callback must not log digits. */
    lm_err_t (*play_digits)(void *ctx, lm_digit_prompt_t *prompt,
                            uint32_t now_ms);
    /* Policy action execution (lm_pairing.h flags). */
    void (*stop_speech)(void *ctx);
    void (*delete_bond)(void *ctx);
    void (*disconnect)(void *ctx);
} lm_pairing_flow_ops_t;

/* Live levels sampled by app_main at event time. Boot/unknown must
 * be fail-closed: connected=true, protocol_ready=false,
 * digit_player_ready=false, capture_idle=false until proven. */
typedef struct {
    bool connected;             /* any radio link up / session ready */
    bool bonded_session_active; /* authenticated paired session */
    bool protocol_ready;        /* identity + protocol initialised */
    bool digit_player_ready;    /* validated recorded assets armed */
    bool capture_idle;          /* no capture/playback session active */
} lm_pairing_flow_context_t;

typedef struct {
    lm_pairing_flow_ops_t ops;
    lm_pairing_gesture_machine_t gesture;
    lm_digit_prompt_t prompt;
    bool window_open;           /* all three layers opened together */
    bool confirmation_pending;  /* protocol awaits confirm/reject */
    bool dual_confirmation_consumed; /* for peer pinning; see take_* */
} lm_pairing_flow_t;

/* gesture_kind is the DECIDED D1 mapping (extra-long while
 * disconnected). Ops are copied; missing ops make every entry
 * point refuse. */
void lm_pairing_flow_init(lm_pairing_flow_t *flow,
                          const lm_pairing_flow_ops_t *ops,
                          lm_pairing_gesture_kind_t gesture_kind);

/*
 * One classified button event. While confirmation is pending this is
 * the D2 accept (SHORT) / reject (LONG) input; otherwise it feeds
 * the gesture classifier and may open the window. Returns LM_OK when
 * the event was consumed or harmlessly ignored (partial gesture,
 * accept awaiting the phone side), LM_ERR_NOT_SUPPORTED when a
 * completed gesture was refused because a prerequisite (protocol /
 * digit player / idle) is missing, or the failing op's error after
 * rollback. A reject returns LM_ERR_AUTH_FAILED after full abort.
 */
lm_err_t lm_pairing_flow_on_button(lm_pairing_flow_t *flow,
                                   lm_button_event_t event,
                                   const lm_pairing_flow_context_t *context,
                                   uint32_t now_ms);

/*
 * Protocol derived the confirmation code (never logged here). Begins
 * the single attempt and speaks the code through play_digits.
 * Refuses and rejects the protocol confirmation when no window is
 * open or the player is not ready; a play failure aborts the
 * attempt with failure accounting and bond deletion.
 */
lm_err_t lm_pairing_flow_on_confirmation_required(
    lm_pairing_flow_t *flow, const char *code, bool digit_player_ready,
    uint32_t now_ms);

/* Phone-side confirmation from the pairing_confirmation frame
 * (attempt binding/digest/expiry already verified by lm_protocol).
 * codes_match=false is an explicit owner rejection and aborts with
 * bond deletion; true records the phone side and consumes the gate
 * only if the glasses button accept is already in. */
lm_err_t lm_pairing_flow_phone_confirm(lm_pairing_flow_t *flow,
                                       bool codes_match, uint32_t now_ms);

/* DECIDED D3: phone-app repeat button re-speaks the same code in the
 * same single attempt/window (never extends it), private route only,
 * capped at LM_DIGIT_PROMPT_MAX_PLAYS total plays. Cap/wrong-state
 * refusal (LM_ERR_INVALID) leaves the attempt unharmed; a speaker
 * failure aborts with bond deletion like the initial play. */
lm_err_t lm_pairing_flow_repeat_code(lm_pairing_flow_t *flow,
                                     uint32_t now_ms);

/* Time-driven transitions: gesture latch/sequence expiry and the
 * digit-prompt window/lockout poll, executing any action flags. */
void lm_pairing_flow_poll(lm_pairing_flow_t *flow, uint32_t now_ms);

/* Abort from any state (link down, session ended, cancel): zeroizes
 * the code, executes abort actions, rejects a pending protocol
 * confirmation, and clears any unconsumed dual confirmation. */
void lm_pairing_flow_abort(lm_pairing_flow_t *flow, uint32_t now_ms);

/* Session established: window/confirmation bookkeeping closes. The
 * dual-confirmation fact survives for peer pinning until taken. */
void lm_pairing_flow_on_session_ready(lm_pairing_flow_t *flow);

/* One-shot: true exactly once after dual confirmation was consumed,
 * for lm_provisioning_pin_peer's dual_confirmation_consumed. */
bool lm_pairing_flow_take_dual_confirmation(lm_pairing_flow_t *flow);

/* Failure accounting passthrough for persistence with the identity
 * record: restore at boot before any gesture; read count + lockout
 * remaining after aborts/poll/success to persist (served lockout
 * persists as remaining 0 with the count preserved). */
lm_err_t lm_pairing_flow_restore_failures(lm_pairing_flow_t *flow,
                                          uint32_t failure_count,
                                          uint32_t lockout_remaining_ms,
                                          uint32_t now_ms);
uint32_t lm_pairing_flow_failure_count(const lm_pairing_flow_t *flow);
uint32_t lm_pairing_flow_lockout_remaining_ms(
    const lm_pairing_flow_t *flow, uint32_t now_ms);

bool lm_pairing_flow_window_open(const lm_pairing_flow_t *flow);
lm_pairing_state_t lm_pairing_flow_state(const lm_pairing_flow_t *flow);

#endif /* LM_PAIRING_FLOW_H */

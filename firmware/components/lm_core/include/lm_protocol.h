#ifndef LM_PROTOCOL_H
#define LM_PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "lm_codec.h"
#include "lm_media_negotiation.h"
#include "lm_err.h"
#include "lm_session_crypto.h"
#include "protocol_consts.h"
#include "radio.h"

/*
 * LensMate firmware protocol layer (glasses side, protocol v2).
 *
 * This is the wiring between the radio's opaque-frame callback and the
 * app controller. It owns exactly one connection attempt at a time:
 *
 *   radio frame -> lm_codec_decode -> lm_json_validate_payload ->
 *   bootstrap / pairing / signed-ephemeral mutual auth
 *   (lm_session_crypto.h handshake) -> sealed_frame open ->
 *   app-controller event callback
 *
 * and the outbound mirror: app payload -> JSON validation ->
 * lm_session_seal_inner -> injected transport send. Bootstrap, pairing,
 * and auth frames are built and encoded here; the app never hand-builds
 * a plaintext frame.
 *
 * Security contract (protocol/README.md, docs/security.md,
 * docs/ble-gatt.md):
 *  - Bootstrap (hello/pairing) is version 1 framing; auth is version 2
 *    plaintext; everything after mutual auth travels sealed. There is
 *    no version 1 session fallback and no plaintext session traffic:
 *    a plaintext session frame, a bootstrap/auth frame after
 *    session_ready, or a sealed frame before mutual auth completes is
 *    a protocol violation and tears the attempt down.
 *  - session_ready is reported only after BOTH mutual auth has
 *    completed (peer response verified AND peer challenge answered,
 *    keys derived) AND the phone's first sealed frame -- which must be
 *    session_ready itself -- opens and validates. That sealed frame is
 *    what proves the phone derived the same keys. App sends fail
 *    closed with LM_ERR_DISCONNECTED in every state before that.
 *  - First pairing (or re-pairing) additionally requires an open,
 *    time-boxed pairing window (lm_protocol_open_pairing_window) and
 *    explicit owner confirmation of the pairing code on BOTH sides:
 *    the phone's pairing_confirmation bootstrap frame (bound to this
 *    attempt's session, both fingerprints, and both ephemerals by an
 *    attempt digest, with an expiry; the code itself is never sent)
 *    and the physical glasses accept, combined by the caller's
 *    dual-confirmation gate before lm_protocol_confirm_pairing(true).
 *    This layer additionally refuses confirm(true) when no valid
 *    phone confirmation was received for the attempt, so an app bug
 *    cannot bypass the phone side. The glasses' own auth challenge is
 *    withheld until then, so mutual auth cannot complete -- and no
 *    session keys are derived -- before dual confirmation. A phone
 *    rejection, a duplicate/replayed/wrong-attempt/expired phone
 *    confirmation, or a digest mismatch aborts the attempt. The phone
 *    signal is not authentication by itself (the identity is not yet
 *    pinned); the code comparison plus physical accept is the owner
 *    check, and mutual signed-ephemeral auth still follows.
 *    Outside the window a peer asking to pair is refused; a pairing
 *    response naming a different identity than the pinned one is
 *    refused unless the window is open and the owner confirms.
 *  - Media caps travel on the wire in hello/pairing (mediaCaps).
 *    The glasses advertise config.local_media_caps in hello_request
 *    and pairing_request (identical values); the phone's caps from
 *    hello_response are negotiated immediately (glasses-offered
 *    kinds, glasses preference order) and an accepted
 *    pairing_response must repeat them exactly. Unknown/duplicate/
 *    irrelevant/out-of-bounds caps, a mid-attempt caps change, no
 *    common codec, or a below-floor intersection tears the attempt
 *    down: there is no silent downgrade and no partial selection.
 *    The negotiated result (with preference rank / unavailable /
 *    below-floor / caps-reduced reporting) is delivered in
 *    SESSION_READY and via lm_protocol_media_negotiation(); the app
 *    must accept that reported selection before capture.
 *  - D3 repeat-code requests (pairing_repeat_request) are accepted
 *    only while awaiting confirmation, bound to the live attempt by
 *    digest, at most twice, at least 1 s apart, inside the window.
 *    A valid request emits PAIRING_REPEAT_REQUESTED; the caller
 *    replays the digits only on the private glasses speaker, never
 *    the phone speaker. An invalid/duplicate/over-cap/too-soon
 *    request replays nothing and does not by itself abort pairing.
 *  - Any codec, JSON-validation, auth, replay, expiry, or transport
 *    failure is fatal to the attempt: handshake aborted, session keys
 *    zeroized, session_ready deasserted, transport disconnect
 *    requested, and a SESSION_ENDED event delivered. Retry means a
 *    fresh link, fresh sessionId, and fresh ephemeral keys; nothing
 *    cryptographic survives a teardown. Capture/speech policy lives in
 *    the app controller (lm_app.h): it must stop both on SESSION_ENDED
 *    and on link-down, and must never fall back to the phone speaker.
 *  - Receiver policy enforced here: the phone may send control_event
 *    only for cancel / stop_speech (capture starts only from the
 *    deliberate physical control; there is no remote/ambient capture
 *    message), and glasses-to-phone types (device_status,
 *    capture_state, a second session_ready) arriving from the phone
 *    are protocol violations. Mute policy is the app controller's:
 *    this layer never starts capture and has no capture-light,
 *    person-identification, or speaker-fallback concept to offer.
 *
 * Identity material: the local Ed25519 public key and (when paired)
 * the pinned phone public key are supplied in the config. The local
 * seed is never stored in this struct: it is loaded through the
 * identity ops callback only for the moment of signing the auth
 * response, then zeroized. Persisting a newly paired phone identity
 * is the caller's job (lm_identity_store.h), using the peer public
 * key reported in the SESSION_READY event when new_pairing is true --
 * persist only then, never on pairing_response alone.
 *
 * Threading / reentrancy: not thread-safe. All entry points and the
 * event callback run in one context (the radio callback context or a
 * task the parent marshals frames into; the radio callback must not
 * block, so a parent that cannot run crypto there must queue frames
 * and call lm_protocol_on_frame from its own task). The event
 * callback may call the send functions and lm_protocol_confirm_pairing
 * / lm_protocol_disconnect, but must not call lm_protocol_on_frame,
 * lm_protocol_on_link_encrypted, lm_protocol_on_link_down, or
 * lm_protocol_poll reentrantly. Payload spans in SESSION_MESSAGE
 * events borrow an internal buffer and are valid only during the
 * callback; copy to retain (and zeroize the copy when done if it held
 * media/audio).
 *
 * Memory: lm_protocol_t embeds three maximum-frame buffers (~49 KiB).
 * Allocate it statically or in PSRAM, never on a small task stack.
 * No allocation, no logging of payloads or key material anywhere in
 * this layer.
 */

/* ------------------------------------------------------------- states */

typedef enum {
    /* No link, no attempt. The only state a new link may start from. */
    LM_PROTOCOL_STATE_IDLE = 0,
    /* Link encrypted, hello_request sent, awaiting hello_response. */
    LM_PROTOCOL_STATE_BOOTSTRAP,
    /* pairing_request sent inside the pairing window. */
    LM_PROTOCOL_STATE_PAIRING,
    /* Mutual auth in progress (challenge/response exchange). */
    LM_PROTOCOL_STATE_AUTH,
    /* Pairing flow: phone challenge answered, pairing code shown,
     * waiting for lm_protocol_confirm_pairing before our challenge is
     * issued. Mutual auth cannot complete in this state. */
    LM_PROTOCOL_STATE_AWAITING_CONFIRMATION,
    /* Mutual auth complete, keys derived, awaiting the phone's sealed
     * session_ready. App sends still fail closed. */
    LM_PROTOCOL_STATE_AWAITING_SESSION_READY,
    /* Sealed session_ready accepted. App sends/receives allowed. */
    LM_PROTOCOL_STATE_READY,
    /* Attempt torn down while the link is (or may be) still up.
     * Frames are ignored until link-down returns us to IDLE; a fresh
     * attempt needs a fresh link. */
    LM_PROTOCOL_STATE_TEARDOWN
} lm_protocol_state_t;

const char *lm_protocol_state_name(lm_protocol_state_t state);

/* Why an attempt/session ended. Delivered with SESSION_ENDED. */
typedef enum {
    LM_PROTOCOL_END_LINK_DOWN = 0,     /* radio link dropped */
    LM_PROTOCOL_END_TRANSPORT_ERROR,   /* fragment violation/gap, TX fail */
    LM_PROTOCOL_END_PEER_DISCONNECT,   /* peer disconnect (pre-session/sealed) */
    LM_PROTOCOL_END_PEER_ERROR,        /* peer pre-session error frame */
    LM_PROTOCOL_END_LOCAL_DISCONNECT,  /* lm_protocol_disconnect called */
    LM_PROTOCOL_END_PROTOCOL_VIOLATION,/* framing/JSON/state/direction rule */
    LM_PROTOCOL_END_AUTH_FAILED,       /* signature/key-agreement failure */
    LM_PROTOCOL_END_REPLAY,            /* replayed/too-old/jump sequence */
    LM_PROTOCOL_END_PAIRING_REJECTED,  /* peer or owner rejected pairing */
    LM_PROTOCOL_END_PAIRING_WINDOW,    /* pairing needed, window closed/expired */
    LM_PROTOCOL_END_TIMEOUT            /* auth/confirmation/heartbeat timeout */
} lm_protocol_end_reason_t;

const char *lm_protocol_end_reason_name(lm_protocol_end_reason_t reason);

/* -------------------------------------------------------------- events */

typedef enum {
    /* Pairing window opened/closed (expiry, consumption, or explicit
     * close). The parent maps this to advertising mode
     * (LM_RADIO_ADV_PAIRING_WINDOW vs bonded idle) and owner UX. */
    LM_PROTOCOL_EVENT_PAIRING_WINDOW_OPENED = 0,
    LM_PROTOCOL_EVENT_PAIRING_WINDOW_CLOSED,
    /* Owner must compare pairing_code with the phone and call
     * lm_protocol_confirm_pairing. peer_public/peer_fingerprint name
     * the identity that would be pinned. */
    LM_PROTOCOL_EVENT_PAIRING_CONFIRMATION_REQUIRED,
    /* Phone-side owner decision for this attempt, already bound to
     * the live session/fingerprints/ephemerals and digest-checked.
     * pairing_phone_confirmed=true still needs the physical glasses
     * accept (dual gate) before lm_protocol_confirm_pairing(true);
     * false means the attempt has already been torn down as
     * PAIRING_REJECTED (SESSION_ENDED follows) and the caller must
     * abort its pairing flow / delete the bond. Act before
     * pairing_confirmation_deadline_ms; after it the decision is
     * expired and must abort, never confirm. */
    LM_PROTOCOL_EVENT_PAIRING_PHONE_CONFIRMATION,
    /* Valid D3 repeat-code request for this attempt (digest-bound,
     * ordinal, rate/time bounded). The caller must replay the
     * pairing digits only on the private glasses speaker -- never
     * the phone speaker -- or fail closed. pairing_repeat_request_id
     * is 1 or 2; act before pairing_repeat_deadline_ms. */
    LM_PROTOCOL_EVENT_PAIRING_REPEAT_REQUESTED,
    /* Mutual auth + sealed session_ready accepted. Sends are allowed
     * from inside this callback. When new_pairing is true the caller
     * should now persist peer_public as the pinned phone identity. */
    LM_PROTOCOL_EVENT_SESSION_READY,
    /* One authenticated sealed inner frame from the phone (heartbeat,
     * control_event cancel/stop_speech, media_metadata, media_chunk,
     * ack, nack, cancel, error, disconnect). For disconnect the
     * SESSION_ENDED event follows immediately after this callback. */
    LM_PROTOCOL_EVENT_SESSION_MESSAGE,
    /* Attempt/session over; keys already zeroized and session_ready
     * already deasserted when this fires. Stop capture and speech,
     * discard unsaved media. Never fall back to the phone speaker. */
    LM_PROTOCOL_EVENT_SESSION_ENDED
} lm_protocol_event_type_t;

typedef struct {
    lm_protocol_event_type_t type;
    lm_protocol_state_t state; /* state at delivery */
    uint32_t session_id;       /* 0 before auth assigns one */

    /* PAIRING_CONFIRMATION_REQUIRED / SESSION_READY */
    uint8_t peer_public[LM_PROTOCOL_IDENTITY_PUBLIC_KEY_BYTES];
    uint8_t peer_fingerprint[LM_PROTOCOL_FINGERPRINT_BYTES];
    char pairing_code[9]; /* confirmation only; "" otherwise */
    bool new_pairing;     /* SESSION_READY: pairing flow was used */

    /* PAIRING_PHONE_CONFIRMATION */
    bool pairing_phone_confirmed;
    uint32_t pairing_confirmation_deadline_ms;

    /* PAIRING_REPEAT_REQUESTED */
    uint32_t pairing_repeat_request_id;
    uint32_t pairing_repeat_deadline_ms;

    /* SESSION_READY negotiated media selection (see header contract:
     * accept the reported selection before capture; no silent
     * downgrade). media_negotiated is false before hello. */
    bool media_negotiated;
    lm_media_negotiation_result_t media_negotiation;

    /* SESSION_READY negotiated limits (already clamped to protocol
     * caps; outbound frames/chunks are enforced against these). */
    uint32_t heartbeat_interval_ms;
    uint32_t max_frame_bytes;
    uint32_t max_chunk_bytes;

    /* SESSION_MESSAGE: the opened inner frame. payload borrows an
     * internal buffer, valid only during the callback. For
     * media_chunk, transfer_id/chunk_index/chunk_data/chunk_data_len
     * are pre-parsed (chunk_data borrows inside payload). */
    lm_msg_type_t msg_type;
    uint8_t flags;
    uint32_t sequence;
    const uint8_t *payload;
    size_t payload_len;
    uint32_t transfer_id;   /* media_chunk only, else 0 */
    uint32_t chunk_index;   /* media_chunk only */
    const uint8_t *chunk_data;
    size_t chunk_data_len;

    /* SESSION_ENDED */
    lm_protocol_end_reason_t end_reason;
    /* Detail of the failure that ended the attempt, when applicable.
     * LM_CODEC_OK / LM_SESSION_OK / LM_REPLAY_ACCEPTED mean "not the
     * cause". Diagnostic codes only; never payload or key material. */
    lm_codec_err_t codec_err;
    lm_session_err_t session_err;
    lm_replay_status_t replay_status;
} lm_protocol_event_t;

/* ------------------------------------------------------------ injected ops */

/*
 * Transport boundary. send_frame hands one complete encoded frame to
 * the radio (lm_radio_send_frame); LM_OK means queued/sent, anything
 * else is treated as a broken link and tears the attempt down.
 * disconnect asks the radio to drop the central (auth failure,
 * violation, orderly teardown). set_session_ready mirrors the
 * protocol session into the radio (lm_radio_set_session_ready) so
 * lm_radio_is_connected never reports a merely-encrypted link; it is
 * called with false on every teardown before SESSION_ENDED fires.
 * Any callback may be NULL except send_frame: a missing disconnect /
 * set_session_ready is skipped (the parent then owns that mirroring),
 * a missing send_frame fails init.
 */
typedef struct {
    void *ctx;
    lm_err_t (*send_frame)(void *ctx, lm_ble_channel_t channel,
                           const uint8_t *frame, size_t len);
    lm_err_t (*disconnect)(void *ctx);
    void (*set_session_ready)(void *ctx, bool ready);
} lm_protocol_transport_ops_t;

/* Transport ops backed directly by radio.h (send/disconnect/
 * set_session_ready). On host the radio stubs fail closed, exactly as
 * an unconnected radio should. */
lm_protocol_transport_ops_t lm_protocol_radio_transport_ops(void);

/*
 * Identity boundary. load_seed copies the local Ed25519 seed out for
 * one signing operation; this layer zeroizes its copy immediately
 * after use. Returning an error aborts the attempt (fail closed).
 * The seed must come from the identity store (lm_identity_store.h)
 * or equivalent protected storage, never from a constant.
 */
typedef struct {
    void *ctx;
    lm_err_t (*load_seed)(void *ctx,
                          uint8_t seed_out[LM_PROTOCOL_IDENTITY_PUBLIC_KEY_BYTES]);
} lm_protocol_identity_ops_t;

/* -------------------------------------------------------------- config */

#define LM_PROTOCOL_DEFAULT_AUTH_TIMEOUT_MS 10000u
#define LM_PROTOCOL_DEFAULT_CHALLENGE_EXPIRES_MS 30000u
#define LM_PROTOCOL_MAX_CAPABILITIES 16u

typedef struct {
    const lm_crypto_ops_t *crypto_ops; /* required, all primitives */
    lm_protocol_transport_ops_t transport;
    lm_protocol_identity_ops_t identity;

    /* Local identity (public half) and the pinned phone identity.
     * has_peer false means unpaired: a session is then possible only
     * through the pairing window + owner confirmation. */
    uint8_t local_public[LM_PROTOCOL_IDENTITY_PUBLIC_KEY_BYTES];
    bool has_peer;
    uint8_t peer_public[LM_PROTOCOL_IDENTITY_PUBLIC_KEY_BYTES];

    /* hello_request / pairing_request identity strings. Validated at
     * init against the wire schema (deviceId shape, semver-ish
     * firmwareVersion, hardwareRevision shape, capability strings);
     * invalid config fails init instead of emitting invalid frames.
     * Generic device identity only -- never a person's name. */
    const char *device_id;
    const char *firmware_version;
    const char *hardware_revision;
    const char *const *capabilities; /* may be NULL when count is 0 */
    size_t capability_count;         /* <= LM_PROTOCOL_MAX_CAPABILITIES */
    /* "ble_oob" | "qr_code" | "numeric_comparison" (pairing_request). */
    const char *pairing_method;

    /* Local media caps advertised as mediaCaps in hello_request and
     * pairing_request. Required and validated at init (at least one
     * kind offered): absent/invalid caps fail init rather than
     * emitting a hello the peer must refuse. These are configured
     * claims; the caller must not advertise codec capability the
     * hardware has not been verified to have. */
    lm_media_caps_t local_media_caps;

    /* 0 selects the default. auth_timeout bounds the whole
     * link-encrypted -> session_ready exchange. challenge_expires is
     * the expiry stamped on our auth_challenge (1000..60000) and
     * enforced on the peer's response. heartbeat_timeout, when
     * non-zero, tears a READY session down if no sealed frame arrives
     * within it (parent picks the multiple of the negotiated
     * heartbeat interval; 0 disables and leaves liveness to the app). */
    uint32_t auth_timeout_ms;
    uint32_t challenge_expires_ms;
    uint32_t heartbeat_timeout_ms;
    /* Session frame cap per direction; 0 = protocol cap (2^20). */
    uint32_t max_session_frames;

    /* App-controller event sink. May be NULL (events dropped; sends
     * and state accessors still work), but a real app needs it:
     * SESSION_ENDED is how capture/speech learn to stop. */
    void (*on_event)(void *ctx, const lm_protocol_event_t *event);
    void *event_ctx;
} lm_protocol_config_t;

/* ------------------------------------------------------------ instance */

typedef struct {
    lm_protocol_config_t config;
    lm_protocol_state_t state;
    bool link_up;
    bool in_callback;
    uint32_t last_now_ms; /* last timestamp seen (radio adapter clock) */
    bool session_ready_asserted;

    /* Pairing window (single attempt, time-boxed). */
    bool pairing_window_open;
    uint32_t pairing_window_deadline_ms;
    bool pairing_flow;       /* this attempt used pairing_request */
    bool pairing_confirmed;  /* dual gate consumed; challenge issued */
    bool pairing_phone_confirmation_received; /* one per attempt */
    uint32_t pairing_repeat_requests_accepted; /* D3, max 2 */
    uint32_t pairing_code_presented_ms; /* repeat interval anchor */
    uint32_t pairing_last_repeat_ms;

    /* Wire media negotiation for this attempt. */
    lm_media_caps_t peer_media_caps;
    bool media_negotiated;
    lm_media_negotiation_result_t media_negotiation;
    lm_media_negotiation_error_detail_t media_negotiation_error;

    /* Attempt state. */
    uint32_t attempt_started_ms;
    uint32_t session_id;
    uint8_t peer_public[LM_PROTOCOL_IDENTITY_PUBLIC_KEY_BYTES];
    uint8_t peer_fingerprint[LM_PROTOCOL_FINGERPRINT_BYTES];
    bool peer_known;
    uint32_t next_plaintext_sequence; /* bootstrap/auth TX, from 1 */
    lm_replay_window_t plaintext_rx_window;
    lm_handshake_t handshake;
    bool handshake_active;
    bool challenge_issued;            /* our challenge is outstanding */
    uint32_t challenge_deadline_ms;
    lm_session_t session;
    bool session_established;         /* keys derived (pre-ready or ready) */

    /* Negotiated limits (hello_response, then session_ready). */
    uint32_t negotiated_max_frame_bytes;
    uint32_t negotiated_max_chunk_bytes;
    uint32_t heartbeat_interval_ms;
    uint32_t last_sealed_rx_ms;

    /* Last failure detail, for diagnostics after a teardown. */
    lm_codec_err_t last_codec_err;
    lm_session_err_t last_session_err;
    lm_replay_status_t last_replay_status;

    /* Maximum-frame scratch: inner plaintext (seal), wire frame (TX),
     * opened inner frame (RX). Separate buffers so an app send from
     * inside a SESSION_MESSAGE callback cannot corrupt the payload
     * span it is still looking at. Zeroized on teardown. */
    uint8_t scratch[LM_PROTOCOL_MAX_SEALED_PLAINTEXT_BYTES];
    uint8_t wire[LM_PROTOCOL_MAX_FRAME_BYTES];
    uint8_t inner[LM_PROTOCOL_MAX_FRAME_BYTES];
} lm_protocol_t;

/*
 * Validate config and reset to IDLE. The config (including capability
 * strings) is copied by value / borrowed pointers must outlive the
 * instance. Fails with LM_ERR_INVALID on missing ops, an all-zero or
 * reflected identity, or identity strings the wire schema rejects.
 */
lm_err_t lm_protocol_init(lm_protocol_t *proto,
                          const lm_protocol_config_t *config);

/* Update the pinned phone identity (after persisting a new pairing,
 * or after unpair with has_peer false). Only in IDLE/TEARDOWN, never
 * mid-attempt: changing identity under a live session is refused. */
lm_err_t lm_protocol_set_peer_identity(
    lm_protocol_t *proto, bool has_peer,
    const uint8_t peer_public[LM_PROTOCOL_IDENTITY_PUBLIC_KEY_BYTES]);

lm_protocol_state_t lm_protocol_state(const lm_protocol_t *proto);
/* True only in READY: mutual auth done and sealed session_ready
 * accepted. This -- not link encryption -- gates capture/media. */
bool lm_protocol_session_ready(const lm_protocol_t *proto);
bool lm_protocol_pairing_window_open(const lm_protocol_t *proto);
uint32_t lm_protocol_session_id(const lm_protocol_t *proto);

/*
 * Negotiated media selection for the current attempt, once hello
 * caps have negotiated successfully. Returns false (and zeroes
 * *out) before that or after teardown. The caller must accept the
 * reported selection (rank/unavailable/below-floor/caps-reduced)
 * before capture; there is no silent downgrade path around it.
 */
bool lm_protocol_media_negotiation(
    const lm_protocol_t *proto, lm_media_negotiation_result_t *out);

/*
 * Open the single-attempt pairing window for duration_ms (owner's
 * deliberate physical gesture is the caller's gate; this layer only
 * enforces the time box and single attempt). Allowed in IDLE or
 * during BOOTSTRAP before hello_response decides pairing is needed.
 * Emits PAIRING_WINDOW_OPENED; expiry/consumption/close emits
 * PAIRING_WINDOW_CLOSED. Re-opening while open extends nothing: it
 * fails with LM_ERR_INVALID so a second attempt cannot ride the
 * first window.
 */
lm_err_t lm_protocol_open_pairing_window(lm_protocol_t *proto,
                                         uint32_t now_ms,
                                         uint32_t duration_ms);
void lm_protocol_close_pairing_window(lm_protocol_t *proto);

/*
 * Dual-confirmation gate result for the pairing code. Only valid in
 * AWAITING_CONFIRMATION. accept=true is refused (and tears down)
 * unless a valid phone pairing_confirmation was received for this
 * attempt: the caller must have combined it with the physical
 * glasses accept before calling. On success our auth challenge is
 * issued and auth proceeds; accept=false tears the attempt down as
 * PAIRING_REJECTED. A confirmation after the window deadline is
 * refused and tears down (checked against now_ms, not just poll).
 */
lm_err_t lm_protocol_confirm_pairing(lm_protocol_t *proto, bool accept,
                                     uint32_t now_ms);

/* ------------------------------------------------------- radio input */

/*
 * Link encrypted + bonded (LM_RADIO_EVENT_LINK_ENCRYPTED). Starts the
 * attempt: resets sequence spaces and sends hello_request. Only from
 * IDLE; a second link-up without link-down is refused. Bonding alone
 * authorizes nothing -- no capture/media/speech until SESSION_READY.
 */
lm_err_t lm_protocol_on_link_encrypted(lm_protocol_t *proto,
                                       uint32_t now_ms);

/* Link down (LM_RADIO_EVENT_LINK_DOWN): immediate teardown, keys
 * zeroized, SESSION_ENDED(LINK_DOWN) if an attempt/session existed.
 * Safe to call in any state, including IDLE (no event then). */
void lm_protocol_on_link_down(lm_protocol_t *proto, uint32_t now_ms);

/* Fragment-layer violation/gap (LM_RADIO_EVENT_TRANSPORT_ERROR):
 * fail closed, never resynchronise. Tears down and requests
 * transport disconnect. */
void lm_protocol_on_transport_error(lm_protocol_t *proto, uint32_t now_ms);

/*
 * One complete reassembled frame from the radio (unvalidated wire
 * data). Runs decode -> JSON validation -> state/direction/replay
 * policy -> handshake or sealed open -> event callback. Returns
 * LM_OK when the frame was accepted (including peer error/disconnect
 * teardown hints), or the mapped error when it ended the attempt.
 * Frames arriving in IDLE/TEARDOWN are ignored (LM_ERR_DISCONNECTED):
 * after a fatal teardown only a fresh link may start again.
 */
lm_err_t lm_protocol_on_frame(lm_protocol_t *proto,
                              lm_ble_channel_t channel,
                              const uint8_t *frame, size_t len,
                              uint32_t now_ms);

/* Convenience adapters matching lm_radio_callbacks_t shapes, so the
 * parent can register the protocol layer directly (ctx = proto, with
 * a millisecond clock the parent supplies via the _with_clock form;
 * the plain forms use the last now_ms seen, which is only correct if
 * the parent also calls lm_protocol_poll regularly -- prefer wiring
 * explicit timestamps). MTU changes need no protocol action. */
typedef uint32_t (*lm_protocol_clock_fn)(void *ctx);
typedef struct {
    lm_protocol_t *proto;
    lm_protocol_clock_fn clock;
    void *clock_ctx;
} lm_protocol_radio_adapter_t;
void lm_protocol_radio_on_event(lm_radio_event_t event, void *ctx);
void lm_protocol_radio_on_frame(lm_ble_channel_t channel,
                                const uint8_t *frame, size_t len,
                                void *ctx);

/*
 * Time-driven enforcement: pairing-window expiry, whole-auth timeout,
 * our-challenge expiry, confirmation deadline, heartbeat timeout.
 * Call regularly (e.g. every app poll). now_ms is a monotonic
 * millisecond clock; wraparound-safe for intervals < 2^31 ms.
 */
void lm_protocol_poll(lm_protocol_t *proto, uint32_t now_ms);

/* ---------------------------------------------------------- app sends */

/*
 * Send one sealed JSON control frame. READY only; every earlier state
 * returns LM_ERR_DISCONNECTED and transmits nothing. type must be a
 * glasses-to-phone sealed-inner JSON type (heartbeat, device_status,
 * control_event, capture_state, media_metadata, ack, nack, cancel,
 * error, disconnect); session_ready and media_chunk have their own
 * rules (below) and bootstrap/auth/sealed types are refused. The
 * payload is JSON-validated before sealing, media_metadata chunkSize
 * is checked against the negotiated chunk limit, and the sealed
 * frame against the negotiated frame limit. A transport failure
 * tears the session down (the sequence is already consumed, so the
 * session cannot safely continue).
 */
lm_err_t lm_protocol_send_json(lm_protocol_t *proto, lm_msg_type_t type,
                               uint8_t flags, const uint8_t *payload,
                               size_t payload_len);

/* Send one sealed media_chunk (bulk channel). READY only, same
 * fail-closed rules; data_len must fit the negotiated chunk limit. */
lm_err_t lm_protocol_send_media_chunk(lm_protocol_t *proto,
                                      uint32_t transfer_id,
                                      uint32_t chunk_index, uint8_t flags,
                                      const uint8_t *data, size_t data_len);

/* Convenience heartbeat ({"uptimeMs":...}). READY only. */
lm_err_t lm_protocol_send_heartbeat(lm_protocol_t *proto,
                                    uint64_t uptime_ms);

/*
 * Orderly local teardown: sends sealed disconnect when READY (or a
 * pre-session disconnect hint mid-attempt), then tears down and
 * requests transport disconnect. reason is a disconnect-reason enum
 * string from the schema; invalid reasons fall back to
 * "user_requested" rather than emitting an invalid frame. Safe in
 * any state; in IDLE it is a no-op.
 */
void lm_protocol_disconnect(lm_protocol_t *proto, const char *reason,
                            bool will_reconnect);

#endif /* LM_PROTOCOL_H */

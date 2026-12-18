/**
 * Phone-side pairing sender: pairing_confirmation + D3 repeat-code
 * request (docs/pairing-ux.md, audit gap 1).
 *
 * This is the ONLY phone-side path that builds those two bootstrap
 * frames. It computes the attempt/request SHA-256 digests itself
 * (the 8-digit code is never an input and never sent) and it sends
 * nothing on construction, on frame receipt, or on a timer: the
 * single entry point is ownerDecision(), which the app must call
 * only from the owner's explicit tap ("codes match", "codes do not
 * match", or "repeat code"). There is deliberately no auto-confirm
 * path: a matching code derivation, a received auth_response, or a
 * timeout must never call ownerDecision() for the owner.
 *
 * Bounds enforced here (and again on the glasses, which are the
 * authority): one decision per attempt, at most
 * PAIRING_REPEAT_MAX_REQUESTS_PER_ATTEMPT repeats, repeats at least
 * PAIRING_REPEAT_MIN_INTERVAL_MS apart, and nothing sent at/after
 * the attempt deadline. A decision/repeat is marked consumed
 * before the transport send is awaited, so a transport failure
 * cannot be retried into a duplicate decision for the same
 * attempt; retry means a fresh pairing attempt.
 *
 * Sending a confirmation does not complete pairing: the glasses
 * still require the physical button accept plus mutual
 * signed-ephemeral auth, and abort on duplicate/replay/
 * wrong-attempt/expired input.
 */

import { createHash } from "node:crypto";

import {
  BOOTSTRAP_PROTOCOL_VERSION,
  PAIRING_CONFIRMATION_MAX_EXPIRES_IN_MS,
  PAIRING_CONFIRMATION_MIN_EXPIRES_IN_MS,
  PAIRING_REPEAT_MAX_EXPIRES_IN_MS,
  PAIRING_REPEAT_MAX_REQUESTS_PER_ATTEMPT,
  PAIRING_REPEAT_MIN_EXPIRES_IN_MS,
  PAIRING_REPEAT_MIN_INTERVAL_MS,
  ProtocolError,
  buildPairingConfirmationDigestInput,
  buildPairingRepeatRequestDigestInput,
  encodeFrame,
} from "./codec.mjs";

/** The only decisions ownerDecision() accepts. */
export const PAIRING_OWNER_DECISIONS = Object.freeze([
  "codes_match",
  "codes_mismatch",
  "repeat_code",
]);

function fail(code, message) {
  throw new ProtocolError(code, message);
}

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

export class PhonePairingSender {
  #attempt;
  #sendFrame;
  #nextSequence;
  #nowMs;
  #expiresInMs;
  #deadlineMs;
  #state = "awaiting_owner_decision";
  #repeatsSent = 0;
  #lastRepeatAtMs;

  /**
   * @param {object} options
   * @param {{sessionId: number, glassesFingerprintHex: string,
   *   phoneFingerprintHex: string, glassesEphemeralPublicKeyHex: string,
   *   phoneEphemeralPublicKeyHex: string}} options.attempt Live attempt
   *   binding values (public values only; never the code, never a secret).
   * @param {(frame: Uint8Array, meta: {type: string, payload: object}) =>
   *   (void|Promise<void>)} options.sendFrame Transport send for one
   *   complete bootstrap frame.
   * @param {() => number} options.nextSequence Bootstrap-sequence
   *   allocator for this connection/direction (starting at 1).
   * @param {() => number} [options.nowMs] Monotonic-ish millisecond
   *   clock; injectable for tests.
   * @param {number} [options.expiresInMs] Decision/request expiry
   *   stamped on the wire (1000..60000), further clamped to the
   *   attempt deadline.
   * @param {number} options.deadlineMs Attempt deadline on the nowMs
   *   clock (pairing-window end). Nothing is sent at/after it.
   */
  constructor({
    attempt,
    sendFrame,
    nextSequence,
    nowMs = () => Date.now(),
    expiresInMs = 30000,
    deadlineMs,
  } = {}) {
    if (attempt === null || typeof attempt !== "object" || Array.isArray(attempt)) {
      fail("ERR_VALIDATION", "attempt must be a plain object");
    }
    if (typeof sendFrame !== "function") {
      fail("ERR_VALIDATION", "sendFrame must be a function");
    }
    if (typeof nextSequence !== "function") {
      fail("ERR_VALIDATION", "nextSequence must be a function");
    }
    if (typeof nowMs !== "function") fail("ERR_VALIDATION", "nowMs must be a function");
    if (!Number.isFinite(deadlineMs)) {
      fail("ERR_VALIDATION", "deadlineMs (attempt deadline) is required");
    }
    // Validate the binding + expiry shape through the digest-input
    // builder (throws ERR_VALIDATION with the offending field).
    buildPairingConfirmationDigestInput({ confirmed: true, ...attempt, expiresInMs });
    this.#attempt = Object.freeze({ ...attempt });
    this.#sendFrame = sendFrame;
    this.#nextSequence = nextSequence;
    this.#nowMs = nowMs;
    this.#expiresInMs = expiresInMs;
    this.#deadlineMs = deadlineMs;
    // The initial play precedes the code display, so the repeat
    // rate bound runs from construction as well as between repeats.
    this.#lastRepeatAtMs = nowMs();
  }

  get state() {
    return this.#state;
  }

  get repeatsSent() {
    return this.#repeatsSent;
  }

  get repeatsRemaining() {
    return PAIRING_REPEAT_MAX_REQUESTS_PER_ATTEMPT - this.#repeatsSent;
  }

  /** Prevent any further decision/repeat (disconnect, teardown). */
  close() {
    if (this.#state === "awaiting_owner_decision") this.#state = "closed";
  }

  #liveExpiresInMs(minExpiresInMs, maxExpiresInMs) {
    const now = this.#nowMs();
    const remaining = this.#deadlineMs - now;
    if (remaining < minExpiresInMs) {
      this.#state = "expired";
      fail("ERR_PAIRING_EXPIRED", "pairing attempt deadline has passed; nothing sent");
    }
    return {
      now,
      expiresInMs: Math.min(this.#expiresInMs, remaining, maxExpiresInMs),
    };
  }

  async #send(type, payload) {
    const sequence = this.#nextSequence();
    const frame = encodeFrame({
      type,
      version: BOOTSTRAP_PROTOCOL_VERSION,
      sessionId: 0,
      sequence,
      payload,
    });
    await this.#sendFrame(frame, { type, payload });
    return Object.freeze({ type, sequence, payload: Object.freeze({ ...payload }) });
  }

  /**
   * Record and send the owner's explicit decision. Call ONLY from
   * the owner's tap handler. `decision` is exactly one of
   * PAIRING_OWNER_DECISIONS; anything else sends nothing.
   * "repeat_code" may be used at most twice, rate-bounded, and
   * only before a match/mismatch decision. A match/mismatch
   * decision is single-use for this attempt.
   * @param {"codes_match"|"codes_mismatch"|"repeat_code"} decision
   * @returns {Promise<{type: string, sequence: number, payload: object}>}
   */
  async ownerDecision(decision) {
    if (!PAIRING_OWNER_DECISIONS.includes(decision)) {
      fail(
        "ERR_VALIDATION",
        `decision must be one of: ${PAIRING_OWNER_DECISIONS.join(", ")}`,
      );
    }
    if (this.#state === "expired") {
      fail("ERR_PAIRING_EXPIRED", "pairing attempt deadline has passed; nothing sent");
    }
    if (this.#state !== "awaiting_owner_decision") {
      fail(
        "ERR_PAIRING_DECISION_ALREADY_SENT",
        `pairing sender is ${this.#state}; no further decision can be sent`,
      );
    }
    if (decision === "repeat_code") return this.#sendRepeat();
    return this.#sendConfirmation(decision === "codes_match");
  }

  async #sendRepeat() {
    if (this.#repeatsSent >= PAIRING_REPEAT_MAX_REQUESTS_PER_ATTEMPT) {
      fail(
        "ERR_PAIRING_REPEAT_LIMIT",
        "repeat limit reached for this attempt; nothing sent",
      );
    }
    const { now, expiresInMs } = this.#liveExpiresInMs(
      PAIRING_REPEAT_MIN_EXPIRES_IN_MS,
      PAIRING_REPEAT_MAX_EXPIRES_IN_MS,
    );
    if (now - this.#lastRepeatAtMs < PAIRING_REPEAT_MIN_INTERVAL_MS) {
      fail(
        "ERR_PAIRING_REPEAT_RATE_LIMITED",
        "repeat requested too soon after the last play; nothing sent",
      );
    }
    const requestId = this.#repeatsSent + 1;
    const params = { ...this.#attempt, requestId, expiresInMs };
    const payload = {
      sessionId: params.sessionId,
      requestId,
      glassesFingerprintHex: params.glassesFingerprintHex,
      phoneFingerprintHex: params.phoneFingerprintHex,
      glassesEphemeralPublicKeyHex: params.glassesEphemeralPublicKeyHex,
      phoneEphemeralPublicKeyHex: params.phoneEphemeralPublicKeyHex,
      expiresInMs,
      requestDigestHex: sha256Hex(buildPairingRepeatRequestDigestInput(params)),
    };
    // Consume the repeat before awaiting transport: a failed send
    // must not be retried into an extra replay of the code.
    this.#repeatsSent = requestId;
    this.#lastRepeatAtMs = now;
    return this.#send("pairing_repeat_request", payload);
  }

  async #sendConfirmation(confirmed) {
    const { expiresInMs } = this.#liveExpiresInMs(
      PAIRING_CONFIRMATION_MIN_EXPIRES_IN_MS,
      PAIRING_CONFIRMATION_MAX_EXPIRES_IN_MS,
    );
    const params = { confirmed, ...this.#attempt, expiresInMs };
    const payload = {
      confirmed,
      sessionId: params.sessionId,
      glassesFingerprintHex: params.glassesFingerprintHex,
      phoneFingerprintHex: params.phoneFingerprintHex,
      glassesEphemeralPublicKeyHex: params.glassesEphemeralPublicKeyHex,
      phoneEphemeralPublicKeyHex: params.phoneEphemeralPublicKeyHex,
      expiresInMs,
      attemptDigestHex: sha256Hex(buildPairingConfirmationDigestInput(params)),
    };
    // Single-use, consumed before transport (see header).
    this.#state = "decision_sent";
    return this.#send("pairing_confirmation", payload);
  }
}

/** Convenience constructor mirroring beginSessionHandshake style. */
export function createPhonePairingSender(options) {
  return new PhonePairingSender(options);
}

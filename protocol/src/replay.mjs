/**
 * Replay protection: a monotonic sequence window, one per (direction,
 * session). Dependency-free; mirrors what firmware must implement.
 *
 * Rules (see ../README.md):
 * - Sequence numbers start at 1 for the first frame of a session in each
 *   direction and increase by 1 per frame. 0 is reserved and invalid.
 * - Every frame on the wire has a unique sequence. An application-level
 *   retransmission (for example a media chunk sent again after a nack) is a
 *   new frame with a new sequence and the retransmit flag set; the payload
 *   (chunk index, ackedSequence) identifies what it repeats. That is what
 *   lets this window reject exact replays without breaking resume.
 * - A sequence is accepted once. Duplicates inside the window are replays;
 *   sequences older than the window are too old to distinguish from replays
 *   and are also rejected.
 * - The window only resets for a brand-new sessionId. Session ids must be
 *   fresh, unpredictable, non-zero values from a CSPRNG (the crypto layer's
 *   job); reusing a sessionId with a reset window would reopen replay.
 * - Sequence wrap is not handled by wrapping: a session must be torn down
 *   and re-authenticated long before 2^32 frames. The forward-jump limit
 *   below also rejects implausible jumps that indicate desync or forgery.
 */

import { ProtocolError } from "./codec.mjs";

const UINT32_MAX = 0xffffffff;

export class SequenceWindow {
  #sessionId;
  #windowSize;
  #maxForwardJump;
  #requireStartAtOne;
  /** Highest accepted sequence, or 0 before the first frame. */
  #highest = 0;
  /** Bit i (0 = highest) records acceptance of sequence (highest - i). */
  #bitmap = 0n;
  #mask;

  /**
   * @param {{sessionId: number, windowSize?: number, maxForwardJump?: number,
   *   requireStartAtOne?: boolean}} options
   *   sessionId: the session this window guards (0 for the pre-session
   *   bootstrap exchange on one connection).
   *   windowSize: how many recent sequences are remembered (1..1024).
   *   maxForwardJump: largest gap accepted in one step; bigger means desync.
   *   requireStartAtOne: reject a first frame that is not sequence 1.
   */
  constructor({ sessionId, windowSize = 64, maxForwardJump = 1048576, requireStartAtOne = true }) {
    if (!Number.isInteger(sessionId) || sessionId < 0 || sessionId > UINT32_MAX) {
      throw new ProtocolError("ERR_VALIDATION", "sessionId must be an unsigned 32-bit integer");
    }
    if (!Number.isInteger(windowSize) || windowSize < 1 || windowSize > 1024) {
      throw new ProtocolError("ERR_VALIDATION", "windowSize must be an integer in [1, 1024]");
    }
    if (!Number.isInteger(maxForwardJump) || maxForwardJump < 1 || maxForwardJump > UINT32_MAX) {
      throw new ProtocolError("ERR_VALIDATION", "maxForwardJump must be a positive 32-bit integer");
    }
    this.#sessionId = sessionId;
    this.#windowSize = windowSize;
    this.#maxForwardJump = maxForwardJump;
    this.#requireStartAtOne = requireStartAtOne;
    this.#mask = (1n << BigInt(windowSize)) - 1n;
  }

  get sessionId() {
    return this.#sessionId;
  }

  /** Highest accepted sequence, or 0 if none yet. */
  get highestAccepted() {
    return this.#highest;
  }

  /**
   * Classify a sequence without mutating state.
   * @param {number} sequence
   * @returns {"accepted"|"replay"|"too_old"|"invalid"|"jump_too_large"|"bad_start"}
   *   "accepted" means check() would accept it now.
   */
  peek(sequence) {
    if (!Number.isInteger(sequence) || sequence < 1 || sequence > UINT32_MAX) return "invalid";
    if (this.#highest === 0) {
      if (this.#requireStartAtOne && sequence !== 1) return "bad_start";
      return "accepted";
    }
    if (sequence > this.#highest) {
      return sequence - this.#highest > this.#maxForwardJump ? "jump_too_large" : "accepted";
    }
    const age = this.#highest - sequence;
    if (age >= this.#windowSize) return "too_old";
    return (this.#bitmap >> BigInt(age)) & 1n ? "replay" : "accepted";
  }

  /**
   * Check a sequence and record it if accepted. Rejected sequences never
   * mutate state, so an attacker cannot burn window slots.
   * @param {number} sequence
   * @returns {{accepted: boolean, status: string, highestAccepted: number}}
   */
  check(sequence) {
    const status = this.peek(sequence);
    if (status !== "accepted") {
      return { accepted: false, status, highestAccepted: this.#highest };
    }
    if (this.#highest === 0 || sequence > this.#highest) {
      const shift = this.#highest === 0 ? this.#windowSize : sequence - this.#highest;
      this.#bitmap =
        shift >= this.#windowSize ? 1n : ((this.#bitmap << BigInt(shift)) | 1n) & this.#mask;
      this.#highest = sequence;
    } else {
      this.#bitmap |= 1n << BigInt(this.#highest - sequence);
    }
    return { accepted: true, status, highestAccepted: this.#highest };
  }

  /**
   * Check a decoded frame, including that it belongs to this session.
   * @param {{sessionId: number, sequence: number}} frame
   * @returns {{accepted: boolean, status: string, highestAccepted: number}}
   *   status is "wrong_session" when the frame is for another session.
   */
  checkFrame(frame) {
    if (frame.sessionId !== this.#sessionId) {
      return { accepted: false, status: "wrong_session", highestAccepted: this.#highest };
    }
    return this.check(frame.sequence);
  }
}

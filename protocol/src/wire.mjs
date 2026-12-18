/**
 * LensMate protocol version 2 wire integration: the glue between the frame
 * codec (./codec.mjs) and the session cryptography (./session.mjs).
 *
 * This module is what makes the session crypto envelope transportable:
 *
 *   - Auth exchange: encodeAuthChallengeFrame / encodeAuthResponseFrame /
 *     verifyAuthResponseFrame move the signed-ephemeral mutual auth over
 *     real version 2 frames via a SessionHandshake.
 *   - Session traffic: sealInnerFrame turns one inner session message into
 *     one outer `sealed_frame` wire frame (AES-256-GCM ciphertext followed
 *     by the 16-byte tag; plaintext is the complete inner version 2 frame,
 *     header and CRC included). openSealedFrame reverses it, verifying the
 *     tag (AAD = direction + exact outer header), the replay window, and
 *     inner/outer consistency before returning the decoded inner frame.
 *
 * Sequence spaces (see ../README.md): bootstrap and auth plaintext frames
 * use the per-direction bootstrap sequence starting at 1 on a connection;
 * sealed frames use the per-direction session sequence starting at 1, and
 * the inner frame sequence always equals the outer sealed_frame sequence,
 * so there is exactly one replay window per direction for session traffic
 * (owned by SessionCrypto). Callers supply bootstrap sequences; session
 * sequences are assigned by SessionCrypto and cannot be chosen.
 *
 * Fail-closed contract: any error from openSealedFrame or the auth helpers
 * means the session attempt / session is dead. Stop capture and speech,
 * close the SessionCrypto, drop the connection, and re-authenticate into
 * a fresh sessionId with fresh ephemeral keys. Never fall back to
 * plaintext session traffic, and never fall back from private glasses
 * audio to the phone speaker.
 */

import {
  BOOTSTRAP_PROTOCOL_VERSION,
  HEADER_BYTES,
  MAX_SEALED_PLAINTEXT_BYTES,
  MESSAGE_TYPES,
  PROTOCOL_VERSION,
  ProtocolError,
  SEALED_INNER_TYPES,
  SEALED_TAG_BYTES,
  decodeFrame,
  encodeFrame,
} from "./codec.mjs";
import { SESSION_CRYPTO_VERSION, SessionCrypto, zeroize } from "./session.mjs";

const SEALED_INNER_SET = new Set(SEALED_INNER_TYPES);

function fail(code, message) {
  throw new ProtocolError(code, message);
}

function checkHandshake(handshake) {
  if (
    handshake === null ||
    typeof handshake !== "object" ||
    typeof handshake.createChallenge !== "function" ||
    typeof handshake.respondToChallenge !== "function" ||
    typeof handshake.verifyResponse !== "function" ||
    !Number.isInteger(handshake.sessionId)
  ) {
    fail("ERR_VALIDATION", "handshake must be a SessionHandshake from beginSessionHandshake()");
  }
  return handshake;
}

function checkSession(session) {
  if (!(session instanceof SessionCrypto)) {
    fail("ERR_VALIDATION", "session must be a SessionCrypto from a completed handshake");
  }
  return session;
}

/**
 * Decode a frame that must be one specific auth type for this handshake.
 * Version, type, and session are all checked; a version 1 auth frame is
 * rejected by the codec as a downgrade before it reaches here.
 */
function decodeAuthFrame(bytes, expectedType, handshake) {
  const frame = decodeFrame(bytes);
  if (frame.type !== expectedType) {
    fail("ERR_VALIDATION", `expected ${expectedType}, received ${frame.type}`);
  }
  if (frame.version !== PROTOCOL_VERSION) {
    fail("ERR_UNSUPPORTED_VERSION", `${expectedType} must use protocol version ${PROTOCOL_VERSION}`);
  }
  if (frame.sessionId !== handshake.sessionId) {
    fail("ERR_INVALID_SESSION", `${expectedType} belongs to a different session`);
  }
  return frame;
}

/**
 * Encode this side's auth_challenge as a version 2 wire frame. The payload
 * carries this side's ephemeral public key; the peer's signed response
 * will authenticate it.
 * @param {object} handshake SessionHandshake.
 * @param {number} sequence Bootstrap-sequence value for this direction.
 * @param {{expiresInMs?: number}} [options]
 * @returns {Uint8Array} Complete frame bytes, CRC included.
 */
export function encodeAuthChallengeFrame(handshake, sequence, options = {}) {
  checkHandshake(handshake);
  const payload = handshake.createChallenge(options);
  return encodeFrame({
    type: "auth_challenge",
    version: PROTOCOL_VERSION,
    sessionId: handshake.sessionId,
    sequence,
    payload,
  });
}

/**
 * Answer the peer's auth_challenge frame with an encoded auth_response
 * frame. Signing (and ephemeral pinning / replay refusal) happens inside
 * the handshake; any failure aborts the handshake and propagates.
 * @param {object} handshake SessionHandshake.
 * @param {Uint8Array} challengeFrameBytes Received auth_challenge frame.
 * @param {number} sequence Bootstrap-sequence value for this direction.
 * @returns {Uint8Array} Complete frame bytes, CRC included.
 */
export function encodeAuthResponseFrame(handshake, challengeFrameBytes, sequence) {
  checkHandshake(handshake);
  const challenge = decodeAuthFrame(challengeFrameBytes, "auth_challenge", handshake);
  const payload = handshake.respondToChallenge(challenge.payload);
  return encodeFrame({
    type: "auth_response",
    version: PROTOCOL_VERSION,
    sessionId: handshake.sessionId,
    sequence,
    payload,
  });
}

/**
 * Verify the peer's auth_response frame against this side's outstanding
 * challenge. On success the peer identity and ephemeral key are
 * authenticated; on any failure the handshake is aborted and the error
 * propagates. The caller must enforce the challenge expiry (expiresInMs
 * from challenge issue) before calling this.
 * @param {object} handshake SessionHandshake.
 * @param {Uint8Array} responseFrameBytes Received auth_response frame.
 * @returns {object} The decoded auth_response frame.
 */
export function verifyAuthResponseFrame(handshake, responseFrameBytes) {
  checkHandshake(handshake);
  const response = decodeAuthFrame(responseFrameBytes, "auth_response", handshake);
  handshake.verifyResponse(response.payload);
  return response;
}

/**
 * Encode the phone's pairing_confirmation decision as a version 1
 * bootstrap frame (header sessionId 0; the attempt sessionId is bound
 * inside the payload). The payload must already carry the attempt
 * digest computed over buildPairingConfirmationDigestInput (codec.mjs)
 * with the platform SHA-256, and must only be built after the owner
 * explicitly confirms or rejects the code comparison on the phone --
 * never automatically on receipt of the glasses auth_response, and
 * never with the 8-digit code itself. Sending it does not complete
 * pairing: the glasses still require their physical accept plus
 * mutual signed-ephemeral auth, and reject duplicates, replays,
 * wrong-attempt bindings, and expired decisions by aborting.
 * @param {object} payload pairing_confirmation payload (codec-validated).
 * @param {number} sequence Bootstrap-sequence value for this direction.
 * @returns {Uint8Array} Complete frame bytes, CRC included.
 */
export function encodePairingConfirmationFrame(payload, sequence) {
  return encodeFrame({
    type: "pairing_confirmation",
    version: BOOTSTRAP_PROTOCOL_VERSION,
    sessionId: 0,
    sequence,
    payload,
  });
}

/**
 * Encode the phone's D3 pairing_repeat_request as a version 1
 * bootstrap frame. Prefer PhonePairingSender (./pairing-sender.mjs),
 * which computes the request digest and enforces the explicit
 * owner-tap, repeat-cap, rate, and deadline rules; this helper only
 * frames an already-built payload. The glasses replay the code
 * only through the private glasses speaker, never the phone
 * speaker, and replay nothing on a duplicate/expired/over-cap
 * request.
 */
export function encodePairingRepeatRequestFrame(payload, sequence) {
  return encodeFrame({
    type: "pairing_repeat_request",
    version: BOOTSTRAP_PROTOCOL_VERSION,
    sessionId: 0,
    sequence,
    payload,
  });
}

/**
 * Build the exact outer sealed_frame header for a plaintext length and
 * sequence. SessionCrypto authenticates these bytes as AAD, and
 * encodeFrame must reproduce them byte-for-byte (asserted in
 * sealInnerFrame).
 */
function buildOuterHeader({ sessionId, sequence, payloadLength }) {
  const header = new Uint8Array(HEADER_BYTES);
  const view = new DataView(header.buffer);
  view.setUint16(0, 0x4c4d, false);
  header[2] = PROTOCOL_VERSION;
  header[3] = MESSAGE_TYPES.sealed_frame;
  header[4] = 0; // outer flags: semantics live on the inner frame
  header[5] = 0; // reserved
  view.setUint32(6, sessionId, false);
  view.setUint32(10, sequence, false);
  view.setUint32(14, payloadLength, false);
  return header;
}

/**
 * Seal one inner session message into one outer sealed_frame wire frame.
 * The inner type must be a sealed-inner type (session_ready, heartbeat,
 * device_status, control_event, capture_state, media_metadata,
 * media_chunk, ack, nack, cancel, error, disconnect); bootstrap, auth, and
 * nested sealed frames are refused. The session sequence is assigned by
 * SessionCrypto and is identical on the inner and outer headers.
 * @param {SessionCrypto} session Established session.
 * @param {{type: string, flags?: number, payload: object}} inner
 * @returns {Uint8Array} Complete outer frame bytes, CRC included.
 */
export function sealInnerFrame(session, { type, flags = 0, payload } = {}) {
  checkSession(session);
  if (!SEALED_INNER_SET.has(type)) {
    fail(
      "ERR_VALIDATION",
      `${String(type)} must not be sealed; only sealed-inner types travel inside sealed_frame`,
    );
  }
  const sequence = session.nextSendSequence;
  const innerBytes = encodeFrame({
    type,
    version: PROTOCOL_VERSION,
    sessionId: session.sessionId,
    sequence,
    flags,
    payload,
  });
  if (innerBytes.length > MAX_SEALED_PLAINTEXT_BYTES) {
    fail(
      "ERR_FRAME_TOO_LARGE",
      `inner frame is ${innerBytes.length} bytes, sealed limit is ${MAX_SEALED_PLAINTEXT_BYTES}`,
    );
  }
  const headerBytes = buildOuterHeader({
    sessionId: session.sessionId,
    sequence,
    payloadLength: innerBytes.length + SEALED_TAG_BYTES,
  });
  const sealed = session.seal(innerBytes, headerBytes);
  const outerBytes = encodeFrame({
    type: "sealed_frame",
    version: PROTOCOL_VERSION,
    sessionId: session.sessionId,
    sequence: sealed.sequence,
    flags: 0,
    payload: { ciphertext: sealed.ciphertext, authTag: sealed.authTag },
  });
  // The header authenticated as AAD must be the header on the wire.
  for (let i = 0; i < HEADER_BYTES; i += 1) {
    if (outerBytes[i] !== headerBytes[i]) {
      fail("ERR_VALIDATION", "outer header does not match the authenticated header");
    }
  }
  return outerBytes;
}

/**
 * Open one outer sealed_frame wire frame and return the decoded inner
 * frame. Checks, in order: outer frame shape/version/type/flags (codec),
 * session match, AES-GCM tag over direction + exact outer header, replay
 * window, then inner frame shape with version/session/sequence identical
 * to the outer header and an allowed inner type. Plaintext session frames
 * (including version 1 downgrades and unsealed version 2 inner types) are
 * refused here even though the codec can parse some of them as inner
 * plaintext. Any error is fatal to the session (see module header).
 * @param {SessionCrypto} session Established session.
 * @param {Uint8Array|object} bytes Complete outer frame bytes, or the
 *   decoded outer frame from FrameDecoder (re-encoded deterministically;
 *   the sealed payload is binary, so the bytes are identical).
 * @returns {ReturnType<typeof decodeFrame>} Decoded inner frame.
 */
export function openSealedFrame(session, bytes) {
  checkSession(session);
  if (!(bytes instanceof Uint8Array)) {
    if (bytes === null || typeof bytes !== "object" || bytes.type !== "sealed_frame") {
      fail("ERR_VALIDATION", "expected sealed_frame bytes or a decoded sealed_frame");
    }
    bytes = encodeFrame({
      type: "sealed_frame",
      version: bytes.version,
      sessionId: bytes.sessionId,
      sequence: bytes.sequence,
      flags: bytes.flags,
      payload: bytes.payload,
    });
  }
  const outer = decodeFrame(bytes);
  if (outer.type !== "sealed_frame") {
    fail(
      "ERR_VALIDATION",
      `expected sealed_frame, received plaintext ${outer.type}; session traffic must be sealed`,
    );
  }
  if (outer.sessionId !== session.sessionId) {
    fail("ERR_INVALID_SESSION", "sealed_frame belongs to a different session");
  }
  const headerBytes = bytes.subarray(0, HEADER_BYTES);
  const plaintext = session.open(
    {
      version: SESSION_CRYPTO_VERSION,
      sessionId: outer.sessionId,
      direction: session.receiveDirection,
      sequence: outer.sequence,
      ciphertext: outer.payload.ciphertext,
      authTag: outer.payload.authTag,
    },
    headerBytes,
  );
  try {
    const inner = decodeFrame(plaintext);
    if (inner.version !== PROTOCOL_VERSION) {
      fail("ERR_UNSUPPORTED_VERSION", `inner frame must use protocol version ${PROTOCOL_VERSION}`);
    }
    if (!SEALED_INNER_SET.has(inner.type)) {
      fail("ERR_VALIDATION", `${inner.type} must not appear inside a sealed_frame`);
    }
    if (inner.sessionId !== outer.sessionId) {
      fail("ERR_INVALID_SESSION", "inner frame session does not match the outer header");
    }
    if (inner.sequence !== outer.sequence) {
      fail("ERR_VALIDATION", "inner frame sequence does not match the outer header");
    }
    return inner;
  } finally {
    // Decoded payloads are copies (JSON values / sliced chunk data), so
    // the plaintext inner frame bytes can be wiped best-effort.
    zeroize(plaintext);
  }
}

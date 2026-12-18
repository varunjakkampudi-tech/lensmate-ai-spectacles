import assert from "node:assert/strict";
import test from "node:test";

import {
  FLAGS,
  FrameDecoder,
  HEADER_BYTES,
  MAX_CHUNK_DATA_BYTES,
  MESSAGE_TYPES,
  PROTOCOL_VERSION,
  ProtocolError,
  crc32,
  decodeFrame,
  encodeFrame,
  negotiateSessionVersion,
} from "./codec.mjs";
import {
  beginSessionHandshake,
  generateIdentityKeyPair,
  generateSessionId,
} from "./session.mjs";
import {
  encodeAuthChallengeFrame,
  encodeAuthResponseFrame,
  encodePairingConfirmationFrame,
  openSealedFrame,
  sealInnerFrame,
  verifyAuthResponseFrame,
} from "./wire.mjs";

// All keys are generated in memory per test run; nothing secret is stored.

function expectError(fn, code) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof ProtocolError, `expected ProtocolError, got ${error}`);
    assert.equal(error.code, code);
    return true;
  });
}

const MEDIA_CAPS = {
  version: 1,
  photo: [{ codec: "jpeg", maxWidth: 1920, maxHeight: 1440, maxBytes: 2097152 }],
  video: [{
    codec: "mp4", maxWidth: 1280, maxHeight: 720, maxFps: 30,
    maxDurationMs: 60000, maxBitrateBps: 4000000, maxBytes: 33554432,
  }],
  audio: [{ codec: "opus", sampleRateHz: 16000, channels: 1, bitrateBps: 24000 }],
};
/** Recompute the CRC trailer after tampering, as an attacker would. */
function fixCrc(frame) {
  const copy = Uint8Array.from(frame);
  const view = new DataView(copy.buffer);
  view.setUint32(copy.length - 4, crc32(copy.subarray(0, copy.length - 4)), false);
  return copy;
}

/**
 * Full bootstrap + mutual signed-ephemeral auth over wire frames, ending
 * with both SessionCrypto ends. Bootstrap sequences are per-direction and
 * independent of the sealed session sequences.
 */
function makeEstablishedPair() {
  const glassesIdentity = generateIdentityKeyPair();
  const phoneIdentity = generateIdentityKeyPair();
  const sessionId = generateSessionId();

  // Bootstrap (version 1 framing): hello + pairing shapes.
  const hello = encodeFrame({
    type: "hello_request",
    sessionId: 0,
    sequence: 1,
    payload: {
      deviceId: "device-0001",
      supportedVersions: [1, 2],
      capabilities: ["photo", "audio_request"],
      firmwareVersion: "0.1.0",
      hardwareRevision: "bench-1",
      mediaCaps: MEDIA_CAPS,
    },
  });
  assert.equal(decodeFrame(hello).version, 1);
  assert.equal(negotiateSessionVersion([1, 2], [1, 2]), PROTOCOL_VERSION);
  const helloResponse = encodeFrame({
    type: "hello_response",
    sessionId: 0,
    sequence: 1,
    payload: {
      selectedVersion: 2,
      appVersion: "0.1.0",
      capabilities: ["photo", "remember"],
      pairingRequired: true,
      maxFrameBytes: 16384,
      maxChunkBytes: 8192,
      mediaCaps: MEDIA_CAPS,
    },
  });
  assert.equal(decodeFrame(helloResponse).payload.selectedVersion, 2);

  const glassesHandshake = beginSessionHandshake({
    role: "glasses",
    sessionId,
    localIdentityPrivateKey: glassesIdentity.privateKey,
    peerIdentityPublicKeyHex: phoneIdentity.publicKeyHex,
    peerIdentityFingerprintHex: phoneIdentity.fingerprintHex,
  });
  const phoneHandshake = beginSessionHandshake({
    role: "phone",
    sessionId,
    localIdentityPrivateKey: phoneIdentity.privateKey,
    peerIdentityPublicKeyHex: glassesIdentity.publicKeyHex,
  });

  // Mutual auth (version 2 plaintext, bootstrap sequences): phone
  // challenges, glasses responds + challenges, phone verifies + responds,
  // glasses verifies. Ephemeral keys travel in the auth payloads and are
  // authenticated by the signatures.
  const phoneChallenge = encodeAuthChallengeFrame(phoneHandshake, 2);
  const challengeDecoded = decodeFrame(phoneChallenge);
  assert.equal(challengeDecoded.version, 2);
  assert.equal(
    challengeDecoded.payload.ephemeralPublicKeyHex,
    phoneHandshake.ephemeralPublicKeyHex,
  );
  const glassesResponse = encodeAuthResponseFrame(glassesHandshake, phoneChallenge, 2);
  const glassesChallenge = encodeAuthChallengeFrame(glassesHandshake, 3);

  // First-pairing owner comparison over the same public values.
  assert.equal(
    glassesHandshake.pairingConfirmationCode(),
    phoneHandshake.pairingConfirmationCode(
      decodeFrame(glassesResponse).payload.ephemeralPublicKeyHex,
    ),
  );

  verifyAuthResponseFrame(phoneHandshake, glassesResponse);
  const phoneResponse = encodeAuthResponseFrame(phoneHandshake, glassesChallenge, 3);
  verifyAuthResponseFrame(glassesHandshake, phoneResponse);

  return {
    glassesIdentity,
    phoneIdentity,
    sessionId,
    glasses: glassesHandshake.complete(),
    phone: phoneHandshake.complete(),
  };
}

test("end to end: auth over wire frames, then sealed session traffic", () => {
  const { sessionId, glasses, phone } = makeEstablishedPair();

  // session_ready is the first phone->glasses sealed frame (sequence 1).
  const readyWire = sealInnerFrame(phone, {
    type: "session_ready",
    payload: {
      heartbeatIntervalMs: 5000,
      maxFrameBytes: 16384,
      maxChunkBytes: 8192,
      authMethod: "signed_ephemeral_x25519",
    },
  });
  const outer = decodeFrame(readyWire);
  assert.equal(outer.type, "sealed_frame");
  assert.equal(outer.version, 2);
  assert.equal(outer.flags, 0);
  assert.equal(outer.sessionId, sessionId);
  assert.equal(outer.sequence, 1);
  // Inner plaintext (type name, JSON keys) is not visible on the wire.
  assert.equal(Buffer.from(readyWire).includes("session_ready"), false);
  assert.equal(Buffer.from(readyWire).includes("heartbeatIntervalMs"), false);
  const ready = openSealedFrame(glasses, readyWire);
  assert.equal(ready.type, "session_ready");
  assert.equal(ready.sequence, outer.sequence);
  assert.equal(ready.sessionId, sessionId);

  // Glasses -> phone: status with physical mute state, then a media chunk.
  const statusWire = sealInnerFrame(glasses, {
    type: "device_status",
    payload: {
      batteryPercent: 87,
      charging: false,
      muteState: "muted",
      captureState: "idle",
      storageFreeBytes: 1048576,
    },
  });
  const status = openSealedFrame(phone, statusWire);
  assert.equal(status.type, "device_status");
  assert.equal(status.payload.muteState, "muted");
  assert.equal(status.sequence, 1);

  const chunkData = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x01, 0x02]);
  const chunkWire = sealInnerFrame(glasses, {
    type: "media_chunk",
    flags: FLAGS.retransmit,
    payload: { transferId: 99, chunkIndex: 0, data: chunkData },
  });
  const chunk = openSealedFrame(phone, chunkWire);
  assert.equal(chunk.type, "media_chunk");
  assert.equal(chunk.flags, FLAGS.retransmit);
  assert.equal(chunk.sequence, 2);
  assert.deepEqual(chunk.payload.data, chunkData);

  // Phone -> glasses: only stop/cancel control events are ever sent this
  // way by policy; the wire layer carries the sealed frame either way.
  const stopWire = sealInnerFrame(phone, {
    type: "control_event",
    payload: { event: "stop_speech", requestId: 11, uptimeMs: 123000 },
  });
  const stop = openSealedFrame(glasses, stopWire);
  assert.equal(stop.payload.event, "stop_speech");
  assert.equal(stop.sequence, 2);

  glasses.close();
  phone.close();
});

test("a maximum media chunk fits inside one sealed frame", () => {
  const { glasses, phone } = makeEstablishedPair();
  const data = new Uint8Array(MAX_CHUNK_DATA_BYTES).map((_, i) => i % 251);
  const wire = sealInnerFrame(glasses, {
    type: "media_chunk",
    payload: { transferId: 1, chunkIndex: 0, data },
  });
  // chunk data + 8 sub-header + 22 inner framing + 38 sealed overhead.
  assert.equal(wire.length, MAX_CHUNK_DATA_BYTES + 8 + 22 + 38);
  assert.deepEqual(openSealedFrame(phone, wire).payload.data, data);
  glasses.close();
  phone.close();
});

test("plaintext session traffic and version 1 downgrades are refused", () => {
  const { sessionId, glasses, phone } = makeEstablishedPair();

  // Unsealed version 2 inner type: parseable by the codec, refused here.
  const plaintext = encodeFrame({
    type: "heartbeat",
    sessionId,
    sequence: 1,
    payload: { uptimeMs: 1 },
  });
  expectError(() => openSealedFrame(phone, plaintext), "ERR_VALIDATION");

  // Version 1 session frame (raw, correct CRC): rejected by the codec.
  const v1 = Uint8Array.from(plaintext);
  v1[2] = 1;
  expectError(() => openSealedFrame(phone, fixCrc(v1)), "ERR_UNSUPPORTED_VERSION");

  // Version 1 auth frame cannot start a session either.
  const glassesIdentity = generateIdentityKeyPair();
  const phoneIdentity = generateIdentityKeyPair();
  const handshake = beginSessionHandshake({
    role: "glasses",
    sessionId,
    localIdentityPrivateKey: glassesIdentity.privateKey,
    peerIdentityPublicKeyHex: phoneIdentity.publicKeyHex,
  });
  const v2Challenge = encodeFrame({
    type: "auth_challenge",
    sessionId,
    sequence: 1,
    payload: {
      challengeId: 7,
      nonceHex: "ab".repeat(32),
      expiresInMs: 30000,
      keyAlgorithm: "ed25519",
      ephemeralPublicKeyHex: "cd".repeat(32),
      ephemeralKeyAlgorithm: "x25519",
    },
  });
  const v1Challenge = Uint8Array.from(v2Challenge);
  v1Challenge[2] = 1;
  expectError(
    () => encodeAuthResponseFrame(handshake, fixCrc(v1Challenge), 1),
    "ERR_UNSUPPORTED_VERSION",
  );
  handshake.abort();
  glasses.close();
  phone.close();
});

test("tampering with the outer frame fails authentication", () => {
  const { glasses, phone } = makeEstablishedPair();
  const wire = sealInnerFrame(glasses, {
    type: "heartbeat",
    payload: { uptimeMs: 42 },
  });

  const tamperedCiphertext = Uint8Array.from(wire);
  tamperedCiphertext[HEADER_BYTES] ^= 0x01;
  expectError(
    () => openSealedFrame(phone, fixCrc(tamperedCiphertext)),
    "ERR_SESSION_AUTH_FAILED",
  );

  const tamperedTag = Uint8Array.from(wire);
  tamperedTag[tamperedTag.length - 5] ^= 0x01; // last tag byte, before CRC
  expectError(() => openSealedFrame(phone, fixCrc(tamperedTag)), "ERR_SESSION_AUTH_FAILED");

  // Header fields are AAD-bound: renumbering the sequence (CRC fixed)
  // fails the tag even though the frame still parses.
  const renumbered = Uint8Array.from(wire);
  new DataView(renumbered.buffer).setUint32(10, 2, false);
  expectError(() => openSealedFrame(phone, fixCrc(renumbered)), "ERR_SESSION_AUTH_FAILED");

  // Outer flags, session, and type tampering are refused before crypto.
  const flagged = Uint8Array.from(wire);
  flagged[4] = FLAGS.ackRequested;
  expectError(() => openSealedFrame(phone, fixCrc(flagged)), "ERR_UNKNOWN_FLAGS");

  const wrongSession = Uint8Array.from(wire);
  new DataView(wrongSession.buffer).setUint32(6, 0x0badf00d, false);
  expectError(() => openSealedFrame(phone, fixCrc(wrongSession)), "ERR_INVALID_SESSION");

  const retyped = Uint8Array.from(wire);
  retyped[3] = MESSAGE_TYPES.heartbeat;
  assert.throws(() => openSealedFrame(phone, fixCrc(retyped)), ProtocolError);

  // None of the forgeries burned the sequence: the genuine frame opens.
  assert.equal(phone.highestReceivedSequence, 0);
  assert.equal(openSealedFrame(phone, wire).payload.uptimeMs, 42);
  glasses.close();
  phone.close();
});

test("replayed sealed frames are rejected; out-of-order gaps fill once", () => {
  const { glasses, phone } = makeEstablishedPair();
  const frames = [1, 2, 3].map((uptimeMs) =>
    sealInnerFrame(glasses, { type: "heartbeat", payload: { uptimeMs } }),
  );
  assert.equal(openSealedFrame(phone, frames[0]).payload.uptimeMs, 1);
  assert.equal(openSealedFrame(phone, frames[2]).payload.uptimeMs, 3);
  assert.equal(openSealedFrame(phone, frames[1]).payload.uptimeMs, 2);
  assert.throws(
    () => openSealedFrame(phone, frames[1]),
    (error) => error.code === "ERR_SESSION_REPLAY" && error.status === "replay",
  );
  assert.throws(
    () => openSealedFrame(phone, frames[0]),
    (error) => error.code === "ERR_SESSION_REPLAY",
  );
  glasses.close();
  phone.close();
});

test("inner/outer inconsistency and forbidden inner types are refused", () => {
  const { sessionId, glasses, phone } = makeEstablishedPair();

  // sealInnerFrame refuses bootstrap/auth/nested types without consuming
  // a session sequence.
  for (const type of [
    "hello_request", "pairing_request", "pairing_confirmation",
    "auth_challenge", "sealed_frame",
  ]) {
    expectError(
      () => sealInnerFrame(glasses, { type, payload: {} }),
      "ERR_VALIDATION",
    );
  }
  assert.equal(glasses.nextSendSequence, 1);

  // Craft sealed frames directly (bypassing sealInnerFrame) with inner
  // frames that disagree with the outer header or nest forbidden types.
  const craftSealed = (innerBytes, outerSequence) => {
    const header = new Uint8Array(HEADER_BYTES);
    const view = new DataView(header.buffer);
    view.setUint16(0, 0x4c4d, false);
    header[2] = PROTOCOL_VERSION;
    header[3] = MESSAGE_TYPES.sealed_frame;
    view.setUint32(6, sessionId, false);
    view.setUint32(10, outerSequence, false);
    view.setUint32(14, innerBytes.length + 16, false);
    const sealed = glasses.seal(innerBytes, header);
    return encodeFrame({
      type: "sealed_frame",
      sessionId,
      sequence: outerSequence,
      payload: { ciphertext: sealed.ciphertext, authTag: sealed.authTag },
    });
  };

  // Inner sequence (1) != outer sequence: seal consumes sequence 1, so
  // craft the inner frame claiming sequence 7.
  const mismatchedInner = encodeFrame({
    type: "heartbeat",
    sessionId,
    sequence: 7,
    payload: { uptimeMs: 1 },
  });
  expectError(
    () => openSealedFrame(phone, craftSealed(mismatchedInner, 1)),
    "ERR_VALIDATION",
  );

  // Nested auth frame inside a sealed frame.
  const nestedAuth = encodeFrame({
    type: "auth_challenge",
    sessionId,
    sequence: 2,
    payload: {
      challengeId: 7,
      nonceHex: "ab".repeat(32),
      expiresInMs: 30000,
      keyAlgorithm: "ed25519",
      ephemeralPublicKeyHex: "cd".repeat(32),
      ephemeralKeyAlgorithm: "x25519",
    },
  });
  expectError(() => openSealedFrame(phone, craftSealed(nestedAuth, 2)), "ERR_VALIDATION");

  glasses.close();
  phone.close();
});

test("auth wire failures abort the handshake", () => {
  const glassesIdentity = generateIdentityKeyPair();
  const phoneIdentity = generateIdentityKeyPair();
  const sessionId = generateSessionId();
  const glassesHandshake = beginSessionHandshake({
    role: "glasses",
    sessionId,
    localIdentityPrivateKey: glassesIdentity.privateKey,
    peerIdentityPublicKeyHex: phoneIdentity.publicKeyHex,
  });
  const phoneHandshake = beginSessionHandshake({
    role: "phone",
    sessionId,
    localIdentityPrivateKey: phoneIdentity.privateKey,
    peerIdentityPublicKeyHex: glassesIdentity.publicKeyHex,
  });

  const challenge = encodeAuthChallengeFrame(phoneHandshake, 1);
  const response = encodeAuthResponseFrame(glassesHandshake, challenge, 1);

  // Substitute the responder ephemeral key and re-encode with a valid CRC:
  // signature verification must fail and the attempt must die.
  const decoded = decodeFrame(response);
  const substituted = encodeFrame({
    type: "auth_response",
    sessionId,
    sequence: 1,
    payload: { ...decoded.payload, ephemeralPublicKeyHex: "ee".repeat(32) },
  });
  expectError(
    () => verifyAuthResponseFrame(phoneHandshake, substituted),
    "ERR_SESSION_AUTH_FAILED",
  );
  assert.equal(phoneHandshake.state, "aborted");
  expectError(() => phoneHandshake.complete(), "ERR_SESSION_STATE");
  glassesHandshake.abort();

  // A challenge for a different session is refused.
  const other = beginSessionHandshake({
    role: "glasses",
    sessionId: generateSessionId(),
    localIdentityPrivateKey: glassesIdentity.privateKey,
    peerIdentityPublicKeyHex: phoneIdentity.publicKeyHex,
  });
  expectError(
    () => encodeAuthResponseFrame(other, challenge, 1),
    "ERR_INVALID_SESSION",
  );
  other.abort();
});

test("sealed frames survive fragmented transport delivery", () => {
  const { glasses, phone } = makeEstablishedPair();
  const wire = sealInnerFrame(glasses, {
    type: "capture_state",
    payload: {
      state: "capturing_photo",
      requestId: 11,
      muteState: "unmuted",
      mediaKind: "photo",
    },
  });
  const decoder = new FrameDecoder();
  const frames = [];
  for (const byte of wire) frames.push(...decoder.push(new Uint8Array([byte])));
  assert.equal(frames.length, 1);
  assert.equal(frames[0].type, "sealed_frame");
  // The streaming decoder returns decoded outer frames; openSealedFrame
  // accepts them directly (deterministic re-encode of the binary payload).
  assert.equal(openSealedFrame(phone, frames[0]).type, "capture_state");
  glasses.close();
  phone.close();
});

test("pairing_confirmation encodes as a v1 bootstrap frame, session in payload", () => {
  const payload = {
    confirmed: false,
    sessionId: 424242,
    glassesFingerprintHex: "11".repeat(32),
    phoneFingerprintHex: "22".repeat(32),
    glassesEphemeralPublicKeyHex: "33".repeat(32),
    phoneEphemeralPublicKeyHex: "44".repeat(32),
    expiresInMs: 30000,
    attemptDigestHex: "55".repeat(32),
  };
  const frame = encodePairingConfirmationFrame(payload, 3);
  const decoded = decodeFrame(frame);
  assert.equal(decoded.version, 1);
  assert.equal(decoded.type, "pairing_confirmation");
  assert.equal(decoded.typeCode, 20);
  assert.equal(decoded.sessionId, 0);
  assert.equal(decoded.sequence, 3);
  assert.deepEqual(decoded.payload, payload);
  // Shape is validated on encode: no code field can ride along.
  expectError(
    () => encodePairingConfirmationFrame({ ...payload, code: "12345678" }, 4),
    "ERR_VALIDATION",
  );
});

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  AUTH_TYPES,
  BOOTSTRAP_PROTOCOL_VERSION,
  BOOTSTRAP_TYPES,
  ENUMS,
  FLAGS,
  FrameDecoder,
  HEADER_BYTES,
  MAX_CHUNK_DATA_BYTES,
  MAX_CONTROL_PAYLOAD_BYTES,
  MAX_FRAME_BYTES,
  MAX_SEALED_PLAINTEXT_BYTES,
  MESSAGE_TYPES,
  MIN_SEALED_PLAINTEXT_BYTES,
  PAIRING_CONFIRMATION_ATTEMPT_DIGEST_BYTES,
  PAIRING_CONFIRMATION_DIGEST_INPUT_BYTES,
  PAIRING_CONFIRMATION_DOMAIN,
  PAIRING_CONFIRMATION_MAX_EXPIRES_IN_MS,
  PAIRING_CONFIRMATION_MIN_EXPIRES_IN_MS,
  MEDIA_CAPS_AUDIO_CHANNELS,
  MEDIA_CAPS_AUDIO_SAMPLE_RATE_HZ,
  MEDIA_CAPS_CODECS,
  MEDIA_CAPS_KINDS,
  MEDIA_CAPS_MAX_OFFERS_PER_KIND,
  MEDIA_CAPS_OPUS_BITRATES_BPS,
  MEDIA_CAPS_PCM_BITS_PER_SAMPLE,
  MEDIA_CAPS_VERSION,
  PAIRING_REPEAT_DIGEST_INPUT_BYTES,
  PAIRING_REPEAT_MAX_EXPIRES_IN_MS,
  PAIRING_REPEAT_MAX_REQUESTS_PER_ATTEMPT,
  PAIRING_REPEAT_MIN_EXPIRES_IN_MS,
  PAIRING_REPEAT_MIN_INTERVAL_MS,
  PAIRING_REPEAT_REQUEST_DIGEST_BYTES,
  PAIRING_REPEAT_REQUEST_DOMAIN,
  PROTOCOL_VERSION,
  ProtocolError,
  SEALED_FRAME_OVERHEAD_BYTES,
  SEALED_INNER_TYPES,
  SEALED_TAG_BYTES,
  SUPPORTED_PROTOCOL_VERSIONS,
  buildPairingConfirmationDigestInput,
  buildPairingRepeatRequestDigestInput,
  mediaCapsEqual,
  validateMediaCaps,
  crc32,
  decodeFrame,
  decodeResumeBitmap,
  encodeFrame,
  encodeResumeBitmap,
  negotiateSessionVersion,
  negotiateVersion,
  validatePayload,
} from "./codec.mjs";

const MEDIA_CAPS = {
  version: 1,
  photo: [{ codec: "jpeg", maxWidth: 1920, maxHeight: 1440, maxBytes: 2097152 }],
  video: [{
    codec: "mp4", maxWidth: 1280, maxHeight: 720, maxFps: 30,
    maxDurationMs: 60000, maxBitrateBps: 4000000, maxBytes: 33554432,
  }],
  audio: [{ codec: "opus", sampleRateHz: 16000, channels: 1, bitrateBps: 24000 }],
};
const HEX64 = "ab".repeat(32);
const SESSION = 424242;

/** One valid payload per message type. Generic values only, no real keys. */
const FIXTURES = {
  hello_request: {
    sessionId: 0,
    payload: {
      deviceId: "device-0001",
      supportedVersions: [1, 2],
      capabilities: ["photo", "video", "audio_request"],
      firmwareVersion: "0.1.0",
      hardwareRevision: "bench-1",
      mediaCaps: MEDIA_CAPS,
    },
  },
  hello_response: {
    sessionId: 0,
    payload: {
      selectedVersion: 2,
      appVersion: "0.1.0",
      capabilities: ["photo", "remember"],
      pairingRequired: true,
      maxFrameBytes: 16384,
      maxChunkBytes: 8192,
      mediaCaps: MEDIA_CAPS,
    },
  },
  pairing_request: {
    sessionId: 0,
    payload: {
      deviceId: "device-0001",
      publicKeyHex: HEX64,
      fingerprintHex: HEX64,
      keyAlgorithm: "ed25519",
      pairingMethod: "numeric_comparison",
      requestedCapabilities: ["photo"],
      mediaCaps: MEDIA_CAPS,
    },
  },
  pairing_response: {
    sessionId: 0,
    payload: {
      accepted: true,
      sessionId: SESSION,
      phonePublicKeyHex: HEX64,
      phoneFingerprintHex: HEX64,
      keyAlgorithm: "ed25519",
      mediaCaps: MEDIA_CAPS,
    },
  },
  pairing_confirmation: {
    sessionId: 0,
    payload: {
      confirmed: true,
      sessionId: SESSION,
      glassesFingerprintHex: "11".repeat(32),
      phoneFingerprintHex: "22".repeat(32),
      glassesEphemeralPublicKeyHex: "33".repeat(32),
      phoneEphemeralPublicKeyHex: "44".repeat(32),
      expiresInMs: 30000,
      attemptDigestHex: "55".repeat(32),
    },
  },
  pairing_repeat_request: {
    sessionId: 0,
    payload: {
      sessionId: SESSION,
      requestId: 1,
      glassesFingerprintHex: "11".repeat(32),
      phoneFingerprintHex: "22".repeat(32),
      glassesEphemeralPublicKeyHex: "33".repeat(32),
      phoneEphemeralPublicKeyHex: "44".repeat(32),
      expiresInMs: 30000,
      requestDigestHex: "66".repeat(32),
    },
  },
  auth_challenge: {
    sessionId: SESSION,
    payload: {
      challengeId: 7,
      nonceHex: HEX64,
      expiresInMs: 30000,
      keyAlgorithm: "ed25519",
      ephemeralPublicKeyHex: "ef".repeat(32),
      ephemeralKeyAlgorithm: "x25519",
    },
  },
  auth_response: {
    sessionId: SESSION,
    payload: {
      challengeId: 7,
      signatureHex: "cd".repeat(64),
      keyAlgorithm: "ed25519",
      ephemeralPublicKeyHex: "ef".repeat(32),
      ephemeralKeyAlgorithm: "x25519",
    },
  },
  session_ready: {
    sessionId: SESSION,
    payload: {
      heartbeatIntervalMs: 5000,
      maxFrameBytes: 16384,
      maxChunkBytes: 8192,
      authMethod: "signed_ephemeral_x25519",
    },
  },
  heartbeat: { sessionId: SESSION, payload: { uptimeMs: 123456 } },
  device_status: {
    sessionId: SESSION,
    payload: {
      batteryPercent: 87,
      charging: false,
      muteState: "muted",
      captureState: "idle",
      storageFreeBytes: 1048576,
      temperatureCelsius: 36.5,
    },
  },
  control_event: {
    sessionId: SESSION,
    payload: { event: "ask", requestId: 11, uptimeMs: 123000 },
  },
  capture_state: {
    sessionId: SESSION,
    payload: {
      state: "capturing_photo",
      requestId: 11,
      muteState: "unmuted",
      mediaKind: "photo",
      startedAtUptimeMs: 123000,
    },
  },
  media_metadata: {
    sessionId: SESSION,
    payload: {
      transferId: 99,
      requestId: 11,
      kind: "photo",
      mimeType: "image/jpeg",
      totalBytes: 20000,
      chunkSize: 8192,
      chunkCount: 3,
      sha256Hex: HEX64,
      width: 1920,
      height: 1080,
    },
  },
  media_chunk: {
    sessionId: SESSION,
    payload: { transferId: 99, chunkIndex: 1, data: new Uint8Array([1, 2, 3, 4, 5]) },
  },
  ack: {
    sessionId: SESSION,
    payload: {
      ackedSequence: 50,
      status: "ok",
      transferId: 99,
      nextExpectedChunk: 2,
      receivedBitmapHex: "03",
    },
  },
  nack: {
    sessionId: SESSION,
    payload: {
      nackedSequence: 51,
      reason: "missing_chunk",
      transferId: 99,
      missingChunks: [2, 5],
      nextExpectedChunk: 2,
      retryAfterMs: 250,
    },
  },
  cancel: {
    sessionId: SESSION,
    payload: { target: "transfer", reason: "user_cancelled", transferId: 99 },
  },
  error: {
    sessionId: SESSION,
    payload: { code: "muted", message: "microphone is muted", retryable: false, relatedSequence: 11 },
  },
  disconnect: {
    sessionId: SESSION,
    payload: { reason: "user_requested", willReconnect: true, retryAfterMs: 5000 },
  },
  sealed_frame: {
    sessionId: SESSION,
    payload: {
      ciphertext: new Uint8Array(MIN_SEALED_PLAINTEXT_BYTES).fill(0xaa),
      authTag: new Uint8Array(SEALED_TAG_BYTES).fill(0xbb),
    },
  },
};

function expectProtocolError(fn, code) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof ProtocolError, `expected ProtocolError, got ${error}`);
    assert.equal(error.code, code);
    return true;
  });
}

/** Build a raw frame bypassing encode validation, with a correct CRC. */
function buildRaw({
  version = PROTOCOL_VERSION,
  typeCode = MESSAGE_TYPES.heartbeat,
  flags = 0,
  reserved = 0,
  sessionId = SESSION,
  sequence = 1,
  payloadBytes = new TextEncoder().encode('{"uptimeMs":1}'),
  declaredLength = null,
} = {}) {
  const frame = new Uint8Array(HEADER_BYTES + payloadBytes.length + 4);
  const view = new DataView(frame.buffer);
  view.setUint16(0, 0x4c4d, false);
  frame[2] = version;
  frame[3] = typeCode;
  frame[4] = flags;
  frame[5] = reserved;
  view.setUint32(6, sessionId, false);
  view.setUint32(10, sequence, false);
  view.setUint32(14, declaredLength ?? payloadBytes.length, false);
  frame.set(payloadBytes, HEADER_BYTES);
  view.setUint32(frame.length - 4, crc32(frame.subarray(0, frame.length - 4)), false);
  return frame;
}

test("crc32 matches the standard check value", () => {
  assert.equal(crc32(new TextEncoder().encode("123456789")), 0xcbf43926);
  assert.equal(crc32(new Uint8Array(0)), 0);
});

test("every message type round-trips", () => {
  assert.deepEqual(Object.keys(FIXTURES).sort(), Object.keys(MESSAGE_TYPES).sort());
  let sequence = 0;
  for (const [type, { sessionId, payload }] of Object.entries(FIXTURES)) {
    sequence += 1;
    const frame = encodeFrame({ type, sessionId, sequence, payload });
    const decoded = decodeFrame(frame);
    assert.equal(
      decoded.version,
      BOOTSTRAP_TYPES.includes(type) ? BOOTSTRAP_PROTOCOL_VERSION : PROTOCOL_VERSION,
      type,
    );
    assert.equal(decoded.type, type);
    assert.equal(decoded.typeCode, MESSAGE_TYPES[type]);
    assert.equal(decoded.sessionId, sessionId, type);
    assert.equal(decoded.sequence, sequence, type);
    assert.equal(decoded.flags, 0, type);
    assert.deepEqual(decoded.payload, payload, type);
  }
});

test("wire layout is exact for a known frame", () => {
  const frame = encodeFrame({
    type: "heartbeat",
    sessionId: 0x01020304,
    sequence: 0x05060708,
    flags: FLAGS.ackRequested,
    payload: { uptimeMs: 1 },
  });
  const payload = new TextEncoder().encode('{"uptimeMs":1}');
  assert.equal(frame.length, HEADER_BYTES + payload.length + 4);
  assert.deepEqual([...frame.subarray(0, 18)], [
    0x4c, 0x4d, 2, MESSAGE_TYPES.heartbeat, 1, 0,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0, 0, 0, payload.length,
  ]);
  assert.deepEqual(frame.subarray(18, 18 + payload.length), payload);
  const view = new DataView(frame.buffer);
  assert.equal(
    view.getUint32(frame.length - 4, false),
    crc32(frame.subarray(0, frame.length - 4)),
  );
});

test("media_chunk is binary with an 8-byte sub-header", () => {
  const frame = encodeFrame({
    type: "media_chunk",
    sessionId: SESSION,
    sequence: 3,
    payload: { transferId: 0x01020304, chunkIndex: 5, data: new Uint8Array([9, 8, 7]) },
  });
  assert.deepEqual([...frame.subarray(HEADER_BYTES, HEADER_BYTES + 11)], [
    1, 2, 3, 4, 0, 0, 0, 5, 9, 8, 7,
  ]);
});

test("decoded chunk data is a copy, not a view of the receive buffer", () => {
  const frame = encodeFrame({
    type: "media_chunk",
    sessionId: SESSION,
    sequence: 1,
    payload: { transferId: 1, chunkIndex: 0, data: new Uint8Array([1, 2, 3]) },
  });
  const decoded = decodeFrame(frame);
  frame[HEADER_BYTES + 8] = 99;
  assert.deepEqual([...decoded.payload.data], [1, 2, 3]);
});

test("corruption is caught by CRC", () => {
  const frame = encodeFrame({
    type: "heartbeat", sessionId: SESSION, sequence: 1, payload: { uptimeMs: 5 },
  });
  const corrupted = frame.slice();
  corrupted[HEADER_BYTES + 2] ^= 0xff;
  expectProtocolError(() => decodeFrame(corrupted), "ERR_CRC_MISMATCH");
  const badCrc = frame.slice();
  badCrc[badCrc.length - 1] ^= 0x01;
  expectProtocolError(() => decodeFrame(badCrc), "ERR_CRC_MISMATCH");
});

test("truncation and trailing bytes are errors, never silent", () => {
  const frame = encodeFrame({
    type: "heartbeat", sessionId: SESSION, sequence: 1, payload: { uptimeMs: 5 },
  });
  expectProtocolError(() => decodeFrame(frame.subarray(0, frame.length - 1)), "ERR_TRUNCATED");
  expectProtocolError(() => decodeFrame(frame.subarray(0, 10)), "ERR_TRUNCATED");
  expectProtocolError(() => decodeFrame(new Uint8Array(0)), "ERR_TRUNCATED");
  const longer = new Uint8Array(frame.length + 1);
  longer.set(frame);
  expectProtocolError(() => decodeFrame(longer), "ERR_TRAILING_BYTES");
  // Declared length longer than supplied bytes.
  expectProtocolError(
    () => decodeFrame(buildRaw({ declaredLength: 1000 })),
    "ERR_TRUNCATED",
  );
});

test("bad magic, version, type, flags, and reserved byte are rejected", () => {
  const badMagic = buildRaw();
  badMagic[0] = 0x00;
  expectProtocolError(() => decodeFrame(badMagic), "ERR_BAD_MAGIC");
  expectProtocolError(() => decodeFrame(buildRaw({ version: 3 })), "ERR_UNSUPPORTED_VERSION");
  expectProtocolError(() => decodeFrame(buildRaw({ version: 0 })), "ERR_UNSUPPORTED_VERSION");
  // Downgrade: a version 1 session frame is never accepted.
  expectProtocolError(() => decodeFrame(buildRaw({ version: 1 })), "ERR_UNSUPPORTED_VERSION");
  // Bootstrap in version 2 framing is equally invalid.
  expectProtocolError(
    () =>
      decodeFrame(
        buildRaw({
          version: 2,
          typeCode: MESSAGE_TYPES.hello_request,
          sessionId: 0,
          payloadBytes: new TextEncoder().encode(JSON.stringify(FIXTURES.hello_request.payload)),
        }),
      ),
    "ERR_UNSUPPORTED_VERSION",
  );
  // Encoding refuses the wrong version for a type, too.
  expectProtocolError(
    () =>
      encodeFrame({
        type: "heartbeat", version: 1, sessionId: SESSION, sequence: 1, payload: { uptimeMs: 1 },
      }),
    "ERR_UNSUPPORTED_VERSION",
  );
  expectProtocolError(
    () =>
      encodeFrame({
        type: "hello_request", version: 2, sessionId: 0, sequence: 1,
        payload: FIXTURES.hello_request.payload,
      }),
    "ERR_UNSUPPORTED_VERSION",
  );
  // Pre-session error/disconnect may still use version 1 framing.
  const v1Error = encodeFrame({
    type: "error", version: 1, sessionId: 0, sequence: 1,
    payload: { code: "unsupported_version", message: "no common version", retryable: false },
  });
  assert.equal(decodeFrame(v1Error).version, 1);
  expectProtocolError(() => decodeFrame(buildRaw({ typeCode: 200 })), "ERR_UNKNOWN_TYPE");
  expectProtocolError(() => decodeFrame(buildRaw({ typeCode: 0 })), "ERR_UNKNOWN_TYPE");
  expectProtocolError(() => decodeFrame(buildRaw({ flags: 0x80 })), "ERR_UNKNOWN_FLAGS");
  expectProtocolError(() => decodeFrame(buildRaw({ reserved: 1 })), "ERR_RESERVED_NONZERO");
});

test("oversize frames and payloads are rejected with bounds", () => {
  expectProtocolError(() => decodeFrame(new Uint8Array(MAX_FRAME_BYTES + 1)), "ERR_FRAME_TOO_LARGE");
  // Header claims a huge payload: rejected from the declared length alone.
  expectProtocolError(
    () => decodeFrame(buildRaw({ declaredLength: MAX_FRAME_BYTES })),
    "ERR_FRAME_TOO_LARGE",
  );
  // Control payload above the JSON cap, even though the frame itself fits.
  const bigJson = new TextEncoder().encode(
    JSON.stringify({ code: "busy", message: "x".repeat(MAX_CONTROL_PAYLOAD_BYTES), retryable: true }),
  );
  expectProtocolError(
    () => decodeFrame(buildRaw({ typeCode: MESSAGE_TYPES.error, payloadBytes: bigJson })),
    "ERR_PAYLOAD_TOO_LARGE",
  );
  // Chunk data above the chunk cap.
  expectProtocolError(
    () =>
      encodeFrame({
        type: "media_chunk",
        sessionId: SESSION,
        sequence: 1,
        payload: { transferId: 1, chunkIndex: 0, data: new Uint8Array(MAX_CHUNK_DATA_BYTES + 1) },
      }),
    "ERR_VALIDATION",
  );
  expectProtocolError(
    () =>
      encodeFrame({
        type: "media_chunk",
        sessionId: SESSION,
        sequence: 1,
        payload: { transferId: 1, chunkIndex: 0, data: new Uint8Array(0) },
      }),
    "ERR_VALIDATION",
  );
});

test("invalid JSON, duplicate keys, and invalid UTF-8 are rejected", () => {
  const enc = new TextEncoder();
  expectProtocolError(
    () => decodeFrame(buildRaw({ payloadBytes: enc.encode("not json") })),
    "ERR_INVALID_JSON",
  );
  expectProtocolError(
    () => decodeFrame(buildRaw({ payloadBytes: enc.encode('{"uptimeMs":1,"uptimeMs":2}') })),
    "ERR_INVALID_JSON",
  );
  expectProtocolError(
    () => decodeFrame(buildRaw({ payloadBytes: enc.encode("[1,2]") })),
    "ERR_VALIDATION",
  );
  expectProtocolError(
    () => decodeFrame(buildRaw({ payloadBytes: new Uint8Array([0x7b, 0xff, 0x7d]) })),
    "ERR_INVALID_UTF8",
  );
});

test("session and sequence rules are enforced on encode and decode", () => {
  expectProtocolError(
    () => encodeFrame({ type: "heartbeat", sessionId: 0, sequence: 1, payload: { uptimeMs: 1 } }),
    "ERR_INVALID_SESSION",
  );
  expectProtocolError(
    () =>
      encodeFrame({
        type: "hello_request",
        sessionId: SESSION,
        sequence: 1,
        payload: FIXTURES.hello_request.payload,
      }),
    "ERR_INVALID_SESSION",
  );
  expectProtocolError(() => decodeFrame(buildRaw({ sessionId: 0 })), "ERR_INVALID_SESSION");
  expectProtocolError(
    () => encodeFrame({ type: "heartbeat", sessionId: SESSION, sequence: 0, payload: { uptimeMs: 1 } }),
    "ERR_VALIDATION",
  );
  expectProtocolError(() => decodeFrame(buildRaw({ sequence: 0 })), "ERR_VALIDATION");
  // error/disconnect are legal before a session exists.
  const preSessionError = encodeFrame({
    type: "error",
    sessionId: 0,
    sequence: 1,
    payload: { code: "unsupported_version", message: "no common version", retryable: false },
  });
  assert.equal(decodeFrame(preSessionError).sessionId, 0);
});

test("ack/nack must not request an ack", () => {
  expectProtocolError(
    () =>
      encodeFrame({
        type: "ack",
        sessionId: SESSION,
        sequence: 1,
        flags: FLAGS.ackRequested,
        payload: { ackedSequence: 1, status: "ok" },
      }),
    "ERR_UNKNOWN_FLAGS",
  );
  // Retransmit flag is fine and round-trips.
  const frame = encodeFrame({
    type: "media_chunk",
    sessionId: SESSION,
    sequence: 9,
    flags: FLAGS.retransmit,
    payload: { transferId: 1, chunkIndex: 0, data: new Uint8Array([1]) },
  });
  assert.equal(decodeFrame(frame).flags, FLAGS.retransmit);
});

test("unknown fields, missing fields, bad enums and ranges are rejected", () => {
  const cases = [
    ["heartbeat", { uptimeMs: 1, extra: true }],
    ["heartbeat", {}],
    ["heartbeat", { uptimeMs: -1 }],
    ["heartbeat", { uptimeMs: 1.5 }],
    ["heartbeat", { uptimeMs: "1" }],
    ["device_status", { ...FIXTURES.device_status.payload, batteryPercent: 101 }],
    ["device_status", { ...FIXTURES.device_status.payload, muteState: "sometimes" }],
    ["control_event", { event: "record_everything", requestId: 1, uptimeMs: 1 }],
    ["hello_request", { ...FIXTURES.hello_request.payload, deviceId: "x" }],
    ["hello_request", { ...FIXTURES.hello_request.payload, supportedVersions: [2, 1] }],
    ["hello_request", { ...FIXTURES.hello_request.payload, supportedVersions: [1, 1] }],
    ["hello_request", { ...FIXTURES.hello_request.payload, capabilities: ["Photo"] }],
    ["pairing_request", { ...FIXTURES.pairing_request.payload, fingerprintHex: HEX64.toUpperCase() }],
    ["pairing_request", { ...FIXTURES.pairing_request.payload, publicKeyHex: "ab".repeat(10) }],
    ["error", { code: "busy", message: "line\nbreak", retryable: true }],
    ["error", { code: "busy", message: "x".repeat(257), retryable: true }],
  ];
  for (const [type, payload] of cases) {
    expectProtocolError(() => validatePayload(type, payload), "ERR_VALIDATION");
  }
  expectProtocolError(() => validatePayload("nope", {}), "ERR_UNKNOWN_TYPE");
  expectProtocolError(() => validatePayload("heartbeat", null), "ERR_VALIDATION");
  expectProtocolError(() => validatePayload("heartbeat", [1]), "ERR_VALIDATION");
});

test("cross-field rules are enforced", () => {
  const bad = [
    // Pairing: accepted needs key material and non-zero session; rejected the opposite.
    ["pairing_response", { accepted: true, sessionId: 0, phonePublicKeyHex: HEX64, phoneFingerprintHex: HEX64, keyAlgorithm: "ed25519" }],
    ["pairing_response", { accepted: true, sessionId: 5 }],
    ["pairing_response", { accepted: false, sessionId: 5, reason: "timeout" }],
    ["pairing_response", { accepted: false, sessionId: 0 }],
    ["pairing_response", { accepted: false, sessionId: 0, reason: "timeout", phonePublicKeyHex: HEX64 }],
    ["pairing_response", { ...FIXTURES.pairing_response.payload, mediaCaps: undefined }],
    ["pairing_response", { accepted: false, sessionId: 0, reason: "timeout", mediaCaps: MEDIA_CAPS }],
    // Pairing confirmation: bound attempt, no code field, no reflection.
    ["pairing_confirmation", { ...FIXTURES.pairing_confirmation.payload, sessionId: 0 }],
    ["pairing_confirmation", { ...FIXTURES.pairing_confirmation.payload, confirmed: "yes" }],
    ["pairing_confirmation", { ...FIXTURES.pairing_confirmation.payload, code: "12345678" }],
    ["pairing_confirmation", { ...FIXTURES.pairing_confirmation.payload, expiresInMs: 999 }],
    ["pairing_confirmation", { ...FIXTURES.pairing_confirmation.payload, expiresInMs: 60001 }],
    ["pairing_confirmation", { ...FIXTURES.pairing_confirmation.payload, attemptDigestHex: "55".repeat(16) }],
    ["pairing_confirmation", {
      ...FIXTURES.pairing_confirmation.payload,
      phoneFingerprintHex: FIXTURES.pairing_confirmation.payload.glassesFingerprintHex,
    }],
    ["pairing_confirmation", {
      ...FIXTURES.pairing_confirmation.payload,
      phoneEphemeralPublicKeyHex:
        FIXTURES.pairing_confirmation.payload.glassesEphemeralPublicKeyHex,
    }],
    // Pairing repeat request: bound attempt, ordinal cap, no code.
    ["pairing_repeat_request", { ...FIXTURES.pairing_repeat_request.payload, requestId: 0 }],
    ["pairing_repeat_request", { ...FIXTURES.pairing_repeat_request.payload, requestId: 3 }],
    ["pairing_repeat_request", { ...FIXTURES.pairing_repeat_request.payload, code: "12345678" }],
    ["pairing_repeat_request", { ...FIXTURES.pairing_repeat_request.payload, expiresInMs: 999 }],
    ["pairing_repeat_request", {
      ...FIXTURES.pairing_repeat_request.payload,
      phoneEphemeralPublicKeyHex:
        FIXTURES.pairing_repeat_request.payload.glassesEphemeralPublicKeyHex,
    }],
    // Media metadata arithmetic and kind rules.
    ["media_metadata", { ...FIXTURES.media_metadata.payload, chunkCount: 2 }],
    ["media_metadata", { ...FIXTURES.media_metadata.payload, mimeType: "video/mp4" }],
    ["media_metadata", { ...FIXTURES.media_metadata.payload, durationMs: 1000 }],
    ["media_metadata", { transferId: 1, requestId: 1, kind: "audio", mimeType: "audio/opus", totalBytes: 100, chunkSize: 100, chunkCount: 1, sha256Hex: HEX64, durationMs: 1000, width: 100 }],
    ["media_metadata", { transferId: 1, requestId: 1, kind: "photo", mimeType: "image/jpeg", totalBytes: 40000000, chunkSize: 8192, chunkCount: 4883, sha256Hex: HEX64, width: 100, height: 100 }],
    // Cancel target/id pairing.
    ["cancel", { target: "transfer", reason: "timeout" }],
    ["cancel", { target: "session", reason: "timeout", requestId: 1 }],
    ["cancel", { target: "capture", reason: "muted", transferId: 1 }],
    // Capture state consistency.
    ["capture_state", { state: "recording_video", requestId: 1, muteState: "unmuted", mediaKind: "photo" }],
    ["capture_state", { state: "idle", requestId: 3, muteState: "muted" }],
    ["capture_state", { state: "listening", requestId: 0, muteState: "unmuted" }],
    // Ack/nack resume pairing.
    ["ack", { ackedSequence: 1, status: "ok", nextExpectedChunk: 2 }],
    ["ack", { ackedSequence: 1, status: "ok", transferId: 9 }],
    ["nack", { nackedSequence: 1, reason: "missing_chunk", transferId: 9, nextExpectedChunk: 1, missingChunks: [3, 3] }],
    ["nack", { nackedSequence: 1, reason: "missing_chunk", missingChunks: [1] }],
    // Disconnect retry only when reconnecting.
    ["disconnect", { reason: "shutdown", willReconnect: false, retryAfterMs: 100 }],
    // Negotiated limits must fit together, sealed overhead included:
    // 8192 chunk + 8 sub-header + 22 inner + 38 sealed = 8260 minimum.
    ["hello_response", { ...FIXTURES.hello_response.payload, maxFrameBytes: 1024, maxChunkBytes: 8192 }],
    ["hello_response", { ...FIXTURES.hello_response.payload, maxFrameBytes: 8259, maxChunkBytes: 8192 }],
    ["session_ready", { ...FIXTURES.session_ready.payload, maxFrameBytes: 8192, maxChunkBytes: 8192 }],
    // No downgrade selection, no retired auth method, no other primitives.
    ["hello_response", { ...FIXTURES.hello_response.payload, selectedVersion: 1 }],
    ["session_ready", { ...FIXTURES.session_ready.payload, authMethod: "paired_key_signature" }],
    ["auth_challenge", { ...FIXTURES.auth_challenge.payload, keyAlgorithm: "ecdsa_p256_sha256" }],
    ["auth_challenge", { ...FIXTURES.auth_challenge.payload, ephemeralKeyAlgorithm: "secp256r1" }],
    ["auth_challenge", { challengeId: 7, nonceHex: HEX64, expiresInMs: 30000, keyAlgorithm: "ed25519" }],
    ["auth_response", { ...FIXTURES.auth_response.payload, signatureHex: "cd".repeat(32) }],
    ["auth_response", { ...FIXTURES.auth_response.payload, ephemeralPublicKeyHex: HEX64.toUpperCase() }],
  ];
  for (const [type, payload] of bad) {
    expectProtocolError(() => validatePayload(type, payload), "ERR_VALIDATION");
  }
  // And the valid counterparts pass.
  validatePayload("pairing_response", { accepted: false, sessionId: 0, reason: "user_rejected" });
  validatePayload("cancel", { target: "session", reason: "timeout" });
  validatePayload("capture_state", { state: "idle", requestId: 0, muteState: "muted" });
  // Exactly-fitting negotiated sizes pass.
  validatePayload("hello_response", {
    ...FIXTURES.hello_response.payload, maxFrameBytes: 8260, maxChunkBytes: 8192,
  });
});

test("version negotiation picks the highest common version or null", () => {
  assert.equal(negotiateVersion([1, 2, 3], [1, 2]), 2);
  assert.equal(negotiateVersion([1], [1]), 1);
  assert.equal(negotiateVersion([2], [1]), null);
  // Session selection fails closed: shared version 1 is not a session.
  assert.equal(negotiateSessionVersion([1, 2], [1, 2]), 2);
  assert.equal(negotiateSessionVersion([1, 2], [1]), null);
  assert.equal(negotiateSessionVersion([1], [1]), null);
  assert.equal(negotiateSessionVersion([2], [1, 2]), 2);
  expectProtocolError(() => negotiateVersion([], [1]), "ERR_VALIDATION");
  expectProtocolError(() => negotiateVersion([1, 1], [1]), "ERR_VALIDATION");
});

test("resume bitmap encodes, decodes, and rejects bad padding/length", () => {
  const hex = encodeResumeBitmap([0, 1, 9], 10);
  assert.equal(hex, "0302"); // bits 0,1 in byte 0; bit 9 = byte 1 bit 1
  assert.deepEqual(decodeResumeBitmap(hex, 10), {
    receivedIndices: [0, 1, 9],
    missingIndices: [2, 3, 4, 5, 6, 7, 8],
    nextExpectedChunk: 2,
  });
  assert.equal(decodeResumeBitmap("ff", 8).nextExpectedChunk, 8);
  expectProtocolError(() => decodeResumeBitmap("ff", 7), "ERR_VALIDATION"); // padding bit set
  expectProtocolError(() => decodeResumeBitmap("03", 10), "ERR_VALIDATION"); // wrong length
  expectProtocolError(() => decodeResumeBitmap("0A", 8), "ERR_VALIDATION"); // uppercase
  expectProtocolError(() => encodeResumeBitmap([8], 8), "ERR_VALIDATION");
});

test("FrameDecoder handles fragmentation and coalescing", () => {
  const a = encodeFrame({ type: "heartbeat", sessionId: SESSION, sequence: 1, payload: { uptimeMs: 1 } });
  const b = encodeFrame({
    type: "media_chunk", sessionId: SESSION, sequence: 2,
    payload: { transferId: 1, chunkIndex: 0, data: new Uint8Array([7, 7, 7]) },
  });
  const decoder = new FrameDecoder();
  const frames = [];
  const stream = new Uint8Array(a.length + b.length);
  stream.set(a);
  stream.set(b, a.length);
  for (const byte of stream) frames.push(...decoder.push(new Uint8Array([byte])));
  assert.equal(frames.length, 2);
  assert.equal(frames[0].type, "heartbeat");
  assert.equal(frames[1].type, "media_chunk");
  assert.equal(decoder.bufferedBytes, 0);

  const coalesced = new FrameDecoder();
  assert.equal(coalesced.push(stream).length, 2);
  assert.equal(coalesced.push(a.subarray(0, 5)).length, 0);
  assert.equal(coalesced.bufferedBytes, 5);
  assert.equal(coalesced.push(a.subarray(5)).length, 1);
});

test("FrameDecoder fails fast on oversize and poisons until reset", () => {
  const decoder = new FrameDecoder();
  // Only a header, claiming a payload far beyond the frame cap.
  const header = buildRaw({ declaredLength: 1000000 }).subarray(0, HEADER_BYTES);
  expectProtocolError(() => decoder.push(header), "ERR_FRAME_TOO_LARGE");
  expectProtocolError(
    () => decoder.push(new Uint8Array([0x4c, 0x4d])),
    "ERR_DECODER_POISONED",
  );
  decoder.reset();
  const good = encodeFrame({ type: "heartbeat", sessionId: SESSION, sequence: 1, payload: { uptimeMs: 1 } });
  assert.equal(decoder.push(good).length, 1);

  const badMagic = new FrameDecoder();
  expectProtocolError(() => badMagic.push(new Uint8Array([0x00, 0x01, 0x02])), "ERR_BAD_MAGIC");
});

test("constants.json and codec constants cannot drift", () => {
  const constants = JSON.parse(readFileSync(new URL("../constants.json", import.meta.url), "utf8"));
  assert.equal(constants.protocolVersion, PROTOCOL_VERSION);
  assert.equal(constants.bootstrapProtocolVersion, BOOTSTRAP_PROTOCOL_VERSION);
  assert.deepEqual(constants.supportedProtocolVersions, [...SUPPORTED_PROTOCOL_VERSIONS]);
  assert.deepEqual(constants.bootstrapTypes, [...BOOTSTRAP_TYPES]);
  assert.deepEqual(constants.authTypes, [...AUTH_TYPES]);
  assert.deepEqual(constants.sealedInnerTypes, [...SEALED_INNER_TYPES]);
  assert.deepEqual(constants.binaryPayloadTypes, ["media_chunk", "sealed_frame"]);
  assert.equal(constants.limits.maxSealedPlaintextBytes, MAX_SEALED_PLAINTEXT_BYTES);
  assert.equal(constants.limits.minSealedPlaintextBytes, MIN_SEALED_PLAINTEXT_BYTES);
  assert.equal(constants.limits.sealedFrameOverheadBytes, SEALED_FRAME_OVERHEAD_BYTES);
  assert.equal(constants.crypto.gcmTagBytes, SEALED_TAG_BYTES);
  assert.equal(
    MAX_SEALED_PLAINTEXT_BYTES + SEALED_FRAME_OVERHEAD_BYTES,
    MAX_FRAME_BYTES,
  );
  assert.deepEqual(constants.messageTypes, { ...MESSAGE_TYPES });
  assert.equal(constants.messageTypes.pairing_confirmation, 20);
  assert.deepEqual(constants.preSessionTypes, [
    "hello_request", "hello_response", "pairing_request", "pairing_response",
    "pairing_confirmation", "pairing_repeat_request", "error", "disconnect",
  ]);
  assert.equal(constants.messageTypes.pairing_repeat_request, 21);
  assert.equal(constants.pairingRepeatRequest.domain, PAIRING_REPEAT_REQUEST_DOMAIN);
  assert.equal(
    constants.pairingRepeatRequest.requestDigestBytes,
    PAIRING_REPEAT_REQUEST_DIGEST_BYTES,
  );
  assert.equal(constants.pairingRepeatRequest.minExpiresInMs, PAIRING_REPEAT_MIN_EXPIRES_IN_MS);
  assert.equal(constants.pairingRepeatRequest.maxExpiresInMs, PAIRING_REPEAT_MAX_EXPIRES_IN_MS);
  assert.equal(
    constants.pairingRepeatRequest.maxRequestsPerAttempt,
    PAIRING_REPEAT_MAX_REQUESTS_PER_ATTEMPT,
  );
  assert.equal(constants.pairingRepeatRequest.minIntervalMs, PAIRING_REPEAT_MIN_INTERVAL_MS);
  assert.equal(constants.mediaCaps.version, MEDIA_CAPS_VERSION);
  assert.deepEqual(constants.mediaCaps.kinds, [...MEDIA_CAPS_KINDS]);
  assert.deepEqual(constants.mediaCaps.codecs, {
    photo: [...MEDIA_CAPS_CODECS.photo],
    video: [...MEDIA_CAPS_CODECS.video],
    audio: [...MEDIA_CAPS_CODECS.audio],
  });
  assert.equal(constants.mediaCaps.maxOffersPerKind, MEDIA_CAPS_MAX_OFFERS_PER_KIND);
  assert.equal(constants.mediaCaps.audioSampleRateHz, MEDIA_CAPS_AUDIO_SAMPLE_RATE_HZ);
  assert.equal(constants.mediaCaps.audioChannels, MEDIA_CAPS_AUDIO_CHANNELS);
  assert.equal(constants.mediaCaps.pcmBitsPerSample, MEDIA_CAPS_PCM_BITS_PER_SAMPLE);
  assert.deepEqual(constants.mediaCaps.opusBitratesBps, [...MEDIA_CAPS_OPUS_BITRATES_BPS]);
  assert.equal(constants.pairingConfirmation.domain, PAIRING_CONFIRMATION_DOMAIN);
  assert.equal(
    constants.pairingConfirmation.attemptDigestBytes,
    PAIRING_CONFIRMATION_ATTEMPT_DIGEST_BYTES,
  );
  assert.equal(
    constants.pairingConfirmation.minExpiresInMs,
    PAIRING_CONFIRMATION_MIN_EXPIRES_IN_MS,
  );
  assert.equal(
    constants.pairingConfirmation.maxExpiresInMs,
    PAIRING_CONFIRMATION_MAX_EXPIRES_IN_MS,
  );
  assert.deepEqual(constants.flags, { ...FLAGS });
  assert.equal(constants.limits.maxFrameBytes, MAX_FRAME_BYTES);
  assert.equal(constants.limits.maxControlPayloadBytes, MAX_CONTROL_PAYLOAD_BYTES);
  assert.equal(constants.limits.maxChunkDataBytes, MAX_CHUNK_DATA_BYTES);
  for (const [name, values] of Object.entries(constants.enums)) {
    assert.deepEqual([...ENUMS[name]], values, `enum ${name}`);
  }
});

test("schema.json covers every type with strict objects and session rules", () => {
  const schema = JSON.parse(readFileSync(new URL("../schema.json", import.meta.url), "utf8"));
  assert.equal(schema.$schema, "https://json-schema.org/draft/2020-12/schema");
  assert.deepEqual(
    Object.keys(schema.$defs).sort(),
    [...Object.keys(MESSAGE_TYPES), "media_caps"].sort(),
  );
  assert.deepEqual(schema.oneOf.map((v) => v.title).sort(), Object.keys(MESSAGE_TYPES).sort());
  for (const [name, def] of Object.entries(schema.$defs)) {
    assert.equal(def.additionalProperties, false, name);
  }
  const preSession = new Set([
    "hello_request", "hello_response", "pairing_request", "pairing_response",
    "pairing_confirmation", "pairing_repeat_request",
  ]);
  for (const name of ["hello_request", "hello_response", "pairing_request"]) {
    assert.ok(schema.$defs[name].required.includes("mediaCaps"), name);
    assert.equal(schema.$defs[name].properties.mediaCaps.$ref, "#/$defs/media_caps");
  }
  assert.equal(schema.$defs.media_caps.properties.version.const, MEDIA_CAPS_VERSION);
  for (const variant of schema.oneOf) {
    assert.equal(variant.additionalProperties, false, variant.title);
    if (preSession.has(variant.title)) {
      assert.equal(variant.properties.version.const, BOOTSTRAP_PROTOCOL_VERSION, variant.title);
      assert.equal(variant.properties.sessionId.const, 0, variant.title);
    } else if (variant.title === "error" || variant.title === "disconnect") {
      assert.deepEqual(variant.properties.version.enum, [1, 2], variant.title);
    } else {
      assert.equal(variant.properties.version.const, PROTOCOL_VERSION, variant.title);
    }
  }
  // Auth payloads must carry the ephemeral key; sealed flags are pinned.
  for (const name of ["auth_challenge", "auth_response"]) {
    assert.ok(schema.$defs[name].required.includes("ephemeralPublicKeyHex"), name);
    assert.ok(schema.$defs[name].required.includes("ephemeralKeyAlgorithm"), name);
    assert.equal(schema.$defs[name].properties.keyAlgorithm.const, "ed25519", name);
    assert.equal(schema.$defs[name].properties.ephemeralKeyAlgorithm.const, "x25519", name);
  }
  assert.equal(schema.$defs.session_ready.properties.authMethod.const, "signed_ephemeral_x25519");
  assert.equal(schema.$defs.hello_response.properties.selectedVersion.const, PROTOCOL_VERSION);
  const sealedVariant = schema.oneOf.find((v) => v.title === "sealed_frame");
  assert.equal(sealedVariant.properties.flags.const, 0);
});

test("no capture-light, person-id, lie-detection, or secret fields exist", () => {
  for (const file of ["../schema.json", "../constants.json", "./codec.mjs", "./wire.mjs"]) {
    const text = readFileSync(new URL(file, import.meta.url), "utf8");
    assert.doesNotMatch(text, /captureLight|faceId|personId|voiceId|lieDetect|privateKeyHex|password/i, file);
  }
});

test("sealed_frame payload is ciphertext followed by the 16-byte tag", () => {
  const ciphertext = new Uint8Array(40).map((_, i) => i);
  const authTag = new Uint8Array(SEALED_TAG_BYTES).map((_, i) => 0xf0 + i);
  const frame = encodeFrame({
    type: "sealed_frame",
    sessionId: SESSION,
    sequence: 3,
    payload: { ciphertext, authTag },
  });
  assert.equal(frame[2], PROTOCOL_VERSION);
  assert.equal(frame[3], MESSAGE_TYPES.sealed_frame);
  assert.equal(frame[4], 0); // outer flags always zero
  assert.deepEqual(frame.subarray(HEADER_BYTES, HEADER_BYTES + 40), ciphertext);
  assert.deepEqual(
    frame.subarray(HEADER_BYTES + 40, HEADER_BYTES + 40 + SEALED_TAG_BYTES),
    authTag,
  );
  const decoded = decodeFrame(frame);
  assert.deepEqual(decoded.payload.ciphertext, ciphertext);
  assert.deepEqual(decoded.payload.authTag, authTag);

  // Decoded copies survive wiping a Buffer receive buffer (Buffer.slice
  // is a view; the codec must not hand out views).
  const bufferFrame = Buffer.from(frame);
  const fromBuffer = decodeFrame(bufferFrame);
  bufferFrame.fill(0);
  assert.deepEqual(fromBuffer.payload.ciphertext, ciphertext);
  assert.deepEqual(fromBuffer.payload.authTag, authTag);
  const chunkFrame = Buffer.from(
    encodeFrame({
      type: "media_chunk",
      sessionId: SESSION,
      sequence: 1,
      payload: { transferId: 1, chunkIndex: 0, data: new Uint8Array([1, 2, 3]) },
    }),
  );
  const chunk = decodeFrame(chunkFrame);
  chunkFrame.fill(0);
  assert.deepEqual([...chunk.payload.data], [1, 2, 3]);
});

test("sealed_frame shape and outer flags are enforced", () => {
  const good = FIXTURES.sealed_frame.payload;
  expectProtocolError(
    () =>
      encodeFrame({
        type: "sealed_frame", sessionId: SESSION, sequence: 1,
        flags: FLAGS.ackRequested, payload: good,
      }),
    "ERR_UNKNOWN_FLAGS",
  );
  expectProtocolError(
    () =>
      encodeFrame({
        type: "sealed_frame", sessionId: 0, sequence: 1, payload: good,
      }),
    "ERR_INVALID_SESSION",
  );
  for (const payload of [
    { ciphertext: new Uint8Array(MIN_SEALED_PLAINTEXT_BYTES - 1), authTag: good.authTag },
    { ciphertext: new Uint8Array(MAX_SEALED_PLAINTEXT_BYTES + 1), authTag: good.authTag },
    { ciphertext: good.ciphertext, authTag: new Uint8Array(SEALED_TAG_BYTES - 1) },
    { ciphertext: "not-bytes", authTag: good.authTag },
    { ...good, extra: true },
  ]) {
    expectProtocolError(() => validatePayload("sealed_frame", payload), "ERR_VALIDATION");
  }
  // A truncated sealed payload on the wire fails before any crypto.
  expectProtocolError(
    () =>
      decodeFrame(
        buildRaw({
          typeCode: MESSAGE_TYPES.sealed_frame,
          payloadBytes: new Uint8Array(20),
        }),
      ),
    "ERR_TRUNCATED",
  );
});

test("pairing_confirmation is bootstrap-bound and never carries the code", () => {
  const payload = FIXTURES.pairing_confirmation.payload;
  const frame = encodeFrame({
    type: "pairing_confirmation", sessionId: 0, sequence: 4, payload,
  });
  assert.equal(frame[2], BOOTSTRAP_PROTOCOL_VERSION);
  assert.equal(frame[3], 20);
  assert.equal(decodeFrame(frame).payload.sessionId, SESSION);
  // Version 2 framing and a non-zero header sessionId are both refused:
  // the attempt session lives in the payload, not the bootstrap header.
  expectProtocolError(
    () => encodeFrame({
      type: "pairing_confirmation", version: 2, sessionId: 0, sequence: 4, payload,
    }),
    "ERR_UNSUPPORTED_VERSION",
  );
  expectProtocolError(
    () => encodeFrame({
      type: "pairing_confirmation", sessionId: SESSION, sequence: 4, payload,
    }),
    "ERR_INVALID_SESSION",
  );
  assert.ok(!("code" in payload));
  assert.ok(!JSON.stringify(payload).includes("12345678"));
});

test("pairing confirmation digest input binds decision and attempt exactly", () => {
  const { attemptDigestHex, ...params } = FIXTURES.pairing_confirmation.payload;
  assert.equal(attemptDigestHex.length, PAIRING_CONFIRMATION_ATTEMPT_DIGEST_BYTES * 2);
  const input = buildPairingConfirmationDigestInput(params);
  assert.equal(input.length, PAIRING_CONFIRMATION_DIGEST_INPUT_BYTES);
  const domain = new TextEncoder().encode(PAIRING_CONFIRMATION_DOMAIN);
  assert.deepEqual(input.subarray(0, domain.length), domain);
  let offset = domain.length;
  assert.equal(input[offset], 1); // confirmed
  offset += 1;
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  assert.equal(view.getUint32(offset, false), SESSION);
  offset += 4;
  assert.equal(view.getUint32(offset, false), params.expiresInMs);
  offset += 4;
  for (const hex of [
    params.glassesFingerprintHex,
    params.phoneFingerprintHex,
    params.glassesEphemeralPublicKeyHex,
    params.phoneEphemeralPublicKeyHex,
  ]) {
    assert.deepEqual(
      input.subarray(offset, offset + 32),
      new Uint8Array(Buffer.from(hex, "hex")),
    );
    offset += 32;
  }
  assert.equal(offset, input.length);
  // Flipping the decision, session, or expiry changes the input, so a
  // digest for one decision/attempt cannot be replayed for another.
  for (const changed of [
    { ...params, confirmed: false },
    { ...params, sessionId: SESSION + 1 },
    { ...params, expiresInMs: params.expiresInMs + 1 },
    { ...params, phoneFingerprintHex: "66".repeat(32) },
    { ...params, phoneEphemeralPublicKeyHex: "77".repeat(32) },
  ]) {
    assert.notDeepEqual(buildPairingConfirmationDigestInput(changed), input);
  }
  expectProtocolError(
    () => buildPairingConfirmationDigestInput({ ...params, attemptDigestHex }),
    "ERR_VALIDATION",
  );
  expectProtocolError(
    () => buildPairingConfirmationDigestInput({ ...params, sessionId: 0 }),
    "ERR_VALIDATION",
  );
});

test("media caps on the wire are strict and fail closed", () => {
  validateMediaCaps(structuredClone(MEDIA_CAPS));
  validateMediaCaps({ version: 1 });
  const bad = [
    undefined,
    null,
    {},
    { version: 2, photo: MEDIA_CAPS.photo },
    { version: 1, lidar: [] },
    { version: 1, photo: [] },
    { version: 1, photo: Array(5).fill(MEDIA_CAPS.photo[0]) },
    { version: 1, photo: [MEDIA_CAPS.photo[0], MEDIA_CAPS.photo[0]] },
    { version: 1, photo: [{ codec: "webp", maxWidth: 640, maxHeight: 480, maxBytes: 1000 }] },
    { version: 1, photo: [{ codec: "mp4", maxWidth: 640, maxHeight: 480, maxBytes: 1000 }] },
    // Irrelevant and missing fields.
    { version: 1, photo: [{ ...MEDIA_CAPS.photo[0], maxFps: 30 }] },
    { version: 1, photo: [{ codec: "jpeg", maxWidth: 640, maxHeight: 480 }] },
    { version: 1, audio: [{ codec: "opus", sampleRateHz: 16000, channels: 1 }] },
    { version: 1, audio: [{ codec: "pcm-wav", sampleRateHz: 16000, channels: 1, bitrateBps: 24000 }] },
    // Out of bounds / below floor shape values.
    { version: 1, photo: [{ codec: "jpeg", maxWidth: 15, maxHeight: 480, maxBytes: 2097152 }] },
    { version: 1, photo: [{ codec: "jpeg", maxWidth: 8000, maxHeight: 8000, maxBytes: 1000 }] },
    { version: 1, video: [{ ...MEDIA_CAPS.video[0], maxFps: 61 }] },
    { version: 1, audio: [{ codec: "opus", sampleRateHz: 48000, channels: 1, bitrateBps: 24000 }] },
    { version: 1, audio: [{ codec: "opus", sampleRateHz: 16000, channels: 2, bitrateBps: 24000 }] },
    { version: 1, audio: [{ codec: "opus", sampleRateHz: 16000, channels: 1, bitrateBps: 20000 }] },
  ];
  for (const caps of bad) {
    expectProtocolError(() => validateMediaCaps(caps), "ERR_VALIDATION");
  }
  // Absent caps in hello/pairing never default.
  for (const type of ["hello_request", "hello_response", "pairing_request"]) {
    const payload = { ...FIXTURES[type].payload };
    delete payload.mediaCaps;
    expectProtocolError(() => validatePayload(type, payload), "ERR_VALIDATION");
  }
});

test("mediaCapsEqual is exact and offer order is preference", () => {
  assert.equal(mediaCapsEqual(MEDIA_CAPS, structuredClone(MEDIA_CAPS)), true);
  const reordered = structuredClone(MEDIA_CAPS);
  reordered.photo = [
    { codec: "png", maxWidth: 1920, maxHeight: 1440, maxBytes: 2097152 },
    MEDIA_CAPS.photo[0],
  ];
  const original = structuredClone(MEDIA_CAPS);
  original.photo = [...reordered.photo].reverse();
  assert.equal(mediaCapsEqual(original, reordered), false);
  const reduced = structuredClone(MEDIA_CAPS);
  reduced.audio[0].bitrateBps = 16000;
  assert.equal(mediaCapsEqual(MEDIA_CAPS, reduced), false);
  expectProtocolError(() => mediaCapsEqual(MEDIA_CAPS, { version: 1, photo: [] }), "ERR_VALIDATION");
});

test("pairing repeat digest input layout is domain-bound and code-free", () => {
  const { requestDigestHex: _digest, ...repeatParams } =
    FIXTURES.pairing_repeat_request.payload;
  const input = buildPairingRepeatRequestDigestInput(repeatParams);
  assert.equal(input.length, PAIRING_REPEAT_DIGEST_INPUT_BYTES);
  const domain = new TextEncoder().encode(PAIRING_REPEAT_REQUEST_DOMAIN);
  assert.deepEqual([...input.subarray(0, domain.length)], [...domain]);
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  assert.equal(view.getUint32(domain.length, false), SESSION);
  assert.equal(view.getUint32(domain.length + 4, false), 1);
  assert.equal(view.getUint32(domain.length + 8, false), 30000);
  assert.equal(input[domain.length + 12], 0x11);
  expectProtocolError(
    () => buildPairingRepeatRequestDigestInput({ ...repeatParams, requestId: 3 }),
    "ERR_VALIDATION",
  );
});

test("duplicate JSON keys are rejected at nested media-caps levels", () => {
  const payloadJson = JSON.stringify(FIXTURES.hello_request.payload).replace(
    '"maxWidth":1920',
    '"maxWidth":1920,"maxWidth":640',
  );
  const frame = buildRaw({
    typeCode: MESSAGE_TYPES.hello_request,
    version: 1,
    sessionId: 0,
    payloadBytes: new TextEncoder().encode(payloadJson),
  });
  expectProtocolError(() => decodeFrame(frame), "ERR_INVALID_JSON");
});

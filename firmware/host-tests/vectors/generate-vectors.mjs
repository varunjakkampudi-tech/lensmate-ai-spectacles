#!/usr/bin/env node
/**
 * Cross-language test vectors: JS protocol v2 (protocol/src/) -> fixture
 * JSON + C header consumed by the firmware host tests.
 *
 *   node firmware/host-tests/vectors/generate-vectors.mjs           rewrite fixtures
 *   node firmware/host-tests/vectors/generate-vectors.mjs --check   fail if fixtures drift
 *
 * Every key below is a fixed, published TEST-ONLY value chosen so the
 * vectors are deterministic. They must never be used on a device, in the
 * app, or anywhere near production: anyone can read them here.
 */
import assert from "node:assert/strict";
import {
  createCipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  hkdfSync,
} from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  HEADER_BYTES,
  buildAuthTranscript,
  buildSessionAad,
  derivePairingConfirmationCode,
  encodeFrame,
  establishSession,
  exportEphemeralPublicKeyHex,
  exportIdentityPublicKeyHex,
  fingerprintHexForPublicKeyHex,
  sealInnerFrame,
  signAuthChallenge,
} from "../../../protocol/src/index.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const jsonPath = join(here, "protocol-vectors.json");
const headerPath = join(here, "protocol_vectors.h");

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const pattern = (start) =>
  Buffer.from(Array.from({ length: 32 }, (_, i) => (start + i) & 0xff));

/* Fixed TEST-ONLY key material (see header). PKCS#8 DER prefixes for raw
 * 32-byte Ed25519 / X25519 private keys (RFC 8410). */
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const privateKeyFromSeed = (prefix, seed) =>
  createPrivateKey({
    key: Buffer.concat([prefix, seed]),
    format: "der",
    type: "pkcs8",
  });

const glassesIdentitySeed = pattern(0x10);
const phoneIdentitySeed = pattern(0x40);
const glassesEphemeralPrivate = pattern(0x70);
const phoneEphemeralPrivate = pattern(0xa0);

const glassesIdentityPrivate = privateKeyFromSeed(ED25519_PKCS8_PREFIX, glassesIdentitySeed);
const phoneIdentityPrivate = privateKeyFromSeed(ED25519_PKCS8_PREFIX, phoneIdentitySeed);
const glassesEphemeralPrivateKey = privateKeyFromSeed(X25519_PKCS8_PREFIX, glassesEphemeralPrivate);
const phoneEphemeralPrivateKey = privateKeyFromSeed(X25519_PKCS8_PREFIX, phoneEphemeralPrivate);

const glassesIdentityPublicHex = exportIdentityPublicKeyHex(
  createPublicKey(glassesIdentityPrivate),
);
const phoneIdentityPublicHex = exportIdentityPublicKeyHex(createPublicKey(phoneIdentityPrivate));
const glassesFingerprintHex = fingerprintHexForPublicKeyHex(glassesIdentityPublicHex);
const phoneFingerprintHex = fingerprintHexForPublicKeyHex(phoneIdentityPublicHex);
const glassesEphemeralPublicHex = exportEphemeralPublicKeyHex(
  createPublicKey(glassesEphemeralPrivateKey),
);
const phoneEphemeralPublicHex = exportEphemeralPublicKeyHex(
  createPublicKey(phoneEphemeralPrivateKey),
);

const sessionId = 0x11223344;
const challengeId = 0x0a0b0c0d;
const expiresInMs = 30000;
const authNonce = pattern(0xd0);

/* Auth transcript: glasses (signer) answering the phone (challenger). */
const transcriptParams = {
  sessionId,
  challengeId,
  nonceHex: hex(authNonce),
  expiresInMs,
  signerFingerprintHex: glassesFingerprintHex,
  peerFingerprintHex: phoneFingerprintHex,
  signerEphemeralPublicKeyHex: glassesEphemeralPublicHex,
  peerEphemeralPublicKeyHex: phoneEphemeralPublicHex,
};
const transcript = buildAuthTranscript(transcriptParams);
const signatureHex = signAuthChallenge(glassesIdentityPrivate, transcriptParams);
const pairingCodeInput = Buffer.concat([
  Buffer.from("lensmate-pairing-code-v1", "utf8"),
  Buffer.from(glassesFingerprintHex, "hex"),
  Buffer.from(phoneFingerprintHex, "hex"),
  Buffer.from(glassesEphemeralPublicHex, "hex"),
  Buffer.from(phoneEphemeralPublicHex, "hex"),
]);
const pairingCode = derivePairingConfirmationCode({
  glassesFingerprintHex,
  phoneFingerprintHex,
  glassesEphemeralPublicKeyHex: glassesEphemeralPublicHex,
  phoneEphemeralPublicKeyHex: phoneEphemeralPublicHex,
});

/* Independently re-derive the HKDF salt + directional keys exactly as
 * protocol/src/session.mjs documents, then prove below that sealing with
 * the re-derived glasses->phone key reproduces sealInnerFrame's bytes.
 * That pins the salt/info/AAD/nonce constructions, not just the output. */
const u32be = (v) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(v);
  return b;
};
const hkdfSaltInput = Buffer.concat([
  Buffer.from("lensmate-session-salt-v2", "utf8"),
  u32be(sessionId),
  Buffer.from(glassesFingerprintHex, "hex"),
  Buffer.from(phoneFingerprintHex, "hex"),
  Buffer.from(glassesEphemeralPublicHex, "hex"),
  Buffer.from(phoneEphemeralPublicHex, "hex"),
]);
const hkdfSalt = createHash("sha256").update(hkdfSaltInput).digest();
const sharedSecret = diffieHellman({
  privateKey: glassesEphemeralPrivateKey,
  publicKey: createPublicKey(phoneEphemeralPrivateKey),
});
const directionalKey = (direction) =>
  Buffer.from(
    hkdfSync(
      "sha256",
      sharedSecret,
      hkdfSalt,
      Buffer.from(`lensmate-session-v2:${direction}`, "utf8"),
      32,
    ),
  );
const glassesToPhoneKey = directionalKey("glasses_to_phone");
const phoneToGlassesKey = directionalKey("phone_to_glasses");

const glassesSession = establishSession({
  role: "glasses",
  sessionId,
  localEphemeralPrivateKey: glassesEphemeralPrivateKey,
  localEphemeralPublicKeyHex: glassesEphemeralPublicHex,
  peerEphemeralPublicKeyHex: phoneEphemeralPublicHex,
  localIdentityFingerprintHex: glassesFingerprintHex,
  peerIdentityFingerprintHex: phoneFingerprintHex,
});
const phoneSession = establishSession({
  role: "phone",
  sessionId,
  localEphemeralPrivateKey: phoneEphemeralPrivateKey,
  localEphemeralPublicKeyHex: phoneEphemeralPublicHex,
  peerEphemeralPublicKeyHex: glassesEphemeralPublicHex,
  localIdentityFingerprintHex: phoneFingerprintHex,
  peerIdentityFingerprintHex: glassesFingerprintHex,
});

/* First sealed frame each direction (sequence 1 in both spaces). */
const heartbeatPayload = { uptimeMs: 42000 };
const sealedHeartbeat = sealInnerFrame(glassesSession, {
  type: "heartbeat",
  payload: heartbeatPayload,
});
const heartbeatInner = encodeFrame({
  type: "heartbeat",
  version: 2,
  sessionId,
  sequence: 1,
  payload: heartbeatPayload,
});
const sessionReadyPayload = {
  heartbeatIntervalMs: 5000,
  maxFrameBytes: 16384,
  maxChunkBytes: 8192,
  authMethod: "signed_ephemeral_x25519",
};
const sealedSessionReady = sealInnerFrame(phoneSession, {
  type: "session_ready",
  payload: sessionReadyPayload,
});
const sessionReadyInner = encodeFrame({
  type: "session_ready",
  version: 2,
  sessionId,
  sequence: 1,
  payload: sessionReadyPayload,
});

/* Prove the re-derived key + documented nonce/AAD reproduce the sealed
 * heartbeat payload byte-for-byte. */
const sealedHeartbeatHeader = sealedHeartbeat.subarray(0, HEADER_BYTES);
const aad = buildSessionAad({
  direction: "glasses_to_phone",
  headerBytes: sealedHeartbeatHeader,
});
const nonce = Buffer.alloc(12);
nonce[0] = 1; // glasses_to_phone direction code
nonce.writeBigUInt64BE(1n, 4); // sequence 1
const cipher = createCipheriv("aes-256-gcm", glassesToPhoneKey, nonce, {
  authTagLength: 16,
});
cipher.setAAD(aad);
const resealedPayload = Buffer.concat([
  cipher.update(heartbeatInner),
  cipher.final(),
  cipher.getAuthTag(),
]);
assert.equal(
  hex(resealedPayload),
  hex(sealedHeartbeat.subarray(HEADER_BYTES, sealedHeartbeat.length - 4)),
  "re-derived directional key must reproduce sealInnerFrame bytes",
);

const frameVector = (name, frameBytes) => {
  const bytes = Buffer.from(frameBytes);
  return {
    name,
    version: bytes[2],
    typeCode: bytes[3],
    flags: bytes[4],
    sessionId: bytes.readUInt32BE(6),
    sequence: bytes.readUInt32BE(10),
    payloadHex: hex(bytes.subarray(HEADER_BYTES, bytes.length - 4)),
    frameHex: hex(bytes),
  };
};

const MEDIA_CAPS = {
  version: 1,
  photo: [{ codec: "jpeg", maxWidth: 1920, maxHeight: 1440, maxBytes: 2097152 }],
  video: [{
    codec: "mp4", maxWidth: 1280, maxHeight: 720, maxFps: 30,
    maxDurationMs: 60000, maxBitrateBps: 4000000, maxBytes: 33554432,
  }],
  audio: [{ codec: "opus", sampleRateHz: 16000, channels: 1, bitrateBps: 24000 }],
};
const frames = [
  frameVector(
    "hello_request",
    encodeFrame({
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
    }),
  ),
  frameVector(
    "hello_response",
    encodeFrame({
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
    }),
  ),
  frameVector(
    "pairing_request",
    encodeFrame({
      type: "pairing_request",
      sessionId: 0,
      sequence: 2,
      payload: {
        deviceId: "device-0001",
        publicKeyHex: glassesIdentityPublicHex,
        fingerprintHex: glassesFingerprintHex,
        keyAlgorithm: "ed25519",
        pairingMethod: "numeric_comparison",
        requestedCapabilities: ["photo", "audio_request"],
        mediaCaps: MEDIA_CAPS,
      },
    }),
  ),
  frameVector(
    "pairing_response",
    encodeFrame({
      type: "pairing_response",
      sessionId: 0,
      sequence: 2,
      payload: {
        accepted: true,
        sessionId,
        phonePublicKeyHex: phoneIdentityPublicHex,
        phoneFingerprintHex,
        keyAlgorithm: "ed25519",
        mediaCaps: MEDIA_CAPS,
      },
    }),
  ),
  frameVector(
    "auth_challenge",
    encodeFrame({
      type: "auth_challenge",
      version: 2,
      sessionId,
      sequence: 3,
      payload: {
        challengeId,
        nonceHex: hex(authNonce),
        expiresInMs,
        keyAlgorithm: "ed25519",
        ephemeralPublicKeyHex: phoneEphemeralPublicHex,
        ephemeralKeyAlgorithm: "x25519",
      },
    }),
  ),
  frameVector(
    "auth_response",
    encodeFrame({
      type: "auth_response",
      version: 2,
      sessionId,
      sequence: 3,
      payload: {
        challengeId,
        signatureHex,
        keyAlgorithm: "ed25519",
        ephemeralPublicKeyHex: glassesEphemeralPublicHex,
        ephemeralKeyAlgorithm: "x25519",
      },
    }),
  ),
  /* Inner session frames: on the wire these only ever appear sealed. The
   * heartbeat/media_chunk pair uses the protocol/README.md session id so
   * the documented vectors are pinned here too. */
  frameVector(
    "heartbeat_inner",
    encodeFrame({
      type: "heartbeat",
      version: 2,
      sessionId: 0x01020304,
      sequence: 1,
      payload: { uptimeMs: 1 },
    }),
  ),
  frameVector(
    "media_chunk_inner",
    encodeFrame({
      type: "media_chunk",
      version: 2,
      sessionId: 0x01020304,
      sequence: 2,
      payload: {
        transferId: 99,
        chunkIndex: 0,
        data: Uint8Array.from([0xde, 0xad, 0xbe, 0xef]),
      },
    }),
  ),
  frameVector("session_ready_inner", sessionReadyInner),
  frameVector(
    "device_status_inner",
    encodeFrame({
      type: "device_status",
      version: 2,
      sessionId,
      sequence: 2,
      payload: {
        batteryPercent: 87,
        charging: false,
        muteState: "muted",
        captureState: "idle",
        storageFreeBytes: 0,
      },
    }),
  ),
  frameVector(
    "control_event_inner",
    encodeFrame({
      type: "control_event",
      version: 2,
      sessionId,
      sequence: 3,
      flags: 1,
      payload: { event: "ask", requestId: 7, uptimeMs: 42000 },
    }),
  ),
  frameVector(
    "media_metadata_inner",
    encodeFrame({
      type: "media_metadata",
      version: 2,
      sessionId,
      sequence: 4,
      payload: {
        transferId: 99,
        requestId: 7,
        kind: "photo",
        mimeType: "image/jpeg",
        totalBytes: 4,
        chunkSize: 4,
        chunkCount: 1,
        sha256Hex: createHash("sha256")
          .update(Buffer.from([0xde, 0xad, 0xbe, 0xef]))
          .digest("hex"),
        width: 640,
        height: 480,
      },
    }),
  ),
  frameVector(
    "ack_inner",
    encodeFrame({
      type: "ack",
      version: 2,
      sessionId,
      sequence: 5,
      payload: {
        ackedSequence: 4,
        status: "complete",
        transferId: 99,
        nextExpectedChunk: 1,
        receivedBitmapHex: "01",
      },
    }),
  ),
  frameVector(
    "error_pre_session",
    encodeFrame({
      type: "error",
      version: 1,
      sessionId: 0,
      sequence: 4,
      payload: {
        code: "unsupported_version",
        message: "version 2 required",
        retryable: false,
      },
    }),
  ),
  frameVector(
    "disconnect_pre_session",
    encodeFrame({
      type: "disconnect",
      version: 1,
      sessionId: 0,
      sequence: 5,
      payload: { reason: "protocol_error", willReconnect: false },
    }),
  ),
  frameVector("sealed_heartbeat", sealedHeartbeat),
  frameVector("sealed_session_ready", sealedSessionReady),
];

const fixture = {
  $comment:
    "Generated by generate-vectors.mjs from protocol/src (JS v2). Do not edit by hand. " +
    "All private keys/seeds are fixed TEST-ONLY values; never use them on a device.",
  protocolVersion: 2,
  frames,
  crypto: {
    sessionId,
    challengeId,
    expiresInMs,
    authNonceHex: hex(authNonce),
    glassesIdentitySeedHex: hex(glassesIdentitySeed),
    glassesIdentityPublicKeyHex: glassesIdentityPublicHex,
    glassesFingerprintHex,
    phoneIdentitySeedHex: hex(phoneIdentitySeed),
    phoneIdentityPublicKeyHex: phoneIdentityPublicHex,
    phoneFingerprintHex,
    glassesEphemeralPrivateHex: hex(glassesEphemeralPrivate),
    glassesEphemeralPublicKeyHex: glassesEphemeralPublicHex,
    phoneEphemeralPrivateHex: hex(phoneEphemeralPrivate),
    phoneEphemeralPublicKeyHex: phoneEphemeralPublicHex,
    transcriptHex: hex(transcript),
    signatureHex,
    pairingCode,
    pairingCodeInputHex: hex(pairingCodeInput),
    hkdfSaltInputHex: hex(hkdfSaltInput),
    hkdfSaltHex: hex(hkdfSalt),
    glassesToPhoneKeyHex: hex(glassesToPhoneKey),
    phoneToGlassesKeyHex: hex(phoneToGlassesKey),
    sealedHeartbeatAadHex: hex(aad),
    sealedHeartbeatNonceHex: hex(nonce),
    sealedHeartbeatInnerHex: hex(heartbeatInner),
    sealedHeartbeatFrameHex: hex(sealedHeartbeat),
    sealedSessionReadyInnerHex: hex(sessionReadyInner),
    sealedSessionReadyFrameHex: hex(sealedSessionReady),
  },
};

/* ---- C header rendering ---- */
const cBytes = (hexString) => {
  const bytes = Buffer.from(hexString, "hex");
  const lines = [];
  for (let i = 0; i < bytes.length; i += 12) {
    lines.push(
      "    " +
        [...bytes.subarray(i, i + 12)]
          .map((b) => `0x${b.toString(16).padStart(2, "0")}`)
          .join(", "),
    );
  }
  return lines.join(",\n");
};
const cArray = (name, hexString) =>
  `static const uint8_t ${name}[] = {\n${cBytes(hexString)}\n};\n`;

let header = `/*
 * GENERATED by generate-vectors.mjs from protocol/src (JS v2).
 * Do not edit by hand; regenerate and commit both fixtures together.
 * All private keys/seeds are fixed TEST-ONLY values, published here on
 * purpose for deterministic vectors. Never use them on a device.
 */
#ifndef LM_PROTOCOL_VECTORS_H
#define LM_PROTOCOL_VECTORS_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *name;
    uint8_t version;
    uint8_t type_code;
    uint8_t flags;
    uint32_t session_id;
    uint32_t sequence;
    const uint8_t *payload;
    size_t payload_len;
    const uint8_t *frame;
    size_t frame_len;
} lm_frame_vector_t;

`;

for (const frame of frames) {
  const upper = frame.name.toUpperCase();
  header += cArray(`LM_VECTOR_${upper}_PAYLOAD`, frame.payloadHex);
  header += cArray(`LM_VECTOR_${upper}_FRAME`, frame.frameHex);
}
header += `
static const lm_frame_vector_t LM_FRAME_VECTORS[] = {
${frames
  .map((frame) => {
    const upper = frame.name.toUpperCase();
    return (
      `    { "${frame.name}", ${frame.version}, ${frame.typeCode}, ${frame.flags}, ` +
      `0x${frame.sessionId.toString(16).padStart(8, "0")}u, ${frame.sequence}u,\n` +
      `      LM_VECTOR_${upper}_PAYLOAD, sizeof(LM_VECTOR_${upper}_PAYLOAD),\n` +
      `      LM_VECTOR_${upper}_FRAME, sizeof(LM_VECTOR_${upper}_FRAME) },`
    );
  })
  .join("\n")}
};
#define LM_FRAME_VECTOR_COUNT \\
    (sizeof(LM_FRAME_VECTORS) / sizeof(LM_FRAME_VECTORS[0]))

#define LM_VECTOR_SESSION_ID 0x${sessionId.toString(16)}u
#define LM_VECTOR_CHALLENGE_ID 0x${challengeId.toString(16)}u
#define LM_VECTOR_EXPIRES_IN_MS ${expiresInMs}u
#define LM_VECTOR_PAIRING_CODE "${pairingCode}"

`;
const cryptoArrays = [
  ["LM_VECTOR_AUTH_NONCE", fixture.crypto.authNonceHex],
  ["LM_VECTOR_GLASSES_IDENTITY_SEED", fixture.crypto.glassesIdentitySeedHex],
  ["LM_VECTOR_GLASSES_IDENTITY_PUBLIC", glassesIdentityPublicHex],
  ["LM_VECTOR_GLASSES_FINGERPRINT", glassesFingerprintHex],
  ["LM_VECTOR_PHONE_IDENTITY_SEED", fixture.crypto.phoneIdentitySeedHex],
  ["LM_VECTOR_PHONE_IDENTITY_PUBLIC", phoneIdentityPublicHex],
  ["LM_VECTOR_PHONE_FINGERPRINT", phoneFingerprintHex],
  ["LM_VECTOR_GLASSES_EPHEMERAL_PRIVATE", fixture.crypto.glassesEphemeralPrivateHex],
  ["LM_VECTOR_GLASSES_EPHEMERAL_PUBLIC", glassesEphemeralPublicHex],
  ["LM_VECTOR_PHONE_EPHEMERAL_PRIVATE", fixture.crypto.phoneEphemeralPrivateHex],
  ["LM_VECTOR_PHONE_EPHEMERAL_PUBLIC", phoneEphemeralPublicHex],
  ["LM_VECTOR_TRANSCRIPT", fixture.crypto.transcriptHex],
  ["LM_VECTOR_SIGNATURE", signatureHex],
  ["LM_VECTOR_PAIRING_CODE_INPUT", fixture.crypto.pairingCodeInputHex],
  ["LM_VECTOR_HKDF_SALT_INPUT", fixture.crypto.hkdfSaltInputHex],
  ["LM_VECTOR_HKDF_SALT", fixture.crypto.hkdfSaltHex],
  ["LM_VECTOR_GLASSES_TO_PHONE_KEY", fixture.crypto.glassesToPhoneKeyHex],
  ["LM_VECTOR_PHONE_TO_GLASSES_KEY", fixture.crypto.phoneToGlassesKeyHex],
  ["LM_VECTOR_SEALED_HEARTBEAT_AAD", fixture.crypto.sealedHeartbeatAadHex],
  ["LM_VECTOR_SEALED_HEARTBEAT_NONCE", fixture.crypto.sealedHeartbeatNonceHex],
  ["LM_VECTOR_SEALED_HEARTBEAT_INNER", fixture.crypto.sealedHeartbeatInnerHex],
  ["LM_VECTOR_SEALED_SESSION_READY_INNER", fixture.crypto.sealedSessionReadyInnerHex],
];
for (const [name, value] of cryptoArrays) header += cArray(name, value);
header += `
#endif /* LM_PROTOCOL_VECTORS_H */
`;

const jsonText = JSON.stringify(fixture, null, 2) + "\n";

if (process.argv.includes("--check")) {
  let ok = true;
  for (const [path, expected] of [
    [jsonPath, jsonText],
    [headerPath, header],
  ]) {
    let actual = null;
    try {
      actual = readFileSync(path, "utf8");
    } catch {
      actual = null;
    }
    if (actual !== expected) {
      console.error(
        `FAIL: ${path} does not match JS protocol output. ` +
          "Run: node firmware/host-tests/vectors/generate-vectors.mjs",
      );
      ok = false;
    }
  }
  if (!ok) process.exit(1);
  console.log(
    `OK: ${frames.length} frame vectors + session crypto vectors match JS protocol v2`,
  );
} else {
  writeFileSync(jsonPath, jsonText);
  writeFileSync(headerPath, header);
  console.log(`Wrote ${jsonPath} and ${headerPath} (${frames.length} frames)`);
}

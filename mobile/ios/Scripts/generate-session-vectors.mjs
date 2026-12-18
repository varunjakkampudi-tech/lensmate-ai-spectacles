/**
 * Deterministic protocol v2 session vectors for the iOS companion.
 *
 * Regenerate (from the repository root):
 *   node mobile/ios/Scripts/generate-session-vectors.mjs
 *
 * Every input is a fixed, published test value: the identity seeds and
 * ephemeral private keys below are sequential byte patterns chosen so the
 * Swift implementation can be checked byte-for-byte against the JS
 * reference (`protocol/src/codec.mjs`, `session.mjs`, `wire.mjs`). They
 * are test vectors only and must never be used as real device keys.
 * Nothing here is random; re-running must reproduce the fixture exactly.
 * If the fixture and `protocol/` disagree, `protocol/` wins and this
 * fixture (or the Swift code pinned to it) is the bug.
 */
import { createHash, createPrivateKey, createPublicKey, diffieHellman } from "node:crypto";
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { encodeFrame } from "../../../protocol/src/codec.mjs";
import {
  buildAuthTranscript,
  buildSessionAad,
  derivePairingConfirmationCode,
  establishSession,
  exportEphemeralPublicKeyHex,
  exportIdentityPublicKeyHex,
  fingerprintHexForPublicKeyHex,
  importEphemeralPublicKeyHex,
  signAuthChallenge,
  verifyAuthResponse,
} from "../../../protocol/src/session.mjs";
import { openSealedFrame, sealInnerFrame } from "../../../protocol/src/wire.mjs";

const hex = (bytes) => Buffer.from(bytes).toString("hex");
/** 32 sequential bytes starting at `start`, as lowercase hex. */
const pattern = (start) =>
  Buffer.from(Array.from({ length: 32 }, (_, i) => start + i)).toString("hex");

// Raw private keys enter Node through their PKCS#8 DER prefixes
// (RFC 8410): Ed25519 seed and X25519 private key, 32 bytes each.
const ed25519PrivateKey = (seedHex) =>
  createPrivateKey({
    key: Buffer.concat([
      Buffer.from("302e020100300506032b657004220420", "hex"),
      Buffer.from(seedHex, "hex"),
    ]),
    format: "der",
    type: "pkcs8",
  });
const x25519PrivateKey = (rawHex) =>
  createPrivateKey({
    key: Buffer.concat([
      Buffer.from("302e020100300506032b656e04220420", "hex"),
      Buffer.from(rawHex, "hex"),
    ]),
    format: "der",
    type: "pkcs8",
  });

const phoneIdentitySeedHex = pattern(0x00);
const glassesIdentitySeedHex = pattern(0x20);
const phoneEphemeralPrivateKeyHex = pattern(0x40);
const glassesEphemeralPrivateKeyHex = pattern(0x60);

const phoneIdentityPrivateKey = ed25519PrivateKey(phoneIdentitySeedHex);
const glassesIdentityPrivateKey = ed25519PrivateKey(glassesIdentitySeedHex);
const phoneIdentityPublicKeyHex = exportIdentityPublicKeyHex(
  createPublicKey(phoneIdentityPrivateKey),
);
const glassesIdentityPublicKeyHex = exportIdentityPublicKeyHex(
  createPublicKey(glassesIdentityPrivateKey),
);
const phoneFingerprintHex = fingerprintHexForPublicKeyHex(phoneIdentityPublicKeyHex);
const glassesFingerprintHex = fingerprintHexForPublicKeyHex(glassesIdentityPublicKeyHex);

const phoneEphemeralPrivateKey = x25519PrivateKey(phoneEphemeralPrivateKeyHex);
const glassesEphemeralPrivateKey = x25519PrivateKey(glassesEphemeralPrivateKeyHex);
const phoneEphemeralPublicKeyHex = exportEphemeralPublicKeyHex(
  createPublicKey(phoneEphemeralPrivateKey),
);
const glassesEphemeralPublicKeyHex = exportEphemeralPublicKeyHex(
  createPublicKey(glassesEphemeralPrivateKey),
);

const sessionId = 0x01020304;
const phoneChallengeId = 0x11111111;
const glassesChallengeId = 0x22222222;
const phoneNonceHex = pattern(0xa0);
const glassesNonceHex = pattern(0xc0);
const expiresInMs = 30000;

// Glasses answer the phone's challenge; the phone answers the glasses'.
const glassesTranscriptParams = {
  sessionId,
  challengeId: phoneChallengeId,
  nonceHex: phoneNonceHex,
  expiresInMs,
  signerFingerprintHex: glassesFingerprintHex,
  peerFingerprintHex: phoneFingerprintHex,
  signerEphemeralPublicKeyHex: glassesEphemeralPublicKeyHex,
  peerEphemeralPublicKeyHex: phoneEphemeralPublicKeyHex,
};
const phoneTranscriptParams = {
  sessionId,
  challengeId: glassesChallengeId,
  nonceHex: glassesNonceHex,
  expiresInMs,
  signerFingerprintHex: phoneFingerprintHex,
  peerFingerprintHex: glassesFingerprintHex,
  signerEphemeralPublicKeyHex: phoneEphemeralPublicKeyHex,
  peerEphemeralPublicKeyHex: glassesEphemeralPublicKeyHex,
};
const glassesSignatureHex = signAuthChallenge(glassesIdentityPrivateKey, glassesTranscriptParams);
const phoneSignatureHex = signAuthChallenge(phoneIdentityPrivateKey, phoneTranscriptParams);
if (
  !verifyAuthResponse(glassesIdentityPublicKeyHex, glassesTranscriptParams, glassesSignatureHex) ||
  !verifyAuthResponse(phoneIdentityPublicKeyHex, phoneTranscriptParams, phoneSignatureHex)
) {
  throw new Error("generated signatures do not verify; refusing to write fixture");
}

const pairingConfirmationCode = derivePairingConfirmationCode({
  glassesFingerprintHex,
  phoneFingerprintHex,
  glassesEphemeralPublicKeyHex,
  phoneEphemeralPublicKeyHex,
});

const sharedSecret = diffieHellman({
  privateKey: phoneEphemeralPrivateKey,
  publicKey: importEphemeralPublicKeyHex(glassesEphemeralPublicKeyHex),
});
const u32be = (value) => {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(value, 0);
  return bytes;
};
// HKDF salt construction from session.mjs deriveDirectionalKeys (the salt
// domain is not exported, so it is replicated here and pinned by the
// sealed-frame bytes below: if this replication drifts, the Swift sealed
// bytes stop matching and the vector test fails).
const hkdfSalt = createHash("sha256")
  .update(Buffer.from("lensmate-session-salt-v2", "utf8"))
  .update(u32be(sessionId))
  .update(Buffer.from(glassesFingerprintHex, "hex"))
  .update(Buffer.from(phoneFingerprintHex, "hex"))
  .update(Buffer.from(glassesEphemeralPublicKeyHex, "hex"))
  .update(Buffer.from(phoneEphemeralPublicKeyHex, "hex"))
  .digest();

const phoneSession = establishSession({
  role: "phone",
  sessionId,
  localEphemeralPrivateKey: phoneEphemeralPrivateKey,
  localEphemeralPublicKeyHex: phoneEphemeralPublicKeyHex,
  peerEphemeralPublicKeyHex: glassesEphemeralPublicKeyHex,
  localIdentityFingerprintHex: phoneFingerprintHex,
  peerIdentityFingerprintHex: glassesFingerprintHex,
});
const glassesSession = establishSession({
  role: "glasses",
  sessionId,
  localEphemeralPrivateKey: glassesEphemeralPrivateKey,
  localEphemeralPublicKeyHex: glassesEphemeralPublicKeyHex,
  peerEphemeralPublicKeyHex: phoneEphemeralPublicKeyHex,
  localIdentityFingerprintHex: glassesFingerprintHex,
  peerIdentityFingerprintHex: phoneFingerprintHex,
});

const sessionReadyPayload = {
  heartbeatIntervalMs: 5000,
  maxFrameBytes: 16384,
  maxChunkBytes: 8192,
  authMethod: "signed_ephemeral_x25519",
};
const sealedSessionReadyFrame = sealInnerFrame(phoneSession, {
  type: "session_ready",
  payload: sessionReadyPayload,
});
const sealedHeartbeatFrame = sealInnerFrame(glassesSession, {
  type: "heartbeat",
  payload: { uptimeMs: 1 },
});
// Cross-open both directions before trusting the fixture.
if (openSealedFrame(glassesSession, sealedSessionReadyFrame).type !== "session_ready") {
  throw new Error("sealed session_ready does not open on the glasses session");
}
if (openSealedFrame(phoneSession, sealedHeartbeatFrame).type !== "heartbeat") {
  throw new Error("sealed heartbeat does not open on the phone session");
}

const sessionReadyAad = buildSessionAad({
  direction: "phone_to_glasses",
  headerBytes: sealedSessionReadyFrame.subarray(0, 18),
});
// GCM nonce for phone_to_glasses sequence 1:
// directionCode(2) || 0x000000 || sequence(u64 BE).
const sessionReadyNonce = Buffer.alloc(12);
sessionReadyNonce[0] = 2;
sessionReadyNonce.writeBigUInt64BE(1n, 4);

// Bootstrap/auth frames in first-pairing order. Payload object key order
// here is the order the Swift ordered-JSON encoder must reproduce.
const MEDIA_CAPS = {
  version: 1,
  photo: [{ codec: "jpeg", maxWidth: 1920, maxHeight: 1440, maxBytes: 2097152 }],
  video: [{
    codec: "mp4", maxWidth: 1280, maxHeight: 720, maxFps: 30,
    maxDurationMs: 60000, maxBitrateBps: 4000000, maxBytes: 33554432,
  }],
  audio: [{ codec: "opus", sampleRateHz: 16000, channels: 1, bitrateBps: 24000 }],
};
const frames = {
  helloRequest: encodeFrame({
    type: "hello_request",
    sessionId: 0,
    sequence: 1,
    payload: {
      deviceId: "glasses-0001",
      supportedVersions: [1, 2],
      capabilities: ["capture", "audio"],
      firmwareVersion: "1.0.0",
      hardwareRevision: "rev-a",
      mediaCaps: MEDIA_CAPS,
    },
  }),
  helloResponse: encodeFrame({
    type: "hello_response",
    sessionId: 0,
    sequence: 1,
    payload: {
      selectedVersion: 2,
      appVersion: "1.0.0",
      capabilities: [],
      pairingRequired: true,
      maxFrameBytes: 16384,
      maxChunkBytes: 8192,
      mediaCaps: MEDIA_CAPS,
    },
  }),
  pairingRequest: encodeFrame({
    type: "pairing_request",
    sessionId: 0,
    sequence: 2,
    payload: {
      deviceId: "glasses-0001",
      publicKeyHex: glassesIdentityPublicKeyHex,
      fingerprintHex: glassesFingerprintHex,
      keyAlgorithm: "ed25519",
      pairingMethod: "numeric_comparison",
      requestedCapabilities: ["capture", "audio"],
      mediaCaps: MEDIA_CAPS,
    },
  }),
  pairingResponse: encodeFrame({
    type: "pairing_response",
    sessionId: 0,
    sequence: 2,
    payload: {
      accepted: true,
      sessionId,
      phonePublicKeyHex: phoneIdentityPublicKeyHex,
      phoneFingerprintHex,
      keyAlgorithm: "ed25519",
      mediaCaps: MEDIA_CAPS,
    },
  }),
  phoneAuthChallenge: encodeFrame({
    type: "auth_challenge",
    sessionId,
    sequence: 3,
    payload: {
      challengeId: phoneChallengeId,
      nonceHex: phoneNonceHex,
      expiresInMs,
      keyAlgorithm: "ed25519",
      ephemeralPublicKeyHex: phoneEphemeralPublicKeyHex,
      ephemeralKeyAlgorithm: "x25519",
    },
  }),
  glassesAuthResponse: encodeFrame({
    type: "auth_response",
    sessionId,
    sequence: 3,
    payload: {
      challengeId: phoneChallengeId,
      signatureHex: glassesSignatureHex,
      keyAlgorithm: "ed25519",
      ephemeralPublicKeyHex: glassesEphemeralPublicKeyHex,
      ephemeralKeyAlgorithm: "x25519",
    },
  }),
  glassesAuthChallenge: encodeFrame({
    type: "auth_challenge",
    sessionId,
    sequence: 4,
    payload: {
      challengeId: glassesChallengeId,
      nonceHex: glassesNonceHex,
      expiresInMs,
      keyAlgorithm: "ed25519",
      ephemeralPublicKeyHex: glassesEphemeralPublicKeyHex,
      ephemeralKeyAlgorithm: "x25519",
    },
  }),
  phoneAuthResponse: encodeFrame({
    type: "auth_response",
    sessionId,
    sequence: 4,
    payload: {
      challengeId: glassesChallengeId,
      signatureHex: phoneSignatureHex,
      keyAlgorithm: "ed25519",
      ephemeralPublicKeyHex: phoneEphemeralPublicKeyHex,
      ephemeralKeyAlgorithm: "x25519",
    },
  }),
};

const fixture = {
  $comment:
    "Deterministic protocol v2 session vectors generated from protocol/src/codec.mjs + session.mjs + wire.mjs by mobile/ios/Scripts/generate-session-vectors.mjs. All seeds/private keys are published sequential-byte test values, never real device keys. Regenerate, do not hand-edit hex. If this file and protocol/ disagree, protocol/ wins.",
  inputs: {
    sessionId,
    expiresInMs,
    phoneChallengeId,
    glassesChallengeId,
    phoneNonceHex,
    glassesNonceHex,
    deviceId: "glasses-0001",
  },
  phone: {
    identitySeedHex: phoneIdentitySeedHex,
    identityPublicKeyHex: phoneIdentityPublicKeyHex,
    fingerprintHex: phoneFingerprintHex,
    ephemeralPrivateKeyHex: phoneEphemeralPrivateKeyHex,
    ephemeralPublicKeyHex: phoneEphemeralPublicKeyHex,
    transcriptHex: hex(buildAuthTranscript(phoneTranscriptParams)),
    signatureHex: phoneSignatureHex,
  },
  glasses: {
    identitySeedHex: glassesIdentitySeedHex,
    identityPublicKeyHex: glassesIdentityPublicKeyHex,
    fingerprintHex: glassesFingerprintHex,
    ephemeralPrivateKeyHex: glassesEphemeralPrivateKeyHex,
    ephemeralPublicKeyHex: glassesEphemeralPublicKeyHex,
    transcriptHex: hex(buildAuthTranscript(glassesTranscriptParams)),
    signatureHex: glassesSignatureHex,
  },
  pairingConfirmationCode,
  sharedSecretHex: hex(sharedSecret),
  hkdfSaltHex: hex(hkdfSalt),
  sessionReady: {
    heartbeatIntervalMs: sessionReadyPayload.heartbeatIntervalMs,
    maxFrameBytes: sessionReadyPayload.maxFrameBytes,
    maxChunkBytes: sessionReadyPayload.maxChunkBytes,
    authMethod: sessionReadyPayload.authMethod,
    aadHex: hex(sessionReadyAad),
    gcmNonceHex: hex(sessionReadyNonce),
    sealedFrameHex: hex(sealedSessionReadyFrame),
  },
  sealedHeartbeatFrameHex: hex(sealedHeartbeatFrame),
  frames: Object.fromEntries(Object.entries(frames).map(([name, bytes]) => [name, hex(bytes)])),
};

const outputPath = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "Tests",
  "LensMateCoreTests",
  "Resources",
  "session-vectors.json",
);
writeFileSync(outputPath, `${JSON.stringify(fixture, null, 2)}\n`);
console.log(`wrote ${outputPath}`);

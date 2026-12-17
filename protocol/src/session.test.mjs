import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import {
  HEADER_BYTES,
  MAX_SEALED_PLAINTEXT_BYTES,
  MESSAGE_TYPES,
  PROTOCOL_VERSION,
} from "./codec.mjs";
import {
  AUTH_DOMAIN,
  AUTH_NONCE_BYTES,
  DIRECTION_CODES,
  MAX_SESSION_FRAMES_PER_DIRECTION,
  PAIRING_CODE_DIGITS,
  SessionError,
  beginSessionHandshake,
  buildAuthTranscript,
  buildSessionAad,
  derivePairingConfirmationCode,
  establishSession,
  exportEphemeralPublicKeyHex,
  exportIdentityPublicKeyHex,
  fingerprintHexForPublicKeyHex,
  fingerprintMatches,
  generateAuthChallenge,
  generateEphemeralKeyPair,
  generateIdentityKeyPair,
  generateSessionId,
  importEphemeralPublicKeyHex,
  importIdentityPublicKeyHex,
  pairingCodesMatch,
  signAuthChallenge,
  verifyAuthResponse,
  zeroize,
} from "./session.mjs";

// All keys in this file are generated in memory per test run. No secret,
// private key, or fixed test vector key is stored in the repository.

const SESSION_ID = 0x01020304;
const SIGNER_FINGERPRINT = "aa".repeat(32);
const PEER_FINGERPRINT = "bb".repeat(32);
const SIGNER_EPHEMERAL = "cc".repeat(32);
const PEER_EPHEMERAL = "dd".repeat(32);

/** One valid version 2 auth transcript parameter set. */
function authParams(overrides = {}) {
  return {
    sessionId: SESSION_ID,
    challengeId: 7,
    nonceHex: "ab".repeat(AUTH_NONCE_BYTES),
    expiresInMs: 30000,
    signerFingerprintHex: SIGNER_FINGERPRINT,
    peerFingerprintHex: PEER_FINGERPRINT,
    signerEphemeralPublicKeyHex: SIGNER_EPHEMERAL,
    peerEphemeralPublicKeyHex: PEER_EPHEMERAL,
    ...overrides,
  };
}

/** Build an outer sealed_frame header exactly as wire.mjs does. */
function headerBytes({ sessionId = SESSION_ID, sequence, payloadLength }) {
  const header = new Uint8Array(HEADER_BYTES);
  const view = new DataView(header.buffer);
  view.setUint16(0, 0x4c4d, false);
  header[2] = PROTOCOL_VERSION;
  header[3] = MESSAGE_TYPES.sealed_frame;
  view.setUint32(6, sessionId, false);
  view.setUint32(10, sequence, false);
  view.setUint32(14, payloadLength, false);
  return header;
}

/** Seal with the header the session counter dictates. */
function sealWith(session, plaintext) {
  return session.seal(
    plaintext,
    headerBytes({
      sessionId: session.sessionId,
      sequence: session.nextSendSequence,
      payloadLength: plaintext.length + 16,
    }),
  );
}

/** Open with a header matching the envelope (unless overridden). */
function openWith(session, sealed, headerOverrides = {}) {
  const shape = sealed !== null && typeof sealed === "object" ? sealed : {};
  return session.open(
    sealed,
    headerBytes({
      sessionId: shape.sessionId ?? SESSION_ID,
      sequence: shape.sequence ?? 1,
      payloadLength: (shape.ciphertext?.length ?? 0) + 16,
      ...headerOverrides,
    }),
  );
}

function assertSessionError(fn, code) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof SessionError, `expected SessionError, got ${error}`);
    assert.equal(error.code, code);
    return true;
  });
}

/** Two established session ends (glasses + phone) via the low-level API. */
function makeSessionPair({ sessionId = SESSION_ID, maxFramesPerDirection } = {}) {
  const glassesIdentity = generateIdentityKeyPair();
  const phoneIdentity = generateIdentityKeyPair();
  const glassesEphemeral = generateEphemeralKeyPair();
  const phoneEphemeral = generateEphemeralKeyPair();
  const glasses = establishSession({
    role: "glasses",
    sessionId,
    localEphemeralPrivateKey: glassesEphemeral.privateKey,
    localEphemeralPublicKeyHex: glassesEphemeral.publicKeyHex,
    peerEphemeralPublicKeyHex: phoneEphemeral.publicKeyHex,
    localIdentityFingerprintHex: glassesIdentity.fingerprintHex,
    peerIdentityFingerprintHex: phoneIdentity.fingerprintHex,
    maxFramesPerDirection,
  });
  const phone = establishSession({
    role: "phone",
    sessionId,
    localEphemeralPrivateKey: phoneEphemeral.privateKey,
    localEphemeralPublicKeyHex: phoneEphemeral.publicKeyHex,
    peerEphemeralPublicKeyHex: glassesEphemeral.publicKeyHex,
    localIdentityFingerprintHex: phoneIdentity.fingerprintHex,
    peerIdentityFingerprintHex: glassesIdentity.fingerprintHex,
    maxFramesPerDirection,
  });
  return { glasses, phone, glassesIdentity, phoneIdentity, glassesEphemeral, phoneEphemeral };
}

function cloneSealed(sealed, overrides = {}) {
  return {
    ...sealed,
    ciphertext: Buffer.from(sealed.ciphertext),
    authTag: Buffer.from(sealed.authTag),
    ...overrides,
  };
}

/* ------------------------------------------------------------- identity */

test("identity keypair exports raw public hex and SHA-256 fingerprint", () => {
  const identity = generateIdentityKeyPair();
  assert.equal(identity.keyAlgorithm, "ed25519");
  assert.match(identity.publicKeyHex, /^[0-9a-f]{64}$/);
  assert.match(identity.fingerprintHex, /^[0-9a-f]{64}$/);
  // Independent recomputation, not via the module under test.
  const expected = createHash("sha256")
    .update(Buffer.from(identity.publicKeyHex, "hex"))
    .digest("hex");
  assert.equal(identity.fingerprintHex, expected);
  assert.equal(fingerprintHexForPublicKeyHex(identity.publicKeyHex), expected);
  assert.equal(exportIdentityPublicKeyHex(identity.publicKey), identity.publicKeyHex);
  assert.equal(
    exportIdentityPublicKeyHex(importIdentityPublicKeyHex(identity.publicKeyHex)),
    identity.publicKeyHex,
  );
  // No private material is exposed as bytes/hex by the returned object.
  assert.deepEqual(Object.keys(identity).sort(), [
    "fingerprintHex",
    "keyAlgorithm",
    "privateKey",
    "publicKey",
    "publicKeyHex",
  ]);
});

test("identity generation is fresh each time and fingerprint check is strict", () => {
  const a = generateIdentityKeyPair();
  const b = generateIdentityKeyPair();
  assert.notEqual(a.publicKeyHex, b.publicKeyHex);
  assert.equal(fingerprintMatches(a.publicKeyHex, a.fingerprintHex), true);
  assert.equal(fingerprintMatches(a.publicKeyHex, b.fingerprintHex), false);
  assertSessionError(
    () => fingerprintMatches(a.publicKeyHex, a.fingerprintHex.toUpperCase()),
    "ERR_SESSION_VALIDATION",
  );
  assertSessionError(() => importIdentityPublicKeyHex(a.publicKeyHex.slice(2)), "ERR_SESSION_VALIDATION");
  assertSessionError(() => importIdentityPublicKeyHex("zz".repeat(32)), "ERR_SESSION_VALIDATION");
  assertSessionError(
    () => fingerprintHexForPublicKeyHex(a.publicKeyHex.toUpperCase()),
    "ERR_SESSION_VALIDATION",
  );
});

/* ----------------------------------------------------------------- auth */

test("auth transcript is exactly the README v2 signed-ephemeral layout", () => {
  const transcript = buildAuthTranscript(authParams());
  const expected = Buffer.concat([
    Buffer.from("lensmate-auth-v2", "utf8"),
    Buffer.from([0x01, 0x02, 0x03, 0x04]), // sessionId u32 BE
    Buffer.from([0x00, 0x00, 0x00, 0x07]), // challengeId u32 BE
    Buffer.from([0x00, 0x00, 0x75, 0x30]), // expiresInMs 30000 u32 BE
    Buffer.from("ab".repeat(AUTH_NONCE_BYTES), "hex"),
    Buffer.from(SIGNER_FINGERPRINT, "hex"),
    Buffer.from(PEER_FINGERPRINT, "hex"),
    Buffer.from(SIGNER_EPHEMERAL, "hex"),
    Buffer.from(PEER_EPHEMERAL, "hex"),
  ]);
  assert.deepEqual(transcript, expected);
  assert.equal(AUTH_DOMAIN, "lensmate-auth-v2");
});

test("auth sign/verify round-trips via KeyObject and via public hex", () => {
  const identity = generateIdentityKeyPair();
  const challenge = generateAuthChallenge();
  const params = authParams({
    challengeId: challenge.challengeId,
    nonceHex: challenge.nonceHex,
    expiresInMs: challenge.expiresInMs,
  });
  const signatureHex = signAuthChallenge(identity.privateKey, params);
  assert.match(signatureHex, /^[0-9a-f]{128}$/);
  assert.equal(verifyAuthResponse(identity.publicKey, params, signatureHex), true);
  assert.equal(verifyAuthResponse(identity.publicKeyHex, params, signatureHex), true);
});

test("auth verification fails closed for wrong key and tampered transcript", () => {
  const identity = generateIdentityKeyPair();
  const attacker = generateIdentityKeyPair();
  const params = authParams({ challengeId: 42, nonceHex: "11".repeat(AUTH_NONCE_BYTES) });
  const signatureHex = signAuthChallenge(identity.privateKey, params);
  assert.equal(verifyAuthResponse(attacker.publicKeyHex, params, signatureHex), false);
  // Every bound field matters, above all both ephemeral keys: substituting
  // either one (the man-in-the-middle move) invalidates the signature.
  for (const tampered of [
    { ...params, sessionId: SESSION_ID + 1 },
    { ...params, challengeId: 43 },
    { ...params, nonceHex: "22".repeat(AUTH_NONCE_BYTES) },
    { ...params, expiresInMs: 60000 },
    { ...params, signerFingerprintHex: PEER_FINGERPRINT, peerFingerprintHex: SIGNER_FINGERPRINT },
    { ...params, signerEphemeralPublicKeyHex: "ee".repeat(32) },
    { ...params, peerEphemeralPublicKeyHex: "ee".repeat(32) },
    {
      ...params,
      signerEphemeralPublicKeyHex: PEER_EPHEMERAL,
      peerEphemeralPublicKeyHex: SIGNER_EPHEMERAL,
    },
  ]) {
    assert.equal(verifyAuthResponse(identity.publicKeyHex, tampered, signatureHex), false);
  }
  // Malformed signatures are auth failures, not exceptions.
  for (const bad of ["", "ab", signatureHex.toUpperCase(), "zz".repeat(64), 1234, null]) {
    assert.equal(verifyAuthResponse(identity.publicKeyHex, params, bad), false);
  }
});

test("auth transcript parameters are validated strictly", () => {
  const base = authParams({ challengeId: 1 });
  for (const bad of [
    { ...base, sessionId: 0 },
    { ...base, challengeId: 0 },
    { ...base, nonceHex: "ab".repeat(31) },
    { ...base, nonceHex: base.nonceHex.toUpperCase() },
    { ...base, expiresInMs: 999 },
    { ...base, expiresInMs: 60001 },
    { ...base, signerFingerprintHex: "aa" },
    { ...base, peerFingerprintHex: SIGNER_FINGERPRINT },
    { ...base, signerEphemeralPublicKeyHex: "cc".repeat(31) },
    { ...base, peerEphemeralPublicKeyHex: SIGNER_EPHEMERAL },
    { ...base, extra: true },
  ]) {
    assertSessionError(() => buildAuthTranscript(bad), "ERR_SESSION_VALIDATION");
  }
  const identity = generateIdentityKeyPair();
  const ephemeral = generateEphemeralKeyPair();
  // Wrong key types must not be usable for identity signing.
  assertSessionError(
    () => signAuthChallenge(ephemeral.privateKey, base),
    "ERR_SESSION_VALIDATION",
  );
  assertSessionError(
    () => signAuthChallenge(identity.publicKey, base),
    "ERR_SESSION_VALIDATION",
  );
});

test("challenge and session id generation produce fresh in-range values", () => {
  const a = generateAuthChallenge();
  const b = generateAuthChallenge({ expiresInMs: 60000 });
  assert.match(a.nonceHex, /^[0-9a-f]{64}$/);
  assert.notEqual(a.nonceHex, b.nonceHex);
  assert.ok(a.challengeId >= 1 && a.challengeId <= 0xffffffff);
  assert.equal(a.expiresInMs, 30000);
  assert.equal(b.keyAlgorithm, "ed25519");
  assertSessionError(() => generateAuthChallenge({ expiresInMs: 999 }), "ERR_SESSION_VALIDATION");
  assertSessionError(() => generateAuthChallenge({ expiresInMs: 60001 }), "ERR_SESSION_VALIDATION");
  for (let i = 0; i < 64; i += 1) {
    const id = generateSessionId();
    assert.ok(Number.isInteger(id) && id >= 1 && id <= 0xffffffff);
  }
});

/* -------------------------------------------------------- pairing code */

test("pairing code agrees from both sides and binds every input", () => {
  const glassesIdentity = generateIdentityKeyPair();
  const phoneIdentity = generateIdentityKeyPair();
  const glassesEphemeral = generateEphemeralKeyPair();
  const phoneEphemeral = generateEphemeralKeyPair();
  const params = {
    glassesFingerprintHex: glassesIdentity.fingerprintHex,
    phoneFingerprintHex: phoneIdentity.fingerprintHex,
    glassesEphemeralPublicKeyHex: glassesEphemeral.publicKeyHex,
    phoneEphemeralPublicKeyHex: phoneEphemeral.publicKeyHex,
  };
  const code = derivePairingConfirmationCode(params);
  assert.match(code, new RegExp(`^\\d{${PAIRING_CODE_DIGITS}}$`));
  assert.equal(derivePairingConfirmationCode({ ...params }), code);
  assert.equal(pairingCodesMatch(code, code), true);
  assert.equal(pairingCodesMatch(code, "00000000" === code ? "00000001" : "00000000"), false);
  assert.equal(pairingCodesMatch(code, "123"), false);
  assert.equal(pairingCodesMatch(code, null), false);

  // Substituting any identity or ephemeral key changes the code: this is
  // what lets the owner detect a man-in-the-middle during pairing.
  const otherIdentity = generateIdentityKeyPair();
  const otherEphemeral = generateEphemeralKeyPair();
  for (const mutated of [
    { ...params, glassesFingerprintHex: otherIdentity.fingerprintHex },
    { ...params, phoneFingerprintHex: otherIdentity.fingerprintHex },
    { ...params, glassesEphemeralPublicKeyHex: otherEphemeral.publicKeyHex },
    { ...params, phoneEphemeralPublicKeyHex: otherEphemeral.publicKeyHex },
    // Swapping roles is a different pairing, not the same code.
    {
      glassesFingerprintHex: params.phoneFingerprintHex,
      phoneFingerprintHex: params.glassesFingerprintHex,
      glassesEphemeralPublicKeyHex: params.phoneEphemeralPublicKeyHex,
      phoneEphemeralPublicKeyHex: params.glassesEphemeralPublicKeyHex,
    },
  ]) {
    assert.notEqual(derivePairingConfirmationCode(mutated), code);
  }
  assertSessionError(
    () => derivePairingConfirmationCode({ ...params, glassesFingerprintHex: "ab" }),
    "ERR_SESSION_VALIDATION",
  );
});

/* ------------------------------------------------------------- ephemeral */

test("ephemeral keypair exports/imports raw X25519 public hex", () => {
  const ephemeral = generateEphemeralKeyPair();
  assert.equal(ephemeral.keyAlgorithm, "x25519");
  assert.match(ephemeral.publicKeyHex, /^[0-9a-f]{64}$/);
  assert.equal(exportEphemeralPublicKeyHex(ephemeral.publicKey), ephemeral.publicKeyHex);
  assert.equal(
    exportEphemeralPublicKeyHex(importEphemeralPublicKeyHex(ephemeral.publicKeyHex)),
    ephemeral.publicKeyHex,
  );
  assertSessionError(
    () => importEphemeralPublicKeyHex(ephemeral.publicKeyHex.toUpperCase()),
    "ERR_SESSION_VALIDATION",
  );
});

test("establishSession rejects mismatched, reflected, and low-order keys", () => {
  const glassesIdentity = generateIdentityKeyPair();
  const phoneIdentity = generateIdentityKeyPair();
  const local = generateEphemeralKeyPair();
  const peer = generateEphemeralKeyPair();
  const base = {
    role: "glasses",
    sessionId: SESSION_ID,
    localEphemeralPrivateKey: local.privateKey,
    localEphemeralPublicKeyHex: local.publicKeyHex,
    peerEphemeralPublicKeyHex: peer.publicKeyHex,
    localIdentityFingerprintHex: glassesIdentity.fingerprintHex,
    peerIdentityFingerprintHex: phoneIdentity.fingerprintHex,
  };
  // Claimed local public key does not match the private key.
  assertSessionError(
    () => establishSession({ ...base, localEphemeralPublicKeyHex: peer.publicKeyHex }),
    "ERR_SESSION_VALIDATION",
  );
  // Reflected ephemeral key.
  assertSessionError(
    () => establishSession({ ...base, peerEphemeralPublicKeyHex: local.publicKeyHex }),
    "ERR_SESSION_KEY_AGREEMENT",
  );
  // All-zero (low-order) peer public key.
  assertSessionError(
    () => establishSession({ ...base, peerEphemeralPublicKeyHex: "00".repeat(32) }),
    "ERR_SESSION_KEY_AGREEMENT",
  );
  // Same identity on both sides, bad role, zero session, raised frame cap.
  assertSessionError(
    () =>
      establishSession({
        ...base,
        peerIdentityFingerprintHex: glassesIdentity.fingerprintHex,
      }),
    "ERR_SESSION_VALIDATION",
  );
  assertSessionError(() => establishSession({ ...base, role: "watch" }), "ERR_SESSION_VALIDATION");
  assertSessionError(() => establishSession({ ...base, sessionId: 0 }), "ERR_SESSION_VALIDATION");
  assertSessionError(
    () =>
      establishSession({
        ...base,
        maxFramesPerDirection: MAX_SESSION_FRAMES_PER_DIRECTION + 1,
      }),
    "ERR_SESSION_VALIDATION",
  );
});

/* ------------------------------------------------------------ seal/open */

test("seal/open round-trips in both directions, including binary and maximum size", () => {
  const { glasses, phone } = makeSessionPair();
  assert.equal(glasses.sendDirection, "glasses_to_phone");
  assert.equal(glasses.receiveDirection, "phone_to_glasses");
  assert.equal(phone.sendDirection, "phone_to_glasses");
  assert.equal(phone.receiveDirection, "glasses_to_phone");

  const payloads = [
    Buffer.from('{"uptimeMs":1}', "utf8"),
    Buffer.from([0x00, 0xff, 0x10, 0x80, 0x7f]),
    Buffer.alloc(MAX_SEALED_PLAINTEXT_BYTES, 0x5a),
  ];
  for (const payload of payloads) {
    const sealed = sealWith(glasses, payload);
    assert.equal(sealed.version, 2);
    assert.equal(sealed.sessionId, SESSION_ID);
    assert.equal(sealed.direction, "glasses_to_phone");
    assert.equal(sealed.ciphertext.length, payload.length);
    assert.equal(sealed.authTag.length, 16);
    assert.deepEqual(openWith(phone, sealed), payload);
  }
  const reply = sealWith(phone, Buffer.from("answer", "utf8"));
  assert.deepEqual(openWith(glasses, reply), Buffer.from("answer", "utf8"));
  assert.equal(phone.highestReceivedSequence, payloads.length);
  glasses.close();
  phone.close();
});

test("send counter gives unique sequences and nonces for identical plaintext", () => {
  const { glasses, phone } = makeSessionPair();
  const plaintext = Buffer.from("same payload", "utf8");
  const sealed = [sealWith(glasses, plaintext), sealWith(glasses, plaintext), sealWith(glasses, plaintext)];
  assert.deepEqual(
    sealed.map((s) => s.sequence),
    [1, 2, 3],
  );
  assert.equal(glasses.nextSendSequence, 4);
  // Same plaintext, same key, different counter nonce => different output.
  assert.notDeepEqual(sealed[0].ciphertext, sealed[1].ciphertext);
  assert.notDeepEqual(sealed[0].authTag, sealed[1].authTag);
  assert.notDeepEqual(sealed[1].ciphertext, sealed[2].ciphertext);
  for (const item of sealed) assert.deepEqual(openWith(phone, item), plaintext);
  glasses.close();
  phone.close();
});

test("directional keys differ: same sequence/plaintext seals differently per direction", () => {
  const { glasses, phone } = makeSessionPair();
  const plaintext = Buffer.from("direction check", "utf8");
  const fromGlasses = sealWith(glasses, plaintext); // sequence 1, glasses_to_phone
  const fromPhone = sealWith(phone, plaintext); // sequence 1, phone_to_glasses
  assert.notDeepEqual(fromGlasses.ciphertext, fromPhone.ciphertext);
  assert.notDeepEqual(fromGlasses.authTag, fromPhone.authTag);
  assert.deepEqual(openWith(phone, fromGlasses), plaintext);
  assert.deepEqual(openWith(glasses, fromPhone), plaintext);
  glasses.close();
  phone.close();
});

test("AAD layout binds direction code and the exact outer header", () => {
  const header = headerBytes({ sequence: 9, payloadLength: 100 });
  const aad = buildSessionAad({ direction: "phone_to_glasses", headerBytes: header });
  const expected = Buffer.concat([
    Buffer.from("lensmate-session-frame-v2", "utf8"),
    Buffer.from([DIRECTION_CODES.phone_to_glasses]),
    Buffer.from(header),
  ]);
  assert.deepEqual(aad, expected);
  assertSessionError(
    () => buildSessionAad({ direction: "sideways", headerBytes: header }),
    "ERR_SESSION_VALIDATION",
  );
  // Malformed outer headers never reach the AEAD.
  for (const mutate of [
    (h) => { h[0] = 0; }, // magic
    (h) => { h[2] = 1; }, // version 1 downgrade
    (h) => { h[3] = MESSAGE_TYPES.heartbeat; }, // not sealed_frame
    (h) => { h[4] = 1; }, // outer flags
    (h) => { h[5] = 1; }, // reserved
  ]) {
    const bad = headerBytes({ sequence: 9, payloadLength: 100 });
    mutate(bad);
    assertSessionError(
      () => buildSessionAad({ direction: "phone_to_glasses", headerBytes: bad }),
      "ERR_SESSION_VALIDATION",
    );
  }
});

test("tampering with ciphertext, tag, or AAD-bound fields fails authentication", () => {
  const { glasses, phone } = makeSessionPair();
  const sealed = sealWith(glasses, Buffer.from("integrity", "utf8"));

  const badCiphertext = cloneSealed(sealed);
  badCiphertext.ciphertext[0] ^= 0x01;
  assertSessionError(() => openWith(phone, badCiphertext), "ERR_SESSION_AUTH_FAILED");

  const badTag = cloneSealed(sealed);
  badTag.authTag[0] ^= 0x01;
  assertSessionError(() => openWith(phone, badTag), "ERR_SESSION_AUTH_FAILED");

  // Tampering with the transmitted outer header (here: payload length,
  // with the envelope left genuine) breaks the AAD/header cross-check.
  assertSessionError(
    () => openWith(phone, cloneSealed(sealed), { payloadLength: sealed.ciphertext.length + 17 }),
    "ERR_SESSION_VALIDATION",
  );
  assertSessionError(
    () => openWith(phone, cloneSealed(sealed), { sequence: sealed.sequence + 1 }),
    "ERR_SESSION_VALIDATION",
  );

  // Renumbering the sequence changes nonce + AAD.
  assertSessionError(
    () => openWith(phone, cloneSealed(sealed, { sequence: sealed.sequence + 1 })),
    "ERR_SESSION_AUTH_FAILED",
  );
  // Rewriting the session to another value is caught before decryption...
  assertSessionError(
    () => openWith(phone, cloneSealed(sealed, { sessionId: SESSION_ID + 1 })),
    "ERR_SESSION_WRONG_SESSION",
  );
  // ...and reflecting it back to the sender is a direction error, while
  // flipping the direction field to slip past that check fails the tag.
  assertSessionError(() => openWith(glasses, cloneSealed(sealed)), "ERR_SESSION_WRONG_DIRECTION");
  assertSessionError(
    () => openWith(glasses, cloneSealed(sealed, { direction: "phone_to_glasses" })),
    "ERR_SESSION_AUTH_FAILED",
  );

  // None of the forgeries burned the sequence: the genuine frame opens.
  assert.equal(phone.highestReceivedSequence, 0);
  assert.deepEqual(openWith(phone, sealed), Buffer.from("integrity", "utf8"));
  glasses.close();
  phone.close();
});

test("replayed sealed payloads are rejected, out-of-order gaps fill once", () => {
  const { glasses, phone } = makeSessionPair();
  const first = sealWith(glasses, Buffer.from("one", "utf8"));
  const second = sealWith(glasses, Buffer.from("two", "utf8"));
  const third = sealWith(glasses, Buffer.from("three", "utf8"));

  assert.deepEqual(openWith(phone, first), Buffer.from("one", "utf8"));
  assert.throws(
    () => openWith(phone, cloneSealed(first)),
    (error) => error.code === "ERR_SESSION_REPLAY" && error.status === "replay",
  );
  // Out of order inside the window: 3 before 2 is accepted once each.
  assert.deepEqual(openWith(phone, third), Buffer.from("three", "utf8"));
  assert.deepEqual(openWith(phone, second), Buffer.from("two", "utf8"));
  assertSessionError(() => openWith(phone, cloneSealed(second)), "ERR_SESSION_REPLAY");
  assertSessionError(() => openWith(phone, cloneSealed(third)), "ERR_SESSION_REPLAY");
  glasses.close();
  phone.close();
});

test("a first frame that is not sequence 1 is rejected without burning state", () => {
  const { glasses, phone } = makeSessionPair();
  const first = sealWith(glasses, Buffer.from("one", "utf8"));
  const second = sealWith(glasses, Buffer.from("two", "utf8"));
  assert.throws(
    () => openWith(phone, cloneSealed(second)),
    (error) => error.code === "ERR_SESSION_REPLAY" && error.status === "bad_start",
  );
  // The same genuine frame is still acceptable once sequence 1 arrives.
  assert.deepEqual(openWith(phone, first), Buffer.from("one", "utf8"));
  assert.deepEqual(openWith(phone, second), Buffer.from("two", "utf8"));
  glasses.close();
  phone.close();
});

test("wrong-key, wrong-session, and wrong-identity sessions cannot open payloads", () => {
  const pair = makeSessionPair();
  const sealed = sealWith(pair.glasses, Buffer.from("secret payload", "utf8"));

  // A third party who did its own ephemeral exchange (different keys).
  const stranger = makeSessionPair();
  assertSessionError(() => openWith(stranger.phone, cloneSealed(sealed)), "ERR_SESSION_AUTH_FAILED");

  // Same ephemeral exchange but a different sessionId derives different
  // keys; rewriting the envelope sessionId does not help an attacker.
  const otherSession = makeSessionPair({ sessionId: SESSION_ID + 1 });
  assertSessionError(() => openWith(otherSession.phone, cloneSealed(sealed)), "ERR_SESSION_WRONG_SESSION");
  assertSessionError(
    () => openWith(otherSession.phone, cloneSealed(sealed, { sessionId: SESSION_ID + 1 })),
    "ERR_SESSION_AUTH_FAILED",
  );

  // Keys are bound to both identity fingerprints: a phone end that
  // believes the glasses identity is a different device derives other keys.
  const impostorIdentity = generateIdentityKeyPair();
  const phoneEphemeral = generateEphemeralKeyPair();
  const glassesEphemeral = generateEphemeralKeyPair();
  const realGlasses = establishSession({
    role: "glasses",
    sessionId: SESSION_ID,
    localEphemeralPrivateKey: glassesEphemeral.privateKey,
    localEphemeralPublicKeyHex: glassesEphemeral.publicKeyHex,
    peerEphemeralPublicKeyHex: phoneEphemeral.publicKeyHex,
    localIdentityFingerprintHex: pair.glassesIdentity.fingerprintHex,
    peerIdentityFingerprintHex: pair.phoneIdentity.fingerprintHex,
  });
  const confusedPhone = establishSession({
    role: "phone",
    sessionId: SESSION_ID,
    localEphemeralPrivateKey: phoneEphemeral.privateKey,
    localEphemeralPublicKeyHex: phoneEphemeral.publicKeyHex,
    peerEphemeralPublicKeyHex: glassesEphemeral.publicKeyHex,
    localIdentityFingerprintHex: pair.phoneIdentity.fingerprintHex,
    peerIdentityFingerprintHex: impostorIdentity.fingerprintHex,
  });
  assertSessionError(
    () => openWith(confusedPhone, sealWith(realGlasses, Buffer.from("bound", "utf8"))),
    "ERR_SESSION_AUTH_FAILED",
  );

  // The genuine peer still opens the original payload.
  assert.deepEqual(openWith(pair.phone, sealed), Buffer.from("secret payload", "utf8"));
  for (const session of [
    pair.glasses,
    pair.phone,
    stranger.glasses,
    stranger.phone,
    otherSession.glasses,
    otherSession.phone,
    realGlasses,
    confusedPhone,
  ]) {
    session.close();
  }
});

test("seal/open validate shapes and sizes strictly", () => {
  const { glasses, phone } = makeSessionPair();
  assertSessionError(() => sealWith(glasses, "not bytes"), "ERR_SESSION_VALIDATION");
  assertSessionError(
    () => sealWith(glasses, Buffer.alloc(MAX_SEALED_PLAINTEXT_BYTES + 1)),
    "ERR_SESSION_VALIDATION",
  );
  const sealed = sealWith(glasses, Buffer.from("shape", "utf8"));
  for (const bad of [
    null,
    { ...cloneSealed(sealed), extra: 1 },
    cloneSealed(sealed, { version: 1 }),
    cloneSealed(sealed, { sequence: 0 }),
    cloneSealed(sealed, { direction: "sideways" }),
    cloneSealed(sealed, { authTag: Buffer.alloc(15) }),
    cloneSealed(sealed, { ciphertext: "hex-is-not-bytes" }),
    cloneSealed(sealed, { ciphertext: Buffer.alloc(MAX_SEALED_PLAINTEXT_BYTES + 1) }),
  ]) {
    assertSessionError(() => openWith(phone, bad), "ERR_SESSION_VALIDATION");
  }
  assert.deepEqual(openWith(phone, sealed), Buffer.from("shape", "utf8"));
  glasses.close();
  phone.close();
});

test("frame cap fails closed on seal and open instead of reusing a nonce", () => {
  const { glasses, phone } = makeSessionPair({ maxFramesPerDirection: 2 });
  const first = sealWith(glasses, Buffer.from("1", "utf8"));
  const second = sealWith(glasses, Buffer.from("2", "utf8"));
  assertSessionError(() => sealWith(glasses, Buffer.from("3", "utf8")), "ERR_SESSION_EXHAUSTED");
  assert.equal(glasses.nextSendSequence, 3); // counter did not wrap or reset
  assert.deepEqual(openWith(phone, first), Buffer.from("1", "utf8"));
  assert.deepEqual(openWith(phone, second), Buffer.from("2", "utf8"));
  glasses.close();
  phone.close();

  // A receiver with a lower cap rejects over-cap sequences outright.
  const sender = makeSessionPair();
  const cappedReceiverPair = makeSessionPair({ maxFramesPerDirection: 1 });
  const overCap = cloneSealed(sealWith(sender.glasses, Buffer.from("x", "utf8")), { sequence: 2 });
  assertSessionError(() => openWith(cappedReceiverPair.phone, overCap), "ERR_SESSION_EXHAUSTED");
  sender.glasses.close();
  sender.phone.close();
  cappedReceiverPair.glasses.close();
  cappedReceiverPair.phone.close();
});

test("close() zeroizes session state, is idempotent, and blocks further use", () => {
  const { glasses, phone } = makeSessionPair();
  const sealed = sealWith(glasses, Buffer.from("before close", "utf8"));
  phone.close();
  assert.equal(phone.closed, true);
  phone.close(); // idempotent
  assertSessionError(() => openWith(phone, sealed), "ERR_SESSION_CLOSED");
  assertSessionError(() => sealWith(phone, Buffer.from("x", "utf8")), "ERR_SESSION_CLOSED");
  glasses.close();
  assertSessionError(() => sealWith(glasses, Buffer.from("x", "utf8")), "ERR_SESSION_CLOSED");

  const buffer = Buffer.from([1, 2, 3, 4]);
  assert.equal(zeroize(buffer), buffer);
  assert.deepEqual(buffer, Buffer.alloc(4));
  assertSessionError(() => zeroize("not bytes"), "ERR_SESSION_VALIDATION");
});

/* ------------------------------------------------------------- handshake */

/** Two handshakes (glasses + phone) with paired identities. */
function makeHandshakes() {
  const glassesIdentity = generateIdentityKeyPair();
  const phoneIdentity = generateIdentityKeyPair();
  const glassesHandshake = beginSessionHandshake({
    role: "glasses",
    sessionId: SESSION_ID,
    localIdentityPrivateKey: glassesIdentity.privateKey,
    peerIdentityPublicKeyHex: phoneIdentity.publicKeyHex,
    peerIdentityFingerprintHex: phoneIdentity.fingerprintHex,
  });
  const phoneHandshake = beginSessionHandshake({
    role: "phone",
    sessionId: SESSION_ID,
    localIdentityPrivateKey: phoneIdentity.privateKey,
    peerIdentityPublicKeyHex: glassesIdentity.publicKeyHex,
  });
  return { glassesIdentity, phoneIdentity, glassesHandshake, phoneHandshake };
}

/**
 * Run mutual auth at payload level: phone challenges, glasses responds and
 * challenges, phone verifies and responds, glasses verifies. Returns the
 * exchanged payloads.
 */
function runMutualAuth(glassesHandshake, phoneHandshake) {
  const phoneChallenge = phoneHandshake.createChallenge();
  const glassesResponse = glassesHandshake.respondToChallenge(phoneChallenge);
  const glassesChallenge = glassesHandshake.createChallenge();
  phoneHandshake.verifyResponse(glassesResponse);
  const phoneResponse = phoneHandshake.respondToChallenge(glassesChallenge);
  glassesHandshake.verifyResponse(phoneResponse);
  return { phoneChallenge, glassesResponse, glassesChallenge, phoneResponse };
}

test("handshake: mutual signed-ephemeral auth, then sessions seal/open both ways", () => {
  const { glassesIdentity, phoneIdentity, glassesHandshake, phoneHandshake } =
    makeHandshakes();
  assert.match(glassesHandshake.ephemeralPublicKeyHex, /^[0-9a-f]{64}$/);
  assert.notEqual(
    glassesHandshake.ephemeralPublicKeyHex,
    phoneHandshake.ephemeralPublicKeyHex,
  );
  // Private keys are never exposed on the handshake object.
  assert.equal(glassesHandshake.privateKey, undefined);
  assert.deepEqual(Object.keys(glassesHandshake), []);

  // Pairing codes agree once each side has seen the peer ephemeral key.
  const glassesCode = glassesHandshake.pairingConfirmationCode(
    phoneHandshake.ephemeralPublicKeyHex,
  );
  const phoneCode = phoneHandshake.pairingConfirmationCode(
    glassesHandshake.ephemeralPublicKeyHex,
  );
  assert.equal(pairingCodesMatch(glassesCode, phoneCode), true);
  assert.equal(
    glassesCode,
    derivePairingConfirmationCode({
      glassesFingerprintHex: glassesIdentity.fingerprintHex,
      phoneFingerprintHex: phoneIdentity.fingerprintHex,
      glassesEphemeralPublicKeyHex: glassesHandshake.ephemeralPublicKeyHex,
      phoneEphemeralPublicKeyHex: phoneHandshake.ephemeralPublicKeyHex,
    }),
  );

  const { phoneChallenge, glassesResponse } = runMutualAuth(
    glassesHandshake,
    phoneHandshake,
  );
  // Auth payloads carry the ephemeral keys the signatures bind.
  assert.equal(phoneChallenge.ephemeralPublicKeyHex, phoneHandshake.ephemeralPublicKeyHex);
  assert.equal(phoneChallenge.ephemeralKeyAlgorithm, "x25519");
  assert.equal(phoneChallenge.keyAlgorithm, "ed25519");
  assert.equal(glassesResponse.ephemeralPublicKeyHex, glassesHandshake.ephemeralPublicKeyHex);
  assert.equal(glassesHandshake.peerAuthenticated, true);
  assert.equal(phoneHandshake.peerAuthenticated, true);
  assert.equal(glassesHandshake.responded, true);
  assert.equal(phoneHandshake.responded, true);

  const glasses = glassesHandshake.complete();
  const phone = phoneHandshake.complete();
  assert.equal(glassesHandshake.state, "completed");
  assert.deepEqual(
    openWith(phone, sealWith(glasses, Buffer.from("hello phone", "utf8"))),
    Buffer.from("hello phone", "utf8"),
  );
  assert.deepEqual(
    openWith(glasses, sealWith(phone, Buffer.from("hello glasses", "utf8"))),
    Buffer.from("hello glasses", "utf8"),
  );
  glasses.close();
  phone.close();
});

test("handshake refuses to derive keys before mutual auth completes", () => {
  // Neither direction done.
  const a = makeHandshakes();
  assertSessionError(() => a.glassesHandshake.complete(), "ERR_SESSION_STATE");
  assert.equal(a.glassesHandshake.state, "aborted");

  // Only responded, peer not yet authenticated.
  const b = makeHandshakes();
  const challenge = b.phoneHandshake.createChallenge();
  b.glassesHandshake.respondToChallenge(challenge);
  assertSessionError(() => b.glassesHandshake.complete(), "ERR_SESSION_STATE");
  assert.equal(b.glassesHandshake.state, "aborted");
  b.phoneHandshake.abort();

  // Only authenticated the peer, never answered its challenge.
  const c = makeHandshakes();
  const phoneChallenge = c.phoneHandshake.createChallenge();
  const glassesResponse = c.glassesHandshake.respondToChallenge(phoneChallenge);
  c.phoneHandshake.verifyResponse(glassesResponse);
  assert.equal(c.phoneHandshake.peerAuthenticated, true);
  assertSessionError(() => c.phoneHandshake.complete(), "ERR_SESSION_STATE");
  c.glassesHandshake.abort();
});

test("handshake rejects substituted ephemeral keys and forged signatures", () => {
  // Attacker swaps the responder ephemeral key in transit: the signature
  // no longer covers the presented key, verification fails, attempt dies.
  const a = makeHandshakes();
  const attackerEphemeral = generateEphemeralKeyPair();
  const challenge = a.phoneHandshake.createChallenge();
  const response = a.glassesHandshake.respondToChallenge(challenge);
  assertSessionError(
    () =>
      a.phoneHandshake.verifyResponse({
        ...response,
        ephemeralPublicKeyHex: attackerEphemeral.publicKeyHex,
      }),
    "ERR_SESSION_AUTH_FAILED",
  );
  assert.equal(a.phoneHandshake.state, "aborted");
  a.glassesHandshake.abort();

  // Attacker swaps the challenger ephemeral key: the responder signs over
  // the attacker's key, so the real challenger's verification (over its
  // own ephemeral key) fails.
  const b = makeHandshakes();
  const realChallenge = b.phoneHandshake.createChallenge();
  const forgedChallenge = {
    ...realChallenge,
    ephemeralPublicKeyHex: attackerEphemeral.publicKeyHex,
  };
  const forgedResponse = b.glassesHandshake.respondToChallenge(forgedChallenge);
  assertSessionError(
    () => b.phoneHandshake.verifyResponse(forgedResponse),
    "ERR_SESSION_AUTH_FAILED",
  );
  assert.equal(b.phoneHandshake.state, "aborted");
  b.glassesHandshake.abort();

  // A response signed by an unpaired identity fails even with genuine
  // ephemeral keys.
  const c = makeHandshakes();
  const stranger = generateIdentityKeyPair();
  const cChallenge = c.phoneHandshake.createChallenge();
  const genuine = c.glassesHandshake.respondToChallenge(cChallenge);
  const forgedSignature = signAuthChallenge(stranger.privateKey, {
    sessionId: SESSION_ID,
    challengeId: cChallenge.challengeId,
    nonceHex: cChallenge.nonceHex,
    expiresInMs: cChallenge.expiresInMs,
    signerFingerprintHex: c.glassesIdentity.fingerprintHex,
    peerFingerprintHex: c.phoneIdentity.fingerprintHex,
    signerEphemeralPublicKeyHex: genuine.ephemeralPublicKeyHex,
    peerEphemeralPublicKeyHex: cChallenge.ephemeralPublicKeyHex,
  });
  assertSessionError(
    () => c.phoneHandshake.verifyResponse({ ...genuine, signatureHex: forgedSignature }),
    "ERR_SESSION_AUTH_FAILED",
  );
  c.glassesHandshake.abort();
});

test("handshake challenges and responses are single-use and reflection-proof", () => {
  const { glassesHandshake, phoneHandshake } = makeHandshakes();
  const challenge = phoneHandshake.createChallenge();
  // Second outstanding challenge is refused.
  assertSessionError(() => phoneHandshake.createChallenge(), "ERR_SESSION_STATE");
  const response = glassesHandshake.respondToChallenge(challenge);
  // Replaying the same challenge to the responder aborts its attempt.
  assertSessionError(
    () => glassesHandshake.respondToChallenge(challenge),
    "ERR_SESSION_AUTH_FAILED",
  );
  assert.equal(glassesHandshake.state, "aborted");
  phoneHandshake.verifyResponse(response);
  // Replaying the response: no outstanding challenge remains.
  assertSessionError(() => phoneHandshake.verifyResponse(response), "ERR_SESSION_STATE");
  phoneHandshake.abort();

  // Reflecting a side's own challenge back at it aborts the attempt.
  const reflected = makeHandshakes();
  const own = reflected.glassesHandshake.createChallenge();
  assertSessionError(
    () => reflected.glassesHandshake.respondToChallenge(own),
    "ERR_SESSION_AUTH_FAILED",
  );
  assert.equal(reflected.glassesHandshake.state, "aborted");
  reflected.phoneHandshake.abort();
});

test("handshake pins the peer ephemeral key across pairing code and auth", () => {
  const { glassesHandshake, phoneHandshake } = makeHandshakes();
  const peerA = generateEphemeralKeyPair();
  glassesHandshake.pairingConfirmationCode(peerA.publicKeyHex);
  // A challenge carrying a different ephemeral key than the compared one
  // aborts instead of silently switching keys.
  const challenge = phoneHandshake.createChallenge();
  assertSessionError(
    () => glassesHandshake.respondToChallenge(challenge),
    "ERR_SESSION_STATE",
  );
  assert.equal(glassesHandshake.state, "aborted");
  phoneHandshake.abort();

  // Completing twice is refused; aborting blocks completion.
  const done = makeHandshakes();
  runMutualAuth(done.glassesHandshake, done.phoneHandshake);
  const session = done.glassesHandshake.complete();
  assertSessionError(() => done.glassesHandshake.complete(), "ERR_SESSION_STATE");
  assertSessionError(
    () => done.glassesHandshake.createChallenge(),
    "ERR_SESSION_STATE",
  );
  session.close();
  done.phoneHandshake.abort();

  const aborted = makeHandshakes();
  aborted.glassesHandshake.abort();
  aborted.glassesHandshake.abort(); // idempotent
  assert.equal(aborted.glassesHandshake.state, "aborted");
  assertSessionError(() => aborted.glassesHandshake.complete(), "ERR_SESSION_STATE");
  aborted.phoneHandshake.abort();
});

test("beginSessionHandshake validates role, session, and identity binding", () => {
  const identity = generateIdentityKeyPair();
  const other = generateIdentityKeyPair();
  const base = {
    role: "phone",
    sessionId: SESSION_ID,
    localIdentityPrivateKey: identity.privateKey,
    peerIdentityPublicKeyHex: other.publicKeyHex,
  };
  const handshake = beginSessionHandshake(base);
  handshake.abort();
  assertSessionError(
    () =>
      beginSessionHandshake({ ...base, peerIdentityPublicKeyHex: identity.publicKeyHex }),
    "ERR_SESSION_VALIDATION",
  );
  // Claimed peer fingerprint that does not match the peer public key.
  assertSessionError(
    () =>
      beginSessionHandshake({
        ...base,
        peerIdentityFingerprintHex: identity.fingerprintHex,
      }),
    "ERR_SESSION_VALIDATION",
  );
  assertSessionError(() => beginSessionHandshake({ ...base, role: "server" }), "ERR_SESSION_VALIDATION");
  assertSessionError(() => beginSessionHandshake({ ...base, sessionId: 0 }), "ERR_SESSION_VALIDATION");
  assertSessionError(
    () => beginSessionHandshake({ ...base, peerIdentityPublicKeyHex: "ab" }),
    "ERR_SESSION_VALIDATION",
  );
  assertSessionError(
    () => beginSessionHandshake({ ...base, localIdentityPrivateKey: identity.publicKey }),
    "ERR_SESSION_VALIDATION",
  );
});

test("constants.json crypto section matches session constants", async () => {
  const { readFileSync } = await import("node:fs");
  const constants = JSON.parse(
    readFileSync(new URL("../constants.json", import.meta.url), "utf8"),
  );
  assert.equal(constants.protocolVersion, 2);
  assert.equal(constants.crypto.identityKeyAlgorithm, "ed25519");
  assert.equal(constants.crypto.ephemeralKeyAlgorithm, "x25519");
  assert.equal(constants.crypto.aeadAlgorithm, "aes-256-gcm");
  assert.equal(constants.crypto.maxSessionFramesPerDirection, MAX_SESSION_FRAMES_PER_DIRECTION);
  assert.equal(constants.crypto.gcmTagBytes, 16);
  assert.equal(constants.crypto.ephemeralPublicKeyBytes, 32);
  assert.equal(constants.crypto.signatureBytes, 64);
});

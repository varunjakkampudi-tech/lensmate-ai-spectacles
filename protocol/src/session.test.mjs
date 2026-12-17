import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import {
  AUTH_DOMAIN,
  AUTH_NONCE_BYTES,
  DIRECTION_CODES,
  MAX_SEALED_PLAINTEXT_BYTES,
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
const DEVICE_ID = "glasses-test-01";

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

test("auth transcript is exactly the README domain-separated layout", () => {
  const nonceHex = "ab".repeat(AUTH_NONCE_BYTES);
  const transcript = buildAuthTranscript({
    sessionId: SESSION_ID,
    challengeId: 7,
    nonceHex,
    deviceId: DEVICE_ID,
  });
  const expected = Buffer.concat([
    Buffer.from("lensmate-auth-v1", "utf8"),
    Buffer.from([0x01, 0x02, 0x03, 0x04]), // sessionId u32 BE
    Buffer.from([0x00, 0x00, 0x00, 0x07]), // challengeId u32 BE
    Buffer.from(nonceHex, "hex"),
    Buffer.from(DEVICE_ID, "utf8"),
  ]);
  assert.deepEqual(transcript, expected);
  assert.equal(AUTH_DOMAIN, "lensmate-auth-v1");
});

test("auth sign/verify round-trips via KeyObject and via public hex", () => {
  const identity = generateIdentityKeyPair();
  const challenge = generateAuthChallenge();
  const params = {
    sessionId: SESSION_ID,
    challengeId: challenge.challengeId,
    nonceHex: challenge.nonceHex,
    deviceId: DEVICE_ID,
  };
  const signatureHex = signAuthChallenge(identity.privateKey, params);
  assert.match(signatureHex, /^[0-9a-f]{128}$/);
  assert.equal(verifyAuthResponse(identity.publicKey, params, signatureHex), true);
  assert.equal(verifyAuthResponse(identity.publicKeyHex, params, signatureHex), true);
});

test("auth verification fails closed for wrong key and tampered transcript", () => {
  const identity = generateIdentityKeyPair();
  const attacker = generateIdentityKeyPair();
  const params = {
    sessionId: SESSION_ID,
    challengeId: 42,
    nonceHex: "11".repeat(AUTH_NONCE_BYTES),
    deviceId: DEVICE_ID,
  };
  const signatureHex = signAuthChallenge(identity.privateKey, params);
  assert.equal(verifyAuthResponse(attacker.publicKeyHex, params, signatureHex), false);
  for (const tampered of [
    { ...params, sessionId: SESSION_ID + 1 },
    { ...params, challengeId: 43 },
    { ...params, nonceHex: "22".repeat(AUTH_NONCE_BYTES) },
    { ...params, deviceId: "glasses-test-02" },
  ]) {
    assert.equal(verifyAuthResponse(identity.publicKeyHex, tampered, signatureHex), false);
  }
  // Malformed signatures are auth failures, not exceptions.
  for (const bad of ["", "ab", signatureHex.toUpperCase(), "zz".repeat(64), 1234, null]) {
    assert.equal(verifyAuthResponse(identity.publicKeyHex, params, bad), false);
  }
});

test("auth transcript parameters are validated strictly", () => {
  const base = {
    sessionId: SESSION_ID,
    challengeId: 1,
    nonceHex: "ab".repeat(AUTH_NONCE_BYTES),
    deviceId: DEVICE_ID,
  };
  for (const bad of [
    { ...base, sessionId: 0 },
    { ...base, challengeId: 0 },
    { ...base, nonceHex: "ab".repeat(31) },
    { ...base, nonceHex: base.nonceHex.toUpperCase() },
    { ...base, deviceId: "short" },
    { ...base, deviceId: "has space in it" },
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

test("seal/open round-trips in both directions, including binary and empty", () => {
  const { glasses, phone } = makeSessionPair();
  assert.equal(glasses.sendDirection, "glasses_to_phone");
  assert.equal(glasses.receiveDirection, "phone_to_glasses");
  assert.equal(phone.sendDirection, "phone_to_glasses");
  assert.equal(phone.receiveDirection, "glasses_to_phone");

  const payloads = [
    Buffer.from('{"uptimeMs":1}', "utf8"),
    Buffer.from([0x00, 0xff, 0x10, 0x80, 0x7f]),
    Buffer.alloc(0),
    Buffer.alloc(MAX_SEALED_PLAINTEXT_BYTES, 0x5a),
  ];
  for (const payload of payloads) {
    const sealed = glasses.seal(payload);
    assert.equal(sealed.version, 1);
    assert.equal(sealed.sessionId, SESSION_ID);
    assert.equal(sealed.direction, "glasses_to_phone");
    assert.equal(sealed.ciphertext.length, payload.length);
    assert.equal(sealed.authTag.length, 16);
    assert.deepEqual(phone.open(sealed), payload);
  }
  const reply = phone.seal(Buffer.from("answer", "utf8"));
  assert.deepEqual(glasses.open(reply), Buffer.from("answer", "utf8"));
  assert.equal(phone.highestReceivedSequence, payloads.length);
  glasses.close();
  phone.close();
});

test("send counter gives unique sequences and nonces for identical plaintext", () => {
  const { glasses, phone } = makeSessionPair();
  const plaintext = Buffer.from("same payload", "utf8");
  const sealed = [glasses.seal(plaintext), glasses.seal(plaintext), glasses.seal(plaintext)];
  assert.deepEqual(
    sealed.map((s) => s.sequence),
    [1, 2, 3],
  );
  assert.equal(glasses.nextSendSequence, 4);
  // Same plaintext, same key, different counter nonce => different output.
  assert.notDeepEqual(sealed[0].ciphertext, sealed[1].ciphertext);
  assert.notDeepEqual(sealed[0].authTag, sealed[1].authTag);
  assert.notDeepEqual(sealed[1].ciphertext, sealed[2].ciphertext);
  for (const item of sealed) assert.deepEqual(phone.open(item), plaintext);
  glasses.close();
  phone.close();
});

test("directional keys differ: same sequence/plaintext seals differently per direction", () => {
  const { glasses, phone } = makeSessionPair();
  const plaintext = Buffer.from("direction check", "utf8");
  const fromGlasses = glasses.seal(plaintext); // sequence 1, glasses_to_phone
  const fromPhone = phone.seal(plaintext); // sequence 1, phone_to_glasses
  assert.notDeepEqual(fromGlasses.ciphertext, fromPhone.ciphertext);
  assert.notDeepEqual(fromGlasses.authTag, fromPhone.authTag);
  assert.deepEqual(phone.open(fromGlasses), plaintext);
  assert.deepEqual(glasses.open(fromPhone), plaintext);
  glasses.close();
  phone.close();
});

test("AAD layout binds session, direction code, and sequence exactly", () => {
  const aad = buildSessionAad({
    sessionId: SESSION_ID,
    direction: "phone_to_glasses",
    sequence: 9,
  });
  const expected = Buffer.concat([
    Buffer.from("lensmate-session-frame-v1", "utf8"),
    Buffer.from([0x01, 0x02, 0x03, 0x04]),
    Buffer.from([DIRECTION_CODES.phone_to_glasses]),
    Buffer.from([0x00, 0x00, 0x00, 0x09]),
  ]);
  assert.deepEqual(aad, expected);
  assertSessionError(
    () => buildSessionAad({ sessionId: SESSION_ID, direction: "sideways", sequence: 1 }),
    "ERR_SESSION_VALIDATION",
  );
});

test("tampering with ciphertext, tag, or AAD-bound fields fails authentication", () => {
  const { glasses, phone } = makeSessionPair();
  const sealed = glasses.seal(Buffer.from("integrity", "utf8"));

  const badCiphertext = cloneSealed(sealed);
  badCiphertext.ciphertext[0] ^= 0x01;
  assertSessionError(() => phone.open(badCiphertext), "ERR_SESSION_AUTH_FAILED");

  const badTag = cloneSealed(sealed);
  badTag.authTag[0] ^= 0x01;
  assertSessionError(() => phone.open(badTag), "ERR_SESSION_AUTH_FAILED");

  // Renumbering the sequence changes nonce + AAD.
  assertSessionError(
    () => phone.open(cloneSealed(sealed, { sequence: sealed.sequence + 1 })),
    "ERR_SESSION_AUTH_FAILED",
  );
  // Rewriting the session to another value is caught before decryption...
  assertSessionError(
    () => phone.open(cloneSealed(sealed, { sessionId: SESSION_ID + 1 })),
    "ERR_SESSION_WRONG_SESSION",
  );
  // ...and reflecting it back to the sender is a direction error, while
  // flipping the direction field to slip past that check fails the tag.
  assertSessionError(() => glasses.open(cloneSealed(sealed)), "ERR_SESSION_WRONG_DIRECTION");
  assertSessionError(
    () => glasses.open(cloneSealed(sealed, { direction: "phone_to_glasses" })),
    "ERR_SESSION_AUTH_FAILED",
  );

  // None of the forgeries burned the sequence: the genuine frame opens.
  assert.equal(phone.highestReceivedSequence, 0);
  assert.deepEqual(phone.open(sealed), Buffer.from("integrity", "utf8"));
  glasses.close();
  phone.close();
});

test("replayed sealed payloads are rejected, out-of-order gaps fill once", () => {
  const { glasses, phone } = makeSessionPair();
  const first = glasses.seal(Buffer.from("one", "utf8"));
  const second = glasses.seal(Buffer.from("two", "utf8"));
  const third = glasses.seal(Buffer.from("three", "utf8"));

  assert.deepEqual(phone.open(first), Buffer.from("one", "utf8"));
  assert.throws(
    () => phone.open(cloneSealed(first)),
    (error) => error.code === "ERR_SESSION_REPLAY" && error.status === "replay",
  );
  // Out of order inside the window: 3 before 2 is accepted once each.
  assert.deepEqual(phone.open(third), Buffer.from("three", "utf8"));
  assert.deepEqual(phone.open(second), Buffer.from("two", "utf8"));
  assertSessionError(() => phone.open(cloneSealed(second)), "ERR_SESSION_REPLAY");
  assertSessionError(() => phone.open(cloneSealed(third)), "ERR_SESSION_REPLAY");
  glasses.close();
  phone.close();
});

test("a first frame that is not sequence 1 is rejected without burning state", () => {
  const { glasses, phone } = makeSessionPair();
  const first = glasses.seal(Buffer.from("one", "utf8"));
  const second = glasses.seal(Buffer.from("two", "utf8"));
  assert.throws(
    () => phone.open(cloneSealed(second)),
    (error) => error.code === "ERR_SESSION_REPLAY" && error.status === "bad_start",
  );
  // The same genuine frame is still acceptable once sequence 1 arrives.
  assert.deepEqual(phone.open(first), Buffer.from("one", "utf8"));
  assert.deepEqual(phone.open(second), Buffer.from("two", "utf8"));
  glasses.close();
  phone.close();
});

test("wrong-key, wrong-session, and wrong-identity sessions cannot open payloads", () => {
  const pair = makeSessionPair();
  const sealed = pair.glasses.seal(Buffer.from("secret payload", "utf8"));

  // A third party who did its own ephemeral exchange (different keys).
  const stranger = makeSessionPair();
  assertSessionError(() => stranger.phone.open(cloneSealed(sealed)), "ERR_SESSION_AUTH_FAILED");

  // Same ephemeral exchange but a different sessionId derives different
  // keys; rewriting the envelope sessionId does not help an attacker.
  const otherSession = makeSessionPair({ sessionId: SESSION_ID + 1 });
  assertSessionError(() => otherSession.phone.open(cloneSealed(sealed)), "ERR_SESSION_WRONG_SESSION");
  assertSessionError(
    () => otherSession.phone.open(cloneSealed(sealed, { sessionId: SESSION_ID + 1 })),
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
    () => confusedPhone.open(realGlasses.seal(Buffer.from("bound", "utf8"))),
    "ERR_SESSION_AUTH_FAILED",
  );

  // The genuine peer still opens the original payload.
  assert.deepEqual(pair.phone.open(sealed), Buffer.from("secret payload", "utf8"));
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
  assertSessionError(() => glasses.seal("not bytes"), "ERR_SESSION_VALIDATION");
  assertSessionError(
    () => glasses.seal(Buffer.alloc(MAX_SEALED_PLAINTEXT_BYTES + 1)),
    "ERR_SESSION_VALIDATION",
  );
  const sealed = glasses.seal(Buffer.from("shape", "utf8"));
  for (const bad of [
    null,
    { ...cloneSealed(sealed), extra: 1 },
    cloneSealed(sealed, { version: 2 }),
    cloneSealed(sealed, { sequence: 0 }),
    cloneSealed(sealed, { direction: "sideways" }),
    cloneSealed(sealed, { authTag: Buffer.alloc(15) }),
    cloneSealed(sealed, { ciphertext: "hex-is-not-bytes" }),
    cloneSealed(sealed, { ciphertext: Buffer.alloc(MAX_SEALED_PLAINTEXT_BYTES + 1) }),
  ]) {
    assertSessionError(() => phone.open(bad), "ERR_SESSION_VALIDATION");
  }
  assert.deepEqual(phone.open(sealed), Buffer.from("shape", "utf8"));
  glasses.close();
  phone.close();
});

test("frame cap fails closed on seal and open instead of reusing a nonce", () => {
  const { glasses, phone } = makeSessionPair({ maxFramesPerDirection: 2 });
  const first = glasses.seal(Buffer.from("1", "utf8"));
  const second = glasses.seal(Buffer.from("2", "utf8"));
  assertSessionError(() => glasses.seal(Buffer.from("3", "utf8")), "ERR_SESSION_EXHAUSTED");
  assert.equal(glasses.nextSendSequence, 3); // counter did not wrap or reset
  assert.deepEqual(phone.open(first), Buffer.from("1", "utf8"));
  assert.deepEqual(phone.open(second), Buffer.from("2", "utf8"));
  glasses.close();
  phone.close();

  // A receiver with a lower cap rejects over-cap sequences outright.
  const sender = makeSessionPair();
  const cappedReceiverPair = makeSessionPair({ maxFramesPerDirection: 1 });
  const overCap = cloneSealed(sender.glasses.seal(Buffer.from("x", "utf8")), { sequence: 2 });
  assertSessionError(() => cappedReceiverPair.phone.open(overCap), "ERR_SESSION_EXHAUSTED");
  sender.glasses.close();
  sender.phone.close();
  cappedReceiverPair.glasses.close();
  cappedReceiverPair.phone.close();
});

test("close() zeroizes session state, is idempotent, and blocks further use", () => {
  const { glasses, phone } = makeSessionPair();
  const sealed = glasses.seal(Buffer.from("before close", "utf8"));
  phone.close();
  assert.equal(phone.closed, true);
  phone.close(); // idempotent
  assertSessionError(() => phone.open(sealed), "ERR_SESSION_CLOSED");
  assertSessionError(() => phone.seal(Buffer.from("x", "utf8")), "ERR_SESSION_CLOSED");
  glasses.close();
  assertSessionError(() => glasses.seal(Buffer.from("x", "utf8")), "ERR_SESSION_CLOSED");

  const buffer = Buffer.from([1, 2, 3, 4]);
  assert.equal(zeroize(buffer), buffer);
  assert.deepEqual(buffer, Buffer.alloc(4));
  assertSessionError(() => zeroize("not bytes"), "ERR_SESSION_VALIDATION");
});

/* ------------------------------------------------------------- handshake */

test("handshake: pairing codes match, then sessions seal/open both ways", () => {
  const glassesIdentity = generateIdentityKeyPair();
  const phoneIdentity = generateIdentityKeyPair();
  const glassesHandshake = beginSessionHandshake({
    role: "glasses",
    sessionId: SESSION_ID,
    localIdentityFingerprintHex: glassesIdentity.fingerprintHex,
    peerIdentityFingerprintHex: phoneIdentity.fingerprintHex,
  });
  const phoneHandshake = beginSessionHandshake({
    role: "phone",
    sessionId: SESSION_ID,
    localIdentityFingerprintHex: phoneIdentity.fingerprintHex,
    peerIdentityFingerprintHex: glassesIdentity.fingerprintHex,
  });
  assert.match(glassesHandshake.ephemeralPublicKeyHex, /^[0-9a-f]{64}$/);
  assert.notEqual(
    glassesHandshake.ephemeralPublicKeyHex,
    phoneHandshake.ephemeralPublicKeyHex,
  );
  // The ephemeral private key is never exposed on the handshake object.
  assert.equal(glassesHandshake.privateKey, undefined);
  assert.deepEqual(Object.keys(glassesHandshake), []);

  const glassesCode = glassesHandshake.pairingConfirmationCode(
    phoneHandshake.ephemeralPublicKeyHex,
  );
  const phoneCode = phoneHandshake.pairingConfirmationCode(
    glassesHandshake.ephemeralPublicKeyHex,
  );
  assert.equal(pairingCodesMatch(glassesCode, phoneCode), true);
  // And it equals the standalone derivation over the same public values.
  assert.equal(
    glassesCode,
    derivePairingConfirmationCode({
      glassesFingerprintHex: glassesIdentity.fingerprintHex,
      phoneFingerprintHex: phoneIdentity.fingerprintHex,
      glassesEphemeralPublicKeyHex: glassesHandshake.ephemeralPublicKeyHex,
      phoneEphemeralPublicKeyHex: phoneHandshake.ephemeralPublicKeyHex,
    }),
  );

  const glasses = glassesHandshake.complete(phoneHandshake.ephemeralPublicKeyHex);
  const phone = phoneHandshake.complete(glassesHandshake.ephemeralPublicKeyHex);
  assert.equal(glassesHandshake.state, "completed");
  assert.deepEqual(
    phone.open(glasses.seal(Buffer.from("hello phone", "utf8"))),
    Buffer.from("hello phone", "utf8"),
  );
  assert.deepEqual(
    glasses.open(phone.seal(Buffer.from("hello glasses", "utf8"))),
    Buffer.from("hello glasses", "utf8"),
  );
  glasses.close();
  phone.close();
});

test("handshake is single-use and bound to the compared peer ephemeral key", () => {
  const glassesIdentity = generateIdentityKeyPair();
  const phoneIdentity = generateIdentityKeyPair();
  const begin = () =>
    beginSessionHandshake({
      role: "glasses",
      sessionId: SESSION_ID,
      localIdentityFingerprintHex: glassesIdentity.fingerprintHex,
      peerIdentityFingerprintHex: phoneIdentity.fingerprintHex,
    });
  const peerA = generateEphemeralKeyPair();
  const peerB = generateEphemeralKeyPair();

  // Peer key swapped after the owner compared the code: refused, and the
  // attempt is consumed (fresh ephemeral keys are required to retry).
  const swapped = begin();
  swapped.pairingConfirmationCode(peerA.publicKeyHex);
  assertSessionError(
    () => swapped.pairingConfirmationCode(peerB.publicKeyHex),
    "ERR_SESSION_STATE",
  );
  assertSessionError(() => swapped.complete(peerB.publicKeyHex), "ERR_SESSION_STATE");
  assert.equal(swapped.state, "aborted");
  assertSessionError(() => swapped.complete(peerA.publicKeyHex), "ERR_SESSION_STATE");

  // Completing twice is refused; aborting blocks completion.
  const done = begin();
  const session = done.complete(peerA.publicKeyHex);
  assertSessionError(() => done.complete(peerA.publicKeyHex), "ERR_SESSION_STATE");
  assertSessionError(
    () => done.pairingConfirmationCode(peerA.publicKeyHex),
    "ERR_SESSION_STATE",
  );
  session.close();

  const aborted = begin();
  aborted.abort();
  aborted.abort(); // idempotent
  assert.equal(aborted.state, "aborted");
  assertSessionError(() => aborted.complete(peerA.publicKeyHex), "ERR_SESSION_STATE");

  // A failed completion (low-order peer key) also consumes the attempt.
  const failed = begin();
  assertSessionError(() => failed.complete("00".repeat(32)), "ERR_SESSION_KEY_AGREEMENT");
  assert.equal(failed.state, "aborted");
  assertSessionError(() => failed.complete(peerA.publicKeyHex), "ERR_SESSION_STATE");
});

test("beginSessionHandshake validates role, session, and distinct identities", () => {
  const identity = generateIdentityKeyPair();
  const other = generateIdentityKeyPair();
  const base = {
    role: "phone",
    sessionId: SESSION_ID,
    localIdentityFingerprintHex: identity.fingerprintHex,
    peerIdentityFingerprintHex: other.fingerprintHex,
  };
  assertSessionError(
    () => beginSessionHandshake({ ...base, peerIdentityFingerprintHex: identity.fingerprintHex }),
    "ERR_SESSION_VALIDATION",
  );
  assertSessionError(() => beginSessionHandshake({ ...base, role: "server" }), "ERR_SESSION_VALIDATION");
  assertSessionError(() => beginSessionHandshake({ ...base, sessionId: 0 }), "ERR_SESSION_VALIDATION");
  assertSessionError(
    () => beginSessionHandshake({ ...base, localIdentityFingerprintHex: "ab" }),
    "ERR_SESSION_VALIDATION",
  );
});

/**
 * LensMate pairing / session cryptography, host-testable reference module.
 *
 * Status and scope
 * ----------------
 * This module implements the cryptographic building blocks named in
 * ../README.md ("Security responsibilities") using only Node's standard
 * `node:crypto` (OpenSSL) primitives. No primitive is hand-rolled:
 *
 *   - Ed25519 identity keys: generate, export the raw 32-byte public key as
 *     lowercase hex, SHA-256 fingerprint, sign/verify the auth transcript.
 *   - X25519 ephemeral key agreement per session.
 *   - HKDF-SHA256 (RFC 5869) deriving two independent directional
 *     AES-256-GCM keys (glasses->phone and phone->glasses).
 *   - AES-256-GCM seal/open with AAD binding sessionId, direction and
 *     sequence, a deterministic counter nonce, and replay rejection via
 *     the existing SequenceWindow (./replay.mjs).
 *   - Numeric-comparison pairing confirmation code derived from both
 *     identity fingerprints and both ephemeral public keys.
 *
 * Transport binding is PENDING. There is no BLE/Wi-Fi binding, no wire
 * encoding for ephemeral public keys / ciphertext / tags in protocol v1,
 * and the sealed envelope returned here is an in-memory object, NOT a wire
 * format. Do not stuff these values into v1 JSON payloads (unknown fields
 * are rejected by design); a spec revision in ../README.md, constants.json,
 * schema.json and the codec must define that encoding first. Likewise key
 * storage (secure element / OS keystore), challenge single-use + expiry
 * tracking, rate limiting, unpair/revoke, and owner-confirmation UI are
 * caller/transport responsibilities that this module cannot enforce.
 *
 * Authenticating the ephemeral exchange (read before integrating)
 * ---------------------------------------------------------------
 * The README auth transcript is implemented EXACTLY as specified and does
 * not cover the ephemeral public keys. Identity signatures alone therefore
 * do not authenticate an ephemeral exchange: an active attacker who can
 * substitute ephemeral keys could man-in-the-middle the session keys.
 * Before session keys are trusted, the ephemeral keys must be authenticated
 * by at least one of: (a) owner comparison of the pairing confirmation
 * code on both devices (first pairing; abort on mismatch, one attempt,
 * rate-limited), (b) an authenticated transport (e.g. BLE LE Secure
 * Connections bonding), or (c) a future spec revision that signs the
 * ephemeral keys. HKDF below binds the derived keys to both identity
 * fingerprints and both ephemeral publics, which prevents unknown-key-share
 * and cross-session confusion, but public values in a KDF are not a
 * substitute for (a), (b) or (c).
 *
 * Privacy / secret handling
 * -------------------------
 * Private keys are returned only as opaque Node KeyObjects; this module
 * offers no function to export private key material, and no secret is ever
 * logged or placed in an error message. The caller must generate identity
 * keys on-device, store the private key in the most protected storage
 * available, and never transmit it. Only public keys and fingerprints may
 * travel in pairing messages, per ../README.md.
 *
 * Zeroization is best-effort only. Buffers this module owns (shared secret,
 * HKDF salt, directional session keys) are filled with zeroes when no
 * longer needed / on close(), and `zeroize()` is exported for caller-owned
 * byte buffers. JavaScript strings are immutable, KeyObjects are opaque
 * and cannot be reliably wiped, and the GC may have copied buffers, so no
 * guarantee is made that secret bytes are unrecoverable from process
 * memory. Drop references to ephemeral private keys immediately after
 * establishSession() (or use beginSessionHandshake(), which never exposes
 * the ephemeral private key and discards its reference after one attempt),
 * and call session.close() at teardown.
 *
 * API summary
 * -----------
 * Constants: KEY_ALGORITHM, EPHEMERAL_KEY_ALGORITHM, AEAD_ALGORITHM,
 *   AUTH_DOMAIN, PAIRING_CODE_DOMAIN, SESSION_AAD_DOMAIN, HKDF_INFO_PREFIX,
 *   IDENTITY_PUBLIC_KEY_BYTES, SIGNATURE_BYTES, AUTH_NONCE_BYTES,
 *   FINGERPRINT_BYTES, EPHEMERAL_PUBLIC_KEY_BYTES, SESSION_KEY_BYTES,
 *   GCM_NONCE_BYTES, GCM_TAG_BYTES, PAIRING_CODE_DIGITS, ROLES, DIRECTIONS,
 *   DIRECTION_CODES, MAX_SEALED_PLAINTEXT_BYTES,
 *   MAX_SESSION_FRAMES_PER_DIRECTION, SESSION_CRYPTO_VERSION.
 * Identity: generateIdentityKeyPair(), exportIdentityPublicKeyHex(key),
 *   importIdentityPublicKeyHex(hex), fingerprintHexForPublicKeyHex(hex),
 *   fingerprintMatches(publicKeyHex, fingerprintHex).
 * Auth: generateSessionId(), generateAuthChallenge({expiresInMs}),
 *   buildAuthTranscript({sessionId, challengeId, nonceHex, deviceId}),
 *   signAuthChallenge(privateKey, params),
 *   verifyAuthResponse(publicKeyOrHex, params, signatureHex).
 * Ephemeral/session: generateEphemeralKeyPair(),
 *   exportEphemeralPublicKeyHex(key), importEphemeralPublicKeyHex(hex),
 *   derivePairingConfirmationCode({glassesFingerprintHex,
 *     phoneFingerprintHex, glassesEphemeralPublicKeyHex,
 *     phoneEphemeralPublicKeyHex}), pairingCodesMatch(a, b),
 *   buildSessionAad({sessionId, direction, sequence}),
 *   establishSession({...}) -> SessionCrypto,
 *   beginSessionHandshake({...}) -> SessionHandshake (preferred).
 * SessionCrypto: seal(plaintext) -> sealed envelope, open(sealed) ->
 *   plaintext Buffer, close(), getters sessionId/role/sendDirection/
 *   receiveDirection/nextSendSequence/highestReceivedSequence/closed.
 * Errors: SessionError (extends ProtocolError) with a stable `.code`.
 */

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from "node:crypto";

import { MAX_FRAME_BYTES, ProtocolError } from "./codec.mjs";
import { SequenceWindow } from "./replay.mjs";

/** Envelope / derivation version for this module. Not a wire version. */
export const SESSION_CRYPTO_VERSION = 1;
/** Identity key algorithm; matches constants.json `keyAlgorithm`. */
export const KEY_ALGORITHM = "ed25519";
/** Ephemeral key-agreement algorithm. */
export const EPHEMERAL_KEY_ALGORITHM = "x25519";
/** AEAD algorithm for sealed payloads. */
export const AEAD_ALGORITHM = "aes-256-gcm";

/** Domain separator for the auth transcript, exactly as in ../README.md. */
export const AUTH_DOMAIN = "lensmate-auth-v1";
/** Domain separator for the pairing confirmation code derivation. */
export const PAIRING_CODE_DOMAIN = "lensmate-pairing-code-v1";
/** Domain separator for sealed-payload additional authenticated data. */
export const SESSION_AAD_DOMAIN = "lensmate-session-frame-v1";
/** HKDF `info` prefix; the direction string is appended after ":". */
export const HKDF_INFO_PREFIX = "lensmate-session-v1";
const HKDF_SALT_DOMAIN = "lensmate-session-salt-v1";

export const IDENTITY_PUBLIC_KEY_BYTES = 32;
export const SIGNATURE_BYTES = 64;
/** Auth challenge nonce size; matches schema.json `nonceHex` (64 hex). */
export const AUTH_NONCE_BYTES = 32;
export const FINGERPRINT_BYTES = 32;
export const EPHEMERAL_PUBLIC_KEY_BYTES = 32;
export const SESSION_KEY_BYTES = 32;
export const GCM_NONCE_BYTES = 12;
export const GCM_TAG_BYTES = 16;
/**
 * Digits in the numeric-comparison code. 8 digits (not 6) raises the cost
 * of an attacker grinding ephemeral keys until both sides display the same
 * code; it is still only an online, owner-compared check: one attempt,
 * short expiry, rate limiting and abort-on-mismatch are mandatory.
 */
export const PAIRING_CODE_DIGITS = 8;

/** Device roles. Directional keys are named by role, never by initiator. */
export const ROLES = Object.freeze(["glasses", "phone"]);
/** The two session directions, each with its own HKDF-derived key. */
export const DIRECTIONS = Object.freeze(["glasses_to_phone", "phone_to_glasses"]);
/** Stable direction codes used in the GCM nonce and AAD. Never renumber. */
export const DIRECTION_CODES = Object.freeze({
  glasses_to_phone: 1,
  phone_to_glasses: 2,
});

/**
 * Largest plaintext seal() accepts, aligned with the protocol maximum frame
 * size. This bounds one sealed payload; it is not a wire-size guarantee,
 * because the pending transport binding must also carry tag/sequence.
 */
export const MAX_SEALED_PLAINTEXT_BYTES = MAX_FRAME_BYTES;
/**
 * Hard cap on frames sealed/opened per direction in one session
 * (2^20 frames; at the 8 KiB chunk cap that is ~8 GiB per direction).
 * The deterministic counter nonce and the protocol sequence space both
 * require re-authenticating into a fresh session long before exhaustion;
 * seal() fails closed at the cap instead of ever reusing a nonce.
 * Callers may impose a lower cap via `maxFramesPerDirection`, never higher.
 */
export const MAX_SESSION_FRAMES_PER_DIRECTION = 1048576;

const UINT32_MAX = 0xffffffff;
const DEVICE_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{7,63}$/; // schema.json
const LOWER_HEX_PATTERN = /^[0-9a-f]+$/;
const PAIRING_CODE_PATTERN = new RegExp(`^\\d{${PAIRING_CODE_DIGITS}}$`);

// SPKI DER prefixes for raw 32-byte Ed25519 / X25519 public keys
// (RFC 8410). Import/export go through Node's DER handling; the prefix is
// verified on export rather than blindly slicing the last 32 bytes.
const SPKI_PREFIX_HEX = Object.freeze({
  ed25519: "302a300506032b6570032100",
  x25519: "302a300506032b656e032100",
});

/**
 * Typed session-crypto failure. `code` is stable and machine-readable;
 * messages never contain key material, plaintext, or other secrets.
 */
export class SessionError extends ProtocolError {
  /**
   * @param {string} code e.g. "ERR_SESSION_AUTH_FAILED".
   * @param {string} message Human-readable, secret-free explanation.
   * @param {{field?: string, status?: string}} [details]
   */
  constructor(code, message, details = {}) {
    super(code, message, details.field === undefined ? {} : { field: details.field });
    this.name = "SessionError";
    if (details.status !== undefined) this.status = details.status;
  }
}

function fail(code, message, details) {
  throw new SessionError(code, message, details);
}

function validationFail(field, message) {
  fail("ERR_SESSION_VALIDATION", `${field}: ${message}`, { field });
}

/**
 * Best-effort zeroization of a caller-owned byte buffer. See the module
 * header: this cannot wipe strings, KeyObjects, or GC copies.
 * @param {Uint8Array} bytes
 * @returns {Uint8Array} The same buffer, filled with zeroes.
 */
export function zeroize(bytes) {
  if (!(bytes instanceof Uint8Array)) validationFail("bytes", "must be a Uint8Array");
  bytes.fill(0);
  return bytes;
}

/* ------------------------------------------------------------ validation */

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Strict option-object check: unknown keys are rejected, as in the codec. */
function checkOptions(value, label, required, optional = []) {
  if (!isPlainObject(value)) validationFail(label, "must be a plain object");
  const allowed = new Set([...required, ...optional]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) validationFail(`${label}.${key}`, "unknown field");
  }
  for (const key of required) {
    if (!Object.hasOwn(value, key) || value[key] === undefined) {
      validationFail(`${label}.${key}`, "missing required field");
    }
  }
  return value;
}

function parseHex(value, byteLength, field) {
  if (
    typeof value !== "string" ||
    value.length !== byteLength * 2 ||
    !LOWER_HEX_PATTERN.test(value)
  ) {
    validationFail(field, `must be exactly ${byteLength * 2} lowercase hex chars`);
  }
  return Buffer.from(value, "hex");
}

function checkNonZeroU32(value, field) {
  if (!Number.isInteger(value) || value < 1 || value > UINT32_MAX) {
    validationFail(field, "must be an integer in [1, 4294967295]; 0 is reserved");
  }
  return value;
}

function checkRole(role) {
  if (!ROLES.includes(role)) validationFail("role", `must be one of: ${ROLES.join(", ")}`);
  return role;
}

function checkDirection(direction) {
  if (!DIRECTIONS.includes(direction)) {
    validationFail("direction", `must be one of: ${DIRECTIONS.join(", ")}`);
  }
  return direction;
}

function checkMaxFrames(value) {
  if (value === undefined) return MAX_SESSION_FRAMES_PER_DIRECTION;
  if (!Number.isInteger(value) || value < 1 || value > MAX_SESSION_FRAMES_PER_DIRECTION) {
    validationFail(
      "maxFramesPerDirection",
      `must be an integer in [1, ${MAX_SESSION_FRAMES_PER_DIRECTION}] (lower caps only)`,
    );
  }
  return value;
}

function checkKeyObject(key, { type, algorithm, field }) {
  if (
    key === null ||
    typeof key !== "object" ||
    key.type !== type ||
    key.asymmetricKeyType !== algorithm
  ) {
    validationFail(field, `must be a ${algorithm} ${type} KeyObject`);
  }
  return key;
}

function u32be(value) {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(value, 0);
  return bytes;
}

/* ------------------------------------------------------- raw public keys */

function exportRawPublicKeyHex(publicKey, algorithm, field) {
  checkKeyObject(publicKey, { type: "public", algorithm, field });
  const der = publicKey.export({ format: "der", type: "spki" });
  const prefix = Buffer.from(SPKI_PREFIX_HEX[algorithm], "hex");
  if (
    der.length !== prefix.length + 32 ||
    !timingSafeEqual(der.subarray(0, prefix.length), prefix)
  ) {
    fail("ERR_SESSION_VALIDATION", `${field}: unexpected ${algorithm} public key encoding`, {
      field,
    });
  }
  return der.subarray(prefix.length).toString("hex");
}

function importRawPublicKeyHex(hex, algorithm, field) {
  const raw = parseHex(hex, 32, field);
  const der = Buffer.concat([Buffer.from(SPKI_PREFIX_HEX[algorithm], "hex"), raw]);
  try {
    return createPublicKey({ key: der, format: "der", type: "spki" });
  } catch {
    validationFail(field, `not a valid raw ${algorithm} public key`);
  }
}

/* ------------------------------------------------------------- identity */

/**
 * Generate a fresh Ed25519 identity key pair. Generate on-device; store
 * `privateKey` only in protected storage and never transmit it. There is
 * deliberately no private-key export function in this module.
 * @returns {{keyAlgorithm: string, privateKey: object, publicKey: object,
 *   publicKeyHex: string, fingerprintHex: string}} publicKeyHex is the raw
 *   32-byte public key (64 lowercase hex, fits pairing_request), and
 *   fingerprintHex is SHA-256 of those raw bytes (64 lowercase hex).
 */
export function generateIdentityKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync(KEY_ALGORITHM);
  const publicKeyHex = exportRawPublicKeyHex(publicKey, KEY_ALGORITHM, "publicKey");
  return Object.freeze({
    keyAlgorithm: KEY_ALGORITHM,
    privateKey,
    publicKey,
    publicKeyHex,
    fingerprintHex: fingerprintHexForPublicKeyHex(publicKeyHex),
  });
}

/**
 * Export an Ed25519 public KeyObject as raw 32-byte lowercase hex.
 * @param {object} publicKey Ed25519 public KeyObject.
 * @returns {string} 64 lowercase hex chars.
 */
export function exportIdentityPublicKeyHex(publicKey) {
  return exportRawPublicKeyHex(publicKey, KEY_ALGORITHM, "publicKey");
}

/**
 * Import a raw Ed25519 public key from 64 lowercase hex chars, as received
 * in pairing_request / pairing_response. Shape is validated strictly;
 * authenticity comes from pairing confirmation, not from this function.
 * @param {string} publicKeyHex
 * @returns {object} Ed25519 public KeyObject.
 */
export function importIdentityPublicKeyHex(publicKeyHex) {
  return importRawPublicKeyHex(publicKeyHex, KEY_ALGORITHM, "publicKeyHex");
}

/**
 * SHA-256 fingerprint of a raw Ed25519 public key, as in pairing messages.
 * @param {string} publicKeyHex Raw public key, 64 lowercase hex chars.
 * @returns {string} 64 lowercase hex chars.
 */
export function fingerprintHexForPublicKeyHex(publicKeyHex) {
  const raw = parseHex(publicKeyHex, IDENTITY_PUBLIC_KEY_BYTES, "publicKeyHex");
  return createHash("sha256").update(raw).digest("hex");
}

/**
 * Check that a claimed fingerprint matches a public key, in constant time
 * over the digest bytes. A mismatch must abort pairing (README), never
 * warn-and-continue. Malformed hex throws ERR_SESSION_VALIDATION.
 * @param {string} publicKeyHex
 * @param {string} fingerprintHex
 * @returns {boolean}
 */
export function fingerprintMatches(publicKeyHex, fingerprintHex) {
  const claimed = parseHex(fingerprintHex, FINGERPRINT_BYTES, "fingerprintHex");
  const actual = Buffer.from(fingerprintHexForPublicKeyHex(publicKeyHex), "hex");
  return timingSafeEqual(actual, claimed);
}

/* ----------------------------------------------------------------- auth */

/**
 * Fresh, unpredictable, non-zero sessionId from the CSPRNG (README:
 * unique per session; sequence windows reset only with a new sessionId).
 * @returns {number} Unsigned 32-bit integer in [1, 4294967295].
 */
export function generateSessionId() {
  for (;;) {
    const value = randomBytes(4).readUInt32BE(0);
    if (value !== 0) return value;
  }
}

/**
 * Generate one auth challenge: fresh CSPRNG nonce and challengeId.
 * The caller/transport must enforce single-use, expiry within
 * `expiresInMs`, and rate limiting; this helper only mints the values.
 * @param {{expiresInMs?: number}} [options] 1000..60000, per schema.json.
 * @returns {{challengeId: number, nonceHex: string, expiresInMs: number,
 *   keyAlgorithm: string}} Frozen; nonceHex is 64 lowercase hex chars.
 */
export function generateAuthChallenge(options = {}) {
  checkOptions(options, "challenge", [], ["expiresInMs"]);
  const expiresInMs = options.expiresInMs === undefined ? 30000 : options.expiresInMs;
  if (!Number.isInteger(expiresInMs) || expiresInMs < 1000 || expiresInMs > 60000) {
    validationFail("expiresInMs", "must be an integer in [1000, 60000]");
  }
  return Object.freeze({
    challengeId: generateSessionId(),
    nonceHex: randomBytes(AUTH_NONCE_BYTES).toString("hex"),
    expiresInMs,
    keyAlgorithm: KEY_ALGORITHM,
  });
}

/**
 * Build the auth transcript EXACTLY as specified in ../README.md:
 *   "lensmate-auth-v1" || sessionId(u32 BE) || challengeId(u32 BE)
 *     || nonce(32 bytes) || deviceId(UTF-8)
 * No separators or length prefixes are added. All fields before deviceId
 * are fixed-length, so the encoding is unambiguous. `deviceId` is the
 * identity being authenticated (the signer's device id), validated against
 * the schema.json pattern; both sides must agree on it out of band of the
 * signature itself (it travels in hello/pairing, not in auth_response).
 * @param {{sessionId: number, challengeId: number, nonceHex: string,
 *   deviceId: string}} params
 * @returns {Buffer} The exact bytes to sign/verify.
 */
export function buildAuthTranscript(params) {
  checkOptions(params, "transcript", ["sessionId", "challengeId", "nonceHex", "deviceId"]);
  checkNonZeroU32(params.sessionId, "sessionId");
  checkNonZeroU32(params.challengeId, "challengeId");
  const nonce = parseHex(params.nonceHex, AUTH_NONCE_BYTES, "nonceHex");
  if (typeof params.deviceId !== "string" || !DEVICE_ID_PATTERN.test(params.deviceId)) {
    validationFail("deviceId", "must match the protocol deviceId pattern (8..64 chars)");
  }
  return Buffer.concat([
    Buffer.from(AUTH_DOMAIN, "utf8"),
    u32be(params.sessionId),
    u32be(params.challengeId),
    nonce,
    Buffer.from(params.deviceId, "utf8"),
  ]);
}

/**
 * Sign an auth challenge with the local Ed25519 identity private key.
 * @param {object} privateKey Ed25519 private KeyObject.
 * @param {Parameters<typeof buildAuthTranscript>[0]} params
 * @returns {string} Signature as 128 lowercase hex chars (auth_response).
 */
export function signAuthChallenge(privateKey, params) {
  checkKeyObject(privateKey, { type: "private", algorithm: KEY_ALGORITHM, field: "privateKey" });
  const transcript = buildAuthTranscript(params);
  return cryptoSign(null, transcript, privateKey).toString("hex");
}

/**
 * Verify an auth response against the paired Ed25519 public key. Fail
 * closed: a malformed signature, a wrong key, or any transcript mismatch
 * (session, challenge, nonce, device) returns false. Malformed transcript
 * parameters or a malformed paired public key throw ERR_SESSION_VALIDATION
 * (a local configuration error); callers must treat a throw during auth as
 * auth failure and end the session, exactly like a false return. Mutual
 * auth means each side runs this for the other before session_ready.
 * @param {object|string} publicKeyOrHex Paired public KeyObject or raw hex.
 * @param {Parameters<typeof buildAuthTranscript>[0]} params
 * @param {string} signatureHex 128 lowercase hex chars.
 * @returns {boolean}
 */
export function verifyAuthResponse(publicKeyOrHex, params, signatureHex) {
  const publicKey =
    typeof publicKeyOrHex === "string"
      ? importIdentityPublicKeyHex(publicKeyOrHex)
      : checkKeyObject(publicKeyOrHex, {
          type: "public",
          algorithm: KEY_ALGORITHM,
          field: "publicKey",
        });
  const transcript = buildAuthTranscript(params);
  if (
    typeof signatureHex !== "string" ||
    signatureHex.length !== SIGNATURE_BYTES * 2 ||
    !LOWER_HEX_PATTERN.test(signatureHex)
  ) {
    return false;
  }
  try {
    return cryptoVerify(null, transcript, publicKey, Buffer.from(signatureHex, "hex"));
  } catch {
    return false;
  }
}

/* ------------------------------------------------------------- ephemeral */

/**
 * Generate a fresh X25519 ephemeral key pair for one session attempt.
 * Never reuse an ephemeral pair across sessions or peers. Prefer
 * beginSessionHandshake(), which keeps the private key unexposed.
 * @returns {{keyAlgorithm: string, privateKey: object, publicKey: object,
 *   publicKeyHex: string}} publicKeyHex is raw 32 bytes, lowercase hex.
 */
export function generateEphemeralKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync(EPHEMERAL_KEY_ALGORITHM);
  return Object.freeze({
    keyAlgorithm: EPHEMERAL_KEY_ALGORITHM,
    privateKey,
    publicKey,
    publicKeyHex: exportRawPublicKeyHex(publicKey, EPHEMERAL_KEY_ALGORITHM, "publicKey"),
  });
}

/**
 * Export an X25519 public KeyObject as raw 32-byte lowercase hex.
 * @param {object} publicKey X25519 public KeyObject.
 * @returns {string} 64 lowercase hex chars.
 */
export function exportEphemeralPublicKeyHex(publicKey) {
  return exportRawPublicKeyHex(publicKey, EPHEMERAL_KEY_ALGORITHM, "publicKey");
}

/**
 * Import a peer's raw X25519 ephemeral public key from lowercase hex.
 * @param {string} publicKeyHex 64 lowercase hex chars.
 * @returns {object} X25519 public KeyObject.
 */
export function importEphemeralPublicKeyHex(publicKeyHex) {
  return importRawPublicKeyHex(publicKeyHex, EPHEMERAL_KEY_ALGORITHM, "publicKeyHex");
}

/**
 * Derive the numeric-comparison pairing confirmation code. Both devices
 * compute it independently and the owner compares the displayed codes;
 * any substitution of an identity or ephemeral key changes the code.
 * Order is fixed (glasses first, then phone) so both sides agree
 * regardless of who calls this:
 *   SHA-256("lensmate-pairing-code-v1" || glassesFingerprint(32)
 *     || phoneFingerprint(32) || glassesEphemeralPublic(32)
 *     || phoneEphemeralPublic(32))
 * truncated to the first 8 bytes, taken modulo 10^8, zero-padded.
 * All inputs after the domain are fixed-length, so the encoding is
 * unambiguous. The code is public (derived from public values): displaying
 * it leaks nothing, but it only helps if the owner actually compares it
 * on both devices and aborts on mismatch.
 * @param {{glassesFingerprintHex: string, phoneFingerprintHex: string,
 *   glassesEphemeralPublicKeyHex: string,
 *   phoneEphemeralPublicKeyHex: string}} params
 * @returns {string} PAIRING_CODE_DIGITS decimal digits, zero-padded.
 */
export function derivePairingConfirmationCode(params) {
  checkOptions(params, "pairingCode", [
    "glassesFingerprintHex",
    "phoneFingerprintHex",
    "glassesEphemeralPublicKeyHex",
    "phoneEphemeralPublicKeyHex",
  ]);
  const digest = createHash("sha256")
    .update(Buffer.from(PAIRING_CODE_DOMAIN, "utf8"))
    .update(parseHex(params.glassesFingerprintHex, FINGERPRINT_BYTES, "glassesFingerprintHex"))
    .update(parseHex(params.phoneFingerprintHex, FINGERPRINT_BYTES, "phoneFingerprintHex"))
    .update(
      parseHex(
        params.glassesEphemeralPublicKeyHex,
        EPHEMERAL_PUBLIC_KEY_BYTES,
        "glassesEphemeralPublicKeyHex",
      ),
    )
    .update(
      parseHex(
        params.phoneEphemeralPublicKeyHex,
        EPHEMERAL_PUBLIC_KEY_BYTES,
        "phoneEphemeralPublicKeyHex",
      ),
    )
    .digest();
  const value = digest.readBigUInt64BE(0) % 10n ** BigInt(PAIRING_CODE_DIGITS);
  return value.toString().padStart(PAIRING_CODE_DIGITS, "0");
}

/**
 * Compare two pairing codes in constant time. Malformed codes never match.
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
export function pairingCodesMatch(a, b) {
  if (
    typeof a !== "string" ||
    typeof b !== "string" ||
    !PAIRING_CODE_PATTERN.test(a) ||
    !PAIRING_CODE_PATTERN.test(b)
  ) {
    return false;
  }
  return timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

/* ------------------------------------------------------ session sealing */

/**
 * Additional authenticated data for one sealed payload:
 *   "lensmate-session-frame-v1" || sessionId(u32 BE)
 *     || directionCode(u8) || sequence(u32 BE)
 * Binding all three means a sealed payload cannot be replayed into another
 * session, reflected into the opposite direction, or renumbered, without
 * failing AES-GCM tag verification. Exported for test vectors / firmware
 * porting; seal()/open() build it internally.
 * @param {{sessionId: number, direction: string, sequence: number}} params
 * @returns {Buffer}
 */
export function buildSessionAad(params) {
  checkOptions(params, "aad", ["sessionId", "direction", "sequence"]);
  checkNonZeroU32(params.sessionId, "sessionId");
  checkDirection(params.direction);
  checkNonZeroU32(params.sequence, "sequence");
  return Buffer.concat([
    Buffer.from(SESSION_AAD_DOMAIN, "utf8"),
    u32be(params.sessionId),
    Buffer.from([DIRECTION_CODES[params.direction]]),
    u32be(params.sequence),
  ]);
}

/**
 * Deterministic GCM nonce: directionCode(u8) || 0x000000 || sequence(u64 BE).
 * Uniqueness rests on three facts, all enforced by SessionCrypto: each
 * direction has its own key, each session has fresh ephemeral keys, and
 * the send sequence is a strictly increasing counter that is never reset
 * or reused inside a session and fails closed at the frame cap. A nonce
 * is therefore never reused under the same key. The nonce is not
 * transmitted; the receiver reconstructs it from direction + sequence.
 */
function buildGcmNonce(direction, sequence) {
  const nonce = Buffer.alloc(GCM_NONCE_BYTES);
  nonce[0] = DIRECTION_CODES[direction];
  nonce.writeBigUInt64BE(BigInt(sequence), 4);
  return nonce;
}

const SESSION_TOKEN = Symbol("SessionCrypto construction token");

/**
 * One established session's directional sealing state. Construct only via
 * establishSession() / SessionHandshake.complete(); raw keys are never
 * accepted from or exposed to callers.
 */
export class SessionCrypto {
  #sessionId;
  #role;
  #sendDirection;
  #receiveDirection;
  #sendKey;
  #receiveKey;
  #maxFrames;
  #nextSendSequence = 1;
  #receiveWindow;
  #closed = false;

  constructor(token, { sessionId, role, sendKey, receiveKey, maxFrames }) {
    if (token !== SESSION_TOKEN) {
      fail(
        "ERR_SESSION_VALIDATION",
        "SessionCrypto must be created via establishSession() or beginSessionHandshake()",
      );
    }
    this.#sessionId = sessionId;
    this.#role = role;
    this.#sendDirection = role === "glasses" ? "glasses_to_phone" : "phone_to_glasses";
    this.#receiveDirection = role === "glasses" ? "phone_to_glasses" : "glasses_to_phone";
    this.#sendKey = sendKey;
    this.#receiveKey = receiveKey;
    this.#maxFrames = maxFrames;
    this.#receiveWindow = new SequenceWindow({ sessionId });
  }

  get sessionId() {
    return this.#sessionId;
  }
  get role() {
    return this.#role;
  }
  get sendDirection() {
    return this.#sendDirection;
  }
  get receiveDirection() {
    return this.#receiveDirection;
  }
  /** Next sequence seal() will use; sequences start at 1 per direction. */
  get nextSendSequence() {
    return this.#nextSendSequence;
  }
  /** Highest peer sequence accepted by open(), or 0 if none yet. */
  get highestReceivedSequence() {
    return this.#receiveWindow.highestAccepted;
  }
  get closed() {
    return this.#closed;
  }

  /**
   * Seal one payload (a whole encoded frame or a frame payload; the
   * transport binding decides) for the peer.
   * @param {Uint8Array} plaintext 0..MAX_SEALED_PLAINTEXT_BYTES bytes.
   * @returns {{version: number, sessionId: number, direction: string,
   *   sequence: number, ciphertext: Buffer, authTag: Buffer}} Frozen
   *   in-memory envelope, NOT a wire format (transport binding pending).
   *   `sequence` is assigned by the internal counter, never by the caller,
   *   which is what guarantees nonce uniqueness.
   */
  seal(plaintext) {
    if (this.#closed) fail("ERR_SESSION_CLOSED", "session is closed; re-authenticate");
    if (!(plaintext instanceof Uint8Array)) {
      validationFail("plaintext", "must be a Uint8Array");
    }
    if (plaintext.length > MAX_SEALED_PLAINTEXT_BYTES) {
      validationFail(
        "plaintext",
        `must be at most ${MAX_SEALED_PLAINTEXT_BYTES} bytes; chunk larger data first`,
      );
    }
    if (this.#nextSendSequence > this.#maxFrames) {
      fail(
        "ERR_SESSION_EXHAUSTED",
        "session frame cap reached; tear down and re-authenticate into a fresh session",
      );
    }
    const sequence = this.#nextSendSequence;
    const cipher = createCipheriv(
      AEAD_ALGORITHM,
      this.#sendKey,
      buildGcmNonce(this.#sendDirection, sequence),
      { authTagLength: GCM_TAG_BYTES },
    );
    cipher.setAAD(
      buildSessionAad({ sessionId: this.#sessionId, direction: this.#sendDirection, sequence }),
    );
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();
    // Consume the sequence only after successful encryption, so a failure
    // can never cause the same (key, nonce) pair to seal two plaintexts.
    this.#nextSendSequence += 1;
    return Object.freeze({
      version: SESSION_CRYPTO_VERSION,
      sessionId: this.#sessionId,
      direction: this.#sendDirection,
      sequence,
      ciphertext,
      authTag,
    });
  }

  /**
   * Open one sealed envelope from the peer. Verification order matters:
   * envelope shape, session and direction are checked, then the AES-GCM
   * tag (which binds sessionId/direction/sequence via AAD), and only then
   * is the replay window consulted and mutated. A forged frame therefore
   * cannot burn sequence slots, and a replayed genuine frame decrypts but
   * is rejected and its plaintext discarded. Rejected frames never mutate
   * receive state, so a genuine frame can still be accepted afterwards.
   * @param {object} sealed Envelope as produced by the peer's seal().
   * @returns {Buffer} Plaintext. Caller owns it; zeroize when done if it
   *   holds sensitive media/audio.
   */
  open(sealed) {
    if (this.#closed) fail("ERR_SESSION_CLOSED", "session is closed; re-authenticate");
    checkOptions(sealed, "sealed", [
      "version",
      "sessionId",
      "direction",
      "sequence",
      "ciphertext",
      "authTag",
    ]);
    if (sealed.version !== SESSION_CRYPTO_VERSION) {
      validationFail("sealed.version", `must be ${SESSION_CRYPTO_VERSION}`);
    }
    checkNonZeroU32(sealed.sessionId, "sealed.sessionId");
    if (sealed.sessionId !== this.#sessionId) {
      fail("ERR_SESSION_WRONG_SESSION", "sealed payload belongs to a different session");
    }
    checkDirection(sealed.direction);
    if (sealed.direction !== this.#receiveDirection) {
      fail(
        "ERR_SESSION_WRONG_DIRECTION",
        "sealed payload direction does not match this session's receive direction",
      );
    }
    checkNonZeroU32(sealed.sequence, "sealed.sequence");
    if (sealed.sequence > this.#maxFrames) {
      fail(
        "ERR_SESSION_EXHAUSTED",
        "peer sequence exceeds the session frame cap; tear down and re-authenticate",
      );
    }
    if (
      !(sealed.ciphertext instanceof Uint8Array) ||
      sealed.ciphertext.length > MAX_SEALED_PLAINTEXT_BYTES
    ) {
      validationFail(
        "sealed.ciphertext",
        `must be a Uint8Array of at most ${MAX_SEALED_PLAINTEXT_BYTES} bytes`,
      );
    }
    if (!(sealed.authTag instanceof Uint8Array) || sealed.authTag.length !== GCM_TAG_BYTES) {
      validationFail("sealed.authTag", `must be a Uint8Array of ${GCM_TAG_BYTES} bytes`);
    }

    const decipher = createDecipheriv(
      AEAD_ALGORITHM,
      this.#receiveKey,
      buildGcmNonce(sealed.direction, sealed.sequence),
      { authTagLength: GCM_TAG_BYTES },
    );
    decipher.setAAD(
      buildSessionAad({
        sessionId: sealed.sessionId,
        direction: sealed.direction,
        sequence: sealed.sequence,
      }),
    );
    decipher.setAuthTag(Buffer.from(sealed.authTag));
    let plaintext;
    try {
      plaintext = Buffer.concat([decipher.update(sealed.ciphertext), decipher.final()]);
    } catch {
      // Generic failure: no oracle distinguishing tag, key, or AAD errors.
      fail("ERR_SESSION_AUTH_FAILED", "sealed payload failed authentication");
    }
    const replay = this.#receiveWindow.check(sealed.sequence);
    if (!replay.accepted) {
      zeroize(plaintext);
      fail("ERR_SESSION_REPLAY", `sealed payload rejected by replay window: ${replay.status}`, {
        status: replay.status,
      });
    }
    return plaintext;
  }

  /**
   * Close the session and best-effort zeroize both directional keys.
   * Idempotent. After close, seal()/open() throw ERR_SESSION_CLOSED and a
   * fresh session (new sessionId, new ephemeral keys) is required.
   */
  close() {
    if (this.#closed) return;
    this.#closed = true;
    zeroize(this.#sendKey);
    zeroize(this.#receiveKey);
  }

  [Symbol.dispose]() {
    this.close();
  }
}

/**
 * Derive the two directional keys. HKDF-SHA256 with:
 *   IKM  = X25519 shared secret (checked non-zero; zeroized after use)
 *   salt = SHA-256("lensmate-session-salt-v1" || sessionId(u32 BE)
 *            || glassesFingerprint || phoneFingerprint
 *            || glassesEphemeralPublic || phoneEphemeralPublic)
 *   info = "lensmate-session-v1:" || direction
 * Binding salt to session, identities and ephemerals (fixed glasses-then-
 * phone order, so both sides derive identically) prevents cross-session
 * and unknown-key-share confusion. It does not authenticate the ephemeral
 * exchange by itself; see the module header.
 */
function deriveDirectionalKeys({
  sessionId,
  role,
  localEphemeralPrivateKey,
  localEphemeralPublicKeyHex,
  peerEphemeralPublicKeyHex,
  localIdentityFingerprintHex,
  peerIdentityFingerprintHex,
}) {
  const glassesFingerprintHex =
    role === "glasses" ? localIdentityFingerprintHex : peerIdentityFingerprintHex;
  const phoneFingerprintHex =
    role === "glasses" ? peerIdentityFingerprintHex : localIdentityFingerprintHex;
  const glassesEphemeralHex =
    role === "glasses" ? localEphemeralPublicKeyHex : peerEphemeralPublicKeyHex;
  const phoneEphemeralHex =
    role === "glasses" ? peerEphemeralPublicKeyHex : localEphemeralPublicKeyHex;

  const peerPublicKey = importEphemeralPublicKeyHex(peerEphemeralPublicKeyHex);
  let sharedSecret;
  try {
    sharedSecret = diffieHellman({
      privateKey: localEphemeralPrivateKey,
      publicKey: peerPublicKey,
    });
  } catch {
    fail("ERR_SESSION_KEY_AGREEMENT", "X25519 key agreement failed");
  }
  try {
    // All-zero output means a low-order peer public key; abort, never
    // derive keys from a known shared secret.
    if (sharedSecret.every((byte) => byte === 0)) {
      fail("ERR_SESSION_KEY_AGREEMENT", "X25519 shared secret is all zero (low-order peer key)");
    }
    const salt = createHash("sha256")
      .update(Buffer.from(HKDF_SALT_DOMAIN, "utf8"))
      .update(u32be(sessionId))
      .update(parseHex(glassesFingerprintHex, FINGERPRINT_BYTES, "glassesFingerprintHex"))
      .update(parseHex(phoneFingerprintHex, FINGERPRINT_BYTES, "phoneFingerprintHex"))
      .update(parseHex(glassesEphemeralHex, EPHEMERAL_PUBLIC_KEY_BYTES, "glassesEphemeralHex"))
      .update(parseHex(phoneEphemeralHex, EPHEMERAL_PUBLIC_KEY_BYTES, "phoneEphemeralHex"))
      .digest();
    try {
      const keys = {};
      for (const direction of DIRECTIONS) {
        const derived = hkdfSync(
          "sha256",
          sharedSecret,
          salt,
          Buffer.from(`${HKDF_INFO_PREFIX}:${direction}`, "utf8"),
          SESSION_KEY_BYTES,
        );
        keys[direction] = Buffer.from(new Uint8Array(derived));
        zeroize(new Uint8Array(derived));
      }
      return keys;
    } finally {
      zeroize(salt);
    }
  } finally {
    zeroize(sharedSecret);
  }
}

/**
 * Establish a session from an ephemeral key pair the caller generated.
 * Prefer beginSessionHandshake() so the ephemeral private key is never
 * exposed and cannot be reused. If this low-level form is used, drop the
 * private key reference immediately after the call and never reuse the
 * ephemeral pair. The peer ephemeral key must already be authenticated
 * (pairing code compared / bonded transport); see the module header.
 * @param {{role: string, sessionId: number, localEphemeralPrivateKey: object,
 *   localEphemeralPublicKeyHex: string, peerEphemeralPublicKeyHex: string,
 *   localIdentityFingerprintHex: string, peerIdentityFingerprintHex: string,
 *   maxFramesPerDirection?: number}} params
 * @returns {SessionCrypto}
 */
export function establishSession(params) {
  checkOptions(
    params,
    "session",
    [
      "role",
      "sessionId",
      "localEphemeralPrivateKey",
      "localEphemeralPublicKeyHex",
      "peerEphemeralPublicKeyHex",
      "localIdentityFingerprintHex",
      "peerIdentityFingerprintHex",
    ],
    ["maxFramesPerDirection"],
  );
  checkRole(params.role);
  checkNonZeroU32(params.sessionId, "sessionId");
  checkKeyObject(params.localEphemeralPrivateKey, {
    type: "private",
    algorithm: EPHEMERAL_KEY_ALGORITHM,
    field: "localEphemeralPrivateKey",
  });
  parseHex(params.localEphemeralPublicKeyHex, EPHEMERAL_PUBLIC_KEY_BYTES, "localEphemeralPublicKeyHex");
  parseHex(params.peerEphemeralPublicKeyHex, EPHEMERAL_PUBLIC_KEY_BYTES, "peerEphemeralPublicKeyHex");
  parseHex(params.localIdentityFingerprintHex, FINGERPRINT_BYTES, "localIdentityFingerprintHex");
  parseHex(params.peerIdentityFingerprintHex, FINGERPRINT_BYTES, "peerIdentityFingerprintHex");
  const maxFrames = checkMaxFrames(params.maxFramesPerDirection);

  // The public key we claim must be the one matching our private key,
  // otherwise both sides derive keys over different transcripts.
  const derivedLocalPublicHex = exportEphemeralPublicKeyHex(
    createPublicKey(params.localEphemeralPrivateKey),
  );
  if (
    !timingSafeEqual(
      Buffer.from(derivedLocalPublicHex, "hex"),
      Buffer.from(params.localEphemeralPublicKeyHex, "hex"),
    )
  ) {
    validationFail(
      "localEphemeralPublicKeyHex",
      "does not match localEphemeralPrivateKey",
    );
  }
  if (params.localEphemeralPublicKeyHex === params.peerEphemeralPublicKeyHex) {
    fail("ERR_SESSION_KEY_AGREEMENT", "peer ephemeral public key equals local (reflection?)");
  }
  if (params.localIdentityFingerprintHex === params.peerIdentityFingerprintHex) {
    validationFail("peerIdentityFingerprintHex", "must differ from local identity fingerprint");
  }

  const keys = deriveDirectionalKeys(params);
  const sendDirection = params.role === "glasses" ? "glasses_to_phone" : "phone_to_glasses";
  const receiveDirection = params.role === "glasses" ? "phone_to_glasses" : "glasses_to_phone";
  return new SessionCrypto(SESSION_TOKEN, {
    sessionId: params.sessionId,
    role: params.role,
    sendKey: keys[sendDirection],
    receiveKey: keys[receiveDirection],
    maxFrames,
  });
}

const HANDSHAKE_TOKEN = Symbol("SessionHandshake construction token");

/**
 * One session-establishment attempt with an internally generated ephemeral
 * key pair. The private key is never exposed, the attempt is single-use
 * (complete() or abort() discards it, success or failure), and a pairing
 * code derived for one peer ephemeral key binds complete() to that same
 * key, so the value the owner compared cannot be swapped afterwards.
 * Construct via beginSessionHandshake().
 */
export class SessionHandshake {
  #role;
  #sessionId;
  #localIdentityFingerprintHex;
  #peerIdentityFingerprintHex;
  #ephemeralPrivateKey;
  #ephemeralPublicKeyHex;
  #comparedPeerEphemeralPublicKeyHex = null;
  #state = "pending"; // "pending" | "completed" | "aborted"

  constructor(token, { role, sessionId, localIdentityFingerprintHex, peerIdentityFingerprintHex }) {
    if (token !== HANDSHAKE_TOKEN) {
      fail("ERR_SESSION_VALIDATION", "SessionHandshake must be created via beginSessionHandshake()");
    }
    const ephemeral = generateEphemeralKeyPair();
    this.#role = role;
    this.#sessionId = sessionId;
    this.#localIdentityFingerprintHex = localIdentityFingerprintHex;
    this.#peerIdentityFingerprintHex = peerIdentityFingerprintHex;
    this.#ephemeralPrivateKey = ephemeral.privateKey;
    this.#ephemeralPublicKeyHex = ephemeral.publicKeyHex;
  }

  get role() {
    return this.#role;
  }
  get sessionId() {
    return this.#sessionId;
  }
  /** Raw ephemeral public key hex to send to the peer (public value). */
  get ephemeralPublicKeyHex() {
    return this.#ephemeralPublicKeyHex;
  }
  get state() {
    return this.#state;
  }

  #requirePending(action) {
    if (this.#state !== "pending") {
      fail("ERR_SESSION_STATE", `cannot ${action}: handshake is ${this.#state}; start a new one`);
    }
  }

  /**
   * Pairing confirmation code for the peer ephemeral key received. Show it
   * to the owner for comparison with the peer device BEFORE complete();
   * abort on mismatch. Calling this binds complete() to the same peer
   * ephemeral key: a different key afterwards is a state error.
   * @param {string} peerEphemeralPublicKeyHex
   * @returns {string} PAIRING_CODE_DIGITS decimal digits.
   */
  pairingConfirmationCode(peerEphemeralPublicKeyHex) {
    this.#requirePending("derive a pairing code");
    parseHex(peerEphemeralPublicKeyHex, EPHEMERAL_PUBLIC_KEY_BYTES, "peerEphemeralPublicKeyHex");
    if (
      this.#comparedPeerEphemeralPublicKeyHex !== null &&
      this.#comparedPeerEphemeralPublicKeyHex !== peerEphemeralPublicKeyHex
    ) {
      fail(
        "ERR_SESSION_STATE",
        "peer ephemeral key changed after pairing code derivation; abort and restart pairing",
      );
    }
    this.#comparedPeerEphemeralPublicKeyHex = peerEphemeralPublicKeyHex;
    const glasses = this.#role === "glasses";
    return derivePairingConfirmationCode({
      glassesFingerprintHex: glasses
        ? this.#localIdentityFingerprintHex
        : this.#peerIdentityFingerprintHex,
      phoneFingerprintHex: glasses
        ? this.#peerIdentityFingerprintHex
        : this.#localIdentityFingerprintHex,
      glassesEphemeralPublicKeyHex: glasses
        ? this.#ephemeralPublicKeyHex
        : peerEphemeralPublicKeyHex,
      phoneEphemeralPublicKeyHex: glasses
        ? peerEphemeralPublicKeyHex
        : this.#ephemeralPublicKeyHex,
    });
  }

  /**
   * Complete the handshake into an established session. Single-use: the
   * ephemeral private key reference is discarded whether this succeeds or
   * throws, and a failed attempt must restart with fresh ephemeral keys
   * (and, for pairing, a fresh owner comparison).
   * @param {string} peerEphemeralPublicKeyHex Authenticated peer ephemeral
   *   public key (see module header); must match the key any pairing code
   *   was derived for.
   * @param {{maxFramesPerDirection?: number}} [options]
   * @returns {SessionCrypto}
   */
  complete(peerEphemeralPublicKeyHex, options = {}) {
    this.#requirePending("complete");
    checkOptions(options, "complete", [], ["maxFramesPerDirection"]);
    try {
      if (
        this.#comparedPeerEphemeralPublicKeyHex !== null &&
        this.#comparedPeerEphemeralPublicKeyHex !== peerEphemeralPublicKeyHex
      ) {
        fail(
          "ERR_SESSION_STATE",
          "peer ephemeral key differs from the one the pairing code was derived for",
        );
      }
      const session = establishSession({
        role: this.#role,
        sessionId: this.#sessionId,
        localEphemeralPrivateKey: this.#ephemeralPrivateKey,
        localEphemeralPublicKeyHex: this.#ephemeralPublicKeyHex,
        peerEphemeralPublicKeyHex,
        localIdentityFingerprintHex: this.#localIdentityFingerprintHex,
        peerIdentityFingerprintHex: this.#peerIdentityFingerprintHex,
        maxFramesPerDirection: options.maxFramesPerDirection,
      });
      this.#state = "completed";
      return session;
    } catch (error) {
      this.#state = "aborted";
      throw error;
    } finally {
      // Best-effort: KeyObjects cannot be wiped, so drop the only
      // reference this module holds. See zeroization note in the header.
      this.#ephemeralPrivateKey = null;
    }
  }

  /** Abort the attempt and discard the ephemeral private key. Idempotent. */
  abort() {
    if (this.#state === "pending") this.#state = "aborted";
    this.#ephemeralPrivateKey = null;
  }

  [Symbol.dispose]() {
    this.abort();
  }
}

/**
 * Begin one session-establishment attempt (preferred over the low-level
 * generateEphemeralKeyPair() + establishSession() pair).
 * @param {{role: string, sessionId: number,
 *   localIdentityFingerprintHex: string,
 *   peerIdentityFingerprintHex: string}} params Fingerprints of the two
 *   paired Ed25519 identity keys; they must differ.
 * @returns {SessionHandshake} Send `ephemeralPublicKeyHex` to the peer,
 *   compare pairingConfirmationCode(peerHex) with the peer device, then
 *   complete(peerHex). Transport encoding of the ephemeral key is pending
 *   a spec revision; do not add it to v1 JSON payloads ad hoc.
 */
export function beginSessionHandshake(params) {
  checkOptions(params, "handshake", [
    "role",
    "sessionId",
    "localIdentityFingerprintHex",
    "peerIdentityFingerprintHex",
  ]);
  checkRole(params.role);
  checkNonZeroU32(params.sessionId, "sessionId");
  parseHex(params.localIdentityFingerprintHex, FINGERPRINT_BYTES, "localIdentityFingerprintHex");
  parseHex(params.peerIdentityFingerprintHex, FINGERPRINT_BYTES, "peerIdentityFingerprintHex");
  if (params.localIdentityFingerprintHex === params.peerIdentityFingerprintHex) {
    validationFail("peerIdentityFingerprintHex", "must differ from local identity fingerprint");
  }
  return new SessionHandshake(HANDSHAKE_TOKEN, params);
}

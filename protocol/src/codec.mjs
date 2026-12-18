/**
 * LensMate glasses-to-phone protocol, version 2: binary framing + payload validation.
 *
 * Dependency-free and free of Node-specific APIs so the same logic can be
 * ported line-for-line to C firmware (ESP32-S3) and reused in the phone app.
 * Wire constants are mirrored from ../constants.json, which is the single
 * source of truth; codec.test.mjs fails if the two drift apart.
 *
 * Versioning (see ../README.md for the full decision): version 1 framing is
 * retained only as the bootstrap anchor (`hello_*` / `pairing_*`, plus
 * pre-session `error` / `disconnect`). There is no version 1 session
 * fallback: a version 1 session frame is a downgrade attempt and is
 * rejected. Auth frames are version 2 and carry the sender's X25519
 * ephemeral public key; session traffic travels only inside `sealed_frame`
 * (AES-256-GCM ciphertext + tag, plaintext = the complete inner version 2
 * frame), produced/consumed by ./wire.mjs on top of ./session.mjs.
 *
 * This module validates message *shape* only. It does not perform pairing
 * cryptography, signature verification, or encryption, and it must never be
 * described as doing so. Encoding a session type here produces the *inner*
 * plaintext frame; it must be sealed via ./wire.mjs before transmission,
 * never sent as-is. See ../README.md.
 *
 * Product rules baked into the schema:
 * - Deliberate capture only: control events exist, ambient capture does not.
 * - No capture-light field exists anywhere.
 * - Physical mute state is a first-class field.
 * - No person-identification or lie-detection fields exist.
 * - Pairing carries public keys and fingerprints only, never secrets.
 */

/** Session protocol version implemented by this codec. */
export const PROTOCOL_VERSION = 2;
/** Bootstrap framing version: hello/pairing are always sent in this version. */
export const BOOTSTRAP_PROTOCOL_VERSION = 1;
/** Every frame version this codec can parse, in any context. */
export const SUPPORTED_PROTOCOL_VERSIONS = Object.freeze([1, 2]);
/** Frame magic, ASCII "LM", stored big-endian. */
export const MAGIC = 0x4c4d;
export const HEADER_BYTES = 18;
export const CRC_BYTES = 4;
export const FRAME_OVERHEAD_BYTES = HEADER_BYTES + CRC_BYTES;
/** Hard cap on one whole frame. A receiver never buffers more than this. */
export const MAX_FRAME_BYTES = 16384;
/** Hard cap on a JSON control payload. */
export const MAX_CONTROL_PAYLOAD_BYTES = 4096;
/** Hard cap on the data portion of one media_chunk payload. */
export const MAX_CHUNK_DATA_BYTES = 8192;
/** Hard cap on chunks per transfer; bounds the resume bitmap to 1 KiB. */
export const MAX_CHUNKS_PER_TRANSFER = 8192;
/** Hard cap on one media item, whatever its kind. */
export const MAX_MEDIA_BYTES = 67108864; // 64 MiB
export const MAX_MEDIA_BYTES_BY_KIND = Object.freeze({
  photo: 33554432, // 32 MiB
  video: 67108864, // 64 MiB
  audio: 16777216, // 16 MiB
});
export const MAX_DURATION_MS = 600000; // 10 minutes of video/audio
export const MAX_RESUME_BITMAP_BYTES = 1024;
/**
 * Extra wire bytes a sealed frame adds around an inner frame: outer header
 * + outer CRC + AES-256-GCM tag (18 + 4 + 16). Negotiated `maxFrameBytes`
 * is the outer wire frame, so an inner frame is at most
 * `maxFrameBytes - SEALED_FRAME_OVERHEAD_BYTES`.
 */
export const SEALED_FRAME_OVERHEAD_BYTES = 38;
/** Smallest legal inner frame (header + 1 payload byte + CRC). */
export const MIN_SEALED_PLAINTEXT_BYTES = FRAME_OVERHEAD_BYTES + 1;
/** Largest inner frame that fits inside one maximum outer sealed frame. */
export const MAX_SEALED_PLAINTEXT_BYTES =
  MAX_FRAME_BYTES - SEALED_FRAME_OVERHEAD_BYTES;
/** AES-256-GCM tag size carried at the end of a sealed_frame payload. */
export const SEALED_TAG_BYTES = 16;
/**
 * Pairing-confirmation attempt binding (see the pairing_confirmation
 * validator and buildPairingConfirmationDigestInput below). The digest
 * is SHA-256 over a domain-separated transcript of the decision and
 * the attempt's public values; it is not a MAC/signature and never
 * contains the 8-digit code.
 */
export const PAIRING_CONFIRMATION_DOMAIN = "lensmate-pairing-confirmation-v1";
export const PAIRING_CONFIRMATION_ATTEMPT_DIGEST_BYTES = 32;
export const PAIRING_CONFIRMATION_MIN_EXPIRES_IN_MS = 1000;
export const PAIRING_CONFIRMATION_MAX_EXPIRES_IN_MS = 60000;
/** Exact digest-input length: domain + decision + 2*u32 + 4*32 bytes. */
export const PAIRING_CONFIRMATION_DIGEST_INPUT_BYTES =
  PAIRING_CONFIRMATION_DOMAIN.length + 1 + 4 + 4 + 4 * 32;
/**
 * Pairing repeat-code request (DECIDED D3, docs/pairing-ux.md): the
 * phone owner explicitly taps repeat; the glasses replay the code
 * only through the private glasses speaker. At most 2 repeats per
 * attempt (3 plays total including the initial play), at least
 * PAIRING_REPEAT_MIN_INTERVAL_MS apart, inside the same window.
 * The request digest binds the request ordinal to the attempt
 * exactly like the confirmation digest; the code is never sent.
 */
export const PAIRING_REPEAT_REQUEST_DOMAIN = "lensmate-pairing-repeat-request-v1";
export const PAIRING_REPEAT_REQUEST_DIGEST_BYTES = 32;
export const PAIRING_REPEAT_MIN_EXPIRES_IN_MS = 1000;
export const PAIRING_REPEAT_MAX_EXPIRES_IN_MS = 60000;
export const PAIRING_REPEAT_MAX_REQUESTS_PER_ATTEMPT = 2;
export const PAIRING_REPEAT_MIN_INTERVAL_MS = 1000;
/** Exact digest-input length: domain + 3*u32 + 4*32 bytes. */
export const PAIRING_REPEAT_DIGEST_INPUT_BYTES =
  PAIRING_REPEAT_REQUEST_DOMAIN.length + 4 + 4 + 4 + 4 * 32;
/**
 * Media caps carried on the wire in hello/pairing (mediaCaps).
 * Mirrors media/negotiation.mjs and firmware lm_media_negotiation;
 * media/negotiation-vectors.json is the shared vector set. Unknown
 * codecs/fields, duplicates, irrelevant fields, and out-of-bounds
 * caps are invalid, never ignored: ignoring an unknown offer could
 * silently turn a peer's only format into a different one.
 */
export const MEDIA_CAPS_VERSION = 1;
export const MEDIA_CAPS_KINDS = Object.freeze(["photo", "video", "audio"]);
export const MEDIA_CAPS_CODECS = Object.freeze({
  photo: Object.freeze(["jpeg", "png"]),
  video: Object.freeze(["mp4"]),
  audio: Object.freeze(["opus", "pcm-wav"]),
});
export const MEDIA_CAPS_MAX_OFFERS_PER_KIND = 4;
export const MEDIA_CAPS_AUDIO_SAMPLE_RATE_HZ = 16000;
export const MEDIA_CAPS_AUDIO_CHANNELS = 1;
export const MEDIA_CAPS_PCM_BITS_PER_SAMPLE = 16;
export const MEDIA_CAPS_OPUS_BITRATES_BPS = Object.freeze([16000, 24000, 32000]);

/** Frame flag bits. Unknown bits are rejected. */
export const FLAGS = Object.freeze({ ackRequested: 0x01, retransmit: 0x02 });
const KNOWN_FLAGS_MASK = FLAGS.ackRequested | FLAGS.retransmit;

/**
 * Message type codes. Codes are never reused or renumbered; a retired type
 * keeps its code forever and a new type takes a fresh code.
 */
export const MESSAGE_TYPES = Object.freeze({
  hello_request: 1,
  hello_response: 2,
  pairing_request: 3,
  pairing_response: 4,
  pairing_confirmation: 20,
  pairing_repeat_request: 21,
  auth_challenge: 5,
  auth_response: 6,
  session_ready: 7,
  heartbeat: 8,
  device_status: 9,
  control_event: 10,
  capture_state: 11,
  media_metadata: 12,
  media_chunk: 13,
  ack: 14,
  nack: 15,
  cancel: 16,
  error: 17,
  disconnect: 18,
  sealed_frame: 19,
});

/** Reverse lookup: type code -> type name. */
export const TYPE_NAMES = Object.freeze(
  Object.fromEntries(Object.entries(MESSAGE_TYPES).map(([name, code]) => [code, name])),
);

/** Types whose payload is binary instead of JSON. */
export const BINARY_PAYLOAD_TYPES = Object.freeze(["media_chunk", "sealed_frame"]);

/** Bootstrap types: always version 1 framing, header sessionId 0. */
export const BOOTSTRAP_TYPES = Object.freeze([
  "hello_request",
  "hello_response",
  "pairing_request",
  "pairing_response",
  "pairing_confirmation",
  "pairing_repeat_request",
]);

/** Mutual-auth types: version 2 plaintext, signed-ephemeral exchange. */
export const AUTH_TYPES = Object.freeze(["auth_challenge", "auth_response"]);

/**
 * Types that may appear as the inner plaintext frame of a sealed_frame.
 * Bootstrap/auth/sealed types must never be nested inside a sealed frame.
 * `error`/`disconnect` are inner types after session_ready and plaintext
 * bootstrap types (version 1 or 2) before it; the receiver state machine
 * in ../README.md decides which context is legal when.
 */
export const SEALED_INNER_TYPES = Object.freeze([
  "session_ready",
  "heartbeat",
  "device_status",
  "control_event",
  "capture_state",
  "media_metadata",
  "media_chunk",
  "ack",
  "nack",
  "cancel",
  "error",
  "disconnect",
]);

/**
 * Types allowed before an authenticated session exists. These must carry
 * header sessionId 0. Every other type must carry a non-zero sessionId.
 * `error` and `disconnect` may appear in either state.
 */
export const PRE_SESSION_TYPES = Object.freeze([
  "hello_request",
  "hello_response",
  "pairing_request",
  "pairing_response",
  "pairing_confirmation",
  "pairing_repeat_request",
  "error",
  "disconnect",
]);
const SESSION_ZERO_ONLY = new Set([
  "hello_request",
  "hello_response",
  "pairing_request",
  "pairing_response",
  "pairing_confirmation",
  "pairing_repeat_request",
]);
const SESSION_ANY = new Set(["error", "disconnect"]);

/** Closed value sets. Adding a value is a protocol change; see README. */
export const ENUMS = Object.freeze({
  keyAlgorithm: Object.freeze(["ed25519", "ecdsa_p256_sha256"]),
  ephemeralKeyAlgorithm: Object.freeze(["x25519"]),
  pairingMethod: Object.freeze(["ble_oob", "qr_code", "numeric_comparison"]),
  pairingRejectReason: Object.freeze([
    "user_rejected",
    "timeout",
    "unsupported_key",
    "already_paired",
    "internal_error",
  ]),
  // The first two values are retired version 1 meanings: they stay reserved
  // forever and must never be reused, but a version 2 session_ready must
  // carry "signed_ephemeral_x25519" (validator-enforced below).
  authMethod: Object.freeze([
    "paired_key_signature",
    "transport_bonded_plus_signature",
    "signed_ephemeral_x25519",
  ]),
  muteState: Object.freeze(["muted", "unmuted"]),
  captureState: Object.freeze([
    "idle",
    "listening",
    "capturing_photo",
    "recording_video",
    "recording_audio",
    "processing",
    "playing_answer",
    "error",
  ]),
  controlEvent: Object.freeze([
    "ask",
    "photo",
    "video_start",
    "video_stop",
    "cancel",
    "stop_speech",
    "remember",
  ]),
  mediaKind: Object.freeze(["photo", "video", "audio"]),
  mimeType: Object.freeze(["image/jpeg", "image/png", "video/mp4", "audio/wav", "audio/opus"]),
  ackStatus: Object.freeze(["ok", "complete"]),
  nackReason: Object.freeze([
    "missing_chunk",
    "hash_mismatch",
    "busy",
    "unsupported",
    "invalid_payload",
    "expired",
    "resource_limit",
  ]),
  cancelTarget: Object.freeze(["transfer", "request", "capture", "playback", "session"]),
  cancelReason: Object.freeze([
    "user_cancelled",
    "timeout",
    "disconnect",
    "muted",
    "superseded",
    "error",
  ]),
  errorCode: Object.freeze([
    "unsupported_version",
    "invalid_frame",
    "crc_mismatch",
    "replay_detected",
    "unauthenticated",
    "pairing_rejected",
    "muted",
    "busy",
    "capture_failed",
    "transfer_failed",
    "hash_mismatch",
    "resource_limit",
    "protocol_violation",
    "internal_error",
  ]),
  disconnectReason: Object.freeze([
    "user_requested",
    "session_expired",
    "auth_failed",
    "protocol_error",
    "low_battery",
    "shutdown",
    "transport_lost",
  ]),
});

const UINT32_MAX = 0xffffffff;
const MAX_UPTIME_MS = 315576000000; // 10 years; rejects nonsense clocks
const MAX_EPOCH_MS = 4102444800000; // 2100-01-01T00:00:00Z
const MAX_STORAGE_BYTES = 1099511627776; // 1 TiB
const MAX_PIXELS = 100000000; // bounds image decode work on the phone

/**
 * Typed protocol failure. `code` is stable and machine-readable; `field`
 * names the offending payload field when validation failed.
 */
export class ProtocolError extends Error {
  /**
   * @param {string} code Stable error code, e.g. "ERR_CRC_MISMATCH".
   * @param {string} message Human-readable explanation.
   * @param {{field?: string}} [details]
   */
  constructor(code, message, details = {}) {
    super(message);
    this.name = "ProtocolError";
    this.code = code;
    if (details.field !== undefined) this.field = details.field;
  }
}

function fail(code, message, field) {
  throw new ProtocolError(code, message, field === undefined ? {} : { field });
}

function validationFail(field, message) {
  fail("ERR_VALIDATION", `${field}: ${message}`, field);
}

/* ------------------------------------------------------------------ CRC32 */

// IEEE 802.3 CRC-32 (reflected, polynomial 0xEDB88320, init/xorout
// 0xFFFFFFFF) — the same CRC as Ethernet/ZIP/PNG. Check value:
// crc32("123456789") === 0xCBF43926. CRC detects corruption; it is not a
// MAC and provides no authenticity. Authenticity comes from the secure
// transport plus the app-layer auth exchange.
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

/**
 * Compute CRC-32 over bytes.
 * @param {Uint8Array} bytes
 * @returns {number} Unsigned 32-bit CRC.
 */
export function crc32(bytes) {
  if (!(bytes instanceof Uint8Array)) fail("ERR_VALIDATION", "crc32 expects a Uint8Array");
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) {
    crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/* --------------------------------------------------------- field checking */

const PATTERNS = {
  deviceId: /^[A-Za-z0-9][A-Za-z0-9._-]{7,63}$/,
  versionString: /^[0-9]+\.[0-9]+\.[0-9]+(?:[-.+][A-Za-z0-9.-]+)?$/,
  hardwareRevision: /^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/,
  capability: /^[a-z][a-z0-9_]{0,31}$/,
  hexLower: /^[0-9a-f]+$/,
};

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Reject unknown fields and missing required fields. Unknown fields are
 * never silently ignored: a peer sending one is speaking a
 * different dialect and must be told, not guessed at.
 */
function checkFields(payload, type, required, optional) {
  const allowed = new Set([...required, ...optional]);
  for (const key of Object.keys(payload)) {
    if (!allowed.has(key)) validationFail(`${type}.${key}`, "unknown field");
  }
  for (const key of required) {
    if (!Object.hasOwn(payload, key)) validationFail(`${type}.${key}`, "missing required field");
  }
}

function intField(payload, type, name, { min, max, optional = false }) {
  const value = payload[name];
  if (value === undefined) {
    if (optional) return undefined;
    validationFail(`${type}.${name}`, "missing required field");
  }
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    validationFail(`${type}.${name}`, `must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function boolField(payload, type, name, { optional = false } = {}) {
  const value = payload[name];
  if (value === undefined) {
    if (optional) return undefined;
    validationFail(`${type}.${name}`, "missing required field");
  }
  if (typeof value !== "boolean") validationFail(`${type}.${name}`, "must be a boolean");
  return value;
}

function stringField(payload, type, name, { minLength, maxLength, pattern, optional = false }) {
  const value = payload[name];
  if (value === undefined) {
    if (optional) return undefined;
    validationFail(`${type}.${name}`, "missing required field");
  }
  if (
    typeof value !== "string" ||
    value.length < minLength ||
    value.length > maxLength ||
    (pattern !== undefined && !pattern.test(value))
  ) {
    validationFail(
      `${type}.${name}`,
      `must be a string of ${minLength}..${maxLength} chars matching ${pattern}`,
    );
  }
  return value;
}

function enumField(payload, type, name, values, { optional = false } = {}) {
  const value = payload[name];
  if (value === undefined) {
    if (optional) return undefined;
    validationFail(`${type}.${name}`, "missing required field");
  }
  if (!values.includes(value)) {
    validationFail(`${type}.${name}`, `must be one of: ${values.join(", ")}`);
  }
  return value;
}

/** Lowercase hex only, so one value has exactly one wire spelling. */
function hexField(payload, type, name, { minChars, maxChars, optional = false }) {
  const value = stringField(payload, type, name, {
    minLength: minChars,
    maxLength: maxChars,
    pattern: PATTERNS.hexLower,
    optional,
  });
  if (value !== undefined && value.length % 2 !== 0) {
    validationFail(`${type}.${name}`, "hex string must have an even length");
  }
  return value;
}

function capabilityList(payload, type, name) {
  const value = payload[name];
  if (!Array.isArray(value) || value.length > 16) {
    validationFail(`${type}.${name}`, "must be an array of at most 16 capabilities");
  }
  const seen = new Set();
  for (const item of value) {
    if (typeof item !== "string" || !PATTERNS.capability.test(item)) {
      validationFail(`${type}.${name}`, "each capability must match ^[a-z][a-z0-9_]{0,31}$");
    }
    if (seen.has(item)) validationFail(`${type}.${name}`, "capabilities must be unique");
    seen.add(item);
  }
  return value;
}

function versionList(payload, type, name) {
  const value = payload[name];
  if (!Array.isArray(value) || value.length < 1 || value.length > 16) {
    validationFail(`${type}.${name}`, "must list 1..16 supported versions");
  }
  for (let i = 0; i < value.length; i += 1) {
    if (!Number.isInteger(value[i]) || value[i] < 1 || value[i] > 255) {
      validationFail(`${type}.${name}`, "versions must be integers in [1, 255]");
    }
    if (i > 0 && value[i] <= value[i - 1]) {
      validationFail(`${type}.${name}`, "versions must be unique and ascending");
    }
  }
  return value;
}

/** Resume fields shared by ack and nack. Returns nothing; throws on misuse. */
function checkResumeFields(payload, type) {
  const hasTransfer = payload.transferId !== undefined;
  intField(payload, type, "transferId", { min: 1, max: UINT32_MAX, optional: true });
  intField(payload, type, "nextExpectedChunk", {
    min: 0,
    max: MAX_CHUNKS_PER_TRANSFER,
    optional: true,
  });
  hexField(payload, type, "receivedBitmapHex", {
    minChars: 2,
    maxChars: MAX_RESUME_BITMAP_BYTES * 2,
    optional: true,
  });
  const hasResume =
    payload.nextExpectedChunk !== undefined || payload.receivedBitmapHex !== undefined;
  if (hasResume && !hasTransfer) {
    validationFail(`${type}.transferId`, "required when resume fields are present");
  }
  if (hasTransfer && !hasResume) {
    validationFail(
      `${type}.nextExpectedChunk`,
      "transfer ack/nack must carry nextExpectedChunk and/or receivedBitmapHex",
    );
  }
}

/**
 * Negotiated sizes: `maxFrameBytes` is the outer sealed wire frame. A media
 * chunk travels as chunk data + 8-byte chunk sub-header inside an inner
 * frame (FRAME_OVERHEAD_BYTES) inside a sealed frame
 * (SEALED_FRAME_OVERHEAD_BYTES), and all of it must fit.
 */
function checkNegotiatedChunkFits(payload, type) {
  const needed =
    payload.maxChunkBytes + 8 + FRAME_OVERHEAD_BYTES + SEALED_FRAME_OVERHEAD_BYTES;
  if (needed > payload.maxFrameBytes) {
    validationFail(
      `${type}.maxChunkBytes`,
      "chunk plus inner and sealed framing must fit in maxFrameBytes",
    );
  }
}


/* ------------------------------------------------------------ media caps */
/* Strict wire validation of mediaCaps, mirroring
 * media/negotiation.mjs validateMediaCaps + negotiateMedia version
 * rule and firmware lm_media_caps_validate. Bounds/floors live in
 * docs/media-negotiation.md; floors are a negotiation concern, not
 * a shape concern, so below-floor caps are valid shape here and
 * are refused/reported by negotiation, never silently degraded. */
const MEDIA_CAP_FIELDS = Object.freeze({
  jpeg: Object.freeze(["maxWidth", "maxHeight", "maxBytes"]),
  png: Object.freeze(["maxWidth", "maxHeight", "maxBytes"]),
  mp4: Object.freeze([
    "maxWidth", "maxHeight", "maxFps", "maxDurationMs", "maxBitrateBps", "maxBytes",
  ]),
  opus: Object.freeze(["sampleRateHz", "channels", "bitrateBps"]),
  "pcm-wav": Object.freeze(["sampleRateHz", "channels", "bitsPerSample"]),
});
const MEDIA_CAPS_LIMITS = Object.freeze({
  minDimension: 16, maxDimension: 8192, maxPixels: 8192 * 4096,
  minPhotoBytes: 1024, maxPhotoBytes: 64 * 1024 * 1024,
  minVideoBytes: 1024, maxVideoBytes: 512 * 1024 * 1024,
  minFps: 1, maxFps: 60, minDurationMs: 100, maxDurationMs: 600000,
  minVideoBitrateBps: 50000, maxVideoBitrateBps: 50000000,
});

function mediaCapsFail(field, message) {
  validationFail(field, message);
}

function checkMediaCapInt(offer, field, name, min, max) {
  const value = offer[name];
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    mediaCapsFail(field, `${name} must be an integer in [${min}, ${max}]`);
  }
}

/**
 * Validate one peer's wire media caps. Throws ProtocolError
 * ERR_VALIDATION (field under `fieldPrefix`, default "mediaCaps")
 * on unknown version/codec/field, duplicate offers, missing or
 * irrelevant cap fields, empty/oversize offer lists, or
 * out-of-bounds caps. A kind with no offers is absent, never an
 * empty array. Returns the caps for chaining.
 */
export function validateMediaCaps(caps, fieldPrefix = "mediaCaps") {
  if (!isPlainObject(caps)) mediaCapsFail(fieldPrefix, "must be a plain object");
  for (const key of Object.keys(caps)) {
    if (key !== "version" && !MEDIA_CAPS_KINDS.includes(key)) {
      mediaCapsFail(`${fieldPrefix}.${key}`, "unknown field");
    }
  }
  if (caps.version !== MEDIA_CAPS_VERSION) {
    // A version above 1 is refused, not guessed at: the meaning of
    // its fields is unknown. Missing/non-integer is equally invalid.
    mediaCapsFail(`${fieldPrefix}.version`, `must be ${MEDIA_CAPS_VERSION}`);
  }
  const L = MEDIA_CAPS_LIMITS;
  for (const kind of MEDIA_CAPS_KINDS) {
    if (!(kind in caps)) continue;
    const field = `${fieldPrefix}.${kind}`;
    const offers = caps[kind];
    if (!Array.isArray(offers) || offers.length < 1 ||
        offers.length > MEDIA_CAPS_MAX_OFFERS_PER_KIND) {
      mediaCapsFail(field, `must be an array of 1..${MEDIA_CAPS_MAX_OFFERS_PER_KIND} offers`);
    }
    const seen = new Set();
    for (const offer of offers) {
      if (!isPlainObject(offer)) mediaCapsFail(field, "each offer must be a plain object");
      if (!MEDIA_CAPS_CODECS[kind].includes(offer.codec)) {
        mediaCapsFail(field, `unknown codec for ${kind}`);
      }
      if (seen.has(offer.codec)) mediaCapsFail(field, `duplicate codec ${offer.codec}`);
      seen.add(offer.codec);
      const fields = MEDIA_CAP_FIELDS[offer.codec];
      for (const key of Object.keys(offer)) {
        if (key !== "codec" && !fields.includes(key)) {
          mediaCapsFail(field, `unexpected field ${key} for ${offer.codec}`);
        }
      }
      for (const name of fields) {
        if (!(name in offer)) mediaCapsFail(field, `missing ${name} for ${offer.codec}`);
      }
      if (kind === "photo" || kind === "video") {
        checkMediaCapInt(offer, field, "maxWidth", L.minDimension, L.maxDimension);
        checkMediaCapInt(offer, field, "maxHeight", L.minDimension, L.maxDimension);
        if (offer.maxWidth * offer.maxHeight > L.maxPixels) {
          mediaCapsFail(field, "pixel count out of bounds");
        }
      }
      if (kind === "photo") {
        checkMediaCapInt(offer, field, "maxBytes", L.minPhotoBytes, L.maxPhotoBytes);
      } else if (kind === "video") {
        checkMediaCapInt(offer, field, "maxFps", L.minFps, L.maxFps);
        checkMediaCapInt(offer, field, "maxDurationMs", L.minDurationMs, L.maxDurationMs);
        checkMediaCapInt(offer, field, "maxBitrateBps", L.minVideoBitrateBps, L.maxVideoBitrateBps);
        checkMediaCapInt(offer, field, "maxBytes", L.minVideoBytes, L.maxVideoBytes);
      } else {
        // Audio is pinned to the internal pipeline format; negotiation
        // never resamples or re-channels to make an offer fit.
        if (offer.sampleRateHz !== MEDIA_CAPS_AUDIO_SAMPLE_RATE_HZ) {
          mediaCapsFail(field, `sampleRateHz must be ${MEDIA_CAPS_AUDIO_SAMPLE_RATE_HZ}`);
        }
        if (offer.channels !== MEDIA_CAPS_AUDIO_CHANNELS) {
          mediaCapsFail(field, `channels must be ${MEDIA_CAPS_AUDIO_CHANNELS}`);
        }
        if (offer.codec === "opus" &&
            !MEDIA_CAPS_OPUS_BITRATES_BPS.includes(offer.bitrateBps)) {
          mediaCapsFail(field, "bitrateBps is not an allowed operating point");
        }
        if (offer.codec === "pcm-wav" &&
            offer.bitsPerSample !== MEDIA_CAPS_PCM_BITS_PER_SAMPLE) {
          mediaCapsFail(field, `bitsPerSample must be ${MEDIA_CAPS_PCM_BITS_PER_SAMPLE}`);
        }
      }
    }
  }
  return caps;
}

function mediaCapsField(payload, type) {
  if (!Object.hasOwn(payload, "mediaCaps")) {
    validationFail(`${type}.mediaCaps`, "missing required field");
  }
  validateMediaCaps(payload.mediaCaps, `${type}.mediaCaps`);
}

/**
 * Exact caps equality for the hello -> pairing consistency rule:
 * the caps a peer advertises in pairing must be byte-for-byte the
 * caps it advertised in hello for the same attempt (offer order is
 * preference order, so order matters). Any change aborts pairing;
 * there is no mid-attempt downgrade. Both inputs are validated.
 */
export function mediaCapsEqual(a, b) {
  validateMediaCaps(a);
  validateMediaCaps(b);
  const canonical = (caps) => JSON.stringify({
    version: caps.version,
    photo: caps.photo ?? null,
    video: caps.video ?? null,
    audio: caps.audio ?? null,
  }, (key, value) => {
    if (isPlainObject(value)) {
      return Object.fromEntries(
        Object.keys(value).sort().map((k) => [k, value[k]]));
    }
    return value;
  });
  return canonical(a) === canonical(b);
}

/* ------------------------------------------------------ payload validators */

const VALIDATORS = {
  hello_request(p, t) {
    checkFields(p, t, ["deviceId", "supportedVersions", "capabilities", "firmwareVersion", "hardwareRevision", "mediaCaps"], []);
    stringField(p, t, "deviceId", { minLength: 8, maxLength: 64, pattern: PATTERNS.deviceId });
    versionList(p, t, "supportedVersions");
    capabilityList(p, t, "capabilities");
    stringField(p, t, "firmwareVersion", { minLength: 5, maxLength: 32, pattern: PATTERNS.versionString });
    stringField(p, t, "hardwareRevision", { minLength: 1, maxLength: 32, pattern: PATTERNS.hardwareRevision });
    mediaCapsField(p, t);
  },

  hello_response(p, t) {
    checkFields(p, t, ["selectedVersion", "appVersion", "capabilities", "pairingRequired", "maxFrameBytes", "maxChunkBytes", "mediaCaps"], []);
    // Fail closed on downgrade: this codec establishes version 2 sessions
    // only. A peer without version 2 gets error/unsupported_version, never
    // a selectedVersion of 1 followed by plaintext session traffic.
    if (p.selectedVersion !== PROTOCOL_VERSION) {
      validationFail(
        `${t}.selectedVersion`,
        `must be ${PROTOCOL_VERSION}; version 1 has no session fallback`,
      );
    }
    stringField(p, t, "appVersion", { minLength: 5, maxLength: 32, pattern: PATTERNS.versionString });
    capabilityList(p, t, "capabilities");
    boolField(p, t, "pairingRequired");
    intField(p, t, "maxFrameBytes", { min: 1024, max: MAX_FRAME_BYTES });
    intField(p, t, "maxChunkBytes", { min: 256, max: MAX_CHUNK_DATA_BYTES });
    checkNegotiatedChunkFits(p, t);
    mediaCapsField(p, t);
  },

  pairing_request(p, t) {
    // Public key and fingerprint only. A private key, PIN, or any other
    // secret must never appear in this (or any) message.
    checkFields(p, t, ["deviceId", "publicKeyHex", "fingerprintHex", "keyAlgorithm", "pairingMethod", "requestedCapabilities", "mediaCaps"], []);
    stringField(p, t, "deviceId", { minLength: 8, maxLength: 64, pattern: PATTERNS.deviceId });
    hexField(p, t, "publicKeyHex", { minChars: 64, maxChars: 256 });
    hexField(p, t, "fingerprintHex", { minChars: 64, maxChars: 64 });
    enumField(p, t, "keyAlgorithm", ENUMS.keyAlgorithm);
    enumField(p, t, "pairingMethod", ENUMS.pairingMethod);
    capabilityList(p, t, "requestedCapabilities");
    mediaCapsField(p, t);
  },

  pairing_response(p, t) {
    checkFields(p, t, ["accepted", "sessionId"], ["phonePublicKeyHex", "phoneFingerprintHex", "keyAlgorithm", "reason", "mediaCaps"]);
    boolField(p, t, "accepted");
    intField(p, t, "sessionId", { min: 0, max: UINT32_MAX });
    if (p.accepted) {
      if (p.sessionId === 0) validationFail(`${t}.sessionId`, "accepted pairing must assign a non-zero sessionId");
      hexField(p, t, "phonePublicKeyHex", { minChars: 64, maxChars: 256 });
      hexField(p, t, "phoneFingerprintHex", { minChars: 64, maxChars: 64 });
      enumField(p, t, "keyAlgorithm", ENUMS.keyAlgorithm);
      mediaCapsField(p, t);
      if (p.reason !== undefined) validationFail(`${t}.reason`, "must be absent when accepted");
    } else {
      if (p.sessionId !== 0) validationFail(`${t}.sessionId`, "rejected pairing must use sessionId 0");
      enumField(p, t, "reason", ENUMS.pairingRejectReason);
      for (const key of ["phonePublicKeyHex", "phoneFingerprintHex", "keyAlgorithm", "mediaCaps"]) {
        if (p[key] !== undefined) validationFail(`${t}.${key}`, "must be absent when rejected");
      }
    }
  },

  pairing_confirmation(p, t) {
    // Phone-to-glasses owner decision for one pairing attempt. The
    // 8-digit code itself has no field here and must never be sent:
    // the decision is bound to the attempt session, both identity
    // fingerprints, and both ephemeral public keys, plus an expiry
    // and a domain-separated SHA-256 attempt digest over exactly
    // those values (buildPairingConfirmationDigestInput). Shape only:
    // the receiver must still check every bound value against the
    // live attempt, recompute the digest, enforce the pairing-window
    // / auth deadlines, and reject duplicates/replays -- aborting the
    // attempt on any mismatch, expiry, or confirmed=false. This
    // signal alone never authenticates or completes pairing; the
    // physical glasses accept and mutual signed-ephemeral auth are
    // still required.
    checkFields(
      p,
      t,
      [
        "confirmed",
        "sessionId",
        "glassesFingerprintHex",
        "phoneFingerprintHex",
        "glassesEphemeralPublicKeyHex",
        "phoneEphemeralPublicKeyHex",
        "expiresInMs",
        "attemptDigestHex",
      ],
      [],
    );
    boolField(p, t, "confirmed");
    intField(p, t, "sessionId", { min: 1, max: UINT32_MAX });
    hexField(p, t, "glassesFingerprintHex", { minChars: 64, maxChars: 64 });
    hexField(p, t, "phoneFingerprintHex", { minChars: 64, maxChars: 64 });
    hexField(p, t, "glassesEphemeralPublicKeyHex", { minChars: 64, maxChars: 64 });
    hexField(p, t, "phoneEphemeralPublicKeyHex", { minChars: 64, maxChars: 64 });
    intField(p, t, "expiresInMs", {
      min: PAIRING_CONFIRMATION_MIN_EXPIRES_IN_MS,
      max: PAIRING_CONFIRMATION_MAX_EXPIRES_IN_MS,
    });
    hexField(p, t, "attemptDigestHex", { minChars: 64, maxChars: 64 });
    if (p.glassesFingerprintHex === p.phoneFingerprintHex) {
      validationFail(`${t}.phoneFingerprintHex`, "must differ from glassesFingerprintHex");
    }
    if (p.glassesEphemeralPublicKeyHex === p.phoneEphemeralPublicKeyHex) {
      validationFail(
        `${t}.phoneEphemeralPublicKeyHex`,
        "must differ from glassesEphemeralPublicKeyHex",
      );
    }
  },

  pairing_repeat_request(p, t) {
    // D3 repeat-code request. Shape only: the receiver must match
    // every bound value against the live attempt, recompute the
    // request digest, enforce next-requestId, the per-attempt cap,
    // the minimum interval, and the pairing-window deadline, and
    // replay nothing on any failure. The code has no field here.
    checkFields(
      p,
      t,
      [
        "sessionId",
        "requestId",
        "glassesFingerprintHex",
        "phoneFingerprintHex",
        "glassesEphemeralPublicKeyHex",
        "phoneEphemeralPublicKeyHex",
        "expiresInMs",
        "requestDigestHex",
      ],
      [],
    );
    intField(p, t, "sessionId", { min: 1, max: UINT32_MAX });
    intField(p, t, "requestId", {
      min: 1,
      max: PAIRING_REPEAT_MAX_REQUESTS_PER_ATTEMPT,
    });
    hexField(p, t, "glassesFingerprintHex", { minChars: 64, maxChars: 64 });
    hexField(p, t, "phoneFingerprintHex", { minChars: 64, maxChars: 64 });
    hexField(p, t, "glassesEphemeralPublicKeyHex", { minChars: 64, maxChars: 64 });
    hexField(p, t, "phoneEphemeralPublicKeyHex", { minChars: 64, maxChars: 64 });
    intField(p, t, "expiresInMs", {
      min: PAIRING_REPEAT_MIN_EXPIRES_IN_MS,
      max: PAIRING_REPEAT_MAX_EXPIRES_IN_MS,
    });
    hexField(p, t, "requestDigestHex", { minChars: 64, maxChars: 64 });
    if (p.glassesFingerprintHex === p.phoneFingerprintHex) {
      validationFail(`${t}.phoneFingerprintHex`, "must differ from glassesFingerprintHex");
    }
    if (p.glassesEphemeralPublicKeyHex === p.phoneEphemeralPublicKeyHex) {
      validationFail(
        `${t}.phoneEphemeralPublicKeyHex`,
        "must differ from glassesEphemeralPublicKeyHex",
      );
    }
  },

  auth_challenge(p, t) {
    // The nonce and ephemeral public key are public. Freshness and
    // unpredictability are the job of the crypto layer that generates
    // them; the codec only checks shape. Version 2 auth is exactly
    // Ed25519 identity + X25519 ephemeral; anything else fails closed
    // here rather than negotiating weaker/unknown primitives.
    checkFields(
      p,
      t,
      ["challengeId", "nonceHex", "expiresInMs", "keyAlgorithm", "ephemeralPublicKeyHex", "ephemeralKeyAlgorithm"],
      [],
    );
    intField(p, t, "challengeId", { min: 1, max: UINT32_MAX });
    hexField(p, t, "nonceHex", { minChars: 64, maxChars: 64 });
    intField(p, t, "expiresInMs", { min: 1000, max: 60000 });
    if (p.keyAlgorithm !== "ed25519") {
      validationFail(`${t}.keyAlgorithm`, 'must be "ed25519" in protocol version 2');
    }
    hexField(p, t, "ephemeralPublicKeyHex", { minChars: 64, maxChars: 64 });
    enumField(p, t, "ephemeralKeyAlgorithm", ENUMS.ephemeralKeyAlgorithm);
  },

  auth_response(p, t) {
    // Carries the responder's ephemeral public key and an Ed25519
    // signature over the version 2 transcript, which binds BOTH ephemeral
    // keys and BOTH identity fingerprints (see session.mjs
    // buildAuthTranscript). This codec does not verify the signature;
    // verification against the paired public key is mandatory before
    // session keys are derived or session_ready is sent/accepted.
    checkFields(
      p,
      t,
      ["challengeId", "signatureHex", "keyAlgorithm", "ephemeralPublicKeyHex", "ephemeralKeyAlgorithm"],
      [],
    );
    intField(p, t, "challengeId", { min: 1, max: UINT32_MAX });
    hexField(p, t, "signatureHex", { minChars: 128, maxChars: 128 });
    if (p.keyAlgorithm !== "ed25519") {
      validationFail(`${t}.keyAlgorithm`, 'must be "ed25519" in protocol version 2');
    }
    hexField(p, t, "ephemeralPublicKeyHex", { minChars: 64, maxChars: 64 });
    enumField(p, t, "ephemeralKeyAlgorithm", ENUMS.ephemeralKeyAlgorithm);
  },

  session_ready(p, t) {
    // Inner plaintext of the first phone->glasses sealed_frame; it proves
    // the phone derived the session keys. Never sent unsealed.
    checkFields(p, t, ["heartbeatIntervalMs", "maxFrameBytes", "maxChunkBytes", "authMethod"], []);
    intField(p, t, "heartbeatIntervalMs", { min: 1000, max: 60000 });
    intField(p, t, "maxFrameBytes", { min: 1024, max: MAX_FRAME_BYTES });
    intField(p, t, "maxChunkBytes", { min: 256, max: MAX_CHUNK_DATA_BYTES });
    if (p.authMethod !== "signed_ephemeral_x25519") {
      validationFail(
        `${t}.authMethod`,
        'must be "signed_ephemeral_x25519" in protocol version 2',
      );
    }
    checkNegotiatedChunkFits(p, t);
  },

  heartbeat(p, t) {
    checkFields(p, t, ["uptimeMs"], []);
    intField(p, t, "uptimeMs", { min: 0, max: MAX_UPTIME_MS });
  },

  device_status(p, t) {
    checkFields(
      p,
      t,
      ["batteryPercent", "charging", "muteState", "captureState", "storageFreeBytes"],
      ["temperatureCelsius", "lastErrorCode"],
    );
    intField(p, t, "batteryPercent", { min: 0, max: 100 });
    boolField(p, t, "charging");
    enumField(p, t, "muteState", ENUMS.muteState);
    enumField(p, t, "captureState", ENUMS.captureState);
    intField(p, t, "storageFreeBytes", { min: 0, max: MAX_STORAGE_BYTES });
    if (p.temperatureCelsius !== undefined) {
      const v = p.temperatureCelsius;
      if (typeof v !== "number" || !Number.isFinite(v) || v < -20 || v > 80) {
        validationFail(`${t}.temperatureCelsius`, "must be a number in [-20, 80]");
      }
    }
    enumField(p, t, "lastErrorCode", ENUMS.errorCode, { optional: true });
  },

  control_event(p, t) {
    // A deliberate owner action only (physical control or explicit phone
    // UI). Receivers must refuse ask/photo/video/remember while muted or
    // unauthenticated; the codec cannot enforce origin or mute by itself.
    checkFields(p, t, ["event", "requestId", "uptimeMs"], []);
    enumField(p, t, "event", ENUMS.controlEvent);
    intField(p, t, "requestId", { min: 1, max: UINT32_MAX });
    intField(p, t, "uptimeMs", { min: 0, max: MAX_UPTIME_MS });
  },

  capture_state(p, t) {
    checkFields(p, t, ["state", "requestId", "muteState"], ["mediaKind", "startedAtUptimeMs"]);
    enumField(p, t, "state", ENUMS.captureState);
    intField(p, t, "requestId", { min: 0, max: UINT32_MAX });
    enumField(p, t, "muteState", ENUMS.muteState);
    enumField(p, t, "mediaKind", ENUMS.mediaKind, { optional: true });
    intField(p, t, "startedAtUptimeMs", { min: 0, max: MAX_UPTIME_MS, optional: true });
    const kindByState = {
      capturing_photo: "photo",
      recording_video: "video",
      recording_audio: "audio",
    };
    const requiredKind = kindByState[p.state];
    if (requiredKind !== undefined && p.mediaKind !== requiredKind) {
      validationFail(`${t}.mediaKind`, `state ${p.state} requires mediaKind "${requiredKind}"`);
    }
    if (p.state === "idle" && p.requestId !== 0) {
      validationFail(`${t}.requestId`, "idle state must use requestId 0");
    }
    if (p.state !== "idle" && p.state !== "error" && p.requestId === 0) {
      validationFail(`${t}.requestId`, `state ${p.state} requires a non-zero requestId`);
    }
  },

  media_metadata(p, t) {
    checkFields(
      p,
      t,
      ["transferId", "requestId", "kind", "mimeType", "totalBytes", "chunkSize", "chunkCount", "sha256Hex"],
      ["width", "height", "durationMs", "capturedAtEpochMs"],
    );
    intField(p, t, "transferId", { min: 1, max: UINT32_MAX });
    intField(p, t, "requestId", { min: 1, max: UINT32_MAX });
    enumField(p, t, "kind", ENUMS.mediaKind);
    enumField(p, t, "mimeType", ENUMS.mimeType);
    const mimePrefix = { photo: "image/", video: "video/", audio: "audio/" }[p.kind];
    if (!p.mimeType.startsWith(mimePrefix)) {
      validationFail(`${t}.mimeType`, `kind ${p.kind} requires a ${mimePrefix}* mime type`);
    }
    intField(p, t, "totalBytes", { min: 1, max: MAX_MEDIA_BYTES_BY_KIND[p.kind] });
    intField(p, t, "chunkSize", { min: 1, max: MAX_CHUNK_DATA_BYTES });
    intField(p, t, "chunkCount", { min: 1, max: MAX_CHUNKS_PER_TRANSFER });
    if (p.chunkCount !== Math.ceil(p.totalBytes / p.chunkSize)) {
      validationFail(`${t}.chunkCount`, "must equal ceil(totalBytes / chunkSize)");
    }
    hexField(p, t, "sha256Hex", { minChars: 64, maxChars: 64 });
    intField(p, t, "capturedAtEpochMs", { min: 0, max: MAX_EPOCH_MS, optional: true });
    if (p.kind === "audio") {
      if (p.width !== undefined || p.height !== undefined) {
        validationFail(`${t}.width`, "audio must not carry width/height");
      }
    } else {
      intField(p, t, "width", { min: 16, max: 16384 });
      intField(p, t, "height", { min: 16, max: 16384 });
      if (p.width * p.height > MAX_PIXELS) {
        validationFail(`${t}.width`, `width*height must be at most ${MAX_PIXELS}`);
      }
    }
    if (p.kind === "photo") {
      if (p.durationMs !== undefined) validationFail(`${t}.durationMs`, "photo must not carry durationMs");
    } else {
      intField(p, t, "durationMs", { min: 1, max: MAX_DURATION_MS });
    }
  },

  media_chunk(p, t) {
    // Binary on the wire; this validates the decoded in-memory form.
    checkFields(p, t, ["transferId", "chunkIndex", "data"], []);
    intField(p, t, "transferId", { min: 1, max: UINT32_MAX });
    intField(p, t, "chunkIndex", { min: 0, max: MAX_CHUNKS_PER_TRANSFER - 1 });
    if (!(p.data instanceof Uint8Array)) {
      validationFail(`${t}.data`, "must be a Uint8Array");
    }
    if (p.data.length < 1 || p.data.length > MAX_CHUNK_DATA_BYTES) {
      validationFail(`${t}.data`, `must be 1..${MAX_CHUNK_DATA_BYTES} bytes`);
    }
  },

  ack(p, t) {
    checkFields(p, t, ["ackedSequence", "status"], ["transferId", "nextExpectedChunk", "receivedBitmapHex"]);
    intField(p, t, "ackedSequence", { min: 1, max: UINT32_MAX });
    enumField(p, t, "status", ENUMS.ackStatus);
    checkResumeFields(p, t);
  },

  nack(p, t) {
    checkFields(
      p,
      t,
      ["nackedSequence", "reason"],
      ["transferId", "nextExpectedChunk", "receivedBitmapHex", "missingChunks", "retryAfterMs"],
    );
    intField(p, t, "nackedSequence", { min: 1, max: UINT32_MAX });
    enumField(p, t, "reason", ENUMS.nackReason);
    checkResumeFields(p, t);
    if (p.missingChunks !== undefined) {
      if (p.transferId === undefined) {
        validationFail(`${t}.transferId`, "required when missingChunks is present");
      }
      if (!Array.isArray(p.missingChunks) || p.missingChunks.length > 256) {
        validationFail(`${t}.missingChunks`, "must be an array of at most 256 chunk indexes");
      }
      for (let i = 0; i < p.missingChunks.length; i += 1) {
        const v = p.missingChunks[i];
        if (!Number.isInteger(v) || v < 0 || v >= MAX_CHUNKS_PER_TRANSFER) {
          validationFail(`${t}.missingChunks`, "indexes must be integers in range");
        }
        if (i > 0 && v <= p.missingChunks[i - 1]) {
          validationFail(`${t}.missingChunks`, "indexes must be unique and ascending");
        }
      }
    }
    intField(p, t, "retryAfterMs", { min: 0, max: 60000, optional: true });
  },

  cancel(p, t) {
    checkFields(p, t, ["target", "reason"], ["transferId", "requestId"]);
    enumField(p, t, "target", ENUMS.cancelTarget);
    enumField(p, t, "reason", ENUMS.cancelReason);
    intField(p, t, "transferId", { min: 1, max: UINT32_MAX, optional: true });
    intField(p, t, "requestId", { min: 1, max: UINT32_MAX, optional: true });
    if (p.target === "transfer") {
      if (p.transferId === undefined) validationFail(`${t}.transferId`, "required for target transfer");
      if (p.requestId !== undefined) validationFail(`${t}.requestId`, "must be absent for target transfer");
    } else if (p.target === "session") {
      if (p.transferId !== undefined || p.requestId !== undefined) {
        validationFail(`${t}.target`, "session cancel carries no transferId/requestId");
      }
    } else {
      if (p.requestId === undefined) validationFail(`${t}.requestId`, `required for target ${p.target}`);
      if (p.transferId !== undefined) validationFail(`${t}.transferId`, `must be absent for target ${p.target}`);
    }
  },

  error(p, t) {
    checkFields(p, t, ["code", "message", "retryable"], ["relatedSequence"]);
    enumField(p, t, "code", ENUMS.errorCode);
    // Free text is for diagnostics only: bounded, no control characters,
    // and senders must never put personal data or secrets in it.
    const message = stringField(p, t, "message", { minLength: 1, maxLength: 256 });
    // eslint-disable-next-line no-control-regex
    if (/[\u0000-\u001f\u007f]/.test(message)) {
      validationFail(`${t}.message`, "must not contain control characters");
    }
    boolField(p, t, "retryable");
    intField(p, t, "relatedSequence", { min: 1, max: UINT32_MAX, optional: true });
  },

  disconnect(p, t) {
    checkFields(p, t, ["reason", "willReconnect"], ["retryAfterMs"]);
    enumField(p, t, "reason", ENUMS.disconnectReason);
    boolField(p, t, "willReconnect");
    intField(p, t, "retryAfterMs", { min: 0, max: 3600000, optional: true });
    if (!p.willReconnect && p.retryAfterMs !== undefined) {
      validationFail(`${t}.retryAfterMs`, "must be absent when willReconnect is false");
    }
  },

  sealed_frame(p, t) {
    // Binary on the wire: ciphertext bytes followed by the 16-byte
    // AES-256-GCM tag. The plaintext is the complete inner version 2
    // frame. This validates the decoded in-memory form only; tag
    // verification and inner-frame rules live in session.mjs / wire.mjs.
    checkFields(p, t, ["ciphertext", "authTag"], []);
    if (!(p.ciphertext instanceof Uint8Array)) {
      validationFail(`${t}.ciphertext`, "must be a Uint8Array");
    }
    if (
      p.ciphertext.length < MIN_SEALED_PLAINTEXT_BYTES ||
      p.ciphertext.length > MAX_SEALED_PLAINTEXT_BYTES
    ) {
      validationFail(
        `${t}.ciphertext`,
        `must be ${MIN_SEALED_PLAINTEXT_BYTES}..${MAX_SEALED_PLAINTEXT_BYTES} bytes`,
      );
    }
    if (!(p.authTag instanceof Uint8Array) || p.authTag.length !== SEALED_TAG_BYTES) {
      validationFail(`${t}.authTag`, `must be a Uint8Array of ${SEALED_TAG_BYTES} bytes`);
    }
  },
};

/**
 * Validate a payload object for a message type. Throws ProtocolError with
 * code ERR_VALIDATION (and `.field`) on the first problem found.
 * @param {string} type Message type name, e.g. "device_status".
 * @param {object} payload
 * @returns {object} The same payload, for chaining.
 */
export function validatePayload(type, payload) {
  if (!Object.hasOwn(MESSAGE_TYPES, type)) {
    fail("ERR_UNKNOWN_TYPE", `unknown message type: ${String(type)}`);
  }
  if (!isPlainObject(payload)) validationFail(type, "payload must be a plain object");
  VALIDATORS[type](payload, type);
  return payload;
}

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/**
 * Exact bytes hashed (SHA-256) into pairing_confirmation's
 * attemptDigestHex:
 *
 *   "lensmate-pairing-confirmation-v1" || confirmed (0x00/0x01) ||
 *   sessionId (u32 BE) || expiresInMs (u32 BE) ||
 *   glassesFingerprint || phoneFingerprint ||
 *   glassesEphemeralPublicKey || phoneEphemeralPublicKey
 *
 * Fixed lengths everywhere, so no separators are needed. The sender
 * hashes this with its platform SHA-256 and sends the lowercase hex
 * digest as attemptDigestHex; the receiver recomputes it from the
 * live attempt's values (not merely the claimed ones) and compares.
 * The 8-digit code is deliberately not an input: it is a comparison
 * aid for the owner, never a wire value.
 * @param {{confirmed: boolean, sessionId: number,
 *   glassesFingerprintHex: string, phoneFingerprintHex: string,
 *   glassesEphemeralPublicKeyHex: string,
 *   phoneEphemeralPublicKeyHex: string, expiresInMs: number}} params
 * @returns {Uint8Array} PAIRING_CONFIRMATION_DIGEST_INPUT_BYTES bytes.
 */
export function buildPairingConfirmationDigestInput(params) {
  const t = "pairing_confirmation";
  if (!isPlainObject(params)) validationFail(t, "params must be a plain object");
  checkFields(
    params,
    t,
    [
      "confirmed",
      "sessionId",
      "glassesFingerprintHex",
      "phoneFingerprintHex",
      "glassesEphemeralPublicKeyHex",
      "phoneEphemeralPublicKeyHex",
      "expiresInMs",
    ],
    [],
  );
  boolField(params, t, "confirmed");
  intField(params, t, "sessionId", { min: 1, max: UINT32_MAX });
  hexField(params, t, "glassesFingerprintHex", { minChars: 64, maxChars: 64 });
  hexField(params, t, "phoneFingerprintHex", { minChars: 64, maxChars: 64 });
  hexField(params, t, "glassesEphemeralPublicKeyHex", { minChars: 64, maxChars: 64 });
  hexField(params, t, "phoneEphemeralPublicKeyHex", { minChars: 64, maxChars: 64 });
  intField(params, t, "expiresInMs", {
    min: PAIRING_CONFIRMATION_MIN_EXPIRES_IN_MS,
    max: PAIRING_CONFIRMATION_MAX_EXPIRES_IN_MS,
  });
  if (params.glassesFingerprintHex === params.phoneFingerprintHex) {
    validationFail(`${t}.phoneFingerprintHex`, "must differ from glassesFingerprintHex");
  }
  if (params.glassesEphemeralPublicKeyHex === params.phoneEphemeralPublicKeyHex) {
    validationFail(
      `${t}.phoneEphemeralPublicKeyHex`,
      "must differ from glassesEphemeralPublicKeyHex",
    );
  }
  const out = new Uint8Array(PAIRING_CONFIRMATION_DIGEST_INPUT_BYTES);
  const view = new DataView(out.buffer);
  let offset = 0;
  for (const ch of PAIRING_CONFIRMATION_DOMAIN) {
    out[offset] = ch.charCodeAt(0);
    offset += 1;
  }
  out[offset] = params.confirmed ? 1 : 0;
  offset += 1;
  view.setUint32(offset, params.sessionId, false);
  offset += 4;
  view.setUint32(offset, params.expiresInMs, false);
  offset += 4;
  for (const hex of [
    params.glassesFingerprintHex,
    params.phoneFingerprintHex,
    params.glassesEphemeralPublicKeyHex,
    params.phoneEphemeralPublicKeyHex,
  ]) {
    out.set(hexToBytes(hex), offset);
    offset += 32;
  }
  return out;
}

/**
 * Exact bytes hashed (SHA-256) into pairing_repeat_request's
 * requestDigestHex:
 *
 *   "lensmate-pairing-repeat-request-v1" || sessionId (u32 BE) ||
 *   requestId (u32 BE) || expiresInMs (u32 BE) ||
 *   glassesFingerprint || phoneFingerprint ||
 *   glassesEphemeralPublicKey || phoneEphemeralPublicKey
 *
 * The requestId inside the digest makes each repeat ordinal a
 * distinct request: a replayed first repeat cannot pass as the
 * second. The 8-digit code is deliberately not an input.
 */
export function buildPairingRepeatRequestDigestInput(params) {
  const t = "pairing_repeat_request";
  if (!isPlainObject(params)) validationFail(t, "params must be a plain object");
  checkFields(
    params,
    t,
    [
      "sessionId",
      "requestId",
      "glassesFingerprintHex",
      "phoneFingerprintHex",
      "glassesEphemeralPublicKeyHex",
      "phoneEphemeralPublicKeyHex",
      "expiresInMs",
    ],
    [],
  );
  intField(params, t, "sessionId", { min: 1, max: UINT32_MAX });
  intField(params, t, "requestId", {
    min: 1,
    max: PAIRING_REPEAT_MAX_REQUESTS_PER_ATTEMPT,
  });
  hexField(params, t, "glassesFingerprintHex", { minChars: 64, maxChars: 64 });
  hexField(params, t, "phoneFingerprintHex", { minChars: 64, maxChars: 64 });
  hexField(params, t, "glassesEphemeralPublicKeyHex", { minChars: 64, maxChars: 64 });
  hexField(params, t, "phoneEphemeralPublicKeyHex", { minChars: 64, maxChars: 64 });
  intField(params, t, "expiresInMs", {
    min: PAIRING_REPEAT_MIN_EXPIRES_IN_MS,
    max: PAIRING_REPEAT_MAX_EXPIRES_IN_MS,
  });
  if (params.glassesFingerprintHex === params.phoneFingerprintHex) {
    validationFail(`${t}.phoneFingerprintHex`, "must differ from glassesFingerprintHex");
  }
  if (params.glassesEphemeralPublicKeyHex === params.phoneEphemeralPublicKeyHex) {
    validationFail(
      `${t}.phoneEphemeralPublicKeyHex`,
      "must differ from glassesEphemeralPublicKeyHex",
    );
  }
  const out = new Uint8Array(PAIRING_REPEAT_DIGEST_INPUT_BYTES);
  const view = new DataView(out.buffer);
  let offset = 0;
  for (const ch of PAIRING_REPEAT_REQUEST_DOMAIN) {
    out[offset] = ch.charCodeAt(0);
    offset += 1;
  }
  view.setUint32(offset, params.sessionId, false);
  offset += 4;
  view.setUint32(offset, params.requestId, false);
  offset += 4;
  view.setUint32(offset, params.expiresInMs, false);
  offset += 4;
  for (const hex of [
    params.glassesFingerprintHex,
    params.phoneFingerprintHex,
    params.glassesEphemeralPublicKeyHex,
    params.phoneEphemeralPublicKeyHex,
  ]) {
    out.set(hexToBytes(hex), offset);
    offset += 32;
  }
  return out;
}

/**
 * Pick the highest protocol version both sides support.
 * @param {number[]} localSupported Ascending unique versions.
 * @param {number[]} remoteSupported Ascending unique versions.
 * @returns {number|null} Selected version, or null when there is no overlap
 *   (the caller must then send error/unsupported_version and disconnect).
 */
export function negotiateVersion(localSupported, remoteSupported) {
  versionList({ v: localSupported }, "negotiate", "v");
  versionList({ v: remoteSupported }, "negotiate", "v");
  const remote = new Set(remoteSupported);
  let best = null;
  for (const v of localSupported) if (remote.has(v) && (best === null || v > best)) best = v;
  return best;
}

/**
 * Select the session version, fail-closed against downgrade. Unlike
 * negotiateVersion (a generic highest-common pick), a session may only be
 * established at PROTOCOL_VERSION: version 1 has no authenticated
 * encryption, so "both sides also speak version 1" must never become a
 * plaintext session. Returns PROTOCOL_VERSION, or null when either side
 * does not support it (the caller then sends error/unsupported_version in
 * bootstrap framing and disconnects).
 * @param {number[]} localSupported Ascending unique versions.
 * @param {number[]} remoteSupported Ascending unique versions.
 * @returns {number|null}
 */
export function negotiateSessionVersion(localSupported, remoteSupported) {
  versionList({ v: localSupported }, "negotiate", "v");
  versionList({ v: remoteSupported }, "negotiate", "v");
  return localSupported.includes(PROTOCOL_VERSION) &&
    remoteSupported.includes(PROTOCOL_VERSION)
    ? PROTOCOL_VERSION
    : null;
}

/* ------------------------------------------------------------ resume bitmap */

/**
 * Encode which chunks have been received as a bitmap hex string.
 * Chunk i is byte floor(i/8), bit (i mod 8), least-significant bit first.
 * @param {Iterable<number>} receivedIndices
 * @param {number} chunkCount
 * @returns {string} Lowercase hex, exactly ceil(chunkCount/8) bytes.
 */
export function encodeResumeBitmap(receivedIndices, chunkCount) {
  if (!Number.isInteger(chunkCount) || chunkCount < 1 || chunkCount > MAX_CHUNKS_PER_TRANSFER) {
    validationFail("chunkCount", `must be an integer in [1, ${MAX_CHUNKS_PER_TRANSFER}]`);
  }
  const bytes = new Uint8Array(Math.ceil(chunkCount / 8));
  for (const index of receivedIndices) {
    if (!Number.isInteger(index) || index < 0 || index >= chunkCount) {
      validationFail("receivedIndices", `index ${index} out of range for ${chunkCount} chunks`);
    }
    bytes[index >> 3] |= 1 << (index & 7);
  }
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Decode and strictly check a resume bitmap for a known chunk count.
 * @param {string} bitmapHex
 * @param {number} chunkCount
 * @returns {{receivedIndices: number[], missingIndices: number[], nextExpectedChunk: number}}
 *   nextExpectedChunk is the first missing index, or chunkCount when complete.
 */
export function decodeResumeBitmap(bitmapHex, chunkCount) {
  if (!Number.isInteger(chunkCount) || chunkCount < 1 || chunkCount > MAX_CHUNKS_PER_TRANSFER) {
    validationFail("chunkCount", `must be an integer in [1, ${MAX_CHUNKS_PER_TRANSFER}]`);
  }
  const expectedChars = Math.ceil(chunkCount / 8) * 2;
  if (
    typeof bitmapHex !== "string" ||
    bitmapHex.length !== expectedChars ||
    !PATTERNS.hexLower.test(bitmapHex)
  ) {
    validationFail(
      "receivedBitmapHex",
      `must be exactly ${expectedChars} lowercase hex chars for ${chunkCount} chunks`,
    );
  }
  const receivedIndices = [];
  const missingIndices = [];
  for (let i = 0; i < chunkCount; i += 1) {
    const byte = Number.parseInt(bitmapHex.slice((i >> 3) * 2, (i >> 3) * 2 + 2), 16);
    if (byte & (1 << (i & 7))) receivedIndices.push(i);
    else missingIndices.push(i);
  }
  // Padding bits beyond chunkCount must be zero, so one state has one spelling.
  const usedBitsInLastByte = chunkCount % 8;
  if (usedBitsInLastByte !== 0) {
    const lastByte = Number.parseInt(bitmapHex.slice(-2), 16);
    if (lastByte >> usedBitsInLastByte !== 0) {
      validationFail("receivedBitmapHex", "padding bits beyond chunkCount must be zero");
    }
  }
  return {
    receivedIndices,
    missingIndices,
    nextExpectedChunk: missingIndices.length === 0 ? chunkCount : missingIndices[0],
  };
}

/* ------------------------------------------------------------------ framing */

function checkSessionAndSequence(type, sessionId, sequence) {
  if (!Number.isInteger(sessionId) || sessionId < 0 || sessionId > UINT32_MAX) {
    validationFail("sessionId", "must be an unsigned 32-bit integer");
  }
  if (!Number.isInteger(sequence) || sequence < 1 || sequence > UINT32_MAX) {
    validationFail("sequence", "must be an integer in [1, 4294967295]; 0 is reserved");
  }
  if (SESSION_ZERO_ONLY.has(type) && sessionId !== 0) {
    fail("ERR_INVALID_SESSION", `${type} is pre-session and must use sessionId 0`);
  }
  if (!SESSION_ZERO_ONLY.has(type) && !SESSION_ANY.has(type) && sessionId === 0) {
    fail("ERR_INVALID_SESSION", `${type} requires a non-zero sessionId`);
  }
}

function checkFlags(type, flags) {
  if (!Number.isInteger(flags) || flags < 0 || flags > 255) {
    validationFail("flags", "must be an integer in [0, 255]");
  }
  if (flags & ~KNOWN_FLAGS_MASK) {
    fail("ERR_UNKNOWN_FLAGS", `unknown flag bits set: 0x${flags.toString(16)}`);
  }
  if ((type === "ack" || type === "nack") && flags & FLAGS.ackRequested) {
    fail("ERR_UNKNOWN_FLAGS", `${type} must not request an ack (ack loop)`);
  }
  if (type === "sealed_frame" && flags !== 0) {
    // ackRequested/retransmit semantics live on the inner frame, where
    // they are encrypted and authenticated. The outer header carries no
    // flag semantics at all.
    fail("ERR_UNKNOWN_FLAGS", "sealed_frame outer flags must be 0; flags belong to the inner frame");
  }
}

const BOOTSTRAP_SET = new Set(BOOTSTRAP_TYPES);
const VERSION_ANY_SET = new Set(["error", "disconnect"]);

/**
 * Which frame version a type may use. Bootstrap is always version 1;
 * auth, sealed, and inner session types are always version 2;
 * error/disconnect may be version 1 or 2 before a session exists (and
 * version 2 as sealed inner frames afterwards). Anything else — above
 * all a version 1 session frame — is a downgrade and is rejected.
 */
function checkFrameVersion(type, version) {
  if (!Number.isInteger(version) || !SUPPORTED_PROTOCOL_VERSIONS.includes(version)) {
    fail("ERR_UNSUPPORTED_VERSION", `unsupported protocol version ${version}`);
  }
  if (BOOTSTRAP_SET.has(type) && version !== BOOTSTRAP_PROTOCOL_VERSION) {
    fail(
      "ERR_UNSUPPORTED_VERSION",
      `${type} is bootstrap and must use version ${BOOTSTRAP_PROTOCOL_VERSION} framing`,
    );
  }
  if (!BOOTSTRAP_SET.has(type) && !VERSION_ANY_SET.has(type) && version !== PROTOCOL_VERSION) {
    fail(
      "ERR_UNSUPPORTED_VERSION",
      `${type} requires version ${PROTOCOL_VERSION}; version 1 session traffic is not accepted`,
    );
  }
}

/** Default frame version for a type when the caller does not specify one. */
function defaultFrameVersion(type) {
  return BOOTSTRAP_SET.has(type) ? BOOTSTRAP_PROTOCOL_VERSION : PROTOCOL_VERSION;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

/**
 * Encode one frame.
 * @param {{type: string, sessionId: number, sequence: number, flags?: number,
 *   version?: number, payload: object}} frame
 *   For media_chunk, payload is {transferId, chunkIndex, data: Uint8Array};
 *   for sealed_frame, payload is {ciphertext: Uint8Array, authTag: Uint8Array};
 *   for every other type, payload is the JSON control object. `version`
 *   defaults to the only legal version for the type (bootstrap 1, session
 *   2; error/disconnect default to 2 and may explicitly use 1 pre-session).
 *   Session types encode the *inner* plaintext frame: seal it with
 *   wire.mjs before transmission, never send it unsealed.
 * @returns {Uint8Array} The complete frame, CRC included.
 */
export function encodeFrame({ type, sessionId, sequence, flags = 0, version, payload }) {
  validatePayload(type, payload);
  const frameVersion = version === undefined ? defaultFrameVersion(type) : version;
  checkFrameVersion(type, frameVersion);
  checkSessionAndSequence(type, sessionId, sequence);
  checkFlags(type, flags);

  let payloadBytes;
  if (type === "media_chunk") {
    payloadBytes = new Uint8Array(8 + payload.data.length);
    const view = new DataView(payloadBytes.buffer);
    view.setUint32(0, payload.transferId, false);
    view.setUint32(4, payload.chunkIndex, false);
    payloadBytes.set(payload.data, 8);
  } else if (type === "sealed_frame") {
    payloadBytes = new Uint8Array(payload.ciphertext.length + SEALED_TAG_BYTES);
    payloadBytes.set(payload.ciphertext, 0);
    payloadBytes.set(payload.authTag, payload.ciphertext.length);
  } else {
    payloadBytes = textEncoder.encode(JSON.stringify(payload));
    if (payloadBytes.length > MAX_CONTROL_PAYLOAD_BYTES) {
      fail(
        "ERR_PAYLOAD_TOO_LARGE",
        `control payload is ${payloadBytes.length} bytes, limit is ${MAX_CONTROL_PAYLOAD_BYTES}`,
      );
    }
  }
  const frameLength = FRAME_OVERHEAD_BYTES + payloadBytes.length;
  if (frameLength > MAX_FRAME_BYTES) {
    fail("ERR_FRAME_TOO_LARGE", `frame is ${frameLength} bytes, limit is ${MAX_FRAME_BYTES}`);
  }

  const frame = new Uint8Array(frameLength);
  const view = new DataView(frame.buffer);
  view.setUint16(0, MAGIC, false);
  frame[2] = frameVersion;
  frame[3] = MESSAGE_TYPES[type];
  frame[4] = flags;
  frame[5] = 0; // reserved, must be zero in versions 1 and 2
  view.setUint32(6, sessionId, false);
  view.setUint32(10, sequence, false);
  view.setUint32(14, payloadBytes.length, false);
  frame.set(payloadBytes, HEADER_BYTES);
  view.setUint32(frameLength - CRC_BYTES, crc32(frame.subarray(0, frameLength - CRC_BYTES)), false);
  return frame;
}

/**
 * Duplicate JSON object keys at ANY level (mediaCaps nests objects
 * inside arrays, so top-level-only detection would let a repeated
 * nested key smuggle a second value past JSON.parse's last-wins).
 * Keys are compared decoded, so an escaped spelling of an earlier
 * key is the same key. Malformed input returns false here and
 * JSON.parse reports the real error.
 */
function hasDuplicateObjectKeys(jsonText) {
  let i = 0;
  const n = jsonText.length;
  const skipWs = () => {
    while (i < n && (jsonText[i] === " " || jsonText[i] === "\t" ||
           jsonText[i] === "\n" || jsonText[i] === "\r")) i += 1;
  };
  const readString = () => {
    let out = "";
    i += 1;
    while (i < n && jsonText[i] !== '"') {
      if (jsonText[i] === "\\") {
        const esc = jsonText[i + 1];
        if (esc === "u") {
          out += String.fromCharCode(Number.parseInt(jsonText.slice(i + 2, i + 6), 16));
          i += 6;
        } else {
          out += esc;
          i += 2;
        }
      } else {
        out += jsonText[i];
        i += 1;
      }
    }
    i += 1;
    return out;
  };
  // Returns true when a duplicate key was found in this value.
  const scanValue = (depth) => {
    if (depth > 32) return false; // JSON.parse/validators bound the rest
    skipWs();
    if (jsonText[i] === "{") {
      i += 1;
      const keys = new Set();
      skipWs();
      if (jsonText[i] === "}") { i += 1; return false; }
      for (;;) {
        skipWs();
        if (jsonText[i] !== '"') return false;
        const key = readString();
        if (keys.has(key)) return true;
        keys.add(key);
        skipWs();
        if (jsonText[i] !== ":") return false;
        i += 1;
        if (scanValue(depth + 1)) return true;
        skipWs();
        if (jsonText[i] === ",") { i += 1; continue; }
        if (jsonText[i] === "}") { i += 1; }
        return false;
      }
    }
    if (jsonText[i] === "[") {
      i += 1;
      skipWs();
      if (jsonText[i] === "]") { i += 1; return false; }
      for (;;) {
        if (scanValue(depth + 1)) return true;
        skipWs();
        if (jsonText[i] === ",") { i += 1; continue; }
        if (jsonText[i] === "]") { i += 1; }
        return false;
      }
    }
    if (jsonText[i] === '"') { readString(); return false; }
    while (i < n && !",}] \t\n\r".includes(jsonText[i])) i += 1;
    return false;
  };
  return scanValue(0);
}

function decodePayload(type, payloadBytes) {
  if (type === "media_chunk") {
    if (payloadBytes.length < 9) {
      fail("ERR_TRUNCATED", "media_chunk payload needs 8 header bytes plus at least 1 data byte");
    }
    const view = new DataView(payloadBytes.buffer, payloadBytes.byteOffset, payloadBytes.byteLength);
    const payload = {
      transferId: view.getUint32(0, false),
      chunkIndex: view.getUint32(4, false),
      // Copy, so the caller cannot mutate (or retain) the receive buffer.
      // Uint8Array.from, not .slice: Buffer.prototype.slice is a view.
      data: Uint8Array.from(payloadBytes.subarray(8)),
    };
    validatePayload(type, payload);
    return payload;
  }
  if (type === "sealed_frame") {
    if (payloadBytes.length < MIN_SEALED_PLAINTEXT_BYTES + SEALED_TAG_BYTES) {
      fail(
        "ERR_TRUNCATED",
        `sealed_frame payload needs at least ${MIN_SEALED_PLAINTEXT_BYTES} ciphertext bytes plus the ${SEALED_TAG_BYTES}-byte tag`,
      );
    }
    const payload = {
      // Copies, so the caller cannot mutate (or retain) the receive buffer.
      // Uint8Array.from, not .slice: Buffer.prototype.slice is a view.
      ciphertext: Uint8Array.from(
        payloadBytes.subarray(0, payloadBytes.length - SEALED_TAG_BYTES),
      ),
      authTag: Uint8Array.from(
        payloadBytes.subarray(payloadBytes.length - SEALED_TAG_BYTES),
      ),
    };
    validatePayload(type, payload);
    return payload;
  }
  if (payloadBytes.length > MAX_CONTROL_PAYLOAD_BYTES) {
    fail(
      "ERR_PAYLOAD_TOO_LARGE",
      `control payload is ${payloadBytes.length} bytes, limit is ${MAX_CONTROL_PAYLOAD_BYTES}`,
    );
  }
  let text;
  try {
    text = textDecoder.decode(payloadBytes);
  } catch {
    fail("ERR_INVALID_UTF8", "control payload is not valid UTF-8");
  }
  if (hasDuplicateObjectKeys(text)) {
    fail("ERR_INVALID_JSON", "control payload contains duplicate keys");
  }
  let payload;
  try {
    payload = JSON.parse(text);
  } catch {
    fail("ERR_INVALID_JSON", "control payload is not valid JSON");
  }
  validatePayload(type, payload);
  return payload;
}

/**
 * Decode exactly one complete frame. Trailing or missing bytes are errors;
 * nothing is ever silently truncated or padded.
 * @param {Uint8Array} bytes
 * @returns {{version: number, type: string, typeCode: number, flags: number,
 *   sessionId: number, sequence: number, payload: object}}
 */
export function decodeFrame(bytes) {
  if (!(bytes instanceof Uint8Array)) fail("ERR_VALIDATION", "decodeFrame expects a Uint8Array");
  if (bytes.length > MAX_FRAME_BYTES) {
    fail("ERR_FRAME_TOO_LARGE", `frame is ${bytes.length} bytes, limit is ${MAX_FRAME_BYTES}`);
  }
  if (bytes.length < FRAME_OVERHEAD_BYTES + 1) {
    fail("ERR_TRUNCATED", `frame is ${bytes.length} bytes, minimum is ${FRAME_OVERHEAD_BYTES + 1}`);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getUint16(0, false) !== MAGIC) fail("ERR_BAD_MAGIC", "frame does not start with magic 0x4C4D");
  const version = bytes[2];
  const typeCode = bytes[3];
  const type = TYPE_NAMES[typeCode];
  if (type === undefined) fail("ERR_UNKNOWN_TYPE", `unknown message type code ${typeCode}`);
  // Version-in-context check: rejects unknown versions, version 2
  // bootstrap, and every version 1 session frame (downgrade) before any
  // payload parsing happens.
  checkFrameVersion(type, version);
  const flags = bytes[4];
  checkFlags(type, flags);
  if (bytes[5] !== 0) fail("ERR_RESERVED_NONZERO", "reserved header byte must be zero in versions 1 and 2");
  const sessionId = view.getUint32(6, false);
  const sequence = view.getUint32(10, false);
  const payloadLength = view.getUint32(14, false);
  const expectedLength = FRAME_OVERHEAD_BYTES + payloadLength;
  if (expectedLength > MAX_FRAME_BYTES) {
    fail("ERR_FRAME_TOO_LARGE", `declared frame length ${expectedLength} exceeds limit ${MAX_FRAME_BYTES}`);
  }
  if (bytes.length < expectedLength) {
    fail("ERR_TRUNCATED", `frame declares ${expectedLength} bytes but only ${bytes.length} supplied`);
  }
  if (bytes.length > expectedLength) {
    fail("ERR_TRAILING_BYTES", `frame declares ${expectedLength} bytes but ${bytes.length} supplied`);
  }
  const expectedCrc = view.getUint32(bytes.length - CRC_BYTES, false);
  const actualCrc = crc32(bytes.subarray(0, bytes.length - CRC_BYTES));
  if (actualCrc !== expectedCrc) fail("ERR_CRC_MISMATCH", "frame CRC-32 mismatch");
  checkSessionAndSequence(type, sessionId, sequence);
  const payload = decodePayload(type, bytes.subarray(HEADER_BYTES, HEADER_BYTES + payloadLength));
  return { version, type, typeCode, flags, sessionId, sequence, payload };
}

/**
 * Streaming decoder for transports that fragment or coalesce frames
 * (BLE notifications, TCP). Feed bytes as they arrive; complete frames are
 * returned in order. The internal remainder is always smaller than one
 * maximum frame, and an oversize declared length fails as soon as the
 * header arrives instead of after buffering the whole claim.
 *
 * There is deliberately no resynchronisation scanning: on any error the
 * decoder is poisoned and the caller must drop the connection (or call
 * reset() after a deliberate, authenticated reconnect). Scanning for the
 * next magic inside attacker-controlled bytes would invite frame smuggling.
 */
export class FrameDecoder {
  #buffer = new Uint8Array(0);
  #poisoned = false;

  /** Bytes currently buffered awaiting the rest of a frame. */
  get bufferedBytes() {
    return this.#buffer.length;
  }

  /** Clear buffered bytes and the poisoned state. */
  reset() {
    this.#buffer = new Uint8Array(0);
    this.#poisoned = false;
  }

  /**
   * @param {Uint8Array} chunk Bytes from the transport, any size up to 1 MiB.
   * @returns {Array<ReturnType<typeof decodeFrame>>} Frames completed by this chunk.
   */
  push(chunk) {
    if (this.#poisoned) {
      fail("ERR_DECODER_POISONED", "decoder saw a bad frame; drop the connection or call reset()");
    }
    if (!(chunk instanceof Uint8Array)) fail("ERR_VALIDATION", "push expects a Uint8Array");
    if (chunk.length > 1048576) fail("ERR_FRAME_TOO_LARGE", "single push exceeds 1 MiB");
    try {
      const merged = new Uint8Array(this.#buffer.length + chunk.length);
      merged.set(this.#buffer, 0);
      merged.set(chunk, this.#buffer.length);
      const frames = [];
      let offset = 0;
      for (;;) {
        const available = merged.length - offset;
        if (available >= 2) {
          const magic = (merged[offset] << 8) | merged[offset + 1];
          if (magic !== MAGIC) fail("ERR_BAD_MAGIC", "stream does not start with magic 0x4C4D");
        }
        if (available < HEADER_BYTES) break;
        const view = new DataView(merged.buffer, merged.byteOffset + offset, available);
        const payloadLength = view.getUint32(14, false);
        const frameLength = FRAME_OVERHEAD_BYTES + payloadLength;
        if (frameLength > MAX_FRAME_BYTES) {
          fail("ERR_FRAME_TOO_LARGE", `declared frame length ${frameLength} exceeds limit ${MAX_FRAME_BYTES}`);
        }
        if (available < frameLength) break;
        frames.push(decodeFrame(merged.slice(offset, offset + frameLength)));
        offset += frameLength;
      }
      this.#buffer = merged.slice(offset);
      return frames;
    } catch (error) {
      this.#poisoned = true;
      this.#buffer = new Uint8Array(0);
      throw error;
    }
  }
}

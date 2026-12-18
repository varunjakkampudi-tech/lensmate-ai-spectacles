// Media codec negotiation structure (docs/media-negotiation.md).
//
// Pure, deterministic selection of photo/video/audio codecs and caps
// between two peers (glasses and phone). This module negotiates; it
// does not capture, encode, decode, or transport anything, and it
// never starts a capture: capture stays deliberate and user-initiated
// in the layers above, microphone mute stays a physical product
// requirement, and private glasses audio never falls back to a phone
// speaker. Mirrored in C by firmware lm_media_negotiation.{h,c};
// media/negotiation-vectors.json is the shared vector set both sides
// are tested against.
//
// Fail-closed rules:
//   - Unknown codecs, unknown/irrelevant cap fields, duplicate offers,
//     and out-of-bounds caps are invalid, never ignored. Ignoring an
//     unknown offer could silently turn a peer's only format into a
//     different one.
//   - A caps version this build does not understand is refused, not
//     guessed at: the meaning of its cap fields is unknown.
//   - No common codec, an unavailable required codec, or an
//     intersection below the quality floor refuses the whole
//     negotiation. There is no partial result and no substitution.
//   - No silent downgrade: array order is preference order, and the
//     result reports the preference rank, which preferred codecs were
//     unavailable, which candidates were skipped below the floor, and
//     whether caps were reduced by intersection. A caller that needs
//     one exact codec passes `require` and gets a refusal instead of
//     a substitute. The caller must accept the reported result before
//     any capture starts.

export const MEDIA_NEGOTIATION_VERSION = 1;
export const MEDIA_KINDS = Object.freeze(["photo", "video", "audio"]);
export const MEDIA_CODECS = Object.freeze({
  photo: Object.freeze(["jpeg", "png"]),
  video: Object.freeze(["mp4"]),
  audio: Object.freeze(["opus", "pcm-wav"]),
});

export const MEDIA_NEGOTIATION_LIMITS = Object.freeze({
  maxOffersPerKind: 4,
  minDimension: 16,
  maxDimension: 8192,
  maxPixels: 8192 * 4096,
  minPhotoBytes: 1024,
  maxPhotoBytes: 64 * 1024 * 1024,
  minVideoBytes: 1024,
  maxVideoBytes: 512 * 1024 * 1024,
  minFps: 1,
  maxFps: 60,
  minDurationMs: 100,
  maxDurationMs: 600_000,
  minVideoBitrateBps: 50_000,
  maxVideoBitrateBps: 50_000_000,
  // The internal audio pipeline is 16 kHz mono s16 PCM
  // (docs/audio-pipeline.md); negotiation never resamples or
  // re-channels to make an offer fit.
  audioSampleRateHz: 16_000,
  audioChannels: 1,
  pcmBitsPerSample: 16,
  opusBitratesBps: Object.freeze([16_000, 24_000, 32_000]),
});

// Quality floors: an intersection below a floor is not a usable
// format, so the candidate is skipped (and reported) rather than
// silently degraded. Floors are proposals to confirm on hardware,
// not quality claims.
export const MEDIA_NEGOTIATION_FLOORS = Object.freeze({
  photo: Object.freeze({ maxWidth: 640, maxHeight: 480, maxBytes: 65_536 }),
  video: Object.freeze({
    maxWidth: 640,
    maxHeight: 360,
    maxFps: 15,
    maxDurationMs: 1000,
    maxBitrateBps: 400_000,
    maxBytes: 262_144,
  }),
  audio: Object.freeze({ opusBitrateBps: 16_000 }),
});

// Cap fields per codec, in canonical result order. An offer must
// carry exactly these fields (plus `codec`): no missing caps, no
// irrelevant caps.
const CAP_FIELDS = Object.freeze({
  jpeg: Object.freeze(["maxWidth", "maxHeight", "maxBytes"]),
  png: Object.freeze(["maxWidth", "maxHeight", "maxBytes"]),
  mp4: Object.freeze([
    "maxWidth",
    "maxHeight",
    "maxFps",
    "maxDurationMs",
    "maxBitrateBps",
    "maxBytes",
  ]),
  opus: Object.freeze(["sampleRateHz", "channels", "bitrateBps"]),
  "pcm-wav": Object.freeze(["sampleRateHz", "channels", "bitsPerSample"]),
});

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isIntIn(value, min, max) {
  return Number.isSafeInteger(value) && value >= min && value <= max;
}

function validateOffer(kind, offer, errors) {
  const at = `${kind} offer`;
  if (!isPlainObject(offer)) {
    errors.push(`${at}: must be an object`);
    return;
  }
  if (!MEDIA_CODECS[kind].includes(offer.codec)) {
    errors.push(`${at}: unknown codec for ${kind}`);
    return;
  }
  const fields = CAP_FIELDS[offer.codec];
  for (const key of Object.keys(offer)) {
    if (key !== "codec" && !fields.includes(key)) {
      errors.push(`${at} ${offer.codec}: unexpected field ${key}`);
    }
  }
  for (const field of fields) {
    if (!(field in offer)) errors.push(`${at} ${offer.codec}: missing ${field}`);
  }
  if (errors.length > 0) return;

  const L = MEDIA_NEGOTIATION_LIMITS;
  if (kind === "photo" || kind === "video") {
    if (!isIntIn(offer.maxWidth, L.minDimension, L.maxDimension)) {
      errors.push(`${at} ${offer.codec}: maxWidth out of bounds`);
    }
    if (!isIntIn(offer.maxHeight, L.minDimension, L.maxDimension)) {
      errors.push(`${at} ${offer.codec}: maxHeight out of bounds`);
    }
    if (
      Number.isSafeInteger(offer.maxWidth) &&
      Number.isSafeInteger(offer.maxHeight) &&
      offer.maxWidth * offer.maxHeight > L.maxPixels
    ) {
      errors.push(`${at} ${offer.codec}: pixel count out of bounds`);
    }
  }
  if (kind === "photo" && !isIntIn(offer.maxBytes, L.minPhotoBytes, L.maxPhotoBytes)) {
    errors.push(`${at} ${offer.codec}: maxBytes out of bounds`);
  }
  if (kind === "video") {
    if (!isIntIn(offer.maxFps, L.minFps, L.maxFps)) {
      errors.push(`${at} mp4: maxFps out of bounds`);
    }
    if (!isIntIn(offer.maxDurationMs, L.minDurationMs, L.maxDurationMs)) {
      errors.push(`${at} mp4: maxDurationMs out of bounds`);
    }
    if (!isIntIn(offer.maxBitrateBps, L.minVideoBitrateBps, L.maxVideoBitrateBps)) {
      errors.push(`${at} mp4: maxBitrateBps out of bounds`);
    }
    if (!isIntIn(offer.maxBytes, L.minVideoBytes, L.maxVideoBytes)) {
      errors.push(`${at} mp4: maxBytes out of bounds`);
    }
  }
  if (kind === "audio") {
    if (offer.sampleRateHz !== L.audioSampleRateHz) {
      errors.push(`${at} ${offer.codec}: sampleRateHz must be ${L.audioSampleRateHz}`);
    }
    if (offer.channels !== L.audioChannels) {
      errors.push(`${at} ${offer.codec}: channels must be ${L.audioChannels}`);
    }
    if (offer.codec === "opus" && !L.opusBitratesBps.includes(offer.bitrateBps)) {
      errors.push(`${at} opus: bitrateBps not an allowed operating point`);
    }
    if (offer.codec === "pcm-wav" && offer.bitsPerSample !== L.pcmBitsPerSample) {
      errors.push(`${at} pcm-wav: bitsPerSample must be ${L.pcmBitsPerSample}`);
    }
  }
}

// Validate one peer's caps. Returns { ok, errors } and never throws on
// bad input: untrusted peer caps are an expected failure, not a bug.
export function validateMediaCaps(caps) {
  const errors = [];
  if (!isPlainObject(caps)) {
    return { ok: false, errors: ["caps must be an object"] };
  }
  for (const key of Object.keys(caps)) {
    if (key !== "version" && !MEDIA_KINDS.includes(key)) {
      errors.push(`caps: unexpected field ${key}`);
    }
  }
  if (!Number.isSafeInteger(caps.version) || caps.version < 1) {
    errors.push("caps: version must be a positive integer");
  }
  for (const kind of MEDIA_KINDS) {
    if (!(kind in caps)) continue; // kind not offered by this peer
    const offers = caps[kind];
    if (!Array.isArray(offers) || offers.length < 1 ||
        offers.length > MEDIA_NEGOTIATION_LIMITS.maxOffersPerKind) {
      errors.push(`${kind}: offers must be an array of 1..` +
        `${MEDIA_NEGOTIATION_LIMITS.maxOffersPerKind}`);
      continue;
    }
    const seen = new Set();
    for (const offer of offers) {
      validateOffer(kind, offer, errors);
      if (isPlainObject(offer) && typeof offer.codec === "string") {
        if (seen.has(offer.codec)) errors.push(`${kind}: duplicate codec ${offer.codec}`);
        seen.add(offer.codec);
      }
    }
  }
  return { ok: errors.length === 0, errors };
}

function failure(code, kind) {
  return Object.freeze({
    ok: false,
    error: Object.freeze(kind ? { code, kind } : { code }),
  });
}

function intersectCaps(codec, local, remote) {
  const caps = {};
  let reduced = false;
  for (const field of CAP_FIELDS[codec]) {
    // Exact-match fields (sample rate, channels, bit depth) were
    // pinned by validation, so min() is the common value; bounded
    // fields intersect at the smaller cap.
    caps[field] = Math.min(local[field], remote[field]);
    if (caps[field] < local[field]) reduced = true;
  }
  return { caps, reduced };
}

function meetsFloor(kind, codec, caps) {
  const floor = MEDIA_NEGOTIATION_FLOORS[kind];
  if (kind === "audio") {
    return codec !== "opus" || caps.bitrateBps >= floor.opusBitrateBps;
  }
  return Object.entries(floor).every(([field, min]) => caps[field] >= min);
}

function deepFreeze(value) {
  if (value !== null && typeof value === "object") {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}

// Negotiate `local` against `remote` caps. Preference order is the
// local offer order. Options:
//   kinds:   kinds to negotiate (default all three). A requested
//            kind with no common codec fails the whole negotiation.
//   require: { [kind]: codec } exact codec required; unavailable or
//            below-floor is a refusal, never a substitute.
// Returns a frozen { ok: true, version, photo, video, audio } with
// null for unrequested kinds, or { ok: false, error: { code, kind? } }
// with no partial selection. Inputs are not mutated.
export function negotiateMedia(local, remote, options = {}) {
  if (!isPlainObject(options)) return failure("invalid_request");
  for (const key of Object.keys(options)) {
    if (key !== "kinds" && key !== "require") return failure("invalid_request");
  }
  const kinds = options.kinds ?? MEDIA_KINDS;
  if (!Array.isArray(kinds) || kinds.length < 1 ||
      kinds.some((kind) => !MEDIA_KINDS.includes(kind)) ||
      new Set(kinds).size !== kinds.length) {
    return failure("invalid_request");
  }
  const require = options.require ?? {};
  if (!isPlainObject(require)) return failure("invalid_request");
  for (const [kind, codec] of Object.entries(require)) {
    if (!kinds.includes(kind) || !MEDIA_CODECS[kind].includes(codec)) {
      return failure("invalid_request", MEDIA_KINDS.includes(kind) ? kind : undefined);
    }
  }

  for (const caps of [local, remote]) {
    if (isPlainObject(caps) && Number.isSafeInteger(caps.version) &&
        caps.version > MEDIA_NEGOTIATION_VERSION) {
      return failure("unsupported_version");
    }
    if (!validateMediaCaps(caps).ok) return failure("invalid_caps");
  }

  const result = {
    ok: true,
    version: Math.min(local.version, remote.version),
    photo: null,
    video: null,
    audio: null,
  };

  for (const kind of MEDIA_KINDS) {
    if (!kinds.includes(kind)) continue;
    const localOffers = local[kind] ?? [];
    const remoteOffers = remote[kind] ?? [];
    const remoteByCodec = new Map(remoteOffers.map((offer) => [offer.codec, offer]));
    const required = require[kind];

    const candidates = required
      ? localOffers.filter((offer) => offer.codec === required)
      : localOffers;
    if (required && (candidates.length === 0 || !remoteByCodec.has(required))) {
      return failure("required_codec_unavailable", kind);
    }

    const preferredUnavailable = [];
    const skippedBelowFloor = [];
    let selected = null;
    for (let rank = 0; rank < localOffers.length; rank += 1) {
      const offer = localOffers[rank];
      if (required && offer.codec !== required) continue;
      const remoteOffer = remoteByCodec.get(offer.codec);
      if (!remoteOffer) {
        preferredUnavailable.push(offer.codec);
        continue;
      }
      const { caps, reduced } = intersectCaps(offer.codec, offer, remoteOffer);
      if (!meetsFloor(kind, offer.codec, caps)) {
        skippedBelowFloor.push(offer.codec);
        continue;
      }
      selected = {
        codec: offer.codec,
        caps,
        preferenceRank: rank,
        preferredUnavailable,
        skippedBelowFloor,
        capsReduced: reduced,
      };
      break;
    }
    if (!selected) {
      return failure(
        skippedBelowFloor.length > 0 ? "caps_below_floor" : "no_common_codec",
        kind,
      );
    }
    result[kind] = selected;
  }
  return deepFreeze(result);
}

/** Kinds a caps object offers, in canonical order. */
export function mediaCapsKinds(caps) {
  if (!isPlainObject(caps)) return [];
  return MEDIA_KINDS.filter((kind) => kind in caps);
}

/**
 * Negotiate caps exactly as carried on the wire. The glasses are
 * the media producer, so the negotiated kinds are the kinds the
 * glasses offer and glasses offer order is the preference order;
 * both peers therefore compute the identical selection (the phone
 * must not re-run negotiation with itself as "local" and pick a
 * different codec). Every glasses-offered kind must have a common
 * codec meeting the quality floor: any failure refuses the whole
 * negotiation with no partial selection and no silent downgrade.
 * A successful result still reports preferenceRank,
 * preferredUnavailable, skippedBelowFloor, and capsReduced per
 * kind, and the caller must accept that reported selection before
 * capture starts. Glasses offering no kind at all is invalid on
 * the wire (absent caps likewise never reach here: the codec
 * requires mediaCaps in hello/pairing).
 */
export function negotiateWireMediaCaps(glassesCaps, phoneCaps, options = {}) {
  if (!isPlainObject(options)) return failure("invalid_request");
  for (const key of Object.keys(options)) {
    if (key !== "require") return failure("invalid_request");
  }
  for (const caps of [glassesCaps, phoneCaps]) {
    if (isPlainObject(caps) && Number.isSafeInteger(caps.version) &&
        caps.version > MEDIA_NEGOTIATION_VERSION) {
      return failure("unsupported_version");
    }
    if (!validateMediaCaps(caps).ok) return failure("invalid_caps");
  }
  const kinds = mediaCapsKinds(glassesCaps);
  if (kinds.length === 0) return failure("invalid_caps");
  return negotiateMedia(glassesCaps, phoneCaps, {
    kinds,
    require: options.require ?? {},
  });
}

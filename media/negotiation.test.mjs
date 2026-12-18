import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  MEDIA_NEGOTIATION_VERSION,
  mediaCapsKinds,
  negotiateMedia,
  negotiateWireMediaCaps,
  validateMediaCaps,
} from "./negotiation.mjs";
import { validateMediaCaps as validateWireMediaCaps } from "../protocol/src/codec.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(
  readFileSync(join(here, "negotiation-vectors.json"), "utf8"),
);

const JPEG = { codec: "jpeg", maxWidth: 1920, maxHeight: 1440, maxBytes: 2097152 };
const OPUS = { codec: "opus", sampleRateHz: 16000, channels: 1, bitrateBps: 24000 };

test("shared vectors: every case negotiates exactly as specified", () => {
  assert.equal(vectors.version, MEDIA_NEGOTIATION_VERSION);
  assert.ok(vectors.cases.length >= 12);
  const ids = new Set();
  for (const vectorCase of vectors.cases) {
    assert.ok(!ids.has(vectorCase.id), `duplicate vector id ${vectorCase.id}`);
    ids.add(vectorCase.id);
    const result = negotiateMedia(
      structuredClone(vectorCase.local),
      structuredClone(vectorCase.remote),
      structuredClone(vectorCase.options ?? {}),
    );
    assert.deepEqual(result, vectorCase.expected, vectorCase.id);
  }
});

test("shared vectors: C host test transcribes every vector id", () => {
  // The C mirror cannot parse JSON, so its table transcribes these
  // cases; this check keeps the two tables from drifting apart
  // silently. Selection values themselves are asserted in C.
  const cTest = readFileSync(
    join(here, "..", "firmware", "host-tests", "test_media_negotiation.c"),
    "utf8",
  );
  for (const vectorCase of vectors.cases) {
    assert.ok(
      cTest.includes(`vector: ${vectorCase.id}`),
      `C host test is missing vector ${vectorCase.id}`,
    );
  }
});

test("negotiation is deterministic, frozen, and does not mutate inputs", () => {
  const local = { version: 1, photo: [structuredClone(JPEG)] };
  const remote = { version: 1, photo: [structuredClone(JPEG)] };
  const before = structuredClone({ local, remote });
  const first = negotiateMedia(local, remote, { kinds: ["photo"] });
  const second = negotiateMedia(local, remote, { kinds: ["photo"] });
  assert.deepEqual(first, second);
  assert.deepEqual({ local, remote }, before);
  assert.ok(Object.isFrozen(first));
  assert.ok(Object.isFrozen(first.photo));
  assert.ok(Object.isFrozen(first.photo.caps));
});

test("validation rejects malformed caps instead of guessing", () => {
  const bad = [
    null,
    [],
    { version: 0, photo: [JPEG] },
    { version: 1.5, photo: [JPEG] },
    { version: 1, photo: [] },
    { version: 1, photo: [JPEG, JPEG, JPEG, JPEG, JPEG] },
    { version: 1, photo: [{ ...JPEG, maxWidth: Number.NaN }] },
    { version: 1, photo: [{ ...JPEG, maxWidth: 8192, maxHeight: 8192 }] },
    { version: 1, photo: [{ ...JPEG, quality: 90 }] },
    { version: 1, photo: [{ codec: "jpeg", maxWidth: 1920, maxHeight: 1440 }] },
    { version: 1, audio: [{ ...OPUS, sampleRateHz: 48000 }] },
    { version: 1, audio: [{ ...OPUS, channels: 2 }] },
    { version: 1, audio: [{ ...OPUS, bitrateBps: 20000 }] },
    { version: 1, surprise: [] },
  ];
  for (const caps of bad) {
    assert.equal(validateMediaCaps(caps).ok, false, JSON.stringify(caps));
    assert.equal(negotiateMedia(caps, { version: 1 }).ok, false);
  }
  assert.deepEqual(validateMediaCaps({ version: 1, photo: [JPEG] }), {
    ok: true,
    errors: [],
  });
});

test("invalid requests fail closed with no partial selection", () => {
  const caps = { version: 1, photo: [JPEG], audio: [OPUS] };
  const badOptions = [
    { kinds: [] },
    { kinds: ["photo", "photo"] },
    { kinds: ["hologram"] },
    { require: { photo: "opus" } },
    { kinds: ["photo"], require: { audio: "opus" } },
    { kinds: ["photo"], fallback: true },
  ];
  for (const options of badOptions) {
    const result = negotiateMedia(caps, caps, options);
    assert.equal(result.ok, false, JSON.stringify(options));
    assert.equal(result.error.code, "invalid_request");
    assert.equal(result.photo, undefined);
  }
});

test("default request covers all kinds and fails if any is missing", () => {
  const photoOnly = { version: 1, photo: [JPEG] };
  const result = negotiateMedia(photoOnly, photoOnly);
  assert.deepEqual(result, {
    ok: false,
    error: { code: "no_common_codec", kind: "video" },
  });
});

test("wire caps: glasses preference order and producer subset decide", () => {
  const glasses = {
    version: 1,
    photo: [
      { codec: "png", maxWidth: 1920, maxHeight: 1440, maxBytes: 2097152 },
      structuredClone(JPEG),
    ],
    audio: [structuredClone(OPUS)],
  };
  const phone = {
    version: 1,
    photo: [structuredClone(JPEG), { codec: "png", maxWidth: 1280, maxHeight: 960, maxBytes: 1048576 }],
    video: [{
      codec: "mp4", maxWidth: 1280, maxHeight: 720, maxFps: 30,
      maxDurationMs: 60000, maxBitrateBps: 4000000, maxBytes: 33554432,
    }],
    audio: [{ codec: "opus", sampleRateHz: 16000, channels: 1, bitrateBps: 16000 }],
  };
  assert.deepEqual(mediaCapsKinds(glasses), ["photo", "audio"]);
  const result = negotiateWireMediaCaps(glasses, phone);
  assert.equal(result.ok, true);
  assert.equal(result.photo.codec, "png");
  assert.equal(result.photo.preferenceRank, 0);
  assert.equal(result.photo.capsReduced, true);
  assert.equal(result.audio.capsReduced, true);
  assert.equal(result.video, null);
});

test("wire caps fail closed: unknown, duplicate, OOB, version, no kinds, require", () => {
  const good = { version: 1, photo: [structuredClone(JPEG)] };
  const cases = [
    [{ version: 1 }, good, "invalid_caps"],
    [{ version: 2, photo: [structuredClone(JPEG)] }, good, "unsupported_version"],
    [good, { version: 1, photo: [structuredClone(JPEG), structuredClone(JPEG)] }, "invalid_caps"],
    [good, { version: 1, photo: [{ ...JPEG, maxFps: 30 }] }, "invalid_caps"],
    [good, { version: 1, photo: [{ ...JPEG, maxWidth: 99999 }] }, "invalid_caps"],
    [good, { version: 1, lidar: [] }, "invalid_caps"],
    [good, { version: 1, photo: [] }, "invalid_caps"],
    [undefined, good, "invalid_caps"],
    [good, undefined, "invalid_caps"],
  ];
  for (const [glasses, phone, error] of cases) {
    const result = negotiateWireMediaCaps(glasses, phone);
    assert.equal(result.ok, false);
    assert.equal(result.error.code, error);
    assert.equal(result.selection, undefined);
  }
  const required = negotiateWireMediaCaps(good, {
    version: 1,
    photo: [{ codec: "png", maxWidth: 1920, maxHeight: 1440, maxBytes: 2097152 }],
  }, { require: { photo: "jpeg" } });
  assert.equal(required.ok, false);
  assert.equal(required.error.code, "required_codec_unavailable");
  const badOption = negotiateWireMediaCaps(good, good, { kinds: ["photo"] });
  assert.equal(badOption.ok, false);
  assert.equal(badOption.error.code, "invalid_request");
});

test("wire vector caps agree between negotiation and protocol validators", () => {
  for (const vectorCase of vectors.cases) {
    for (const caps of [vectorCase.local, vectorCase.remote]) {
      const negotiationValid = validateMediaCaps(structuredClone(caps)).ok;
      let wireValid = true;
      try {
        validateWireMediaCaps(structuredClone(caps));
      } catch {
        wireValid = false;
      }
      // Unsupported version is the one deliberate difference: the
      // negotiation layer reports it separately, the wire codec
      // rejects any version other than the current one.
      if (caps?.version === 1) {
        assert.equal(wireValid, negotiationValid, vectorCase.id);
      } else {
        assert.equal(wireValid, false, vectorCase.id);
      }
    }
  }
});

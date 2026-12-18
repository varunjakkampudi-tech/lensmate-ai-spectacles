import test from "node:test";
import assert from "node:assert/strict";
import {
  allTags,
  buildExport,
  ciphertextBytes,
  createMemoryRecord,
  decryptRecord,
  editMemoryRecord,
  encryptRecord,
  exportRawKey,
  formatBytes,
  generateMemoryKey,
  importRawKey,
  normalizeMemoryRecord,
  normalizeTags,
  parseImport,
  searchMemories,
  validateMemoryDraft,
} from "./memory.mjs";

const sample = () =>
  createMemoryRecord(
    {
      kind: "photo",
      title: "Parking spot",
      note: "Level 2 near the lift",
      tags: ["Car", " parking ", "car"],
      photoDataUrl: "data:image/jpeg;base64,AAAA",
    },
    new Date("2026-01-01T10:00:00Z"),
    "id-1",
  );

test("record creation normalizes kind, tags, and timestamps", () => {
  const record = sample();
  assert.equal(record.kind, "photo");
  assert.deepEqual(record.tags, ["car", "parking"]);
  assert.equal(record.createdAt, "2026-01-01T10:00:00.000Z");
  assert.deepEqual(normalizeTags("a, B, a"), ["a", "b"]);
  assert.equal(createMemoryRecord({ answer: "42" }).kind, "answer");
  assert.equal(createMemoryRecord({ note: "hi" }).kind, "note");
});

test("legacy prototype records normalize into the structured shape", () => {
  const legacy = normalizeMemoryRecord(
    { photoDataUrl: "data:image/png;base64,AA", note: "old", createdAt: "2025-01-01T00:00:00Z" },
    "legacy-id",
  );
  assert.equal(legacy.id, "legacy-id");
  assert.equal(legacy.kind, "photo");
  assert.deepEqual(legacy.tags, []);
  assert.equal(legacy.updatedAt, legacy.createdAt);
});

test("edit updates title/note/tags and updatedAt only", () => {
  const edited = editMemoryRecord(sample(), { title: "New", tags: "x, y" }, new Date("2026-01-02T00:00:00Z"));
  assert.equal(edited.title, "New");
  assert.deepEqual(edited.tags, ["x", "y"]);
  assert.equal(edited.note, "Level 2 near the lift");
  assert.equal(edited.updatedAt, "2026-01-02T00:00:00.000Z");
  assert.equal(edited.createdAt, "2026-01-01T10:00:00.000Z");
});

test("search filters by words, kind, and tag", () => {
  const records = [
    sample(),
    createMemoryRecord({ kind: "note", title: "Shopping", note: "Rice and dal", tags: ["home"] }, new Date(), "id-2"),
    createMemoryRecord({ kind: "answer", answer: "The sign says Exit", tags: ["sign"] }, new Date(), "id-3"),
  ];
  assert.equal(searchMemories(records, { query: "lift" }).length, 1);
  assert.equal(searchMemories(records, { query: "level lift" }).length, 1);
  assert.equal(searchMemories(records, { kind: "note" }).length, 1);
  assert.equal(searchMemories(records, { tag: "car" }).length, 1);
  assert.equal(searchMemories(records, { query: "missing" }).length, 0);
  assert.deepEqual(allTags(records), ["car", "home", "parking", "sign"]);
});

test("draft validation refuses empty memories", () => {
  assert.match(validateMemoryDraft({}), /before saving/);
  assert.equal(validateMemoryDraft({ note: "x" }), "");
});

test("AES-GCM round-trip; stored envelope is ciphertext-only", async () => {
  const key = await generateMemoryKey();
  const record = sample();
  const envelope = await encryptRecord(key, record);
  assert.deepEqual(Object.keys(envelope).sort(), ["byteSize", "ciphertext", "id", "iv", "v"]);
  const stored = JSON.stringify([envelope]);
  for (const secret of ["Parking spot", "Level 2", "lift", "car", "data:image"]) {
    assert.ok(!stored.includes(secret), `stored envelope leaked: ${secret}`);
  }
  const restored = await decryptRecord(key, envelope);
  assert.deepEqual(restored, record);
});

test("wrong key cannot decrypt; raw key export/import round-trips (prototype storage)", async () => {
  const key = await generateMemoryKey();
  const envelope = await encryptRecord(key, sample());
  await assert.rejects(decryptRecord(await generateMemoryKey(), envelope));
  const reimported = await importRawKey(await exportRawKey(key));
  assert.equal((await decryptRecord(reimported, envelope)).title, "Parking spot");
});

test("export shape is versioned plaintext; import re-ids and skips invalid", () => {
  const exported = buildExport([sample()], new Date("2026-01-03T00:00:00Z"));
  assert.equal(exported.format, "lensmate-memory-export");
  assert.match(exported.warning, /Plaintext/);
  assert.equal(exported.records[0].title, "Parking spot");

  const withJunk = JSON.stringify({
    ...exported,
    records: [...exported.records, { nope: true }, "junk", { note: "ok", photoDataUrl: "http://x" }],
  });
  const { records, skipped } = parseImport(withJunk);
  assert.equal(records.length, 1);
  assert.equal(skipped, 3);
  assert.notEqual(records[0].id, "id-1");
  assert.throws(() => parseImport("not json"), /not valid JSON/);
  assert.throws(() => parseImport("{}"), /not a LensMate/);
});

test("storage size helpers", () => {
  assert.equal(ciphertextBytes([{ byteSize: 10 }, { ciphertext: "abcd" }]), 14);
  assert.equal(formatBytes(512), "512 B");
  assert.equal(formatBytes(2048), "2.0 KB");
  assert.equal(formatBytes(Number.NaN), "unknown");
});

test("import refuses unknown versions and skips non-photo/oversize entries", () => {
  assert.throws(
    () => parseImport(JSON.stringify({ format: "lensmate-memory-export", version: 99, records: [] })),
    /not supported/,
  );
  const { records, skipped } = parseImport(JSON.stringify({
    format: "lensmate-memory-export",
    version: 1,
    records: [
      { title: "SVG is not a photo memory", photoDataUrl: "data:image/svg+xml;base64,AAAA" },
      { title: "Good", note: "kept", createdAt: "not-a-date" },
    ],
  }));
  assert.equal(records.length, 1);
  assert.equal(skipped, 1);
  assert.equal(records[0].createdAt, new Date(0).toISOString(), "invalid dates normalise to epoch");
});

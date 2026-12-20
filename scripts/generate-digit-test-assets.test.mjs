import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  DIGIT_TEST_ASSETS_LABEL,
  DIGIT_TEST_FREQUENCIES_HZ,
  buildDigitTestAssets,
  generateDigitTestAssets,
} from "./generate-digit-test-assets.mjs";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");

// lm_digit_assets bounds (firmware lm_digit_assets.h): manifest
// version 1, exactly digits 0-9, s16le PCM 16 kHz mono,
// 150..1200 ms per digit, non-zero SHA-256 per digit.
test("synthetic assets match the lm_digit_assets manifest format", () => {
  const { manifest, files } = buildDigitTestAssets();
  assert.equal(manifest.version, 1);
  assert.equal(manifest.count, 10);
  assert.equal(manifest.synthetic, true);
  assert.equal(manifest.production, false);
  assert.equal(manifest.label, DIGIT_TEST_ASSETS_LABEL);
  assert.equal(manifest.format, "pcm_s16le_16k_mono");
  assert.deepEqual(
    manifest.entries.map((entry) => entry.digit),
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  );
  const digests = new Set();
  for (const entry of manifest.entries) {
    const pcm = files.get(entry.file);
    assert.ok(pcm, entry.file);
    assert.equal(entry.format, "pcm_s16le_16k_mono");
    assert.equal(entry.sampleRateHz, 16000);
    assert.equal(entry.channels, 1);
    assert.equal(entry.bitsPerSample, 16);
    assert.equal(entry.bytes, pcm.length);
    assert.equal(pcm.length % 2, 0);
    const durationMs = (pcm.length / 2 / entry.sampleRateHz) * 1000;
    assert.equal(entry.durationMs, durationMs);
    assert.ok(durationMs >= 150 && durationMs <= 1200, `${durationMs} ms`);
    assert.equal(entry.frequencyHz, DIGIT_TEST_FREQUENCIES_HZ[entry.digit]);
    assert.match(entry.sha256, /^[0-9a-f]{64}$/);
    assert.notEqual(entry.sha256, "0".repeat(64));
    assert.equal(
      entry.sha256,
      createHash("sha256").update(pcm).digest("hex"),
      `digest for digit ${entry.digit}`,
    );
    digests.add(entry.sha256);
    // A real tone, not silence, and inside s16 range by construction.
    let peak = 0;
    for (let i = 0; i < pcm.length; i += 2) {
      peak = Math.max(peak, Math.abs(pcm.readInt16LE(i)));
    }
    assert.ok(peak > 1000 && peak <= 8000, `peak ${peak}`);
  }
  assert.equal(digests.size, 10, "each digit tone is distinct");
});

test("generation is deterministic and writes a labelled manifest", () => {
  const first = buildDigitTestAssets();
  const second = buildDigitTestAssets();
  assert.deepEqual(second.manifest, first.manifest);
  for (const [name, content] of first.files) {
    assert.ok(content.equals(second.files.get(name)), name);
  }

  const outDir = mkdtempSync(join(tmpdir(), "lm-digit-test-assets-"));
  try {
    const { manifest } = generateDigitTestAssets(outDir);
    const written = JSON.parse(readFileSync(join(outDir, "manifest.json"), "utf8"));
    assert.deepEqual(written, manifest);
    for (const entry of manifest.entries) {
      const pcm = readFileSync(join(outDir, entry.file));
      assert.equal(entry.sha256, createHash("sha256").update(pcm).digest("hex"));
    }
    const readme = readFileSync(join(outDir, "README.txt"), "utf8");
    assert.ok(readme.includes("NOT PRODUCTION SPEECH"));
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
});

test("generator refuses production source trees", () => {
  for (const tree of ["firmware", "mobile", "broker", "protocol", "media"]) {
    assert.throws(
      () => generateDigitTestAssets(join(repoRoot, tree, "digit-assets")),
      /refusing to write synthetic digit test assets/,
      tree,
    );
  }
});

test("production bundle excludes the synthetic assets", () => {
  // The default output directory is gitignored...
  const gitignore = readFileSync(join(repoRoot, ".gitignore"), "utf8");
  assert.ok(gitignore.includes("tests/fixtures/digit-test-assets/"));
  const ignored = execFileSync(
    "git",
    ["check-ignore", "tests/fixtures/digit-test-assets/digit-0.pcm",
      "tests/fixtures/digit-test-assets/manifest.json"],
    { cwd: repoRoot, encoding: "utf8" },
  );
  assert.equal(ignored.trim().split("\n").length, 2);

  // ...no synthetic asset is tracked or staged...
  const tracked = execFileSync("git", ["ls-files", "--cached"], {
    cwd: repoRoot,
    encoding: "utf8",
  }).split("\n");
  assert.ok(
    !tracked.some((file) => file.startsWith("tests/fixtures/digit-test-assets/")),
  );
  // Production speech PCMs are tracked only under
  // firmware/main/digit_assets/; synthetic tones never are.
  const trackedPcm = tracked.filter((file) => file.endsWith(".pcm"));
  assert.ok(
    trackedPcm.every((file) =>
      file.startsWith("firmware/main/digit_assets/digit-"),
    ),
  );
  assert.equal(trackedPcm.length, 10);
  // Basename alone no longer distinguishes synthetic from production.
  // ...and the firmware build never references them.
  const cmake = readFileSync(
    join(repoRoot, "firmware", "components", "lm_core", "CMakeLists.txt"),
    "utf8",
  );
  assert.ok(!cmake.includes("digit-test-assets"));
  assert.ok(!cmake.includes("digit-0.pcm"));
});

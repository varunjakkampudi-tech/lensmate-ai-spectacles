import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { buildDigitManifest, renderDigitHeader } from "./build-digit-assets-manifest.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

test("production digit speech assets: manifest, digests, bounds, levels", () => {
  const manifest = buildDigitManifest();
  assert.equal(manifest.production, true);
  assert.equal(manifest.synthetic, false);
  assert.equal(manifest.count, 10);
  assert.deepEqual(manifest.entries.map((e) => e.digit), [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
  for (const e of manifest.entries) {
    assert.ok(e.durationMs >= 150 && e.durationMs <= 1200, `digit ${e.digit} duration`);
    assert.ok(e.peak >= 4000 && e.peak <= 32767, `digit ${e.digit} peak`);
    assert.ok(e.rms >= 500, `digit ${e.digit} rms`);
    assert.match(e.sha256, /^[0-9a-f]{64}$/);
  }
  // Distinct speech per digit: no two assets share a digest.
  assert.equal(new Set(manifest.entries.map((e) => e.sha256)).size, 10);
  const committed = JSON.parse(readFileSync(join(root, "firmware/main/digit_assets/manifest.json"), "utf8"));
  assert.deepEqual(committed, manifest);
  const header = readFileSync(join(root, "firmware/main/digit_assets_manifest.h"), "utf8");
  assert.equal(header, renderDigitHeader(manifest));
  const cmake = readFileSync(join(root, "firmware/main/CMakeLists.txt"), "utf8");
  for (let d = 0; d <= 9; d += 1) assert.ok(cmake.includes(`digit_assets/digit-${d}.pcm`));
  const app = readFileSync(join(root, "firmware/main/app_main.c"), "utf8");
  assert.ok(app.includes("digit_assets_manifest.h"));
  assert.ok(!app.includes(".count = 0"));
});

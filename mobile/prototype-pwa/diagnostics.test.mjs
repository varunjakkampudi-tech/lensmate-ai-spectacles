import test from "node:test";
import assert from "node:assert/strict";
import { appendLog, buildDiagnosticsExport, redact } from "./diagnostics.mjs";

test("redact strips bearer tokens, key=value secrets, data URLs, long blobs", () => {
  assert.doesNotMatch(redact("auth Bearer abc123secret"), /abc123secret/);
  assert.doesNotMatch(redact("token=abc123secret"), /abc123secret/);
  assert.doesNotMatch(redact("photo data:image/jpeg;base64,/9j/abc"), /base64/);
  assert.doesNotMatch(redact("blob " + "A".repeat(80)), /AAAA/);
  assert.equal(redact("Broker ask succeeded"), "Broker ask succeeded");
});

test("log caps length and export contains no token/content fields", () => {
  let entries = [];
  for (let i = 0; i < 250; i += 1) entries = appendLog(entries, "system", `event ${i}`);
  assert.equal(entries.length, 200);

  entries = appendLog(entries, "broker", "failed Bearer supersecretvalue");
  const exported = buildDiagnosticsExport({
    entries,
    brokerHealth: { ok: true, providerMode: "mock", checkedAt: "2026-01-01T00:00:00Z" },
    storage: { memoryCount: 2, ciphertextBytes: 1234 },
  });
  const json = JSON.stringify(exported);
  assert.doesNotMatch(json, /supersecretvalue/);
  assert.equal(exported.simulatedGlassesLink, true);
  assert.equal(exported.storage.memoryCount, 2);
  assert.ok(!("token" in exported));
});

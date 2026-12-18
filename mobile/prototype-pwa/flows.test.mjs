import test from "node:test";
import assert from "node:assert/strict";
import {
  buildClaimQuestion,
  evaluateBusCheck,
  formatClaimAnswer,
  lintClaimText,
  parseSources,
  sourceLinesToSources,
  validateBusInputs,
  validateClaimInputs,
} from "./flows.mjs";

const NOW = 1_700_000_000_000;
const fresh = { dataRoute: "12A", dataTimestamp: NOW - 60_000, now: NOW };

test("bus confirms only when visible route, location, and fresh data agree", () => {
  const result = evaluateBusCheck({
    expectedRoute: "12a",
    visibleRoute: "12A",
    location: "Main stop",
    ...fresh,
  });
  assert.equal(result.decision, "confirm");
});

test("bus refuses with no route-data source (the prototype situation)", () => {
  const result = evaluateBusCheck({ expectedRoute: "12A", visibleRoute: "12A", location: "Main stop" });
  assert.equal(result.decision, "refuse");
  assert.match(result.message, /cannot confirm/);
  assert.match(result.reasons.join(" "), /No current route data/);
});

test("bus refuses on stale data, mismatch, conflict, and missing inputs", () => {
  const stale = evaluateBusCheck({
    expectedRoute: "12A", visibleRoute: "12A", location: "Main stop",
    dataRoute: "12A", dataTimestamp: NOW - 10 * 60_000, now: NOW,
  });
  assert.match(stale.reasons.join(" "), /stale/);

  const mismatch = evaluateBusCheck({ expectedRoute: "12A", visibleRoute: "9", location: "Main stop", ...fresh });
  assert.equal(mismatch.decision, "refuse");
  assert.match(mismatch.reasons.join(" "), /does not match/);

  const conflict = evaluateBusCheck({
    expectedRoute: "12A", visibleRoute: "12A", location: "Main stop", ...fresh, conflicting: true,
  });
  assert.match(conflict.reasons.join(" "), /conflict/);

  const dataConflict = evaluateBusCheck({
    expectedRoute: "12A", visibleRoute: "12A", location: "Main stop",
    dataRoute: "7", dataTimestamp: NOW - 1000, now: NOW,
  });
  assert.equal(dataConflict.decision, "refuse");

  const missing = evaluateBusCheck({});
  assert.equal(missing.decision, "refuse");
  assert.ok(missing.reasons.length >= 3);
});

test("bus input validation requires route and location", () => {
  assert.deepEqual(Object.keys(validateBusInputs({})).sort(), ["expectedRoute", "location"]);
  assert.deepEqual(validateBusInputs({ expectedRoute: "12A", location: "Main stop" }), {});
});

test("claim validation requires claim, consent, and at least one source", () => {
  assert.deepEqual(Object.keys(validateClaimInputs({})).sort(), ["claim", "consent", "sources"]);
  assert.deepEqual(
    validateClaimInputs({ claim: "The bridge opens Monday", consent: true, sourcesText: "City notice" }),
    {},
  );
  assert.deepEqual(parseSources(" a \n\n b \n"), ["a", "b"]);
});

test("claim question demands citations, uncertainty split, no intent inference", () => {
  const question = buildClaimQuestion({ claim: "The bridge opens Monday", sources: ["City notice", "News report"] });
  assert.match(question, /\[1\]/);
  assert.match(question, /uncertain/i);
  assert.match(question, /do not infer/i);
});

test("claim answer formatting frames uncertainty and flags banned language", () => {
  const clean = formatClaimAnswer("Supported [1]. Opening date unverified.", ["City notice"]);
  assert.equal(clean.valid, true);
  assert.match(clean.text, /uncertainty is not contradiction/);

  const banned = formatClaimAnswer("The speaker is lying about the date.", ["City notice"]);
  assert.equal(banned.valid, false);
  assert.deepEqual(lintClaimText("This lie detector says deceptive"), ["lie detector", "deceptive"]);
  assert.match(banned.text, /Warning/);
});

test("source lines become URL citations or excerpts", () => {
  assert.deepEqual(
    sourceLinesToSources(["https://example.org/notice", "First bus 5:30 AM", "http://insecure.example/x"]),
    [
      { url: "https://example.org/notice" },
      { excerpt: "First bus 5:30 AM" },
      { excerpt: "http://insecure.example/x" },
    ],
  );
});

test("bus refuses when fresh data does not name a route", () => {
  const result = evaluateBusCheck({
    expectedRoute: "12A", visibleRoute: "12A", location: "Main stop",
    dataRoute: null, dataTimestamp: NOW - 1000, now: NOW,
  });
  assert.equal(result.decision, "refuse");
  assert.match(result.message, /does not name a route/);
});

test("claim inputs enforce broker caps and credential-free source URLs", () => {
  assert.match(validateClaimInputs({
    claim: "x".repeat(1001), consent: true, sourcesText: "Notice",
  }).claim, /under 1000/);
  assert.match(validateClaimInputs({
    claim: "C", consent: true,
    sourcesText: Array(9).fill("Notice").join("\n"),
  }).sources, /at most 8/);
  assert.match(validateClaimInputs({
    claim: "C", consent: true, sourcesText: "x".repeat(2001),
  }).sources, /under 2000/);
  assert.match(validateClaimInputs({
    claim: "C", consent: true, sourcesText: "https://user:pass@example.org/x",
  }).sources, /username or password/);
});

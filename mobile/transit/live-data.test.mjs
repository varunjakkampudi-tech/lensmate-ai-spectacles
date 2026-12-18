import test from "node:test";
import assert from "node:assert/strict";
import {
  TRANSIT_PROVIDER_ERROR_CODES,
  classifyTransitProviderError,
  createLiveTransitSource,
  defineTransitProvider,
  normalizeTransitFeedPayload,
  validateTransitProvider,
} from "./live-data.mjs";

// All fixtures are SYNTHETIC and every fetcher is an in-memory fake:
// no network call is made anywhere in this file.
const NOW = 1_700_000_000_000;
const USER_LOCATION = { lat: 17.0, lon: 78.0 }; // synthetic coordinates
const NEAR_STOP = {
  stopId: "SYN-STOP-1", stopName: "Synthetic Central", stopLat: 17.0005, stopLon: 78.0005,
};

function syntheticRecord(overrides = {}) {
  return {
    synthetic: true,
    routeId: "12A",
    tripId: "SYN-TRIP-1",
    directionId: 0,
    headsign: "Central Station",
    ...NEAR_STOP,
    timestamp: NOW - 60_000,
    predictedArrivalAt: NOW + 2 * 60_000,
    ...overrides,
  };
}

function confirmInput(overrides = {}) {
  return {
    expectedRoute: "12A",
    visibleRoute: "12A",
    expectedDirectionId: 0,
    expectedHeadsign: "Central Station",
    location: USER_LOCATION,
    expectedStopId: NEAR_STOP.stopId,
    now: NOW,
    ...overrides,
  };
}

// A source with a controllable clock and a counting fake fetcher.
function fakeSource({ payload, fetcher, ...options } = {}) {
  let clockMs = NOW;
  const calls = [];
  const source = createLiveTransitSource({
    providerId: "synthetic-provider",
    synthetic: true,
    now: () => clockMs,
    fetcher:
      fetcher ??
      (async (request, context) => {
        calls.push({ request, context });
        return typeof payload === "function" ? payload(request, context) : payload;
      }),
    ...options,
  });
  return {
    source,
    calls,
    advance(ms) { clockMs += ms; },
    setClock(ms) { clockMs = ms; },
  };
}

// ------------------------------------------------------------ error taxonomy

test("error taxonomy classifies status, network, timeout, abort, and declared codes", () => {
  const cases = [
    [{ status: 401 }, "unauthorized", false],
    [{ status: 403 }, "unauthorized", false],
    [{ status: 429 }, "rate_limited", true],
    [{ status: 503 }, "http", true],
    [{ status: 404 }, "http", false],
    [Object.assign(new Error("reset"), { code: "ECONNRESET" }), "network", true],
    [new TypeError("fetch failed"), "network", true],
    [Object.assign(new Error("x"), { name: "TimeoutError" }), "timeout", true],
    [Object.assign(new Error("x"), { name: "AbortError" }), "aborted", false],
    [new SyntaxError("bad json"), "invalid_payload", false],
    [{ code: "rate_limited", retryAfterMs: 5000 }, "rate_limited", true],
    ["boom", "unknown", false],
    [null, "unknown", false],
  ];
  for (const [error, code, retryable] of cases) {
    const classified = classifyTransitProviderError(error);
    assert.equal(classified.code, code, JSON.stringify(error));
    assert.equal(classified.retryable, retryable, code);
    assert.ok(Object.values(TRANSIT_PROVIDER_ERROR_CODES).includes(classified.code));
  }
  assert.equal(classifyTransitProviderError({ status: 429, headers: { "retry-after": "30" } }).retryAfterMs, 30_000);
  assert.equal(classifyTransitProviderError({ status: 429, retryAfterSeconds: 5 }).retryAfterMs, 5000);
  assert.equal(classifyTransitProviderError({ status: 503 }).status, 503);
});

test("classified errors never echo provider error text (URLs, keys)", () => {
  const classified = classifyTransitProviderError(
    new Error("GET https://example.invalid/feed?api_key=SYNTHETIC-SECRET failed"),
  );
  assert.doesNotMatch(classified.message, /example|api_key|SECRET/);
});

// --------------------------------------------------------- provider interface

test("provider descriptor validation and definition", () => {
  assert.deepEqual(validateTransitProvider(null).issues, ["provider_missing"]);
  assert.equal(validateTransitProvider({}).valid, false);
  assert.ok(validateTransitProvider({ id: "p" }).issues.includes("fetch_realtime_missing"));
  assert.throws(() => defineTransitProvider({ id: "p" }), TypeError);

  const provider = defineTransitProvider({
    id: "synthetic-provider",
    synthetic: true,
    fetchRealtime: async () => [syntheticRecord()],
  });
  assert.equal(Object.isFrozen(provider), true);
  assert.equal(provider.id, "synthetic-provider");
});

// -------------------------------------------------------------- feed payloads

test("feed payload shapes: array, records, GTFS-realtime entity with header timestamp", () => {
  const fromArray = normalizeTransitFeedPayload([syntheticRecord()], { synthetic: true });
  assert.equal(fromArray.ok, true);
  assert.equal(fromArray.records[0].timestampSource, "record");

  const noTimestamp = syntheticRecord();
  delete noTimestamp.timestamp;
  const gtfs = normalizeTransitFeedPayload(
    {
      header: { timestamp: NOW / 1000 - 30, incrementality: "FULL_DATASET" },
      entity: [{
        id: "syn-entity-1",
        tripUpdate: {
          trip: { routeId: "12A", tripId: "SYN-TRIP-1", directionId: 0 },
          stopTimeUpdate: [{ stopId: NEAR_STOP.stopId, arrival: { time: NOW / 1000 + 120 } }],
        },
      }],
    },
    { synthetic: true },
  );
  assert.equal(gtfs.ok, true);
  assert.equal(gtfs.feedTimestampMs, NOW - 30_000);
  // Entity had no timestamp of its own: it inherits the feed header's.
  assert.equal(gtfs.records[0].timestampMs, NOW - 30_000);
  assert.equal(gtfs.records[0].timestampSource, "feed_header");

  const wrapped = normalizeTransitFeedPayload(
    { records: [noTimestamp], feedTimestamp: NOW - 10_000, etag: "syn-etag-1" },
    { synthetic: true },
  );
  assert.equal(wrapped.etag, "syn-etag-1");
  assert.equal(wrapped.records[0].timestampMs, NOW - 10_000);

  // Without any provider timestamp the record stays timestamp-less.
  const bare = normalizeTransitFeedPayload([noTimestamp], { synthetic: true });
  assert.equal(bare.records[0].timestampMs, null);
  assert.equal(bare.records[0].timestampSource, null);
});

test("invalid and differential payloads are rejected as invalid_payload", () => {
  for (const payload of [null, "junk", 42, { nope: true }, { records: "no" }, [null, "x"]]) {
    const feed = normalizeTransitFeedPayload(payload);
    assert.equal(feed.ok, false, JSON.stringify(payload));
    assert.equal(feed.error.code, "invalid_payload");
    assert.deepEqual(feed.records, []);
  }
  const differential = normalizeTransitFeedPayload({
    header: { timestamp: NOW / 1000, incrementality: "DIFFERENTIAL" },
    entity: [syntheticRecord()],
  });
  assert.equal(differential.ok, false);
  assert.ok(differential.issues.includes("differential_feed_unsupported"));
});

// ------------------------------------------------------------ happy path/cache

test("confirms through an injected synthetic fetcher; cache suppresses duplicate polls", async () => {
  const { source, calls } = fakeSource({ payload: [syntheticRecord()] });
  assert.equal(source.transport, "injected");
  assert.equal(source.configured, true);

  const first = await source.evaluateConfirmation(confirmInput());
  assert.equal(first.decision, "confirm");
  assert.equal(first.dataProvenance, "synthetic");
  assert.equal(first.snapshot.fromCache, false);
  assert.equal(first.snapshot.reliableForConfirmation, true);
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].request, { routeId: "12A", stopId: NEAR_STOP.stopId, directionId: 0 });

  const second = await source.evaluateConfirmation(confirmInput());
  assert.equal(second.decision, "confirm");
  assert.equal(second.snapshot.fromCache, true);
  assert.equal(calls.length, 1); // within cache TTL: no second fetch
});

test("cache expiry refetches; forceRefresh bypasses TTL; clearCache empties", async () => {
  const { source, calls, advance } = fakeSource({ payload: [syntheticRecord()] });
  await source.fetchSnapshot({ routeId: "12A" });
  advance(31_000); // past the 30 s TTL
  await source.fetchSnapshot({ routeId: "12A" });
  assert.equal(calls.length, 2);
  await source.fetchSnapshot({ routeId: "12A" }, { forceRefresh: true });
  assert.equal(calls.length, 3);
  assert.equal(source.inspectCache().length, 1);
  source.clearCache();
  assert.equal(source.inspectCache().length, 0);
});

test("concurrent snapshots for one request share a single fetch; keys are separate", async () => {
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  const calls = [];
  const { source } = fakeSource({
    fetcher: async (request) => {
      calls.push(request);
      await gate;
      return [syntheticRecord()];
    },
  });
  const pending = [
    source.fetchSnapshot({ routeId: "12A" }),
    source.fetchSnapshot({ routeId: "12 a" }), // same normalized key
    source.fetchSnapshot({ routeId: "9" }), // different key
  ];
  release();
  const snapshots = await Promise.all(pending);
  assert.equal(calls.length, 2);
  assert.ok(snapshots.every((snapshot) => snapshot.status === "ok"));
});

test("cache is bounded: oldest entries are evicted", async () => {
  const { source } = fakeSource({ payload: [syntheticRecord()], maxCacheEntries: 2 });
  await source.fetchSnapshot({ routeId: "1" });
  await source.fetchSnapshot({ routeId: "2" });
  await source.fetchSnapshot({ routeId: "3" });
  assert.deepEqual(
    source.inspectCache().map((entry) => entry.request.routeId),
    ["2", "3"],
  );
});

// ------------------------------------------------------------- fail-closed

test("no fetcher configured: not_configured snapshot and refusal, never confirmation", async () => {
  const source = createLiveTransitSource({ now: () => NOW });
  assert.equal(source.transport, "none");
  assert.equal(source.configured, false);
  const snapshot = await source.fetchSnapshot({ routeId: "12A" });
  assert.equal(snapshot.status, "not_configured");
  assert.equal(snapshot.error.code, "not_configured");
  assert.deepEqual(snapshot.records, []);
  const result = await source.evaluateConfirmation(confirmInput());
  assert.equal(result.decision, "refuse");
  assert.equal(result.match, null);
  assert.ok(result.reasons.some((entry) => entry.detail === "provider_not_configured"));
  assert.ok(result.reasonCodes.includes("missing"));
});

test("fetch failure refuses and carries no records, even with a fresh cache held", async () => {
  let fail = false;
  const { source } = fakeSource({
    fetcher: async () => {
      if (fail) throw Object.assign(new Error("down"), { status: 503 });
      return [syntheticRecord()];
    },
  });
  assert.equal((await source.evaluateConfirmation(confirmInput())).decision, "confirm");
  fail = true;
  const result = await source.evaluateConfirmation(confirmInput({ forceRefresh: true }));
  assert.equal(result.decision, "refuse");
  assert.equal(result.match, null);
  assert.equal(result.providerError.code, "http");
  assert.equal(result.snapshot.recordCount, 0);
  assert.ok(result.reasons.some((entry) => entry.detail === "provider_http"));
});

test("allowStaleIfError confirms only while cached data is still fresh, marked degraded", async () => {
  let fail = false;
  const { source, advance, setClock } = fakeSource({
    allowStaleIfError: true,
    fetcher: async () => {
      if (fail) throw new TypeError("fetch failed");
      return [syntheticRecord()];
    },
  });
  assert.equal((await source.evaluateConfirmation(confirmInput())).decision, "confirm");
  fail = true;
  advance(60_000); // cache 1 min old, record 2 min old: still fresh
  const degraded = await source.evaluateConfirmation(
    confirmInput({ now: NOW + 60_000, forceRefresh: true }),
  );
  assert.equal(degraded.decision, "confirm");
  assert.equal(degraded.degraded, true);
  assert.equal(degraded.providerError.code, "network");

  setClock(NOW + 10 * 60_000); // record now far beyond the freshness limit
  const tooOld = await source.evaluateConfirmation(
    confirmInput({ now: NOW + 10 * 60_000, forceRefresh: true }),
  );
  assert.equal(tooOld.decision, "refuse");
  assert.equal(tooOld.match, null);
});

test("fetch time is never substituted for a missing data timestamp", async () => {
  const record = syntheticRecord();
  delete record.timestamp;
  const { source } = fakeSource({ payload: [record] });
  const result = await source.evaluateConfirmation(confirmInput());
  assert.equal(result.decision, "refuse");
  assert.ok(result.reasonCodes.includes("missing"));
});

test("stale feed header refuses even when a record timestamp looks fresh", async () => {
  const { source } = fakeSource({
    payload: {
      header: { timestamp: (NOW - 20 * 60_000) / 1000 },
      entity: [syntheticRecord()], // record timestamp is 1 min old
    },
  });
  const result = await source.evaluateConfirmation(confirmInput());
  assert.equal(result.decision, "refuse");
  assert.ok(result.reasons.some((entry) => entry.detail === "feed_stale"));
  assert.ok(result.reasonCodes.includes("stale"));
  assert.equal(result.snapshot.reliableForConfirmation, false);
});

test("empty feed and stale records refuse through the evaluator's own reasons", async () => {
  const empty = fakeSource({ payload: [] });
  const emptyResult = await empty.source.evaluateConfirmation(confirmInput());
  assert.equal(emptyResult.decision, "refuse");
  assert.equal(emptyResult.snapshot.status, "empty");
  assert.ok(emptyResult.reasonCodes.includes("missing"));

  const stale = fakeSource({
    payload: [syntheticRecord({ timestamp: NOW - 10 * 60_000 })],
  });
  const staleResult = await stale.source.evaluateConfirmation(confirmInput());
  assert.equal(staleResult.decision, "refuse");
  assert.ok(staleResult.reasonCodes.includes("stale"));
});

test("mixed synthetic/provider records and provider mismatch refuse as conflict", async () => {
  const mixedRecord = syntheticRecord({ tripId: "SYN-TRIP-2" });
  delete mixedRecord.synthetic;
  // Source not declared synthetic, so labels come from the records alone.
  const mixed = fakeSource({
    synthetic: false,
    payload: [syntheticRecord(), mixedRecord],
  });
  const mixedResult = await mixed.source.evaluateConfirmation(confirmInput());
  assert.equal(mixedResult.decision, "refuse");
  assert.ok(mixedResult.reasons.some((entry) => entry.detail === "mixed_provenance"));
  assert.ok(mixedResult.reasonCodes.includes("conflict"));

  const foreign = fakeSource({
    payload: [syntheticRecord({ providerId: "some-other-provider" })],
  });
  const foreignResult = await foreign.source.evaluateConfirmation(confirmInput());
  assert.equal(foreignResult.decision, "refuse");
  assert.ok(foreignResult.reasons.some((entry) => entry.detail === "provider_mismatch"));
});

test("a synthetic-declared source labels every record synthetic", async () => {
  const unlabelled = syntheticRecord();
  delete unlabelled.synthetic;
  const { source } = fakeSource({ payload: [unlabelled] }); // synthetic: true
  const result = await source.evaluateConfirmation(confirmInput());
  assert.equal(result.decision, "confirm");
  assert.equal(result.dataProvenance, "synthetic");
  assert.match(result.message, /Synthetic fixture data — not live/);
});

// ------------------------------------------------------- timeout/abort/etag

test("a fetcher that ignores its signal still times out and cannot poison the cache", async () => {
  let calls = 0;
  const { source } = fakeSource({
    fetchTimeoutMs: 20,
    fetcher: async () => {
      calls += 1;
      if (calls === 1) {
        await new Promise((resolve) => setTimeout(resolve, 60));
        return [syntheticRecord()]; // late result: must be discarded
      }
      return [syntheticRecord()];
    },
  });
  const timedOut = await source.evaluateConfirmation(confirmInput());
  assert.equal(timedOut.decision, "refuse");
  assert.equal(timedOut.providerError.code, "timeout");
  await new Promise((resolve) => setTimeout(resolve, 80)); // let the late fetch land
  assert.equal(source.inspectCache().length, 0);
  const recovered = await source.evaluateConfirmation(confirmInput());
  assert.equal(recovered.decision, "confirm");
  assert.equal(calls, 2);
});

test("external abort signal cancels the fetch as aborted", async () => {
  const { source } = fakeSource({
    fetcher: (request, { signal }) =>
      new Promise((_, reject) => {
        signal.addEventListener("abort", () => reject(new Error("cancelled")), { once: true });
      }),
  });
  const controller = new AbortController();
  const pending = source.evaluateConfirmation(confirmInput({ signal: controller.signal }));
  controller.abort();
  const result = await pending;
  assert.equal(result.decision, "refuse");
  assert.equal(result.providerError.code, "aborted");
});

test("etag revalidation: 304 reuses the copy without making the data younger", async () => {
  const seenEtags = [];
  const { source, advance, setClock } = fakeSource({
    payload: (request, { etag }) => {
      seenEtags.push(etag);
      return etag === "syn-etag-1"
        ? { notModified: true }
        : { records: [syntheticRecord()], feedTimestamp: NOW - 60_000, etag: "syn-etag-1" };
    },
  });
  assert.equal((await source.evaluateConfirmation(confirmInput())).decision, "confirm");
  advance(31_000); // past TTL: revalidate
  const revalidated = await source.evaluateConfirmation(confirmInput({ now: NOW + 31_000 }));
  assert.equal(revalidated.decision, "confirm");
  assert.equal(revalidated.snapshot.notModified, true);
  assert.equal(revalidated.snapshot.fetchedAtMs, NOW); // unchanged by the 304
  assert.deepEqual(seenEtags, [null, "syn-etag-1"]);

  setClock(NOW + 10 * 60_000); // data itself is now stale, 304 or not
  const stale = await source.evaluateConfirmation(confirmInput({ now: NOW + 10 * 60_000 }));
  assert.equal(stale.decision, "refuse");
  assert.ok(stale.reasonCodes.includes("stale"));
});

test("notModified with nothing cached is an invalid payload refusal", async () => {
  const { source } = fakeSource({ payload: { notModified: true } });
  const result = await source.evaluateConfirmation(confirmInput());
  assert.equal(result.decision, "refuse");
  assert.equal(result.providerError.code, "invalid_payload");
});

// --------------------------------------------------- cooldown / out-of-order

test("rate-limit cooldown suppresses refetch until retry-after passes", async () => {
  let calls = 0;
  const { source, advance } = fakeSource({
    fetcher: async () => {
      calls += 1;
      if (calls === 1) throw { status: 429, retryAfterMs: 60_000 };
      return [syntheticRecord()];
    },
  });
  const limited = await source.fetchSnapshot({ routeId: "12A" });
  assert.equal(limited.error.code, "rate_limited");
  assert.equal(limited.nextRetryAtMs, NOW + 60_000);

  advance(30_000);
  const stillLimited = await source.fetchSnapshot({ routeId: "12A" });
  assert.equal(stillLimited.error.code, "rate_limited");
  assert.equal(calls, 1); // cooldown: fetcher not called again

  advance(31_000);
  const recovered = await source.fetchSnapshot({ routeId: "12A" });
  assert.equal(recovered.status, "ok");
  assert.equal(calls, 2);
});

test("an out-of-order (older) feed is rejected and does not replace the cache", async () => {
  let feedTimestamp = NOW - 60_000;
  const { source, advance } = fakeSource({
    payload: () => ({ records: [syntheticRecord()], feedTimestamp }),
  });
  // Prime the same cache key evaluateConfirmation will use.
  await source.fetchSnapshot({ routeId: "12A", stopId: NEAR_STOP.stopId, directionId: 0 });
  feedTimestamp = NOW - 5 * 60_000; // provider went backwards
  advance(31_000);
  const result = await source.evaluateConfirmation(confirmInput({ now: NOW + 31_000 }));
  assert.equal(result.decision, "refuse");
  assert.equal(result.providerError.code, "out_of_order");
  assert.ok(result.reasonCodes.includes("conflict"));
  assert.equal(source.inspectCache()[0].feedTimestampMs, NOW - 60_000);
});

test("invalid payload does not overwrite a good cache entry", async () => {
  let payload = [syntheticRecord()];
  const { source, advance } = fakeSource({ payload: () => payload });
  await source.fetchSnapshot({ routeId: "12A" });
  payload = { nope: true };
  advance(31_000);
  const snapshot = await source.fetchSnapshot({ routeId: "12A" });
  assert.equal(snapshot.status, "error");
  assert.equal(snapshot.error.code, "invalid_payload");
  assert.equal(snapshot.cachedRecordCount, 1);
  assert.equal(source.inspectCache()[0].recordCount, 1);
});

test("provider descriptor wiring: defineTransitProvider + createLiveTransitSource", async () => {
  const provider = defineTransitProvider({
    id: "synthetic-provider",
    synthetic: true,
    fetchRealtime: async () => [syntheticRecord()],
  });
  const source = createLiveTransitSource({ provider, now: () => NOW });
  assert.equal(source.providerId, "synthetic-provider");
  assert.equal(source.synthetic, true);
  const result = await source.evaluateConfirmation(confirmInput());
  assert.equal(result.decision, "confirm");
  assert.equal(result.dataProvenance, "synthetic");
});

test("cached records are frozen against caller mutation", async () => {
  const { source } = fakeSource({ payload: [syntheticRecord()] });
  const snapshot = await source.fetchSnapshot({ routeId: "12A" });
  assert.equal(Object.isFrozen(snapshot.records), true);
  assert.equal(Object.isFrozen(snapshot.records[0]), true);
  assert.throws(() => { snapshot.records[0].routeId = "99"; }, TypeError);
});

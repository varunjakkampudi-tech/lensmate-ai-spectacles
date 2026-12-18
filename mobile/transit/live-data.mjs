// Live-data source structure for the transit adapter.
//
// This is the fetch *boundary*, not a provider integration. It contains no
// URL, no credentials, and no reference to global fetch: a caller injects a
// `fetcher` function that knows how to talk to one real provider (including
// auth and, for GTFS-realtime, protobuf decoding) and returns plain objects.
// Everything here is provider-agnostic structure around that injection:
// a provider interface, payload-shape handling, caching with staleness
// rules, timeout/abort, rate-limit cooldown, an error taxonomy, and a
// fail-closed path into evaluateTransitConfirmation.
//
// Fail-closed rules (a bus is never confirmed without reliable data):
// - No fetcher configured  -> refusal, never a guessed confirmation.
// - Fetch error / timeout / invalid payload -> refusal by default, and the
//   snapshot carries no records, so even a caller that ignores `status`
//   cannot confirm from it. The single opt-in exception is
//   `allowStaleIfError`, and even then only while the cached records are
//   still inside the freshness limit; the result is marked `degraded`.
// - Fetch time is NEVER used as a data timestamp. A record without a
//   timestamp stays timestamp-less (and therefore unconfirmable) unless the
//   feed itself carries a header timestamp, which is the provider's own
//   statement of when the data was generated.
// - A stale/future feed header, an out-of-order feed (older than the one
//   already cached), mixed synthetic/non-synthetic records, or records
//   labelled for a different provider all refuse, even if an individual
//   record would otherwise pass.
// - Synthetic labelling is sticky: a source declared synthetic marks every
//   record synthetic, and synthetic records keep that label end to end.

import {
  DEFAULT_MAX_FUTURE_SKEW_MS,
  TRANSIT_DATA_MAX_AGE_MS,
  assessFreshness,
  evaluateTransitConfirmation,
  normalizeDirectionId,
  normalizeRealtimeRecord,
  normalizeRouteId,
  parseTimestampMs,
} from "./transit.mjs";

// Cache TTL is deliberately far shorter than the 5-minute freshness limit:
// it only suppresses duplicate polls, it never extends how old data may be
// and still confirm a bus.
export const DEFAULT_TRANSIT_CACHE_TTL_MS = 30 * 1000;
export const DEFAULT_TRANSIT_FETCH_TIMEOUT_MS = 10 * 1000;
export const DEFAULT_RATE_LIMIT_COOLDOWN_MS = 60 * 1000;
export const DEFAULT_MAX_CACHE_ENTRIES = 32;

export const TRANSIT_PROVIDER_ERROR_CODES = Object.freeze({
  NOT_CONFIGURED: "not_configured",
  NETWORK: "network",
  TIMEOUT: "timeout",
  HTTP: "http",
  UNAUTHORIZED: "unauthorized",
  RATE_LIMITED: "rate_limited",
  INVALID_PAYLOAD: "invalid_payload",
  OUT_OF_ORDER: "out_of_order",
  ABORTED: "aborted",
  UNKNOWN: "unknown",
});

// Fixed, sanitized messages: provider error text is never echoed, because it
// can contain request URLs or credential material.
const ERROR_MESSAGES = Object.freeze({
  not_configured: "No transit data provider is configured.",
  network: "The transit data provider could not be reached.",
  timeout: "The transit data provider did not respond in time.",
  http: "The transit data provider returned an error response.",
  unauthorized: "The transit data provider rejected the request credentials.",
  rate_limited: "The transit data provider rate limit was reached.",
  invalid_payload: "The transit data provider returned unusable data.",
  out_of_order: "The transit data provider returned older data than already held.",
  aborted: "The transit data request was cancelled.",
  unknown: "The transit data provider failed unexpectedly.",
});

const NETWORK_ERROR_CODES = new Set([
  "ECONNRESET", "ECONNREFUSED", "ENOTFOUND", "EAI_AGAIN", "ETIMEDOUT",
  "EPIPE", "ENETUNREACH", "EHOSTUNREACH", "UND_ERR_CONNECT_TIMEOUT",
  "UND_ERR_SOCKET", "ERR_NETWORK",
]);

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function asTrimmedString(value) {
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed === "" ? null : trimmed;
}

function positiveMs(value, fallback) {
  return Number.isFinite(value) && value > 0 ? value : fallback;
}

function providerError(code, { status = null, retryable = false, retryAfterMs = null } = {}) {
  return Object.freeze({
    code,
    message: ERROR_MESSAGES[code] ?? ERROR_MESSAGES.unknown,
    status: Number.isFinite(status) ? status : null,
    retryable: retryable === true,
    retryAfterMs: Number.isFinite(retryAfterMs) && retryAfterMs > 0 ? retryAfterMs : null,
  });
}

function parseRetryAfterMs(error) {
  if (!isPlainObject(error) && !(error instanceof Error)) return null;
  if (Number.isFinite(error.retryAfterMs) && error.retryAfterMs > 0) return error.retryAfterMs;
  if (Number.isFinite(error.retryAfterSeconds) && error.retryAfterSeconds > 0) {
    return error.retryAfterSeconds * 1000;
  }
  const header = isPlainObject(error.headers)
    ? error.headers["retry-after"] ?? error.headers["Retry-After"]
    : null;
  const seconds = typeof header === "string" || typeof header === "number" ? Number(header) : NaN;
  return Number.isFinite(seconds) && seconds > 0 ? seconds * 1000 : null;
}

// Classify anything a fetcher might throw into the provider error taxonomy.
// Accepts Error instances, plain {status}/{code} objects, and strings.
// The result is {code, message, status, retryable, retryAfterMs} with a
// fixed sanitized message (see ERROR_MESSAGES).
export function classifyTransitProviderError(error) {
  const retryAfterMs = parseRetryAfterMs(error);
  const status =
    isPlainObject(error) || error instanceof Error
      ? [error.status, error.statusCode, error.response?.status].find(Number.isFinite) ?? null
      : null;
  const declaredCode =
    isPlainObject(error) || error instanceof Error ? asTrimmedString(error.code) : null;

  if (declaredCode && Object.values(TRANSIT_PROVIDER_ERROR_CODES).includes(declaredCode)) {
    return providerError(declaredCode, {
      status,
      retryAfterMs,
      retryable: ["network", "timeout", "rate_limited"].includes(declaredCode) ||
        (declaredCode === "http" && status !== null && status >= 500),
    });
  }
  if (error instanceof Error && (error.name === "AbortError" || declaredCode === "ABORT_ERR")) {
    return providerError("aborted", { status, retryAfterMs });
  }
  if (error instanceof Error && error.name === "TimeoutError") {
    return providerError("timeout", { status, retryAfterMs, retryable: true });
  }
  if (status === 401 || status === 403) {
    return providerError("unauthorized", { status, retryAfterMs });
  }
  if (status === 429) {
    return providerError("rate_limited", { status, retryAfterMs, retryable: true });
  }
  if (status !== null) {
    return providerError("http", { status, retryAfterMs, retryable: status >= 500 });
  }
  if (declaredCode && NETWORK_ERROR_CODES.has(declaredCode)) {
    return providerError("network", { retryAfterMs, retryable: true });
  }
  // fetch() rejects network failures with a TypeError ("fetch failed").
  if (error instanceof TypeError) {
    return providerError("network", { retryAfterMs, retryable: true });
  }
  if (error instanceof SyntaxError) {
    return providerError("invalid_payload", { retryAfterMs });
  }
  return providerError("unknown", { retryAfterMs });
}

// --------------------------------------------------------- provider interface

// A provider is a plain descriptor:
//   {
//     id: "example-provider",          // label only; not a credential
//     synthetic: false,                // true for fixture/demo sources
//     fetchRealtime: async (request, {signal, etag}) => payload,
//     fetchStatic: async (...) => ..., // optional, unused by this module
//   }
// request is {routeId, stopId, directionId} (any may be null). Payload is a
// plain object/array as accepted by normalizeTransitFeedPayload, or
// {notModified: true} in answer to an etag the caller passed through.
// Throwing is fine: thrown values are classified by
// classifyTransitProviderError.
export function validateTransitProvider(provider) {
  const issues = [];
  if (!isPlainObject(provider)) {
    return { valid: false, providerId: null, synthetic: false, issues: ["provider_missing"] };
  }
  const providerId = asTrimmedString(provider.id ?? provider.providerId);
  if (!providerId) issues.push("provider_id_missing");
  if (typeof provider.fetchRealtime !== "function") issues.push("fetch_realtime_missing");
  if (
    provider.fetchStatic !== undefined &&
    provider.fetchStatic !== null &&
    typeof provider.fetchStatic !== "function"
  ) {
    issues.push("fetch_static_invalid");
  }
  return {
    valid: issues.length === 0,
    providerId,
    synthetic: provider.synthetic === true,
    issues,
  };
}

// Validate and freeze a provider descriptor. Throws TypeError on a malformed
// descriptor: that is a programmer error at wiring time, unlike a missing
// provider at runtime, which createLiveTransitSource treats as a refusal.
export function defineTransitProvider(provider) {
  const validation = validateTransitProvider(provider);
  if (!validation.valid) {
    throw new TypeError(`Invalid transit provider: ${validation.issues.join(", ")}`);
  }
  return Object.freeze({
    id: validation.providerId,
    synthetic: validation.synthetic,
    fetchRealtime: provider.fetchRealtime,
    fetchStatic: provider.fetchStatic ?? null,
  });
}

// ------------------------------------------------------------ feed payloads

// Normalize one fetched payload into canonical realtime records.
// Accepted shapes (all plain objects; GTFS-realtime protobuf must already be
// decoded by the fetcher):
//   [record, ...]
//   {records: [...], timestamp|feedTimestamp|headerTimestamp, etag}
//   {header: {timestamp, incrementality}, entity: [{id, tripUpdate, vehicle}]}
//   {entities: [...]}
// A record with no timestamp of its own inherits the feed header timestamp
// (timestampSource: "feed_header"); fetch time is never substituted.
// DIFFERENTIAL GTFS-realtime feeds are rejected: treating a partial update
// as a full snapshot could confirm from data the provider meant to replace.
// Returns {ok, records, feedTimestampMs, etag, synthetic, droppedRecords,
// issues} or {ok: false, error, ...} with an invalid_payload error.
export function normalizeTransitFeedPayload(
  payload,
  { providerId = null, stopId = null, synthetic = false } = {},
) {
  const invalid = (issue) => ({
    ok: false,
    records: [],
    feedTimestampMs: null,
    etag: null,
    synthetic: synthetic === true,
    droppedRecords: 0,
    issues: [issue],
    error: providerError("invalid_payload"),
  });

  let rawRecords = null;
  let feedTimestampMs = null;
  let etag = null;
  if (Array.isArray(payload)) {
    rawRecords = payload;
  } else if (isPlainObject(payload)) {
    const header = isPlainObject(payload.header) ? payload.header : {};
    const incrementality = header.incrementality ?? payload.incrementality;
    if (incrementality === "DIFFERENTIAL" || incrementality === 1) {
      return invalid("differential_feed_unsupported");
    }
    rawRecords = [payload.records, payload.entity, payload.entities].find(Array.isArray) ?? null;
    feedTimestampMs = parseTimestampMs(
      header.timestamp ?? payload.feedTimestamp ?? payload.headerTimestamp ?? payload.timestamp,
    );
    etag = asTrimmedString(payload.etag ?? payload.headers?.etag ?? payload.headers?.ETag);
  }
  if (rawRecords === null) return invalid("payload_shape_unrecognized");

  const records = [];
  let droppedRecords = 0;
  for (const raw of rawRecords) {
    const record = normalizeRealtimeRecord(raw, { providerId, stopId });
    if (!record) {
      droppedRecords += 1;
      continue;
    }
    if (synthetic === true) record.synthetic = true;
    if (record.timestampMs === null && feedTimestampMs !== null) {
      record.timestampMs = feedTimestampMs;
      record.timestampSource = "feed_header";
      record.issues = record.issues.filter((issue) => issue !== "timestamp_missing");
    } else {
      record.timestampSource = record.timestampMs === null ? null : "record";
    }
    records.push(record);
  }
  if (rawRecords.length > 0 && records.length === 0) return invalid("payload_records_unusable");

  return {
    ok: true,
    records,
    feedTimestampMs,
    etag,
    synthetic: records.length > 0 && records.every((record) => record.synthetic),
    droppedRecords,
    issues: droppedRecords > 0 ? [`dropped_records:${droppedRecords}`] : [],
    error: null,
  };
}

// ------------------------------------------------------------------- source

function freezeRecord(record) {
  if (record.stop) Object.freeze(record.stop);
  if (Array.isArray(record.issues)) Object.freeze(record.issues);
  return Object.freeze(record);
}

// Create a live-data source around an injected fetcher or provider.
// Options:
//   provider            descriptor from defineTransitProvider (or plain)
//   fetcher             async (request, {signal, etag, providerId}) => payload
//   providerId, synthetic   labels when using a bare fetcher
//   cacheTtlMs          duplicate-poll suppression (default 30 s)
//   maxAgeMs            freshness limit for confirmation (default 5 min)
//   maxFutureSkewMs     provider clock-skew tolerance (default 30 s)
//   fetchTimeoutMs      per-fetch timeout (default 10 s)
//   allowStaleIfError   default false; see header comment
//   maxCacheEntries     default 32, oldest evicted first
//   now                 injectable clock, () => epoch ms (for tests)
//   maxStopDistanceM, arrivalPastGraceMs, maxArrivalAheadMs
//                       forwarded to evaluateTransitConfirmation
//
// With neither provider nor fetcher the source still constructs: every
// snapshot is a not_configured error and every evaluation refuses. That is
// the current production state — no live transit source is connected.
export function createLiveTransitSource({
  provider = null,
  fetcher = null,
  providerId = null,
  synthetic = false,
  cacheTtlMs = DEFAULT_TRANSIT_CACHE_TTL_MS,
  maxAgeMs = TRANSIT_DATA_MAX_AGE_MS,
  maxFutureSkewMs = DEFAULT_MAX_FUTURE_SKEW_MS,
  fetchTimeoutMs = DEFAULT_TRANSIT_FETCH_TIMEOUT_MS,
  allowStaleIfError = false,
  maxCacheEntries = DEFAULT_MAX_CACHE_ENTRIES,
  now = () => Date.now(),
  maxStopDistanceM,
  arrivalPastGraceMs,
  maxArrivalAheadMs,
} = {}) {
  const validation = provider ? validateTransitProvider(provider) : null;
  const effectiveFetcher =
    typeof fetcher === "function"
      ? fetcher
      : validation?.valid
        ? (request, context) => provider.fetchRealtime(request, context)
        : null;
  const effectiveProviderId =
    asTrimmedString(providerId) ?? validation?.providerId ?? null;
  const effectiveSynthetic = synthetic === true || validation?.synthetic === true;
  const ttlMs = Math.min(
    positiveMs(cacheTtlMs, DEFAULT_TRANSIT_CACHE_TTL_MS),
    positiveMs(maxAgeMs, TRANSIT_DATA_MAX_AGE_MS),
  );
  const freshnessLimitMs = positiveMs(maxAgeMs, TRANSIT_DATA_MAX_AGE_MS);
  const timeoutMs = positiveMs(fetchTimeoutMs, DEFAULT_TRANSIT_FETCH_TIMEOUT_MS);
  const entryLimit =
    Number.isInteger(maxCacheEntries) && maxCacheEntries > 0
      ? maxCacheEntries
      : DEFAULT_MAX_CACHE_ENTRIES;
  const clock = typeof now === "function" ? now : () => Date.now();

  const cache = new Map(); // key -> entry
  const inFlight = new Map(); // key -> Promise<snapshot>
  const cooldowns = new Map(); // key -> {error, nextRetryAtMs}

  function nowMs() {
    const value = clock();
    return Number.isFinite(value) ? value : Date.now();
  }

  function requestKey(request) {
    return JSON.stringify([request.routeId, request.stopId, request.directionId]);
  }

  function normalizeRequest(request = {}) {
    return {
      routeId: normalizeRouteId(request.routeId ?? request.route ?? request.expectedRoute),
      stopId: asTrimmedString(request.stopId ?? request.expectedStopId),
      directionId: normalizeDirectionId(request.directionId ?? request.expectedDirectionId),
    };
  }

  // Snapshot-level reliability guards, recomputed at the instant of use so a
  // snapshot cannot become confirmable (or stay confirmable) by ageing.
  function guardReasons(entry, atMs) {
    const reasons = [];
    if (entry.feedTimestampMs !== null) {
      const feed = assessFreshness(entry.feedTimestampMs, {
        now: atMs, maxAgeMs: freshnessLimitMs, maxFutureSkewMs,
      });
      if (feed.status === "stale") {
        reasons.push({ code: "stale", detail: "feed_stale", message: "Current route data feed is stale." });
      } else if (feed.status === "future") {
        reasons.push({ code: "conflict", detail: "feed_timestamp_future", message: "Current route data feed is timestamped in the future." });
      }
    }
    if (atMs - entry.fetchedAtMs > freshnessLimitMs) {
      reasons.push({ code: "stale", detail: "cached_data_stale", message: "Cached route data is too old to confirm a bus." });
    }
    const syntheticCount = entry.records.filter((record) => record.synthetic).length;
    if (syntheticCount > 0 && syntheticCount < entry.records.length) {
      reasons.push({ code: "conflict", detail: "mixed_provenance", message: "Current route data mixes synthetic and provider records." });
    }
    if (
      effectiveProviderId &&
      entry.records.some((record) => record.providerId && record.providerId !== effectiveProviderId)
    ) {
      reasons.push({ code: "conflict", detail: "provider_mismatch", message: "Current route data is labelled for a different provider." });
    }
    return reasons;
  }

  function snapshotFromEntry(entry, { atMs, fromCache, degraded = false, error = null, notModified = false }) {
    const guards = guardReasons(entry, atMs);
    const hasFreshRecord = entry.records.some(
      (record) =>
        assessFreshness(record.timestampMs, { now: atMs, maxAgeMs: freshnessLimitMs, maxFutureSkewMs })
          .status === "fresh",
    );
    const reliable = guards.length === 0 && entry.records.length > 0 && hasFreshRecord;
    return {
      status: entry.records.length === 0 ? "empty" : guards.length > 0 ? "stale" : "ok",
      providerId: effectiveProviderId,
      synthetic: entry.synthetic,
      records: entry.records,
      recordCount: entry.records.length,
      fetchedAtMs: entry.fetchedAtMs,
      lastValidatedAtMs: entry.lastValidatedAtMs,
      feedTimestampMs: entry.feedTimestampMs,
      ageMs: atMs - entry.fetchedAtMs,
      fromCache,
      notModified,
      degraded,
      reliableForConfirmation: reliable,
      guardReasons: guards,
      error,
      request: entry.request,
    };
  }

  function errorSnapshot(request, error, { atMs, cachedEntry = null, nextRetryAtMs = null }) {
    return {
      status: error.code === "not_configured" ? "not_configured" : "error",
      providerId: effectiveProviderId,
      synthetic: effectiveSynthetic,
      // No records on error: fail closed even for callers ignoring status.
      records: [],
      recordCount: 0,
      cachedRecordCount: cachedEntry?.records.length ?? 0,
      fetchedAtMs: cachedEntry?.fetchedAtMs ?? null,
      lastValidatedAtMs: cachedEntry?.lastValidatedAtMs ?? null,
      feedTimestampMs: cachedEntry?.feedTimestampMs ?? null,
      ageMs: cachedEntry ? atMs - cachedEntry.fetchedAtMs : null,
      fromCache: false,
      notModified: false,
      degraded: false,
      reliableForConfirmation: false,
      guardReasons: [],
      error,
      nextRetryAtMs,
      request,
    };
  }

  function storeEntry(key, entry) {
    cache.delete(key);
    cache.set(key, entry);
    while (cache.size > entryLimit) {
      cache.delete(cache.keys().next().value);
    }
  }

  async function fetchWithTimeout(request, { signal, etag }) {
    const controller = new AbortController();
    let timedOut = false;
    const onExternalAbort = () => controller.abort(signal?.reason);
    if (signal) {
      if (signal.aborted) controller.abort(signal.reason);
      else signal.addEventListener("abort", onExternalAbort, { once: true });
    }
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
    timer.unref?.();
    try {
      // Race, not just signal: a fetcher that ignores its signal must not
      // hang the caller, and its late result is discarded by the caller of
      // this function because the race has already settled.
      return await Promise.race([
        Promise.resolve().then(() =>
          effectiveFetcher(request, {
            signal: controller.signal,
            etag,
            providerId: effectiveProviderId,
          }),
        ),
        new Promise((_, reject) => {
          controller.signal.addEventListener(
            "abort",
            () => reject(Object.assign(new Error("aborted"), {
              code: timedOut ? "timeout" : "aborted",
            })),
            { once: true },
          );
        }),
      ]);
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener?.("abort", onExternalAbort);
    }
  }

  async function fetchSnapshotUncached(key, request, { signal, forceRefresh }) {
    const atMs = nowMs();
    const cachedEntry = cache.get(key) ?? null;

    if (!effectiveFetcher) {
      return errorSnapshot(request, providerError("not_configured"), { atMs, cachedEntry });
    }
    const cooldown = cooldowns.get(key);
    if (!forceRefresh && cooldown && atMs < cooldown.nextRetryAtMs) {
      if (allowStaleIfError && cachedEntry) {
        const degraded = snapshotFromEntry(cachedEntry, {
          atMs, fromCache: true, degraded: true, error: cooldown.error,
        });
        if (degraded.reliableForConfirmation) return degraded;
      }
      return errorSnapshot(request, cooldown.error, {
        atMs, cachedEntry, nextRetryAtMs: cooldown.nextRetryAtMs,
      });
    }

    const fail = (error) => {
      const failedAtMs = nowMs();
      const retryAfterMs =
        error.retryAfterMs ??
        (error.code === "rate_limited" ? DEFAULT_RATE_LIMIT_COOLDOWN_MS : null);
      const nextRetryAtMs = retryAfterMs ? failedAtMs + retryAfterMs : null;
      if (nextRetryAtMs) cooldowns.set(key, { error, nextRetryAtMs });
      if (allowStaleIfError && cachedEntry) {
        const degraded = snapshotFromEntry(cachedEntry, {
          atMs: failedAtMs, fromCache: true, degraded: true, error,
        });
        if (degraded.reliableForConfirmation) return degraded;
      }
      return errorSnapshot(request, error, { atMs: failedAtMs, cachedEntry, nextRetryAtMs });
    };

    let payload;
    try {
      payload = await fetchWithTimeout(request, { signal, etag: cachedEntry?.etag ?? null });
    } catch (error) {
      return fail(classifyTransitProviderError(error));
    }

    const fetchedAtMs = nowMs();
    if (isPlainObject(payload) && (payload.notModified === true || payload.status === 304)) {
      if (!cachedEntry) return fail(providerError("invalid_payload"));
      // A 304 revalidates the copy we hold; it does not make the data
      // younger, so fetchedAtMs and every record timestamp stay as they are.
      cachedEntry.lastValidatedAtMs = fetchedAtMs;
      cooldowns.delete(key);
      return snapshotFromEntry(cachedEntry, { atMs: fetchedAtMs, fromCache: true, notModified: true });
    }

    const feed = normalizeTransitFeedPayload(payload, {
      providerId: effectiveProviderId,
      stopId: request.stopId,
      synthetic: effectiveSynthetic,
    });
    if (!feed.ok) return fail(feed.error);

    if (
      cachedEntry?.feedTimestampMs !== null &&
      cachedEntry?.feedTimestampMs !== undefined &&
      feed.feedTimestampMs !== null &&
      feed.feedTimestampMs < cachedEntry.feedTimestampMs
    ) {
      return fail(providerError("out_of_order"));
    }

    const entry = {
      request,
      records: Object.freeze(feed.records.map(freezeRecord)),
      feedTimestampMs: feed.feedTimestampMs,
      etag: feed.etag,
      synthetic: feed.synthetic,
      fetchedAtMs,
      lastValidatedAtMs: fetchedAtMs,
    };
    storeEntry(key, entry);
    cooldowns.delete(key);
    return snapshotFromEntry(entry, { atMs: fetchedAtMs, fromCache: false });
  }

  // Fetch (or reuse) one snapshot. Concurrent calls for the same request
  // share a single fetcher invocation. Never throws for provider failures;
  // inspect snapshot.status / snapshot.error / snapshot.reliableForConfirmation.
  async function fetchSnapshot(requestInput = {}, { signal = null, forceRefresh = false } = {}) {
    const request = normalizeRequest(requestInput);
    const key = requestKey(request);
    const atMs = nowMs();
    const cachedEntry = cache.get(key) ?? null;
    if (
      cachedEntry &&
      !forceRefresh &&
      atMs >= cachedEntry.fetchedAtMs &&
      atMs - cachedEntry.fetchedAtMs < ttlMs
    ) {
      // Refresh LRU position.
      cache.delete(key);
      cache.set(key, cachedEntry);
      return snapshotFromEntry(cachedEntry, { atMs, fromCache: true });
    }
    if (!forceRefresh && inFlight.has(key)) return inFlight.get(key);
    const promise = fetchSnapshotUncached(key, request, { signal, forceRefresh })
      .finally(() => {
        if (inFlight.get(key) === promise) inFlight.delete(key);
      });
    inFlight.set(key, promise);
    return promise;
  }

  // Fetch current data and decide "Is that my bus?". Same input as
  // evaluateTransitConfirmation (realtimeRecords is supplied by the source;
  // staticRecords may still be passed as timetable context), plus optional
  // {signal, forceRefresh}. The result is the evaluator's result plus
  // {providerError, degraded, snapshot: {status, fromCache, fetchedAtMs,
  // feedTimestampMs, recordCount, reliableForConfirmation}}.
  // Confirmation is impossible unless the snapshot is reliable AND the
  // evaluator confirms from its records.
  async function evaluateConfirmation(input = {}) {
    const { signal = null, forceRefresh = false, ...evaluationInput } = input;
    const snapshot = await fetchSnapshot(
      {
        routeId: evaluationInput.expectedRoute,
        stopId: evaluationInput.expectedStopId ?? evaluationInput.stop?.id,
        directionId: evaluationInput.expectedDirectionId,
      },
      { signal, forceRefresh },
    );
    const atMs = parseTimestampMs(evaluationInput.now) ?? nowMs();

    const usable = snapshot.reliableForConfirmation || snapshot.status === "ok" || snapshot.status === "empty";
    const result = evaluateTransitConfirmation({
      maxAgeMs: freshnessLimitMs,
      maxFutureSkewMs,
      ...(maxStopDistanceM !== undefined ? { maxStopDistanceM } : {}),
      ...(arrivalPastGraceMs !== undefined ? { arrivalPastGraceMs } : {}),
      ...(maxArrivalAheadMs !== undefined ? { maxArrivalAheadMs } : {}),
      ...evaluationInput,
      providerId: effectiveProviderId,
      now: atMs,
      realtimeRecords: usable ? snapshot.records : [],
    });

    const extraReasons = [];
    if (snapshot.error && !snapshot.degraded) {
      extraReasons.push({
        code: snapshot.error.code === "out_of_order" ? "conflict" : "missing",
        detail: `provider_${snapshot.error.code}`,
        message: snapshot.error.message,
      });
    }
    extraReasons.push(...snapshot.guardReasons);

    const snapshotSummary = {
      status: snapshot.status,
      fromCache: snapshot.fromCache,
      notModified: snapshot.notModified,
      fetchedAtMs: snapshot.fetchedAtMs,
      feedTimestampMs: snapshot.feedTimestampMs,
      recordCount: snapshot.recordCount,
      reliableForConfirmation: snapshot.reliableForConfirmation,
    };

    if (extraReasons.length === 0 && snapshot.reliableForConfirmation) {
      return { ...result, providerError: snapshot.error, degraded: snapshot.degraded, snapshot: snapshotSummary };
    }
    // Fail closed: merge reasons, drop any match, never confirm.
    const seen = new Set();
    const reasons = [...extraReasons, ...result.reasons].filter((entry) => {
      const reasonKey = `${entry.code}:${entry.detail}`;
      if (seen.has(reasonKey)) return false;
      seen.add(reasonKey);
      return true;
    });
    if (reasons.length === 0) {
      reasons.push({
        code: "missing",
        detail: "current_data_unreliable",
        message: "Current route data is not reliable enough to confirm this bus.",
      });
    }
    return {
      ...result,
      decision: "refuse",
      confirmed: false,
      reasons,
      reasonCodes: [...new Set(reasons.map((entry) => entry.code))],
      message: `I cannot confirm this is your bus. ${reasons.map((entry) => entry.message).join(" ")}`,
      match: null,
      distanceMeters: null,
      dataAgeMs: null,
      dataProvenance: snapshot.synthetic ? "synthetic" : result.dataProvenance,
      providerError: snapshot.error,
      degraded: snapshot.degraded,
      snapshot: snapshotSummary,
    };
  }

  return Object.freeze({
    providerId: effectiveProviderId,
    synthetic: effectiveSynthetic,
    transport: effectiveFetcher ? "injected" : "none",
    configured: effectiveFetcher !== null,
    fetchSnapshot,
    evaluateConfirmation,
    clearCache() {
      cache.clear();
      cooldowns.clear();
    },
    inspectCache() {
      return [...cache.values()].map((entry) => ({
        request: entry.request,
        fetchedAtMs: entry.fetchedAtMs,
        lastValidatedAtMs: entry.lastValidatedAtMs,
        feedTimestampMs: entry.feedTimestampMs,
        recordCount: entry.records.length,
        etag: entry.etag,
        synthetic: entry.synthetic,
      }));
    },
  });
}

import test from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_MAX_STOP_DISTANCE_M,
  REFUSAL_CODES,
  TRANSIT_DATA_MAX_AGE_MS,
  assessFreshness,
  compareHeadsigns,
  createTransitAdapter,
  evaluateTransitConfirmation,
  haversineMeters,
  normalizeCoordinate,
  normalizeDirectionId,
  normalizeHeadsign,
  normalizeRealtimeRecord,
  normalizeRouteId,
  normalizeStaticRecord,
  normalizeTransitRecord,
  parseGtfsTimeToSeconds,
  parseTimestampMs,
  routesMatch,
} from "./transit.mjs";

// All fixtures in this file are SYNTHETIC: invented routes, stops, and
// coordinates used only to exercise the adapter. Nothing here is live data
// or describes a real service.
const NOW = 1_700_000_000_000;
const USER_LOCATION = { lat: 17.0, lon: 78.0 }; // synthetic coordinates
const NEAR_STOP = { stopId: "SYN-STOP-1", stopName: "Synthetic Central", stopLat: 17.0005, stopLon: 78.0005 };
const FAR_STOP = { stopId: "SYN-STOP-9", stopName: "Synthetic Faraway", stopLat: 17.02, stopLon: 78.02 };

function syntheticRealtime(overrides = {}) {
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

function syntheticStatic(overrides = {}) {
  return {
    synthetic: true,
    route_id: "12A",
    route_short_name: "12A",
    trip_id: "SYN-TRIP-1",
    trip_headsign: "Central Station",
    direction_id: 0,
    stop_id: NEAR_STOP.stopId,
    stop_name: NEAR_STOP.stopName,
    stop_lat: NEAR_STOP.stopLat,
    stop_lon: NEAR_STOP.stopLon,
    arrival_time: "08:15:00",
    departure_time: "08:16:00",
    service_id: "SYN-WEEKDAY",
    stop_sequence: 4,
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
    realtimeRecords: [syntheticRealtime()],
    now: NOW,
    ...overrides,
  };
}

const codes = (result) => result.reasonCodes;

// ---------------------------------------------------------- route matching

test("route normalization ignores case, spaces, hyphen suffix, prefix, leading zeros", () => {
  for (const label of ["12A", "12a", " 12 A ", "12-A", "12_a", "Route 12A", "bus no. 12a", "#12A", "012A"]) {
    assert.equal(normalizeRouteId(label), "12A", label);
  }
  assert.equal(normalizeRouteId(12), "12");
  assert.equal(normalizeRouteId(""), null);
  assert.equal(normalizeRouteId("   "), null);
  assert.equal(normalizeRouteId(null), null);
  assert.equal(normalizeRouteId(undefined), null);
  assert.equal(normalizeRouteId({}), null);
});

test("route suffix is meaningful: 12, 12A, and 12B never match each other", () => {
  assert.equal(routesMatch("12 a", "12A"), true);
  assert.equal(routesMatch("12", "12A"), false);
  assert.equal(routesMatch("12A", "12B"), false);
  assert.equal(routesMatch("", "12A"), false);
  assert.equal(routesMatch(null, null), false);
});

// ------------------------------------------------------------- headsigns

test("headsign normalization ignores case, punctuation, towards/bound, abbreviations", () => {
  assert.equal(normalizeHeadsign("Towards Central Stn."), "central station");
  assert.equal(normalizeHeadsign("CENTRAL   STATION"), "central station");
  assert.equal(normalizeHeadsign("Airport-bound"), "airport");
  assert.equal(normalizeHeadsign(""), null);
  assert.equal(compareHeadsigns("Central Station", "central stn"), "exact");
  assert.equal(compareHeadsigns("Central", "Central Station"), "partial");
  assert.equal(compareHeadsigns("Northgate", "Central Station"), "different");
  assert.equal(compareHeadsigns("", "Central Station"), "unknown");
  assert.equal(normalizeDirectionId(0), 0);
  assert.equal(normalizeDirectionId("1"), 1);
  assert.equal(normalizeDirectionId(2), null);
  assert.equal(normalizeDirectionId("outbound"), null);
});

// --------------------------------------------------------------- proximity

test("haversine distance and coordinate validation", () => {
  // One degree of latitude is about 111.2 km.
  const oneDegree = haversineMeters({ lat: 0, lon: 0 }, { lat: 1, lon: 0 });
  assert.ok(Math.abs(oneDegree - 111_195) < 50, String(oneDegree));
  assert.equal(haversineMeters(USER_LOCATION, USER_LOCATION), 0);
  const near = haversineMeters(USER_LOCATION, { lat: NEAR_STOP.stopLat, lon: NEAR_STOP.stopLon });
  assert.ok(near > 50 && near < DEFAULT_MAX_STOP_DISTANCE_M, String(near));
  assert.equal(haversineMeters("Central Station", USER_LOCATION), null);
  assert.equal(haversineMeters({ lat: 91, lon: 0 }, USER_LOCATION), null);
  assert.deepEqual(normalizeCoordinate({ latitude: 17, longitude: 78 }), {
    lat: 17, lon: 78, accuracyMeters: null,
  });
  assert.deepEqual(normalizeCoordinate([17, 78]), { lat: 17, lon: 78, accuracyMeters: null });
  assert.equal(normalizeCoordinate({ lat: 17, lon: 181 }), null);
  assert.equal(normalizeCoordinate("17,78"), null);
});

// --------------------------------------------------------------- freshness

test("timestamp parsing accepts ms, GTFS seconds, ISO strings, and Dates", () => {
  assert.equal(parseTimestampMs(NOW), NOW);
  assert.equal(parseTimestampMs(NOW / 1000), NOW); // epoch seconds
  assert.equal(parseTimestampMs(String(NOW / 1000)), NOW);
  assert.equal(parseTimestampMs(new Date(NOW).toISOString()), NOW);
  assert.equal(parseTimestampMs(new Date(NOW)), NOW);
  assert.equal(parseTimestampMs("not a time"), null);
  assert.equal(parseTimestampMs(0), null);
  assert.equal(parseTimestampMs(null), null);
});

test("freshness boundary aligns with flows.mjs: exactly 5 minutes is fresh, older is stale", () => {
  assert.equal(TRANSIT_DATA_MAX_AGE_MS, 5 * 60 * 1000);
  assert.equal(assessFreshness(NOW - TRANSIT_DATA_MAX_AGE_MS, { now: NOW }).status, "fresh");
  assert.equal(assessFreshness(NOW - TRANSIT_DATA_MAX_AGE_MS - 1, { now: NOW }).status, "stale");
  assert.equal(assessFreshness(null, { now: NOW }).status, "missing");
  assert.equal(assessFreshness("junk", { now: NOW }).status, "invalid");
  // Small future skew is tolerated; a far-future timestamp is not trusted.
  assert.equal(assessFreshness(NOW + 10_000, { now: NOW }).status, "fresh");
  assert.equal(assessFreshness(NOW + 10 * 60_000, { now: NOW }).status, "future");
  assert.equal(assessFreshness(NOW - 60_000, { now: NOW, maxAgeMs: 30_000 }).status, "stale");
});

// ----------------------------------------------------- record normalization

test("normalizes nested GTFS-realtime-like camelCase and selects the wanted stop update", () => {
  const record = normalizeRealtimeRecord(
    {
      synthetic: true,
      id: "syn-entity-1",
      tripUpdate: {
        timestamp: NOW / 1000 - 30,
        trip: { routeId: "12 a", tripId: "SYN-TRIP-1", directionId: 0 },
        stopTimeUpdate: [
          { stopId: "SYN-STOP-0", arrival: { time: NOW / 1000 - 300 } },
          { stopId: NEAR_STOP.stopId, arrival: { time: NOW / 1000 + 120, delay: 45 } },
        ],
      },
      vehicle: { position: { latitude: 17.0004, longitude: 78.0004 } },
    },
    { stopId: NEAR_STOP.stopId },
  );
  assert.equal(record.kind, "realtime");
  assert.equal(record.synthetic, true);
  assert.equal(record.routeId, "12A");
  assert.equal(record.tripId, "SYN-TRIP-1");
  assert.equal(record.directionId, 0);
  assert.equal(record.stop.id, NEAR_STOP.stopId);
  assert.equal(record.timestampMs, NOW - 30_000);
  assert.equal(record.predictedArrivalAtMs, NOW + 120_000);
  assert.equal(record.delaySeconds, 45);
  assert.deepEqual(record.vehiclePosition, { lat: 17.0004, lon: 78.0004, accuracyMeters: null });
});

test("normalizes nested snake_case and flat records; malformed input never throws", () => {
  const snake = normalizeRealtimeRecord({
    trip_update: {
      trip: { route_id: "9B", trip_id: "SYN-2", direction_id: 1 },
      stop_time_update: [{ stop_id: "SYN-STOP-2", departure: { time: NOW / 1000 + 60 } }],
      timestamp: NOW / 1000,
    },
  });
  assert.equal(snake.routeId, "9B");
  assert.equal(snake.directionId, 1);
  assert.equal(snake.stop.id, "SYN-STOP-2");
  assert.equal(snake.predictedDepartureAtMs, NOW + 60_000);

  const flat = normalizeRealtimeRecord(syntheticRealtime());
  assert.equal(flat.routeId, "12A");
  assert.equal(flat.stop.lat, NEAR_STOP.stopLat);
  assert.equal(flat.headsignNormalized, "central station");
  assert.deepEqual(flat.issues, []);

  assert.equal(normalizeRealtimeRecord(null), null);
  assert.equal(normalizeRealtimeRecord("12A"), null);
  assert.equal(normalizeRealtimeRecord([1, 2]), null);
  const empty = normalizeRealtimeRecord({});
  assert.equal(empty.routeId, null);
  assert.ok(empty.issues.includes("route_missing"));
  assert.ok(empty.issues.includes("timestamp_missing"));
});

test("normalizing an already-canonical record is idempotent", () => {
  const once = normalizeRealtimeRecord(syntheticRealtime());
  const twice = normalizeRealtimeRecord(once);
  assert.equal(twice.routeId, once.routeId);
  assert.equal(twice.timestampMs, once.timestampMs);
  assert.equal(twice.predictedArrivalAtMs, once.predictedArrivalAtMs);
  assert.equal(twice.stop.id, once.stop.id);
  assert.equal(twice.stop.lat, once.stop.lat);
  assert.equal(twice.headsignNormalized, once.headsignNormalized);
  assert.equal(twice.synthetic, true);
});

test("normalizes static schedule records, including after-midnight GTFS times", () => {
  const record = normalizeStaticRecord(syntheticStatic({ arrival_time: "25:10:00" }));
  assert.equal(record.kind, "static");
  assert.equal(record.routeId, "12A");
  assert.equal(record.stop.id, NEAR_STOP.stopId);
  assert.equal(record.scheduledArrivalSeconds, 25 * 3600 + 10 * 60);
  assert.equal(record.serviceId, "SYN-WEEKDAY");
  assert.equal(parseGtfsTimeToSeconds("08:15"), 8 * 3600 + 15 * 60);
  assert.equal(parseGtfsTimeToSeconds("8:99:00"), null);
  assert.equal(parseGtfsTimeToSeconds("morning"), null);
  assert.equal(parseGtfsTimeToSeconds(null), null);
  const invalid = normalizeStaticRecord(syntheticStatic({ arrival_time: "soon" }));
  assert.ok(invalid.issues.includes("arrival_time_invalid"));
  // Dispatch by shape.
  assert.equal(normalizeTransitRecord(syntheticStatic()).kind, "static");
  assert.equal(normalizeTransitRecord(syntheticRealtime()).kind, "realtime");
});

// ------------------------------------------------------------ confirmation

test("confirms only when visible route, fresh current data, and location agree (synthetic)", () => {
  const result = evaluateTransitConfirmation(confirmInput());
  assert.equal(result.decision, "confirm");
  assert.equal(result.confirmed, true);
  assert.deepEqual(result.reasons, []);
  assert.equal(result.match.routeId, "12A");
  assert.equal(result.match.synthetic, true);
  assert.equal(result.dataProvenance, "synthetic");
  assert.match(result.message, /Synthetic fixture data — not live/);
  assert.ok(result.distanceMeters < DEFAULT_MAX_STOP_DISTANCE_M);
  assert.equal(result.dataAgeMs, 60_000);
  assert.deepEqual(result.counts, { realtime: 1, matching: 1, fresh: 1, static: 0, staticMatching: 0 });
});

test("confirm tolerates route/headsign formatting differences but not a different suffix", () => {
  const formatted = evaluateTransitConfirmation(
    confirmInput({
      expectedRoute: "route 012-a",
      visibleRoute: "12 A",
      expectedHeadsign: "Central Stn",
      visibleHeadsign: "towards central station",
    }),
  );
  assert.equal(formatted.decision, "confirm");

  const wrongSuffix = evaluateTransitConfirmation(confirmInput({ visibleRoute: "12B" }));
  assert.equal(wrongSuffix.decision, "refuse");
  assert.ok(codes(wrongSuffix).includes(REFUSAL_CODES.CONFLICT));
  assert.equal(wrongSuffix.match, null);
});

test("refuses as missing with no current data, and static schedule alone never confirms", () => {
  const none = evaluateTransitConfirmation(confirmInput({ realtimeRecords: [] }));
  assert.equal(none.decision, "refuse");
  assert.ok(codes(none).includes("missing"));
  assert.equal(none.reasons[0].detail, "current_data_missing");

  const staticOnly = evaluateTransitConfirmation(
    confirmInput({ realtimeRecords: [], staticRecords: [syntheticStatic()] }),
  );
  assert.equal(staticOnly.decision, "refuse");
  assert.ok(codes(staticOnly).includes("missing"));
  assert.ok(staticOnly.reasons.some((entry) => entry.detail === "static_only"));
  assert.equal(staticOnly.counts.staticMatching, 1);
});

test("refuses as stale when matching data is old, and missing when it has no timestamp", () => {
  const stale = evaluateTransitConfirmation(
    confirmInput({ realtimeRecords: [syntheticRealtime({ timestamp: NOW - 10 * 60_000 })] }),
  );
  assert.equal(stale.decision, "refuse");
  assert.ok(codes(stale).includes("stale"));

  const noTimestamp = syntheticRealtime();
  delete noTimestamp.timestamp;
  const missing = evaluateTransitConfirmation(confirmInput({ realtimeRecords: [noTimestamp] }));
  assert.ok(codes(missing).includes("missing"));

  const future = evaluateTransitConfirmation(
    confirmInput({ realtimeRecords: [syntheticRealtime({ timestamp: NOW + 10 * 60_000 })] }),
  );
  assert.ok(codes(future).includes("conflict"));
});

test("a fresh record supersedes a stale duplicate of the same bus", () => {
  const result = evaluateTransitConfirmation(
    confirmInput({
      realtimeRecords: [
        syntheticRealtime({ timestamp: NOW - 30 * 60_000 }),
        syntheticRealtime(),
      ],
    }),
  );
  assert.equal(result.decision, "confirm");
});

test("refuses as conflict when current data is for another route, direction, headsign, or stop", () => {
  const otherRoute = evaluateTransitConfirmation(
    confirmInput({ realtimeRecords: [syntheticRealtime({ routeId: "9" })] }),
  );
  assert.ok(codes(otherRoute).includes("conflict"));

  const opposite = evaluateTransitConfirmation(
    confirmInput({
      realtimeRecords: [syntheticRealtime({ directionId: 1, headsign: "Northgate" })],
    }),
  );
  assert.equal(opposite.decision, "refuse");
  assert.ok(codes(opposite).includes("conflict"));

  const wrongStop = evaluateTransitConfirmation(
    confirmInput({ realtimeRecords: [syntheticRealtime({ ...FAR_STOP })] }),
  );
  assert.ok(codes(wrongStop).includes("conflict")); // different stop id
});

test("refuses as too_far when the candidate stop is beyond the proximity limit", () => {
  const result = evaluateTransitConfirmation(
    confirmInput({
      expectedStopId: FAR_STOP.stopId,
      realtimeRecords: [syntheticRealtime({ ...FAR_STOP })],
    }),
  );
  assert.equal(result.decision, "refuse");
  assert.ok(codes(result).includes("too_far"));
  assert.match(result.message, /cannot confirm/);
  // A wider configured limit admits the same evidence.
  const widened = evaluateTransitConfirmation(
    confirmInput({
      expectedStopId: FAR_STOP.stopId,
      realtimeRecords: [syntheticRealtime({ ...FAR_STOP })],
      maxStopDistanceM: 5000,
    }),
  );
  assert.equal(widened.decision, "confirm");
});

test("refuses as missing without location coordinates; a place name cannot verify proximity", () => {
  for (const location of [null, "Synthetic Central", { lat: 17 }, { lat: 999, lon: 78 }]) {
    const result = evaluateTransitConfirmation(confirmInput({ location }));
    assert.equal(result.decision, "refuse");
    assert.ok(codes(result).includes("missing"), JSON.stringify(location));
  }
});

test("refuses as ambiguous when location accuracy cannot verify proximity", () => {
  const result = evaluateTransitConfirmation(
    confirmInput({ location: { ...USER_LOCATION, accuracyMeters: 500 } }),
  );
  assert.equal(result.decision, "refuse");
  assert.ok(codes(result).includes("ambiguous"));
});

test("refuses as ambiguous rather than cherry-picking when another plausible bus disagrees", () => {
  const twoDirections = evaluateTransitConfirmation(
    confirmInput({
      realtimeRecords: [
        syntheticRealtime(),
        syntheticRealtime({ tripId: "SYN-TRIP-2", directionId: 1, headsign: "Northgate" }),
      ],
    }),
  );
  assert.equal(twoDirections.decision, "refuse");
  assert.ok(codes(twoDirections).includes("ambiguous"));

  // Reading the visible headsign rules the opposite bus out.
  const resolved = evaluateTransitConfirmation(
    confirmInput({
      visibleHeadsign: "Central Station",
      realtimeRecords: [
        syntheticRealtime(),
        syntheticRealtime({ tripId: "SYN-TRIP-2", directionId: 1, headsign: "Northgate" }),
      ],
    }),
  );
  assert.equal(resolved.decision, "confirm");
});

test("refuses as ambiguous when two fresh buses pass but disagree with each other", () => {
  const result = evaluateTransitConfirmation(
    confirmInput({
      expectedDirectionId: null,
      expectedHeadsign: null,
      realtimeRecords: [
        syntheticRealtime(),
        syntheticRealtime({ tripId: "SYN-TRIP-2", directionId: 1, headsign: "Northgate" }),
      ],
    }),
  );
  assert.equal(result.decision, "refuse");
  assert.ok(codes(result).includes("ambiguous"));
});

test("duplicate/coherent fresh records for the same direction still confirm", () => {
  const result = evaluateTransitConfirmation(
    confirmInput({
      realtimeRecords: [syntheticRealtime(), syntheticRealtime({ tripId: "SYN-TRIP-3" })],
    }),
  );
  assert.equal(result.decision, "confirm");
});

test("partial headsign is ambiguous, missing direction/headsign in data is missing", () => {
  const partial = evaluateTransitConfirmation(
    confirmInput({ realtimeRecords: [syntheticRealtime({ headsign: "Central" })] }),
  );
  assert.equal(partial.decision, "refuse");
  assert.ok(codes(partial).includes("ambiguous"));

  const noDirection = syntheticRealtime();
  delete noDirection.directionId;
  const missingDirection = evaluateTransitConfirmation(
    confirmInput({ realtimeRecords: [noDirection] }),
  );
  assert.ok(codes(missingDirection).includes("missing"));

  const noHeadsign = syntheticRealtime();
  delete noHeadsign.headsign;
  const missingHeadsign = evaluateTransitConfirmation(
    confirmInput({ realtimeRecords: [noHeadsign] }),
  );
  assert.ok(codes(missingHeadsign).includes("missing"));
});

test("predicted arrival long past is stale; far ahead is ambiguous; window can be disabled", () => {
  const passed = evaluateTransitConfirmation(
    confirmInput({ realtimeRecords: [syntheticRealtime({ predictedArrivalAt: NOW - 20 * 60_000 })] }),
  );
  assert.ok(codes(passed).includes("stale"));

  const notDue = evaluateTransitConfirmation(
    confirmInput({ realtimeRecords: [syntheticRealtime({ predictedArrivalAt: NOW + 45 * 60_000 })] }),
  );
  assert.equal(notDue.decision, "refuse");
  assert.ok(codes(notDue).includes("ambiguous"));

  const disabled = evaluateTransitConfirmation(
    confirmInput({
      realtimeRecords: [syntheticRealtime({ predictedArrivalAt: NOW + 45 * 60_000 })],
      maxArrivalAheadMs: null,
    }),
  );
  assert.equal(disabled.decision, "confirm");
});

test("static record for the same trip conflicting with current data refuses as conflict", () => {
  const result = evaluateTransitConfirmation(
    confirmInput({
      staticRecords: [syntheticStatic({ direction_id: 1, trip_headsign: "Northgate" })],
    }),
  );
  assert.equal(result.decision, "refuse");
  assert.ok(codes(result).includes("conflict"));

  const agreeing = evaluateTransitConfirmation(
    confirmInput({ staticRecords: [syntheticStatic()] }),
  );
  assert.equal(agreeing.decision, "confirm");
});

test("expected stop coordinates are used when the record names the stop but has no coordinates", () => {
  const record = syntheticRealtime();
  delete record.stopLat;
  delete record.stopLon;
  const result = evaluateTransitConfirmation(
    confirmInput({
      realtimeRecords: [record],
      stop: { id: NEAR_STOP.stopId, lat: NEAR_STOP.stopLat, lon: NEAR_STOP.stopLon },
    }),
  );
  assert.equal(result.decision, "confirm");

  const unknownStopLocation = evaluateTransitConfirmation(
    confirmInput({ realtimeRecords: [record] }),
  );
  assert.equal(unknownStopLocation.decision, "refuse");
  assert.ok(codes(unknownStopLocation).includes("missing"));
});

test("missing expected/visible route refuses; every refusal code is one of the five", () => {
  const result = evaluateTransitConfirmation({ now: NOW });
  assert.equal(result.decision, "refuse");
  assert.ok(codes(result).includes("missing"));
  assert.ok(result.reasons.length >= 3);
  const allowed = new Set(Object.values(REFUSAL_CODES));
  assert.deepEqual([...allowed].sort(), ["ambiguous", "conflict", "missing", "stale", "too_far"]);
  for (const entry of result.reasons) assert.ok(allowed.has(entry.code));
});

test("malformed records in the list do not throw and do not confirm", () => {
  const result = evaluateTransitConfirmation(
    confirmInput({ realtimeRecords: [null, "junk", 42, {}] }),
  );
  assert.equal(result.decision, "refuse");
  assert.ok(codes(result).includes("missing"));
});

test("input records and location are not mutated", () => {
  const record = Object.freeze(syntheticRealtime());
  const location = Object.freeze({ ...USER_LOCATION });
  const result = evaluateTransitConfirmation(
    confirmInput({ realtimeRecords: Object.freeze([record]), location }),
  );
  assert.equal(result.decision, "confirm");
});

// ------------------------------------------------------------ adapter API

test("createTransitAdapter binds provider label and defaults, with no transport", () => {
  const adapter = createTransitAdapter({ providerId: "synthetic-provider", maxAgeMs: 30_000 });
  assert.equal(adapter.providerId, "synthetic-provider");
  assert.equal(adapter.transport, "none");
  assert.equal(adapter.normalize(syntheticStatic()).kind, "static");
  assert.equal(adapter.normalizeRealtime(syntheticRealtime()).providerId, "synthetic-provider");
  assert.equal(adapter.assessFreshness(NOW - 60_000, { now: NOW }).status, "stale");

  // The adapter's tighter freshness bar refuses data the default would accept.
  const refused = adapter.evaluateConfirmation(confirmInput());
  assert.equal(refused.decision, "refuse");
  assert.ok(codes(refused).includes("stale"));

  const freshAdapter = createTransitAdapter({ providerId: "synthetic-provider" });
  const confirmed = freshAdapter.evaluateConfirmation(confirmInput());
  assert.equal(confirmed.decision, "confirm");
  // Synthetic labelling wins over the provider label: never presented as live.
  assert.equal(confirmed.dataProvenance, "synthetic");
});

test("non-synthetic provider data is labelled provider, never live, in provenance", () => {
  const record = syntheticRealtime();
  delete record.synthetic;
  const result = evaluateTransitConfirmation(
    confirmInput({ realtimeRecords: [record], providerId: "example-provider" }),
  );
  assert.equal(result.decision, "confirm");
  assert.equal(result.dataProvenance, "provider");
  assert.doesNotMatch(result.message, /live/i);
});

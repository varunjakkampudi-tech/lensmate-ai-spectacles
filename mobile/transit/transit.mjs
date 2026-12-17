// Provider-agnostic transit data adapter for the "Is that my bus?" flow.
//
// This module does NO network access and makes NO live-data claim. A caller
// (a future provider integration) fetches data however it likes and hands
// this module plain objects shaped roughly like GTFS-realtime / GTFS static
// records (camelCase or snake_case). The adapter normalizes them into one
// canonical shape and decides whether a bus may be confirmed.
//
// Confirmation rule, aligned with mobile/prototype-pwa/flows.mjs
// (evaluateBusCheck) and docs/product.md task 5: confirm ONLY when the
// visible route, the user's location, and fresh current route data all
// agree. Stale, missing, conflicting, too-far, or ambiguous evidence always
// refuses, with explicit machine-readable reason codes. This module is
// stricter than the prototype in one respect: location must be coordinates
// so stop proximity can actually be verified; a place-name string alone
// cannot confirm. A static schedule alone can never confirm either — it
// proves a route serves a stop, not that this bus is here now.

// Same staleness bar as BUS_DATA_MAX_AGE_MS in flows.mjs.
export const TRANSIT_DATA_MAX_AGE_MS = 5 * 60 * 1000;
export const DEFAULT_MAX_STOP_DISTANCE_M = 250;
// Small clock-skew tolerance for provider timestamps slightly in the future.
export const DEFAULT_MAX_FUTURE_SKEW_MS = 30 * 1000;
// If a predicted arrival for the candidate stop is present, it must be due
// roughly now: not long past (bus already left) and not far ahead (the bus
// in view cannot be that trip yet). Either bound may be set to null to
// disable that side of the check.
export const DEFAULT_ARRIVAL_PAST_GRACE_MS = 2 * 60 * 1000;
export const DEFAULT_MAX_ARRIVAL_AHEAD_MS = 15 * 60 * 1000;

export const REFUSAL_CODES = Object.freeze({
  STALE: "stale",
  MISSING: "missing",
  CONFLICT: "conflict",
  TOO_FAR: "too_far",
  AMBIGUOUS: "ambiguous",
});

const EARTH_RADIUS_M = 6_371_000;

// ------------------------------------------------------------ small helpers

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function firstDefined(...values) {
  return values.find((value) => value !== undefined && value !== null && value !== "");
}

function asTrimmedString(value) {
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed === "" ? null : trimmed;
}

function asFiniteNumber(value) {
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (typeof value === "string" && value.trim() !== "") {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

// ------------------------------------------------------- route normalization

// Normalize a route label for comparison: case, surrounding/internal spaces,
// hyphens/underscores joining a suffix, a leading "Route"/"Bus No."/#, and
// leading zeros in the numeric part are all ignored (" route 012-a " and
// "12A" match). The suffix itself is meaningful and is NEVER stripped:
// "12", "12A", and "12B" are three different routes and do not match.
// Returns null when there is no usable label.
export function normalizeRouteId(value) {
  const raw = asTrimmedString(value);
  if (!raw) return null;
  let route = raw.toUpperCase();
  route = route.replace(/^#\s*/, "");
  route = route.replace(/^(?:ROUTE|BUS)\s*(?:NO\.?|NUMBER|#)?\s+/i, "");
  route = route.replace(/[\s\-_]+/g, "");
  route = route.replace(/^0+(?=\d)/, "");
  return route === "" ? null : route;
}

export function routesMatch(a, b) {
  const left = normalizeRouteId(a);
  const right = normalizeRouteId(b);
  return left !== null && right !== null && left === right;
}

// ---------------------------------------------------- headsign normalization

const HEADSIGN_ABBREVIATIONS = {
  rd: "road",
  ave: "avenue",
  blvd: "boulevard",
  jn: "junction",
  junc: "junction",
  stn: "station",
  ctr: "center",
  centre: "center",
  hwy: "highway",
  mt: "mount",
  ft: "fort",
};

// Normalize a direction headsign for comparison: case, punctuation, extra
// spaces, a leading "towards"/"to", a trailing "bound", and a few common
// abbreviations are ignored ("Towards Central Stn." == "central station").
// "St" is deliberately NOT expanded (Saint vs Street is ambiguous).
// Returns null when there is no usable headsign.
export function normalizeHeadsign(value) {
  const raw = asTrimmedString(value);
  if (!raw) return null;
  let text = raw.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
  text = text.replace(/^(?:towards|toward|to|destination)\s+/, "");
  text = text.replace(/\s+bound$/, "");
  const tokens = text
    .split(" ")
    .filter(Boolean)
    .map((token) => HEADSIGN_ABBREVIATIONS[token] ?? token);
  const normalized = tokens.join(" ");
  return normalized === "" ? null : normalized;
}

// "exact" | "partial" (one is a token-prefix/subsequence of the other, e.g.
// a truncated display "Central" vs "Central Station") | "different" |
// "unknown" (either side missing). Partial is never treated as agreement.
export function compareHeadsigns(a, b) {
  const left = normalizeHeadsign(a);
  const right = normalizeHeadsign(b);
  if (!left || !right) return "unknown";
  if (left === right) return "exact";
  const leftTokens = left.split(" ");
  const rightTokens = right.split(" ");
  const [shorter, longer] =
    leftTokens.length <= rightTokens.length ? [leftTokens, rightTokens] : [rightTokens, leftTokens];
  const isTokenSubsequence = shorter.every((token, index) => longer[index] === token);
  return isTokenSubsequence ? "partial" : "different";
}

// GTFS direction_id is provider-defined 0/1. Words like "outbound" are NOT
// mapped to numbers, because which number means outbound varies by provider.
export function normalizeDirectionId(value) {
  const number = asFiniteNumber(value);
  return number === 0 || number === 1 ? number : null;
}

// ------------------------------------------------------------------ location

// Accept {lat, lon} / {latitude, longitude} / {lat, lng} / [lat, lon].
// Returns {lat, lon, accuracyMeters} or null for anything unusable
// (including a place-name string, which cannot verify proximity).
export function normalizeCoordinate(value) {
  let lat = null;
  let lon = null;
  let accuracy = null;
  if (Array.isArray(value) && value.length >= 2) {
    lat = asFiniteNumber(value[0]);
    lon = asFiniteNumber(value[1]);
  } else if (isPlainObject(value)) {
    lat = asFiniteNumber(firstDefined(value.lat, value.latitude));
    lon = asFiniteNumber(firstDefined(value.lon, value.lng, value.longitude));
    accuracy = asFiniteNumber(
      firstDefined(value.accuracyMeters, value.accuracy_m, value.accuracy),
    );
  }
  if (lat === null || lon === null) return null;
  if (lat < -90 || lat > 90 || lon < -180 || lon > 180) return null;
  return {
    lat,
    lon,
    accuracyMeters: accuracy !== null && accuracy >= 0 ? accuracy : null,
  };
}

// Great-circle distance in metres, or null if either point is unusable.
export function haversineMeters(a, b) {
  const from = normalizeCoordinate(a);
  const to = normalizeCoordinate(b);
  if (!from || !to) return null;
  const toRadians = (degrees) => (degrees * Math.PI) / 180;
  const deltaLat = toRadians(to.lat - from.lat);
  const deltaLon = toRadians(to.lon - from.lon);
  const haversine =
    Math.sin(deltaLat / 2) ** 2 +
    Math.cos(toRadians(from.lat)) * Math.cos(toRadians(to.lat)) * Math.sin(deltaLon / 2) ** 2;
  return 2 * EARTH_RADIUS_M * Math.asin(Math.min(1, Math.sqrt(haversine)));
}

// ----------------------------------------------------------------- freshness

// Parse a timestamp given as epoch milliseconds, epoch seconds (the GTFS-
// realtime convention), a numeric string, an ISO string, or a Date.
// Numbers below 1e11 are read as seconds (1e11 ms is 1973; 1e11 s is year
// 5138), so present-day values are unambiguous. Returns ms or null.
export function parseTimestampMs(value) {
  if (value instanceof Date) {
    const time = value.getTime();
    return Number.isFinite(time) ? time : null;
  }
  const number = asFiniteNumber(value);
  if (number !== null) {
    if (number <= 0) return null;
    return Math.abs(number) < 1e11 ? number * 1000 : number;
  }
  if (typeof value === "string" && value.trim() !== "") {
    const parsed = Date.parse(value);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

// Assess one timestamp. Status is "fresh" only when age is within
// [-maxFutureSkewMs, maxAgeMs]; exactly maxAgeMs old is still fresh,
// matching flows.mjs (age > maxAgeMs is stale).
export function assessFreshness(
  timestamp,
  {
    now = Date.now(),
    maxAgeMs = TRANSIT_DATA_MAX_AGE_MS,
    maxFutureSkewMs = DEFAULT_MAX_FUTURE_SKEW_MS,
  } = {},
) {
  const timestampMs = parseTimestampMs(timestamp);
  const nowMs = parseTimestampMs(now) ?? (Number.isFinite(now) ? now : null);
  if (timestamp === null || timestamp === undefined || timestamp === "") {
    return { status: "missing", timestampMs: null, ageMs: null, maxAgeMs };
  }
  if (timestampMs === null || nowMs === null) {
    return { status: "invalid", timestampMs, ageMs: null, maxAgeMs };
  }
  const ageMs = nowMs - timestampMs;
  let status = "fresh";
  if (ageMs > maxAgeMs) status = "stale";
  else if (ageMs < -maxFutureSkewMs) status = "future";
  return { status, timestampMs, ageMs, maxAgeMs };
}

// ------------------------------------------------------------- GTFS-ish time

// Parse a GTFS static "HH:MM:SS" (or "HH:MM") service-day time into seconds
// since service-day midnight. Hours may exceed 23 (after-midnight trips on
// the previous service day, e.g. "25:10:00"). Returns null if invalid.
export function parseGtfsTimeToSeconds(value) {
  if (typeof value !== "string") return null;
  const match = value.trim().match(/^(\d{1,3}):([0-5]\d)(?::([0-5]\d))?$/);
  if (!match) return null;
  const hours = Number(match[1]);
  if (hours > 48) return null;
  return hours * 3600 + Number(match[2]) * 60 + Number(match[3] ?? 0);
}

// -------------------------------------------------------- record normalizing

function normalizeStop(record, nestedStop) {
  const stop = isPlainObject(nestedStop) ? nestedStop : {};
  const id = asTrimmedString(
    firstDefined(record.stopId, record.stop_id, stop.id, stop.stopId, stop.stop_id),
  );
  const name = asTrimmedString(
    firstDefined(record.stopName, record.stop_name, stop.name, stop.stopName, stop.stop_name),
  );
  const coordinate = normalizeCoordinate(
    firstDefined(
      stop.coordinate,
      isPlainObject(stop) && (stop.lat !== undefined || stop.stop_lat !== undefined)
        ? { lat: firstDefined(stop.lat, stop.stop_lat), lon: firstDefined(stop.lon, stop.stop_lon) }
        : undefined,
      record.stopCoordinate,
      record.stop_lat !== undefined || record.stopLat !== undefined
        ? {
            lat: firstDefined(record.stopLat, record.stop_lat),
            lon: firstDefined(record.stopLon, record.stop_lon),
          }
        : undefined,
    ),
  );
  if (!id && !name && !coordinate) return null;
  return { id, name, lat: coordinate?.lat ?? null, lon: coordinate?.lon ?? null };
}

function baseRecord(kind, record, providerId) {
  return {
    kind,
    providerId: asTrimmedString(firstDefined(record.providerId, record.provider_id, providerId)),
    // Fixture/demo data must stay labelled end to end so a confirmation built
    // on it can never be presented as live.
    synthetic: record.synthetic === true,
    routeId: null,
    routeLabel: null,
    tripId: null,
    directionId: null,
    headsign: null,
    headsignNormalized: null,
    stop: null,
    issues: [],
  };
}

function fillRouteAndTrip(canonical, { routeLabel, tripId, directionId, headsign }) {
  canonical.routeLabel = asTrimmedString(routeLabel);
  canonical.routeId = normalizeRouteId(routeLabel);
  if (!canonical.routeId) canonical.issues.push("route_missing");
  canonical.tripId = asTrimmedString(tripId);
  canonical.directionId = normalizeDirectionId(directionId);
  if (directionId !== undefined && directionId !== null && canonical.directionId === null) {
    canonical.issues.push("direction_invalid");
  }
  canonical.headsign = asTrimmedString(headsign);
  canonical.headsignNormalized = normalizeHeadsign(headsign);
  return canonical;
}

// Normalize one GTFS-realtime-like record (plain object, no network).
// Accepted shapes:
//   nested camelCase: {id, timestamp, tripUpdate:{trip:{routeId, tripId,
//     directionId}, stopTimeUpdate:[{stopId, arrival:{time}, departure:{time}}]},
//     vehicle:{position:{latitude, longitude}, timestamp}}
//   nested snake_case: same with trip_update / route_id / stop_time_update …
//   flat: {routeId|route_id|route, tripId, directionId, headsign|tripHeadsign,
//     stopId, stopName, stopLat/stop_lat, stopLon/stop_lon,
//     timestamp|time|updatedAt, predictedArrivalAt|arrivalTime, delaySeconds}
//   an already-canonical record from this module (normalizing is idempotent)
// `stopId` option selects which stopTimeUpdate entry to use when a nested
// record carries several; otherwise the first entry is used.
// Returns the canonical record, or null for non-object input. Missing fields
// stay null and are listed in `issues`; this function never throws on
// malformed data and never invents values.
export function normalizeRealtimeRecord(record, { providerId = null, stopId = null } = {}) {
  if (!isPlainObject(record)) return null;
  const tripUpdate = firstDefined(record.tripUpdate, record.trip_update, {});
  const trip = firstDefined(tripUpdate.trip, record.trip, {});
  const vehicle = firstDefined(record.vehicle, {});
  const vehicleTrip = firstDefined(vehicle.trip, {});
  const stopTimeUpdates = firstDefined(
    tripUpdate.stopTimeUpdate,
    tripUpdate.stop_time_update,
    record.stopTimeUpdate,
    record.stop_time_update,
    [],
  );
  const updates = Array.isArray(stopTimeUpdates) ? stopTimeUpdates : [];
  const wantedStopId = asTrimmedString(stopId);
  const update =
    updates.find(
      (entry) =>
        isPlainObject(entry) &&
        wantedStopId !== null &&
        asTrimmedString(firstDefined(entry.stopId, entry.stop_id)) === wantedStopId,
    ) ??
    updates.find((entry) => isPlainObject(entry)) ??
    {};

  const canonical = baseRecord("realtime", record, providerId);
  fillRouteAndTrip(canonical, {
    routeLabel: firstDefined(
      record.routeId, record.route_id, record.route, record.routeLabel,
      trip.routeId, trip.route_id, vehicleTrip.routeId, vehicleTrip.route_id,
    ),
    tripId: firstDefined(record.tripId, record.trip_id, trip.tripId, trip.trip_id,
      vehicleTrip.tripId, vehicleTrip.trip_id),
    directionId: firstDefined(
      record.directionId, record.direction_id, trip.directionId, trip.direction_id,
      vehicleTrip.directionId, vehicleTrip.direction_id,
    ),
    headsign: firstDefined(
      record.headsign, record.tripHeadsign, record.trip_headsign, record.destination,
      trip.headsign, trip.tripHeadsign, trip.trip_headsign,
    ),
  });

  canonical.stop = normalizeStop(
    {
      ...record,
      stopId: firstDefined(record.stopId, record.stop_id, update.stopId, update.stop_id,
        record.stop?.id),
      stopName: firstDefined(record.stopName, record.stop_name, record.stop?.name),
      stopLat: firstDefined(record.stopLat, record.stop_lat, record.stop?.lat),
      stopLon: firstDefined(record.stopLon, record.stop_lon, record.stop?.lon),
    },
    record.stop,
  );
  if (!canonical.stop) canonical.issues.push("stop_missing");

  canonical.timestampMs = parseTimestampMs(
    firstDefined(
      record.timestampMs, record.timestamp, record.time, record.updatedAt, record.updated_at,
      tripUpdate.timestamp, vehicle.timestamp,
    ),
  );
  if (canonical.timestampMs === null) canonical.issues.push("timestamp_missing");

  const arrival = firstDefined(update.arrival, {});
  const departure = firstDefined(update.departure, {});
  canonical.predictedArrivalAtMs = parseTimestampMs(
    firstDefined(record.predictedArrivalAtMs, record.predictedArrivalAt,
      record.predicted_arrival_at, arrival.time),
  );
  canonical.predictedDepartureAtMs = parseTimestampMs(
    firstDefined(record.predictedDepartureAtMs, record.predictedDepartureAt,
      record.predicted_departure_at, departure.time),
  );
  canonical.delaySeconds = asFiniteNumber(
    firstDefined(record.delaySeconds, record.delay_seconds, arrival.delay, departure.delay,
      tripUpdate.delay),
  );
  const position = firstDefined(vehicle.position, record.vehiclePosition, record.position, {});
  canonical.vehiclePosition = normalizeCoordinate({
    lat: firstDefined(position.latitude, position.lat),
    lon: firstDefined(position.longitude, position.lon, position.lng),
  });
  return canonical;
}

// Normalize one GTFS-static-like schedule record (plain object, no network):
//   {route_id|routeId, route_short_name, route_long_name, trip_id|tripId,
//    trip_headsign|headsign, direction_id|directionId, stop_id|stopId,
//    stop_name|stopName, stop_lat|stopLat, stop_lon|stopLon,
//    arrival_time|arrivalTime, departure_time|departureTime,
//    service_id|serviceId, stop_sequence|stopSequence}
// Static data describes the timetable only. It carries no freshness and can
// never, on its own, confirm that a bus is here now.
export function normalizeStaticRecord(record, { providerId = null } = {}) {
  if (!isPlainObject(record)) return null;
  const canonical = baseRecord("static", record, providerId);
  fillRouteAndTrip(canonical, {
    routeLabel: firstDefined(
      record.routeShortName, record.route_short_name, record.routeId, record.route_id,
      record.route, record.routeLabel, record.routeLongName, record.route_long_name,
    ),
    tripId: firstDefined(record.tripId, record.trip_id),
    directionId: firstDefined(record.directionId, record.direction_id),
    headsign: firstDefined(record.tripHeadsign, record.trip_headsign, record.headsign),
  });
  canonical.stop = normalizeStop(record, record.stop);
  if (!canonical.stop) canonical.issues.push("stop_missing");
  canonical.serviceId = asTrimmedString(firstDefined(record.serviceId, record.service_id));
  canonical.stopSequence = asFiniteNumber(
    firstDefined(record.stopSequence, record.stop_sequence),
  );
  canonical.scheduledArrivalTime = asTrimmedString(
    firstDefined(record.scheduledArrivalTime, record.arrivalTime, record.arrival_time),
  );
  canonical.scheduledDepartureTime = asTrimmedString(
    firstDefined(record.scheduledDepartureTime, record.departureTime, record.departure_time),
  );
  canonical.scheduledArrivalSeconds = parseGtfsTimeToSeconds(canonical.scheduledArrivalTime);
  canonical.scheduledDepartureSeconds = parseGtfsTimeToSeconds(canonical.scheduledDepartureTime);
  if (canonical.scheduledArrivalTime && canonical.scheduledArrivalSeconds === null) {
    canonical.issues.push("arrival_time_invalid");
  }
  return canonical;
}

function looksStatic(record) {
  if (!isPlainObject(record)) return false;
  if (record.kind === "static") return true;
  if (record.kind === "realtime") return false;
  return (
    record.arrival_time !== undefined ||
    record.departure_time !== undefined ||
    record.service_id !== undefined ||
    record.stop_sequence !== undefined ||
    record.route_short_name !== undefined ||
    record.scheduledArrivalTime !== undefined
  );
}

// Dispatch to the realtime or static normalizer by record shape.
export function normalizeTransitRecord(record, options = {}) {
  return looksStatic(record)
    ? normalizeStaticRecord(record, options)
    : normalizeRealtimeRecord(record, options);
}

// -------------------------------------------------------------- confirmation

function reason(code, detail, message) {
  return { code, detail, message };
}

function dedupeReasons(reasons) {
  const seen = new Set();
  return reasons.filter((entry) => {
    const key = `${entry.code}:${entry.detail}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function asRecordList(list, singular) {
  if (Array.isArray(list)) return list;
  if (singular !== undefined && singular !== null) return [singular];
  return [];
}

// Decide whether "Is that my bus?" may be confirmed from transit data.
//
// Input:
//   expectedRoute, visibleRoute        route labels (any case/spacing)
//   expectedDirectionId, visibleDirectionId   optional GTFS 0/1
//   expectedHeadsign, visibleHeadsign         optional destination text
//   location                           {lat, lon, accuracyMeters?} — required
//   expectedStopId / stop              optional stop the user is waiting at;
//                                      `stop` may carry {id, lat, lon}
//   realtimeRecords / realtimeRecord   current data (raw or canonical)
//   staticRecords / staticRecord       optional timetable context
//   now, maxAgeMs, maxFutureSkewMs, maxStopDistanceM,
//   arrivalPastGraceMs, maxArrivalAheadMs   tuning (see defaults above)
//
// Returns {decision: "confirm"|"refuse", confirmed, reasons, reasonCodes,
// message, match, distanceMeters, dataAgeMs, dataProvenance, counts,
// checkedAt}. `reasons` entries are {code, detail, message} with code one
// of REFUSAL_CODES. Confirmation requires ALL of: visible route matches the
// expected route, at least one fresh realtime record for that route, no
// direction/headsign conflict, the candidate stop within range of the
// user's coordinates, and no second plausible fresh bus that could be the
// one in view (ambiguity refuses rather than cherry-picking a match).
export function evaluateTransitConfirmation({
  expectedRoute,
  visibleRoute,
  expectedDirectionId = null,
  visibleDirectionId = null,
  expectedHeadsign = null,
  visibleHeadsign = null,
  location = null,
  expectedStopId = null,
  stop = null,
  realtimeRecords,
  realtimeRecord,
  staticRecords,
  staticRecord,
  providerId = null,
  now = Date.now(),
  maxAgeMs = TRANSIT_DATA_MAX_AGE_MS,
  maxFutureSkewMs = DEFAULT_MAX_FUTURE_SKEW_MS,
  maxStopDistanceM = DEFAULT_MAX_STOP_DISTANCE_M,
  arrivalPastGraceMs = DEFAULT_ARRIVAL_PAST_GRACE_MS,
  maxArrivalAheadMs = DEFAULT_MAX_ARRIVAL_AHEAD_MS,
} = {}) {
  const reasons = [];
  const nowMs = parseTimestampMs(now) ?? (Number.isFinite(now) ? now : Date.now());
  const expected = normalizeRouteId(expectedRoute);
  const visible = normalizeRouteId(visibleRoute);
  const expectedDirection = normalizeDirectionId(expectedDirectionId);
  const visibleDirection = normalizeDirectionId(visibleDirectionId);
  const locationCoordinate = normalizeCoordinate(location);
  const expectedStop = isPlainObject(stop) ? stop : null;
  const wantedStopId = asTrimmedString(
    firstDefined(expectedStopId, expectedStop?.id, expectedStop?.stopId, expectedStop?.stop_id),
  );
  const expectedStopCoordinate = expectedStop
    ? normalizeCoordinate({
        lat: firstDefined(expectedStop.lat, expectedStop.stopLat, expectedStop.stop_lat),
        lon: firstDefined(expectedStop.lon, expectedStop.stopLon, expectedStop.stop_lon),
      })
    : null;

  if (!expected) {
    reasons.push(reason("missing", "expected_route_missing", "No expected route was provided."));
  }
  if (!visible) {
    reasons.push(
      reason("missing", "visible_route_missing", "The route shown on the bus could not be read."),
    );
  }
  if (expected && visible && expected !== visible) {
    reasons.push(
      reason(
        "conflict",
        "visible_route_mismatch",
        `Visible route ${visible} does not match expected route ${expected}.`,
      ),
    );
  }
  if (expectedDirectionId !== null && expectedDirectionId !== undefined && expectedDirection === null) {
    reasons.push(
      reason("ambiguous", "expected_direction_invalid", "The expected direction is not a valid 0/1 direction."),
    );
  }
  if (visibleDirectionId !== null && visibleDirectionId !== undefined && visibleDirection === null) {
    reasons.push(
      reason("ambiguous", "visible_direction_invalid", "The visible direction could not be determined."),
    );
  }
  const visibleVsExpectedHeadsign = compareHeadsigns(visibleHeadsign, expectedHeadsign);
  if (visibleVsExpectedHeadsign === "different") {
    reasons.push(
      reason("conflict", "headsign_conflict", "The visible headsign does not match the expected destination."),
    );
  } else if (visibleVsExpectedHeadsign === "partial") {
    reasons.push(
      reason("ambiguous", "headsign_partial", "The visible headsign only partly matches the expected destination."),
    );
  }
  if (expectedDirection !== null && visibleDirection !== null && expectedDirection !== visibleDirection) {
    reasons.push(
      reason("conflict", "direction_conflict", "The visible direction does not match the expected direction."),
    );
  }
  if (!locationCoordinate) {
    reasons.push(
      reason(
        "missing",
        "location_missing",
        "Current location coordinates are unknown, so stop proximity cannot be verified.",
      ),
    );
  }

  const rawRealtime = asRecordList(realtimeRecords, realtimeRecord);
  const rawStatic = asRecordList(staticRecords, staticRecord);
  const realtime = rawRealtime
    .map((record) => normalizeRealtimeRecord(record, { providerId, stopId: wantedStopId }))
    .filter(Boolean);
  const statics = rawStatic
    .map((record) => normalizeStaticRecord(record, { providerId }))
    .filter(Boolean);
  const staticMatching = expected
    ? statics.filter((record) => record.routeId === expected)
    : [];

  const counts = {
    realtime: realtime.length,
    matching: 0,
    fresh: 0,
    static: statics.length,
    staticMatching: staticMatching.length,
  };

  let match = null;
  let matchDistanceMeters = null;
  let matchAgeMs = null;

  if (realtime.length === 0) {
    reasons.push(
      reason(
        "missing",
        statics.length > 0 ? "static_only" : "current_data_missing",
        statics.length > 0
          ? "Only a static schedule is available; it cannot confirm this bus is here now."
          : "No current route data is available.",
      ),
    );
  } else if (expected) {
    const matching = realtime.filter((record) => record.routeId === expected);
    counts.matching = matching.length;
    if (matching.length === 0) {
      const anyRoute = realtime.some((record) => record.routeId);
      reasons.push(
        anyRoute
          ? reason(
              "conflict",
              "current_data_route_conflict",
              `Current route data is for a different route, not ${expected}.`,
            )
          : reason("missing", "current_data_route_missing", "Current route data has no route."),
      );
    } else {
      const assessed = matching.map((record) => ({
        record,
        freshness: assessFreshness(record.timestampMs, { now: nowMs, maxAgeMs, maxFutureSkewMs }),
      }));
      const fresh = assessed.filter((entry) => entry.freshness.status === "fresh");
      counts.fresh = fresh.length;

      if (fresh.length === 0) {
        if (assessed.some((entry) => entry.freshness.status === "stale")) {
          reasons.push(reason("stale", "current_data_stale", "Current route data is stale."));
        }
        if (assessed.some((entry) => entry.freshness.status === "missing" || entry.freshness.status === "invalid")) {
          reasons.push(
            reason("missing", "current_data_timestamp_missing", "Current route data has no usable timestamp."),
          );
        }
        if (assessed.some((entry) => entry.freshness.status === "future")) {
          reasons.push(
            reason("conflict", "current_data_timestamp_future", "Current route data is timestamped in the future."),
          );
        }
      } else {
        // Evaluate every fresh matching candidate. A candidate is "plausible"
        // (could be the bus in view) unless visible evidence or distance
        // rules it out. Cherry-picking one passing candidate while another
        // plausible bus disagrees would be guessing, so that refuses as
        // ambiguous.
        const evaluated = fresh.map(({ record, freshness }) => {
          const failures = [];
          let ruledOut = false;

          if (expectedDirection !== null) {
            if (record.directionId === null) {
              failures.push(reason("missing", "direction_missing", "Current route data has no direction."));
            } else if (record.directionId !== expectedDirection) {
              failures.push(
                reason("conflict", "direction_conflict", "Current route data is for the opposite direction."),
              );
            }
          }
          if (visibleDirection !== null && record.directionId !== null && record.directionId !== visibleDirection) {
            failures.push(
              reason("conflict", "direction_conflict", "Current route data conflicts with the visible direction."),
            );
            ruledOut = true;
          }

          for (const [label, headsign] of [
            ["expected", expectedHeadsign],
            ["visible", visibleHeadsign],
          ]) {
            if (!normalizeHeadsign(headsign)) continue;
            const comparison = compareHeadsigns(record.headsign, headsign);
            if (comparison === "unknown") {
              failures.push(
                reason("missing", "headsign_missing", "Current route data has no headsign to check."),
              );
            } else if (comparison === "different") {
              failures.push(
                reason(
                  "conflict",
                  "headsign_conflict",
                  `Current route data headsign conflicts with the ${label} destination.`,
                ),
              );
              if (label === "visible") ruledOut = true;
            } else if (comparison === "partial") {
              failures.push(
                reason(
                  "ambiguous",
                  "headsign_partial",
                  `Current route data headsign only partly matches the ${label} destination.`,
                ),
              );
            }
          }

          if (wantedStopId) {
            if (!record.stop?.id) {
              failures.push(reason("missing", "stop_missing", "Current route data has no stop to check."));
            } else if (record.stop.id !== wantedStopId) {
              failures.push(
                reason("conflict", "stop_conflict", "Current route data is for a different stop."),
              );
            }
          }

          let distanceMeters = null;
          const stopCoordinate =
            record.stop && record.stop.lat !== null
              ? { lat: record.stop.lat, lon: record.stop.lon }
              : wantedStopId && record.stop?.id === wantedStopId
                ? expectedStopCoordinate
                : !wantedStopId
                  ? expectedStopCoordinate
                  : null;
          if (locationCoordinate) {
            if (!stopCoordinate) {
              failures.push(
                reason(
                  "missing",
                  "stop_location_missing",
                  "The stop location is unknown, so proximity cannot be verified.",
                ),
              );
            } else {
              distanceMeters = haversineMeters(locationCoordinate, stopCoordinate);
              if (distanceMeters === null) {
                failures.push(
                  reason("missing", "stop_location_missing", "Stop proximity could not be calculated."),
                );
              } else if (distanceMeters > maxStopDistanceM) {
                failures.push(
                  reason(
                    "too_far",
                    "stop_too_far",
                    `The stop in the current data is about ${Math.round(distanceMeters)} m away, beyond the ${maxStopDistanceM} m limit.`,
                  ),
                );
                ruledOut = true;
              } else if (
                locationCoordinate.accuracyMeters !== null &&
                distanceMeters + locationCoordinate.accuracyMeters > maxStopDistanceM
              ) {
                failures.push(
                  reason(
                    "ambiguous",
                    "location_accuracy",
                    "Location accuracy is too low to verify stop proximity.",
                  ),
                );
              }
            }
          }

          const dueAtMs = record.predictedDepartureAtMs ?? record.predictedArrivalAtMs;
          if (dueAtMs !== null && dueAtMs !== undefined) {
            if (arrivalPastGraceMs !== null && dueAtMs < nowMs - arrivalPastGraceMs) {
              failures.push(
                reason("stale", "predicted_arrival_passed", "The predicted bus for this stop has already passed."),
              );
              ruledOut = true;
            } else if (maxArrivalAheadMs !== null && dueAtMs > nowMs + maxArrivalAheadMs) {
              failures.push(
                reason(
                  "ambiguous",
                  "arrival_not_due",
                  "The next predicted bus for this stop is not due yet, so it cannot be the bus in view.",
                ),
              );
              ruledOut = true;
            }
          }

          // A static record for the very same trip that disagrees on
          // direction/headsign is a genuine source conflict. Absence of a
          // static match is not: timetable extracts may be partial.
          if (record.tripId) {
            for (const staticRecord of statics) {
              if (staticRecord.tripId !== record.tripId) continue;
              const directionClash =
                staticRecord.directionId !== null &&
                record.directionId !== null &&
                staticRecord.directionId !== record.directionId;
              const headsignClash =
                compareHeadsigns(staticRecord.headsign, record.headsign) === "different";
              if (directionClash || headsignClash) {
                failures.push(
                  reason(
                    "conflict",
                    "static_realtime_conflict",
                    "Schedule and current data conflict for the same trip.",
                  ),
                );
              }
            }
          }

          return { record, freshness, failures, ruledOut, distanceMeters };
        });

        const plausible = evaluated.filter((entry) => !entry.ruledOut);
        const passing = plausible.filter((entry) => entry.failures.length === 0);

        if (passing.length > 0 && plausible.length === passing.length) {
          // All plausible fresh buses pass; they must still agree with each
          // other. Two passing buses in opposite directions (or to
          // different headsigns/stops) leave the visible bus ambiguous.
          const distinct = (pick) =>
            new Set(passing.map(pick).filter((value) => value !== null && value !== undefined));
          const ambiguous =
            distinct((entry) => entry.record.directionId).size > 1 ||
            distinct((entry) => entry.record.headsignNormalized).size > 1 ||
            distinct((entry) => entry.record.stop?.id).size > 1;
          if (ambiguous) {
            reasons.push(
              reason(
                "ambiguous",
                "multiple_plausible_buses",
                "More than one fresh bus on this route could be the one in view, in different directions or to different destinations.",
              ),
            );
          } else if (reasons.length === 0) {
            match = passing[0].record;
            matchDistanceMeters = passing[0].distanceMeters;
            matchAgeMs = passing[0].freshness.ageMs;
          }
        } else if (passing.length > 0) {
          reasons.push(
            reason(
              "ambiguous",
              "multiple_plausible_buses",
              "Another fresh bus on this route could be the one in view, so this cannot be confirmed.",
            ),
          );
        } else {
          const pool = plausible.length > 0 ? plausible : evaluated;
          reasons.push(...dedupeReasons(pool.flatMap((entry) => entry.failures)));
        }
      }
    }
  }

  const finalReasons = dedupeReasons(reasons);
  const confirmed = finalReasons.length === 0 && match !== null;
  const synthetic = match?.synthetic === true;
  const dataProvenance = synthetic ? "synthetic" : match?.providerId ? "provider" : "unknown";

  let message;
  if (confirmed) {
    const destination = match.headsign ? ` towards ${match.headsign}` : "";
    message =
      `Yes — visible route ${visible}${destination}, your location, and current route data agree.` +
      (synthetic ? " (Synthetic fixture data — not live.)" : "");
  } else {
    // A refusal must never carry a match, even if a candidate looked close.
    match = null;
    matchDistanceMeters = null;
    matchAgeMs = null;
    const detail = finalReasons.map((entry) => entry.message).join(" ");
    message = `I cannot confirm this is your bus.${detail ? ` ${detail}` : ""}`;
  }

  return {
    decision: confirmed ? "confirm" : "refuse",
    confirmed,
    reasons: confirmed ? [] : finalReasons,
    reasonCodes: confirmed ? [] : [...new Set(finalReasons.map((entry) => entry.code))],
    message,
    match,
    distanceMeters: matchDistanceMeters,
    dataAgeMs: matchAgeMs,
    dataProvenance,
    counts,
    checkedAt: nowMs,
  };
}

// ---------------------------------------------------------- adapter factory

// Provider-agnostic adapter interface. A provider integration supplies plain
// records; this adapter only normalizes and decides. It performs no network
// access, holds no credentials, and its `providerId` is just a label carried
// into canonical records — it does not imply the data is live.
export function createTransitAdapter({
  providerId = null,
  maxAgeMs = TRANSIT_DATA_MAX_AGE_MS,
  maxFutureSkewMs = DEFAULT_MAX_FUTURE_SKEW_MS,
  maxStopDistanceM = DEFAULT_MAX_STOP_DISTANCE_M,
  arrivalPastGraceMs = DEFAULT_ARRIVAL_PAST_GRACE_MS,
  maxArrivalAheadMs = DEFAULT_MAX_ARRIVAL_AHEAD_MS,
} = {}) {
  const defaults = { maxAgeMs, maxFutureSkewMs, maxStopDistanceM, arrivalPastGraceMs, maxArrivalAheadMs };
  return Object.freeze({
    providerId: asTrimmedString(providerId),
    transport: "none",
    normalizeRealtime: (record, options = {}) =>
      normalizeRealtimeRecord(record, { providerId, ...options }),
    normalizeStatic: (record, options = {}) =>
      normalizeStaticRecord(record, { providerId, ...options }),
    normalize: (record, options = {}) =>
      normalizeTransitRecord(record, { providerId, ...options }),
    assessFreshness: (timestamp, options = {}) =>
      assessFreshness(timestamp, { maxAgeMs, maxFutureSkewMs, ...options }),
    evaluateConfirmation: (input = {}) =>
      evaluateTransitConfirmation({ ...defaults, providerId, ...input }),
  });
}

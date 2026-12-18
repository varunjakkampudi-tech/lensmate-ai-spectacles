# Transit data adapter

Provider-agnostic normalization and confirmation logic for the Version 1
"Is that my bus?" task (see `docs/product.md` task 5). It aligns with the
prototype bus check in `mobile/prototype-pwa/flows.mjs`
(`evaluateBusCheck`): confirm **only** when the visible route, the user's
location, and fresh current route data all agree; refuse when evidence is
stale, missing, or conflicting.

This module performs **no network access**, holds no credentials, and makes
**no live-data claim**. A future provider integration fetches data however it
likes and hands this module plain objects. Until such a provider exists, the
prototype behaviour is unchanged: no current data, always a refusal.

## Files

- `transit.mjs` — the adapter (pure functions, no I/O).
- `live-data.mjs` — the live-data source structure around an **injected**
  fetcher (see below). It contains no URL, no credentials, and no reference
  to global `fetch`; the only I/O it can cause is calling the function the
  caller injected.
- `transit.test.mjs`, `live-data.test.mjs` — tests. Every fixture is
  **synthetic** (invented routes, stops, and coordinates, each record
  labelled `synthetic: true`) and every fetcher is an in-memory fake;
  nothing in the tests describes a real service or touches the network.

## API

```js
import {
  createTransitAdapter,
  evaluateTransitConfirmation,
  normalizeRealtimeRecord,
  normalizeStaticRecord,
  normalizeTransitRecord, // dispatch by shape
  normalizeRouteId,
  routesMatch,
  normalizeHeadsign,
  compareHeadsigns,
  normalizeDirectionId,
  normalizeCoordinate,
  haversineMeters,
  parseTimestampMs,
  assessFreshness,
  parseGtfsTimeToSeconds,
  TRANSIT_DATA_MAX_AGE_MS, // 5 minutes, same bar as flows.mjs
  DEFAULT_MAX_STOP_DISTANCE_M, // 250
  REFUSAL_CODES,
} from "./transit.mjs";
```

`createTransitAdapter({ providerId, maxAgeMs, maxFutureSkewMs,
maxStopDistanceM, arrivalPastGraceMs, maxArrivalAheadMs })` returns a frozen
adapter with `normalizeRealtime`, `normalizeStatic`, `normalize`,
`assessFreshness`, and `evaluateConfirmation`, binding those defaults.
`providerId` is only a label carried into canonical records; it does not
imply the data is live (`adapter.transport === "none"`). The standalone
functions take the same options per call.

### Input records (plain objects)

Realtime records may be GTFS-realtime-like, nested camelCase or snake_case,
flat, or already canonical (normalizing is idempotent):

```js
// Synthetic example — not a real service.
{
  synthetic: true,
  tripUpdate: {
    timestamp: 1700000000, // epoch seconds, GTFS-realtime convention
    trip: { routeId: "12A", tripId: "SYN-TRIP-1", directionId: 0 },
    stopTimeUpdate: [
      { stopId: "SYN-STOP-1", arrival: { time: 1700000120, delay: 45 } },
    ],
  },
  vehicle: { position: { latitude: 17.0004, longitude: 78.0004 } },
}
// or flat: { synthetic: true, routeId: "12A", directionId: 0,
//   headsign: "Central Station", stopId: "SYN-STOP-1",
//   stopLat: 17.0005, stopLon: 78.0005, timestamp: 1700000000000,
//   predictedArrivalAt: 1700000120000 }
```

Static records are GTFS-static-like (`route_short_name`, `trip_headsign`,
`direction_id`, `stop_id`, `stop_lat`, `stop_lon`, `arrival_time`,
`service_id`, `stop_sequence`, or camelCase equivalents). GTFS service-day
times past midnight (`"25:10:00"`) are preserved as seconds since
service-day midnight.

Normalization never throws on malformed data and never invents values:
missing fields stay `null` and are listed in the canonical record's
`issues` array (for example `"route_missing"`, `"timestamp_missing"`).
Non-object input returns `null`. Timestamps accept epoch milliseconds,
epoch seconds, numeric strings, ISO strings, and `Date`s.

### Confirmation

```js
const result = evaluateTransitConfirmation({
  expectedRoute: "12A",
  visibleRoute: "12 a", // read from the bus in view
  expectedDirectionId: 0, // optional
  expectedHeadsign: "Central Station", // optional
  visibleHeadsign: null, // optional, if readable
  location: { lat: 17.0, lon: 78.0, accuracyMeters: 15 }, // coordinates required
  expectedStopId: "SYN-STOP-1", // optional; or stop: { id, lat, lon }
  realtimeRecords: [/* current data, raw or canonical */],
  staticRecords: [/* optional timetable context */],
  now: Date.now(),
});
// result: { decision: "confirm" | "refuse", confirmed, reasons,
//   reasonCodes, message, match, distanceMeters, dataAgeMs,
//   dataProvenance: "synthetic" | "provider" | "unknown", counts, checkedAt }
```

Confirmation requires **all** of:

1. Visible route matches the expected route after normalization. Case,
   spaces, a hyphen/underscore joining the suffix, a leading
   "Route"/"Bus No."/`#`, and leading zeros are ignored (`"route 012-a"` ==
   `"12A"`), but the suffix itself is meaningful: `12`, `12A`, and `12B`
   never match each other.
2. At least one realtime record for that route is **fresh**: age within
   `maxAgeMs` (default 5 minutes, exactly-at-the-limit counts as fresh,
   matching `flows.mjs`), with a small future clock-skew tolerance
   (`maxFutureSkewMs`, default 30 s). A static schedule alone never
   confirms — it proves a route serves a stop, not that this bus is here.
3. No direction/headsign conflict. Headsigns compare after normalization
   (case, punctuation, "towards"/"bound", common abbreviations such as
   `stn` → `station`); a partial headsign (`"Central"` vs
   `"Central Station"`) is ambiguous, never agreement. GTFS `direction_id`
   is provider-defined `0`/`1`; words like "outbound" are not mapped.
4. The candidate stop is within `maxStopDistanceM` (default 250 m,
   haversine) of the user's coordinates, and location accuracy does not
   make that unverifiable. Unlike the prototype's place-name string,
   location here must be coordinates; a name alone refuses as `missing`.
5. No second plausible fresh bus could be the one in view. If another fresh
   bus on the route disagrees on direction/headsign/stop and visible
   evidence does not rule it out, the result is `ambiguous` rather than
   cherry-picking the matching record. Coherent duplicates (same direction,
   headsign, and stop) still confirm.
6. If a predicted arrival/departure for the stop is present, it must be due
   roughly now (not more than `arrivalPastGraceMs`, default 2 minutes, in
   the past, and not more than `maxArrivalAheadMs`, default 15 minutes,
   ahead; either bound can be set to `null` to disable it).
7. A static record for the same trip must not contradict the current data
   on direction/headsign. Absence of a static match is not a conflict,
   because timetable extracts may be partial.

### Refusal reasons

Every refusal carries `reasons: [{ code, detail, message }]` where `code`
is exactly one of:

| Code        | Meaning                                                                 |
| ----------- | ----------------------------------------------------------------------- |
| `stale`     | Current data is older than the freshness limit, or its predicted bus already passed. |
| `missing`   | Expected/visible route, location coordinates, current data, timestamp, direction, headsign, or stop information is absent (including static-only data). |
| `conflict`  | Visible route, current data, direction, headsign, stop, or same-trip schedule disagrees; or data is timestamped far in the future. |
| `too_far`   | The candidate stop is beyond `maxStopDistanceM` from the user.          |
| `ambiguous` | More than one plausible bus, a partial headsign, low location accuracy, an invalid direction, or a predicted bus not due yet. |

`message` is user-facing and follows the prototype wording
("I cannot confirm this is your bus. …"). A refusal never carries a
`match`. If the confirming record is labelled `synthetic`, the message says
so and `dataProvenance` is `"synthetic"`, so fixture data can never be
presented as live.

## Live-data source (`live-data.mjs`)

The structure a real provider plugs into, without any provider being
connected yet. A provider is a descriptor with one required function; the
fetcher owns the provider's URL, auth, and (for GTFS-realtime) protobuf
decoding, and returns plain objects:

```js
import { defineTransitProvider, createLiveTransitSource } from "./live-data.mjs";

const provider = defineTransitProvider({
  id: "example-provider", // label only, not a credential
  synthetic: false, // true for fixture/demo sources
  // request: { routeId, stopId, directionId } (any may be null)
  // context: { signal, etag, providerId }
  fetchRealtime: async (request, { signal, etag }) => { /* caller code */ },
  // fetchStatic: optional, reserved; static data never confirms alone
});
const source = createLiveTransitSource({ provider });
const result = await source.evaluateConfirmation({ /* same input as
  evaluateTransitConfirmation, minus realtimeRecords */ });
// result adds: providerError, degraded, snapshot { status, fromCache,
//   notModified, fetchedAtMs, feedTimestampMs, recordCount,
//   reliableForConfirmation }
```

A bare `fetcher` plus `providerId`/`synthetic` labels works instead of a
descriptor. With **neither**, the source still constructs and every
evaluation refuses as `provider_not_configured` — that is the current
production state.

Accepted payloads: an array of records, `{ records, feedTimestamp, etag }`,
or decoded GTFS-realtime JSON (`{ header: { timestamp, incrementality },
entity: [...] }`), or `{ notModified: true }` in answer to a passed-through
etag. `DIFFERENTIAL` feeds are rejected as `invalid_payload`: treating a
partial update as a full snapshot could confirm from replaced data.

### Caching and staleness

- Snapshots are cached per normalized `{routeId, stopId, directionId}` key
  (default TTL 30 s, max 32 entries, oldest evicted) purely to suppress
  duplicate polls. The TTL never extends the 5-minute freshness limit, and
  concurrent calls for one key share a single fetch.
- **Fetch time is never used as a data timestamp.** A record without a
  timestamp stays unconfirmable unless the feed header carries one, in
  which case the record inherits it (`timestampSource: "feed_header"`).
- An etag `304`/`notModified` revalidates the cached copy without making
  the data younger; once the data itself is stale it refuses, 304 or not.
- A feed older than the one already cached for that key is rejected as
  `out_of_order` and does not replace the cache. Invalid payloads likewise
  never overwrite a good entry. Cached records are frozen.

### Errors and fail-closed behaviour

Fetcher failures are classified into a fixed taxonomy —
`not_configured`, `network`, `timeout`, `http`, `unauthorized`,
`rate_limited`, `invalid_payload`, `out_of_order`, `aborted`, `unknown` —
each with `retryable`, HTTP `status` when known, `retryAfterMs` when the
provider supplied one, and a fixed sanitized message (provider error text,
which can contain URLs or keys, is never echoed). Rate limits start a
cooldown (the provider's retry-after, else 60 s) during which the fetcher
is not called again. Fetches time out (default 10 s) even if the fetcher
ignores its abort signal, and a late result is discarded.

Confirmation is impossible unless the snapshot is reliable **and** the
evaluator confirms from its records. By default a fetch error refuses and
the snapshot carries no records, so even a caller ignoring `status` cannot
confirm from it. The one opt-in exception, `allowStaleIfError: true`,
serves the cached copy after an error only while its records are still
inside the freshness limit, and marks the result `degraded`. A stale/future
feed header, mixed synthetic/provider records, or records labelled for a
different provider refuse as `stale`/`conflict` even if an individual record
would pass. A source declared `synthetic` labels every record synthetic, so
fixture data can never be presented as live.

## Limitations

- Vehicle position is normalized but not used for confirmation; stop
  proximity is the location check. A provider whose stop coordinates are
  imprecise may need a larger `maxStopDistanceM`.
- Freshness trusts the provider timestamp within the skew tolerance; a
  provider that re-stamps old data would defeat it. That is a provider
  integration concern, not something this module can detect.
- No service-day/calendar logic: static records are context only, so
  whether a trip runs today is the provider's responsibility.
- `live-data.mjs` is structure only: no real provider, endpoint, credential
  handling, or GTFS-realtime protobuf decoding exists yet. Wiring one up is
  a separate, explicitly approved step; until then the source is
  unconfigured and always refuses. Out-of-order protection is per cache
  key, so the same feed fetched under different keys is not cross-checked.

## Tests

```sh
node --test mobile/transit/transit.test.mjs mobile/transit/live-data.test.mjs
```

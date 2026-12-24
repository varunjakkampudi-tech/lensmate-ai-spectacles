// Offline shell for the LensMate companion prototype.
//
// Versioning: bump CACHE_VERSION on every shipped change. The page detects
// a waiting worker and offers an explicit "Update available" action; the
// worker only activates (skipWaiting) after that user action, then the page
// reloads once on controllerchange. Old caches are deleted on activate.
//
// Only same-origin GET requests are cached. Broker traffic always goes to
// the network and is never stored: cross-origin, non-GET, and the broker
// paths (/health, /v1/...) even when the broker is served same-origin.

const CACHE_VERSION = "v17";
const CACHE = `lensmate-prototype-${CACHE_VERSION}`;
const ASSETS = [
  "./",
  "index.html",
  "styles.css",
  "app.js",
  "state.mjs",
  "device.mjs",
  "memory.mjs",
  "broker.mjs",
  "voice-call.mjs",
  "flows.mjs",
  "diagnostics.mjs",
  "manifest.webmanifest",
  "404.html",
  "icons/icon-192.png",
  "icons/icon-512.png",
  "icons/icon-maskable-512.png",
  "icons/apple-touch-icon.png",
];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(ASSETS)));
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        // Only this app's old caches: other apps on the same origin keep theirs.
      Promise.all(
        keys
          .filter((key) => key.startsWith("lensmate-prototype-") && key !== CACHE)
          .map((key) => caches.delete(key)),
      ),
      )
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("message", (event) => {
  if (event.data?.type === "SKIP_WAITING") self.skipWaiting();
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET") return;
  if (request.cache === "only-if-cached" && request.mode !== "same-origin") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return; // broker: network only
  if (url.pathname.endsWith("/health") || url.pathname.includes("/v1/")) return;

  if (request.mode === "navigate") {
    // Fresh shell when online, cached shell when offline.
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (response.ok) {
            const copy = response.clone();
            caches.open(CACHE).then((cache) => cache.put("index.html", copy));
          }
          return response;
        })
        .catch(() => caches.match("index.html")),
    );
    return;
  }

  // Runtime caching is limited to the known shell assets. Any other
  // same-origin GET (exports, diagnostics, future endpoints) goes to the
  // network and is never stored.
  const scopePath = new URL(self.registration.scope).pathname;
  const relative = url.pathname.startsWith(scopePath)
    ? url.pathname.slice(scopePath.length)
    : null;
  if (relative === null || !ASSETS.includes(relative)) return;
  event.respondWith(
    caches.match(request).then(
      (cached) =>
        cached ||
        fetch(request).then((response) => {
          if (response.ok) {
            const copy = response.clone();
            caches.open(CACHE).then((cache) => cache.put(request, copy));
          }
          return response;
        }),
    ),
  );
});

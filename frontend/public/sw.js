// OMEGA-FORTRESS service worker — PWA installability + offline resilience.
// Network-first for navigation (fresh HTML, cached fallback on air-gap),
// cache-first for hashed static assets (immutable, /_next/, fonts, wasm glue).
const CACHE = "omega-v1";
const STATIC = [/^\/_next\//, /^\/omega_wasm\/(?!crypto\.worker\.js)/, /\.woff2?$/, /^\/manifest\.webmanifest$/];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(["/"])).catch(() => {}));
  self.skipWaiting();
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys()
      .then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (e) => {
  const { request } = e;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return; // never cache the gateway

  // Navigation: network-first, cache fallback
  if (request.mode === "navigate") {
    e.respondWith(
      fetch(request)
        .then((r) => {
          const copy = r.clone();
          caches.open(CACHE).then((c) => c.put(request, copy)).catch(() => {});
          return r;
        })
        .catch(() => caches.match(request).then((r) => r || caches.match("/")))
    );
    return;
  }

  // Static assets: cache-first
  if (STATIC.some((re) => re.test(url.pathname))) {
    e.respondWith(
      caches.match(request).then(
        (r) =>
          r ||
          fetch(request).then((res) => {
            const copy = res.clone();
            caches.open(CACHE).then((c) => c.put(request, copy)).catch(() => {});
            return res;
          })
      )
    );
  }
});

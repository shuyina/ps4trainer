const CACHE_PREFIX = 'ps4trainer-';
let CURRENT_CACHE = 'ps4trainer-v1';

const CORE_ASSETS = [
  './',
  './index.html',
  './version.json',
  './webkittyjb/index.html',
  './webkittyjb/include/payloads/Bins/WebRTE.bin'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CURRENT_CACHE).then((cache) => cache.addAll(CORE_ASSETS).catch(() => {}))
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((k) => k.startsWith(CACHE_PREFIX) && k !== CURRENT_CACHE)
          .map((k) => caches.delete(k))
      )
    ).then(() => self.clients.claim())
  );
});

async function syncVersion() {
  try {
    const res = await fetch('./version.json?t=' + Date.now(), { cache: 'no-store' });
    if (!res.ok) return;
    const data = await res.json();
    const nextCache = CACHE_PREFIX + (data.version || 'v1');
    if (nextCache !== CURRENT_CACHE) {
      CURRENT_CACHE = nextCache;
      const cache = await caches.open(CURRENT_CACHE);
      const list = Array.isArray(data.assets) && data.assets.length ? data.assets : CORE_ASSETS;
      await Promise.all(
        list.map((url) =>
          fetch(url + (url.includes('?') ? '&' : '?') + 'v=' + encodeURIComponent(data.version || Date.now()), {
            cache: 'no-store'
          })
            .then((r) => (r.ok ? cache.put(url, r) : null))
            .catch(() => null)
        )
      );
      const keys = await caches.keys();
      await Promise.all(keys.filter((k) => k.startsWith(CACHE_PREFIX) && k !== CURRENT_CACHE).map((k) => caches.delete(k)));
      const clients = await self.clients.matchAll({ type: 'window' });
      clients.forEach((c) => c.postMessage({ type: 'CACHE_UPDATED', version: data.version }));
    }
  } catch (_) {}
}

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'CHECK_UPDATE') {
    event.waitUntil(syncVersion());
  }
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  // Jangan cache panggilan LAN ke PS4 (771, 9020, 9021, 9090, dll.)
  if (url.hostname !== self.location.hostname) return;

  const isHtmlOrVersion =
    req.mode === 'navigate' ||
    url.pathname.endsWith('.html') ||
    url.pathname.endsWith('/version.json');

  if (isHtmlOrVersion) {
    event.respondWith(
      fetch(req, { cache: 'no-store' })
        .then((res) => {
          const clone = res.clone();
          caches.open(CURRENT_CACHE).then((c) => c.put(req, clone)).catch(() => {});
          return res;
        })
        .catch(() => caches.match(req).then((r) => r || caches.match('./index.html')))
    );
    return;
  }

  event.respondWith(
    caches.match(req).then((cached) => {
      const networkFetch = fetch(req)
        .then((res) => {
          if (res && res.ok) {
            const clone = res.clone();
            caches.open(CURRENT_CACHE).then((c) => c.put(req, clone)).catch(() => {});
          }
          return res;
        })
        .catch(() => cached);
      return cached || networkFetch;
    })
  );
});
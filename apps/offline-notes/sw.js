// Offline notes: the service worker that lets the page itself open with no network. It keeps a
// copy of this app's files and of the client it loads from /sdk/, and answers from that copy
// only when the network fails (network first, so a change on the server is seen at once).
// Nothing else is cached: no API request, no note. The notes live in the client's own local
// copy (IndexedDB, every record encrypted on this device).

const CACHE = 'offline-notes-v1';
const SHELL = [
  './', 'app.js', 'styles.css', 'icon.svg',
  'fonts/instrument-sans-var.woff2', 'fonts/jetbrains-mono-var.woff2',
  '/sdk/db.js', '/sdk/server.js', '/sdk/storage.js', '/sdk/offline.js',
  '/sdk/pkg/haystash_db_wasm.js', '/sdk/pkg/haystash_db_wasm_bg.wasm',
];

self.addEventListener('install', event => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    // One by one: a file the SDK no longer has must not stop the rest.
    await Promise.all(SHELL.map(url => cache.add(new Request(url, { cache: 'no-cache' })).catch(() => {})));
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    for (const name of await caches.keys()) if (name !== CACHE) await caches.delete(name);
    await self.clients.claim();
  })());
});

const SCOPE = new URL('./', self.location.href).pathname; // /offline-notes/

self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (!url.pathname.startsWith(SCOPE) && !url.pathname.startsWith('/sdk/')) return;
  event.respondWith((async () => {
    const cache = await caches.open(CACHE);
    try {
      const res = await fetch(req);
      if (res.ok) await cache.put(req, res.clone());
      return res;
    } catch (e) {
      const hit = await cache.match(req, { ignoreSearch: req.mode === 'navigate' });
      if (hit) return hit;
      throw e;
    }
  })());
});

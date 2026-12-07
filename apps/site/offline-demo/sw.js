// Offline notes: the service worker that lets the page itself open with no network. It keeps a
// copy of this app's files and of the client it loads from the project's /sdk/, and answers from
// that copy only when the network fails (network first, so a change on the server is seen at
// once). Nothing else is cached: no API request, no note. The notes live in the client's own
// local copy (IndexedDB, every record encrypted on this device).
//
// app.js registers it as `sw.js?sdk=<path>`: where the client is on this origin, `/sdk/` on a
// haystash-db server (the example at /offline-notes/), `/p/<ref>/sdk/` on the Haystash website
// (the live demo at /offline-demo/). Its scope is this folder, so it controls only this app's
// pages; it answers only for this folder and that /sdk/, and its cache (named after this folder)
// is the only one it ever creates or deletes: the site's other pages and their storage are left
// alone.

const SCOPE = new URL('./', self.location.href).pathname; // /offline-notes/ or /offline-demo/
const SDK = (() => {
  const sdk = new URL(self.location.href).searchParams.get('sdk') ?? '/sdk/';
  return /^\/(p\/[A-Za-z0-9_-]+\/)?sdk\/$/.test(sdk) ? sdk : '/sdk/';
})();
const PREFIX = `haystash-offline-notes ${SCOPE} `;
const CACHE = `${PREFIX}${SDK} v2`;
const SHELL = [
  './', 'config.js', 'app.js', 'styles.css', 'icon.svg',
  'fonts/instrument-sans-var.woff2', 'fonts/jetbrains-mono-var.woff2',
  ...['db.js', 'server.js', 'storage.js', 'offline.js', 'pkg/haystash_db_wasm.js', 'pkg/haystash_db_wasm_bg.wasm'].map(f => SDK + f),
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
    // This app's older copies only ('offline-notes-v1': the first version's name).
    for (const name of await caches.keys()) {
      if (name !== CACHE && (name.startsWith(PREFIX) || name === 'offline-notes-v1')) await caches.delete(name);
    }
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (!url.pathname.startsWith(SCOPE) && !url.pathname.startsWith(SDK)) return;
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

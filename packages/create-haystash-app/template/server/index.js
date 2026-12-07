// The app's own backend. It holds the backend key (HAYSTASH_SERVICE_KEY) and uses it for jobs
// that need no private data: here, counting notes. With the backend key it can read every row
// of every table, but a locked column (notes.body) only as ciphertext: the keys that open it
// are on the users' devices, never here.
//
//   npm start          serves the built frontend (dist/) and /api on PORT
//   npm run dev        runs this with SERVE_FRONTEND=0, next to Vite
//
// Settings (from the environment, or .env): HAYSTASH_URL, HAYSTASH_SERVICE_KEY, PORT (default
// 3001), VITE_HAYSTASH_URL (the address the browser uses, if not HAYSTASH_URL), SERVE_FRONTEND.
// The backend key never leaves this process: no route returns it and nothing logs it.

import express from 'express';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createServiceClient, isLocked } from '@haystash/db';

if (existsSync('.env')) process.loadEnvFile('.env'); // variables already set win over .env

for (const name of ['HAYSTASH_URL', 'HAYSTASH_SERVICE_KEY']) {
  if (!process.env[name]) {
    console.error(`backend: set ${name} (see .env.example)`);
    process.exit(2);
  }
}
const haystash = createServiceClient(process.env.HAYSTASH_URL, process.env.HAYSTASH_SERVICE_KEY);
const port = Number(process.env.PORT ?? 3001);
const app = express();
app.disable('x-powered-by');

/** Every row of `notes`, `columns` only, a page of 1000 at a time. */
async function allNotes(columns) {
  const rows = [];
  for (let from = 0; ; from += 1000) {
    const { data, error } = await haystash.from('notes').select(columns).order('id').range(from, from + 999);
    if (error) throw error;
    rows.push(...data);
    if (data.length < 1000) return rows;
  }
}

app.get('/api/health', (req, res) => res.json({ ok: true }));

// A job that needs no private data: how many notes, from how many people. It reads `owner`, an
// ordinary column, and also `body`, to show what a locked column looks like from here.
// It answers anyone, and names nobody; put an endpoint like this behind your own sign-in.
app.get('/api/stats', async (req, res) => {
  let rows;
  try {
    rows = await allNotes('owner, body');
  } catch (e) {
    console.error(`backend: /api/stats: ${e.code ?? e.message}`);
    const notSetUp = e.code === 'not_found';
    return res.status(notSetUp ? 503 : 502).json({ code: notSetUp ? 'not_set_up' : e.code ?? 'haystash_error' });
  }
  const perOwner = new Map();
  for (const r of rows) perOwner.set(r.owner, (perOwner.get(r.owner) ?? 0) + 1);
  const locked = rows.filter(r => isLocked(r.body));
  res.set('cache-control', 'no-store').json({
    notes: rows.length,
    people: perOwner.size,
    notesPerPerson: [...perOwner.values()].sort((a, b) => b - a),
    bodies: {
      ciphertext: locked.length,
      readable: rows.filter(r => r.body != null && !isLocked(r.body)).length,
      // The start of one stored body, as this backend received it.
      sample: locked.length ? `${locked.at(-1).body.slice(0, 40)}…` : null,
    },
  });
});

app.use('/api', (req, res) => res.status(404).json({ code: 'not_found' }));

// The built frontend, in production. (A static host can serve dist/ instead: see README.md.)
const dist = fileURLToPath(new URL('../dist', import.meta.url));
if (process.env.SERVE_FRONTEND !== '0' && existsSync(dist)) {
  const haystashOrigin = new URL(process.env.VITE_HAYSTASH_URL || process.env.HAYSTASH_URL).origin;
  const csp = [
    "default-src 'self'",
    "script-src 'self' 'wasm-unsafe-eval'", // the client is Rust compiled to WebAssembly
    `connect-src 'self' ${haystashOrigin}`,
    "style-src 'self'",
    "img-src 'self' data:",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join('; ');
  app.use(express.static(dist, {
    setHeaders(res, file) {
      res.set({ 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer' });
      if (file.endsWith('.html')) res.set({ 'content-security-policy': csp, 'cache-control': 'no-cache' });
    },
  }));
}

app.listen(port, error => {
  if (error) {
    console.error(`backend: cannot listen on port ${port}: ${error.code ?? error.message}`);
    process.exit(1);
  }
  console.log(`backend: listening on http://localhost:${port} (Haystash at ${new URL(process.env.HAYSTASH_URL).origin})`);
});

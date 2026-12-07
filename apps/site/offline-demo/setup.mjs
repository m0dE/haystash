// Set up Offline notes on a haystash-db server: the table `notes` (owner access, `title` text,
// `body` text and locked), made offline. Safe to run again: it only adds what is missing.
//
//   HAYSTASH_URL=http://127.0.0.1:7460 HAYSTASH_ADMIN_TOKEN=… node apps/site/offline-demo/setup.mjs
//
// Without HAYSTASH_ADMIN_TOKEN the token is read from $HAYSTASH_DATA_DIR/admin.token (default
// .haystash-db/offline, as in the README). Node 18 or later; no dependencies.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const url = (process.env.HAYSTASH_URL || 'http://127.0.0.1:7460').replace(/\/+$/, '');
const token = process.env.HAYSTASH_ADMIN_TOKEN
  || readToken(join(process.env.HAYSTASH_DATA_DIR || '.haystash-db/offline', 'admin.token'));

function readToken(file) {
  try {
    return readFileSync(file, 'utf8').trim();
  } catch {
    console.error(`setup: set HAYSTASH_ADMIN_TOKEN, or HAYSTASH_DATA_DIR to the server's data directory (no ${file})`);
    process.exit(2);
  }
}

async function admin(method, path, body) {
  const r = await fetch(url + path, {
    method,
    headers: { 'x-admin-token': token, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* not JSON */ }
  return { status: r.status, body: json, text };
}

function fail(what, r) {
  console.error(`setup: ${what}: ${r.status} ${r.text}`);
  process.exit(1);
}

let r = await admin('GET', '/admin/tables/notes');
if (r.status === 404) {
  r = await admin('POST', '/admin/tables', {
    name: 'notes',
    access: 'owner',
    columns: [{ name: 'title', type: 'text' }, { name: 'body', type: 'text', locked: true }],
  });
  if (r.status !== 201) fail('creating the table notes', r);
  console.log('Created the table notes (owner access; body locked).');
} else if (r.status !== 200) {
  fail('reading the table notes', r);
} else {
  const cols = r.body.columns ?? [];
  const body = cols.find(c => c.name === 'body');
  if (!cols.some(c => c.name === 'title') || !body) fail('the table notes exists without the columns title and body', r);
  if (r.body.access !== 'owner') fail('the table notes exists, but its access is not owner', r);
  console.log('The table notes exists.');
}

if (r.body?.offline !== true) {
  r = await admin('PATCH', '/admin/tables/notes', { offline: true });
  if (r.status !== 200) fail('making notes offline', r);
  // `offline` turns true once its index is built (at once on a small table).
  for (let i = 0; r.body?.offline !== true; i++) {
    if (i === 60) fail('notes did not become offline within 30 s', r);
    await new Promise(res => setTimeout(res, 500));
    r = await admin('GET', '/admin/tables/notes');
  }
  console.log('Made notes an offline table.');
}
console.log(`Ready: ${url}/offline-notes/`);

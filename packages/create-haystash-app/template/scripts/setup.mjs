// npm run setup: make the `notes` table this app uses, with `body` locked, on your Haystash.
// Safe to run again: it creates what is missing and changes nothing else.
//
//   Self-hosted:  HAYSTASH_URL + HAYSTASH_ADMIN_TOKEN        (admin API, x-admin-token)
//   Hosted:       HAYSTASH_CLI_URL + HAYSTASH_CLI_TOKEN      (the same API through /api/cli/<ref>)
//
//   npm run setup -- --new-backend-key   also make a new backend key and write it into .env as
//                                        HAYSTASH_SERVICE_KEY. The old key stops working at once.
//
// Variables come from the shell, then .env (see .env.example). The tokens are never printed.

import { existsSync, readFileSync, writeFileSync } from 'node:fs';

const TABLE = 'notes';
const COLUMNS = [
  { name: 'title', type: 'text', nullable: false }, // ordinary: the backend and the server can read it
  { name: 'body', type: 'text', locked: true }, //     locked: encrypted on the user's device
];

if (existsSync('.env')) process.loadEnvFile('.env');
const newKey = process.argv.includes('--new-backend-key');
const env = process.env;
const hosted = Boolean(env.HAYSTASH_CLI_TOKEN);
const base = (hosted ? env.HAYSTASH_CLI_URL : env.HAYSTASH_URL)?.replace(/\/+$/, '');
const token = hosted ? env.HAYSTASH_CLI_TOKEN : env.HAYSTASH_ADMIN_TOKEN;
const header = hosted ? 'x-haystash-cli-token' : 'x-admin-token';

function fail(message) {
  console.error(`setup: ${message}`);
  process.exit(1);
}
if (hosted && !base) fail('HAYSTASH_CLI_TOKEN is set, so HAYSTASH_CLI_URL is needed too (https://app.<domain>/api/cli/<ref>, shown next to the token)');
if (!base) fail('set HAYSTASH_URL in .env (see .env.example)');
if (!token) fail('set HAYSTASH_ADMIN_TOKEN (self-hosted) or HAYSTASH_CLI_TOKEN and HAYSTASH_CLI_URL (hosted) in .env');

const where = `${hosted ? 'hosted project' : 'Haystash'} at ${new URL(base).host}`;
const sleep = ms => new Promise(r => setTimeout(r, ms));

/** One admin request; answers `{ status, body }`. Retries while the server is busy or waking up. */
async function admin(method, path, body) {
  for (let attempt = 1; ; attempt++) {
    let res;
    try {
      res = await fetch(base + path, {
        method,
        headers: { [header]: token, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
        body: body === undefined ? undefined : JSON.stringify(body),
        redirect: 'error', // a redirect would carry the token to wherever it points
        signal: AbortSignal.timeout(60_000),
      });
    } catch (e) {
      if (attempt < 4) { await sleep(1000 * attempt); continue; }
      fail(`could not reach the ${where}: ${e.cause?.code ?? e.name}. Is the address right and the server running?`);
    }
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* not JSON */ }
    // Haystash answers {error: code, message}; the hosted service's own errors {error: {code, message}}.
    const err = json?.error && typeof json.error === 'object' ? json.error : json;
    const code = typeof err?.error === 'string' ? err.error : err?.code;
    const retry = res.status === 429 || (res.status === 503 && code !== 'manifest_pending') || (res.status === 409 && code === 'busy');
    if (retry && attempt < 6) { await sleep(500 * 2 ** attempt); continue; }
    if (res.status === 401) fail(hosted ? 'the CLI token was refused (wrong, revoked, or for another project; or the project is paused)' : 'the admin token was refused');
    return { status: res.status, body: json, code, message: err?.message };
  }
}

function check(r, what) {
  if (r.status >= 200 && r.status < 300) return r.body;
  if (r.code === 'manifest_pending') return r.body; // done in Postgres; the signed list follows shortly
  fail(`${what} failed: ${r.message ?? `HTTP ${r.status}`} (${r.code ?? r.status})`);
}

const describe = t => {
  const cols = Object.fromEntries((t.columns ?? []).map(c => [c.name, c]));
  return { access: t.access, cols };
};

let r = await admin('GET', `/admin/tables/${TABLE}`);
if (r.status === 404 && r.code !== 'not_found' && !r.body) fail(`${base} does not look like a Haystash admin API (check the address)`);
if (r.status === 404) {
  check(await admin('POST', '/admin/tables', { name: TABLE, access: 'owner', columns: COLUMNS }), `creating ${TABLE}`);
  console.log(`setup: created table ${TABLE} on the ${where}: title (ordinary), body (locked), owner access.`);
} else {
  const { access, cols } = describe(check(r, `reading ${TABLE}`));
  for (const c of COLUMNS) {
    if (!cols[c.name]) {
      check(await admin('POST', `/admin/tables/${TABLE}/columns`, { ...c, nullable: true }), `adding ${TABLE}.${c.name}`);
      console.log(`setup: added ${TABLE}.${c.name}${c.locked ? ' (locked)' : ''}.`);
    }
  }
  if (access !== 'owner') {
    check(await admin('PUT', `/admin/tables/${TABLE}/access`, { access: 'owner' }), `setting ${TABLE} to owner access`);
    console.log(`setup: ${TABLE} is now owner access (each person reaches only their own rows).`);
  }
  const lock = cols.body?.lock?.state ?? cols.body?.locked;
  if (cols.body && lock !== 'locked' && lock !== 'locking') {
    check(await admin('POST', `/admin/tables/${TABLE}/columns/body/lock`, {}), `locking ${TABLE}.body`);
    console.log(`setup: locked ${TABLE}.body.`);
  }
}

// Confirm what the server now says, and wait (briefly) for the signed list of locked columns.
for (let i = 0; ; i++) {
  const { cols, access } = describe(check(await admin('GET', `/admin/tables/${TABLE}`), `reading ${TABLE}`));
  const state = cols.body?.lock?.state;
  if (state === 'locked' && access === 'owner') {
    console.log(`setup: ${TABLE} is ready: body is locked, access is owner.`);
    break;
  }
  if (i >= 20) fail(`${TABLE}.body is "${state ?? 'not locked'}" after waiting; open the console's Tables screen to see why`);
  await sleep(500);
}

if (newKey) {
  const k = check(await admin('POST', '/admin/keys/rotate', {}), 'making a new backend key');
  const key = k?.key;
  if (typeof key !== 'string') fail('the server answered without a key; make one in the console instead');
  const file = existsSync('.env') ? readFileSync('.env', 'utf8') : '';
  const line = `HAYSTASH_SERVICE_KEY=${key}`;
  const next = /^HAYSTASH_SERVICE_KEY=.*$/m.test(file) ? file.replace(/^HAYSTASH_SERVICE_KEY=.*$/m, line) : `${file}${file && !file.endsWith('\n') ? '\n' : ''}${line}\n`;
  writeFileSync('.env', next, { mode: 0o600 });
  console.log('setup: made a new backend key and wrote it into .env (HAYSTASH_SERVICE_KEY). The old key no longer works.');
} else if (!env.HAYSTASH_SERVICE_KEY) {
  console.log('setup: HAYSTASH_SERVICE_KEY is not set, so the backend will not start. Put the backend key in .env, or run\n' +
    '       npm run setup -- --new-backend-key   (replaces the current key everywhere it is used)');
}

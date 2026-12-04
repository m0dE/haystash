// End-to-end: the own-sign-in demo (apps/own-signin) in a real browser, against a real
// haystash-db server.
//   node scripts/e2e-own-signin.mjs            (CHROME=/path/to/chromium to use another browser)
//
// The Haystash DB server is started with packages/db/test/server.mjs (its own database on the
// scripts/pg-dev.sh cluster, its own data directory and port, all removed at the end); the demo
// server on a free port. Both are stopped by their own handles at the end. Browser contexts stand
// in for devices: each has its own IndexedDB, so its own keys.

import { chromium } from 'playwright-core';
import { spawn } from 'node:child_process';
import { createServer, request } from 'node:http';
import { fileURLToPath } from 'node:url';
import { startServer } from '../packages/db/test/server.mjs';

const DEMO = fileURLToPath(new URL('../apps/own-signin/server.mjs', import.meta.url));
/** GET `path` exactly as written (fetch would resolve "..": the server must do that itself). */
const rawGet = (base, path, headers) => new Promise((resolve, reject) => {
  const { hostname, port } = new URL(base);
  request({ hostname, port, path, headers }, res => { res.resume(); resolve(res.statusCode); }).on('error', reject).end();
});
const SECRET = `Spare key is under the blue pot ${Math.random().toString(36).slice(2, 8)}.`;

/** Start the demo server; resolves to `{ url, child, stop }`. */
function startDemo(env) {
  const child = spawn(process.execPath, [DEMO], { env: { PATH: process.env.PATH, PORT: '0', ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  child.stdout.on('data', d => { out += d; });
  child.stderr.on('data', d => { out += d; });
  const exited = new Promise(resolve => child.once('exit', code => resolve(code)));
  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) { child.kill('SIGTERM'); await exited; }
  };
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => { stop(); reject(new Error(`the demo did not start:\n${out}`)); }, 10_000);
    child.stdout.on('data', () => {
      const m = /listening on (http:\/\/127\.0\.0\.1:\d+)/.exec(out);
      if (m) { clearTimeout(t); resolve({ url: m[1], child, stop, exited, output: () => out }); }
    });
    exited.then(code => { clearTimeout(t); reject(Object.assign(new Error(`the demo exited (${code})`), { code, out })); });
  });
}

const srv = await startServer();
const created = await srv.admin('POST', '/admin/tables', { name: 'entries', access: 'owner', columns: [{ name: 'title', type: 'text' }, { name: 'body', type: 'text', locked: true }] });
if (created.status !== 201) { await srv.stop(); throw new Error(`create table: ${created.status}`); }
const demo = await startDemo({ HAYSTASH_URL: srv.url, HAYSTASH_SERVICE_KEY: srv.serviceKey });
const BASE = demo.url;
const browser = await chromium.launch({ executablePath: process.env.CHROME || '/usr/bin/chromium', args: ['--no-sandbox'] });
const extra = []; // other things started by a step, stopped at the end
const finish = async () => {
  await browser.close().catch(() => {});
  for (const s of extra) await s().catch(() => {});
  await demo.stop();
  await srv.stop();
};

const errors = [];
const offOrigin = [];
let passed = 0;
let lastPage = null;

async function device(name) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  page.on('pageerror', e => errors.push(`${name} pageerror: ${e.message}`));
  page.on('console', m => { if (m.type() === 'error') errors.push(`${name} console: ${m.text()}`); });
  page.paths = [];
  page.on('request', r => {
    const u = new URL(r.url());
    if (u.protocol === 'data:' || u.protocol === 'blob:') return;
    if (u.origin !== BASE) offOrigin.push(`${name}: ${r.url()}`);
    page.paths.push(u.pathname);
  });
  page.ctx = ctx;
  lastPage = page;
  return page;
}

async function step(name, fn) {
  const t = Date.now();
  try {
    await fn();
    passed++;
    console.log(`  ok ${name} (${Date.now() - t} ms)`);
  } catch (e) {
    console.log(`  FAILED ${name}\n    ${e.message.split('\n').slice(0, 6).join('\n    ')}`);
    await lastPage?.screenshot({ path: '/tmp/own-signin-e2e-fail.png', fullPage: true }).catch(() => {});
    console.log('    (screenshot of the last page: /tmp/own-signin-e2e-fail.png)');
    if (errors.length) console.log('Browser errors:\n  ' + errors.join('\n  '));
    await finish();
    process.exit(1);
  }
}
function assert(cond, msg) { if (!cond) throw new Error(msg); }

const notesReady = page => page.locator('.notes-page #new-body').waitFor({ timeout: 20000 });
const note = (page, text) => page.locator('.entry', { hasText: text });
async function signInAs(page, name) {
  await page.getByRole('button', { name: `Sign in as ${name}` }).click();
}
/** The first sign-in offers a passkey first; these checks take the recovery code. */
async function choseRecoveryCode(page) {
  await page.getByRole('heading', { name: 'Protect your notes' }).waitFor({ timeout: 20000 });
  await page.getByRole('button', { name: 'Use a recovery code instead' }).click();
}
async function signOut(page) {
  await page.click('#sign-out');
  await page.getByRole('heading', { name: 'Sign in to Notes' }).waitFor();
}

console.log(`Own sign-in demo end to end: demo ${BASE}, Haystash DB ${srv.url}`);

await step('The demo forwards only /v1/, /gate/ and /sdk/, without cookies, and needs its key', async () => {
  // A stand-in for Haystash DB that records what reaches it.
  const seen = [];
  const fake = createServer((req, res) => { seen.push({ url: req.url, headers: req.headers }); res.writeHead(200, { 'set-cookie': 'x=1', 'x-ok': '1' }); res.end('{}'); });
  await new Promise(r => fake.listen(0, '127.0.0.1', r));
  extra.push(() => new Promise(r => fake.close(r)));
  const d2 = await startDemo({ HAYSTASH_URL: `http://127.0.0.1:${fake.address().port}`, HAYSTASH_SERVICE_KEY: 'hsk_not_a_real_key' });
  extra.push(d2.stop);
  const r = await fetch(`${d2.url}/v1/rows/x?limit=1`, { headers: { cookie: 'own_signin_session=abc; other=1', authorization: 'Bearer t', 'content-type': 'application/json', 'x-haystash-manifest': '3' } });
  assert(r.status === 200 && r.headers.get('x-ok') === '1' && !r.headers.get('set-cookie'), `forwarded answer: ${r.status}`);
  const got = seen.at(-1);
  assert(got.url === '/v1/rows/x?limit=1', `path: ${got.url}`);
  assert(got.headers.authorization === 'Bearer t' && got.headers['x-haystash-manifest'] === '3' && got.headers['content-type'] === 'application/json', 'authorization and content headers forwarded');
  assert(!('cookie' in got.headers), 'the browser\'s cookies were forwarded');
  for (const path of ['/admin/whoami', '/console/', '/v1/../admin/whoami', '/gate/%2e%2e/admin/whoami', '/journal/']) {
    const n = seen.length;
    const status = await rawGet(d2.url, path, { 'x-admin-token': 'x' });
    assert(status === 404 && seen.length === n, `${path} was forwarded (${status})`);
  }
  await d2.stop();
  const bare = await startDemo({ HAYSTASH_URL: srv.url }).catch(e => e);
  assert(bare.code === 2 && /HAYSTASH_SERVICE_KEY/.test(bare.out), 'starting without a service key is refused');
});

const a = await device('A');
let recoveryCode;
await step('Sign in as Ada: the app mints a ticket, and the recovery code is shown once when chosen', async () => {
  await a.goto(`${BASE}/`);
  await a.getByRole('heading', { name: 'Sign in to Notes' }).waitFor({ timeout: 20000 });
  for (const n of ['Ada', 'Grace', 'Sam']) await a.getByRole('button', { name: `Sign in as ${n}` }).waitFor();
  await signInAs(a, 'Ada');
  await choseRecoveryCode(a);
  const fig = a.locator('figure.recovery');
  await fig.waitFor({ timeout: 20000 });
  recoveryCode = await fig.getAttribute('data-code');
  assert(/^[0-9A-Z]{4}(-[0-9A-Z]{4}){7}$/.test(recoveryCode), 'recovery code shape');
  assert(a.paths.includes('/app/ticket'), 'a ticket was asked for');
  const next = a.getByRole('button', { name: 'I saved it, open my notes' });
  assert(await next.isDisabled(), 'continuing needs the confirmation');
  await a.check('#saved');
  await next.click();
  await notesReady(a);
  await a.getByText('No notes yet').waitFor();
  await a.getByText('Signed in as Ada (demo_ada)').waitFor();
});

let rowId;
await step('Add a note: Ada reads it; the server stores a locked cell, not the text', async () => {
  await a.fill('#new-title', 'Keys');
  await a.fill('#new-body', SECRET);
  await a.click('#save');
  await note(a, SECRET).waitFor({ timeout: 15000 });
  rowId = await note(a, SECRET).getAttribute('data-id');
  const shown = await note(a, SECRET).locator('[data-stored]').getAttribute('data-stored');
  const rows = await srv.admin('GET', '/admin/tables/entries/rows?limit=200');
  assert(rows.status === 200, `admin rows: ${rows.status}`);
  const held = rows.body.rows.find(r => r.id === rowId);
  assert(held && held.owner === 'demo_ada' && held.title === 'Keys', 'the row is Ada\'s, title readable');
  assert(held.body !== SECRET && /^hs1\.k\.1\.[A-Za-z0-9_-]+$/.test(held.body), 'the stored body is a device cell');
  assert(held.body === shown, 'the page shows exactly what the server stores');
  assert(!rows.text.includes(SECRET.slice(0, 20)), 'the note text is in the database');
});

await step('Reload: the stored session resumes, and no ticket is asked for', async () => {
  a.paths.length = 0;
  await a.reload();
  await notesReady(a);
  await note(a, SECRET).waitFor();
  assert(!a.paths.includes('/app/ticket'), 'a ticket was asked for on reload');
});

await step('Sign out of both, then sign in again as Ada: no recovery code, the note opens', async () => {
  await signOut(a);
  const me = await a.evaluate(() => fetch('/app/me').then(r => r.json()));
  assert(me.person === null, 'still signed in to the app');
  await a.reload();
  await a.getByRole('heading', { name: 'Sign in to Notes' }).waitFor({ timeout: 20000 });
  await signInAs(a, 'Ada');
  await notesReady(a);
  await note(a, SECRET).waitFor({ timeout: 15000 });
  assert(await a.locator('figure.recovery').count() === 0, 'a recovery code was shown again');
});

const b = await device('B');
await step('A second browser as Ada: new device, recovered with the code, the note opens', async () => {
  await b.goto(`${BASE}/`);
  await signInAs(b, 'Ada');
  await b.getByRole('heading', { name: 'This browser is new to your account' }).waitFor({ timeout: 20000 });
  await b.fill('#recovery-code', recoveryCode);
  await b.getByRole('button', { name: 'Use recovery code' }).click();
  await notesReady(b);
  await note(b, SECRET).waitFor({ timeout: 15000 });
});

await step('A third browser as Ada is approved from the first, and makes a new recovery code before the notes', async () => {
  const c = await device('C');
  await c.goto(`${BASE}/`);
  await signInAs(c, 'Ada');
  await c.getByRole('button', { name: 'Show the approval code' }).click({ timeout: 20000 });
  const code = await c.locator('[data-approval-code]').getAttribute('data-approval-code', { timeout: 15000 });
  const panel = a.locator('.approve-panel');
  await panel.waitFor({ timeout: 15000 });
  await panel.locator('input').fill(code);
  await panel.getByRole('button', { name: 'Approve' }).click();
  // C has no passkey and no saved code of its own: a new code (with a fresh ticket) first.
  await choseRecoveryCode(c);
  await c.getByText('This new code replaces any recovery code you had before.').waitFor({ timeout: 15000 });
  assert(/^[0-9A-Z]{4}(-[0-9A-Z]{4}){7}$/.test(await c.locator('figure.recovery').getAttribute('data-code')), 'a new recovery code is shown');
  await c.check('#saved');
  await c.getByRole('button', { name: 'I saved it, open my notes' }).click();
  await notesReady(c);
  await note(c, SECRET).waitFor({ timeout: 15000 });
  await c.ctx.close();
});

await step('Signed out, the second browser signs in as Grace: her own keys, no notes of Ada\'s', async () => {
  await signOut(b);
  await signInAs(b, 'Grace');
  await choseRecoveryCode(b);
  await b.locator('figure.recovery').waitFor({ timeout: 20000 });
  await b.check('#saved');
  await b.getByRole('button', { name: 'I saved it, open my notes' }).click();
  await notesReady(b);
  await b.getByText('No notes yet').waitFor({ timeout: 15000 });
  await b.getByText('Signed in as Grace (demo_grace)').waitFor();
});

await step('No console errors and no request to another origin', async () => {
  assert(errors.length === 0, `browser errors:\n  ${errors.join('\n  ')}`);
  assert(offOrigin.length === 0, `requests to other origins:\n  ${offOrigin.join('\n  ')}`);
  const printed = demo.output().trim().split('\n');
  assert(printed.length === 1 && /^own-signin: listening on /.test(printed[0]), `the demo printed more than its address:\n${printed.length} lines`);
});

await finish();
console.log(`${passed} steps passed`);
process.exit(0);

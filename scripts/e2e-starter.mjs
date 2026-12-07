// End-to-end: the create-haystash-app starter, as a developer would use it, against a real
// haystash-db server.
//   node scripts/e2e-starter.mjs        (CHROME=/path/to/chromium to use another browser)
//   KEEP=1 node scripts/e2e-starter.mjs (keep the scaffolded app in /tmp afterwards)
//
// Scaffolds an app into a temp folder, runs `npm install` (needs the npm registry: not for
// CI), `npm run setup` with the admin token, `npm run build`, and `npm start`. Then, in
// Chromium: sign up, take the recovery code, add a note, read it back decrypted, and check that
// the stored view and the backend's /api/stats show the body only as ciphertext. Last, `npm run
// dev` (Vite + backend) as a second browser: sign in there as a new device with the recovery
// code and read the note. The server is started with packages/db/test/server.mjs: its own
// database and data directory, removed at the end.

import { chromium } from 'playwright-core';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startServer } from '../packages/db/test/server.mjs';

const repo = fileURLToPath(new URL('..', import.meta.url));
const t0 = Date.now();
const secs = t => `${((Date.now() - t) / 1000).toFixed(1)} s`;
const SECRET = `Pick up the test results on Thursday ${Math.random().toString(36).slice(2, 8)}`;
const TITLE = 'Clinic';
const EMAIL = `starter-${Date.now()}@notes.test`;
const PASSWORD = 'a long enough password';

const freePort = () => new Promise((resolve, reject) => {
  const s = createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
  s.on('error', reject);
});
const [appPort, devPort, devApiPort] = [await freePort(), await freePort(), await freePort()];
const APP = `http://127.0.0.1:${appPort}`;
const DEV = `http://localhost:${devPort}`;

const children = [];
let browser;
let srv;
const work = mkdtempSync(join(tmpdir(), 'hs-starter-'));
const appDir = join(work, 'my-notes');
let passed = 0;

async function cleanup() {
  await browser?.close().catch(() => {});
  for (const c of children) if (c.exitCode === null) c.kill('SIGTERM');
  await srv?.stop();
  if (process.env.KEEP !== '1') rmSync(work, { recursive: true, force: true });
  else console.log(`  kept ${appDir}`);
}

async function step(name, fn) {
  const t = Date.now();
  try {
    await fn();
    passed++;
    console.log(`  ok ${name} (${secs(t)})`);
  } catch (e) {
    console.log(`  FAILED ${name}\n    ${String(e.stack ?? e).split('\n').slice(0, 8).join('\n    ')}`);
    for (const c of children) if (c.log) console.log(`--- ${c.name} output (last lines)\n${c.log.split('\n').slice(-15).join('\n')}`);
    await cleanup();
    process.exit(1);
  }
}
function assert(cond, msg) { if (!cond) throw new Error(msg); }

/** Run an npm script (or npm command) in the app, synchronously; throw with its output on failure. */
function npm(...args) {
  const r = spawnSync('npm', args, { cwd: appDir, encoding: 'utf8', env: { ...process.env, npm_config_audit: 'false', npm_config_fund: 'false' } });
  if (r.status !== 0) throw new Error(`npm ${args.join(' ')} failed:\n${(r.stdout + r.stderr).slice(-3000)}`);
  return r.stdout;
}

/** Start a long-running command in the app; resolve once `url` answers. */
async function background(name, cmd, args, env, url) {
  const c = spawn(cmd, args, { cwd: appDir, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  c.name = name;
  c.log = '';
  c.stdout.on('data', d => { c.log += d; });
  c.stderr.on('data', d => { c.log += d; });
  children.push(c);
  const deadline = Date.now() + 30_000;
  for (;;) {
    if (c.exitCode !== null) throw new Error(`${name} exited with ${c.exitCode}`);
    try { if ((await fetch(url)).ok) return c; } catch { /* not yet */ }
    if (Date.now() > deadline) throw new Error(`${name} did not answer at ${url}`);
    await new Promise(r => setTimeout(r, 200));
  }
}

const errors = [];
async function page(name) {
  const ctx = await browser.newContext();
  const p = await ctx.newPage();
  p.on('pageerror', e => errors.push(`${name} pageerror: ${e.message}`));
  // A failed request is reported by URL below; its console line says only the status.
  p.on('console', m => { if (m.type() === 'error' && !/^Failed to load resource/.test(m.text())) errors.push(`${name} console: ${m.text()}`); });
  // 401 is expected once: signing in on a new device asks /gate/v1/me before it has keys.
  p.on('response', r => { if (r.status() >= 400 && r.status() !== 401) errors.push(`${name}: ${r.status()} ${r.url()}`); });
  return p;
}

console.log('starter end-to-end');
await step('start haystash-db (own database)', async () => {
  srv = await startServer({ origins: APP });
});

await step('scaffold with create-haystash-app', async () => {
  const r = spawnSync(process.execPath, [join(repo, 'packages/create-haystash-app/index.js'), 'my-notes'], { cwd: work, encoding: 'utf8' });
  assert(r.status === 0, `generator failed:\n${r.stderr}`);
  assert(/package "my-notes"/.test(r.stdout), `unexpected output:\n${r.stdout}`);
  writeFileSync(join(appDir, '.env'), [
    `HAYSTASH_URL=${srv.url}`,
    `HAYSTASH_SERVICE_KEY=${srv.serviceKey}`,
    `HAYSTASH_ADMIN_TOKEN=${srv.adminToken}`,
    `PORT=${appPort}`,
    '',
  ].join('\n'), { mode: 0o600 });
});

let installTime = '';
await step('npm install', async () => {
  const t = Date.now();
  npm('install');
  installTime = secs(t);
});

await step('npm run setup (twice: the second changes nothing)', async () => {
  const first = npm('run', 'setup');
  assert(/created table notes/.test(first) && /notes is ready/.test(first), `setup said:\n${first}`);
  const second = npm('run', 'setup');
  assert(!/created|added|locked notes/.test(second) && /notes is ready/.test(second), `second setup said:\n${second}`);
  const t = await srv.admin('GET', '/admin/tables/notes');
  const body = t.body.columns.find(c => c.name === 'body');
  assert(t.body.access === 'owner' && body.lock?.state === 'locked', `notes is ${JSON.stringify(t.body)}`);
});

await step('npm run build', async () => {
  const out = npm('run', 'build');
  assert(/built in/.test(out), out);
});

await step('npm start (backend serving dist/ and /api)', async () => {
  await background('backend', process.execPath, ['server/index.js'], {}, `${APP}/api/health`);
  const html = await (await fetch(APP)).text();
  assert(!html.includes(srv.serviceKey), 'the page holds the backend key');
});

browser = await chromium.launch({ executablePath: process.env.CHROME || '/usr/bin/chromium', args: ['--no-sandbox'] });
let recoveryCode;
const laptop = await page('laptop');

await step('sign up, and take the recovery code as the way back in', async () => {
  await laptop.goto(APP);
  await laptop.getByRole('button', { name: 'Create an account' }).click();
  await laptop.getByLabel('Email').fill(EMAIL);
  await laptop.getByLabel('Password').fill(PASSWORD);
  await laptop.getByRole('button', { name: 'Create account' }).click();
  await laptop.getByRole('heading', { name: 'Keep a way back in' }).waitFor({ timeout: 30_000 });
  await laptop.getByRole('button', { name: /recovery code instead/ }).click();
  recoveryCode = await laptop.locator('[data-recovery-code]').getAttribute('data-recovery-code');
  assert(/^[A-Z0-9-]{20,}$/i.test(recoveryCode ?? ''), `recovery code looks wrong: ${recoveryCode}`);
  await laptop.getByLabel('I have saved it').check();
  await laptop.getByRole('button', { name: 'Open my notes' }).click();
  await laptop.getByText('No notes yet.').waitFor();
});

await step('add a note; the body reads back decrypted', async () => {
  await laptop.getByLabel(/^Title/).fill(TITLE);
  await laptop.getByLabel(/^Body/).fill(SECRET);
  await laptop.getByRole('button', { name: 'Add note' }).click();
  await laptop.getByText(SECRET).waitFor();
  await laptop.getByRole('heading', { name: TITLE }).waitFor();
});

await step('"what the server stores" shows ciphertext for the body', async () => {
  await laptop.getByLabel('Show what the server stores').check();
  const stored = await laptop.locator('.note .stored').first().textContent();
  assert(/^hs1\.[ks]\.\d+\./.test(stored), `stored body is not a cell: ${stored}`);
  assert(!stored.includes(SECRET.slice(0, 12)), 'stored body contains the plaintext');
});

await step('the backend sees the title and the owner, and the body only as ciphertext', async () => {
  const s = await (await fetch(`${APP}/api/stats`)).json();
  assert(s.notes === 1 && s.people === 1, `stats: ${JSON.stringify(s)}`);
  assert(s.bodies.ciphertext === 1 && s.bodies.readable === 0, `stats: ${JSON.stringify(s)}`);
  assert(s.bodies.sample.startsWith('hs1.'), `sample: ${s.bodies.sample}`);
  assert(!JSON.stringify(s).includes(SECRET.slice(0, 12)), 'stats hold the plaintext');
  await laptop.locator('[data-backend-sample]').waitFor(); // the page's panel shows the same
  // Directly as stored in Postgres (admin API: rows exactly as stored).
  const rows = await srv.admin('GET', '/admin/tables/notes/rows');
  const row = rows.body.rows[0];
  assert(row.title === TITLE && row.body.startsWith('hs1.') && !row.body.includes(SECRET.slice(0, 12)), `stored row: ${JSON.stringify(row)}`);
});

await step('npm run dev: Vite + backend on one origin', async () => {
  await background('dev', 'npm', ['run', 'dev'], { PORT: String(devApiPort), DEV_PORT: String(devPort) }, `${DEV}/api/health`);
  const m = await (await fetch(`${DEV}/v1/manifest`)).json();
  assert(m.claim, 'Vite did not forward /v1 to Haystash');
});

await step('a second browser (dev server) signs in as a new device with the recovery code', async () => {
  const phone = await page('phone');
  const offOrigin = [];
  phone.on('request', r => { const u = new URL(r.url()); if (/^https?:$/.test(u.protocol) && u.origin !== DEV) offOrigin.push(r.url()); });
  await phone.goto(DEV);
  await phone.getByLabel('Email').fill(EMAIL);
  await phone.getByLabel('Password').fill(PASSWORD);
  await phone.getByRole('button', { name: 'Sign in' }).click();
  await phone.getByRole('heading', { name: 'New device' }).waitFor({ timeout: 30_000 });
  await phone.getByLabel('Recovery code').fill(recoveryCode);
  await phone.getByRole('button', { name: 'Use recovery code' }).click();
  await phone.getByText(SECRET).waitFor({ timeout: 30_000 });
  assert(offOrigin.length === 0, `the dev page called other origins: ${offOrigin.join(', ')}`);
});

await step('no page errors', async () => {
  assert(errors.length === 0, errors.join('\n'));
});

await cleanup();
console.log(`\n${passed} steps passed in ${secs(t0)} (npm install ${installTime})`);

// Test support for the haystash CLI. Everything here is private to one test process and removed
// afterwards, also when a test fails or the process is interrupted:
// - Haystash DB servers (target/debug/haystash-db), each with a fresh database `hs_cli_<random>`
//   on the scripts/pg-dev.sh cluster (port 54329, never any other Postgres) and a temp data dir;
// - source Postgres databases `hs_cli_<random>` on the same cluster;
// - one private `mongod` on a random free port with a temporary --dbpath (never 27017).
//
// Build the server first: `cargo build -p haystash-db`.

import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, readFileSync, existsSync } from 'node:fs';
import { createServer } from 'node:net';
import { createServer as createHttpServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { after } from 'node:test';
import assert from 'node:assert/strict';
import pg from 'pg';
import { MongoClient } from 'mongodb';

export const repo = fileURLToPath(new URL('../../..', import.meta.url));
const bin = join(repo, 'packages/cli/bin/haystash.js');
const serverBin = join(repo, 'target/debug/haystash-db');

/** Strings that must never appear in any output of the tool. */
export const secrets = new Set();

// ---- Cleanup ---------------------------------------------------------------------------------

const cleanups = [];
let cleaned = false;

async function cleanupAll() {
  if (cleaned) return;
  cleaned = true;
  for (const fn of cleanups.reverse()) {
    try { await fn.async(); } catch { /* keep cleaning */ }
  }
}

function cleanupAllSync() {
  if (cleaned) return;
  cleaned = true;
  for (const fn of cleanups.reverse()) {
    try { fn.sync(); } catch { /* keep cleaning */ }
  }
}

after(cleanupAll);
process.on('exit', cleanupAllSync);
for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => { cleanupAllSync(); process.exit(130); });
}

function onCleanup(async, sync) {
  cleanups.push({ async, sync });
}

// ---- Postgres (pg-dev cluster only) ------------------------------------------------------------

function devBase() {
  const out = spawnSync(join(repo, 'scripts/pg-dev.sh'), ['url'], { encoding: 'utf8' });
  const url = out.stdout.trim();
  assert.ok(url.includes(':54329/'), 'tests only use the pg-dev cluster on port 54329');
  return url.slice(0, url.lastIndexOf('/'));
}
const base = devBase();
export const devUrl = name => `${base}/${name}`;

async function admin(sql) {
  const c = new pg.Client({ connectionString: devUrl('haystash') });
  await c.connect();
  try { return await c.query(sql); } finally { await c.end(); }
}

function dropSync(name) {
  spawnSync('psql', [devUrl('haystash'), '-qAtc', `DROP DATABASE IF EXISTS ${name} WITH (FORCE)`], { stdio: 'ignore' });
}

/** A fresh database `hs_cli_<random>` on the pg-dev cluster, dropped at the end. */
export async function createDatabase() {
  const name = `hs_cli_${randomBytes(6).toString('hex')}`;
  await admin(`CREATE DATABASE ${name}`);
  onCleanup(() => admin(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`), () => dropSync(name));
  return { name, url: devUrl(name) };
}

/** Run SQL against a database on the dev cluster; returns the rows. */
export async function sql(url, text, params) {
  const c = new pg.Client({ connectionString: url });
  await c.connect();
  try {
    const r = await c.query(text, params);
    return Array.isArray(r) ? r[r.length - 1].rows : r.rows;
  } finally { await c.end(); }
}

// ---- Processes ---------------------------------------------------------------------------------

export function freePort() {
  return new Promise((resolve, reject) => {
    const s = createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

function stopProcess(child) {
  return new Promise(resolve => {
    if (child.exitCode !== null || child.signalCode !== null) return resolve();
    const t = setTimeout(() => child.kill('SIGKILL'), 10_000);
    child.once('exit', () => { clearTimeout(t); resolve(); });
    child.kill('SIGTERM');
  });
}

async function waitFor(check, what, child, logs, ms = 30_000) {
  const end = Date.now() + ms;
  for (;;) {
    if (child.exitCode !== null) throw new Error(`${what} exited during startup:\n${logs.join('')}`);
    if (await check().catch(() => false)) return;
    if (Date.now() > end) throw new Error(`${what} did not start in ${ms} ms:\n${logs.join('')}`);
    await new Promise(r => setTimeout(r, 100));
  }
}

// ---- Haystash DB server --------------------------------------------------------------------------

/** A private Haystash DB server: `{ url, token, db, sql(text, params) }`. */
export async function startServer() {
  if (!existsSync(serverBin)) throw new Error('build the server first: cargo build -p haystash-db');
  const db = await createDatabase();
  const dataDir = mkdtempSync(join(tmpdir(), 'hs-cli-test-'));
  onCleanup(async () => rmSync(dataDir, { recursive: true, force: true }), () => rmSync(dataDir, { recursive: true, force: true }));
  const port = await freePort();
  const logs = [];
  const child = spawn(serverBin, [], {
    env: { PATH: process.env.PATH, DATABASE_URL: db.url, HAYSTASH_DATA_DIR: dataDir, PORT: String(port), RUST_LOG: 'warn' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', d => logs.push(String(d)));
  child.stderr.on('data', d => logs.push(String(d)));
  onCleanup(() => stopProcess(child), () => child.kill('SIGKILL'));
  const url = `http://127.0.0.1:${port}`;
  await waitFor(async () => (await fetch(`${url}/health`)).ok, 'haystash-db', child, logs);
  const token = readFileSync(join(dataDir, 'admin.token'), 'utf8').trim();
  secrets.add(token);
  const api = async (method, path, body) => {
    const r = await fetch(url + path, {
      method,
      headers: { 'x-admin-token': token, 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await r.text();
    return { status: r.status, body: text ? JSON.parse(text) : null };
  };
  return {
    url, token, db, logs,
    api,
    get: async path => {
      const r = await api('GET', path);
      assert.equal(r.status, 200, `GET ${path}: ${JSON.stringify(r.body)}`);
      return r.body;
    },
    sql: (text, params) => sql(db.url, text, params),
    env: { HAYSTASH_URL: url, HAYSTASH_ADMIN_TOKEN: token },
  };
}

// ---- A canned HTTP server ----------------------------------------------------------------------

/**
 * A local HTTP server that answers from `handler({ method, path, headers, body })`, which returns
 * `{ status, body?, headers? }` (`body` is sent as JSON) or nothing for `404 not_found`. Records
 * every request in `requests`. For answers a real server cannot be made to give.
 */
export async function fakeServer(handler) {
  const requests = [];
  const s = createHttpServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    const r = { method: req.method, path: req.url, headers: req.headers, body: body ? JSON.parse(body) : undefined };
    requests.push(r);
    const out = (await handler(r)) ?? { status: 404, body: { error: 'not_found', message: 'no such admin route' } };
    res.writeHead(out.status, { ...(out.body !== undefined ? { 'content-type': 'application/json' } : {}), ...(out.headers ?? {}) });
    res.end(out.body === undefined ? '' : JSON.stringify(out.body));
  });
  await new Promise(resolve => s.listen(0, '127.0.0.1', resolve));
  const close = () => { s.closeAllConnections(); s.close(); };
  onCleanup(async () => close(), close);
  return { url: `http://127.0.0.1:${s.address().port}`, requests };
}

// ---- MongoDB (a private mongod) ------------------------------------------------------------------

let mongo;

/** The private mongod, started once per test process: `{ uri, client }`. */
export async function startMongo() {
  if (mongo) return mongo;
  const dbpath = mkdtempSync(join(tmpdir(), 'hs-cli-mongo-'));
  const port = await freePort();
  assert.notEqual(port, 27017);
  const logs = [];
  const child = spawn('mongod', [
    '--port', String(port), '--bind_ip', '127.0.0.1', '--dbpath', dbpath, '--nounixsocket', '--quiet',
    '--wiredTigerCacheSizeGB', '0.25', '--setParameter', 'diagnosticDataCollectionEnabled=false',
  ], { stdio: ['ignore', 'pipe', 'pipe'] });
  child.stdout.on('data', d => { if (logs.length < 200) logs.push(String(d)); });
  child.stderr.on('data', d => { if (logs.length < 200) logs.push(String(d)); });
  const uri = `mongodb://127.0.0.1:${port}/`;
  const client = new MongoClient(uri, { serverSelectionTimeoutMS: 1000 });
  onCleanup(async () => {
    await client.close().catch(() => {});
    await stopProcess(child);
    rmSync(dbpath, { recursive: true, force: true });
  }, () => {
    child.kill('SIGKILL');
    rmSync(dbpath, { recursive: true, force: true });
  });
  await waitFor(async () => { await client.db('admin').command({ ping: 1 }); return true; }, 'mongod', child, logs);
  mongo = { uri, client, port };
  return mongo;
}

/** A fresh database name for one test on the private mongod. */
export const mongoDbName = () => `hs_cli_${randomBytes(4).toString('hex')}`;

// ---- Running the CLI --------------------------------------------------------------------------

/**
 * Run `haystash <args>` as a child process. Returns `{ code, stdout, stderr, json }` (`json` when
 * `--json` was given). Asserts that no registered secret appears in either stream.
 */
export function runCli(args, { env = {}, input } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [bin, ...args], {
      env: { PATH: process.env.PATH, HOME: process.env.HOME, ...env },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', d => { stdout += d; });
    child.stderr.on('data', d => { stderr += d; });
    child.on('error', reject);
    child.on('exit', code => {
      for (const s of secrets) {
        if (!s) continue;
        if (stdout.includes(s) || stderr.includes(s)) {
          return reject(new Error(`a secret appeared in the output of haystash ${args[0] ?? ''} ${args[1] ?? ''}`));
        }
      }
      let json;
      if (args.includes('--json') && stdout.trim()) {
        try { json = JSON.parse(stdout); } catch { /* left undefined; the test will say */ }
      }
      resolve({ code, stdout, stderr, json });
    });
    if (input !== undefined) child.stdin.end(input);
    else child.stdin.end();
  });
}

/** `runCli` that must exit with `code` (default 0); shows the output when it does not. */
export async function cli(args, opts = {}, code = 0) {
  const r = await runCli(args, opts);
  assert.equal(r.code, code, `haystash ${args.join(' ')} exited ${r.code}\nstdout:\n${r.stdout}\nstderr:\n${r.stderr}`);
  return r;
}

/** Every row of a Haystash table as stored, via the admin API (pages of 200). */
export async function allRows(server, table) {
  const out = [];
  for (let offset = 0; ; offset += 200) {
    const page = await server.get(`/admin/tables/${encodeURIComponent(table)}/rows?limit=200&offset=${offset}`);
    out.push(...page.rows);
    if (out.length >= page.total || page.rows.length === 0) return out;
  }
}

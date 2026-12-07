// A real haystash-db server for integration tests and scripts/e2e-db.mjs: its own database
// (`hs_it_<random>`) on the scripts/pg-dev.sh cluster (port 54329, never any other Postgres),
// its own data directory and a free port. `stop()` kills it and removes both; so does the
// process exiting, whatever the reason.
//
// It uses the same building blocks as scripts/db-dev.sh (DATABASE_URL, HAYSTASH_DATA_DIR, PORT)
// but starts the binary directly, so that it owns the one process it has to stop and can drop
// the database afterwards. Set HAYSTASH_DB_BIN to use a prebuilt binary.

import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = fileURLToPath(new URL('../../..', import.meta.url));

let built;
/** Build `haystash-db` once per process (cargo is quick when nothing changed). */
export function serverBinary() {
  if (process.env.HAYSTASH_DB_BIN) return process.env.HAYSTASH_DB_BIN;
  if (built) return built;
  const r = spawnSync('cargo', ['build', '-q', '-p', 'haystash-db', '--message-format=json'], {
    cwd: repo,
    env: { ...process.env, PATH: `${homedir()}/.cargo/bin:${process.env.PATH}`, CARGO_BUILD_JOBS: '2', CARGO_INCREMENTAL: '0' },
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  });
  if (r.status !== 0) throw new Error(`building haystash-db failed:\n${r.stderr}`);
  for (const line of r.stdout.split('\n')) {
    if (!line.startsWith('{')) continue;
    const m = JSON.parse(line);
    if (m.reason === 'compiler-artifact' && m.target?.name === 'haystash-db' && m.target.kind?.includes('bin') && m.executable) built = m.executable;
  }
  if (!built) throw new Error('cargo did not report the haystash-db binary');
  return built;
}

/** The pg-dev cluster's URL with the database name replaced. Starts the cluster if needed. */
function clusterUrl(db) {
  const r = spawnSync(join(repo, 'scripts/pg-dev.sh'), ['start'], { encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`scripts/pg-dev.sh start failed:\n${r.stderr}`);
  const url = r.stdout.trim().split('\n').at(-1);
  if (!url.includes(':54329/')) throw new Error('tests only use the pg-dev cluster on port 54329');
  return `${url.slice(0, url.lastIndexOf('/'))}/${db}`;
}

function psql(sql) {
  const r = spawnSync('psql', [clusterUrl('haystash'), '-v', 'ON_ERROR_STOP=1', '-qAtc', sql], { encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`psql failed: ${r.stderr}`);
  return r.stdout.trim();
}

/** Names of `hs_it_*` databases on the cluster (to check that nothing was left behind). */
export function leftoverDatabases() {
  return psql("SELECT datname FROM pg_database WHERE datname LIKE 'hs\\_it\\_%'").split('\n').filter(Boolean);
}

const running = new Set();
process.once('exit', () => {
  for (const s of running) s.cleanupSync();
});
process.once('SIGINT', () => process.exit(130));
process.once('SIGTERM', () => process.exit(143));

/**
 * Start a server. Resolves to `{ url, databaseUrl, adminToken, serviceKey, admin, stop }`; `admin(method,
 * path, body)` calls the admin API and resolves to `{ status, body }`. `ratePerSec` sets
 * HAYSTASH_RATE_PER_SEC (the per-address limit on `/v1` and the Key Gate); without it the
 * server's own defaults apply.
 */
export async function startServer({ origins, ratePerSec, examples } = {}) {
  const bin = serverBinary();
  const db = `hs_it_${randomBytes(6).toString('hex')}`;
  psql(`CREATE DATABASE ${db}`);
  const dir = mkdtempSync(join(tmpdir(), 'hs-it-'));
  const child = spawn(bin, [], {
    env: {
      PATH: process.env.PATH,
      DATABASE_URL: clusterUrl(db),
      HAYSTASH_DATA_DIR: dir,
      HAYSTASH_BIND: '127.0.0.1',
      PORT: '0',
      ...(origins ? { HAYSTASH_ORIGINS: origins } : {}),
      ...(ratePerSec ? { HAYSTASH_RATE_PER_SEC: String(ratePerSec) } : {}),
      ...(examples ? { HAYSTASH_EXAMPLES: '1' } : {}),
      RUST_LOG: 'info',
      NO_COLOR: '1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let cleaned = false;
  const handle = {
    cleanupSync() {
      if (cleaned) return;
      cleaned = true;
      running.delete(handle);
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
      try { psql(`DROP DATABASE IF EXISTS ${db} WITH (FORCE)`); } catch { /* reported by leftoverDatabases */ }
      rmSync(dir, { recursive: true, force: true });
    },
  };
  running.add(handle);

  // The output holds the admin token and the service key: it is kept here and never printed.
  let out = '';
  let err = '';
  child.stdout.on('data', d => { out += d; });
  child.stderr.on('data', d => { err += d; });
  const exited = new Promise(resolve => child.once('exit', resolve));

  const fail = async why => {
    handle.cleanupSync();
    const log = (err + out).replace(/(Admin token|Service key)[^\n]*/g, '$1 (hidden)');
    throw new Error(`haystash-db did not start: ${why}\n${log.slice(-4000)}`);
  };

  const deadline = Date.now() + 30_000;
  let url;
  while (!url) {
    if (child.exitCode !== null) return fail(`exited with ${child.exitCode}`);
    if (Date.now() > deadline) return fail('no "listening" line within 30 s');
    const m = /listening on (http:\/\/[0-9.]+:\d+)/.exec(out);
    if (m) url = m[1];
    else await new Promise(r => setTimeout(r, 50));
  }
  for (;;) {
    try {
      if ((await fetch(`${url}/health`)).ok) break;
    } catch { /* not yet */ }
    if (Date.now() > deadline) return fail('/health did not answer');
    await new Promise(r => setTimeout(r, 50));
  }
  // Printed after "listening": wait for the service key line too.
  while (!/Service key[^\n]*: (hsk_\S+)/.test(out)) {
    if (Date.now() > deadline) return fail('no service key printed');
    await new Promise(r => setTimeout(r, 20));
  }
  const serviceKey = /Service key[^\n]*: (hsk_\S+)/.exec(out)[1];
  const adminToken = readFileSync(join(dir, 'admin.token'), 'utf8').trim();

  const admin = async (method, path, body) => {
    const r = await fetch(url + path, {
      method,
      headers: { 'x-admin-token': adminToken, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* not JSON */ }
    return { status: r.status, body: json, text };
  };

  return {
    url,
    /** The server's own Postgres connection (the role that owns its tables). */
    databaseUrl: clusterUrl(db),
    adminToken,
    serviceKey,
    admin,
    /** Stop the server, drop its database and remove its data directory. */
    async stop() {
      if (cleaned) return;
      if (child.exitCode === null && child.signalCode === null) {
        child.kill('SIGTERM');
        const t = setTimeout(() => child.kill('SIGKILL'), 5000);
        await exited;
        clearTimeout(t);
      }
      handle.cleanupSync();
    },
  };
}

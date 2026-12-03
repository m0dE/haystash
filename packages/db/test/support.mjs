// Test support: a canned `fetch` that records requests, and a real Key Gate
// (crates/db-wasm/examples/test-gate.rs) in a child process.

import { spawn, spawnSync } from 'node:child_process';
import { homedir } from 'node:os';
import { fileURLToPath } from 'node:url';

const td = new TextDecoder();
const repo = fileURLToPath(new URL('../../..', import.meta.url));

function bodyOf(body) {
  if (body === undefined || body === null) return undefined;
  return JSON.parse(typeof body === 'string' ? body : td.decode(body));
}

function headersOf(h = {}) {
  return Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]));
}

/**
 * A `fetch` that records every request as `{ method, url, path, search, headers, body }` and
 * answers with `handler(request)` → `{ status?, body?, headers? }`. With `gateUrl`, requests
 * to the Key Gate and `/v1/manifest` go to the real test gate instead; set `f.down` to a
 * predicate on the request to make such a request fail as if the network were down, and
 * `f.intercept` to an async function that may hold such a request (await something) and may
 * answer it instead (return a response; `raw` is a body sent as it is, not as JSON).
 */
export function cannedFetch(handler, gateUrl) {
  const calls = [];
  const f = async (url, init = {}) => {
    const u = new URL(url);
    const req = {
      method: init.method ?? 'GET',
      url,
      path: u.pathname,
      search: u.search,
      headers: headersOf(init.headers),
      body: bodyOf(init.body),
    };
    calls.push(req);
    if (gateUrl && url.startsWith(gateUrl) && (u.pathname.startsWith('/gate/') || u.pathname === '/v1/manifest')) {
      if (f.down?.(req)) throw new TypeError('fetch failed');
      const instead = await f.intercept?.(req);
      if (!instead) return fetch(url, init);
      return answer(instead);
    }
    return answer((await handler(req)) ?? {});
  };
  const answer = r => {
    if (r.throw) throw new TypeError('fetch failed');
    return new Response(r.raw ?? JSON.stringify(r.body ?? {}), {
      status: r.status ?? 200,
      headers: { 'content-type': 'application/json', ...(r.headers ?? {}) },
    });
  };
  f.calls = calls;
  /** Requests other than to the Key Gate. */
  f.data = () => calls.filter(c => !c.path.startsWith('/gate/'));
  return f;
}

/** `GET /v1/manifest` with nothing locked yet. */
export const emptyManifest = {
  status: 200,
  body: { project: 'p_CANNED0000000000', gate_key: 'canned-gate-key', claim: null },
  headers: { 'x-haystash-manifest': '0' },
};

/** Wait until `pred()` holds, or fail after `ms`. */
export async function until(pred, ms = 5000) {
  const end = Date.now() + ms;
  while (!pred()) {
    if (Date.now() > end) throw new Error('timed out waiting');
    await new Promise(r => setTimeout(r, 20));
  }
}

let built;
function gateBinary() {
  if (process.env.HAYSTASH_TEST_GATE) return process.env.HAYSTASH_TEST_GATE;
  if (built) return built;
  const r = spawnSync('cargo', ['build', '-q', '-p', 'haystash-db-wasm', '--example', 'test-gate', '--message-format=json'], {
    cwd: repo,
    env: { ...process.env, PATH: `${homedir()}/.cargo/bin:${process.env.PATH}` },
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  });
  if (r.status !== 0) throw new Error(`building the test gate failed:\n${r.stderr}`);
  for (const line of r.stdout.split('\n')) {
    if (!line.startsWith('{')) continue;
    const m = JSON.parse(line);
    if (m.reason === 'compiler-artifact' && m.target?.name === 'test-gate' && m.executable) built = m.executable;
  }
  if (!built) throw new Error('cargo did not report the test gate binary');
  return built;
}

/** Start a real Key Gate. Call `stop()` when done. */
export async function startGate() {
  const child = spawn(gateBinary(), [], { stdio: ['pipe', 'pipe', 'inherit'] });
  const url = await new Promise((resolve, reject) => {
    let out = '';
    child.stdout.on('data', d => {
      out += d;
      const nl = out.indexOf('\n');
      if (nl >= 0) resolve(out.slice(0, nl).trim());
    });
    child.on('exit', code => reject(new Error(`test gate exited (${code})`)));
  });
  const control = async (path, body) => {
    const r = await fetch(url + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    if (!r.ok) throw new Error(`${path}: ${r.status} ${await r.text()}`);
    return r.json();
  };
  return {
    url,
    /** Sign a new manifest version: `[[table, column, type, state], …]`. Returns the version. */
    advance: async changes => (await control('/test/advance', {
      changes: changes.map(([table, column, type, state]) => ({ table, column, type, state })),
    })).version,
    /** What `/v1/manifest` answers: 'good' or a deliberately bad manifest. */
    serve: mode => control('/test/serve', { mode }),
    /** The Key Gate's admin API, as the console would call it. */
    admin: async path => {
      const r = await fetch(`${url}/gate/v1${path}`, { method: 'POST', headers: { 'x-admin-token': 'test-admin-token' } });
      if (!r.ok) throw new Error(`${path}: ${r.status}`);
    },
    /** An imported user whose password is "an imported password". */
    importUser: (id, email) => control('/test/import', { id, email }),
    /** A Sealed cell of `value` for `user`'s row, as a server holding their box key makes one. */
    seal: async (user, table, column, value) => (await control('/test/seal', { user, table, column, value })).cell,
    stop: () => new Promise(resolve => {
      if (child.exitCode !== null) return resolve();
      child.once('exit', resolve);
      child.kill('SIGTERM');
    }),
  };
}

/**
 * Every spelling a request could carry `marker` in: raw, URL-encoded, hex, and base64 and
 * base64url at each of the three byte alignments (a marker inside a longer encoded value).
 */
export function spellings(marker) {
  const m = Buffer.from(marker);
  const out = new Set([marker, encodeURIComponent(marker), m.toString('hex'), m.toString('hex').toUpperCase()]);
  for (let k = 0; k < 3; k++) {
    const shifted = Buffer.concat([Buffer.alloc(k), m]);
    const skip = Math.ceil((k * 4) / 3);
    for (const enc of ['base64', 'base64url']) {
      const s = shifted.toString(enc).replace(/=+$/, '');
      out.add(s.slice(skip, s.length - 2));
    }
  }
  return [...out];
}

/** The recorded requests whose URL, headers or body hold any spelling of any of `markers`. */
export function leaks(calls, markers) {
  const all = markers.flatMap(spellings);
  return calls.filter(c => {
    const text = `${c.url}\n${JSON.stringify(c.headers)}\n${JSON.stringify(c.body ?? null)}`;
    return all.some(s => text.includes(s));
  });
}

/** A storage that records every key it is asked about, around `inner`. */
export function spyStorage(inner) {
  const keys = new Set();
  return {
    keys,
    get: k => (keys.add(k), inner.get(k)),
    set: (k, v) => (keys.add(k), inner.set(k, v)),
    delete: k => (keys.add(k), inner.delete(k)),
  };
}

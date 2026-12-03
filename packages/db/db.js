// @haystash/db: the device client (SPEC §8). The Rust client compiled to WebAssembly (./pkg)
// holds the account and the manifest, decides which values to encrypt, encrypts and opens
// them, and checks every manifest. This file supplies fetch, storage and the query builder.

import init, { DbClient } from './pkg/haystash_db_wasm.js';
import { Connection, HaystashError, Query, createServiceClient, errorOf, isLocked } from './server.js';
import { browserStorage, defaultStorage, memoryStorage } from './storage.js';

export { HaystashError, createServiceClient, isLocked, browserStorage, memoryStorage };

const isNode = typeof process !== 'undefined' && !!process.versions?.node && typeof window === 'undefined';
const sleep = ms => new Promise(r => setTimeout(r, ms));
const APPROVAL_POLL_MS = 1500;

let ready;
function loadWasm() {
  return (ready ??= (async () => {
    if (isNode) {
      const { readFile } = await import('node:fs/promises');
      await init({ module_or_path: await readFile(new URL('./pkg/haystash_db_wasm_bg.wasm', import.meta.url)) });
    } else {
      await init();
    }
  })());
}

/** The Rust client's transport: `(method, url, headersJson, body)` → `{ status, body }`. */
const transport = fetch => async (method, url, headers, body) => {
  const h = JSON.parse(headers);
  if (body) h['content-type'] = 'application/json';
  const r = await fetch(url, { method, headers: h, body: body ?? undefined });
  return { status: r.status, body: new Uint8Array(await r.arrayBuffer()) };
};

/** Call the WebAssembly client; its errors become HaystashErrors. */
async function call(wasm, method, ...args) {
  try {
    const out = await wasm[method](...args);
    return typeof out === 'string' ? JSON.parse(out) : out;
  } catch (e) {
    throw new HaystashError(errorOf(e));
  }
}

class DeviceConnection extends Connection {
  constructor(base, fetch, wasm, storage, keys) {
    super(base, fetch);
    this.wasm = wasm;
    this.storage = storage;
    this.keys = keys;
    this.pks = new Map();
    this.refreshing = null;
  }

  check() { this.wasm.check(); }
  headers() {
    const s = this.wasm.session();
    return s ? { authorization: `Bearer ${s}` } : {};
  }
  checkColumns(table, columns) { this.wasm.checkColumns(table, JSON.stringify(columns)); }
  lockRows(table, rows) { return JSON.parse(this.wasm.lockRows(table, JSON.stringify(rows))); }
  version() { return this.wasm.manifestVersion(); }

  openRows(table, rows) {
    const { rows: opened, settle } = JSON.parse(this.wasm.openRows(table, JSON.stringify(rows)));
    if (settle.length) this.settle(table, opened, settle);
    return opened;
  }

  /** Before a response is used: a newer manifest is fetched and checked first (§3.2). */
  async observe(header) {
    if (header !== null && this.wasm.isStale(header)) await this.refresh();
  }

  /** Fetch, check and store the manifest. Throws the refusal, which then stops this client. */
  refresh() {
    this.refreshing ??= this.fetchManifest().finally(() => { this.refreshing = null; });
    return this.refreshing;
  }

  async fetchManifest() {
    let r;
    try {
      r = await this.fetch(`${this.base}/v1/manifest`, { method: 'GET' });
    } catch {
      throw new HaystashError({ code: 'network', message: 'could not reach the server' });
    }
    if (!r.ok) throw new HaystashError({ code: `http_${r.status}`, message: 'could not fetch the list of locked columns', status: r.status });
    this.wasm.applyManifest(await r.text());
    await this.storage.set(this.keys.manifest, this.wasm.manifestState());
  }

  /** Write Sealed and Waiting cells back as Device cells, in the background (§2.5). */
  settle(table, rows, plan) {
    (async () => {
      const pk = await this.primaryKey(table);
      if (!pk) return;
      const entries = plan
        .filter(s => rows[s.row]?.[pk] != null)
        .map(s => ({ pk: rows[s.row][pk], set: s.set }));
      if (!entries.length) return;
      await this.send('POST', `${this.base}/v1/settle/${encodeURIComponent(table)}`, this.writeHeaders(), entries);
    })().catch(() => {}); // best-effort: a failed settle never fails the read
  }

  async primaryKey(table) {
    if (!this.pks.has(table)) {
      const r = await this.send('GET', `${this.base}/v1/schema`, this.headers());
      if (r.status !== 200) return null;
      for (const [name, t] of Object.entries(r.json?.tables ?? {})) this.pks.set(name, t?.pk ?? null);
    }
    return this.pks.get(table) ?? null;
  }
}

class Auth {
  constructor(wasm, storage, keys) {
    this.wasm = wasm;
    this.storage = storage;
    this.keys = keys;
    this.listeners = new Set();
    this.attempt = 0; // bumped by every sign-in and sign-out, to stop an older approval wait
  }

  /** The signed-in user, `{ id, email }`, or null. */
  get user() { return JSON.parse(this.wasm.user()); }

  /** Calls `fn(user | null)` whenever the user signs in or out. Returns an unsubscribe function. */
  onChange(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  emit() {
    const user = this.user;
    for (const fn of this.listeners) {
      try { fn(user); } catch { /* a listener's error is its own */ }
    }
  }

  async enrolled(r) {
    await this.storage.set(this.keys.device(r.user.email), JSON.stringify(r.creds));
    this.emit();
    return r.user;
  }

  async signUp({ email, password, name }) {
    this.attempt++;
    const r = await call(this.wasm, 'signUp', email, password, name ?? String(email).split('@')[0]);
    const user = await this.enrolled(r);
    return { user, recoveryCode: r.recoveryCode };
  }

  async signIn({ email, password }) {
    const attempt = ++this.attempt;
    const creds = await this.storage.get(this.keys.device(String(email).trim().toLowerCase()));
    const r = await call(this.wasm, 'signIn', email, password, creds ?? '');
    if (r.status === 'signed_in') {
      const user = await this.enrolled(r);
      return r.recoveryCode ? { status: 'signed_in', user, recoveryCode: r.recoveryCode } : { status: 'signed_in', user };
    }
    this.emit();
    return {
      status: 'new_device',
      user: r.user,
      recover: async recoveryCode => this.enrolled(await call(this.wasm, 'recover', recoveryCode)),
      requestApproval: async () => {
        const code = await call(this.wasm, 'requestApproval');
        const done = (async () => {
          for (;;) {
            await sleep(APPROVAL_POLL_MS);
            if (attempt !== this.attempt) throw new HaystashError({ code: 'cancelled', message: 'another sign-in started on this device' });
            const enrolled = await call(this.wasm, 'pollApproval');
            if (enrolled) return this.enrolled(enrolled);
          }
        })();
        done.catch(() => {}); // the app may not wait on it
        return { code, done };
      },
    };
  }

  /** Forget the keys on this device and end the session. The device stays enrolled. */
  async signOut() {
    this.attempt++;
    try {
      await call(this.wasm, 'signOut');
    } finally {
      this.emit();
    }
  }

  /** Devices waiting for approval: `{ id, name, created }`. */
  pendingDevices() { return call(this.wasm, 'pendingDevices'); }

  /** Approve a waiting device with the code it shows. */
  async approveDevice(id, code) { await call(this.wasm, 'approveDevice', id, code); }

  /** A new recovery code; the old one stops working. Show it to the user once. */
  newRecoveryCode(password) { return call(this.wasm, 'newRecoveryCode', password); }
}

/**
 * Connect to a Haystash DB server. Fetches and checks the list of locked columns first, and
 * rejects (with a HaystashError) if it breaks a rule: then nothing is ever sent or read.
 */
export async function createClient(url, options = {}) {
  await loadWasm();
  const base = String(url).replace(/\/+$/, '');
  const fetch = options.fetch ?? globalThis.fetch.bind(globalThis);
  const storage = options.storage ?? defaultStorage();
  const prefix = `haystash-db/v1/${base}/`;
  const keys = { manifest: `${prefix}manifest`, device: email => `${prefix}device/${email}` };
  const state = await storage.get(keys.manifest);
  let wasm;
  try {
    wasm = new DbClient(
      base, transport(fetch), sleep, state ?? '', options.gateKey ?? undefined,
      JSON.stringify(options.pinned ?? []), options.deviceName ?? (isNode ? 'Node.js' : 'Web browser'),
    );
  } catch (e) {
    throw new HaystashError(errorOf(e));
  }
  const conn = new DeviceConnection(base, fetch, wasm, storage, keys);
  try {
    await conn.refresh();
  } catch (e) {
    throw new HaystashError(errorOf(e));
  }
  return {
    auth: new Auth(wasm, storage, keys),
    from: table => new Query(conn, table),
  };
}

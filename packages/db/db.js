// @haystash/db: the device client (SPEC §8). The Rust client compiled to WebAssembly (./pkg)
// holds the account and the manifest, decides which values to encrypt, encrypts and opens
// them, and checks every manifest. This file supplies fetch, storage and the query builder.

import init, { DbClient } from './pkg/haystash_db_wasm.js';
import {
  Connection, HaystashError, Query, createServiceClient, errorOf, fail, isLocked, normalizeUrl, ok,
} from './server.js';
import { browserStorage, defaultStorage, memoryStorage } from './storage.js';

export { HaystashError, createServiceClient, isLocked, browserStorage, memoryStorage };

const isNode = typeof process !== 'undefined' && !!process.versions?.node && typeof window === 'undefined';
const isBrowser = typeof indexedDB !== 'undefined';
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

/** A missing argument is a programming mistake: it throws. */
function need(args, ...names) {
  for (const n of names) {
    if (typeof args?.[n] !== 'string') throw new TypeError(`${n} is required`);
  }
}

/**
 * This device's two records for one server: the manifest state, and one account record
 * `{ devices: { [email]: factors }, session: { email, token } | null }`, so no email appears
 * in a key name. Storage failures become coded errors.
 */
class Store {
  constructor(storage, base) {
    this.storage = storage;
    this.manifestKey = `haystash-db/v1/${base}/manifest`;
    this.accountKey = `haystash-db/v1/${base}/account`;
    this.queue = Promise.resolve();
  }

  async use(op) {
    try {
      return await op();
    } catch (e) {
      if (typeof e?.code === 'string') throw new HaystashError(errorOf(e));
      throw new HaystashError({ code: 'storage_failed', message: 'this device could not use its storage' });
    }
  }

  manifest() { return this.use(() => this.storage.get(this.manifestKey)); }
  saveManifest(json) { return this.use(() => this.storage.set(this.manifestKey, json)); }

  async account() {
    const raw = await this.use(() => this.storage.get(this.accountKey));
    if (raw === null) return { devices: {}, session: null };
    try {
      const a = JSON.parse(raw);
      return { devices: a.devices ?? {}, session: a.session ?? null };
    } catch {
      throw new HaystashError({ code: 'storage_unreadable', message: 'a value this device stored can no longer be read' });
    }
  }

  /** Read, change and write the account record, one change at a time. */
  updateAccount(change) {
    const next = this.queue.then(async () => {
      const a = await this.account();
      change(a);
      await this.use(() => this.storage.set(this.accountKey, JSON.stringify(a)));
    });
    this.queue = next.catch(() => {});
    return next;
  }
}

class DeviceConnection extends Connection {
  constructor(base, fetch, wasm, store) {
    super(base, fetch);
    this.wasm = wasm;
    this.store = store;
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
    // Pair each cell with a private copy of its own row now, before the app can reorder `data`.
    if (settle.length) this.settle(table, settle.map(s => ({ row: { ...opened[s.row] }, set: s.set })));
    return opened;
  }

  /** Before a response is used: a newer manifest is fetched and checked first (§3.2). A
   * refresh that was already in flight may predate the server's change, so check again. */
  async observe(header) {
    if (header === null || !this.wasm.isStale(header)) return;
    await this.refresh();
    if (this.wasm.isStale(header)) await this.refresh();
    if (this.wasm.isStale(header)) {
      throw new HaystashError({ code: 'manifest_refresh_failed', message: 'the server reports a newer list of locked columns than it sends' });
    }
  }

  async catchUp(header) {
    if (header !== null && this.wasm.isStale(header)) await this.observe(header);
    else await this.refresh();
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
    await this.store.saveManifest(this.wasm.manifestState());
  }

  /** Write Sealed and Waiting cells back as Device cells, in the background (§2.5). */
  settle(table, plan) {
    (async () => {
      this.check();
      const pk = await this.primaryKey(table);
      if (!pk) return;
      const entries = plan.filter(p => p.row[pk] != null).map(p => ({ pk: p.row[pk], set: p.set }));
      if (!entries.length) return;
      this.check();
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
  constructor(wasm, store, persist) {
    this.wasm = wasm;
    this.store = store;
    this.persist = persist;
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

  /** This device is enrolled: keep its factors (and, with persistSession, the session). */
  async enrolled(r) {
    const token = this.wasm.session();
    this.emit();
    await this.store.updateAccount(a => {
      a.devices[r.user.email] = r.creds;
      a.session = this.persist ? { email: r.user.email, token } : null;
    });
    return r.user;
  }

  forget() { return this.store.updateAccount(a => { a.session = null; }); }

  async signUp(args) {
    need(args, 'email', 'password');
    this.attempt++;
    try {
      const r = await call(this.wasm, 'signUp', args.email, args.password, args.name ?? args.email.split('@')[0]);
      return ok({ user: await this.enrolled(r), recoveryCode: r.recoveryCode });
    } catch (e) {
      return fail(e);
    }
  }

  async signIn(args) {
    need(args, 'email', 'password');
    const attempt = ++this.attempt;
    let r;
    try {
      const creds = (await this.store.account()).devices[args.email.trim().toLowerCase()];
      r = await call(this.wasm, 'signIn', args.email, args.password, creds ? JSON.stringify(creds) : '');
      if (r.status === 'signed_in') {
        const user = await this.enrolled(r);
        return ok(r.recoveryCode ? { status: 'signed_in', user, recoveryCode: r.recoveryCode } : { status: 'signed_in', user });
      }
    } catch (e) {
      return fail(e);
    }
    this.emit();
    return ok({
      status: 'new_device',
      user: r.user,
      recover: async recoveryCode => {
        if (typeof recoveryCode !== 'string') throw new TypeError('recoveryCode is required');
        try {
          return ok({ user: await this.enrolled(await call(this.wasm, 'recover', recoveryCode)) });
        } catch (e) {
          return fail(e);
        }
      },
      requestApproval: async () => {
        let code;
        try {
          code = await call(this.wasm, 'requestApproval');
        } catch (e) {
          return fail(e);
        }
        const done = (async () => {
          try {
            for (;;) {
              await sleep(APPROVAL_POLL_MS);
              if (attempt !== this.attempt) throw new HaystashError({ code: 'cancelled', message: 'another sign-in started on this device' });
              const enrolled = await call(this.wasm, 'pollApproval');
              if (enrolled) return ok({ user: await this.enrolled(enrolled) });
            }
          } catch (e) {
            return fail(e);
          }
        })();
        return ok({ code, done });
      },
    });
  }

  /**
   * With persistSession: sign in again with the stored session, no password. `createClient`
   * does this itself; call it again if that failed for a network reason. A refused session is
   * deleted. `data` is `{ user }`, or null when there is no stored session.
   */
  async resume() {
    try {
      this.wasm.check();
      if (!this.persist) return ok(null);
      const { devices, session } = await this.store.account();
      if (!session) return ok(null);
      const creds = devices[session.email];
      if (!creds) {
        await this.forget();
        return ok(null);
      }
      const r = await call(this.wasm, 'resume', session.email, session.token, JSON.stringify(creds));
      this.emit();
      return ok({ user: r.user });
    } catch (e) {
      if (e?.code === 'session_refused') await this.forget().catch(() => {});
      return fail(e);
    }
  }

  /** Forget the keys on this device and end the session. The device stays enrolled. */
  async signOut() {
    this.attempt++;
    let error = null;
    try {
      await call(this.wasm, 'signOut');
    } catch (e) {
      error = e;
    }
    try {
      await this.forget();
    } catch (e) {
      error ??= e;
    }
    this.emit();
    return error ? fail(error) : ok(null);
  }

  /** Devices waiting for approval: `{ id, name, created }`. */
  async pendingDevices() {
    try {
      return ok(await call(this.wasm, 'pendingDevices'));
    } catch (e) {
      return fail(e);
    }
  }

  /** Approve a waiting device with the code it shows. */
  async approveDevice(id, code) {
    if (typeof id !== 'string' || typeof code !== 'string') throw new TypeError('id and code are required');
    try {
      await call(this.wasm, 'approveDevice', id, code);
      return ok(null);
    } catch (e) {
      return fail(e);
    }
  }

  /** A new recovery code; the old one stops working. Show it to the user once. */
  async newRecoveryCode(password) {
    if (typeof password !== 'string') throw new TypeError('password is required');
    try {
      return ok({ recoveryCode: await call(this.wasm, 'newRecoveryCode', password) });
    } catch (e) {
      return fail(e);
    }
  }
}

/**
 * Connect to a Haystash DB server. Fetches and checks the list of locked columns first, and
 * rejects (with a HaystashError) if it breaks a rule: then nothing is ever sent or read. Also
 * rejects with `storage_unreadable` if this device's stored state is there but cannot be read.
 */
export async function createClient(url, options = {}) {
  await loadWasm();
  const base = normalizeUrl(url);
  const fetch = options.fetch ?? globalThis.fetch.bind(globalThis);
  const store = new Store(options.storage ?? defaultStorage(), base);
  const persist = options.persistSession ?? isBrowser;
  let wasm, conn;
  try {
    const state = await store.manifest();
    await store.account(); // refuse to start on an unreadable record, as for the manifest state
    wasm = new DbClient(
      base, transport(fetch), sleep, state ?? '', options.gateKey ?? undefined,
      JSON.stringify(options.pinned ?? []), options.deviceName ?? (isBrowser ? 'Web browser' : 'Node.js'),
    );
    conn = new DeviceConnection(base, fetch, wasm, store);
    await conn.refresh();
  } catch (e) {
    throw new HaystashError(errorOf(e));
  }
  const auth = new Auth(wasm, store, persist);
  await auth.resume();
  return {
    auth,
    from: table => new Query(conn, table),
  };
}

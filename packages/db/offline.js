// @haystash/db: offline tables (SPEC §8, "Offline tables"). A user's rows of the tables named in
// `createClient(url, { offline: { tables } })` are kept on the device, read and written there
// at once, and synced with the server: the outbox is pushed in order, then each table is pulled
// from its cursor. The WebAssembly client seals every local record under the device storage
// key, turns locked values into cells (Device cells while the keys are open, Offline cells
// when they are not), and opens them; this file stores and moves the sealed bytes, keeps the
// outbox, and runs the sync loop. No cryptography here.

import { HaystashError, errorOf, ok } from './server.js';
import { defaultLocalStore, memoryLocalStore } from './storage.js';

/** Pull every 45 s, give or take a fifth (SPEC §6.4.5). */
const POLL_MS = 45_000;
const PAGE = 500;
const MAX_BACKOFF_MS = 5 * 60_000;
/** A write sent this long ago is not sent again (the server keeps outcomes 30 days). */
const OP_TTL_MS = 29 * 24 * 3600_000;
const enc = encodeURIComponent;
const sleep = ms => new Promise(r => setTimeout(r, ms));
const jitter = ms => Math.round(ms * (0.8 + Math.random() * 0.4));

const local = (code, message) => new HaystashError({ code, message });

/** Another sign-in, a sign-out or a wipe came while an operation was on its way: it stops. */
class Aborted extends Error {}

/** Call the WebAssembly client; its errors become HaystashErrors. */
function rust(fn) {
  try {
    return fn();
  } catch (e) {
    throw new HaystashError(errorOf(e));
  }
}

/**
 * The `offline` option: `{ tables, store?, pollMs?, stream? }`. A bad one throws. `storage` is
 * the client's: the device storage key lives there, so a local copy that survives a reload
 * needs a storage that does too. With `memoryStorage()` the local copy defaults to memory, and
 * an IndexedDB one is refused (each reload would find records it cannot read, pending writes
 * among them).
 */
export function offlineOptions(o, storage) {
  if (o === undefined) return null;
  const tables = o?.tables;
  if (!Array.isArray(tables) || !tables.length || tables.some(t => typeof t !== 'string' || !t || /[/?#,]/.test(t))) {
    throw new TypeError('offline.tables must be a non-empty list of table names');
  }
  if (o.store !== undefined && typeof o.store?.open !== 'function') throw new TypeError('offline.store must be a local store adapter ({ open(ns) })');
  if (o.pollMs !== undefined && !(Number.isInteger(o.pollMs) && o.pollMs >= 100)) throw new TypeError('offline.pollMs must be a whole number of milliseconds, at least 100');
  if (storage?.ephemeral === true && o.store?.persistent === true) {
    throw new TypeError('offline.store keeps the local copy across reloads, but storage (which keeps its key) does not: use memoryLocalStore(), or a storage that persists');
  }
  const store = o.store ?? (storage?.ephemeral === true ? memoryLocalStore() : defaultLocalStore());
  return { tables: [...new Set(tables)], store, pollMs: o.pollMs ?? POLL_MS, stream: o.stream !== false };
}

/** Is `v` what a locked value reads as while the keys are closed? Only in a locked column:
 * the same object in an ordinary jsonb column is data. */
const isPlaceholder = v => v !== null && typeof v === 'object' && !Array.isArray(v) && v.locked === true && Object.keys(v).length === 1;

/** Compare for `order`: nulls (and `hidden` values: locked, not open) last, numbers as numbers,
 * strings by code unit (which may differ from Postgres collation). */
function compare(a, b, hidden = [false, false]) {
  const none = (v, h) => v === null || v === undefined || h;
  const [na, nb] = [none(a, hidden[0]), none(b, hidden[1])];
  if (na || nb) return na - nb;
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  if (typeof a === 'boolean' && typeof b === 'boolean') return a - b;
  const x = typeof a === 'string' ? a : JSON.stringify(a);
  const y = typeof b === 'string' ? b : JSON.stringify(b);
  return x < y ? -1 : x > y ? 1 : 0;
}

const OPS = ['eq', 'neq', 'gt', 'gte', 'lt', 'lte', 'in'];
const same = (a, b) => a === b || JSON.stringify(a) === JSON.stringify(b);

/** Does `row` match `where`: a function, or `{ column: value | { eq, neq, gt, gte, lt, lte, in } }`?
 * A locked value that is not open (`hidden(col, v)`) matches nothing. */
function matches(row, where, hidden) {
  if (typeof where === 'function') return !!where(row);
  for (const [col, cond] of Object.entries(where)) {
    const v = row[col];
    if (hidden(col, v)) return false;
    const ops = cond !== null && typeof cond === 'object' && !Array.isArray(cond) && Object.keys(cond).length && Object.keys(cond).every(k => OPS.includes(k));
    if (!ops) {
      if (!same(v ?? null, cond)) return false;
      continue;
    }
    for (const [op, x] of Object.entries(cond)) {
      const c = v === null || v === undefined ? null : compare(v, x);
      const ok = op === 'eq' ? same(v ?? null, x)
        : op === 'neq' ? !same(v ?? null, x)
          : op === 'in' ? Array.isArray(x) && x.some(y => same(v ?? null, y))
            : c !== null && (op === 'gt' ? c > 0 : op === 'gte' ? c >= 0 : op === 'lt' ? c < 0 : c <= 0);
      if (!ok) return false;
    }
  }
  return true;
}

/** `search`: `'text'` (any column but the key and `owner`) or `{ column: 'text' }` (each of
 * them), case-insensitive. */
function found(row, search, skip, hidden) {
  const has = (col, v, text) => v !== null && v !== undefined && !hidden(col, v)
    && (typeof v === 'string' ? v : JSON.stringify(v)).toLowerCase().includes(String(text).toLowerCase());
  if (typeof search === 'string') return Object.entries(row).some(([col, v]) => !skip.includes(col) && has(col, v, search));
  return Object.entries(search).every(([col, text]) => has(col, row[col], text));
}

/** `order`: `'col'`, `['col', 'desc']` or `[['a', 'desc'], ['b', 'asc']]`. */
function orders(order) {
  if (typeof order === 'string') return [[order, 'asc']];
  if (Array.isArray(order) && typeof order[0] === 'string') return [[order[0], order[1] ?? 'asc']];
  if (Array.isArray(order)) return order.map(o => (typeof o === 'string' ? [o, 'asc'] : [o[0], o[1] ?? 'asc']));
  throw new TypeError("order must be 'column', ['column', 'asc' | 'desc'] or a list of those");
}

/** A local query over `rows` (opened): where, search, order, offset, limit. `locked`: the
 * table's manifest columns, where `{ locked: true }` stands for a value that is not open. */
export function query(rows, { where, search, order, limit, offset } = {}, pk = 'id', locked = []) {
  const hidden = (col, v) => locked.includes(col) && isPlaceholder(v);
  let out = rows;
  if (where) out = out.filter(r => matches(r, where, hidden));
  if (search) out = out.filter(r => found(r, search, [pk, 'owner'], hidden));
  if (order) {
    const by = orders(order);
    out = [...out].sort((a, b) => {
      for (const [col, dir] of by) {
        const c = compare(a[col], b[col], [hidden(col, a[col]), hidden(col, b[col])]);
        if (c) return dir === 'desc' ? -c : c;
      }
      return 0;
    });
  }
  if (offset) out = out.slice(offset);
  if (limit !== undefined) out = out.slice(0, limit);
  return structuredClone(out);
}

/** An operation of the outbox as the app sees it in an `error` event: no values. */
const shown = op => ({ id: op.id, table: op.table, kind: op.kind, pk: op.pk });

/** Codes after which a write is kept and tried again later (SPEC §6.4.4). */
const RETRY = new Set(['busy', 'gate_unavailable', 'rate_limited', 'network']);
const retryable = e => e.code === 'network' || e.status >= 500 || e.status === 429 || RETRY.has(e.code);
/** Codes after which syncing stops and everything is kept. */
const stops = e => e.status === 401 || e.code === 'account_not_active';

function answerError(r) {
  return new HaystashError({
    code: typeof r.json?.error === 'string' ? r.json.error : `http_${r.status}`,
    message: typeof r.json?.message === 'string' ? r.json.message : `the server answered ${r.status}`,
    status: r.status,
  });
}

/** One offline table on this device: the server's rows (`base`, as the server sent them) and
 * what the app sees (the base with the pending outbox on top, locked values opened). */
class Table {
  constructor(sync, name) {
    this.sync = sync;
    this.name = name;
    this.base = new Map();   // pk → row as the server sent it
    this.opened = new Map(); // pk → { raw, row } (the base row opened)
    this.values = new Map(); // op key → { raw, values } (an operation's values opened)
    this.queued = false;
  }

  /** Forget opened values (the keys opened or closed). */
  forget() {
    this.opened.clear();
    this.values.clear();
  }

  /** The rows the app sees, in primary key order. Rows whose cells do not open are left out. */
  view() {
    const { sync, name } = this;
    const rows = new Map();
    for (const [pk, row] of this.base) {
      const raw = JSON.stringify(row);
      let hit = this.opened.get(pk);
      if (hit?.raw !== raw) {
        try {
          hit = { raw, row: sync.openRow(name, row, false).row };
        } catch {
          hit = { raw, row: null };
        }
        this.opened.set(pk, hit);
      }
      if (hit.row) rows.set(pk, hit.row);
    }
    for (const op of sync.outbox) {
      if (op.table !== name) continue;
      if (op.kind === 'delete') {
        rows.delete(op.pk);
        continue;
      }
      const raw = JSON.stringify(op.values);
      let hit = this.values.get(op.key);
      if (hit?.raw !== raw) {
        try {
          hit = { raw, values: sync.openRow(name, { owner: sync.user, ...op.values }, false).row };
          if (!Object.hasOwn(op.values, 'owner')) delete hit.values.owner;
        } catch {
          hit = { raw, values: null };
        }
        this.values.set(op.key, hit);
      }
      if (!hit.values) continue;
      const was = rows.get(op.pk);
      if (op.kind === 'insert') rows.set(op.pk, { ...(was ?? { owner: sync.user }), ...hit.values });
      else if (was) rows.set(op.pk, { ...was, ...hit.values });
    }
    return [...rows.keys()].sort().map(k => rows.get(k));
  }

  /** Tell subscribers, once per turn of the event loop. */
  changed() {
    if (this.queued) return;
    this.queued = true;
    queueMicrotask(() => {
      this.queued = false;
      if (this.sync.tables.get(this.name) !== this) return; // closed meanwhile
      const subs = this.sync.subs.get(this.name) ?? new Set();
      if (!subs.size && !this.sync.listeners.change.size) return;
      let rows;
      try { rows = this.view(); } catch { return; }
      for (const s of subs) {
        try { s.fn(this.sync.run(this.name, rows, s.query)); } catch { /* a subscriber's error is its own */ }
      }
      this.sync.emit('change', { table: this.name });
    });
  }
}

/**
 * The sync engine (`db.sync`) and the local copy behind `db.local(table)`. One per client.
 * Lifecycle work (open, close, wipe) and sync rounds run one at a time (`serial`); local writes
 * do not wait for them. Every async step checks `gen`: a wipe, a sign-out or another user
 * stops what was on its way before it writes anything.
 */
export class Sync {
  constructor({ base, wasm, conn, auth, store, persist, options, fetch }) {
    this.base = base;
    this.wasm = wasm;
    this.conn = conn;
    this.auth = auth;
    this.store = store; // the client's Store (factors, session): the storage key is kept there
    this.persist = persist;
    this.options = options;
    this.rawFetch = fetch;
    this.adapter = options.store;
    this.names = options.tables;
    this.listeners = { status: new Set(), change: new Set(), error: new Set() };
    /** Subscriptions by table name: they outlive a sign-out or a switch of user. */
    this.subs = new Map();
    this.unheard = [];
    /** `table|pk` of rows the server returned to a write this round (see `pull`). */
    this.fresh = new Set();
    /** Lists collecting writes appended while `load` reads the outbox. */
    this.adding = new Set();
    this.user = null;
    this.db = null;
    this.gen = 0;
    this.tables = new Map();
    this.outbox = [];
    this.schema = null;
    this.schemaFetched = false;
    this.leader = false;
    this.online = true;
    this.syncing = false;
    this.lastSynced = null;
    this.stopped = null;
    this.failures = 0;
    this.chain = Promise.resolve();
    this.running = null;
    this.again = false;
    this.timer = null;
    this.pollTimer = null;
    this.closed = false;
    this.seq = 0;
    this.lastTime = 0;
    this.tab = Math.random().toString(36).slice(2, 8);
    this.cleanup = [];
  }

  // ---- public: db.sync ----

  /** `{ online, syncing, pending, lastSynced, keysOpen, stopped, user }`. */
  get status() {
    return {
      online: this.online,
      syncing: this.syncing,
      pending: this.outbox.length,
      lastSynced: this.lastSynced,
      keysOpen: this.user !== null && this.wasm.localKeysOpen(),
      stopped: this.stopped,
      user: this.user,
    };
  }

  /** `on('status' | 'change' | 'error', fn)`; returns a function that stops it. */
  on(event, fn) {
    const set = this.listeners[event];
    if (!set) throw new TypeError("sync.on: 'status', 'change' or 'error'");
    set.add(fn);
    // Errors from before the first listener (at start: a lost storage key, a dropped write)
    // are kept and told to it.
    if (event === 'error' && this.unheard.length) {
      const held = this.unheard;
      this.unheard = [];
      for (const e of held) {
        try { fn(e); } catch { /* a listener's error is its own */ }
      }
    }
    return () => set.delete(fn);
  }

  emit(event, value) {
    if (event === 'error' && !this.listeners.error.size) {
      if (this.unheard.length < 100) this.unheard.push(value);
      return;
    }
    for (const fn of this.listeners[event]) {
      try { fn(value); } catch { /* a listener's error is its own */ }
    }
  }

  emitStatus() { this.emit('status', this.status); }

  /** Sync now: resolves to `{ data: status, error }` once a whole round has run. */
  async now() {
    const error = await this.round();
    return error ? { data: this.status, error: errorOf(error) } : ok(this.status);
  }

  // ---- lifecycle ----

  /** Run `fn` after every lifecycle step and sync round before it. */
  serial(fn) {
    const next = this.chain.then(fn, fn);
    this.chain = next.catch(() => {});
    return next;
  }

  check(gen) {
    if (gen !== this.gen || this.closed) throw new Aborted();
  }

  /** `check`, and still the tab that syncs (another may have taken the lock over). */
  syncCheck(gen) {
    this.check(gen);
    if (!this.leader) throw new Aborted();
  }

  /** At `createClient`: open the local copy of the signed-in user, or (offline, strict) of the
   * user of the stored session, and start syncing. */
  async start() {
    if (typeof globalThis.navigator?.storage?.persist === 'function') {
      globalThis.navigator.storage.persist().catch(() => {});
    }
    const on = (target, event, fn) => {
      if (typeof target?.addEventListener !== 'function') return;
      target.addEventListener(event, fn);
      this.cleanup.push(() => target.removeEventListener(event, fn));
    };
    on(globalThis, 'online', () => { this.online = true; this.kick(); });
    on(globalThis, 'offline', () => { this.online = false; this.emitStatus(); });
    on(globalThis, 'focus', () => this.kick());
    on(globalThis.document, 'visibilitychange', () => {
      if (globalThis.document.visibilityState === 'visible') { this.kick(); this.takeOver(); }
    });
    this.cleanup.push(this.auth.onChange(user => { this.serial(() => this.userChanged(user)).catch(() => {}); }));
    const user = this.auth.user?.id ?? await this.storedUser();
    await this.serial(async () => {
      if (user) await this.open(user);
      if (this.auth.user && this.auth.user.id === user) {
        await this.ensureSchema(this.gen).catch(() => {});
        this.reopen();
        this.stream();
      }
    });
    this.poll();
    this.kick();
  }

  /** The user of the stored session (persistSession), if any: whose copy opens offline. */
  async storedUser() {
    if (!this.persist) return null;
    try {
      const a = await this.store.account();
      return (a.session && a.devices[a.session.email]?.user_id) || null;
    } catch {
      return null;
    }
  }

  keyName(user) { return `haystash-db/v1/${this.base}/local/${user}`; }
  ns(user) { return `${this.base}|${user}`; }

  /** Open `user`'s local copy (closing another one, kept as it is). */
  async open(user) {
    if (this.user === user) return;
    await this.shut();
    const gen = ++this.gen;
    const db = this.adapter.open(this.ns(user));
    await this.storageKey(user, db);
    this.check(gen);
    this.user = user;
    this.db = db;
    this.tables = new Map(this.names.map(t => [t, new Table(this, t)]));
    await this.load(gen);
    await this.saveBox(gen);
    this.tabs(gen);
    for (const t of this.tables.values()) t.changed();
    this.emitStatus();
  }

  /**
   * Open the device storage key of `user` in Rust, making one if none is stored. Made under a
   * Web Lock for this server and user and read again inside it, so two tabs opening at once
   * end with the same key. Records sealed under a key this device no longer has cannot be
   * read: they are wiped, and pending writes among them are reported first.
   */
  async storageKey(user, db) {
    const name = this.keyName(user);
    const get = () => this.store.use(() => this.store.storage.get(name));
    const stored = await get();
    if (stored !== null) {
      rust(() => this.wasm.localOpen(user, stored));
      return;
    }
    const make = async () => {
      const again = await get();
      if (again !== null) {
        rust(() => this.wasm.localOpen(user, again));
        return;
      }
      const lost = (await db.list('outbox')).length;
      if (lost) {
        this.emit('error', {
          op: null,
          code: 'storage_key_lost',
          message: `this device lost the key of its local copy: ${lost} local write(s) that never reached the server cannot be read and are deleted`,
          status: 0,
        });
      }
      await db.wipe();
      const fresh = rust(() => this.wasm.localOpen(user, undefined));
      await this.store.use(() => this.store.storage.set(name, fresh));
    };
    const locks = globalThis.navigator?.locks;
    if (typeof locks?.request === 'function') await locks.request(`haystash-db/local-key|${this.base}|${user}`, make);
    else await make();
  }

  /** Read the outbox, the schema and every table's rows from the local store. */
  async load(gen) {
    // Writes appended while this reads are kept: the list may have been read before they were.
    const added = [];
    this.adding.add(added);
    let records;
    let meta;
    try {
      records = await this.db.list('outbox');
      meta = await this.meta('box');
      this.check(gen);
    } catch (e) {
      this.adding.delete(added);
      throw e;
    }
    this.adding.delete(added);
    if (meta && !this.wasm.localKeysOpen()) {
      try { this.wasm.localUseBoxRecord(meta); } catch { /* unreadable: locked writes wait for an unlock */ }
    }
    this.outbox = [];
    const unreadable = [];
    for (const [key, bytes] of records) {
      const op = this.unseal('outbox', key, bytes);
      if (op) this.outbox.push(op);
      else unreadable.push({ store: 'outbox', key, delete: true });
    }
    const listed = new Set(this.outbox.map(o => o.key));
    this.outbox.push(...added.filter(o => !listed.has(o.key)));
    this.outbox.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    if (unreadable.length) {
      await this.write(gen, unreadable);
      for (const _ of unreadable) this.emit('error', { op: null, code: 'storage_unreadable', message: 'a local write could not be read back and was dropped', status: 0 });
    }
    const last = this.outbox.at(-1)?.key;
    if (last) this.lastTime = Math.max(this.lastTime, Number(last.split('.')[0]) || 0);
    this.schema = await this.metaJson('schema');
    for (const t of this.tables.values()) await this.loadRows(gen, t);
  }

  async loadRows(gen, t) {
    const rows = await this.db.list(`row:${t.name}`);
    this.check(gen);
    t.base.clear();
    const lost = [];
    for (const [key, bytes] of rows) {
      const row = this.unseal(`row:${t.name}`, key, bytes);
      if (row) t.base.set(key, row);
      else lost.push({ store: `row:${t.name}`, key, delete: true });
    }
    // A record that does not open is dropped, and the whole table pulled again.
    if (lost.length) await this.write(gen, [...lost, { store: 'meta', key: `cursor:${t.name}`, delete: true }]);
  }

  /** While the keys are open: keep the user's box public key (from their own root) for writes
   * made later with the keys closed. */
  async saveBox(gen) {
    const rec = rust(() => this.wasm.localBoxRecord());
    if (rec) await this.write(gen, [{ store: 'meta', key: 'box', value: rec }]);
  }

  /** The user signed in, or out, or the session ended. */
  async userChanged(user) {
    if (this.closed) return;
    if (user) {
      if (this.user !== user.id) await this.open(user.id);
      else await this.saveBox(this.gen);
      this.stopped = null;
      this.schemaFetched = false;
      this.reopen();
      this.stream();
      this.kick();
    } else {
      // Keys closed: locked values read as locked again; syncing waits for a sign-in.
      this.endStream();
      this.reopen();
    }
    this.emitStatus();
  }

  /** The keys opened or closed: every row is opened again (and Offline and Sealed cells
   * settled, now that they can be). */
  reopen() {
    for (const t of this.tables.values()) {
      t.forget();
      t.changed();
      this.settleRows(t.name, [...t.base.values()]);
    }
  }

  /** While the keys are open: settle the Sealed and Offline cells of `rows` (as the server sent
   * them), opened one row at a time so that one that does not open holds up no other. */
  settleRows(name, rows) {
    if (!rows.length || this.user === null || !this.wasm.localKeysOpen()) return;
    const entries = [];
    for (const row of rows) {
      try {
        entries.push(...this.openRow(name, row, true).settle);
      } catch {
        this.emit('error', { op: null, table: name, pk: String(row[this.pkOf(name)]), code: 'bad_cell', message: `${name}: a locked value of this row does not open with this user's keys`, status: 0 });
      }
    }
    if (entries.length) this.settle(name, entries);
  }

  /** Stop syncing and close the local copy (kept as it is). */
  async shut() {
    this.gen++;
    // Subscribers stop showing this user's rows; they carry over to the next copy opened.
    if (this.user !== null) {
      for (const subs of this.subs.values()) {
        for (const sub of subs) {
          try { sub.fn([]); } catch { /* the subscriber's own */ }
        }
      }
    }
    this.fresh.clear();
    this.endStream();
    this.releaseLock?.();
    this.releaseLock = null;
    this.lockAbort?.abort();
    this.channel?.close();
    this.channel = null;
    this.leader = false;
    this.user = null;
    this.db = null;
    this.outbox = [];
    this.tables = new Map();
    this.schema = null;
    this.schemaFetched = false;
    this.wasm.localClose();
  }

  /** Delete `user`'s local copy, outbox and storage key from this device (sign-out, a revoked
   * device). At once: what was on its way stops before it writes. */
  async wipe(user = this.user, { tell = true } = {}) {
    if (!user) return;
    if (tell) this.post({ type: 'signout', user });
    if (this.user === user) {
      await this.shut();
      this.emitStatus();
    }
    await this.adapter.open(this.ns(user)).wipe();
    await this.store.use(() => this.store.storage.delete(this.keyName(user)));
  }

  /** `signOut` (SPEC §8): refused while writes are pending, unless `discardPending`. */
  pendingRefusal({ discardPending } = {}) {
    if (!this.outbox.length || discardPending === true) return null;
    return local('pending_writes', `${this.outbox.length} local write(s) have not reached the server yet: sync first, or sign out with { discardPending: true } to drop them`);
  }

  /** The server said this device is revoked for `user`: its local copy goes. */
  revoked(user) {
    if (user) this.serial(() => this.wipe(user)).catch(() => {});
  }

  close() {
    this.closed = true;
    clearTimeout(this.timer);
    clearTimeout(this.pollTimer);
    for (const f of this.cleanup.splice(0)) f();
    return this.serial(() => this.shut());
  }

  // ---- records ----

  seal(store, key, value) {
    return rust(() => this.wasm.localSeal(store, key, JSON.stringify(value)));
  }

  unseal(store, key, bytes) {
    try {
      return JSON.parse(this.wasm.localUnseal(store, key, bytes));
    } catch {
      return null;
    }
  }

  async meta(key) {
    return this.db ? this.db.get('meta', key) : null;
  }

  async metaJson(key) {
    const bytes = await this.meta(key);
    return bytes ? this.unseal('meta', key, bytes) : null;
  }

  put(store, key, value) { return { store, key, value: this.seal(store, key, value) }; }

  /** Write `ops` in one transaction, unless something stopped this copy meanwhile. Checked and
   * issued in one turn, so a wipe issued later is applied after it. */
  write(gen, ops) {
    this.check(gen);
    return this.db.write(ops);
  }

  // ---- reading ----

  /** Open one row of `table` (as the server sent it, or written here): `{ row, settle }`. */
  openRow(table, row, settle) {
    const r = JSON.parse(rust(() => this.wasm.openLocal(table, JSON.stringify([row]), settle)));
    return { row: r.rows[0], settle: r.settle };
  }

  /** Settle cells opened from the local copy, in the background (§2.5). */
  settle(table, entries) {
    if (this.auth.user?.id === this.user) this.conn.settle(table, entries);
  }

  pkOf(table) { return this.schema?.[table]?.pk ?? 'id'; }

  /** The local copy is open: `gen`. */
  need() {
    if (!this.user) throw local('not_signed_in', 'no local copy is open: sign in first');
    return this.gen;
  }

  table(name) {
    const t = this.tables.get(name);
    if (!t) throw local('not_signed_in', 'no local copy is open: sign in first');
    return t;
  }

  /** Is `table` offline? Unknown (never synced) counts as yes. */
  assertOffline(name) {
    if (!this.names.includes(name)) throw local('not_offline', `${name} is not in the offline.tables option`);
    if (this.schema && this.schema[name]?.offline !== true) throw local('not_offline', `${name} is not an offline table on the server`);
  }

  /** A local query over `rows` of `name`. */
  run(name, rows, q) {
    let locked = [];
    try { locked = JSON.parse(this.wasm.manifestColumns(name)); } catch { /* stopped client */ }
    return query(rows, q, this.pkOf(name), locked);
  }

  async select(name, q) {
    await this.chain;
    this.need();
    return this.run(name, this.table(name).view(), q);
  }

  /** Subscriptions are kept by table name: one made before the local copy opens is told once it
   * does, and a sign-out or another user's sign-in tells it `[]` and then the new rows. */
  subscribe(name, fn, q = {}) {
    if (typeof fn !== 'function') throw new TypeError('subscribe needs a function');
    const sub = { fn, query: q };
    if (!this.subs.has(name)) this.subs.set(name, new Set());
    this.subs.get(name).add(sub);
    this.chain.then(() => {
      const t = this.tables.get(name);
      if (!t || !this.subs.get(name)?.has(sub)) return;
      try { fn(this.run(name, t.view(), q)); } catch { /* the subscriber's own */ }
    });
    return () => { this.subs.get(name)?.delete(sub); };
  }

  // ---- writing ----

  /** An outbox key: time, then a counter, then this tab, so keys sort in the order written. */
  newKey() {
    this.lastTime = Math.max(Date.now(), this.lastTime);
    return `${String(this.lastTime).padStart(15, '0')}.${String(this.seq++).padStart(9, '0')}.${this.tab}`;
  }

  newOp(table, kind, pk, values) {
    return {
      key: this.newKey(),
      id: crypto.randomUUID(),
      table,
      kind,
      pk,
      values,
      locked: JSON.parse(this.wasm.manifestColumns(table)),
      tried: false,
    };
  }

  /** Lock values for the local copy (cells for every locked column), after learning what other
   * tabs know of the manifest (best effort: offline it cannot be fetched). */
  async lock(table, rows) {
    await this.conn.ready().catch(() => {});
    return JSON.parse(rust(() => this.wasm.lockLocal(table, JSON.stringify(rows))));
  }

  /** Add `ops` to the outbox, in one transaction, then show and push them. */
  async append(gen, ops) {
    await this.write(gen, ops.map(op => this.put('outbox', op.key, op)));
    this.outbox.push(...ops);
    for (const list of this.adding) list.push(...ops);
    for (const name of new Set(ops.map(o => o.table))) this.tables.get(name)?.changed();
    this.post({ type: 'outbox' });
    this.emitStatus();
    this.kick(50);
  }

  viewRow(name, pk) {
    return structuredClone(this.table(name).view().find(r => String(r[this.pkOf(name)]) === pk) ?? null);
  }

  exists(name, pk) {
    return this.table(name).view().some(r => String(r[this.pkOf(name)]) === pk);
  }

  plain(values, what) {
    if (values === null || typeof values !== 'object' || Array.isArray(values)) throw new TypeError(`${what} must be an object of column values`);
    if (Object.keys(values).some(k => k.startsWith('_hs_'))) throw local('invalid_rows', 'columns starting with _hs_ are reserved');
  }

  /** `{ locked: true }` in a locked column is what a value reads as while the keys are closed:
   * written back, it would replace the real value. Refused. */
  noPlaceholders(name, rows) {
    const locked = JSON.parse(this.wasm.manifestColumns(name));
    for (const r of rows) {
      const col = locked.find(c => isPlaceholder(r[c]));
      if (col) throw local('invalid_value', `${name}.${col}: { locked: true } stands for a value that is not open; it cannot be written`);
    }
  }

  async insert(name, input) {
    const many = Array.isArray(input);
    const list = many ? input : [input];
    list.forEach(r => this.plain(r, 'a row'));
    await this.chain;
    const gen = this.need();
    const pk = this.pkOf(name);
    const rows = list.map(r => ({ ...r, [pk]: r[pk] ?? crypto.randomUUID() }));
    for (const r of rows) {
      if (typeof r[pk] !== 'string') throw local('invalid_rows', `${name}.${pk} must be a uuid string`);
      if (this.exists(name, r[pk])) throw local('conflict', `a row with this ${pk} exists already`);
    }
    if (new Set(rows.map(r => r[pk])).size !== rows.length) throw local('conflict', `two rows with one ${pk}`);
    this.noPlaceholders(name, rows);
    const locked = await this.lock(name, rows);
    this.check(gen);
    const ops = locked.map(v => this.newOp(name, 'insert', v[pk], v));
    await this.append(gen, ops);
    const out = ops.map(op => this.viewRow(name, op.pk));
    return many ? out : out[0];
  }

  async update(name, id, values) {
    if (typeof id !== 'string') throw new TypeError('update(id, values): id is the row\'s primary key');
    this.plain(values, 'values');
    await this.chain;
    const gen = this.need();
    const pk = this.pkOf(name);
    if (Object.hasOwn(values, pk) || Object.hasOwn(values, 'owner')) throw local('immutable_column', `${pk} and owner cannot be changed`);
    if (!this.exists(name, id)) throw local('not_found', 'no such row in the local copy');
    if (!Object.keys(values).length) return this.viewRow(name, id);
    this.noPlaceholders(name, [values]);
    const [locked] = await this.lock(name, [values]);
    this.check(gen);
    await this.append(gen, [this.newOp(name, 'update', id, locked)]);
    return this.viewRow(name, id);
  }

  async delete(name, id) {
    if (typeof id !== 'string') throw new TypeError('delete(id): id is the row\'s primary key');
    await this.chain;
    const gen = this.need();
    if (!this.exists(name, id)) throw local('not_found', 'no such row in the local copy');
    await this.append(gen, [this.newOp(name, 'delete', id, undefined)]);
    return null;
  }

  // ---- sync ----

  /** Ask for a sync round after `ms` (several asks become one). */
  kick(ms = 0) {
    if (this.closed) return;
    clearTimeout(this.timer);
    this.timer = setTimeout(() => { this.round().catch(() => {}); }, ms);
    this.timer.unref?.();
  }

  /** Every `pollMs` (with jitter): a round, which also covers writes made by direct SQL. */
  poll() {
    if (this.closed) return;
    clearTimeout(this.pollTimer);
    this.pollTimer = setTimeout(() => {
      // The tab that syncs says so even when it cannot reach the server, so no other takes over.
      if (this.leader) this.post({ type: 'beat' });
      this.kick();
      this.poll();
    }, jitter(this.options.pollMs));
    this.pollTimer.unref?.();
  }

  /** One sync round at a time; an ask during one runs another after it. Resolves to the error
   * that ended it, or null. */
  round() {
    if (this.running) {
      this.again = true;
      return this.running;
    }
    this.running = this.serial(async () => {
      let error = null;
      do {
        this.again = false;
        error = await this.once();
      } while (this.again && !error);
      return error;
    }).finally(() => { this.running = null; });
    return this.running;
  }

  /** Can this client sync now? Signed in as the local copy's user (resuming a stored session
   * first when there is one), not stopped, and the tab that leads. */
  async signedIn() {
    if (!this.auth.user && this.persist && this.user) {
      const r = await this.auth.resume();
      if (r.error?.code === 'network') this.online = false;
    }
    return this.auth.user?.id === this.user && this.user !== null;
  }

  async once() {
    const gen = this.gen;
    if (!this.user || !this.leader || this.closed) return null;
    try {
      if (!(await this.signedIn())) return null;
      this.syncCheck(gen);
      if (this.stopped) return null;
      this.syncing = true;
      this.emitStatus();
      await this.manifestStep(gen);
      await this.ensureSchema(gen);
      // A write to retry later does not hold the pull up; it is reported after it.
      let later = null;
      try {
        await this.push(gen);
      } catch (e) {
        if (!(e instanceof HaystashError) || !retryable(e) || e.code === 'network') throw e;
        later = e;
      }
      for (const name of this.names) await this.pull(gen, name);
      if (later) throw later;
      this.online = true;
      this.failures = 0;
      this.lastSynced = Date.now();
      this.post({ type: 'synced' });
      return null;
    } catch (e) {
      if (e instanceof Aborted) return null;
      const err = e instanceof HaystashError ? e : new HaystashError(errorOf(e));
      if (stops(err)) {
        this.stopped = err.status === 401 ? 'session_expired' : err.code;
        this.endStream();
      } else if (retryable(err)) {
        if (err.code === 'network') this.online = false;
        this.failures++;
        this.kick(Math.min(jitter(1000 * 2 ** Math.min(this.failures, 10)), MAX_BACKOFF_MS));
      }
      return err;
    } finally {
      this.fresh.clear();
      this.syncing = false;
      if (gen === this.gen) this.emitStatus();
    }
  }

  /**
   * Step 1 of a round (SPEC §8): fetch and check the manifest. A column of an offline table that
   * became locked has its pending values rewritten into cells before anything is pushed, and the
   * table's local copy is dropped and pulled again (it may hold that column readable).
   */
  async manifestStep(gen) {
    await this.conn.ready();
    await this.conn.refresh();
    this.syncCheck(gen);
    for (const name of this.names) {
      const states = JSON.parse(this.wasm.manifestStates(name));
      const cols = states.map(([c]) => c);
      const dropped = states.filter(([, st]) => st === 'dropped').map(([c]) => c);
      const writes = [];
      const rewritten = [];
      // Every pending value of a listed column that is not a cell yet becomes one, whatever
      // this device knew before; a value for a dropped column is taken out and reported.
      for (const op of this.outbox) {
        if (op.table !== name || !op.values) continue;
        const has = c => op.values[c] !== undefined && op.values[c] !== null;
        const gone = dropped.filter(has);
        const fresh = cols.filter(c => has(c) && !dropped.includes(c) && !op.locked.includes(c));
        if (!gone.length && !fresh.length) continue;
        for (const c of gone) {
          delete op.values[c];
          this.emit('error', { op: shown(op), code: 'column_dropped', message: `${name}.${c} was dropped: the value written for it is not sent`, status: 0 });
        }
        if (fresh.length) {
          const [cells] = await this.lock(name, [Object.fromEntries(fresh.map(c => [c, op.values[c]]))]);
          this.syncCheck(gen);
          Object.assign(op.values, cells);
        }
        op.locked = [...new Set([...op.locked, ...fresh])];
        writes.push(this.put('outbox', op.key, op));
        rewritten.push(op);
      }
      // A column newly listed: the local copy may hold it readable, so it is pulled again.
      const known = await this.metaJson(`locked:${name}`);
      this.syncCheck(gen);
      const added = known ? cols.filter(c => !known.includes(c)) : [];
      if (!known || added.length) writes.push(this.put('meta', `locked:${name}`, cols));
      if (added.length) writes.push({ store: `row:${name}`, clear: true }, { store: 'meta', key: `cursor:${name}`, delete: true });
      if (!writes.length) continue;
      await this.write(gen, writes);
      const t = this.tables.get(name);
      for (const op of rewritten) t?.values.delete(op.key);
      if (added.length) {
        t.base.clear();
        t.forget();
      }
      if (t && (added.length || rewritten.length)) t.changed();
    }
  }

  /** The server's schema, once per sign-in: each table's primary key, and whether it is offline. */
  async ensureSchema(gen) {
    if (this.schemaFetched) return;
    const r = await this.conn.send('GET', `${this.base}/v1/schema`, this.conn.headers());
    this.check(gen);
    if (r.status !== 200 || typeof r.json?.tables !== 'object' || r.json.tables === null) throw answerError(r);
    try { this.wasm.useSchema(JSON.stringify(r.json)); } catch { /* names no key */ }
    const schema = {};
    for (const name of this.names) {
      const t = r.json.tables[name];
      schema[name] = { pk: typeof t?.pk === 'string' ? t.pk : null, offline: t?.offline === true };
    }
    await this.write(gen, [this.put('meta', 'schema', schema)]);
    this.schema = schema;
    this.schemaFetched = true;
  }

  // ---- push ----

  /** Operations on one row, not yet sent, become one (SPEC §8): an update into the insert
   * before it, two updates into one, an insert and its delete into nothing. An operation once
   * sent is never merged: the server may have applied it under its id. */
  async coalesce(gen) {
    const out = [];
    const last = new Map();
    const gone = [];
    const changed = new Set();
    for (const op of this.outbox) {
      const k = `${op.table}\u0000${op.pk}`;
      const j = last.get(k);
      const prev = j === undefined ? null : out[j];
      if (!prev || prev.tried || op.tried || prev.kind === 'delete') {
        out.push(op);
        last.set(k, out.length - 1);
        continue;
      }
      if (op.kind === 'update') {
        prev.values = { ...prev.values, ...op.values };
        prev.locked = op.locked;
        changed.add(prev);
        gone.push(op);
      } else if (op.kind === 'delete' && prev.kind === 'insert') {
        out[j] = null;
        last.delete(k);
        changed.delete(prev);
        gone.push(prev, op);
      } else if (op.kind === 'delete') {
        out[j] = null;
        changed.delete(prev);
        gone.push(prev);
        out.push(op);
        last.set(k, out.length - 1);
      } else {
        out.push(op);
        last.set(k, out.length - 1);
      }
    }
    if (!gone.length) return;
    await this.write(gen, [
      ...gone.map(op => ({ store: 'outbox', key: op.key, delete: true })),
      ...[...changed].map(op => this.put('outbox', op.key, op)),
    ]);
    this.outbox = out.filter(Boolean);
    for (const op of gone) this.tables.get(op.table)?.values.delete(op.key);
  }

  /** Step 2: push the outbox in order. Stops (keeping the rest) at an answer to retry later. */
  async push(gen) {
    await this.coalesce(gen);
    while (this.outbox.length) {
      this.syncCheck(gen);
      const op = this.outbox[0];
      // The server keeps the outcome of an id 30 days: an older write sent before cannot be
      // told apart from a new one, so it is not sent again.
      if (op.tried && Date.now() - (op.triedAt ?? Date.now()) > OP_TTL_MS) {
        await this.dropped(gen, op, local('op_expired', 'this write was sent more than 29 days ago and its outcome is no longer known: it is not sent again'));
        continue;
      }
      let r = await this.send(gen, op);
      if (r.status === 409 && r.json?.error === 'manifest_stale') {
        await this.manifestStep(gen);
        r = await this.send(gen, this.outbox.find(o => o.key === op.key) ?? op);
      }
      const done = r.status >= 200 && r.status <= 299;
      if (done) {
        await this.applied(gen, op, r.json?.rows);
        continue;
      }
      const e = answerError(r);
      if (r.status === 404 && e.code === 'row_gone') {
        await this.dropped(gen, op, e, { gone: true });
        continue;
      }
      if (retryable(e) || stops(e) || e.code === 'manifest_stale') throw e;
      await this.dropped(gen, op, e);
    }
  }

  /** Send one operation, under its id (`x-haystash-op`), marked sent first. */
  async send(gen, op) {
    if (!op.tried) {
      op.tried = true;
      op.triedAt = Date.now();
      await this.write(gen, [this.put('outbox', op.key, op)]);
    }
    const pk = this.pkOf(op.table);
    const path = `${this.base}/v1/rows/${enc(op.table)}`;
    const url = op.kind === 'insert' ? path : `${path}?${enc(pk)}=eq.${enc(op.pk)}`;
    const method = { insert: 'POST', update: 'PATCH', delete: 'DELETE' }[op.kind];
    const headers = { ...this.conn.writeHeaders(), 'x-haystash-op': op.id };
    const r = await this.conn.send(method, url, headers, op.kind === 'delete' ? undefined : op.values);
    this.syncCheck(gen);
    await this.conn.observe(r.header);
    this.syncCheck(gen);
    return r;
  }

  /** Rows the server sent that may be stored: those whose locked values are all cells (the
   * form only, checked in Rust). The others are reported and left out. */
  storable(name, rows) {
    const bad = new Set(JSON.parse(rust(() => this.wasm.localCheck(name, JSON.stringify(rows)))));
    const pk = this.pkOf(name);
    for (const i of bad) {
      this.emit('error', { op: null, table: name, pk: String(rows[i][pk]), code: 'bad_cell', message: `${name}: the server sent a row holding a value that is not a cell; it is not kept`, status: 0 });
    }
    return { good: rows.filter((_, i) => !bad.has(i)), bad: rows.filter((_, i) => bad.has(i)) };
  }

  /**
   * Applied: the rows the server returned become the local base. A replay (`x-haystash-replayed`)
   * answers with no rows: the row is read from the server as it is now (never the write as
   * sent: the server may hold a newer row). If that read fails the write stays in the outbox
   * and is replayed again.
   */
  async applied(gen, op, rows) {
    const name = op.table;
    const pk = this.pkOf(name);
    const list = Array.isArray(rows) ? rows.filter(r => r && typeof r === 'object' && typeof r[pk] === 'string') : [];
    const replay = op.kind !== 'delete' && !list.length;
    const now = replay ? await this.current(gen, name, [op.pk]) : null;
    const { good, bad } = this.storable(name, now ? now.rows : list);
    const writes = [{ store: 'outbox', key: op.key, delete: true }];
    const gone = [...(op.kind === 'delete' ? [op.pk] : []), ...(now?.gone ?? []), ...bad.map(row => row[pk])];
    for (const row of good) writes.push(this.put(`row:${name}`, row[pk], row));
    for (const key of gone) writes.push({ store: `row:${name}`, key, delete: true });
    await this.write(gen, writes);
    this.outbox = this.outbox.filter(o => o.key !== op.key);
    for (const row of good) this.fresh.add(`${name}|${row[pk]}`);
    const t = this.tables.get(name);
    if (t) {
      t.values.delete(op.key);
      for (const key of gone) t.base.delete(key);
      for (const row of good) t.base.set(row[pk], row);
      t.changed();
    }
    this.post({ type: 'changed', tables: [name] });
    this.emitStatus();
  }

  /** Read rows of `name` by primary key from the server as they are now:
   * `{ rows, gone }` (the keys it no longer has, or this user cannot see). */
  async current(gen, name, pks) {
    const pk = this.pkOf(name);
    const rows = [];
    const gone = [];
    for (const key of pks) {
      const r = await this.conn.send('GET', `${this.base}/v1/rows/${enc(name)}?${enc(pk)}=eq.${enc(key)}`, this.conn.headers());
      this.syncCheck(gen);
      await this.conn.observe(r.header);
      this.syncCheck(gen);
      if (r.status !== 200 || !Array.isArray(r.json?.rows)) throw answerError(r);
      const row = r.json.rows.find(x => x && typeof x === 'object' && String(x[pk]) === key);
      if (row) rows.push({ ...row, [pk]: key });
      else gone.push(key);
    }
    return { rows, gone };
  }

  /** Refused (or `row_gone`): the operation, and those that depended on a refused insert, are
   * dropped and reported; the local view is recomputed without them. */
  async dropped(gen, op, e, { gone = false } = {}) {
    const name = op.table;
    const deps = op.kind === 'insert'
      ? this.outbox.filter(o => o !== op && o.table === name && o.pk === op.pk)
      : [];
    const drop = [op, ...deps];
    const writes = drop.map(o => ({ store: 'outbox', key: o.key, delete: true }));
    if (gone) writes.push({ store: `row:${name}`, key: op.pk, delete: true });
    await this.write(gen, writes);
    const keys = new Set(drop.map(o => o.key));
    this.outbox = this.outbox.filter(o => !keys.has(o.key));
    const t = this.tables.get(name);
    if (t) {
      for (const k of keys) t.values.delete(k);
      if (gone) t.base.delete(op.pk);
      t.changed();
    }
    for (const o of drop) {
      const code = o === op ? e.code : 'depends_on_refused';
      const message = o === op ? e.message : 'dropped with the refused insert of its row';
      this.emit('error', { op: shown(o), code, message, status: o === op ? e.status : 0 });
    }
    this.post({ type: 'changed', tables: [name] });
    this.emitStatus();
  }

  // ---- pull ----

  /** Step 3: pull `name` from its cursor, page by page; each page and its cursor are stored
   * in one transaction. `410 resync_required` starts a full sync. */
  async pull(gen, name) {
    const t = this.tables.get(name);
    if (!t || this.schema?.[name]?.offline === false) return;
    const pk = this.pkOf(name);
    let cur = (await this.metaJson(`cursor:${name}`)) ?? { cursor: null };
    if (cur.full) cur = { cursor: null }; // a full sync interrupted part-way starts again
    let seen = cur.cursor === null ? new Set() : null;
    for (let resyncs = 0; ;) {
      const since = cur.cursor === null ? '' : `&since=${enc(cur.cursor)}`;
      const r = await this.conn.send('GET', `${this.base}/v1/changes/${enc(name)}?limit=${PAGE}${since}`, this.conn.headers());
      this.syncCheck(gen);
      await this.conn.observe(r.header);
      this.syncCheck(gen);
      if (r.status === 410 && resyncs++ < 2) {
        cur = { cursor: null };
        seen = new Set();
        continue;
      }
      if (r.status !== 200) throw answerError(r);
      const page = r.json;
      if (!Array.isArray(page?.rows) || !Array.isArray(page?.deleted) || typeof page?.cursor !== 'string') {
        throw new HaystashError({ code: 'bad_response', message: 'the server sent no page of changes', status: r.status });
      }
      // Rust checks every locked value is a cell before anything is stored; a row that is not
      // is reported and dropped here, and the pull goes on.
      const { good: rows, bad } = this.storable(name, page.rows.filter(row => row && typeof row === 'object' && typeof row[pk] === 'string'));
      const full = page.full === true || seen !== null;
      if (full) seen ??= new Set();
      const writes = [];
      for (const row of rows) {
        writes.push(this.put(`row:${name}`, row[pk], row));
        if (full) seen.add(row[pk]);
      }
      const deleted = [...page.deleted.map(String), ...bad.map(row => row[pk])];
      for (const key of deleted) writes.push({ store: `row:${name}`, key, delete: true });
      let dropped = [];
      if (full && !page.more) {
        const pending = new Set(this.outbox.filter(o => o.table === name).map(o => o.pk));
        dropped = [...t.base.keys()].filter(k => !seen.has(k) && !pending.has(k));
        // A row a write of this round returned may be newer than the full sync's range
        // (§6.4.3: rows above the oldest running transaction come in the next range). It is
        // read again rather than dropped.
        const fresh = dropped.filter(k => this.fresh.has(`${name}|${k}`));
        if (fresh.length) {
          const now = await this.current(gen, name, fresh);
          const checked = this.storable(name, now.rows);
          const kept = new Set(checked.good.map(row => row[pk]));
          dropped = dropped.filter(k => !kept.has(k));
          for (const row of checked.good) {
            writes.push(this.put(`row:${name}`, row[pk], row));
            rows.push(row);
          }
        }
        for (const key of dropped) writes.push({ store: `row:${name}`, key, delete: true });
      }
      writes.push(this.put('meta', `cursor:${name}`, { cursor: page.cursor, full: full && page.more === true }));
      await this.write(gen, writes);
      for (const row of rows) t.base.set(row[pk], row);
      for (const key of [...deleted, ...dropped]) t.base.delete(key);
      if (rows.length || deleted.length || dropped.length) {
        t.changed();
        this.post({ type: 'changed', tables: [name] });
      }
      this.settleRows(name, rows);
      if (page.more !== true) return;
      cur = { cursor: page.cursor };
    }
  }

  // ---- stream: a ping names a table that changed (SPEC §6.4.5) ----

  stream() {
    if (!this.options.stream || this.streaming || !this.leader || this.closed) return;
    const gen = this.gen;
    const run = (async () => {
      let delay = 1000;
      while (gen === this.gen && this.leader && !this.closed && this.auth.user?.id === this.user && !this.stopped) {
        const ac = new AbortController();
        this.streamAbort = ac;
        const token = this.wasm.session();
        try {
          const url = `${this.base}/v1/changes/stream?tables=${this.names.map(enc).join(',')}`;
          const r = await this.rawFetch(url, { method: 'GET', headers: { ...this.conn.headers(), accept: 'text/event-stream' }, signal: ac.signal });
          if (r.status === 401) {
            this.conn.ended(token);
            break;
          }
          if (!r.ok || !r.body) {
            r.body?.cancel?.().catch(() => {});
            delay = r.status === 429 ? 60_000 : r.status === 404 ? MAX_BACKOFF_MS : delay;
            throw new Error(`stream ${r.status}`);
          }
          delay = 1000;
          const end = await this.events(r.body, gen, token);
          if (end === 'stop') break;
        } catch { /* reconnect below */ }
        if (gen !== this.gen || this.closed) break;
        await sleep(jitter(delay));
        delay = Math.min(delay * 2, MAX_BACKOFF_MS);
      }
    })();
    // Assigned before clearing: when the loop doesn't run at all (an offline start, no user
    // yet), clearing inside it would happen first and leave `streaming` set for good.
    this.streaming = run;
    run.catch(() => {}).finally(() => { if (this.streaming === run) this.streaming = null; });
  }

  endStream() {
    this.streamAbort?.abort();
    this.streamAbort = null;
  }

  /** Read server-sent events until the stream ends: `ready` and `changed` ask for a round,
   * `closed` ends it (with the code `/v1` would answer). */
  async events(body, gen, token) {
    const reader = body.getReader();
    const td = new TextDecoder();
    let buf = '';
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) return 'again';
        if (gen !== this.gen) return 'stop';
        buf += td.decode(value, { stream: true });
        let at;
        while ((at = buf.search(/\r?\n\r?\n/)) >= 0) {
          const block = buf.slice(0, at);
          buf = buf.slice(at).replace(/^\r?\n\r?\n/, '');
          let event = 'message';
          let data = '';
          for (const line of block.split(/\r?\n/)) {
            if (line.startsWith('event:')) event = line.slice(6).trim();
            else if (line.startsWith('data:')) data += line.slice(5).trim();
          }
          if (event === 'ready' || event === 'changed') this.kick(event === 'changed' ? 100 : 0);
          if (event === 'closed') {
            let code = null;
            try { code = JSON.parse(data)?.code ?? null; } catch { /* no code */ }
            if (code === 'unauthorized') this.conn.ended(token);
            else if (code === 'account_not_active') this.stopped = code;
            return code === 'server_stopping' ? 'again' : 'stop';
          }
        }
      }
    } finally {
      reader.cancel().catch(() => {});
    }
  }

  // ---- tabs: one syncs (Web Locks), the others hear (BroadcastChannel) ----

  /** Lead if this is the only tab; otherwise wait for the lock. Without Web Locks (Node) this
   * client always leads. */
  tabs(gen) {
    const locks = globalThis.navigator?.locks;
    if (typeof locks?.request !== 'function' || typeof BroadcastChannel !== 'function') {
      this.leader = true;
      return;
    }
    const name = `haystash-db/sync|${this.base}|${this.user}`;
    this.lockName = name;
    this.channel = new BroadcastChannel(name);
    this.channel.onmessage = e => this.heard(e.data);
    this.lastBeat = Date.now();
    this.lead(gen, {});
  }

  lead(gen, opts) {
    const locks = globalThis.navigator.locks;
    this.lockAbort?.abort();
    const ac = new AbortController();
    this.lockAbort = ac;
    locks.request(this.lockName, { ...opts, ...(opts.steal ? {} : { signal: ac.signal }) }, () => {
      if (gen !== this.gen || this.closed) return undefined;
      this.leader = true;
      return new Promise(resolve => {
        this.releaseLock = () => { this.leader = false; resolve(); };
        // Start from what is stored: the tab that led before may have sent (and marked) writes
        // this tab's list does not show.
        this.serial(async () => { if (gen === this.gen) await this.load(gen); })
          .then(() => { this.stream(); this.kick(); }, () => {});
      });
    }).catch(() => {
      // Another tab stole the lock (a lock given up here, by `shut`, ends without this): stop
      // syncing at once, follow what is stored, and wait for the lock again.
      if (gen !== this.gen || this.closed || ac.signal.aborted) return;
      this.leader = false;
      this.releaseLock = null;
      this.endStream();
      this.serial(async () => { if (gen === this.gen) await this.load(gen); }).catch(() => {});
      this.lead(gen, {});
    });
  }

  /** A visible tab takes over from a leader that has not synced for a while (a throttled
   * background tab). */
  takeOver() {
    if (this.leader || !this.lockName || this.closed) return;
    if (Date.now() - (this.lastBeat ?? 0) < 3 * this.options.pollMs) return;
    this.lead(this.gen, { steal: true });
  }

  post(msg) {
    try { this.channel?.postMessage(msg); } catch { /* closed */ }
  }

  heard(msg) {
    if (!msg || typeof msg !== 'object') return;
    this.lastBeat = Date.now();
    if (msg.type === 'beat') return;
    if (msg.type === 'signout') {
      if (msg.user !== this.user) return;
      // Another tab signed this user out: drop the keys and the rows here too.
      const token = this.wasm.session();
      if (token) this.wasm.sessionEnded(token);
      this.auth.changed();
      this.wipe(msg.user, { tell: false }).catch(() => {});
      return;
    }
    const gen = this.gen;
    this.serial(async () => {
      if (gen !== this.gen || !this.db) return;
      if (msg.type === 'outbox' && this.leader) {
        // Another tab wrote: add its operations (this tab's own are kept as they are).
        const known = new Set(this.outbox.map(o => o.key));
        for (const [key, bytes] of await this.db.list('outbox')) {
          if (known.has(key)) continue;
          const op = this.unseal('outbox', key, bytes);
          if (op) this.outbox.push(op);
        }
        this.outbox.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
        this.kick(50);
      } else if (!this.leader) {
        // The leader changed the outbox or the rows: read them again.
        await this.load(gen);
        for (const t of this.tables.values()) { t.forget(); t.changed(); }
      }
      this.emitStatus();
    }).catch(() => {});
  }
}

/** `db.local(table)`: the local copy of one offline table. */
export function localTable(sync, name) {
  sync.assertOffline(name);
  return {
    /** Insert one row (an object) or several (an array). The primary key is made here (a uuid)
     * unless given. Resolves at once to the row(s) as the app will read them. */
    insert: rows => sync.insert(name, rows),
    /** Change the columns in `values` of the row with primary key `id`. */
    update: (id, values) => sync.update(name, id, values),
    delete: id => sync.delete(name, id),
    /** `{ where, search, order, limit, offset }`, over the local copy (locked columns too, when
     * the keys are open). */
    select: (q = {}) => sync.select(name, q),
    /** `fn(rows)` now and after every change to this table; returns a function that stops it. */
    subscribe: (fn, q = {}) => sync.subscribe(name, fn, q),
  };
}


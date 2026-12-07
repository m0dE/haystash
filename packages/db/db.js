// @haystash/db: the device client (SPEC §8). The Rust client compiled to WebAssembly (./pkg)
// holds the account and the manifest, decides which values to encrypt, encrypts and opens
// them, and checks every manifest. This file supplies fetch, storage and the query builder.

import init, { DbClient } from './pkg/haystash_db_wasm.js';
import {
  Connection, HaystashError, Query, createServiceClient, errorOf, fail, isLocked, normalizeUrl, ok, timed,
} from './server.js';
import {
  browserStorage, defaultStorage, deviceNameFor, fileStorage, indexedDbLocalStore, memoryLocalStore, memoryStorage,
} from './storage.js';
import { Sync, localTable, offlineOptions } from './offline.js';

export {
  HaystashError, createServiceClient, isLocked, browserStorage, fileStorage, memoryStorage, memoryLocalStore, indexedDbLocalStore,
};

const isNode = typeof process !== 'undefined' && !!process.versions?.node && typeof window === 'undefined';
const isBrowser = typeof indexedDB !== 'undefined';
const sleep = ms => new Promise(r => setTimeout(r, ms));
const APPROVAL_POLL_MS = 1500;

/** "Chrome on Linux" in a browser (from its user agent), "Node.js" in Node. */
const defaultDeviceName = () => (isNode ? 'Node.js' : deviceNameFor(globalThis.navigator?.userAgent));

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
 * `{ devices: { [email]: factors }, refused: { [email]: true }, kept: { [email]: [factors] },
 * session: { email, token } | null }`, so no email appears in a key name. An account that
 * signs in with tickets is kept under `id:<user id>` in place of the email (`emailKey`). A
 * record whose sign-up this device could not confirm carries `unconfirmed: true`, set by Rust
 * and cleared once the record unlocks. `refused` marks
 * factors the server last refused (§8: kept all the same); `kept` holds the factors that were
 * replaced, newest first (the five most recent), offered again at sign-in. Storage failures become coded errors.
 */
/** How many replaced records of factors are kept per email (§8). */
const KEPT_FACTORS = 5;

/** Two records of factors are the same if every stored field is. */
function sameFactors(a, b) {
  // `unconfirmed` is this device's own mark on a record, not part of the factors.
  const canon = x => JSON.stringify(Object.keys(x).filter(k => k !== 'unconfirmed').sort().map(k => [k, x[k]]));
  return canon(a) === canon(b);
}

/**
 * What an account's records are kept under: the email typed (trimmed, lower-case), or
 * `id:<userId>` for `signInWithTicket`. Always the one the call computed, never one derived from
 * what Rust or the server returns; no email may start with `id:`.
 */
function emailKey(email) {
  const key = email.trim().toLowerCase();
  if (key.startsWith('id:')) throw new TypeError('email must be an email address (id: is reserved)');
  return key;
}

/** The ids `signInWithTicket` accepts, as the Key Gate does. */
const USER_ID = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * The records to keep aside, newest first: the five most recent, except that a record this
 * device marked `unconfirmed` is never dropped for room (it may be the account's only real
 * record, marked so by a server that lied about the last step; Rust allows at most three).
 */
function keepAside(records) {
  let room = Math.max(KEPT_FACTORS - records.filter(k => k.unconfirmed === true).length, 0);
  return records.filter(k => k.unconfirmed === true || room-- > 0);
}

/** Every user id this device holds factors for, under any email (Rust refuses a sign-up that
 * names one: §8). */
function heldUsers(a) {
  const all = [...Object.values(a.devices), ...Object.values(a.kept).flat()];
  return [...new Set(all.map(c => c?.user_id).filter(u => typeof u === 'string'))];
}

class Store {
  constructor(storage, base) {
    this.storage = storage;
    this.manifestKey = `haystash-db/v1/${base}/manifest`;
    this.accountKey = `haystash-db/v1/${base}/account`;
    this.queue = Promise.resolve();
    this.manifestQueue = Promise.resolve();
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

  /**
   * Run `fn(held)` holding this server's manifest lock: a Web Lock shared by every tab where
   * the platform has one (`held` true), otherwise only this client's own queue (`held` false:
   * another tab may write meanwhile, so the caller reads its write back).
   */
  withManifestLock(fn) {
    const run = () => {
      const locks = globalThis.navigator?.locks;
      return typeof locks?.request === 'function' ? locks.request(this.manifestKey, () => fn(true)) : fn(false);
    };
    const next = this.manifestQueue.then(run, run);
    this.manifestQueue = next.catch(() => {});
    return next;
  }

  async account() {
    const raw = await this.use(() => this.storage.get(this.accountKey));
    if (raw === null) return { devices: {}, refused: {}, kept: {}, session: null };
    try {
      const a = JSON.parse(raw);
      return { devices: a.devices ?? {}, refused: a.refused ?? {}, kept: a.kept ?? {}, session: a.session ?? null };
    } catch {
      throw new HaystashError({ code: 'storage_unreadable', message: 'a value this device stored can no longer be read' });
    }
  }

  /** Read, change and write the account record, one change at a time. A `change` that
   * returns false changed nothing: nothing is written. */
  updateAccount(change) {
    const next = this.queue.then(async () => {
      const a = await this.account();
      if (change(a) === false) return;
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
    this.refreshing = null;
    /** Told the session of every request answered 401 (see `Auth.ended`). */
    this.ended = () => {};
  }

  /** A 401 to a request made with this device's session ends it here too (§8). */
  async send(method, url, headers, body) {
    const r = await super.send(method, url, headers, body);
    const auth = headers?.authorization;
    if (r.status === 401 && auth) this.ended(auth.slice('Bearer '.length));
    return r;
  }

  check() { this.wasm.check(); }
  headers() {
    const s = this.wasm.session();
    return s ? { authorization: `Bearer ${s}` } : {};
  }
  checkColumns(table, columns) { this.wasm.checkColumns(table, JSON.stringify(columns)); }
  lockRows(table, rows) { return JSON.parse(this.wasm.lockRows(table, JSON.stringify(rows))); }
  version() { return this.wasm.manifestVersion(); }

  /** The primary key, for settling, the first time a table with manifest columns is used.
   * Best effort (with no key known, nothing settles), except that a 401 is reported: the
   * session ended, and the query must not go on without it. */
  async prepare(table) {
    if (!this.wasm.schemaWanted(table)) return;
    let r;
    try {
      r = await this.send('GET', `${this.base}/v1/schema`, this.headers());
    } catch {
      return;
    }
    if (r.status === 401) {
      throw new HaystashError({
        code: typeof r.json?.error === 'string' ? r.json.error : 'unauthorized',
        message: typeof r.json?.message === 'string' ? r.json.message : 'the session ended',
        status: 401,
      });
    }
    try {
      if (r.status === 200 && r.json) this.wasm.useSchema(JSON.stringify(r.json));
    } catch { /* a schema that cannot be read names no key */ }
  }

  selectFor(table, columns) { return this.wasm.readSelect(table, columns); }

  /** Rust opens the rows and names each row to settle by its key as the server sent it. */
  openRows(table, rows, select) {
    const { rows: opened, settle, hidden } = JSON.parse(this.wasm.openRows(table, JSON.stringify(rows), select));
    if (settle.length) this.settle(table, settle);
    return { rows: opened, hidden };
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
    const text = await r.text();
    // Checked against what every tab of this device has seen, and stored as a merge (§3.1).
    await this.locked(() => this.wasm.applyManifest(text));
    // Offline tables: kept, so that a start with no network can check and use it again.
    this.manifestSeen?.(text);
  }

  /** Merge a stored manifest state (or null) into Rust's: `{ write, ahead }` (§3.1). */
  mergeIn(stored) { return JSON.parse(this.wasm.mergeStored(stored ?? undefined)); }

  /**
   * Under the manifest lock: read the stored state and merge it in, run `check` (a manifest
   * check, so against the merged state), then store the merge if this client knows more. The
   * stored state is only ever replaced by its merge with what this client knows. Without Web
   * Locks the write is read back, and merged and written again if another tab wrote meanwhile.
   */
  locked(check = () => {}) {
    return this.store.withManifestLock(async held => {
      let stored = await this.store.manifest();
      this.mergeIn(stored);
      // A refused check is stored too, then reported: Rust records an equivocation it found
      // in the state, and every tab must learn of it.
      let refused = null;
      try { check(); } catch (e) { refused = e; }
      for (let tries = 0; this.mergeIn(stored).write; tries++) {
        if (tries === 5) throw refused ?? new HaystashError({ code: 'storage_failed', message: 'other tabs kept changing the stored list of locked columns' });
        const mine = this.wasm.manifestState();
        await this.store.saveManifest(mine);
        if (held) break;
        stored = await this.store.manifest();
      }
      if (refused) throw refused;
    });
  }

  /**
   * Before any request (§3.1): learn what other tabs of this device stored, and store what only
   * this one knows. A client behind the stored state fetches the manifest before it sends
   * anything; Rust refuses to lock rows or pass filters while it is still behind.
   */
  async ready() {
    for (let i = 0; i < 2; i++) {
      const { write, ahead } = this.mergeIn(await this.store.manifest());
      if (write) await this.locked();
      if (!ahead) return;
      await this.refresh();
    }
  }

  /**
   * Write Sealed and Waiting cells back as Device cells, in the background (§2.5). `entries` is
   * the request body exactly as Rust made it; nothing here changes it. A settle is a write:
   * refused as `manifest_stale`, it is retried once after a refresh (§3.2).
   */
  settle(table, entries) {
    // The session the cells were opened under. Each send goes out under that session or not at
    // all: after a sign-out or another sign-in, this device's cells are not sent.
    const session = this.wasm.session();
    const same = () => { this.check(); return session && this.wasm.session() === session; };
    (async () => {
      const url = `${this.base}/v1/settle/${encodeURIComponent(table)}`;
      if (!same()) return;
      const r = await this.send('POST', url, this.writeHeaders(), entries);
      if (r.status !== 409 || r.json?.error !== 'manifest_stale') return;
      await this.catchUp(r.header);
      if (!same()) return;
      await this.send('POST', url, this.writeHeaders(), entries);
    })().catch(() => {}); // best-effort: a failed settle never fails the read
  }
}

const cancelled = () => new HaystashError({ code: 'cancelled', message: 'this device signed out while the call was waiting or on its way' });
const notSignedIn = () => new HaystashError({ code: 'not_signed_in', message: 'sign in first' });
const unsupported = why => new HaystashError({ code: 'passkey_unsupported', message: `passkeys cannot be used here: ${why}` });

/**
 * Passkeys (§8): only the browser's WebAuthn calls live here. The salt and challenge come from
 * Rust, and the PRF output goes straight back to Rust (then this copy is zeroed); nothing here
 * hashes, derives or seals anything.
 */
const CREDENTIAL_ID = /^[A-Za-z0-9_-]{1,1400}$/;

/** A credential id (base64url) as the bytes WebAuthn takes. An encoding, not cryptography. */
function idBytes(id) {
  const raw = atob(id.replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}

/** The id of the credential that answered (base64url, as WebAuthn gives it). */
function credentialIdOf(credential) {
  const id = credential?.id;
  if (typeof id !== 'string' || !CREDENTIAL_ID.test(id)) throw unsupported('the passkey has no usable id');
  return id;
}

/** The PRF output a `credentials.get` answer carries, as a view on the browser's own buffer
 * (so zeroing it zeroes that). Missing: `passkey_unsupported`. */
function prfOf(credential) {
  const first = credential?.getClientExtensionResults?.()?.prf?.results?.first;
  if (first instanceof ArrayBuffer) return new Uint8Array(first);
  if (ArrayBuffer.isView(first)) return new Uint8Array(first.buffer, first.byteOffset, first.byteLength);
  throw unsupported('the passkey gave no PRF output (its authenticator or browser lacks the PRF extension)');
}

/** A browser WebAuthn call; its refusals become the codes of §8. */
async function webauthn(op) {
  try {
    return await op();
  } catch (e) {
    if (e?.name === 'NotAllowedError' || e?.name === 'AbortError') {
      throw new HaystashError({ code: 'passkey_cancelled', message: 'the passkey prompt was cancelled or timed out' });
    }
    if (e?.name === 'InvalidStateError') {
      throw new HaystashError({ code: 'passkey_exists', message: 'this authenticator already holds a passkey this account lists' });
    }
    throw unsupported(`the browser refused (${e?.name ?? 'error'})`);
  }
}

/** The `keeper` option: `{ url }`, https (or http on localhost / 127.0.0.1). A bad one throws. */
function keeperUrl(keeper) {
  if (keeper === undefined) return undefined;
  const bad = () => new TypeError('keeper.url must be an https URL (http only for localhost or 127.0.0.1), with no query or fragment');
  let u;
  try {
    u = new URL(String(keeper?.url));
  } catch {
    throw bad();
  }
  const local = u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1');
  if (!(u.protocol === 'https:' || local) || u.username || u.password || u.search || u.hash) throw bad();
  return normalizeUrl(u.href);
}

/** The `passkeys` option: `{ rpId?, rpName? }`, strings when given. */
function passkeyOptions(passkeys = {}) {
  for (const k of ['rpId', 'rpName']) {
    if (passkeys?.[k] !== undefined && typeof passkeys[k] !== 'string') throw new TypeError(`passkeys.${k} must be a string`);
  }
  return { rpId: passkeys?.rpId, rpName: passkeys?.rpName };
}

/** `{ data, error }` where `error` may come with data the app must still see (a recovery code). */
const result = (data, error) => ({ data, error: error ? errorOf(error) : null });

/**
 * `db.auth`. Order of auth calls (§8): `signUp`, `signIn`, `signInWithTicket`, `recover`,
 * `usePasskey`, `useKeeper`, `requestApproval`, `resume`, `newRecoveryCode`, and the passkey
 * and Keeper calls run one at a time, in the order called, and everything one
 * does (storage included) happens in its turn. `signOut` is not queued: it takes effect at
 * once and cancels every call made before it. The Rust client checks the same generation
 * again before it installs an account.
 */
class Auth {
  constructor(wasm, store, persist, { credentials, passkeys } = {}) {
    this.wasm = wasm;
    this.store = store;
    this.persist = persist;
    /** `credentials` replaces `navigator.credentials` (tests); `rp` is `{ rpId, rpName }`. */
    this.custom = credentials !== undefined;
    this.credentials = credentials ?? globalThis.navigator?.credentials;
    this.rp = passkeys;
    this.passkeys = { supported: () => this.passkeysSupported() };
    this.listeners = new Set();
    this.queue = Promise.resolve();
    this.told = 'null';
    /** What the last sign-in that answered `new_device` keeps its records under. */
    this.newDeviceKey = null;
  }

  /** The signed-in user, `{ id, email }`, or null. */
  get user() { return JSON.parse(this.wasm.user()); }

  /** Calls `fn(user | null)` whenever the user signs in or out. Returns an unsubscribe function. */
  onChange(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  /** Tell listeners if the user changed since they were last told: once per change. */
  changed() {
    const now = this.wasm.user();
    if (now === this.told) return;
    this.told = now;
    const user = JSON.parse(now);
    // Someone signed in: learn the account's passkeys in the background, so `addPasskey` can
    // exclude them with no request between the click and the prompt (§8).
    if (user) this.wasm.refreshPasskeys().catch(() => {});
    for (const fn of this.listeners) {
      try { fn(user); } catch { /* a listener's error is its own */ }
    }
  }

  /**
   * Run `fn(generation)` in this call's turn and resolve to its `{ data, error }`. A sign-out
   * since `generation` (by default: now, when the call is made) cancels it before it starts.
   * Callers are `async` and call this before their first `await`, so "now" is call time. A
   * sign-out before the call finishes makes it `cancelled` too, unless it is `final`.
   */
  turn(fn, generation = this.wasm.generation(), { final = false } = {}) {
    const run = this.queue.then(async () => {
      try {
        if (this.wasm.generation() !== generation) throw cancelled();
        this.wasm.check();
        const r = await fn(generation);
        // A signOut that came while this call was finishing (saving, say) wins too. A
        // recovery code it got is kept: it cannot be shown again. A `final` result stands.
        if (final || this.wasm.generation() === generation) return r;
        return r?.data?.recoveryCode ? result(r.data, cancelled()) : fail(cancelled());
      } catch (e) {
        return fail(e);
      } finally {
        this.changed();
      }
    });
    this.queue = run;
    return run;
  }

  /**
   * This device was enrolled: keep its factors, and store this client's session (with
   * persistSession; whatever Rust holds now, so a cancelled call stores none). Resolves to the
   * error to report, if any. The one place factors are stored: they replace factors already
   * kept for this email only when Rust says so (`replaces`: a completed recovery or approval,
   * §8); otherwise those are kept as they are.
   */
  async enrolled(r, key) {
    try {
      await this.store.updateAccount(a => {
        const email = key;
        const old = a.devices[email];
        if (r.replaces || !old) {
          // Factors replaced are set aside, never deleted (§8): every earlier record that
          // differs in any way, newest first, the five most recent.
          const aside = [old, ...(a.kept[email] ?? [])].filter(k => k && !sameFactors(k, r.creds));
          const unique = keepAside(aside.filter((k, i) => aside.findIndex(j => sameFactors(j, k)) === i));
          if (unique.length) a.kept[email] = unique;
          else delete a.kept[email];
          a.devices[email] = r.creds;
          delete a.refused[email];
        }
        const token = this.wasm.session();
        a.session = this.persist && token ? { email: key, token } : null;
      });
    } catch (e) {
      if (!r.cancelled) return e;
    }
    if (r.cancelled) return cancelled();
    return r.unconfirmed ? new HaystashError(r.unconfirmed) : null;
  }

  /**
   * The server answered 401 to a call made with session `token` (§8, "When the session ends on
   * the server"). If it is still this device's session, sign out here at once: forget the keys
   * and the stored session, tell `onChange`, and send nothing (the server already ended it).
   * Calls already made keep their turn; a later sign-in's session is left alone.
   */
  ended(token) {
    if (!token || !this.wasm.sessionEnded(token)) return;
    this.changed();
    // In the background: the call that met the 401 never waits on storage. `forget` is queued
    // with the other account updates, so a later sign-in's session is stored after it.
    this.forget(token).catch(() => {});
  }

  /** Call the WebAssembly client with this device's session; a 401 signs it out (`ended`). */
  async withSession(method, ...args) {
    const token = this.wasm.session(); // the session the call uses: it reads it at once
    try {
      return await call(this.wasm, method, ...args);
    } catch (e) {
      if (e.code === 'unauthorized') this.ended(token);
      throw e;
    }
  }

  /** Delete the stored session, if there is one; with `token`, only if it is still that one. */
  forget(token) {
    return this.store.updateAccount(a => {
      if (!a.session || (token !== undefined && a.session.token !== token)) return false;
      a.session = null;
    });
  }

  /** Sign out here at once (see `Client::sign_out`). Resolves to the gate's error, if any:
   * the handler is attached now, so a failed logout is never an unhandled rejection. */
  signOutNow(cancel) {
    return this.wasm.signOut(cancel).then(() => null, e => new HaystashError(errorOf(e)));
  }

  /**
   * Signing in as another user signs the previous one out first (in this call's turn),
   * including a stored session that was never resumed, and any new-device sign-in.
   */
  async signOutFirst() {
    const ending = this.signOutNow(false);
    this.changed();
    try {
      await this.forget();
    } catch (e) {
      // The stored session could not be deleted: end it at the gate instead (best effort),
      // so that it opens nothing.
      await this.endStored();
      await ending;
      throw e;
    }
    await ending;
  }

  /** End the stored session at the gate, best effort. */
  async endStored() {
    try {
      const { session } = await this.store.account();
      if (session) await this.wasm.endSession(session.token);
    } catch { /* best effort */ }
  }

  /**
   * Data comes back with a storage or cancellation error too: the recovery code must be shown.
   * An `unconfirmed` sign-up (§7 item 10) signs nobody in and returns only the code.
   */
  async signUp(args) {
    need(args, 'email', 'password');
    const key = emailKey(args.email);
    return this.turn(async g => {
      await this.signOutFirst();
      const held = heldUsers(await this.store.account());
      const r = await call(this.wasm, 'signUp', args.email, args.password, args.name ?? args.email.split('@')[0], JSON.stringify(held), g);
      const error = await this.enrolled(r, key);
      if (r.unconfirmed) return result({ recoveryCode: r.recoveryCode }, error);
      return result({ user: r.user, recoveryCode: r.recoveryCode }, error);
    });
  }

  async signIn(args) {
    need(args, 'email', 'password');
    const email = emailKey(args.email);
    return this.turn(async g => {
      await this.signOutFirst();
      // Every record kept for this email, current first: Rust unlocks with the one whose user
      // id the sign-in names (§8).
      const a = await this.store.account();
      const kept = [a.devices[email], ...(a.kept[email] ?? [])].filter(Boolean);
      const r = await call(this.wasm, 'signIn', args.email, args.password, kept.length ? JSON.stringify(kept) : '', JSON.stringify(heldUsers(a)), g);
      return this.signedIn(r, email);
    });
  }

  /**
   * Sign in with a one-time ticket the app's backend got for `userId` (§7 item 17, §8), in
   * place of `signUp` and `signIn`: the same results. This device's factors are kept under
   * `id:<userId>`, never under anything the server sends; `wrong_user` if the server names
   * anyone else. Every record this device holds for `userId` is offered, those kept under
   * `id:<userId>` first, then those kept under an email (an account that also has a
   * password); one that unlocks is then kept under `id:<userId>` too.
   */
  async signInWithTicket(args) {
    need(args, 'userId', 'ticket');
    if (!USER_ID.test(args.userId)) throw new TypeError('userId must be 1-64 of A-Z a-z 0-9 _ -');
    const key = `id:${args.userId}`;
    return this.turn(async g => {
      await this.signOutFirst();
      const a = await this.store.account();
      const elsewhere = Object.keys(a.devices).concat(Object.keys(a.kept)).filter(k => k !== key);
      const others = [...new Set(elsewhere)].flatMap(k => [a.devices[k], ...(a.kept[k] ?? [])]);
      // Every record, not deduplicated: Rust enrols over them only if each one is marked.
      const kept = [a.devices[key], ...(a.kept[key] ?? []), ...others.filter(c => c?.user_id === args.userId)].filter(Boolean);
      const r = await call(this.wasm, 'signInWithTicket', args.userId, args.ticket, kept.length ? JSON.stringify(kept) : '', JSON.stringify(heldUsers(a)), g);
      return this.signedIn(r, key);
    });
  }

  /** A sign-in's result, `r` from Rust; `email` is what its records are kept under. */
  async signedIn(r, email) {
    if (r.status === 'new_device') {
      // The server refused the factors kept for this email (said the device is revoked, or
      // named another user). Its word alone never deletes them (§8): they are kept, marked
      // refused, still tried at the next sign-in, and replaced only when recovery or
      // approval completes. The mark is best effort.
      if (r.refused) {
        // Offline tables: a revoked device's local copy of this user goes (§8).
        if (r.user?.id) this.revoked?.(r.user.id);
        await this.store.updateAccount(a => {
          if (a.refused[email]) return false;
          a.refused[email] = true;
        }).catch(() => {});
      }
      // Recovery or approval of this sign-in keeps the factors under the same key.
      this.newDeviceKey = email;
      return ok({
        status: 'new_device',
        user: r.user,
        hasPasskey: r.hasPasskey === true,
        hasKeeper: r.hasKeeper === true,
        recover: recoveryCode => this.recover(recoveryCode),
        usePasskey: () => this.usePasskey(),
        useKeeper: args => this.useKeeper(args),
        requestApproval: () => this.requestApproval(),
      });
    }
    const error = await this.enrolled(r, email);
    if (r.status === 'unconfirmed') return result({ recoveryCode: r.recoveryCode }, error);
    if (r.recoveryCode) return result({ status: 'signed_in', user: r.user, recoveryCode: r.recoveryCode }, error);
    return error ? fail(error) : ok({ status: 'signed_in', user: r.user });
  }

  async recover(recoveryCode) {
    if (typeof recoveryCode !== 'string') throw new TypeError('recoveryCode is required');
    return this.turn(async g => {
      const key = this.newDeviceKey;
      const r = await call(this.wasm, 'recover', recoveryCode, g);
      const error = await this.enrolled(r, key);
      return error ? fail(error) : ok({ user: r.user });
    });
  }

  /** WebAuthn, if there is any: `navigator.credentials` (or the `credentials` option). */
  webauthn() {
    const c = this.credentials;
    if (typeof c?.create !== 'function' || typeof c?.get !== 'function') throw unsupported('no WebAuthn');
    if (!this.custom && typeof globalThis.PublicKeyCredential !== 'function') throw unsupported('no WebAuthn');
    return c;
  }

  /** WebAuthn is there and the browser does not say the PRF extension is missing. */
  async passkeysSupported() {
    try {
      this.webauthn();
    } catch {
      return false;
    }
    if (this.custom) return true;
    try {
      const caps = await globalThis.PublicKeyCredential.getClientCapabilities?.();
      if (caps?.['extension:prf'] === false) return false;
    } catch { /* not said: assume it may work */ }
    return true;
  }

  /** `credentials.get` of one of `ids` (credential ids), for the PRF output at `salt`. */
  getPasskey(credentials, ids, { salt, challenge }) {
    return webauthn(() => credentials.get({
      publicKey: {
        challenge,
        ...(this.rp.rpId ? { rpId: this.rp.rpId } : {}),
        allowCredentials: ids.map(id => ({ type: 'public-key', id: idBytes(id) })),
        userVerification: 'required',
        extensions: { prf: { eval: { first: salt } } },
      },
    }));
  }

  /**
   * Create a passkey for the signed-in user (call it from a click), then ask it once more for
   * the PRF output and record the wrap Rust seals with that answer (§8). Nothing is recorded
   * when the passkey cannot give a PRF output. No request goes out before the prompts: the
   * passkeys excluded are those this client already knows (none if it has not learnt them yet;
   * the server then refuses a duplicate as `passkey_exists`).
   */
  async addPasskey(args) {
    need(args, 'name');
    return this.turn(async () => {
      const user = this.user;
      if (!user) throw notSignedIn();
      const credentials = this.webauthn();
      const exclude = JSON.parse(this.wasm.knownPasskeys());
      const { challenge } = this.wasm.passkeyParams();
      const created = await webauthn(() => credentials.create({
        publicKey: {
          rp: { name: this.rp.rpName ?? this.rp.rpId ?? globalThis.location?.hostname ?? 'Haystash', ...(this.rp.rpId ? { id: this.rp.rpId } : {}) },
          // The chooser shows `name`: the email tells two accounts of one person apart.
          user: { id: new TextEncoder().encode(user.id), name: user.email ?? args.name, displayName: args.name },
          challenge,
          pubKeyCredParams: [-8, -7, -257].map(alg => ({ type: 'public-key', alg })),
          authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
          excludeCredentials: exclude.map(id => ({ type: 'public-key', id: idBytes(id) })),
          extensions: { prf: {} },
        },
      }));
      const id = credentialIdOf(created);
      const prf = created.getClientExtensionResults?.()?.prf;
      if (prf?.enabled !== true && !prf?.results?.first) throw unsupported('the passkey was made without the PRF extension');
      const got = await this.getPasskey(credentials, [id], this.wasm.passkeyParams());
      if (credentialIdOf(got) !== id) throw unsupported('the browser answered with another passkey');
      const out = prfOf(got);
      try {
        return ok({ id: await this.withSession('addPasskey', id, args.name, out) });
      } finally {
        out.fill(0);
      }
    });
  }

  /** The signed-in user's passkeys: `[{ id, name, created, lastUsed }]`, oldest first. */
  async listPasskeys() {
    return this.turn(async () => ok(await this.withSession('listPasskeys')));
  }

  async removePasskey(id) {
    if (typeof id !== 'string') throw new TypeError('id is required');
    return this.turn(async () => {
      await this.withSession('removePasskey', id);
      return ok(null);
    });
  }

  /** New device: open the keys with one of the account's passkeys, then enroll as `recover`.
   * The ids allowed are those listed when the sign-in was answered: no request before the
   * prompt. */
  async usePasskey() {
    return this.turn(async g => {
      const key = this.newDeviceKey;
      const credentials = this.webauthn();
      const ids = await call(this.wasm, 'newDevicePasskeys', g);
      const got = await this.getPasskey(credentials, ids, this.wasm.passkeyParams());
      const id = credentialIdOf(got);
      const out = prfOf(got);
      let r;
      try {
        r = await call(this.wasm, 'usePasskey', id, out, g);
      } finally {
        out.fill(0);
      }
      const error = await this.enrolled(r, key);
      return error ? fail(error) : ok({ user: r.user });
    });
  }

  /**
   * A fresh one-time key, kept in Rust for the next `setKeeper` or `useKeeper`: resolves to the
   * nonce to pass to the Google or Apple sign-in. Rejects with `keeper_unconfigured` without the
   * `keeper` option.
   */
  async keeperNonce() {
    try {
      return this.wasm.keeperNonce();
    } catch (e) {
      throw new HaystashError(errorOf(e));
    }
  }

  /** Record the Keeper wrap for the signed-in user, with an id token made with `keeperNonce()`. */
  async setKeeper(args) {
    need(args, 'idToken');
    return this.turn(async () => {
      await this.withSession('setKeeper', args.idToken);
      return ok(null);
    });
  }

  async removeKeeper() {
    return this.turn(async () => {
      await this.withSession('removeKeeper');
      return ok(null);
    });
  }

  /** New device: open the keys with the Keeper, then enroll as `recover`. */
  async useKeeper(args) {
    need(args, 'idToken');
    return this.turn(async g => {
      const key = this.newDeviceKey;
      const r = await call(this.wasm, 'useKeeper', args.idToken, g);
      const error = await this.enrolled(r, key);
      return error ? fail(error) : ok({ user: r.user });
    });
  }

  async requestApproval() {
    return this.turn(async g => {
      const key = this.newDeviceKey;
      const { code, id } = await call(this.wasm, 'requestApproval', g);
      return ok({ code, done: this.approval(g, id, key) });
    });
  }

  /** Wait for approval outside the queue; each check takes a turn, so it installs in order.
   * `id` names the new-device sign-in it belongs to: once that is replaced, it is cancelled.
   * `key`: what that sign-in's records are kept under. */
  async approval(g, id, key) {
    for (;;) {
      await sleep(APPROVAL_POLL_MS);
      const r = await this.turn(async () => {
        const e = await call(this.wasm, 'pollApproval', g, id);
        if (!e) return null;
        const error = await this.enrolled(e, key);
        return error ? fail(error) : ok({ user: e.user });
      }, g);
      if (r) return r;
    }
  }

  /**
   * With persistSession: sign in again with the stored session, no password. `createClient`
   * does this itself; call it again if that failed for a network reason. Does nothing while a
   * user is signed in. Only a refusal by the gate deletes the stored session. `data` is
   * `{ user }`, or null when none is stored.
   */
  async resume() {
    return this.turn(async g => {
      if (this.user) return ok({ user: this.user });
      if (!this.persist) return ok(null);
      const { devices, session } = await this.store.account();
      if (!session) return ok(null);
      const creds = devices[session.email];
      if (!creds) {
        await this.forget(session.token);
        return ok(null);
      }
      try {
        const r = await call(this.wasm, 'resume', session.email, session.token, JSON.stringify(creds), g);
        return r.cancelled ? fail(cancelled()) : ok({ user: r.user });
      } catch (e) {
        if (e?.code === 'session_refused' || e?.code === 'device_revoked') await this.forget(session.token).catch(() => {});
        // Offline tables: a revoked device's local copy of this user goes (§8).
        if (e?.code === 'device_revoked' && typeof creds.user_id === 'string') this.revoked?.(creds.user_id);
        throw e;
      }
    });
  }

  /**
   * Forget the keys on this device and the stored session, at once: auth calls made before
   * this end as `cancelled`. Then end the session at the gate. The device stays enrolled.
   */
  async signOut() {
    const ending = this.signOutNow(true);
    this.changed();
    let error = null;
    try {
      await this.forget();
    } catch (e) {
      error = e;
    }
    error ??= await ending;
    return error ? fail(error) : ok(null);
  }

  /** Devices waiting for approval: `{ id, name, created }`. */
  async pendingDevices() {
    try {
      return ok(await this.withSession('pendingDevices'));
    } catch (e) {
      return fail(e);
    }
  }

  /** Approve a waiting device with the code it shows. */
  async approveDevice(id, code) {
    if (typeof id !== 'string' || typeof code !== 'string') throw new TypeError('id and code are required');
    try {
      await this.withSession('approveDevice', id, code);
      return ok(null);
    } catch (e) {
      return fail(e);
    }
  }

  /**
   * A new recovery code; the old one stops working. Show it to the user once. `arg` is the
   * password, or `{ ticket }`: a fresh ticket for this user, for an account without a password.
   */
  async newRecoveryCode(arg) {
    const ticket = typeof arg === 'object' && arg !== null ? arg.ticket : undefined;
    if (typeof arg !== 'string' && typeof ticket !== 'string') throw new TypeError('password or { ticket } is required');
    const [method, secret] = typeof arg === 'string' ? ['newRecoveryCode', arg] : ['newRecoveryCodeWithTicket', ticket];
    // Final: once the server issued the code, the old one no longer works; it is returned
    // even if a signOut came meanwhile.
    return this.turn(async () => ok({ recoveryCode: await this.withSession(method, secret) }), undefined, { final: true });
  }
}

/**
 * Connect to a Haystash DB server. Fetches and checks the list of locked columns first, and
 * rejects (with a HaystashError) if it breaks a rule: then nothing is ever sent or read. Also
 * rejects with `storage_unreadable` if this device's stored state is there but cannot be read.
 */
export async function createClient(url, options = {}) {
  const keeper = keeperUrl(options.keeper);
  const passkeys = passkeyOptions(options.passkeys);
  await loadWasm();
  const base = normalizeUrl(url);
  const fetch = timed(options.fetch ?? globalThis.fetch.bind(globalThis), options.timeoutMs);
  const storage = options.storage ?? defaultStorage();
  const store = new Store(storage, base);
  const persist = options.persistSession ?? isBrowser;
  const offline = offlineOptions(options.offline, storage);
  /** Offline tables: the last manifest response, to start with when the server is out of reach. */
  const manifestKey = `haystash-db/v1/${base}/offline/manifest`;
  let wasm, conn;
  try {
    const state = await store.manifest();
    // Refuse to start on an unreadable record, as for the manifest state.
    const { session } = await store.account();
    if (session && !persist) await store.updateAccount(a => { a.session = null; });
    wasm = new DbClient(
      base, transport(fetch), sleep, state ?? undefined, options.gateKey ?? undefined,
      JSON.stringify(options.pinned ?? []), options.deviceName ?? defaultDeviceName(), keeper,
    );
    conn = new DeviceConnection(base, fetch, wasm, store);
    if (offline) conn.manifestSeen = text => { store.use(() => store.storage.set(manifestKey, text)).catch(() => {}); };
    try {
      await conn.refresh();
    } catch (e) {
      // Offline tables: with no network, start with the manifest last accepted here, checked
      // again against the stored state as any other (§3.1).
      const kept = offline && e?.code === 'network' ? await store.use(() => store.storage.get(manifestKey)) : null;
      if (kept === null) throw e;
      await conn.locked(() => wasm.applyManifest(kept));
    }
  } catch (e) {
    throw new HaystashError(errorOf(e));
  }
  const auth = new Auth(wasm, store, persist, { credentials: options.credentials, passkeys });
  conn.ended = token => auth.ended(token);
  const db = {
    auth,
    from: table => new Query(conn, table),
  };
  if (!offline) {
    await auth.resume();
    return db;
  }

  const sync = new Sync({
    base, wasm, conn, auth, store, persist, options: offline,
    fetch: options.fetch ?? globalThis.fetch.bind(globalThis),
  });
  // Before the first resume: a device the server calls revoked loses its local copy (§8).
  auth.revoked = user => sync.revoked(user);
  await auth.resume();
  // signOut wipes this user's local copy and outbox, and is refused while writes are pending
  // unless `{ discardPending: true }` (§8). The sign-out itself still takes effect at once.
  const signOut = auth.signOut.bind(auth);
  auth.signOut = async (opts = {}) => {
    const refused = sync.pendingRefusal(opts);
    if (refused) return fail(refused);
    // At once, not after a round on its way: that round stops before it writes anything. And
    // again after anything already queued (an open of this user's copy on its way).
    const user = auth.user?.id ?? sync.user;
    const wiping = sync.wipe(user).then(() => null, e => e);
    sync.serial(() => sync.wipe(user, { tell: false })).catch(() => {});
    const out = signOut();
    const [r, w] = await Promise.all([out, wiping]);
    return w && !r.error ? fail(new HaystashError({ code: 'storage_failed', message: 'signed out, but the local copy could not be deleted' })) : r;
  };
  await sync.start();
  return {
    ...db,
    /** The local copy of an offline table: `not_offline` if it is not one. */
    local: table => localTable(sync, table),
    sync,
    /** Stop syncing and close the local copy (kept on the device). */
    close: () => sync.close(),
  };
}

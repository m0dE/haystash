// Where a device keeps its own factors, its session (with persistSession) and the manifest
// state (SPEC §3.1, §8).
//
// A storage is `{ get(key) -> string | null, set(key, value), delete(key) }`, all async. `get`
// returns null only for a key that was never set (or was deleted); a value that is there but
// cannot be read throws an error with code `storage_unreadable`.
//
// In a browser the default is `browserStorage()`: values are encrypted with AES-GCM under a
// non-extractable WebCrypto key kept in IndexedDB, so page scripts can use the key but never
// read it out. This at-rest wrapping is the only cryptography in JavaScript; everything else
// happens in the WebAssembly client.

import { HaystashError } from './server.js';

const te = new TextEncoder();
const td = new TextDecoder();
const WRAP_KEY = 'wrap-key';
const VALUE = 'value:';

/** Keeps values in memory: nothing survives a reload. The default outside browsers. */
export function memoryStorage() {
  const m = new Map();
  return {
    /** Nothing survives a reload: offline tables keep no local copy beyond it either. */
    ephemeral: true,
    async get(key) { return m.has(key) ? m.get(key) : null; },
    async set(key, value) { m.set(key, String(value)); },
    async delete(key) { m.delete(key); },
  };
}

/**
 * Keeps values in one JSON file at `path`, for Node: a script keeps its device (and with
 * `persistSession` its session) between runs. The file is created with mode 0600 and replaced
 * atomically (written to a temporary file in the same directory, flushed, then renamed over
 * it), so a crash leaves the old file or the new one, never half of one. Values are stored as
 * they are, not encrypted: the file mode is their only protection. Operations from this
 * storage run one at a time and each reads the file again, so another process's last write is
 * seen; two processes writing at the same moment can still lose one write (the manifest state
 * is read back and merged again, SPEC §3.1). A file that is there but cannot be read as such a
 * map is `storage_unreadable`.
 */
export function fileStorage(path) {
  if (typeof path !== 'string' || path === '') throw new TypeError('fileStorage needs a file path');
  let fs = null;
  let queue = Promise.resolve();
  const unreadable = () => new HaystashError({ code: 'storage_unreadable', message: 'a value this device stored can no longer be read' });
  const load = async () => {
    fs ??= await import('node:fs/promises');
    let text;
    try {
      text = await fs.readFile(path, 'utf8');
    } catch (e) {
      if (e?.code === 'ENOENT') return {};
      throw e;
    }
    let m;
    try { m = JSON.parse(text); } catch { throw unreadable(); }
    if (m === null || typeof m !== 'object' || Array.isArray(m) || Object.values(m).some(v => typeof v !== 'string')) throw unreadable();
    return m;
  };
  const save = async m => {
    const tmp = `${path}.${process.pid}.${Math.random().toString(36).slice(2)}.tmp`;
    const f = await fs.open(tmp, 'wx', 0o600);
    try {
      await f.writeFile(JSON.stringify(m));
      await f.sync();
    } finally {
      await f.close();
    }
    try {
      await fs.rename(tmp, path);
    } catch (e) {
      await fs.unlink(tmp).catch(() => {});
      throw e;
    }
  };
  const serial = op => {
    const next = queue.then(op, op);
    queue = next.catch(() => {});
    return next;
  };
  return {
    get: key => serial(async () => {
      const m = await load();
      return Object.hasOwn(m, key) ? m[key] : null;
    }),
    set: (key, value) => serial(async () => {
      const m = await load();
      m[key] = String(value);
      await save(m);
    }),
    delete: key => serial(async () => {
      const m = await load();
      if (!Object.hasOwn(m, key)) return;
      delete m[key];
      await save(m);
    }),
  };
}

/**
 * Encrypts every value under a non-extractable AES-GCM key. `backend` holds structured-clone
 * values (the CryptoKey itself and `{ iv, ct }` boxes) and offers
 * `get(key)`, `set(key, value)`, `delete(key)` and `putIfAbsent(key, value)`, which stores the
 * value only if the key is free and resolves to whichever value is stored (IndexedDB does this
 * in one transaction, so two tabs on a first run end up with the same wrapping key).
 * A value is bound to its key name, so boxes cannot be swapped between names.
 */
export function encryptedStorage(backend) {
  let wrapKey = null;
  const key = () => {
    wrapKey ??= (async () => {
      const k = await backend.get(WRAP_KEY);
      if (k) return k;
      const fresh = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      return backend.putIfAbsent(WRAP_KEY, fresh);
    })().catch(e => { wrapKey = null; throw e; });
    return wrapKey;
  };
  return {
    async get(name) {
      const box = await backend.get(VALUE + name);
      if (box === undefined || box === null) return null;
      // A key that cannot be loaded right now is a storage failure, not an unreadable value.
      const k = await key();
      try {
        const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: box.iv, additionalData: te.encode(name) }, k, box.ct);
        return td.decode(pt);
      } catch {
        throw new HaystashError({ code: 'storage_unreadable', message: 'a value this device stored can no longer be read' });
      }
    },
    async set(name, value) {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode(name) }, await key(), te.encode(String(value)));
      await backend.set(VALUE + name, { iv, ct: new Uint8Array(ct) });
    },
    async delete(name) { await backend.delete(VALUE + name); },
  };
}

/** An IndexedDB object store as a backend for `encryptedStorage`. */
export function indexedDbBackend(dbName = 'haystash-db') {
  let db = null;
  const open = () => {
    db ??= new Promise((resolve, reject) => {
      const q = indexedDB.open(dbName, 1);
      q.onupgradeneeded = () => q.result.createObjectStore('kv');
      q.onsuccess = () => resolve(q.result);
      q.onerror = () => reject(q.error);
      q.onblocked = () => reject(new Error('IndexedDB is blocked by another tab'));
    }).catch(e => { db = null; throw e; });
    return db;
  };
  /** Runs `fn(store, done)` in one transaction; resolves to what `done` was given. */
  const run = async (mode, fn) => {
    const d = await open();
    return new Promise((resolve, reject) => {
      const t = d.transaction('kv', mode);
      let out;
      fn(t.objectStore('kv'), v => { out = v; });
      t.oncomplete = () => resolve(out);
      t.onerror = () => reject(t.error);
      t.onabort = () => reject(t.error ?? new Error('IndexedDB transaction aborted'));
    });
  };
  return {
    get: key => run('readonly', (s, done) => { s.get(key).onsuccess = e => done(e.target.result); }),
    set: (key, value) => run('readwrite', s => { s.put(value, key); }),
    delete: key => run('readwrite', s => { s.delete(key); }),
    putIfAbsent: (key, value) => run('readwrite', (s, done) => {
      s.get(key).onsuccess = e => {
        const existing = e.target.result;
        if (existing === undefined) { s.put(value, key); done(value); } else done(existing);
      };
    }),
  };
}

/** The browser default: encrypted values in IndexedDB. */
export function browserStorage(dbName = 'haystash-db') {
  return encryptedStorage(indexedDbBackend(dbName));
}

/** `browserStorage()` where IndexedDB exists, otherwise `memoryStorage()`. */
export function defaultStorage() {
  return typeof indexedDB === 'undefined' ? memoryStorage() : browserStorage();
}

/**
 * This device's name as other devices see it when it asks for approval, from a browser's user
 * agent: "Chrome on Linux", "Safari on iPhone"; "Web browser" when the browser is not known.
 */
export function deviceNameFor(userAgent) {
  const ua = String(userAgent ?? '');
  const browsers = [[/Edg(e|A|iOS)?\//, 'Edge'], [/OPR\/|Opera/, 'Opera'], [/Firefox\/|FxiOS\//, 'Firefox'],
    [/Chrome\/|CriOS\//, 'Chrome'], [/Safari\//, 'Safari']];
  const systems = [[/iPhone/, 'iPhone'], [/iPad/, 'iPad'], [/Android/, 'Android'], [/CrOS/, 'ChromeOS'],
    [/Mac OS X|Macintosh/, 'macOS'], [/Windows/, 'Windows'], [/Linux/, 'Linux']];
  const browser = browsers.find(([re]) => re.test(ua))?.[1];
  const system = systems.find(([re]) => re.test(ua))?.[1];
  if (!browser) return 'Web browser';
  return system ? `${browser} on ${system}` : browser;
}

// ---- Local stores for offline tables (SPEC §8, "Offline tables") ----
//
// The local copy of offline tables is kept in a local store. Every value in it is a record the
// WebAssembly client sealed under the device storage key: opaque bytes here. An adapter is
// `{ open(ns) }`, and `open(ns)` gives the records of one namespace (one server and user):
//
//   get(store, key)  → Uint8Array, or null
//   list(store)      → [[key, Uint8Array], …] in key order
//   write(ops)       → all of `ops` or none of them: `{ store, key, value }` puts,
//                      `{ store, key, delete: true }` deletes one record,
//                      `{ store, clear: true }` deletes every record of a store
//   wipe()           → deletes every record of the namespace
//
// `store` is `row:<table>`, `outbox` or `meta`; keys are strings.

const LOCAL_OP = op => {
  if (op === null || typeof op !== 'object' || typeof op.store !== 'string') throw new TypeError('a local write names a store');
  if (!op.clear && typeof op.key !== 'string') throw new TypeError('a local write names a key');
  if (!op.clear && !op.delete && !(op.value instanceof Uint8Array)) throw new TypeError('a local record is bytes');
};

/**
 * Keeps the local copy in memory: nothing survives the process. The default in Node. The same
 * adapter given to two clients is one store, as a browser's IndexedDB would be.
 */
export function memoryLocalStore() {
  const spaces = new Map(); // ns → Map(store → Map(key → bytes))
  return {
    open(ns) {
      const store = name => {
        if (!spaces.has(ns)) spaces.set(ns, new Map());
        const s = spaces.get(ns);
        if (!s.has(name)) s.set(name, new Map());
        return s.get(name);
      };
      return {
        async get(name, key) {
          const v = spaces.get(ns)?.get(name)?.get(key);
          return v ? v.slice() : null;
        },
        async list(name) {
          const m = spaces.get(ns)?.get(name);
          if (!m) return [];
          return [...m.keys()].sort().map(k => [k, m.get(k).slice()]);
        },
        async write(ops) {
          ops.forEach(LOCAL_OP); // checked first: all or nothing
          for (const op of ops) {
            if (op.clear) store(op.store).clear();
            else if (op.delete) store(op.store).delete(op.key);
            else store(op.store).set(op.key, op.value.slice());
          }
        },
        async wipe() { spaces.delete(ns); },
      };
    },
    /** Every record held, as `[ns, store, key, bytes]`: what is at rest, for tests. */
    records() {
      const out = [];
      for (const [ns, s] of spaces) for (const [name, m] of s) for (const [k, v] of m) out.push([ns, name, k, v.slice()]);
      return out;
    },
  };
}

/**
 * Keeps the local copy in IndexedDB (database `dbName`, one object store `records` keyed by
 * `[ns, store, key]`): the default in browsers. Each `write` is one transaction.
 */
export function indexedDbLocalStore(dbName = 'haystash-db-local') {
  let db = null;
  const open = () => {
    db ??= new Promise((resolve, reject) => {
      const q = indexedDB.open(dbName, 1);
      q.onupgradeneeded = () => q.result.createObjectStore('records');
      q.onsuccess = () => {
        const d = q.result;
        d.onversionchange = () => { d.close(); db = null; };
        resolve(d);
      };
      q.onerror = () => reject(q.error);
      q.onblocked = () => reject(new Error('IndexedDB is blocked by another tab'));
    }).catch(e => { db = null; throw e; });
    return db;
  };
  const run = async (mode, fn) => {
    const d = await open();
    return new Promise((resolve, reject) => {
      const t = mode === 'readwrite' ? d.transaction('records', mode, { durability: 'strict' }) : d.transaction('records', mode);
      let out;
      fn(t.objectStore('records'), v => { out = v; });
      t.oncomplete = () => resolve(out);
      t.onerror = () => reject(t.error);
      t.onabort = () => reject(t.error ?? new Error('IndexedDB transaction aborted'));
    });
  };
  // `[ns, store, …]` sorts below `[ns, store, []]`: an array sorts after every string.
  const range = (ns, name) => (name === undefined
    ? IDBKeyRange.bound([ns], [ns, []])
    : IDBKeyRange.bound([ns, name], [ns, name, []]));
  return {
    /** Survives a reload: its key must too (see `offlineOptions`). */
    persistent: true,
    open(ns) {
      return {
        get: (name, key) => run('readonly', (s, done) => {
          s.get([ns, name, key]).onsuccess = e => done(e.target.result ? new Uint8Array(e.target.result) : null);
        }),
        list: name => run('readonly', (s, done) => {
          const out = [];
          done(out);
          s.openCursor(range(ns, name)).onsuccess = e => {
            const c = e.target.result;
            if (!c) return;
            out.push([c.key[2], new Uint8Array(c.value)]);
            c.continue();
          };
        }),
        write: ops => {
          ops.forEach(LOCAL_OP);
          return run('readwrite', s => {
            for (const op of ops) {
              if (op.clear) s.delete(range(ns, op.store));
              else if (op.delete) s.delete([ns, op.store, op.key]);
              else s.put(op.value, [ns, op.store, op.key]);
            }
          });
        },
        wipe: () => run('readwrite', s => { s.delete(range(ns)); }),
      };
    },
  };
}

/** `indexedDbLocalStore()` where IndexedDB exists, otherwise `memoryLocalStore()`. */
export function defaultLocalStore() {
  return typeof indexedDB === 'undefined' ? memoryLocalStore() : indexedDbLocalStore();
}

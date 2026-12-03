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
    async get(key) { return m.has(key) ? m.get(key) : null; },
    async set(key, value) { m.set(key, String(value)); },
    async delete(key) { m.delete(key); },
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

// Where a device keeps its own factors and the manifest state (SPEC §3.1, §8).
//
// A storage is `{ get(key) -> string | null, set(key, value), delete(key) }`, all async.
// In a browser the default is `browserStorage()`: values are encrypted with AES-GCM under a
// non-extractable WebCrypto key kept in IndexedDB, so page scripts can use the key but never
// read it out. This at-rest wrapping is the only cryptography in JavaScript; everything else
// happens in the WebAssembly client.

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
 * values (the CryptoKey itself and `{ iv, ct }` boxes): IndexedDB in a browser.
 * A value is bound to its key name, so boxes cannot be swapped between names. A box that does
 * not decrypt reads as absent.
 */
export function encryptedStorage(backend) {
  let wrapKey;
  const key = () => (wrapKey ??= (async () => {
    let k = await backend.get(WRAP_KEY);
    if (!k) {
      k = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      await backend.set(WRAP_KEY, k);
    }
    return k;
  })());
  return {
    async get(name) {
      const box = await backend.get(VALUE + name);
      if (!box) return null;
      try {
        const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: box.iv, additionalData: te.encode(name) }, await key(), box.ct);
        return td.decode(pt);
      } catch {
        return null;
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
  let db;
  const open = () => (db ??= new Promise((resolve, reject) => {
    const q = indexedDB.open(dbName, 1);
    q.onupgradeneeded = () => q.result.createObjectStore('kv');
    q.onsuccess = () => resolve(q.result);
    q.onerror = () => reject(q.error);
  }));
  const run = async (mode, fn) => {
    const d = await open();
    return new Promise((resolve, reject) => {
      const t = d.transaction('kv', mode);
      const q = fn(t.objectStore('kv'));
      t.oncomplete = () => resolve(q.result);
      t.onerror = () => reject(t.error);
    });
  };
  return {
    get: key => run('readonly', s => s.get(key)),
    set: (key, value) => run('readwrite', s => s.put(value, key)).then(() => {}),
    delete: key => run('readwrite', s => s.delete(key)).then(() => {}),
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

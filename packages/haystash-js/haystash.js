// @haystash/sdk for browsers: the Rust SDK compiled to WebAssembly (./pkg). This file only
// supplies what a browser must: fetch, a timer, encrypted local storage for this device's own
// factors, and a WebSocket for "something changed" pings. No cryptography, no protocol logic.

import init, { Client, Vault as WasmVault } from './pkg/haystash_wasm.js';

export async function boot() { await init(); }

export class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

/** Browser transport for the Rust SDK: fetch + node health + an offline switch. */
function transport(owner) {
  const nodeOf = url => owner.nodes.findIndex(n => url.startsWith(n + '/'));
  return async (method, url, headers, body) => {
    const i = nodeOf(url);
    if (i >= 0 && owner.offline) return { status: 0, body: new Uint8Array() };
    try {
      const h = JSON.parse(headers);
      if (body) h['content-type'] = 'application/json';
      const r = await fetch(url, { method, headers: h, body: body || undefined });
      if (i >= 0) owner.mark(i, r.status < 500);
      return { status: r.status, body: new Uint8Array(await r.arrayBuffer()) };
    } catch {
      if (i >= 0) owner.mark(i, false);
      return { status: 0, body: new Uint8Array() };
    }
  };
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
/** A node's realtime endpoint: nodes are either absolute URLs (a hosted network) or paths on
 *  this origin (a local devnet behind the app server's proxy). */
const wsUrl = n => /^https?:/.test(n) ? n.replace(/^http/, 'ws') + '/v1/subscribe'
  : (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + n + '/v1/subscribe';

/** Wraps the WASM client: tracks node health, can go offline, parses JSON results. */
export class Haystash {
  constructor(config) {
    this.registry = config.registry;
    this.nodes = config.registry.nodes.map(n => n.url);
    this.offline = false;
    this.health = this.nodes.map(() => null);
    this.listeners = new Set();
    this.client = new Client('', JSON.stringify(config.registry), transport(this), sleep);
    return new Proxy(this, { get: (t, k) => k in t ? t[k] : (...a) => t.call(k, ...a) });
  }
  get quorum() { return Math.floor(this.registry.replicas / 2) + 1; }
  mark(i, ok) { this.health[i] = ok; for (const fn of this.listeners) fn(); }
  onHealth(fn) { this.listeners.add(fn); }
  async call(method, ...args) {
    try { return JSON.parse(await this.client[method](...args)); }
    catch (e) { throw new ApiError(0, (e && e.message) || String(e)); }
  }
  /** Realtime: content-free pings when a stream changes, from every node. */
  subscribe(streams, onChange) {
    let closed = false;
    const sockets = [];
    const open = async (n, i) => {
      if (closed) return;
      const ws = new WebSocket(wsUrl(n));
      sockets[i] = ws;
      ws.onopen = async () => ws.send(JSON.stringify({ sub: await this.call('subscribeAuth', JSON.stringify(streams())) }));
      let live = false;   // on every (re)connect, resync once: pings sent while down are gone
      ws.onmessage = ev => { try { const m = JSON.parse(ev.data); if (m.ok > 0 && !live) { live = true; onChange(null); } else if (m.s || m.resync) onChange(m.s || null); } catch {} };
      ws.onclose = () => { if (!closed) setTimeout(() => open(n, i), 1500); };
    };
    this.nodes.forEach(open);
    return () => { closed = true; sockets.forEach(s => s && s.close()); };
  }
}

/**
 * Vault mode: local-first with no backend and no accounts. One code opens the same data on
 * any device; storage nodes only ever hold ciphertext. Everything runs in the Rust SDK.
 *
 *   const v = await openVault(registry);          // new vault
 *   const v = await openVault(registry, code);    // the same vault on another device
 *   await v.write('todos', [{ col: 'items', doc: 'a', set: { title: 'Milk' } }]);
 *   await v.sync('todos');
 *   const items = await v.list('todos', 'items');
 */
export async function openVault(registry, code = '') {
  const state = { nodes: registry.nodes.map(n => n.url), offline: false, health: registry.nodes.map(() => null), listeners: new Set(),
    mark(i, ok) { this.health[i] = ok; for (const fn of this.listeners) fn(); } };
  const v = new WasmVault(JSON.stringify(registry), code, transport(state), sleep);
  const call = async (m, ...a) => JSON.parse(await v[m](...a));
  return {
    state,
    code: () => call('code'),
    write: (name, changes) => call('write', name, JSON.stringify(changes)),
    sync: name => call('sync', name),
    list: (name, col) => call('list', name, col),
    pending: name => call('pending', name),
    exportState: name => call('exportState', name),
    importState: (name, state) => call('importState', name, state),
    serverView: name => call('serverView', name),
    streamId: name => call('streamId', name),
    /** Realtime "something changed" pings for one stream, from each node that holds it.
     *  `onChange` also fires whenever a subscription is (re)established, so nothing written
     *  while the socket was down, or before a brand-new stream reached its nodes, is missed. */
    subscribe(name, onChange) {
      let closed = false;
      const sockets = [];
      const open = (n, wait = 1000) => {
        if (closed) return;
        const ws = new WebSocket(wsUrl(n));
        sockets.push(ws);
        let live = false;
        const sub = async () => ws.readyState === 1 && ws.send(JSON.stringify({ sub: await call('subscribeAuth', name) }));
        ws.onopen = sub;
        ws.onmessage = ev => {
          let m = {}; try { m = JSON.parse(ev.data); } catch {}
          if (m.ok === 0) { setTimeout(sub, wait); wait = Math.min(wait * 2, 30000); }   // stream not on this node yet
          else if (m.ok > 0 && !live) { live = true; onChange(); }
          else if (m.s || m.resync) onChange();
        };
        ws.onclose = () => { if (!closed) setTimeout(() => open(n), 1500); };
      };
      call('targets', name).then(ts => ts.forEach(i => open(state.nodes[i])));
      return () => { closed = true; sockets.forEach(s => s.close()); };
    },
  };
}

/** The platform's own HTTP API (accounts and membership metadata). */
export async function api(method, path, body, token) {
  const headers = { 'content-type': 'application/json' };
  if (token) headers.authorization = 'Bearer ' + token;
  let r;
  try { r = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) }); }
  catch { throw new ApiError(0, 'Can’t reach Casefile. Check your connection.'); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new ApiError(r.status, data.error || `Request failed (${r.status})`);
  return data;
}

// ---- this device's factors, encrypted at rest ---------------------------------------------
// A non-extractable AES-GCM key (WebCrypto, kept in IndexedDB) encrypts the stored device
// credentials: page scripts can use it but never read its bytes. Optionally a passkey (WebAuthn
// PRF) adds a second lock that needs a user gesture.

const te = new TextEncoder(), td = new TextDecoder();
const b64e = u8 => btoa(String.fromCharCode(...new Uint8Array(u8)));
const b64d = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const idb = () => new Promise((res, rej) => { const q = indexedDB.open('casefile', 1); q.onupgradeneeded = () => q.result.createObjectStore('keys'); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
const idbGet = async k => { const db = await idb(); return new Promise(res => { const q = db.transaction('keys').objectStore('keys').get(k); q.onsuccess = () => res(q.result); }); };
const idbPut = async (k, v) => { const db = await idb(); return new Promise(res => { const t = db.transaction('keys', 'readwrite'); t.objectStore('keys').put(v, k); t.oncomplete = res; }); };
async function wrapKey() {
  let k = await idbGet('device-wrap');
  if (!k) { k = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); await idbPut('device-wrap', k); }
  return k;
}
const enc = async (k, text) => { const iv = crypto.getRandomValues(new Uint8Array(12)); return { iv: b64e(iv), ct: b64e(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, te.encode(text))) }; };
const dec = async (k, box) => td.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(box.iv) }, k, b64d(box.ct)));
const SALT = te.encode('casefile-device:v3');
async function passkeyKey(id) {
  const a = await navigator.credentials.get({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), allowCredentials: [{ type: 'public-key', id: b64d(id) }], userVerification: 'required', extensions: { prf: { eval: { first: SALT } } } } });
  const out = a.getClientExtensionResults().prf?.results?.first;
  if (!out) throw new Error('This passkey can’t encrypt (no PRF support).');
  const base = await crypto.subtle.importKey('raw', out, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: SALT, info: te.encode('device') }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export const devices = {
  async all() { const raw = localStorage.getItem('cf.devices.v3'); if (!raw) return {}; try { return JSON.parse(await dec(await wrapKey(), JSON.parse(raw))); } catch { return {}; } },
  async save(all) { localStorage.setItem('cf.devices.v3', JSON.stringify(await enc(await wrapKey(), JSON.stringify(all)))); },
  async get(email) {
    const e = (await this.all())[email.trim().toLowerCase()];
    if (!e) return null;
    return e.passkey ? JSON.parse(await dec(await passkeyKey(e.passkey), e.sealed)) : e;
  },
  async put(email, creds) { const a = await this.all(); a[email.trim().toLowerCase()] = creds; await this.save(a); },
  async drop(email) { const a = await this.all(); delete a[email.trim().toLowerCase()]; await this.save(a); },
  async hasPasskey(email) { return !!(await this.all())[email.trim().toLowerCase()]?.passkey; },
  async addPasskey(email, creds) {
    const c = await navigator.credentials.create({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), rp: { name: 'Casefile' },
      user: { id: te.encode(creds.user_id).slice(0, 64), name: email, displayName: email }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' }, extensions: { prf: { eval: { first: SALT } } } } });
    if (c.getClientExtensionResults().prf?.enabled === false) throw new Error('This browser or authenticator can’t encrypt with a passkey (PRF).');
    const id = b64e(c.rawId);
    const a = await this.all();
    a[email.trim().toLowerCase()] = { passkey: id, sealed: await enc(await passkeyKey(id), JSON.stringify(creds)), user_id: creds.user_id };
    await this.save(a);
  },
};

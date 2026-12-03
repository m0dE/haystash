// Storage adapters: values round-trip; the encrypted one keeps only ciphertext under a
// non-extractable key, bound to each value's name.

import assert from 'node:assert/strict';
import test from 'node:test';
import { deviceNameFor, encryptedStorage, memoryStorage } from '../storage.js';

/** What IndexedDB is in a browser: a map of structured-clone values. */
function mapBackend() {
  const m = new Map();
  return {
    m,
    async get(k) { return m.get(k); },
    async set(k, v) { m.set(k, v); },
    async delete(k) { m.delete(k); },
    async putIfAbsent(k, v) {
      await null; // as IndexedDB: the check and the write happen together, after a turn
      if (!m.has(k)) m.set(k, v);
      return m.get(k);
    },
  };
}

test('memory storage round-trips', async () => {
  const s = memoryStorage();
  assert.equal(await s.get('k'), null);
  await s.set('k', '{"a":1}');
  assert.equal(await s.get('k'), '{"a":1}');
  await s.delete('k');
  assert.equal(await s.get('k'), null);
});

test('encrypted storage round-trips and stores only ciphertext', async () => {
  const backend = mapBackend();
  const s = encryptedStorage(backend);
  const secret = JSON.stringify({ device_secret: 'a device factor', device_seed: 'another one' });
  assert.equal(await s.get('device/ada'), null);
  await s.set('device/ada', secret);
  await s.set('manifest', '{"version":3}');
  assert.equal(await s.get('device/ada'), secret);
  assert.equal(await s.get('manifest'), '{"version":3}');

  const key = backend.m.get('wrap-key');
  assert.equal(key.type, 'secret');
  assert.equal(key.extractable, false, 'the wrapping key cannot be read out');
  await assert.rejects(crypto.subtle.exportKey('raw', key));
  const raw = new TextDecoder().decode(backend.m.get('value:device/ada').ct);
  assert.ok(!raw.includes('a device factor'), 'only ciphertext is stored');

  // A reload: a new adapter over the same backend reads the same values.
  const again = encryptedStorage(backend);
  assert.equal(await again.get('device/ada'), secret);

  // A box moved to another name, or modified, is there but unreadable: never "absent".
  backend.m.set('value:device/eve', backend.m.get('value:device/ada'));
  await assert.rejects(again.get('device/eve'), e => e.code === 'storage_unreadable');
  const box = backend.m.get('value:manifest');
  box.ct[0] ^= 1;
  await assert.rejects(again.get('manifest'), e => e.code === 'storage_unreadable' && e.name === 'HaystashError');
  assert.equal(await again.get('never-set'), null);

  await s.delete('device/ada');
  assert.equal(await again.get('device/ada'), null);
});

test('two tabs on a first run end up with one wrapping key', async () => {
  const backend = mapBackend();
  const tabA = encryptedStorage(backend);
  const tabB = encryptedStorage(backend);
  await Promise.all([tabA.set('a', 'from A'), tabB.set('b', 'from B')]);
  assert.equal(await tabB.get('a'), 'from A');
  assert.equal(await tabA.get('b'), 'from B');
  assert.equal(await encryptedStorage(backend).get('a'), 'from A');
});

test('a wrapping key that cannot be loaded is a storage failure, not an unreadable value', async () => {
  const backend = mapBackend();
  await encryptedStorage(backend).set('manifest', '{"version":1}');
  const get = backend.get;
  backend.get = async k => {
    if (k === 'wrap-key') throw new Error('IndexedDB is blocked by another tab');
    return get(k);
  };
  await assert.rejects(encryptedStorage(backend).get('manifest'), e => e.code !== 'storage_unreadable');
  // Through createClient: storage_failed, so the app can simply retry.
  const { createClient } = await import('../db.js');
  const { cannedFetch, emptyManifest } = await import('./support.mjs');
  await assert.rejects(
    createClient('https://db.test', { fetch: cannedFetch(() => emptyManifest), storage: encryptedStorage(backend) }),
    e => e.code === 'storage_failed',
  );
  backend.get = get;
  assert.equal(await encryptedStorage(backend).get('manifest'), '{"version":1}');
});

test('the default device name in a browser names the browser and the system', () => {
  const cases = [
    ['Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 'Chrome on Linux'],
    ['Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36', 'Chrome on Linux'],
    ['Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1', 'Safari on iPhone'],
    ['Mozilla/5.0 (iPad; CPU OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/120.0 Mobile/15E148 Safari/604.1', 'Chrome on iPad'],
    ['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15', 'Safari on macOS'],
    ['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0', 'Edge on macOS'],
    ['Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0', 'Firefox on Windows'],
    ['Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36', 'Chrome on Android'],
    ['Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 'Chrome on ChromeOS'],
    ['SomethingNew/1.0', 'Web browser'],
    ['', 'Web browser'],
    [undefined, 'Web browser'],
  ];
  for (const [ua, name] of cases) assert.equal(deviceNameFor(ua), name, ua);
});

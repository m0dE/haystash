// Storage adapters: values round-trip; the encrypted one keeps only ciphertext under a
// non-extractable key, bound to each value's name.

import assert from 'node:assert/strict';
import test from 'node:test';
import { encryptedStorage, memoryStorage } from '../storage.js';

/** What IndexedDB is in a browser: a map of structured-clone values. */
function mapBackend() {
  const m = new Map();
  return {
    m,
    async get(k) { return m.get(k); },
    async set(k, v) { m.set(k, v); },
    async delete(k) { m.delete(k); },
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

  // A box moved to another name, or modified, reads as absent.
  backend.m.set('value:device/eve', backend.m.get('value:device/ada'));
  assert.equal(await again.get('device/eve'), null);
  const box = backend.m.get('value:manifest');
  box.ct[0] ^= 1;
  assert.equal(await again.get('manifest'), null);

  await s.delete('device/ada');
  assert.equal(await again.get('device/ada'), null);
});

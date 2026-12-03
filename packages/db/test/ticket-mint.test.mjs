// createServiceClient(...).auth.createTicket against a real haystash-db server (server.mjs):
// the backend half of "the app keeps its own sign-in" (SPEC §7 item 17).

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createServiceClient } from '../server.js';
import { startServer } from './server.mjs';

let srv;
before(async () => {
  srv = await startServer();
});
after(() => srv?.stop());

test('createTicket returns a ticket the Key Gate redeems once', async () => {
  const db = createServiceClient(srv.url, srv.serviceKey);
  const r = await db.auth.createTicket({ id: 'app_1', email: 'one@example.com', name: 'One' });
  assert.equal(r.error, null, r.error && `${r.error.code}: ${r.error.message}`);
  assert.equal(typeof r.data.ticket, 'string');
  assert.ok(r.data.ticket.length >= 43);
  assert.equal(r.data.expiresIn, 60);
  assert.deepEqual(Object.keys(r.data).sort(), ['expiresIn', 'ticket']);
  const redeem = () => fetch(`${srv.url}/gate/v1/ticket`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ ticket: r.data.ticket }),
  });
  const first = await redeem();
  assert.equal(first.status, 200);
  assert.equal((await first.json()).user_id, 'app_1');
  assert.equal((await redeem()).status, 401);
});

test('a bad id is the server\'s invalid_id; a missing one is a TypeError', async () => {
  const db = createServiceClient(srv.url, srv.serviceKey);
  const r = await db.auth.createTicket({ id: 'not an id!' });
  assert.equal(r.data, null);
  assert.equal(r.error.code, 'invalid_id');
  assert.equal(r.error.status, 400);
  for (const bad of [undefined, {}, { id: '' }, { id: 7 }]) {
    assert.throws(() => db.auth.createTicket(bad), TypeError);
  }
});

test('only the service key mints', async () => {
  const db = createServiceClient(srv.url, `hsk_${'A'.repeat(43)}`);
  const r = await db.auth.createTicket({ id: 'app_2' });
  assert.equal(r.data, null);
  assert.equal(r.error.status, 401);
});

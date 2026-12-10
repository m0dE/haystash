// The hotel's rules that run on the device, in Node: room conflicts, the front desk's lists,
// room-name ranges, amounts and dates. The whole app in a browser: scripts/e2e-hotel.mjs.
//   node --test apps/site/hotel/test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { data, conflictFor, deskBuckets, parseRoomNames, toNumeric, addDays, nights } from './store.js';
import { PINNED as pinned } from './schema.js';

const b = (id, room_id, check_in, check_out, state = 0) => ({ id, room_id, check_in, check_out, state });

test('a room is taken only by an occupying booking on an overlapping night', () => {
  data.bookings = [b('a', 'r1', '2026-12-10', '2026-12-13'), b('c', 'r1', '2026-12-20', '2026-12-22', 4)];
  const ask = (check_in, check_out, extra = {}) => conflictFor({ room_id: 'r1', check_in, check_out, state: 0, ...extra })?.id ?? null;
  assert.equal(ask('2026-12-12', '2026-12-14'), 'a');            // overlaps the last night
  assert.equal(ask('2026-12-13', '2026-12-15'), null);           // arrives the day it leaves
  assert.equal(ask('2026-12-08', '2026-12-10'), null);           // leaves the day it arrives
  assert.equal(ask('2026-12-09', '2026-12-14'), 'a');            // wraps it
  assert.equal(ask('2026-12-20', '2026-12-21'), null);           // the other one is cancelled
  assert.equal(ask('2026-12-11', '2026-12-12', { id: 'a' }), null); // a booking never clashes with itself
  assert.equal(ask('2026-12-11', '2026-12-12', { state: 4 }), null); // a cancelled booking holds nothing
  assert.equal(conflictFor({ room_id: 'r2', check_in: '2026-12-11', check_out: '2026-12-12', state: 0 }), null);
});

test('front desk: arrivals today, departures due or overdue, guests in house', () => {
  data.rooms = [{ id: 'r1', name: '101' }, { id: 'r2', name: '102' }, { id: 'r3', name: '103' }, { id: 'r4', name: '104' }];
  data.bookings = [
    b('arrive', 'r2', '2026-12-10', '2026-12-11', 0),
    b('arrive-later', 'r1', '2026-12-11', '2026-12-12', 0),
    b('leave', 'r1', '2026-12-08', '2026-12-10', 1),
    b('overdue', 'r4', '2026-12-07', '2026-12-09', 1),
    b('stay', 'r3', '2026-12-09', '2026-12-12', 1),
    b('gone', 'r3', '2026-12-01', '2026-12-09', 2),
  ];
  const d = deskBuckets('2026-12-10');
  assert.deepEqual(d.arrivals.map(x => x.id), ['arrive']);
  assert.deepEqual(d.departures.map(x => x.id), ['leave', 'overdue']);
  assert.deepEqual(d.inHouse.map(x => x.id), ['stay']);
});

test('room names: ranges keep their padding, duplicates go, at most 200', () => {
  assert.deepEqual(parseRoomNames('101-103, 201, Garden suite\n201'), ['101', '102', '103', '201', 'Garden suite']);
  assert.deepEqual(parseRoomNames('01-03'), ['01', '02', '03']);
  assert.deepEqual(parseRoomNames('5-3'), ['5-3']);
  assert.equal(parseRoomNames('1-1000').length, 1);
});

test('amounts become the exact decimal string a numeric column takes', () => {
  assert.equal(toNumeric('120'), '120.00');
  assert.equal(toNumeric('89,5'), '89.50');
  assert.equal(toNumeric(''), null);
  assert.equal(toNumeric('12.345'), undefined);
  assert.equal(toNumeric('-5'), undefined);
});

test('calendar days', () => {
  assert.equal(addDays('2026-12-31', 1), '2027-01-01');
  assert.equal(addDays('2027-03-28', -1), '2027-03-27');
  assert.equal(nights('2026-12-10', '2026-12-13'), 3);
});

test('every column the app writes is pinned as locked', () => {
  assert.equal(pinned.length, 26);
  assert.ok(pinned.includes('guests.name') && pinned.includes('bookings.check_in') && pinned.includes('bookings.notes'));
});

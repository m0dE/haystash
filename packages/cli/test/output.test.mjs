// Printing results the server could not fully count (SPEC §6.3: counts are null after 10 s).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render } from '../src/output.js';

test('counts the server did not finish are printed as "not counted"', () => {
  const status = render({
    command: 'status', server: 'https://db.example.com', connection: 'https', project: 'p_X', postgres: '17.2', tables: 3,
    locked_columns: 1, locking_columns: 1, waiting_cells: null, users: 4, imported_unclaimed: 2, manifest_version: 5,
  });
  assert.match(status, /1 still locking \(waiting values not counted\)/);
  assert.match(status, /Connection:\s+https/);
  const report = {
    table: 'notes', column: 'body', type: 'text', rows_total: 3, rows_null: 0, rows_sealable_now: 3, rows_waiting: 0,
    owners_waiting: 0, rows_owner_deleted: 0, rows_owner_without_keys: 0, blockers: [],
  };
  const lock = render({
    command: 'lock', table: 'notes', column: 'body', dry_run: false, report, blocked: false, aborted: false, state: 'locking',
    progress: { state: 'locking', waiting_rows: null, sealed_rows: null, device_rows: null }, waiting_for_users: false, stalled: true, notes: [],
  });
  assert.match(lock, /notes\.body is locking: sealed values not counted, waiting values not counted/);
});

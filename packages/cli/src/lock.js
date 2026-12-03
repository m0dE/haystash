// `haystash lock <table>.<column>` (SPEC §5): the dry-run report, a typed confirmation, the
// lock itself, then progress until the column is `locked` or only users who have not signed in
// yet are left.

import { ApiError } from './client.js';

const sleep = ms => new Promise(r => setTimeout(r, ms));

/**
 * @param {object} a
 * @param {(expected: string) => Promise<boolean>} a.confirm  asks the person to type `expected`
 * @param {object} a.opts  { dryRun, yes, wait = true, pollMs = 1000, stallMs = 75000 }
 */
export async function lockColumn({ client, table, column, opts, confirm, io }) {
  const { dryRun = false, yes = false, wait = true, pollMs = 1000, stallMs = 75_000 } = opts;
  const result = {
    command: 'lock',
    table,
    column,
    dry_run: dryRun,
    report: null,
    blocked: false,
    aborted: false,
    state: null,
    progress: null,
    waiting_for_users: false,
    stalled: false,
    current: null,
    notes: [],
  };
  result.report = await client.lockReport(table, column);
  result.blocked = result.report.blockers.length > 0;
  // Locked or still locking: which one, and how far, is in the table's lock state.
  if (result.report.blockers.some(b => b.code === 'already_locked')) result.current = lockOf(await client.table(table), column);
  if (dryRun || result.blocked) return result;

  const target = `${table}.${column}`;
  if (!yes && !(await confirm(target))) {
    result.aborted = true;
    return result;
  }

  let started;
  try {
    started = await client.lockStart(table, column);
  } catch (e) {
    if (e instanceof ApiError && e.code === 'lock_blocked') {
      // Something changed between the dry run and the lock.
      result.report = e.body?.report ?? result.report;
      result.blocked = true;
      return result;
    }
    if (e instanceof ApiError && e.code === 'manifest_pending') {
      result.notes.push('the lock is in force in Postgres; the server will finish recording it in the manifest by itself');
      started = { state: 'locking' };
    } else throw e;
  }
  result.state = started.state;
  if (!wait) {
    result.progress = lockOf(await client.table(table), column);
    return result;
  }

  // The sealer runs right after the lock starts and then every 60 s (§5).
  let last = null;
  let lastChange = Date.now();
  for (;;) {
    const lock = lockOf(await client.table(table), column);
    result.progress = lock;
    result.state = lock?.state ?? result.state;
    if (!lock || lock.state === 'locked') break;
    const sealed = lock.sealed_rows === null || lock.device_rows === null ? 'not counted' : lock.sealed_rows + lock.device_rows;
    io.progress(`${target}: ${sealed} sealed, ${lock.waiting_rows ?? 'not counted'} waiting`);
    // A count is null when the server could not count in time (SPEC §6.3): keep polling.
    // Values of imported users who have not signed in wait for them; values whose owner has an
    // account without keys (a Key Gate anomaly the server logs) wait too.
    if (lock.waiting_rows !== null && lock.waiting_rows <= result.report.rows_waiting + (result.report.rows_owner_without_keys ?? 0)) {
      result.waiting_for_users = lock.waiting_rows > 0;
      break;
    }
    if (lock.waiting_rows !== last) {
      last = lock.waiting_rows;
      lastChange = Date.now();
    } else if (Date.now() - lastChange > stallMs) {
      result.stalled = true;
      break;
    }
    await sleep(pollMs);
  }
  return result;
}

function lockOf(table, column) {
  return table?.columns.find(c => c.name === column)?.lock ?? null;
}

/** Exit code for a lock result: 0 locked or locking, 2 blockers, 1 otherwise. */
export function lockExitCode(r) {
  if (r.blocked) return 2;
  if (r.aborted) return 1;
  return 0;
}

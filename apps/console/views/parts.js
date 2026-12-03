// Pieces shared by several screens.
import { api } from '../api.js';
import { h, num, plural, counted, icon, toast, failed } from '../ui.js';

export const ACCESS = {
  private: { title: 'Private', line: 'Only your backend, with the service key, can read or write. Signed-in users and visitors get nothing.' },
  owner: { title: 'Owner', line: 'Each signed-in user can read and change only their own rows. Your backend still reaches every row.' },
  public_read: { title: 'Public read', line: 'Anyone can read every row, signed in or not. Signed-in users change only their own rows.' },
};

export const TYPES = ['text', 'integer', 'bigint', 'numeric', 'boolean', 'timestamptz', 'date', 'jsonb', 'uuid', 'double precision'];

export function stateTag(state) {
  const label = { locked: 'Locked', locking: 'Locking', dropped: 'Dropped' }[state] || 'Readable';
  return h('span', { class: ['tag', state || 'readable'] }, label);
}

/** Sealed (device + sealed) against waiting, for a column's lock counts. */
export function progressBar(lock, { large = false } = {}) {
  if (lock.waiting_rows == null) return h('div', { class: ['bar', large && 'large', 'uncounted'], role: 'img', 'aria-label': 'Not counted: counting this table took too long' });
  const done = lock.device_rows + lock.sealed_rows, waiting = lock.waiting_rows, total = done + waiting;
  const pct = n => total ? `${(n / total) * 100}%` : '0%';
  return h('div', { class: ['bar', large && 'large'], role: 'img', 'aria-label': `${num(done)} of ${num(total)} values are ciphertext, ${num(waiting)} waiting` },
    h('span', { class: 'bar-seg cipher', style: { width: pct(done) } }),
    h('span', { class: 'bar-seg waiting', style: { width: pct(waiting) } }));
}

/** One line describing a table's locked columns. */
export function lockSummary(t) {
  const locked = t.columns.filter(c => c.lock?.state === 'locked');
  const locking = t.columns.filter(c => c.lock?.state === 'locking');
  if (!locked.length && !locking.length) return h('span', { class: 'muted' }, 'Nothing locked');
  return h('span', { class: 'lock-summary' },
    locked.map(c => h('span', { class: 'chip locked' }, h('span', { class: 'mono' }, c.name))),
    locking.map(c => h('span', { class: 'chip locking' }, h('span', { class: 'mono' }, c.name), ` locking, ${counted(c.lock.waiting_rows, 'waiting value')}`)));
}

export const hasOwner = t => t.columns.some(c => c.name === 'owner');
export const hasLocked = t => t.columns.some(c => c.lock);

/** Locked columns whose `hs_lock_` constraint is missing from Postgres (SPEC §4.4). */
export const missingChecks = t => t.columns.filter(c => c.lock && c.lock.constraint_ok === false);

/** The line on a locked column whose database check is missing. */
export function checkFlag(c) {
  return c.lock?.constraint_ok === false ? h('span', { class: 'policy-flag' }, icon('alert'), 'The database’s own check on this column is missing') : null;
}

/**
 * The table is not as the server set it up (`policies_intact: false`): its row-level security was
 * changed in Postgres, or the database's own check on a locked column was dropped. The server
 * then refuses users and visitors the table, and with a missing check refuses schema changes too.
 * Repair (`POST …/policies/repair`) puts the check back and rebuilds the access rules.
 */
export function policiesWarning(t, done) {
  if (t.policies_intact !== false) return null;
  const missing = missingChecks(t);
  const err = h('p', { class: 'form-error', role: 'alert' });
  const btn = h('button', { class: 'btn secondary small', type: 'button', onclick: async () => {
    btn.disabled = true; btn.classList.add('busy'); err.textContent = '';
    try { await api.repair(t.name); toast(`Repaired ${t.name}`); await done(); }
    catch (x) {
      failed(btn, err, x);
      // Values that are neither a cell nor NULL: the server counts them and changes nothing.
      if (x.code === 'not_cells' && x.data.count != null) {
        const cols = (x.data.columns || []).map(c => `${c.name} (${num(c.count)})`).join(', ');
        err.textContent = `Repair cannot put the check back: ${plural(x.data.count, 'value')} ${x.data.count === 1 ? 'is' : 'are'} neither a cell nor NULL${cols ? `, in ${cols}` : ''}. Set ${x.data.count === 1 ? 'it' : 'them'} to NULL, or restore ${x.data.count === 1 ? 'it' : 'them'} from a backup, then repair again. Nothing was changed.`;
      }
    }
  } }, 'Repair');
  const names = missing.map((c, i) => [i ? ', ' : '', h('code', null, c.name)]);
  return h('section', { class: 'policy-alert', role: 'alert', 'aria-labelledby': 'policy-h' },
    missing.length ? h('div', { class: 'policy-text' },
      h('h2', { id: 'policy-h' }, icon('alert'), 'The database’s own check on a locked column is missing'),
      h('p', null, 'Someone with direct access to Postgres removed the check that makes the database refuse readable values in ', names, '. The server still refuses them through the API, but it refuses schema changes on this table, and users and visitors cannot reach it, until the check is back.'),
      h('p', { class: 'help' }, 'Repair puts the check back when every value in the column is a cell or NULL, and rebuilds the server’s policies for the current mode, ', h('strong', null, ACCESS[t.access]?.title || t.access), '.'),
      err)
    : h('div', { class: 'policy-text' },
      h('h2', { id: 'policy-h' }, icon('alert'), 'Users cannot reach this table'),
      h('p', null, 'Its row-level security in Postgres was changed outside the server: switched off, or one of the server’s own policies altered or removed. Until the rules are rebuilt, the server refuses this table to signed-in users and visitors. Your backend, with the service key, is not affected.'),
      h('p', { class: 'help' }, 'Repair rebuilds the server’s policies for the current mode, ', h('strong', null, ACCESS[t.access]?.title || t.access), ', and switches row-level security back on. Policies someone added by hand are left as they are.'),
      err),
    btn);
}

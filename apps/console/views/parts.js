// Pieces shared by several screens.
import { h, num, plural } from '../ui.js';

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
    locking.map(c => h('span', { class: 'chip locking' }, h('span', { class: 'mono' }, c.name), ` locking, ${plural(c.lock.waiting_rows, 'waiting value')}`)));
}

export const hasOwner = t => t.columns.some(c => c.name === 'owner');
export const hasLocked = t => t.columns.some(c => c.lock);

// The lock flow: dry-run report, deliberate confirmation, then honest progress (SPEC §5).
import { api } from '../api.js';
import { h, mount, num, plural, sheet, sheetHead, icon, confirmTyped, toast, failed } from '../ui.js';
import { progressBar } from './parts.js';

// Every blocker code the server reports (SPEC §6.3): what it means, and what to do about it.
const BLOCKERS = {
  no_primary_key: ['The table has no single-column primary key', 'Add one. The sealer finds each row by its key.'],
  no_owner_column: ['The table has no usable owner column', 'Add a text column named owner that holds each row’s user id, or convert the existing one to text. A value can only be locked to someone.'],
  access_public_read: ['The table is public read', 'Change its access to Owner or Private first. A locked value can be read only by its owner.'],
  rows_without_owner: ['Some rows have no known owner', 'Their owner is empty or is not a user or imported user. Import those users, set the rows’ owner to an existing user id, or delete the rows. Their values could never be sealed to anyone.'],
  column_is_primary_key: ['This is the primary key', 'The primary key stays readable. Choose another column.'],
  column_is_owner: ['This is the owner column', 'The owner column stays readable. Choose another column.'],
  already_locked: ['This column is already locked', 'There is nothing to do.'],
  column_has_index: ['An index uses this column', 'Drop the index first. Ciphertext cannot be indexed.'],
  column_has_default: ['The column has a default', 'Drop the default first. A default would be stored readable.'],
  column_has_foreign_key: ['A foreign key uses this column', 'Drop the foreign key first.'],
  column_is_generated: ['The column is generated', 'Drop the generated expression first.'],
  unsupported_type: ['This type cannot be locked', 'Only text, integer, bigint, numeric, boolean, timestamptz, date, jsonb, uuid and double precision can be locked. Convert the column to one of them in Postgres first, or leave it readable.'],
  column_has_dependents: ['Something else depends on this column', 'A view, rule, trigger, check constraint, statistics object or policy of your own uses it, and would break when the column is stored as ciphertext. Drop or change it first.'],
  unrepresentable_values: ['Some values have no exact form on a device', 'NaN and infinities in numeric or double precision columns, and jsonb numbers beyond 64-bit range or precision, cannot be carried exactly. Change those values first.'],
  value_too_large: ['Some values are larger than 1 MiB', 'A locked value is limited to 1 MiB. Shorten those values or move them elsewhere first.'],
  column_name_too_long: ['The column name is too long', 'The lock is enforced by a constraint named after the column, and Postgres limits that name. Rename the column to at most 55 bytes first.'],
};
// What a blocker's count counts.
const COUNTED = { rows_without_owner: 'row', unrepresentable_values: 'value', value_too_large: 'value', column_has_index: ['index', 'indexes'], column_has_foreign_key: 'foreign key', column_has_dependents: 'object' };
const blockerText = b => BLOCKERS[b.code] || [b.code.replace(/_/g, ' ').replace(/^./, c => c.toUpperCase()), ''];
const blockerCount = b => {
  const unit = COUNTED[b.code];
  return unit && b.count ? ` (${plural(b.count, ...[].concat(unit))})` : '';
};
const sentence = s => s ? s.charAt(0).toUpperCase() + s.slice(1) + (/[.?!]$/.test(s) ? '' : '.') : '';

/** Opens the lock sheet for table.column. `onChange` runs after the lock starts and when it completes. */
export function openLock(table, column, { onChange } = {}) {
  const name = `${table}.${column}`;
  let timer = null;
  return sheet({
    label: `Lock ${name}`, wide: true,
    onClose: () => clearTimeout(timer),
    render: close => {
      const body = h('div', { class: 'sheet-body lock-flow', 'aria-live': 'polite' }, h('p', { class: 'loading' }, 'Running a dry run'));
      const head = sheetHead(h('span', null, 'Lock ', h('span', { class: 'mono' }, name)), 'Dry run. Nothing has changed yet.', close);
      const dryRun = () => {
        mount(body, h('p', { class: 'loading' }, 'Running a dry run'));
        api.lockDryRun(table, column).then(report).catch(e => mount(body, h('div', { class: 'notice error' }, icon('alert'), h('p', null, e.message)),
          h('footer', { class: 'sheet-foot' }, h('button', { class: 'btn quiet', type: 'button', onclick: () => close() }, 'Close'), h('button', { class: 'btn secondary', type: 'button', onclick: dryRun }, 'Try again'))));
      };
      dryRun();

      function report(r) {
        const blocked = r.blockers.length > 0;
        const sealable = r.rows_sealable_now, waiting = r.rows_waiting, empty = r.rows_null;
        const removed = r.rows_owner_deleted || 0, nokeys = r.rows_owner_without_keys || 0;
        const stuck = Math.max(0, r.rows_total - sealable - waiting - empty - removed - nokeys);
        const total = Math.max(r.rows_total, 1);
        const pct = n => `${(n / total) * 100}%`;
        const input = h('input', { class: 'field mono', id: 'lock-confirm', autocomplete: 'off', spellcheck: 'false', disabled: blocked, 'aria-describedby': 'lock-confirm-why' });
        const go = h('button', { class: 'btn primary', type: 'submit', disabled: true }, 'Lock column');
        const err = h('p', { class: 'form-error', role: 'alert' });
        input.addEventListener('input', () => { go.disabled = blocked || input.value !== name; });

        const seg = (cls, n) => n ? h('span', { class: ['seg', cls], style: { width: pct(n) } }) : null;
        const parts = [[sealable, 'sealed now'], [waiting, 'waiting'], [removed, 'removed'], [nokeys, 'left readable'], [stuck, 'without an owner'], [empty, 'empty']].filter(([n]) => n);
        const partition = h('div', { class: 'partition', role: 'img', 'aria-label': `${parts.map(([n, l]) => `${num(n)} ${l}`).join(', ')}, of ${num(r.rows_total)} rows` },
          seg('cipher', sealable), seg('waiting', waiting), seg('removed', removed), seg('blocked', nokeys), seg('blocked', stuck), seg('empty', empty));

        const outcome = (cls, n, title, line) => h('li', { class: ['outcome', cls] },
          h('span', { class: 'outcome-n' }, h('span', { class: 'swatch', 'aria-hidden': 'true' }), num(n)),
          h('span', { class: 'outcome-text' }, h('strong', null, title), ' ', line));

        mount(body,
          blocked ? h('section', { class: 'blockers', 'aria-labelledby': 'blk-h' },
            h('h3', { id: 'blk-h' }, icon('alert'), 'Locking is blocked'),
            h('p', null, r.blockers.length === 1 ? 'One thing must change before this column can be locked.' : `${num(r.blockers.length)} things must change before this column can be locked.`),
            h('ul', null, r.blockers.map(b => {
              const [title, fix] = blockerText(b);
              return h('li', { 'data-code': b.code }, h('strong', null, title, blockerCount(b)), fix && h('p', { class: 'fix' }, fix), b.detail && h('p', { class: 'detail' }, sentence(b.detail)));
            }))) : null,

          h('section', { 'aria-labelledby': 'rows-h' },
            h('h3', { id: 'rows-h' }, `What happens to the ${plural(r.rows_total, 'row')}`),
            r.rows_total ? partition : null,
            h('ul', { class: 'outcomes' },
              outcome('cipher', sealable, 'sealed now.', 'Their owners have keys. The server seals each value to its owner, in batches, within about a minute. From then on it holds only ciphertext.'),
              waiting ? outcome('waiting', waiting, 'waiting.', `They belong to ${plural(r.owners_waiting, 'user')} who ${r.owners_waiting === 1 ? 'has' : 'have'} not signed in since the import, so there is no key to seal them to yet. They stay readable, marked as waiting, until each of those users signs in. You can purge them instead.`) : null,
              removed ? outcome('removed', removed, 'removed.', 'Their owners’ accounts were deleted, so no one could ever open them. The sealer sets them to NULL.') : null,
              nokeys ? outcome('blocked', nokeys, 'left readable.', 'Their owners’ accounts are active but have no keys on record, which should not happen. The server leaves these values as they are and names the accounts in its log; the lock stays incomplete until they are resolved, and a purge will not remove them.') : null,
              stuck ? outcome('blocked', stuck, 'cannot be sealed.', 'Their owner is empty or matches no user. This blocks the lock until you fix or delete those rows.') : null,
              outcome('empty', empty, 'empty.', 'They stay NULL. Nothing is encrypted for an empty value.'))),

          h('section', { 'aria-labelledby': 'after-h' },
            h('h3', { id: 'after-h' }, 'After locking'),
            h('ul', { class: 'consequences' },
              h('li', null, 'The server, your backend and anyone with access to Postgres see ciphertext in this column.'),
              h('li', null, 'Only each row’s owner, on their own devices, can read the value.'),
              h('li', null, 'The server can no longer filter, sort or index by this column. Your backend’s service key can only write null to it.'),
              h('li', null, `The column is stored as text; its type, ${r.type}, is kept in the manifest and restored on the owner’s device.`),
              h('li', null, h('strong', null, 'Locking cannot be reversed.'), ' Dropping the column is the only way back, and it retires the name.'))),

          h('aside', { class: 'limit' }, h('h3', null, 'Copies made before today'),
            h('p', null, 'Values that were readable before the lock can remain in backups, write-ahead logs and old database pages. When the lock completes, scrub the table to rewrite its file. Backups and logs are outside the server’s reach; expire them yourself.')),

          h('form', { class: 'confirm', novalidate: true, onsubmit: async e => {
            e.preventDefault();
            if (blocked || input.value !== name) return;
            go.disabled = true; go.classList.add('busy'); err.textContent = '';
            try {
              const started = await api.lock(table, column);
              onChange?.();
              progress(r, started);
            } catch (x) {
              // Something changed since the dry run: show the report the server sent with the refusal.
              if (x.code === 'lock_blocked' && x.data.report) return report(x.data.report);
              failed(go, err, x);
            }
          } },
            h('label', { class: 'label', for: 'lock-confirm' }, 'Type ', h('code', { class: 'phrase' }, name), ' to confirm'),
            input,
            h('p', { id: 'lock-confirm-why', class: blocked ? 'help warn' : 'help' }, blocked ? 'Confirmation is unavailable until the blockers above are resolved. Run the dry run again after fixing them.' : 'Locking starts at once and cannot be reversed.'),
            err,
            h('footer', { class: 'sheet-foot' },
              h('button', { class: 'btn quiet', type: 'button', onclick: () => close() }, 'Cancel'),
              blocked ? h('button', { class: 'btn quiet', type: 'button', onclick: dryRun }, 'Run the dry run again') : null,
              go)));
      }

      function progress(r, started) {
        head.querySelector('h2').replaceChildren('Locking ', h('span', { class: 'mono' }, name));
        head.querySelector('.sheet-sub').textContent = 'The lock has started. You can close this; the server carries on.';
        const steps = h('ol', { class: 'steps' });
        const bar = h('div', { class: 'progress-slot' });
        const note = h('div');
        const pending = started.manifest_pending ? h('div', { class: 'notice' }, icon('alert'), h('p', null, started.message)) : null;
        mount(body, pending, steps, bar, note, footer(close, 'Close'));
        let completedOnce = false;

        async function tick() {
          let t;
          try { t = await api.table(table); } catch (e) { mount(note, h('p', { class: 'form-error' }, e.message)); timer = setTimeout(tick, 3000); return; }
          const c = t.columns.find(x => x.name === column);
          const lock = c?.lock || { state: 'locking', waiting_rows: null, sealed_rows: null, device_rows: null };
          const done = lock.state === 'locked';
          const counted = lock.waiting_rows != null;
          const sealedNow = (lock.device_rows || 0) + (lock.sealed_rows || 0);
          const sealing = done || (counted && sealedNow >= r.rows_sealable_now);
          const waitingLeft = lock.waiting_rows;
          const step = (state, title, detail) => h('li', { class: ['step', state] },
            h('span', { class: 'step-mark', 'aria-hidden': 'true' }, state === 'done' ? icon('check') : state === 'wait' ? icon('clock') : null),
            h('div', null, h('p', { class: 'step-title' }, title, h('span', { class: 'sr-only' }, ` (${state === 'done' ? 'done' : state === 'wait' ? 'waiting' : state === 'now' ? 'in progress' : 'not yet'})`)), detail && h('p', { class: 'step-detail' }, detail)));
          mount(steps,
            step('done', 'Values converted to waiting cells', 'In one transaction, with the table locked. The column now accepts only cells.'),
            step(started.manifest_pending ? 'now' : 'done', 'Manifest advanced', started.manifest_pending ? 'Postgres already enforces the lock; the signed list catches up on the server’s next attempt.' : 'Devices now treat the column as locked and encrypt every new value before sending it.'),
            step(sealing ? 'done' : 'now', 'Sealing values for users with keys', counted ? `${num(Math.min(sealedNow, r.rows_sealable_now))} of ${num(r.rows_sealable_now)} sealed` : 'Not counted: counting this table took too long.'),
            r.rows_waiting ? step(done ? 'done' : sealing ? 'wait' : 'todo', `Waiting for ${plural(r.owners_waiting, 'user')} to sign in`,
              done ? 'No values are waiting.' : counted ? `${plural(waitingLeft, 'value is', 'values are')} still readable. They belong to users who have not signed in since the import; each is sealed when its owner signs in.` : 'Their values stay readable until each signs in.') : null,
            step(done ? 'done' : 'todo', 'Locked', done ? 'The database holds no readable value in this column.' : 'When no values are waiting.'));
          mount(bar, progressBar(lock, { large: true }),
            counted ? h('p', { class: 'bar-legend' },
              h('span', { class: 'key cipher' }, `${num(sealedNow)} ciphertext`),
              h('span', { class: 'key waiting' }, `${num(waitingLeft)} waiting, readable`)) : null);
          if (done) {
            mount(note, h('div', { class: 'notice ok' }, icon('check'), h('div', null, h('p', null, h('strong', null, `${name} is locked.`), ' Scrub the table next, to remove old row versions that still hold the values from before.'))));
            if (!completedOnce) { completedOnce = true; onChange?.(); }
            return;
          }
          if (sealing && waitingLeft) {
            mount(note, h('div', { class: 'purge-offer' },
              h('p', null, 'The lock completes when the last of these users signs in. To complete it now, purge: their values are removed and those users lose them.'),
              h('button', { class: 'btn danger-quiet', type: 'button', onclick: () => purgeColumn(table, column).then(x => { if (x) { clearTimeout(timer); tick(); } }) }, 'Purge waiting values')));
          }
          timer = setTimeout(tick, 1200);
        }
        tick();
      }
      return h('div', null, head, body);
    },
  });
}

function footer(close, label = 'Close') {
  return h('footer', { class: 'sheet-foot' }, h('button', { class: 'btn quiet', type: 'button', onclick: () => close() }, label));
}

/**
 * Purge (SPEC §5): first a sealer pass, so every value whose owner has keys is sealed; then the
 * Waiting cells that are left, of users who never signed in, are set to NULL, and the lock
 * completes. The counts come from a dry run on the locking column, which reports exactly the
 * values whose owners have no keys yet.
 */
export async function purgeColumn(table, column) {
  const name = `${table}.${column}`;
  let r, t;
  try { [r, t] = await Promise.all([api.lockDryRun(table, column), api.table(table)]); }
  catch (e) { toast(e.message, 'error'); return; }
  const lock = t.columns.find(c => c.name === column)?.lock;
  const removed = r.rows_waiting, users = r.owners_waiting, deleted = r.rows_owner_deleted || 0, nokeys = r.rows_owner_without_keys || 0;
  const unsealed = lock?.waiting_rows == null ? null : Math.max(0, lock.waiting_rows - removed - deleted - nokeys);
  const outcome = (cls, n, title, line) => h('li', { class: ['outcome', cls] },
    h('span', { class: 'outcome-n' }, h('span', { class: 'swatch', 'aria-hidden': 'true' }), n == null ? '–' : num(n)),
    h('span', { class: 'outcome-text' }, h('strong', null, title), ' ', line));
  return confirmTyped({
    title: 'Purge waiting values',
    phrase: name,
    action: 'Purge and complete the lock',
    body: [
      h('p', null, 'A purge completes the lock on ', h('code', null, name), ' now, in two steps.'),
      h('ol', { class: 'outcomes purge-steps' },
        outcome('cipher', unsealed, 'sealed first.', unsealed === 0
          ? 'Every value whose owner has keys is already sealed. The purge checks again before it removes anything.'
          : 'Values whose owner has keys but that the sealer has not reached yet are sealed to their owner. Nothing of theirs is lost.'),
        outcome('removed', removed + deleted, 'removed.', [
          removed
            ? `${plural(removed, 'value')}, belonging to ${plural(users, 'user')} who ${users === 1 ? 'has' : 'have'} never signed in since the import${deleted ? `, and ${plural(deleted, 'value')} of deleted accounts` : ''}, ${removed + deleted === 1 ? 'is' : 'are'} set to NULL. `
            : `No value of a user who never signed in is left.${deleted ? ` ${plural(deleted, 'value')} of deleted accounts ${deleted === 1 ? 'is' : 'are'} set to NULL.` : ''} `,
          removed ? h('strong', { class: 'loss' }, `When ${users === 1 ? 'that user signs' : 'those users sign'} in, ${removed === 1 ? 'the value is' : 'the values are'} gone. No one can recover ${removed === 1 ? 'it' : 'them'}.`) : null])),
      nokeys ? h('div', { class: 'notice error' }, icon('alert'), h('p', null, `${plural(nokeys, 'value belongs', 'values belong')} to accounts that are active but have no keys on record, which should not happen. The purge leaves them and stops without removing anything; the server log names the accounts.`)) : null,
      h('p', null, 'The column is then locked: the database holds only ciphertext or NULL in it.'),
    ],
    run: async () => {
      const p = await api.purge(table, column, name);
      if (p.manifest_pending) toast(`${name}: values purged. ${p.message}`, 'note');
      else toast(`Sealed ${plural(p.sealed ?? 0, 'value')} and removed ${plural(p.purged ?? 0, 'value')}. ${name} is locked.`);
      return p;
    },
  });
}

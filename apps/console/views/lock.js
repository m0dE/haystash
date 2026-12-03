// The lock flow: dry-run report, deliberate confirmation, then honest progress (SPEC §5).
import { api } from '../api.js';
import { h, mount, num, plural, sheet, sheetHead, icon, confirmTyped, toast } from '../ui.js';
import { progressBar } from './parts.js';

const BLOCKERS = {
  no_primary_key: ['The table has no single-column primary key', 'Add one. The sealer finds each row by its key.'],
  no_owner_column: ['The table has no owner column', 'Add an owner text column holding each row’s user id. A value can only be locked to someone.'],
  access_public_read: ['The table is public read', 'Change its access to Owner or Private first.'],
  rows_without_owner: ['Some rows have no owner', 'Set their owner to a user or imported user id, or delete them. Their values could never be sealed to anyone.'],
  column_is_primary_key: ['This is the primary key', 'The primary key stays readable. Choose another column.'],
  column_is_owner: ['This is the owner column', 'The owner column stays readable. Choose another column.'],
  already_locked: ['This column is already locked', 'There is nothing to do.'],
  column_has_index: ['An index uses this column', 'Drop the index first. Ciphertext cannot be indexed.'],
  column_has_default: ['The column has a default', 'Drop the default first. A default would be stored readable.'],
  column_has_foreign_key: ['A foreign key uses this column', 'Drop the foreign key first.'],
  column_is_generated: ['The column is generated', 'Drop the generated expression first.'],
};
const blockerText = b => BLOCKERS[b.code] || [b.code.replace(/_/g, ' ').replace(/^./, c => c.toUpperCase()), ''];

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
      api.lockDryRun(table, column).then(report).catch(e => mount(body, h('div', { class: 'notice error' }, icon('alert'), h('p', null, e.message)), footer(close)));

      function report(r) {
        const blocked = r.blockers.length > 0;
        const sealable = r.rows_sealable_now, waiting = r.rows_waiting, empty = r.rows_null;
        const stuck = Math.max(0, r.rows_total - sealable - waiting - empty);
        const total = Math.max(r.rows_total, 1);
        const pct = n => `${(n / total) * 100}%`;
        const input = h('input', { class: 'field mono', id: 'lock-confirm', autocomplete: 'off', spellcheck: 'false', disabled: blocked, 'aria-describedby': 'lock-confirm-why' });
        const go = h('button', { class: 'btn primary', type: 'submit', disabled: true }, 'Lock column');
        const err = h('p', { class: 'form-error', role: 'alert' });
        input.addEventListener('input', () => { go.disabled = blocked || input.value !== name; });

        const partition = h('div', { class: 'partition', role: 'img', 'aria-label': `${num(sealable)} sealed now, ${num(waiting)} waiting, ${stuck ? `${num(stuck)} without an owner, ` : ''}${num(empty)} empty, of ${num(r.rows_total)} rows` },
          sealable ? h('span', { class: 'seg cipher', style: { width: pct(sealable) } }) : null,
          waiting ? h('span', { class: 'seg waiting', style: { width: pct(waiting) } }) : null,
          stuck ? h('span', { class: 'seg blocked', style: { width: pct(stuck) } }) : null,
          empty ? h('span', { class: 'seg empty', style: { width: pct(empty) } }) : null);

        const outcome = (cls, n, title, line) => h('li', { class: ['outcome', cls] },
          h('span', { class: 'outcome-n' }, h('span', { class: 'swatch', 'aria-hidden': 'true' }), num(n)),
          h('span', { class: 'outcome-text' }, h('strong', null, title), ' ', line));

        mount(body,
          blocked ? h('section', { class: 'blockers', 'aria-labelledby': 'blk-h' },
            h('h3', { id: 'blk-h' }, icon('alert'), 'Locking is blocked'),
            h('p', null, r.blockers.length === 1 ? 'One thing must change before this column can be locked.' : `${num(r.blockers.length)} things must change before this column can be locked.`),
            h('ul', null, r.blockers.map(b => {
              const [title, fix] = blockerText(b);
              return h('li', null, h('strong', null, title, b.count ? ` (${plural(b.count, 'row')})` : ''), h('p', null, b.detail), fix && h('p', { class: 'fix' }, fix));
            }))) : null,

          h('section', { 'aria-labelledby': 'rows-h' },
            h('h3', { id: 'rows-h' }, `What happens to the ${plural(r.rows_total, 'row')}`),
            r.rows_total ? partition : null,
            h('ul', { class: 'outcomes' },
              outcome('cipher', sealable, 'sealed now.', 'Their owners have keys. The server seals each value to its owner, in batches, within about a minute. From then on it holds only ciphertext.'),
              waiting ? outcome('waiting', waiting, 'waiting.', `They belong to ${plural(r.owners_waiting, 'imported user')} who ${r.owners_waiting === 1 ? 'has' : 'have'} not signed in yet. These values stay readable, marked as waiting, until each user signs in. You can purge them instead.`) : null,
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
            try { await api.lock(table, column); onChange?.(); progress(r); }
            catch (x) { err.textContent = x.message; go.disabled = false; go.classList.remove('busy'); }
          } },
            h('label', { class: 'label', for: 'lock-confirm' }, 'Type ', h('code', { class: 'phrase' }, name), ' to confirm'),
            input,
            h('p', { id: 'lock-confirm-why', class: blocked ? 'help warn' : 'help' }, blocked ? 'Confirmation is unavailable until the blockers above are resolved. Run the dry run again after fixing them.' : 'Locking starts at once and cannot be reversed.'),
            err,
            h('footer', { class: 'sheet-foot' },
              h('button', { class: 'btn quiet', type: 'button', onclick: () => close() }, 'Cancel'),
              blocked ? h('button', { class: 'btn quiet', type: 'button', onclick: () => { mount(body, h('p', { class: 'loading' }, 'Running a dry run')); api.lockDryRun(table, column).then(report).catch(x => mount(body, h('div', { class: 'notice error' }, icon('alert'), h('p', null, x.message)))); } }, 'Run the dry run again') : null,
              go)));
      }

      function progress(r) {
        head.querySelector('h2').replaceChildren('Locking ', h('span', { class: 'mono' }, name));
        head.querySelector('.sheet-sub').textContent = 'The lock has started. You can close this; the server carries on.';
        const steps = h('ol', { class: 'steps' });
        const bar = h('div', { class: 'progress-slot' });
        const note = h('div');
        mount(body, steps, bar, note, footer(close, 'Close'));
        let completedOnce = false;

        async function tick() {
          let t;
          try { t = await api.table(table); } catch (e) { mount(note, h('p', { class: 'form-error' }, e.message)); timer = setTimeout(tick, 3000); return; }
          const c = t.columns.find(x => x.name === column);
          const lock = c?.lock || { state: 'locking', waiting_rows: 0, sealed_rows: 0, device_rows: 0 };
          const done = lock.state === 'locked';
          const sealedNow = lock.device_rows + lock.sealed_rows;
          const sealing = done || sealedNow >= r.rows_sealable_now;
          const waitingLeft = lock.waiting_rows;
          const step = (state, title, detail) => h('li', { class: ['step', state] },
            h('span', { class: 'step-mark', 'aria-hidden': 'true' }, state === 'done' ? icon('check') : state === 'wait' ? icon('clock') : null),
            h('div', null, h('p', { class: 'step-title' }, title, h('span', { class: 'sr-only' }, ` (${state === 'done' ? 'done' : state === 'wait' ? 'waiting' : state === 'now' ? 'in progress' : 'not yet'})`)), detail && h('p', { class: 'step-detail' }, detail)));
          mount(steps,
            step('done', 'Values converted to waiting cells', 'In one transaction, with the table locked. The column now accepts only cells.'),
            step('done', 'Manifest advanced', 'Devices now treat the column as locked and encrypt every new value before sending it.'),
            step(sealing ? 'done' : 'now', 'Sealing values for users with keys', `${num(Math.min(sealedNow, r.rows_sealable_now))} of ${num(r.rows_sealable_now)} sealed`),
            r.rows_waiting ? step(done ? 'done' : sealing ? 'wait' : 'todo', `Waiting for ${plural(r.owners_waiting, 'imported user')} to sign in`,
              done ? 'No values are waiting.' : `${plural(waitingLeft, 'value is', 'values are')} still readable. Each is sealed when its owner signs in.`) : null,
            step(done ? 'done' : 'todo', 'Locked', done ? 'The database holds no readable value in this column.' : 'When no values are waiting.'));
          mount(bar, progressBar(lock, { large: true }),
            h('p', { class: 'bar-legend' },
              h('span', { class: 'key cipher' }, `${num(sealedNow)} ciphertext`),
              h('span', { class: 'key waiting' }, `${num(waitingLeft)} waiting, readable`)));
          if (done) {
            mount(note, h('div', { class: 'notice ok' }, icon('check'), h('div', null, h('p', null, h('strong', null, `${name} is locked.`), ' Scrub the table next, to remove old row versions that still hold the values from before.'))));
            if (!completedOnce) { completedOnce = true; onChange?.(); }
            return;
          }
          if (sealing && waitingLeft) {
            mount(note, h('div', { class: 'purge-offer' },
              h('p', null, 'The lock completes when the last of these users signs in. To complete it now, purge the waiting values: they become null and those users lose them.'),
              h('button', { class: 'btn danger-quiet', type: 'button', onclick: () => purgeColumn(table, column, waitingLeft, r.owners_waiting).then(x => { if (x) { clearTimeout(timer); tick(); } }) }, 'Purge waiting values')));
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

export function purgeColumn(table, column, waiting, owners) {
  const name = `${table}.${column}`;
  return confirmTyped({
    title: 'Purge waiting values',
    phrase: name,
    action: 'Purge and complete the lock',
    body: [
      h('p', null, `This sets ${plural(waiting, 'waiting value')} in `, h('code', null, name), ` to null${owners ? `. They belong to ${plural(owners, 'imported user')} who ${owners === 1 ? 'has' : 'have'} not signed in` : ''}.`),
      h('p', null, 'Those values are gone for good: no one can recover them. The column then becomes locked.'),
    ],
    run: async () => { const r = await api.purge(table, column, name); toast(`Purged ${plural(r.purged ?? waiting, 'value')}. ${name} is locked.`); return r; },
  });
}

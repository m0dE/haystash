import { api, href } from '../api.js';
import { h, mount, num, plural, date, icon, copyButton } from '../ui.js';
import { stateTag, progressBar } from './parts.js';

export async function overview(main, _r, ctx) {
  const [o, m, tables] = await Promise.all([api.overview(), api.manifest(), api.tables()]);
  ctx.overview = o; ctx.tables = tables;
  const body = m.manifest || { columns: [] };
  const byName = new Map(tables.map(t => [t.name, t]));

  const lede = o.locked_columns + o.locking_columns === 0
    ? 'No column is locked yet. Every value in this database can be read by the server and by anyone with access to Postgres.'
    : (o.locked_columns && o.locking_columns
      ? `${plural(o.locked_columns, 'column is', 'columns are')} locked and ${num(o.locking_columns)} ${o.locking_columns === 1 ? 'is' : 'are'} locking`
      : o.locked_columns ? `${plural(o.locked_columns, 'column is', 'columns are')} locked` : `${plural(o.locking_columns, 'column is', 'columns are')} locking`) + '. ' + (o.waiting_cells
      ? `${plural(o.waiting_cells, 'value is', 'values are')} still readable, waiting for imported users to sign in.`
      : o.waiting_cells == null ? 'The waiting values were not counted: counting took too long.' : 'No readable values are waiting.');

  const facts = [
    ['Project', h('span', { class: 'mono' }, o.project)],
    ['Postgres', o.postgres],
    ['Tables', num(o.tables)],
    ['Users', num(o.users)],
    ['Imported, not signed in', num(o.imported_unclaimed)],
    ['Manifest version', num(o.manifest_version)],
  ];

  const entries = body.columns.map(c => {
    const t = byName.get(c.table);
    const live = t?.columns.find(x => x.name === c.column)?.lock;
    const name = `${c.table}.${c.column}`;
    return h('li', { class: ['ledger-row', c.state] },
      h('div', { class: 'ledger-name' },
        c.state === 'dropped' ? h('span', { class: 'mono' }, name) : h('a', { class: 'mono', href: href(`tables/${encodeURIComponent(c.table)}`) }, name),
        h('span', { class: 'ledger-type' }, c.type)),
      h('div', { class: 'ledger-state' }, stateTag(c.state),
        h('span', { class: 'ledger-since' }, c.state === 'dropped' ? 'Name retired' : `Since ${date(c.since)}`)),
      c.state === 'locking' && live ? h('div', { class: 'ledger-progress' }, progressBar(live), h('p', { class: 'help' }, live.waiting_rows == null ? 'not counted' : `${plural(live.waiting_rows, 'value')} waiting`)) : null);
  });

  const steps = [
    ['Create a table', 'Tables get an id, an owner and a created_at column unless you import them.', o.tables > 0, href('tables')],
    ['Choose who can reach it', 'Private by default. Owner lets each signed-in user reach only their own rows.', tables.some(t => t.access !== 'private'), href(tables[0] ? `tables/${encodeURIComponent(tables[0].name)}/access` : 'tables')],
    ['Import existing users, if you have any', 'They keep their passwords. Their values wait, readable, until each signs in.', o.imported_unclaimed > 0 || o.users > 0, href('connect')],
    ['Lock a column', 'Run the dry run first. It tells you exactly what will happen and what blocks it.', o.locked_columns + o.locking_columns > 0, href('tables')],
    ['Connect your app', 'The client encrypts locked columns on each user’s device before anything is sent.', o.users > 0, href('connect')],
  ];

  mount(main, h('div', { class: 'page' },
    h('header', { class: 'page-head' }, h('h1', null, 'Overview')),
    h('p', { class: 'lede' }, lede),
    syncLag(o),
    h('dl', { class: 'facts' }, facts.map(([k, v]) => h('div', null, h('dt', null, k), h('dd', null, v)))),
    h('div', { class: 'split' },
      h('section', { class: 'block', 'aria-labelledby': 'ledger-h' },
        h('div', { class: 'block-head' },
          h('h2', { id: 'ledger-h' }, 'Locked columns'),
          h('p', { class: 'help' }, m.claim ? `From the signed manifest, version ${num(m.version)}. A column once listed stays listed.` : 'The manifest is created when the first column is locked.')),
        entries.length ? h('ul', { class: 'ledger' }, entries) : h('p', { class: 'empty' }, 'Nothing is locked. Open a table and choose Lock on a column that holds personal data.'),
        m.claim ? signedForm(m.claim) : null),
      h('section', { class: 'block', 'aria-labelledby': 'start-h' },
        h('div', { class: 'block-head' }, h('h2', { id: 'start-h' }, 'Getting started')),
        h('ol', { class: 'checklist' }, steps.map(([title, line, done, href]) =>
          h('li', { class: done ? 'done' : null },
            h('span', { class: 'check-mark', 'aria-hidden': 'true' }, done ? icon('check') : null),
            h('div', null, h('a', { href }, title), done ? h('span', { class: 'sr-only' }, ' (done)') : null, h('p', null, line))))))),
    h('section', { class: 'block limits', 'aria-labelledby': 'limits-h' },
      h('div', { class: 'block-head' }, h('h2', { id: 'limits-h' }, 'What locking does not cover')),
      h('ul', { class: 'limit-list' },
        h('li', null, 'Values that were readable before a column was locked can remain in backups, write-ahead logs and old database pages. Scrub removes old row versions from the table file; backups are outside the server’s reach.'),
        h('li', null, 'A compromised server cannot read locked values, but it can replace one with a value of its own, as with any column.'),
        h('li', null, 'A user who loses every device and their recovery code loses their locked values. No one can recover them.'),
        h('li', null, 'The Key Gate database holds every user’s key material and email. If it is wiped, every user is locked out. Back it up.'),
        h('li', null, 'Apps should pin their locked columns in code, so a device refuses a manifest that leaves one out.')))));
}

/**
 * `sync_lag` (SPEC §6.4.2): a transaction still open in Postgres holds back what devices of
 * offline tables receive. Shown only when there is lag and a table is offline.
 */
function syncLag(o) {
  const lag = o.sync_lag;
  if (!o.offline_tables || !(lag?.xids > 0)) return null;
  const s = lag.oldest_transaction_seconds;
  const open = s >= 5 ? `A database transaction has been open for ${duration(s)}` : 'A database transaction is still open';
  return h('p', { class: 'notice sync-lag', role: 'status' }, icon('alert'),
    h('span', null, `${open}, so changes are reaching users’ devices late. Nothing is lost: devices catch up once it ends. If this stays, look for a long-running or idle transaction in Postgres.`));
}
const duration = s => s < 90 ? plural(Math.round(s), 'second') : s < 90 * 60 ? plural(Math.round(s / 60), 'minute') : plural(Math.round(s / 3600), 'hour');

/** The claim exactly as devices receive it, for anyone who wants to check it themselves. */
function signedForm(claim) {
  const text = JSON.stringify(claim, null, 2);
  return h('details', { class: 'signed' },
    h('summary', null, 'The signed form devices receive'),
    h('p', { class: 'help' }, 'Signed by this project’s Key Gate. Every device checks the signature, the project and the version before it reads or writes, and refuses a list that drops a column it has seen. The body is the list above, base64url-encoded.'),
    h('div', { class: 'code' },
      h('div', { class: 'code-bar' }, h('span', null, 'Claim'), copyButton(text, 'Copy', 'Signed manifest copied')),
      h('pre', null, h('code', null, text))));
}

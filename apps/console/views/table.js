// One table: columns (with lock, purge, scrub, drop), what the database holds, and access.
import { api, href } from '../api.js';
import { h, mount, num, plural, counted, date, ago, icon, toast, toastMade, failed, confirmTyped, sheet, sheetHead, copyButton, cellForm, cellParts, plain, FORM_TEXT } from '../ui.js';
import { ACCESS, TYPES, stateTag, progressBar, hasOwner, hasLocked, policiesWarning, checkFlag } from './parts.js';
import { openLock, purgeColumn } from './lock.js';

const TABS = [['columns', 'Columns'], ['data', 'What the database holds'], ['access', 'Access']];

export async function tableView(main, r, ctx) {
  const [t, m] = await Promise.all([api.table(r.table), api.manifest()]);
  if (!ctx.tables.some(x => x.name === t.name)) await ctx.refreshRail?.(); // made elsewhere since the rail was drawn
  const entries = m.manifest?.columns || [];
  const originalType = c => entries.find(e => e.table === t.name && e.column === c)?.type;
  const tab = TABS.some(([k]) => k === r.tab) ? r.tab : 'columns';
  const offline = offlineSwitch(t);
  const panel = h('div', { class: 'tab-panel', role: 'region', 'aria-label': TABS.find(([k]) => k === tab)[1] });
  const page = h('div', { class: ['page', tab === 'data' && 'wide'] },
    h('header', { class: 'page-head table-head' },
      h('div', null,
        h('a', { class: 'crumb', href: href('tables') }, icon('back'), 'Tables'),
        h('h1', { class: 'mono' }, t.name),
        h('p', { class: 'table-meta' },
          h('span', null, ACCESS[t.access]?.title || t.access, ' access'),
          h('span', null, counted(t.row_count, 'row')),
          h('span', null, t.pk ? ['Primary key ', h('code', null, t.pk)] : 'No primary key')),
        offline.el)),
    policiesWarning(t, async () => { await ctx.refreshRail?.(); dispatchEvent(new HashChangeEvent('hashchange')); }),
    h('nav', { class: 'tabs', 'aria-label': 'Table sections' },
      TABS.map(([k, label]) => h('a', { href: href(`tables/${encodeURIComponent(t.name)}/${k}`), 'aria-current': k === tab ? 'page' : null }, label))),
    panel);
  mount(main, page);
  const reload = async () => { await ctx.refreshRail?.(); };
  const stop = tab === 'columns' ? columnsTab(panel, t, originalType, reload) : tab === 'data' ? await dataTab(panel, t, originalType) : accessTab(panel, t, reload);
  return () => { offline.stop(); stop?.(); };
}

// ---- Available offline (SPEC §6.4.1) -----------------------------------------------------
const reloadView = () => dispatchEvent(new HashChangeEvent('hashchange'));
/** Says a refusal to turn offline on or off in plain words (the static codes are in api.js). */
function offlineError(x) {
  if (x.code === 'offline_cells_remain') x.message = `${x.data.count == null ? 'Some values were' : `${plural(x.data.count, 'value was', 'values were')}`} written on a device while it was offline and ${x.data.count === 1 ? 'is' : 'are'} not settled yet. Each settles when its owner’s device next syncs and unlocks; try again after that. A value that will never settle (its device is gone) can be cleared by setting it to empty with the backend key.`;
  return x;
}

/** The switch beside the access mode: shown for owner tables (and any table already offline). */
function offlineSwitch(t) {
  let timer = null, alive = true;
  const el = h('div', { class: 'offline-switch' });
  const stop = () => { alive = false; clearTimeout(timer); };
  if (t.access !== 'owner' && !t.offline && !t.offline_building) return { el: null, stop };
  const err = h('p', { class: 'form-error', role: 'alert' });

  async function turn(on, input) {
    err.textContent = '';
    if (!on) {
      input.checked = true; // stays on unless confirmed
      const r = await confirmTyped({
        title: `Turn off offline for ${t.name}`, phrase: t.name, action: 'Turn off', tone: 'danger',
        body: [h('p', null, 'Users’ devices stop syncing this table. Changes they made offline and have not sent yet will not reach the server, and the copies on their devices are no longer updated.'),
          h('p', null, 'You can turn it on again later; devices then fetch their rows again from the start.')],
        run: () => api.setOffline(t.name, false).catch(x => { throw offlineError(x); }),
      });
      if (r) { toast(`${t.name} is no longer available offline`); reloadView(); }
      return;
    }
    input.disabled = true;
    try {
      const r = await api.setOffline(t.name, true);
      toast(r.offline ? `${t.name} is available offline` : `Preparing ${t.name} to be available offline`);
      reloadView();
    } catch (x) { input.checked = false; input.disabled = false; err.textContent = offlineError(x).message; }
  }

  function draw() {
    const input = h('input', { type: 'checkbox', role: 'switch', id: 'offline-switch', checked: !!(t.offline || t.offline_building), 'aria-describedby': 'offline-line', onchange: e => turn(e.target.checked, e.target) });
    mount(el,
      h('div', { class: 'offline-row' },
        h('label', { class: 'switch', for: 'offline-switch' }, input, h('span', { class: 'switch-track', 'aria-hidden': 'true' }), h('span', { class: 'switch-label' }, 'Available offline')),
        t.offline_building ? h('span', { class: 'tag preparing', role: 'status' }, 'Preparing…') : null),
      h('p', { class: 'help', id: 'offline-line' }, 'Users’ devices keep a copy of their own rows and can work offline; locked columns stay encrypted on the device.'),
      err);
    clearTimeout(timer);
    // Postgres builds the sync index in the background; check again until it is ready.
    if (alive && t.offline_building) timer = setTimeout(async () => {
      try { const fresh = await api.table(t.name); if (!alive) return; Object.assign(t, fresh); draw(); }
      catch { if (alive) timer = setTimeout(draw, 3000); }
    }, 3000);
  }
  draw();
  return { el, stop };
}

// ---- Columns -----------------------------------------------------------------------------
function columnsTab(panel, t0, originalType, reloadRail) {
  let t = t0, timer = null, alive = true;
  async function refresh() {
    t = await api.table(t.name);
    draw();
  }
  function schedule() {
    clearTimeout(timer);
    if (alive && t.columns.some(c => c.lock?.state === 'locking')) timer = setTimeout(() => refresh().catch(() => {}), 3000);
  }
  const afterChange = async () => { await refresh(); reloadRail(); };

  function draw() {
    const rows = [];
    for (const c of t.columns) {
      const special = c.name === t.pk ? 'Primary key' : c.name === 'owner' ? 'Owner' : null;
      const was = c.lock ? originalType(c.name) : null;
      const canLock = !c.lock && !special;
      rows.push(h('tr', { class: c.lock ? `is-${c.lock.state}` : null },
        h('th', { scope: 'row' }, h('span', { class: 'mono strong' }, c.name), special && h('span', { class: 'role' }, special)),
        h('td', { 'data-label': 'Type' }, h('code', null, c.type), was && was !== c.type ? h('span', { class: 'was' }, `holds ${was}`) : null),
        h('td', { 'data-label': 'Null' }, c.nullable ? 'Nullable' : 'Not null'),
        h('td', { 'data-label': 'Default', class: 'default' }, c.default ? h('code', null, c.default) : h('span', { class: 'muted' }, 'None')),
        h('td', { 'data-label': 'State' }, h('div', { class: 'state-cell' }, stateTag(c.lock?.state),
          c.lock?.state === 'locked' ? h('span', { class: 'since' }, `since ${date(c.lock.since)}`) : null,
          c.lock?.state === 'locking' ? h('span', { class: 'since' }, `started ${ago(c.lock.since)}`) : null),
          checkFlag(c)),
        h('td', { class: 'actions' },
          canLock ? h('button', { class: 'btn secondary small', type: 'button', onclick: () => openLock(t.name, c.name, { onChange: afterChange }) }, icon('lock'), 'Lock') : null,
          !special ? h('button', { class: 'btn danger-quiet small', type: 'button', onclick: () => dropColumn(t, c).then(x => x && afterChange()) }, 'Drop') : null)));
      if (c.lock?.state === 'locking') rows.push(lockingRow(t, c, afterChange));
      if (c.lock?.state === 'locked') rows.push(h('tr', { class: 'detail-row locked' }, h('td', { colspan: 6 },
        h('p', { class: 'cell-counts' }, c.lock.device_rows == null ? 'Cells not counted: counting this table took too long.' : `${plural(c.lock.device_rows, 'device cell')}, ${plural(c.lock.sealed_rows, 'sealed cell')}${c.lock.offline_rows ? `, ${plural(c.lock.offline_rows, 'offline cell')}` : ''}. ${c.lock.offline_rows ? 'Sealed and offline cells' : 'Sealed cells'} become device cells as their owners read them.`))));
    }
    const lockedNames = t.columns.filter(c => c.lock).map(c => `${t.name}.${c.name}`);
    mount(panel,
      h('div', { class: 'table-wrap' }, h('table', { class: 'grid stack-grid columns-grid' },
        h('thead', null, h('tr', null, ['Column', 'Type', 'Null', 'Default', 'State'].map(x => h('th', { scope: 'col' }, x)), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, 'Actions')))),
        h('tbody', null, rows))),
      addColumnForm(t, afterChange),
      h('section', { class: 'block', 'aria-labelledby': 'scrub-h' },
        h('div', { class: 'block-head' }, h('h2', { id: 'scrub-h' }, 'Old row versions')),
        h('div', { class: 'row-split' },
          h('p', null, 'When a value changes, Postgres keeps the old row version in the table file until it is vacuumed. After a lock, those versions can still hold the readable values. Scrub rewrites the table file without them; a version another open transaction can still see survives, so it may need to be run again. Backups and write-ahead logs are outside the server’s reach.'),
          h('button', { class: 'btn secondary', type: 'button', onclick: () => scrub(t) }, 'Scrub table'))),
      h('section', { class: 'block danger-zone', 'aria-labelledby': 'del-h' },
        h('div', { class: 'block-head' }, h('h2', { id: 'del-h' }, 'Delete table')),
        h('div', { class: 'row-split' },
          h('p', null, 'Deletes the table and every row in it.', lockedNames.length ? [' Its locked columns are marked dropped in the manifest, and the name ', h('code', null, t.name), ' can never be used again.'] : null),
          h('button', { class: 'btn danger', type: 'button', onclick: () => deleteTable(t, lockedNames, reloadRail) }, 'Delete table'))));
    schedule();
  }
  draw();
  return () => { alive = false; clearTimeout(timer); };
}

function lockingRow(t, c, afterChange) {
  const l = c.lock;
  const uncounted = l.waiting_rows == null;
  const cipher = l.device_rows + l.sealed_rows + (l.offline_rows || 0);
  return h('tr', { class: 'detail-row locking' }, h('td', { colspan: 6 },
    h('div', { class: 'locking-panel' },
      h('div', { class: 'locking-main' },
        progressBar(l, { large: true }),
        uncounted ? h('p', { class: 'bar-legend' }, 'Not counted: counting this table took too long.') : h('p', { class: 'bar-legend' },
          h('span', { class: 'key cipher' }, `${num(cipher)} ciphertext`),
          h('span', { class: 'key waiting' }, `${num(l.waiting_rows)} waiting, readable`)),
        h('p', null, uncounted || l.waiting_rows
          ? 'Waiting values are still readable. The sealer seals each one whose owner has keys, in batches, right after the lock starts and every minute while the column is locking. The values of users who have not signed in since the import wait until each of them signs in.'
          : 'No values are waiting. The column becomes locked on the sealer’s next pass.')),
      uncounted || l.waiting_rows ? h('div', { class: 'locking-side' },
        h('p', { class: 'help' }, 'To complete the lock now, purge: values whose owner has keys are sealed first, then the values of users who never signed in are removed.'),
        h('button', { class: 'btn danger-quiet small', type: 'button', onclick: async () => { if (await purgeColumn(t.name, c.name)) afterChange(); } }, 'Purge waiting values')) : null)));
}

function addColumnForm(t, done) {
  const name = h('input', { class: 'field mono', id: 'ac-name', autocomplete: 'off', spellcheck: 'false', placeholder: 'column_name' });
  const type = h('select', { class: 'field', id: 'ac-type' }, TYPES.map(x => h('option', { value: x }, x)));
  const nullable = h('input', { type: 'checkbox', id: 'ac-null', checked: true });
  const locked = h('input', { type: 'checkbox', id: 'ac-lock', disabled: t.access === 'public_read' });
  locked.addEventListener('change', () => { nullable.checked = nullable.checked || locked.checked; nullable.disabled = locked.checked; });
  const err = h('p', { class: 'form-error', role: 'alert' });
  const btn = h('button', { class: 'btn secondary', type: 'submit' }, icon('plus'), 'Add column');
  return h('form', { class: 'block add-column', novalidate: true, 'aria-labelledby': 'ac-h', onsubmit: async e => {
    e.preventDefault(); err.textContent = '';
    if (!name.value.trim()) { err.textContent = 'Give the column a name.'; name.focus(); return; }
    btn.disabled = true;
    try {
      const r = await api.addColumn(t.name, { name: name.value.trim(), type: type.value, nullable: nullable.checked, locked: locked.checked });
      toastMade(r, `Added ${t.name}.${name.value.trim()}`);
      await done();
    } catch (x) { err.textContent = x.message; btn.disabled = false; }
  } },
    h('div', { class: 'block-head' }, h('h2', { id: 'ac-h' }, 'Add column')),
    h('div', { class: 'inline-form' },
      h('div', null, h('label', { class: 'label', for: 'ac-name' }, 'Name'), name),
      h('div', null, h('label', { class: 'label', for: 'ac-type' }, 'Type'), type),
      h('label', { class: 'check' }, nullable, ' Nullable'),
      h('label', { class: 'check' }, locked, ' Locked from the start'),
      btn),
    h('p', { class: 'help' }, t.access === 'public_read' ? 'This table is public read, so it cannot have locked columns.' : 'A new locked column is empty, so it is locked at once: every value is encrypted on the owner’s device from the first write.'),
    err);
}

function dropColumn(t, c) {
  const name = `${t.name}.${c.name}`;
  return confirmTyped({
    title: `Drop ${name}`, phrase: name, action: 'Drop column',
    body: [h('p', null, t.row_count == null ? 'Removes the column and its value in every row.' : `Removes the column and its value in all ${plural(t.row_count, 'row')}.`),
      c.lock ? h('p', null, 'It is a locked column, so it is marked dropped in the manifest and the name ', h('code', null, name), ' can never be used again.') : null],
    run: async () => { const r = await api.dropColumn(t.name, c.name, name); toastMade(r, `Dropped ${name}`); return r; },
  });
}

function scrub(t) {
  return confirmTyped({
    title: `Scrub ${t.name}`, phrase: t.name, action: 'Scrub table', tone: 'primary',
    body: [h('p', null, 'Runs ', h('code', null, 'VACUUM FULL'), ' on ', h('code', null, t.name), '. Postgres rewrites the table file without old row versions, so values from before a lock no longer sit on disk in this table.'),
      h('p', null, 'Reads and writes to the table wait while it runs. A row version that another open transaction can still see survives a scrub, so if anything was connected to the database at the time, run it again later.'),
      h('p', null, 'Backups, replicas and write-ahead logs are outside the server’s reach: expire them yourself.')],
    run: async () => { const r = await api.scrub(t.name); toast(`Scrubbed ${t.name}. Run it again if anything else was connected to the database.`); return r; },
  });
}

async function deleteTable(t, lockedNames, reloadRail) {
  const r = await confirmTyped({
    title: `Delete ${t.name}`, phrase: t.name, action: 'Delete table',
    body: [h('p', null, t.row_count == null ? 'Deletes the table and every row in it. This cannot be undone.' : `Deletes the table and its ${plural(t.row_count, 'row')}. This cannot be undone.`),
      lockedNames.length ? h('p', null, `Its locked ${lockedNames.length === 1 ? 'column' : 'columns'} `, lockedNames.map((n, i) => [i ? ', ' : '', h('code', null, n)]), ' will be marked dropped in the manifest, and the table name is retired for good.') : null],
    run: () => api.deleteTable(t.name, t.name),
  });
  if (r) { toastMade(r, `Deleted ${t.name}`); await reloadRail(); location.hash = href('tables'); }
}

// ---- What the database holds -------------------------------------------------------------
const PAGE = 50;
const LEGEND = {
  device: 'Encrypted on the owner’s device. Only their devices hold the key.',
  sealed: 'Sealed by the server to the owner’s public key during locking. Becomes a device cell when the owner next reads it.',
  offline: 'Written on the owner’s device while it worked offline. Becomes a device cell when that device next syncs.',
  waiting: 'Still readable. Its owner has not signed in since the import, so there is no key to seal it to yet.',
};
function dataTab(panel, t, originalType) {
  let offset = 0;
  const lockedCols = new Set(t.columns.filter(c => c.lock).map(c => c.name));
  const tableSlot = h('div');
  const legendSlot = h('div');

  async function load() {
    const { rows, total } = await api.rows(t.name, PAGE, offset);
    const counts = { device: 0, sealed: 0, offline: 0, waiting: 0 };
    for (const row of rows) for (const c of lockedCols) { const f = cellForm(row[c]); if (f) counts[f]++; }
    const forms = ['device', 'sealed', ...(t.offline || t.offline_building || counts.offline ? ['offline'] : []), 'waiting'];
    mount(legendSlot, lockedCols.size ? h('ul', { class: ['legend', forms.length === 4 && 'four'], 'aria-label': 'Cell forms on this page' },
      forms.map(f => [f, counts[f]]).map(([f, n]) => h('li', { class: f },
        h('span', { class: ['sample', f], 'aria-hidden': 'true' }, { waiting: 'hs0.', device: 'hs1.k', sealed: 'hs1.s', offline: 'hs1.o' }[f]),
        h('span', null, h('strong', null, FORM_TEXT[f].name), ` ${num(n)} on this page`), h('span', { class: 'legend-line' }, LEGEND[f]))))
      : h('p', { class: 'notice' }, icon('alert'), h('span', null, 'No column in this table is locked. Every value below is readable by the server, your backend and anyone with access to Postgres.')));

    const head = h('tr', null, t.columns.map(c => h('th', { scope: 'col', class: lockedCols.has(c.name) ? 'locked-col' : null },
      h('span', { class: 'mono' }, c.name), lockedCols.has(c.name) ? h('span', { class: ['col-state', c.lock.state] }, c.lock.state) : null)));
    const body = rows.map(row => h('tr', null, t.columns.map(c => {
      const v = row[c.name];
      if (lockedCols.has(c.name)) return h('td', { class: 'cell-td', 'data-label': c.name }, storedCell(v, t, c, row[t.pk], row.owner, originalType(c.name)));
      return h('td', { class: typeof v === 'number' ? 'num' : null, 'data-label': c.name }, h('span', { class: 'plain' }, plain(v)));
    })));
    const pager = total > PAGE ? h('nav', { class: 'pager', 'aria-label': 'Pages' },
      h('button', { class: 'btn quiet small', type: 'button', disabled: offset === 0, onclick: () => { offset = Math.max(0, offset - PAGE); load(); } }, 'Previous'),
      h('span', null, `Rows ${num(offset + 1)} to ${num(Math.min(offset + PAGE, total))} of ${num(total)}`),
      h('button', { class: 'btn quiet small', type: 'button', disabled: offset + PAGE >= total, onclick: () => { offset += PAGE; load(); } }, 'Next'))
      : h('p', { class: 'pager' }, total ? `${plural(total, 'row')}` : '');
    mount(tableSlot, rows.length
      ? h('div', { class: 'table-wrap held', tabindex: '0', 'aria-label': `Rows of ${t.name} as stored` }, h('table', { class: 'grid stack-grid held-grid' }, h('thead', null, head), h('tbody', null, body)))
      : h('p', { class: 'empty' }, 'The table is empty.'), pager);
  }

  mount(panel,
    h('div', { class: 'held-intro' },
      h('h2', null, 'What the database holds'),
      h('p', null, 'Rows exactly as Postgres stores them, read with the server’s own role. This is what a backup, a replica or anyone with access to the database sees. Select a cell to see all of it.')),
    legendSlot, tableSlot);
  return load();
}

function storedCell(v, t, c, pk, owner, type) {
  if (v == null) return h('span', { class: 'null' }, 'NULL');
  const form = cellForm(v);
  const [prefix, rest] = cellParts(String(v));
  const label = form ? `${FORM_TEXT[form].name}, ${num(String(v).length)} characters. Show all.` : 'Not a cell. Show all.';
  return h('button', { class: ['cell', form || 'bad'], type: 'button', 'aria-label': label, onclick: () => cellSheet(v, t, c, pk, owner, type) },
    h('span', { class: 'cell-prefix' }, prefix), h('span', { class: 'cell-rest' }, rest),
    form === 'waiting' ? h('span', { class: 'cell-flag' }, 'readable') : null);
}

function cellSheet(v, t, c, pk, owner, type) {
  const form = cellForm(v);
  const [prefix, rest] = cellParts(String(v));
  let readable = null;
  if (form === 'waiting') { try { readable = JSON.parse(rest); } catch { readable = rest; } }
  return sheet({
    label: `Cell ${t.name}.${c.name}`, wide: true,
    render: close => h('div', null,
      sheetHead(h('span', null, h('span', { class: 'mono' }, `${t.name}.${c.name}`)), h('span', null, pk != null ? ['Row ', h('code', null, String(pk))] : null, owner != null ? [pk != null ? ', owned by ' : 'Owned by ', h('code', null, String(owner))] : null), close),
      h('div', { class: 'sheet-body' },
        h('div', { class: ['form-banner', form] }, h('strong', null, form ? FORM_TEXT[form].name : 'Not a cell'), h('p', null, form ? FORM_TEXT[form].line : 'This value does not have a cell form.')),
        h('p', { class: 'label' }, 'Exactly as stored', h('span', { class: 'muted' }, `, ${plural(String(v).length, 'character')}`)),
        h('pre', { class: ['cell-full', form] }, h('span', { class: 'cell-prefix' }, prefix), rest),
        readable !== null ? h('p', { class: 'readable-note' }, icon('alert'), h('span', null, 'Anyone with database access can read this value: ', h('code', null, JSON.stringify(readable)))) : null,
        form && form !== 'waiting' ? h('p', { class: 'help' }, `The value inside is of type ${type || 'unknown'}, padded before encryption so the length does not reveal it exactly. The key that opens it is on the owner’s devices, not on this server.`) : null,
        h('footer', { class: 'sheet-foot' }, copyButton(String(v), 'Copy cell', 'Cell copied'), h('button', { class: 'btn quiet', type: 'button', onclick: () => close() }, 'Close')))),
  });
}

// ---- Access ------------------------------------------------------------------------------
function accessTab(panel, t, reloadRail) {
  let chosen = t.access;
  const err = h('p', { class: 'form-error', role: 'alert' });
  const save = h('button', { class: 'btn primary', type: 'submit', disabled: true }, 'Change access');
  const why = k => {
    if (k !== 'private' && !hasOwner(t)) return 'Needs an owner column holding each row’s user id.';
    if (k !== 'owner' && (t.offline || t.offline_building)) return 'Not available while the table is available offline. Turn that off first.';
    if (k === 'public_read' && hasLocked(t)) return 'Not available: this table has locked columns. A locked value can only be read by its owner.';
    return null;
  };
  mount(panel, h('form', { class: 'access-form', novalidate: true, onsubmit: async e => {
    e.preventDefault(); err.textContent = '';
    save.disabled = true; save.classList.add('busy');
    try { await api.setAccess(t.name, chosen); t.access = chosen; toast(`${t.name} is now ${ACCESS[chosen].title.toLowerCase()}`); await reloadRail(); location.hash = href(`tables/${encodeURIComponent(t.name)}/access`); dispatchEvent(new HashChangeEvent('hashchange')); }
    catch (x) { failed(save, err, x); }
  } },
    h('fieldset', { class: 'choices' },
      h('legend', null, h('h2', null, 'Who can reach this table through the API'),
        h('p', { class: 'help' }, 'Access applies to rows. Locked columns stay ciphertext to everyone but each row’s owner, whatever the mode.')),
      Object.entries(ACCESS).map(([k, v]) => {
        const blocked = why(k);
        return h('label', { class: ['choice', blocked && 'disabled'] },
          h('input', { type: 'radio', name: 'access', value: k, checked: k === t.access, disabled: !!blocked && k !== t.access, onchange: () => { chosen = k; save.disabled = chosen === t.access; } }),
          h('span', { class: 'choice-body' },
            h('span', { class: 'choice-title' }, v.title, k === t.access ? h('span', { class: 'current' }, 'Current') : null),
            h('span', { class: 'choice-line' }, v.line),
            blocked ? h('span', { class: 'choice-why' }, blocked) : null));
      })),
    err,
    h('div', { class: 'form-actions' }, save)));
}

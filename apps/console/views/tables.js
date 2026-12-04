import { api, href } from '../api.js';
import { h, mount, num, sheet, sheetHead, icon, toastMade, failed } from '../ui.js';
import { ACCESS, TYPES, lockSummary, missingChecks } from './parts.js';

export async function tablesList(main, _r, ctx) {
  const tables = await api.tables();
  ctx.tables = tables;
  const create = h('button', { class: 'btn primary', type: 'button', onclick: () => createTable(ctx) }, icon('plus'), 'Create table');

  mount(main, h('div', { class: 'page' },
    h('header', { class: 'page-head' }, h('h1', null, 'Tables'), create),
    h('p', { class: 'lede' }, 'Every table in the public schema. Access decides who reaches a table through the API; locking decides who can read a column’s values at all.'),
    tables.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'grid stack-grid tables-grid' },
      h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'Table'), h('th', { scope: 'col' }, 'Access'), h('th', { scope: 'col', class: 'num' }, 'Rows'), h('th', { scope: 'col', class: 'num' }, 'Columns'), h('th', { scope: 'col' }, 'Locked columns'))),
      h('tbody', null, tables.map(t => h('tr', null,
        h('th', { scope: 'row' }, h('a', { class: 'mono strong', href: href(`tables/${encodeURIComponent(t.name)}`) }, t.name)),
        h('td', { 'data-label': 'Access' }, ACCESS[t.access]?.title || t.access,
          missingChecks(t).length ? h('span', { class: 'policy-flag' }, icon('alert'), 'Database check missing')
            : t.policies_intact === false ? h('span', { class: 'policy-flag' }, icon('alert'), 'Rules changed outside the server') : null),
        h('td', { class: 'num', 'data-label': 'Rows' }, t.row_count == null ? h('span', { class: 'muted' }, 'not counted') : num(t.row_count)),
        h('td', { class: 'num', 'data-label': 'Columns' }, num(t.columns.length)),
        h('td', { 'data-label': 'Locked' }, lockSummary(t)))))))
      : h('div', { class: 'empty-state' }, h('h2', null, 'No tables yet'), h('p', null, 'Create one here, or import tables from an existing Postgres or MongoDB database with the command-line tool on the Connect screen.'), create.cloneNode(true))));
  main.querySelector('.empty-state .btn')?.addEventListener('click', () => createTable(ctx));
}

/** The create-table sheet. Columns are added as rows; locked ones go straight to `locked`. */
export function createTable(ctx) {
  return sheet({
    label: 'Create table', wide: true,
    render: close => {
      const err = h('p', { class: 'form-error', role: 'alert' });
      const name = h('input', { class: 'field mono', id: 'ct-name', autocomplete: 'off', spellcheck: 'false', placeholder: 'notes', autofocus: true, pattern: '[a-z_][a-z0-9_]*' });
      let access = 'owner';
      const rows = h('tbody');
      const accessGroup = h('fieldset', { class: 'choices compact' },
        h('legend', { class: 'label' }, 'Access'),
        Object.entries(ACCESS).map(([k, v]) => h('label', { class: 'choice' },
          h('input', { type: 'radio', name: 'ct-access', value: k, checked: k === access, onchange: () => { access = k; sync(); } }),
          h('span', { class: 'choice-body' }, h('span', { class: 'choice-title' }, v.title), h('span', { class: 'choice-line' }, v.line)))));
      const publicNote = h('p', { class: 'help warn', hidden: true }, 'Public read tables cannot have locked columns. Untick Lock, or choose Owner.');
      function sync() {
        for (const tr of rows.children) {
          const lock = tr.querySelector('[name=locked]'), nul = tr.querySelector('[name=nullable]');
          if (lock.checked) nul.checked = true;
          nul.disabled = lock.checked;
        }
        const anyLocked = [...rows.querySelectorAll('input[name=locked]')].some(i => i.checked);
        publicNote.hidden = !(anyLocked && access === 'public_read');
      }
      function addRow(preset = {}) {
        const type = h('select', { class: 'field', name: 'type', 'aria-label': 'Type' }, TYPES.map(t => h('option', { value: t, selected: t === (preset.type || 'text') }, t)));
        const tr = h('tr', null,
          h('td', null, h('input', { class: 'field mono', name: 'name', 'aria-label': 'Column name', autocomplete: 'off', spellcheck: 'false', value: preset.name || '' })),
          h('td', null, type),
          h('td', { class: 'center' }, h('input', { type: 'checkbox', name: 'nullable', 'aria-label': 'Nullable', checked: true })),
          h('td', { class: 'center' }, h('input', { type: 'checkbox', name: 'locked', 'aria-label': 'Lock', checked: !!preset.locked, onchange: sync })),
          h('td', null, h('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Remove column', onclick: () => { tr.remove(); sync(); } }, icon('close'))));
        rows.append(tr);
        return tr;
      }
      addRow({ name: 'title' });
      addRow({ name: 'body', locked: true });
      sync();

      const submit = h('button', { class: 'btn primary', type: 'submit' }, 'Create table');
      const form = h('form', { class: 'sheet-body', novalidate: true, onsubmit: async e => {
        e.preventDefault();
        err.textContent = '';
        const columns = [...rows.children].map(tr => ({
          name: tr.querySelector('[name=name]').value.trim(), type: tr.querySelector('[name=type]').value,
          nullable: tr.querySelector('[name=nullable]').checked, locked: tr.querySelector('[name=locked]').checked,
        })).filter(c => c.name);
        if (!name.value.trim()) { err.textContent = 'Give the table a name.'; name.focus(); return; }
        if (access === 'public_read' && columns.some(c => c.locked)) { err.textContent = 'A public read table cannot have locked columns.'; return; }
        submit.disabled = true; submit.classList.add('busy');
        try {
          const created = name.value.trim();
          const t = await api.createTable({ name: created, access, columns });
          toastMade(t, `Created ${created}`);
          close(t);
          await ctx.refreshRail?.();
          location.hash = href(`tables/${encodeURIComponent(created)}`);
        } catch (x) { failed(submit, err, x); }
      } },
        h('div', { class: 'field-row' }, h('label', { class: 'label', for: 'ct-name' }, 'Name'), name,
          h('p', { class: 'help' }, 'Lower-case letters, digits and underscores. ', h('code', null, 'id'), ', ', h('code', null, 'owner'), ' and ', h('code', null, 'created_at'), ' are added for you.')),
        accessGroup,
        h('div', { class: 'field-row' },
          h('p', { class: 'label', id: 'ct-cols' }, 'Columns'),
          h('table', { class: 'col-editor', 'aria-labelledby': 'ct-cols' },
            h('thead', null, h('tr', null, h('th', null, 'Name'), h('th', null, 'Type'), h('th', { class: 'center' }, 'Nullable'), h('th', { class: 'center' }, 'Lock'), h('th', null, h('span', { class: 'sr-only' }, 'Remove')))),
            rows),
          h('button', { class: 'btn quiet small', type: 'button', onclick: () => addRow().querySelector('input').focus() }, icon('plus'), 'Add column'),
          h('p', { class: 'help' }, 'A locked column is stored as ciphertext from the first row. Each user’s device encrypts the value before it is sent; the server never holds the key.'),
          publicNote),
        err,
        h('footer', { class: 'sheet-foot' }, h('button', { class: 'btn quiet', type: 'button', onclick: () => close() }, 'Cancel'), submit));
      return h('div', null, sheetHead('Create table', null, close), form);
    },
  });
}

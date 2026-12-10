// What the server stores: the rows of the very responses the app decrypted, as the server sent
// them (`select().includeStored()`, as in apps/journal). Nothing else is fetched. This is what
// the provider, its database, its backups and anyone who copies them hold.

import { h, mount, icon } from './ui.js';
import { data } from './store.js';
import { TABLES } from './schema.js';

const view = { table: 'bookings' };
const LABEL = { hotels: 'Hotel', room_types: 'Room types', rooms: 'Rooms', guests: 'Guests', bookings: 'Bookings' };

function cell(v) {
  if (v === null || v === undefined) return h('span', { class: 'null mono' }, 'NULL');
  const m = /^(hs1\.[ks]\.\d+\.)(.*)$/s.exec(v) || /^(hs0\.)(.*)$/s.exec(v);
  if (typeof v === 'string' && m) {
    return h('span', { class: ['cell', m[1] === 'hs0.' ? 'waiting' : 'device', 'mono'], title: `${v.length} characters` },
      h('span', { class: 'cell-text' }, h('span', { class: 'cell-prefix' }, m[1]), h('span', { class: 'cell-rest' }, m[2])));
  }
  return h('span', { class: 'plain' }, String(v));
}

export function storedView(el) {
  const rows = data.stored[view.table] ?? [];
  const cols = ['id', 'owner', 'created_at', ...Object.keys(TABLES[view.table])];
  mount(el,
    h('div', { class: 'stored-intro' },
      h('h2', null, 'What the server stores'),
      h('p', null, 'Your data as the server sent it to this browser, before this browser decrypted it. The database, its backups and anyone who copies them hold exactly this. ',
        h('strong', null, 'Every name, date, price and note is ciphertext'), '; only row ids, your account id and when each row was made are readable.')),
    h('nav', { class: 'tabs', 'aria-label': 'Table' }, Object.keys(TABLES).map(t =>
      h('button', { type: 'button', class: 'tab', 'aria-pressed': String(t === view.table), onclick: () => { view.table = t; storedView(el); } },
        LABEL[t], h('span', { class: 'count' }, String((data.stored[t] ?? []).length))))),
    rows.length
      ? h('ol', { class: 'records' }, rows.slice(-50).reverse().map(r => h('li', { class: 'record' },
        h('dl', null, cols.map(c => [h('dt', { class: 'mono' }, c),
          h('dd', null, cell(r[c]), (c === 'id' || c === 'owner' || c === 'created_at') ? h('span', { class: 'form-name open' }, 'Readable')
            : r[c] != null && h('span', { class: 'form-name device' }, icon('lock'), 'Locked on your device'))])))))
      : h('p', { class: 'stored-empty' }, 'No rows in this table yet.'),
    rows.length > 50 && h('p', { class: 'help' }, `The 50 newest of ${rows.length} rows.`),
    h('section', { class: 'breach', 'aria-labelledby': 'breach-title' },
      h('h3', { id: 'breach-title' }, 'If someone copies this database'),
      h('div', { class: 'breach-cols' },
        h('div', null, h('p', { class: 'breach-label' }, 'They can read'),
          h('ul', null, h('li', null, 'how many rooms, guests and bookings you have'), h('li', null, 'when each row was created'), h('li', null, 'your account id'), h('li', null, 'roughly how long each value is'))),
        h('div', null, h('p', { class: 'breach-label' }, 'They cannot read'),
          h('ul', null, h('li', null, 'any guest’s name, email, phone or address'), h('li', null, 'any booking’s dates, room, price or notes'), h('li', null, 'the key that opens them, which is never sent')))),
      h('p', { class: 'breach-limit' }, 'The server cannot read your data, but it could delete rows or swap one of your encrypted values for another of yours.')));
}

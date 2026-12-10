// Rooms: room types (miniCal's name, acronym, base rate, occupancy) and the rooms of each, with
// housekeeping status. Also the first-run set-up: the hotel's name, its currency, and a first
// room type with its rooms.

import { h, mount, icon, sheet, sheetHead, busy, toast, field, brand } from './ui.js';
import { data, insert, insertMany, update, remove, byName, ROOM_STATUS, money, toNumeric, parseRoomNames } from './store.js';
import { confirmStep } from './booking.js';

export const CURRENCIES = ['USD', 'EUR', 'GBP', 'CAD', 'AUD', 'NZD', 'CHF', 'JPY', 'INR', 'MXN', 'BRL', 'ZAR', 'SGD', 'THB', 'IDR', 'PHP'];

export function roomsView(el, ctx) {
  const types = [...data.room_types].sort(byName);
  const orphans = data.rooms.filter(r => !data.room_types.some(t => t.id === r.room_type_id));
  const roomsOf = id => data.rooms.filter(r => r.room_type_id === id).sort(byName);

  const roomChip = r => {
    const status = h('select', { class: ['field', 'small', 'hk-select', r.status], 'aria-label': `Housekeeping for ${r.name}`, onchange: async e => {
      const v = e.target.value;
      const res = await update('rooms', r.id, { status: v });
      if (res.error) { toast(ctx.writeError(res.error), 'error'); e.target.value = r.status ?? 'clean'; return; }
      e.target.className = `field small hk-select ${v}`;
    } }, Object.entries(ROOM_STATUS).map(([v, l]) => h('option', { value: v, selected: (r.status ?? 'clean') === v }, l)));
    return h('li', { class: 'room-chip' },
      h('button', { class: 'link room-name', type: 'button', onclick: () => openRoom(r, ctx) }, r.name), status);
  };

  mount(el,
    h('div', { class: 'toolbar' },
      h('h2', { class: 'range' }, data.hotel?.name ?? 'Rooms'),
      h('div', { class: 'tool-group' },
        h('button', { class: 'btn secondary small', type: 'button', onclick: () => openHotel(ctx) }, icon('pen'), 'Hotel'),
        h('button', { class: 'btn primary small', type: 'button', onclick: () => openType(null, ctx) }, icon('plus'), 'Room type'))),
    !types.length && h('div', { class: 'empty' }, h('p', { class: 'empty-title' }, 'No room types yet'), h('p', null, 'Add a room type (say, Double) and its rooms.')),
    types.map(t => h('section', { class: 'type-card' },
      h('header', null,
        h('div', null, h('h3', null, t.name, t.code && h('span', { class: 'code mono' }, t.code)),
          h('p', { class: 'muted' }, [t.base_rate != null && `${money(t.base_rate)} a night`, t.max_guests && `up to ${t.max_guests} guests`, `${roomsOf(t.id).length} rooms`].filter(Boolean).join(' · '))),
        h('div', { class: 'tool-group' },
          h('button', { class: 'btn quiet small', type: 'button', onclick: () => openType(t, ctx) }, icon('pen'), 'Edit'),
          h('button', { class: 'btn secondary small', type: 'button', onclick: () => addRooms(t, ctx) }, icon('plus'), 'Rooms'))),
      h('ul', { class: 'room-chips' }, roomsOf(t.id).map(roomChip)))),
    orphans.length > 0 && h('section', { class: 'type-card' }, h('header', null, h('h3', null, 'No room type')), h('ul', { class: 'room-chips' }, orphans.map(roomChip))));
}

function openHotel(ctx) {
  sheet('Hotel', close => {
    const err = h('p', { class: 'form-error', role: 'alert' });
    const name = h('input', { class: 'field', id: 'h-name', value: data.hotel?.name ?? '', autofocus: true });
    const cur = h('select', { class: 'field', id: 'h-cur' }, [...new Set([...CURRENCIES, data.hotel?.currency].filter(Boolean))].map(c => h('option', { value: c, selected: c === data.hotel?.currency }, c)));
    const save = h('button', { class: 'btn primary', type: 'submit' }, 'Save');
    return h('form', { novalidate: true, onsubmit: async e => {
      e.preventDefault();
      if (!name.value.trim()) { err.textContent = 'Write the hotel’s name.'; return; }
      const v = { name: name.value.trim(), currency: cur.value };
      const r = await busy(save, 'Saving', () => (data.hotel ? update('hotels', data.hotel.id, v) : insert('hotels', v)));
      if (r.error) { err.textContent = ctx.writeError(r.error); return; }
      close(); toast('Saved'); ctx.refresh();
    } }, sheetHead('Hotel', close), h('div', { class: 'sheet-body' }, field('Name', name), field('Currency', cur), err,
      h('footer', { class: 'sheet-foot' }, h('span', { class: 'grow' }), save)));
  });
}

function typeFields(t) {
  const name = h('input', { class: 'field', id: 't-name', value: t?.name ?? '', placeholder: 'Double', autofocus: true });
  const code = h('input', { class: 'field mono', id: 't-code', value: t?.code ?? '', placeholder: 'DBL', maxlength: '6' });
  const rate = h('input', { class: 'field', id: 't-rate', inputmode: 'decimal', value: t?.base_rate ?? '', placeholder: '120' });
  const max = h('input', { class: 'field', id: 't-max', type: 'number', min: '1', max: '50', value: String(t?.max_guests ?? 2) });
  const values = () => {
    const r = toNumeric(rate.value);
    if (!name.value.trim()) return 'Name the room type.';
    if (r === undefined) return 'Write the rate as a number, like 120 or 89.50.';
    return { name: name.value.trim(), code: code.value.trim().toUpperCase() || null, base_rate: r, max_guests: Number(max.value) || null };
  };
  const els = [field('Name', name), h('div', { class: 'three' }, field('Code', code), field(data.hotel ? `Rate a night (${data.hotel.currency})` : 'Rate a night', rate), field('Max guests', max))];
  return { els, values };
}

function openType(t, ctx) {
  sheet(t ? 'Room type' : 'New room type', close => {
    const err = h('p', { class: 'form-error', role: 'alert' });
    const f = typeFields(t);
    const names = h('input', { class: 'field', id: 't-rooms', placeholder: '101-105, 201' });
    const save = h('button', { class: 'btn primary', type: 'submit' }, t ? 'Save changes' : 'Add room type');
    const inUse = t && data.rooms.some(r => r.room_type_id === t.id);
    const del = t && !inUse && h('button', { class: 'btn quiet danger-quiet', type: 'button', onclick: async e => {
      if (!confirmStep(e.currentTarget)) return;
      const r = await busy(e.currentTarget, 'Deleting', () => remove('room_types', t.id));
      if (r.error) { err.textContent = ctx.writeError(r.error, 'deleted'); return; }
      close(); toast('Room type deleted'); ctx.refresh();
    } }, icon('trash'), 'Delete');
    return h('form', { novalidate: true, onsubmit: async e => {
      e.preventDefault();
      err.textContent = '';
      const v = f.values();
      if (typeof v === 'string') { err.textContent = v; return; }
      await busy(save, 'Encrypting and saving', async () => {
        const r = t ? await update('room_types', t.id, v) : await insert('room_types', v);
        if (r.error) { err.textContent = ctx.writeError(r.error); return; }
        if (!t) {
          const e2 = await createRooms(r.data.id, parseRoomNames(names.value));
          if (e2) { err.textContent = ctx.writeError(e2); return; }
        }
        close(); toast(t ? 'Room type saved' : 'Room type added'); ctx.refresh();
      });
    } }, sheetHead(t ? t.name : 'New room type', close),
      h('div', { class: 'sheet-body' }, f.els, !t && field('Rooms', names, 'Room names or numbers: 101-105, 201, Garden suite.'), err,
        h('footer', { class: 'sheet-foot' }, del, h('span', { class: 'grow' }), save)));
  });
}

async function createRooms(typeId, names) {
  const taken = new Set(data.rooms.map(r => r.name.toLowerCase()));
  const fresh = names.filter(n => !taken.has(n.toLowerCase()));
  if (!fresh.length) return null;
  const r = await insertMany('rooms', fresh.map(name => ({ name, room_type_id: typeId, status: 'clean' })));
  return r.error ?? null;
}

function addRooms(t, ctx) {
  sheet('Add rooms', close => {
    const err = h('p', { class: 'form-error', role: 'alert' });
    const names = h('input', { class: 'field', id: 'r-names', placeholder: '106-110', autofocus: true });
    const save = h('button', { class: 'btn primary', type: 'submit' }, 'Add rooms');
    return h('form', { novalidate: true, onsubmit: async e => {
      e.preventDefault();
      const list = parseRoomNames(names.value);
      if (!list.length) { err.textContent = 'Write at least one room name or number.'; return; }
      const e2 = await busy(save, 'Encrypting and saving', () => createRooms(t.id, list));
      if (e2) { err.textContent = ctx.writeError(e2); return; }
      close(); toast('Rooms added'); ctx.refresh();
    } }, sheetHead(`Add ${t.name} rooms`, close),
      h('div', { class: 'sheet-body' }, field('Rooms', names, 'Names or numbers: 106-110, 301, Garden suite. Names already used are skipped.'), err,
        h('footer', { class: 'sheet-foot' }, h('span', { class: 'grow' }), save)));
  });
}

function openRoom(r, ctx) {
  sheet('Room', close => {
    const err = h('p', { class: 'form-error', role: 'alert' });
    const name = h('input', { class: 'field', id: 'r-name', value: r.name, autofocus: true });
    const type = h('select', { class: 'field', id: 'r-type' }, [...data.room_types].sort(byName).map(t => h('option', { value: t.id, selected: t.id === r.room_type_id }, t.name)));
    const notes = h('textarea', { class: 'field', id: 'r-notes', rows: '3' }); notes.value = r.notes ?? '';
    const save = h('button', { class: 'btn primary', type: 'submit' }, 'Save changes');
    const booked = data.bookings.some(b => b.room_id === r.id);
    const del = h('button', { class: 'btn quiet danger-quiet', type: 'button', disabled: booked, title: booked ? 'This room has bookings: move or delete them first.' : null, onclick: async e => {
      if (!confirmStep(e.currentTarget)) return;
      const x = await busy(e.currentTarget, 'Deleting', () => remove('rooms', r.id));
      if (x.error) { err.textContent = ctx.writeError(x.error, 'deleted'); return; }
      close(); toast('Room deleted'); ctx.refresh();
    } }, icon('trash'), 'Delete');
    return h('form', { novalidate: true, onsubmit: async e => {
      e.preventDefault();
      if (!name.value.trim()) { err.textContent = 'Name the room.'; return; }
      const x = await busy(save, 'Saving', () => update('rooms', r.id, { name: name.value.trim(), room_type_id: type.value, notes: notes.value.trim() || null }));
      if (x.error) { err.textContent = ctx.writeError(x.error); return; }
      close(); toast('Room saved'); ctx.refresh();
    } }, sheetHead(`Room ${r.name}`, close),
      h('div', { class: 'sheet-body' }, h('div', { class: 'two' }, field('Name', name), field('Room type', type)), field('Notes', notes, 'Housekeeping or maintenance notes.'), err,
        h('footer', { class: 'sheet-foot' }, del, h('span', { class: 'grow' }), save)));
  });
}

/** First run: the hotel, its currency, and a first room type with its rooms. */
export function setupScreen(root, ctx) {
  const err = h('p', { class: 'form-error', role: 'alert' });
  const name = h('input', { class: 'field', id: 's-name', placeholder: 'Harbour View Inn', autofocus: true, value: data.hotel?.name ?? '' });
  const cur = h('select', { class: 'field', id: 's-cur' }, CURRENCIES.map(c => h('option', { value: c, selected: c === (data.hotel?.currency ?? 'USD') }, c)));
  const f = typeFields(null);
  const names = h('input', { class: 'field', id: 's-rooms', placeholder: '101-105, 201-203' });
  const go = h('button', { class: 'btn primary wide', type: 'submit' }, 'Open the calendar');
  mount(root, h('main', { class: 'setup' },
    brand(),
    h('h1', null, 'Set up your hotel'),
    h('p', { class: 'lede' }, 'A name, a currency and your first rooms. You can change all of it later, and add more room types under Rooms.'),
    h('form', { novalidate: true, onsubmit: async e => {
      e.preventDefault();
      err.textContent = '';
      if (!name.value.trim()) { err.textContent = 'Write the hotel’s name.'; return; }
      const v = f.values();
      if (typeof v === 'string') { err.textContent = v; return; }
      const list = parseRoomNames(names.value);
      if (!list.length) { err.textContent = 'Write at least one room name or number.'; return; }
      await busy(go, 'Encrypting and saving', async () => {
        const hv = { name: name.value.trim(), currency: cur.value };
        const r1 = data.hotel ? await update('hotels', data.hotel.id, hv) : await insert('hotels', hv);
        if (r1.error) { err.textContent = ctx.writeError(r1.error); return; }
        const r2 = await insert('room_types', v);
        if (r2.error) { err.textContent = ctx.writeError(r2.error); return; }
        const r3 = await createRooms(r2.data.id, list);
        if (r3) { err.textContent = ctx.writeError(r3); return; }
        ctx.refresh();
      });
    } },
      h('div', { class: 'two' }, field('Hotel name', name), field('Currency', cur)),
      h('h2', null, 'First room type'),
      f.els,
      field('Rooms', names, 'Room names or numbers: 101-105, 201, Garden suite.'),
      h('p', { class: 'compose-note' }, icon('lock'), h('span', null, 'Encrypted in this browser before it is sent, like every guest and booking.')),
      err, go)));
}

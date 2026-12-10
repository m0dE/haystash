// The booking calendar: a row per room (grouped by room type), a column per night, a bar per
// stay from mid check-in day to mid check-out day, in miniCal's state colours. Click an empty
// night to book it; click a bar to open the booking. A row on top counts free rooms per night.

import { h, mount, icon } from './ui.js';
import { data, sortedRooms, byId, OCCUPYING, STATE_INFO, ROOM_STATUS, addDays, nights, today, fmtDay, fmtLong } from './store.js';
import { openBooking } from './booking.js';

const view = { start: null, days: 14 };
const WEEKDAY = new Intl.DateTimeFormat(undefined, { weekday: 'short', timeZone: 'UTC' });

export function calendarView(el, ctx) {
  view.start ??= addDays(today(), -2);
  const rooms = sortedRooms();
  if (!rooms.length) {
    return mount(el, h('div', { class: 'empty' }, h('p', { class: 'empty-title' }, 'No rooms yet'),
      h('p', null, 'Add your room types and rooms, then book them here.'),
      h('a', { class: 'btn primary', href: '#rooms' }, icon('rooms'), 'Set up rooms')));
  }
  const days = Array.from({ length: view.days }, (_, i) => addDays(view.start, i));
  const end = addDays(view.start, view.days);
  const t = today();
  const go = start => { view.start = start; calendarView(el, ctx); };

  const jump = h('input', { class: 'field small', type: 'date', value: view.start, 'aria-label': 'Go to date', onchange: e => e.target.value && go(e.target.value) });
  const span = h('select', { class: 'field small', 'aria-label': 'Days shown', onchange: e => { view.days = Number(e.target.value); calendarView(el, ctx); } },
    [7, 14, 21, 31].map(n => h('option', { value: n, selected: n === view.days }, `${n} days`)));

  const visible = data.bookings.filter(b => OCCUPYING.has(b.state) && b.check_in < end && b.check_out > view.start);
  const free = days.map(d => rooms.length - new Set(visible.filter(b => b.check_in <= d && b.check_out > d).map(b => b.room_id)).size);
  const types = new Map(data.room_types.map(x => [x.id, x]));

  const head = h('div', { class: 'cal-row cal-head' },
    h('div', { class: 'cal-room' }, h('span', { class: 'muted' }, 'Room')),
    days.map(d => {
      const wd = new Date(`${d}T00:00:00Z`).getUTCDay();
      return h('div', { class: ['cal-day', d === t && 'today', (wd === 0 || wd === 6) && 'weekend'], title: fmtLong(d) },
        h('span', { class: 'wd' }, WEEKDAY.format(new Date(`${d}T00:00:00Z`))), h('span', { class: 'dn' }, d.slice(8)));
    }));
  const freeRow = h('div', { class: 'cal-row cal-free' },
    h('div', { class: 'cal-room' }, h('span', { class: 'muted' }, 'Free rooms')),
    days.map((d, i) => h('div', { class: ['cal-day', d === t && 'today', free[i] === 0 && 'full'] }, String(free[i]))));

  const body = [];
  let lastType;
  for (const r of rooms) {
    if (r.room_type_id !== lastType) {
      lastType = r.room_type_id;
      body.push(h('div', { class: 'cal-group' }, types.get(r.room_type_id)?.name ?? 'No room type'));
    }
    const cells = days.map(d => h('button', { class: ['cal-cell', d === t && 'today'], type: 'button', 'aria-label': `Book ${r.name} from ${fmtLong(d)}`,
      onclick: () => openBooking({ room_id: r.id, check_in: d, check_out: addDays(d, 1) }, ctx.refresh, ctx.writeError) }));
    const bars = visible.filter(b => b.room_id === r.id).map(b => {
      const from = Math.max(0, nights(view.start, b.check_in) + 0.5);
      const to = Math.min(view.days, nights(view.start, b.check_out) + 0.5);
      const g = byId('guests', b.guest_id);
      const s = STATE_INFO[b.state] ?? STATE_INFO[0];
      const label = b.state === 3 ? 'Out of order' : g?.name || 'Guest';
      return h('button', { class: ['bar', `s${b.state}`, g?.guest_type], type: 'button', 'data-booking': b.id,
        style: { left: `calc(${from} * var(--day-w))`, width: `calc(${to - from} * var(--day-w) - 3px)`, background: s.color, color: s.text },
        title: `${label} · ${s.name} · ${fmtDay(b.check_in)} – ${fmtDay(b.check_out)}`,
        onclick: () => openBooking(b, ctx.refresh, ctx.writeError) }, label);
    });
    body.push(h('div', { class: 'cal-row' },
      h('div', { class: 'cal-room', title: [types.get(r.room_type_id)?.name, ROOM_STATUS[r.status]].filter(Boolean).join(' · ') },
        h('span', { class: 'room-name' }, r.name), r.status && r.status !== 'clean' && h('span', { class: ['hk', r.status] }, ROOM_STATUS[r.status])),
      h('div', { class: 'cal-track' }, cells, bars)));
  }

  mount(el,
    h('div', { class: 'toolbar' },
      h('div', { class: 'tool-group' },
        h('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Earlier', onclick: () => go(addDays(view.start, -Math.max(1, view.days - 7))) }, icon('left')),
        h('button', { class: 'btn secondary small', type: 'button', onclick: () => go(addDays(today(), -2)) }, 'Today'),
        h('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Later', onclick: () => go(addDays(view.start, Math.max(1, view.days - 7))) }, icon('right')),
        h('h2', { class: 'range' }, `${fmtDay(view.start)} – ${fmtDay(addDays(end, -1))}`)),
      h('div', { class: 'tool-group' }, jump, span)),
    h('div', { class: 'cal-scroll' },
      h('div', { class: 'cal', style: { '--days': String(view.days) } }, head, freeRow, body)),
    h('ul', { class: 'legend-row' }, Object.values(STATE_INFO).filter((_, i) => OCCUPYING.has(i)).map(s =>
      h('li', null, h('span', { class: 'state-dot', style: { background: s.color } }), s.name))));
}

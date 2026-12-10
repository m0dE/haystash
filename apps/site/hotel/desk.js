// Front desk for today: arrivals, departures and guests in house, with check-in and check-out
// one click away. miniCal's split (client/src/pages/booking/deskBuckets.ts), on the device.

import { h, mount, busy, toast } from './ui.js';
import { data, update, byId, STATE_INFO, BOOKING_STATES as S, ROOM_STATUS, today, fmtLong, fmtStay, deskBuckets } from './store.js';
import { openBooking } from './booking.js';

export function deskView(el, ctx) {
  const t = today();
  const { arrivals, departures, inHouse } = deskBuckets(t);
  const occupied = new Set(inHouse.concat(departures).map(b => b.room_id)).size;
  const dirty = data.rooms.filter(r => r.status === 'dirty').length;

  const row = (b, action) => {
    const g = byId('guests', b.guest_id);
    const r = byId('rooms', b.room_id);
    return h('li', { class: 'desk-item' },
      h('button', { class: 'desk-open', type: 'button', onclick: () => openBooking(b, ctx.refresh, ctx.writeError) },
        h('span', { class: 'desk-room' }, r?.name ?? '—'),
        h('span', { class: 'desk-guest' }, h('strong', { class: g?.guest_type }, g?.name || 'Guest'), g?.guest_type === 'vip' && h('span', { class: 'tag vip' }, 'VIP'),
          h('span', { class: 'muted' }, `${fmtStay(b)} · ${b.adults ?? 0} ad${b.children ? `, ${b.children} ch` : ''}`)),
        r?.status && r.status !== 'clean' && action === 'in' && h('span', { class: ['hk', r.status] }, ROOM_STATUS[r.status])),
      action && h('button', { class: 'btn secondary small', type: 'button', onclick: async e => {
        const state = action === 'in' ? S.INHOUSE : S.CHECKOUT;
        const res = await busy(e.currentTarget, 'Saving', async () => {
          // As miniCal, a departed room needs cleaning. Marked first: it is safe to repeat, so if
          // the check-out then fails, pressing Check out again redoes both and nothing drifts.
          if (action === 'out' && r) {
            const dirty = await update('rooms', r.id, { status: 'dirty' });
            if (dirty.error) return dirty;
          }
          return update('bookings', b.id, { state });
        });
        if (res.error) { toast(ctx.writeError(res.error), 'error'); return ctx.refresh(); }
        toast(`${g?.name || 'Guest'}: ${STATE_INFO[state].name.toLowerCase()}`);
        ctx.refresh();
      } }, action === 'in' ? 'Check in' : 'Check out'));
  };
  const list = (title, items, action, empty) => h('section', { class: 'desk-col', 'aria-labelledby': `desk-${action || 'house'}` },
    h('h2', { id: `desk-${action || 'house'}` }, title, h('span', { class: 'count' }, String(items.length))),
    items.length ? h('ul', { class: 'desk-list' }, items.map(b => row(b, action))) : h('p', { class: 'muted empty-line' }, empty));

  mount(el,
    h('div', { class: 'toolbar' }, h('h2', { class: 'range' }, fmtLong(t)),
      h('ul', { class: 'stats' },
        h('li', null, h('strong', null, `${occupied}/${data.rooms.length}`), ' occupied'),
        h('li', null, h('strong', null, String(arrivals.length)), ' arriving'),
        h('li', null, h('strong', null, String(departures.length)), ' leaving'),
        h('li', null, h('strong', null, String(dirty)), ' to clean'))),
    h('div', { class: 'desk' },
      list('Arrivals', arrivals, 'in', 'No arrivals left today.'),
      list('Departures', departures, 'out', 'No departures left today.'),
      list('In house', inHouse, null, 'Nobody is staying tonight yet.')));
}

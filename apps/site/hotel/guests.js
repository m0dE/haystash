// Guests: miniCal's customer list and profile, cut down. The search runs in this browser: the
// server cannot read a name, an email or a phone number, so it cannot search them.

import { h, mount, icon, sheet, sheetHead, busy, toast, field } from './ui.js';
import { data, insert, update, remove, byId, byName, STATE_INFO, fmtStay, money, nights } from './store.js';
import { openBooking, confirmStep } from './booking.js';

const view = { q: '' };

export function guestsView(el, ctx) {
  const q = view.q.trim().toLowerCase();
  const stays = new Map();
  for (const b of data.bookings) if (b.guest_id) (stays.get(b.guest_id) ?? stays.set(b.guest_id, []).get(b.guest_id)).push(b);
  const list = data.guests.filter(g => !q || [g.name, g.email, g.phone, g.notes].some(v => v?.toLowerCase().includes(q))).sort(byName);

  const search = h('input', { class: 'field', type: 'search', placeholder: 'Search name, email, phone', 'aria-label': 'Search guests', value: view.q,
    oninput: e => { view.q = e.target.value; guestsView(el, ctx); el.querySelector('input[type=search]').focus(); } });
  search.setSelectionRange?.(view.q.length, view.q.length);

  mount(el,
    h('div', { class: 'toolbar' },
      h('div', { class: 'tool-group search' }, icon('search'), search),
      h('button', { class: 'btn primary small', type: 'button', onclick: () => openGuest(null, ctx) }, icon('plus'), 'New guest')),
    list.length
      ? h('table', { class: 'list' },
        h('thead', null, h('tr', null, h('th', null, 'Name'), h('th', null, 'Email'), h('th', null, 'Phone'), h('th', { class: 'num' }, 'Stays'), h('th', null, 'Last stay'))),
        h('tbody', null, list.map(g => {
          const mine = (stays.get(g.id) ?? []).sort((a, b) => b.check_in.localeCompare(a.check_in));
          return h('tr', { onclick: () => openGuest(g, ctx), tabindex: '0', onkeydown: e => e.key === 'Enter' && openGuest(g, ctx) },
            h('td', null, h('strong', { class: g.guest_type }, g.name || 'Unnamed guest'), g.guest_type && h('span', { class: ['tag', g.guest_type] }, g.guest_type === 'vip' ? 'VIP' : 'Blacklisted')),
            h('td', null, g.email ?? ''), h('td', null, g.phone ?? ''),
            h('td', { class: 'num' }, String(mine.length)), h('td', null, mine[0] ? fmtStay(mine[0]) : ''));
        })))
      : h('div', { class: 'empty' }, h('p', { class: 'empty-title' }, q ? 'No guest matches' : 'No guests yet'),
        h('p', null, q ? 'Search looks at names, emails, phones and notes.' : 'Guests are added when you make a booking, or here.')));
}

export function openGuest(g, ctx) {
  sheet(g ? 'Guest' : 'New guest', close => {
    const err = h('p', { class: 'form-error', role: 'alert' });
    const inp = (id, v, type = 'text') => h('input', { class: 'field', id, type, value: v ?? '', autocomplete: 'off' });
    const name = inp('g-name', g?.name); name.autofocus = !g;
    const email = inp('g-email', g?.email, 'email');
    const phone = inp('g-phone', g?.phone, 'tel');
    const address = h('textarea', { class: 'field', id: 'g-address', rows: '2' }); address.value = g?.address ?? '';
    const notes = h('textarea', { class: 'field', id: 'g-notes', rows: '3' }); notes.value = g?.notes ?? '';
    const type = h('select', { class: 'field', id: 'g-type' }, [['', 'Regular'], ['vip', 'VIP'], ['blacklist', 'Blacklisted']].map(([v, l]) => h('option', { value: v, selected: (g?.guest_type ?? '') === v }, l)));
    const mine = g ? data.bookings.filter(b => b.guest_id === g.id).sort((a, b) => b.check_in.localeCompare(a.check_in)) : [];
    const save = h('button', { class: 'btn primary', type: 'submit' }, g ? 'Save changes' : 'Add guest');
    const del = g && !mine.length && h('button', { class: 'btn quiet danger-quiet', type: 'button', onclick: async e => {
      if (!confirmStep(e.currentTarget)) return;
      const r = await busy(e.currentTarget, 'Deleting', () => remove('guests', g.id));
      if (r.error) { err.textContent = ctx.writeError(r.error, 'deleted'); return; }
      close(); toast('Guest deleted'); ctx.refresh();
    } }, icon('trash'), 'Delete');

    return h('form', { novalidate: true, onsubmit: async e => {
      e.preventDefault();
      err.textContent = '';
      if (!name.value.trim()) { err.textContent = 'Write the guest’s name.'; return; }
      const v = { name: name.value.trim(), email: email.value.trim() || null, phone: phone.value.trim() || null,
        address: address.value.trim() || null, notes: notes.value.trim() || null, guest_type: type.value || null };
      const r = await busy(save, 'Encrypting and saving', () => (g ? update('guests', g.id, v) : insert('guests', v)));
      if (r.error) { err.textContent = ctx.writeError(r.error); return; }
      close(); toast(g ? 'Guest saved' : 'Guest added'); ctx.refresh();
    } },
      sheetHead(g ? g.name || 'Guest' : 'New guest', close),
      h('div', { class: 'sheet-body' },
        field('Name', name),
        h('div', { class: 'two' }, field('Email', email), field('Phone', phone)),
        field('Address', address),
        h('div', { class: 'two' }, field('Type', type)),
        field('Notes', notes, 'Preferences, allergies, anything to remember next time.'),
        g && h('section', { class: 'stays' }, h('h3', null, `Stays (${mine.length})`),
          mine.length ? h('ul', null, mine.map(b => h('li', null, h('button', { class: 'link', type: 'button', onclick: () => { close(); openBooking(b, ctx.refresh, ctx.writeError); } },
            `${byId('rooms', b.room_id)?.name ?? 'Room'} · ${fmtStay(b)}`),
            h('span', { class: 'muted' }, ` ${STATE_INFO[b.state]?.name ?? ''}${b.rate ? ` · ${money(Number(b.rate) * nights(b.check_in, b.check_out))}` : ''}`))))
            : h('p', { class: 'muted' }, 'No stays yet.'),
          h('button', { class: 'btn secondary small', type: 'button', onclick: () => { close(); openBooking({ guest_id: g.id }, ctx.refresh, ctx.writeError); } }, icon('plus'), 'New booking for this guest')),
        h('p', { class: 'compose-note' }, icon('lock'), h('span', null, 'Every field here is encrypted in this browser before it is sent.')),
        err,
        h('footer', { class: 'sheet-foot' }, del, h('span', { class: 'grow' }), h('button', { class: 'btn quiet', type: 'button', onclick: close }, 'Cancel'), save)));
  });
}

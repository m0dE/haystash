// One booking: create, edit, check in, check out, cancel, delete. miniCal's booking form, cut to
// what a front desk needs: guest, room, dates, guests, nightly rate, source, status, notes.
// Room conflicts are checked here, on the device, because the server cannot read the dates.

import { h, mount, icon, sheet, sheetHead, busy, toast, field } from './ui.js';
import { data, insert, update, remove, byId, sortedRooms, byName, conflictFor, STATE_INFO, BOOKING_STATES as S,
  addDays, nights, fmtDay, fmtStay, money, toNumeric, today } from './store.js';

export const SOURCES = ['Walk-in', 'Phone', 'Email', 'Website', 'Booking site', 'Other'];

/** Opens the booking sheet. `b` is an existing booking, or defaults for a new one
 * ({room_id, check_in, check_out, guest_id}). `done()` runs after any change. */
export function openBooking(b, done, writeError) {
  const editing = !!b?.id;
  const cur = { state: S.RESERVATION, adults: 1, children: 0, source: 'Walk-in', ...b };
  cur.check_in ||= today();
  cur.check_out ||= addDays(cur.check_in, 1);

  sheet(editing ? 'Booking' : 'New booking', close => {
    const err = h('p', { class: 'form-error', role: 'alert' });
    const rooms = sortedRooms();
    const types = new Map(data.room_types.map(t => [t.id, t]));

    // ---- Guest: pick an existing one, or type a new one -------------------------------------
    let guestId = cur.guest_id ?? null;
    const gName = h('input', { class: 'field', id: 'b-guest', autocomplete: 'off', placeholder: 'Guest name', autofocus: !editing });
    const gEmail = h('input', { class: 'field', id: 'b-email', type: 'email', autocomplete: 'off' });
    const gPhone = h('input', { class: 'field', id: 'b-phone', type: 'tel', autocomplete: 'off' });
    const matches = h('ul', { class: 'matches', role: 'listbox', 'aria-label': 'Existing guests' });
    const newGuest = h('div', { class: 'two' }, field('Email', gEmail), field('Phone', gPhone));
    const chosen = h('div', { class: 'chosen' });
    const guestSlot = h('div', { class: 'guest-slot' });
    const showGuest = () => {
      const g = guestId && byId('guests', guestId);
      if (g) {
        mount(guestSlot, h('div', { class: 'field-row' }, h('span', { class: 'label' }, 'Guest'),
          mount(chosen, h('span', { class: ['guest-name', g.guest_type] }, g.name || 'Unnamed guest'),
            g.guest_type && h('span', { class: ['tag', g.guest_type] }, g.guest_type === 'vip' ? 'VIP' : 'Blacklisted'),
            h('span', { class: 'muted' }, [g.email, g.phone].filter(Boolean).join(' · ')),
            h('button', { class: 'link', type: 'button', onclick: () => { guestId = null; showGuest(); gName.focus(); } }, 'Change'))));
      } else {
        mount(guestSlot, field('Guest', gName), matches, newGuest);
      }
    };
    gName.addEventListener('input', () => {
      const q = gName.value.trim().toLowerCase();
      const found = q.length < 2 ? [] : data.guests.filter(g => [g.name, g.email, g.phone].some(v => v?.toLowerCase().includes(q))).sort(byName).slice(0, 5);
      mount(matches, found.map(g => h('li', null, h('button', { class: 'match', type: 'button', onclick: () => { guestId = g.id; showGuest(); } },
        h('strong', null, g.name || 'Unnamed guest'), h('span', { class: 'muted' }, [g.email, g.phone].filter(Boolean).join(' · ') || 'Existing guest')))));
    });
    showGuest();

    // ---- Room, dates, people, rate ------------------------------------------------------------
    const room = h('select', { class: 'field', id: 'b-room' },
      [...new Set(rooms.map(r => r.room_type_id))].map(tid => h('optgroup', { label: types.get(tid)?.name ?? 'No room type' },
        rooms.filter(r => r.room_type_id === tid).map(r => h('option', { value: r.id, selected: r.id === cur.room_id }, r.name)))));
    const ci = h('input', { class: 'field', id: 'b-in', type: 'date', value: cur.check_in, required: true });
    const co = h('input', { class: 'field', id: 'b-out', type: 'date', value: cur.check_out, required: true });
    const adults = h('input', { class: 'field', id: 'b-adults', type: 'number', min: '0', max: '50', value: String(cur.adults ?? 1) });
    const children = h('input', { class: 'field', id: 'b-children', type: 'number', min: '0', max: '50', value: String(cur.children ?? 0) });
    const rateOf = () => types.get(byId('rooms', room.value)?.room_type_id)?.base_rate ?? '';
    const rate = h('input', { class: 'field', id: 'b-rate', inputmode: 'decimal', value: cur.rate ?? rateOf() ?? '' });
    let rateTouched = !!editing;
    rate.addEventListener('input', () => { rateTouched = true; summary(); });
    room.addEventListener('change', () => { if (!rateTouched) rate.value = rateOf() ?? ''; summary(); });
    const source = h('select', { class: 'field', id: 'b-source' },
      [...new Set([...SOURCES, cur.source].filter(Boolean))].map(s => h('option', { value: s, selected: s === cur.source }, s)));
    const state = h('select', { class: 'field', id: 'b-state' },
      Object.entries(STATE_INFO).map(([v, s]) => h('option', { value: v, selected: Number(v) === cur.state }, s.name)));
    const notes = h('textarea', { class: 'field', id: 'b-notes', rows: '3' });
    notes.value = cur.notes ?? '';

    const totals = h('p', { class: 'totals', 'aria-live': 'polite' });
    function summary() {
      const n = ci.value && co.value ? nights(ci.value, co.value) : 0;
      const r = toNumeric(rate.value);
      mount(totals, n > 0 ? [`${n} night${n === 1 ? '' : 's'}`, r ? ` · ${money(r)} a night · total ` : '', r ? h('strong', null, money(Number(r) * n)) : ''] : 'Check-out must be after check-in.');
    }
    ci.addEventListener('change', () => { if (ci.value && (!co.value || co.value <= ci.value)) co.value = addDays(ci.value, 1); summary(); });
    co.addEventListener('change', summary);
    summary();

    // ---- Saving --------------------------------------------------------------------------------
    function values() {
      const rateV = toNumeric(rate.value);
      const a = Number(adults.value), c = Number(children.value);
      if (!room.value) return 'Add a room first (Rooms).';
      if (!ci.value || !co.value || co.value <= ci.value) return 'Check-out must be after check-in.';
      if (rateV === undefined) return 'Write the rate as a number, like 120 or 89.50.';
      if (!Number.isInteger(a) || !Number.isInteger(c) || a < 0 || c < 0) return 'Adults and children are whole numbers.';
      return { room_id: room.value, check_in: ci.value, check_out: co.value, adults: a, children: c, rate: rateV,
        source: source.value, state: Number(state.value), notes: notes.value.trim() || null };
    }
    async function save(btn, override = {}) {
      err.textContent = '';
      const v = values();
      if (typeof v === 'string') { err.textContent = v; return; }
      Object.assign(v, override);
      const clash = conflictFor({ id: cur.id, ...v });
      if (clash) {
        const g = byId('guests', clash.guest_id);
        err.textContent = `${byId('rooms', v.room_id)?.name ?? 'That room'} is taken ${fmtDay(clash.check_in)} – ${fmtDay(clash.check_out)} by ${g?.name || 'another booking'}. Choose another room or other dates.`;
        return;
      }
      if (!guestId && !gName.value.trim() && v.state !== S.OOO) { err.textContent = 'Write the guest’s name, or pick an existing guest.'; gName.focus(); return; }
      await busy(btn, 'Encrypting and saving', async () => {
        if (!guestId && gName.value.trim()) {
          const g = await insert('guests', { name: gName.value.trim(), email: gEmail.value.trim() || null, phone: gPhone.value.trim() || null });
          if (g.error) { err.textContent = writeError(g.error); return; }
          guestId = g.data.id;
        }
        v.guest_id = guestId;
        const r = editing ? await update('bookings', cur.id, v) : await insert('bookings', v);
        if (r.error) { err.textContent = writeError(r.error); return; }
        close();
        toast(editing ? (override.state != null ? `${STATE_INFO[override.state].name}` : 'Booking saved') : 'Booking made');
        done();
      });
    }
    const saveBtn = h('button', { class: 'btn primary', type: 'submit' }, editing ? 'Save changes' : 'Make booking');
    const quick = [];
    if (editing && cur.state === S.RESERVATION) quick.push(h('button', { class: 'btn secondary', type: 'button', onclick: e => save(e.currentTarget, { state: S.INHOUSE }) }, 'Check in'));
    if (editing && cur.state === S.INHOUSE) quick.push(h('button', { class: 'btn secondary', type: 'button', onclick: e => save(e.currentTarget, { state: S.CHECKOUT }) }, 'Check out'));
    const del = editing && h('button', { class: 'btn quiet danger-quiet', type: 'button', onclick: async e => {
      if (!confirmStep(e.currentTarget)) return;
      const r = await busy(e.currentTarget, 'Deleting', () => remove('bookings', cur.id));
      if (r.error) { err.textContent = writeError(r.error, 'deleted'); return; }
      close(); toast('Booking deleted'); done();
    } }, icon('trash'), 'Delete');

    return h('form', { class: 'booking-form', novalidate: true, onsubmit: e => { e.preventDefault(); save(saveBtn); } },
      sheetHead(editing ? `Booking · ${byId('guests', cur.guest_id)?.name || fmtStay(cur)}` : 'New booking', close),
      h('div', { class: 'sheet-body' },
        editing && h('p', { class: 'state-line' }, h('span', { class: 'state-dot', style: { background: STATE_INFO[cur.state]?.color } }), STATE_INFO[cur.state]?.name, h('span', { class: 'muted' }, ` · ${fmtStay(cur)}`)),
        guestSlot,
        h('div', { class: 'two' }, field('Check-in', ci), field('Check-out', co)),
        h('div', { class: 'three' }, field('Room', room), field('Status', state), field('Source', source)),
        h('div', { class: 'three' }, field('Adults', adults), field('Children', children), field(`Rate a night (${data.hotel?.currency || 'USD'})`, rate)),
        totals,
        field('Notes', notes, 'Requests, arrival time, anything the desk should know.'),
        h('p', { class: 'compose-note' }, icon('lock'), h('span', null, 'Every field here is encrypted in this browser before it is sent.')),
        err,
        h('footer', { class: 'sheet-foot' }, del, h('span', { class: 'grow' }), quick, saveBtn)));
  }, null, 'wide');
}

/** A destructive button asks once more on its own face before it acts. */
export function confirmStep(btn) {
  if (btn.dataset.armed) return true;
  btn.dataset.armed = '1';
  btn.lastChild.textContent = 'Click again to delete';
  setTimeout(() => { if (btn.isConnected) { delete btn.dataset.armed; btn.lastChild.textContent = 'Delete'; } }, 4000);
  return false;
}

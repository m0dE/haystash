// The hotel's data, held in this browser. Every content column is locked (schema.js), so the
// server cannot filter or sort on it: the app reads all of the account's rows, opened here, and
// does the calendar, searches and conflict checks on the device. Rows are paged by `created_at`
// (readable), 1000 at a time.

import { TABLES } from './schema.js';

export const BOOKING_STATES = { RESERVATION: 0, INHOUSE: 1, CHECKOUT: 2, OOO: 3, CANCELLED: 4, NOSHOW: 5 };
// miniCal's names and calendar colours (client/src/utils/bookingColors.ts, the "strong" set).
export const STATE_INFO = {
  0: { name: 'Reservation', short: 'Reserved', color: '#389af0', text: '#fff' },
  1: { name: 'Checked in', short: 'In house', color: '#28a745', text: '#fff' },
  2: { name: 'Checked out', short: 'Out', color: '#e67d21', text: '#fff' },
  3: { name: 'Out of order', short: 'OOO', color: '#c9ccc8', text: '#17212b' },
  4: { name: 'Cancelled', short: 'Cancelled', color: '#8a96a3', text: '#fff' },
  5: { name: 'No-show', short: 'No-show', color: '#e63600', text: '#fff' },
};
/** States that hold the room for their dates. */
export const OCCUPYING = new Set([0, 1, 2, 3]);

export const ROOM_STATUS = { clean: 'Clean', dirty: 'Dirty', inspected: 'Inspected', out_of_order: 'Out of order' };

export const data = {
  hotel: null,
  room_types: [], rooms: [], guests: [], bookings: [],
  stored: {},        // table -> the rows as the server sent them (ciphertext), from the same responses
  loadedAt: 0,
};

let db;
export function useClient(client) { db = client; }

const PAGE = 1000;
async function readAll(table) {
  const rows = [], stored = [];
  for (let from = 0; ; from += PAGE) {
    const r = await db.from(table).select('*').order('created_at').order('id').range(from, from + PAGE - 1).includeStored();
    if (r.error) return { error: r.error };
    rows.push(...r.data);
    stored.push(...r.stored);
    if (r.data.length < PAGE) return { rows, stored };
  }
}

/** Reads every table. Resolves to null, or the first error. */
export async function loadAll() {
  const names = Object.keys(TABLES);
  const results = await Promise.all(names.map(readAll));
  const bad = results.find(r => r.error);
  if (bad) return bad.error;
  names.forEach((t, i) => {
    if (t === 'hotels') data.hotel = results[i].rows[0] ?? null;
    else data[t] = results[i].rows;
    data.stored[t] = results[i].stored;
  });
  data.loadedAt = Date.now();
  return null;
}

/** A write that reached the server and then failed later (`stored`) counts as done. */
const failed = r => (r.error && !r.error.stored ? r.error : null);

/** Inserts `row` with an id chosen here, so sending it again cannot make a copy. */
export async function insert(table, row) {
  const full = { id: crypto.randomUUID(), ...row };
  const r = await db.from(table).insert(full);
  const error = failed(r);
  if (error) return { error };
  const saved = { created_at: new Date().toISOString(), ...full, ...(Array.isArray(r.data) ? r.data[0] : null) };
  if (table === 'hotels') data.hotel = saved; else data[table].push(saved);
  return { data: saved };
}

/** Several rows in one request (up to 1000), each with an id chosen here. */
export async function insertMany(table, rows) {
  const full = rows.map(row => ({ id: crypto.randomUUID(), ...row }));
  const error = failed(await db.from(table).insert(full));
  if (error) return { error };
  const at = new Date().toISOString();
  data[table].push(...full.map(r => ({ created_at: at, ...r })));
  return { data: full };
}

export async function update(table, id, patch) {
  const r = await db.from(table).update(patch).eq('id', id);
  const error = failed(r);
  if (error) return { error };
  const list = table === 'hotels' ? [data.hotel] : data[table];
  const row = list.find(x => x?.id === id);
  if (row) Object.assign(row, patch);
  return { data: row };
}

export async function remove(table, id) {
  const r = await db.from(table).delete().eq('id', id);
  const error = failed(r);
  if (error) return { error };
  data[table] = data[table].filter(x => x.id !== id);
  return {};
}

// ---- Lookups and rules, on the device --------------------------------------------------------
export const byId = (table, id) => data[table].find(x => x.id === id) ?? null;

const collate = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
export const byName = (a, b) => collate.compare(a.name ?? '', b.name ?? '');

/** Rooms in calendar order: by room type, then by name. */
export function sortedRooms() {
  const typeOrder = new Map([...data.room_types].sort(byName).map((t, i) => [t.id, i]));
  return [...data.rooms].sort((a, b) => ((typeOrder.get(a.room_type_id) ?? 1e9) - (typeOrder.get(b.room_type_id) ?? 1e9)) || byName(a, b));
}

/** Another booking that holds `room_id` on any night of [check_in, check_out). */
export function conflictFor({ id, room_id, check_in, check_out, state }) {
  if (!OCCUPYING.has(state)) return null;
  return data.bookings.find(b => b.id !== id && b.room_id === room_id && OCCUPYING.has(b.state)
    && b.check_in < check_out && check_in < b.check_out) ?? null;
}

/** "101-104, 201, Garden" → ['101', '102', '103', '104', '201', 'Garden'] (at most 200). */
export function parseRoomNames(s) {
  const out = [];
  for (const part of s.split(/[,\n]/).map(x => x.trim()).filter(Boolean)) {
    const m = /^(\d+)\s*[-–]\s*(\d+)$/.exec(part);
    if (m && Number(m[2]) >= Number(m[1]) && Number(m[2]) - Number(m[1]) < 200) {
      for (let n = Number(m[1]); n <= Number(m[2]); n++) out.push(String(n).padStart(m[1].length, '0'));
    } else out.push(part);
  }
  return [...new Set(out)].slice(0, 200);
}

/** Today's front desk (miniCal's client/src/pages/booking/deskBuckets.ts): arrivals, departures
 * (due today or overdue) and guests in house, by room. */
export function deskBuckets(date) {
  const arrivals = [], departures = [], inHouse = [];
  for (const b of data.bookings) {
    if (b.state === BOOKING_STATES.RESERVATION && b.check_in === date) arrivals.push(b);
    else if (b.state === BOOKING_STATES.INHOUSE && b.check_out <= date) departures.push(b);  // due today, or overdue
    else if (b.state === BOOKING_STATES.INHOUSE && b.check_in <= date && b.check_out > date) inHouse.push(b);
  }
  const roomOf = b => byId('rooms', b.room_id) ?? { name: '' };
  const sort = list => list.sort((a, b) => byName(roomOf(a), roomOf(b)));
  return { arrivals: sort(arrivals), departures: sort(departures), inHouse: sort(inHouse) };
}

// ---- Dates: ISO calendar days, 'YYYY-MM-DD', in the hotel's local time -----------------------
export function today() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}
export function addDays(iso, n) {
  const d = new Date(`${iso}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + n);
  return d.toISOString().slice(0, 10);
}
export function nights(from, to) {
  return Math.round((Date.parse(`${to}T00:00:00Z`) - Date.parse(`${from}T00:00:00Z`)) / 86400000);
}
const DAY_FMT = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short', timeZone: 'UTC' });
const LONG_FMT = new Intl.DateTimeFormat(undefined, { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });
export const fmtDay = iso => DAY_FMT.format(new Date(`${iso}T00:00:00Z`));
export const fmtLong = iso => LONG_FMT.format(new Date(`${iso}T00:00:00Z`));
export function fmtStay(b) { return `${fmtDay(b.check_in)} – ${fmtDay(b.check_out)} · ${nights(b.check_in, b.check_out)} n`; }

export function money(v) {
  const n = Number(v ?? 0);
  try { return new Intl.NumberFormat(undefined, { style: 'currency', currency: data.hotel?.currency || 'USD' }).format(n); }
  catch { return n.toFixed(2); }
}
/** A typed amount as the exact decimal string a `numeric` column takes, or null. */
export function toNumeric(s) {
  const t = String(s ?? '').trim().replace(',', '.');
  if (!t) return null;
  if (!/^\d{1,9}(\.\d{1,2})?$/.test(t)) return undefined;
  return Number(t).toFixed(2);
}

// Stash Hotel's tables on Haystash DB. One source for two readers: the app pins every locked
// column (app.js), and scripts/hotel-setup.mjs creates the tables from this list.
//
// Every table is `owner` access: a signed-in account reaches only its own rows. Each table also
// gets `id uuid` (primary key), `owner` and `created_at` from the server; those are the only
// readable columns. Everything a hotel types (room names, guests, stays, dates, prices, notes)
// is locked: encrypted in the browser, so the server, its database and its backups hold only
// ciphertext. The price: the server cannot filter or sort on any of it, so the app reads the
// account's rows and works on them in the browser.
//
// The data model follows miniCal's (room types, rooms, customers, bookings with miniCal's
// booking states), trimmed to what the front desk needs here.

export const TABLES = {
  hotels: {
    name: 'text',
    currency: 'text',
  },
  room_types: {
    name: 'text',
    code: 'text',          // miniCal's acronym, shown on the calendar
    base_rate: 'numeric',  // the nightly rate a new booking starts from
    max_guests: 'integer',
  },
  rooms: {
    name: 'text',
    room_type_id: 'uuid',
    status: 'text',        // housekeeping: clean | dirty | inspected | out_of_order
    notes: 'text',
  },
  guests: {
    name: 'text',
    email: 'text',
    phone: 'text',
    address: 'text',
    notes: 'text',
    guest_type: 'text',    // null | vip | blacklist (miniCal's built-in customer types)
  },
  bookings: {
    room_id: 'uuid',
    guest_id: 'uuid',
    check_in: 'date',
    check_out: 'date',
    state: 'integer',      // BOOKING_STATES in app.js
    adults: 'integer',
    children: 'integer',
    rate: 'numeric',       // per night
    source: 'text',
    notes: 'text',
  },
};

/** Every locked column, `table.column`: the client refuses to run unless each is locked. */
export const PINNED = Object.entries(TABLES).flatMap(([t, cols]) => Object.keys(cols).map(c => `${t}.${c}`));

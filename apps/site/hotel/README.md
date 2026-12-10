# Stash Hotel

A hotel's staff-side property management system on Haystash DB: a booking calendar, a front
desk (arrivals, departures, in house), guests and rooms. It is derived from miniCal: its data
model (room types, rooms, customers, bookings), its booking states and their calendar colours,
and its front-desk split. Free while in preview. A prototype, not audited: keep real guest data
out for now.

**No backend.** The app is static files served at `haystash.com/hotel/`. It talks straight to a
Haystash DB project on the hosted service; the client comes from the project itself
(`<project>/sdk/db.js`).

**The provider is blind to the data.** Every column the hotel writes is locked
([`schema.js`](schema.js)): encrypted in the browser with the account's keys before it is sent.
The project's server, its Postgres and its backups hold only `hs1.k.…` cells for room names,
guests, stay dates, prices and notes. Readable are only each row's `id`, `owner` (the account id)
and `created_at`. The app pins all 26 locked columns, so it sends nothing to a server whose
signed list does not lock them. **Server view** in the app shows the rows exactly as the server
sent them.

The cost of that: the server cannot filter or sort on any of it. The app reads all of the
account's rows (1000 per request) and does the calendar, search and room-conflict checks in the
browser. That suits one property's bookings; a busy hotel with years of history will need
archiving or a readable, coarse date column (a later decision).

## Files

| File | What |
|---|---|
| `index.html`, `styles.css`, `icon.svg` | The page. Styles are the journal's (`apps/journal`), plus the shell, calendar and lists. |
| `config.js` | The project's address. Not a secret. |
| `schema.js` | The tables and their locked columns: what the app pins and what the set-up script creates. |
| `app.js` | Start, the shell and its sections. |
| `auth.js` | Sign-up, sign-in, recovery code, passkeys, new devices and approvals: the journal's screens. |
| `store.js` | The data in the browser: reads, writes (ids chosen here, so a retry cannot make a copy), the rules (conflicts, the front desk's lists). |
| `calendar.js`, `booking.js`, `desk.js`, `guests.js`, `rooms.js`, `stored.js` | The sections. |
| `test.mjs` | The rules in Node: `node --test apps/site/hotel/test.mjs`. |

## Set up a project

1. On the hosted service, create a project and add the app's origin to **Allowed app addresses**
   (`https://haystash.com`; `http://localhost:5173` for development). Password sign-in on.
2. Create the tables, every column locked, `owner` access. With a CLI token from the dashboard,
   kept out of git:

   ```sh
   HAYSTASH_URL=https://haystash.com/api/cli/<ref> HAYSTASH_CLI_TOKEN=hs_cli_… node scripts/hotel-setup.mjs
   ```

   It is safe to run again; it stops on anything that differs. A locked column cannot be
   renamed or unlocked, so change `schema.js` only by adding columns.
3. Put the project's address in `config.js`.

## Run and test

```sh
python3 -m http.server 5173 --bind 127.0.0.1 -d apps/site    # http://localhost:5173/hotel/
node --test apps/site/hotel/test.mjs
HOTEL_URL=http://localhost:5173/hotel/ node scripts/e2e-hotel.mjs   # or the live app: no HOTEL_URL
```

`scripts/e2e-hotel.mjs` drives Chrome against the real project: sign-up (keys made in the
browser, recovery code), set-up, a booking from the calendar, a refused double booking, a reload
that decrypts it again, the server view holding only ciphertext, check-in at the front desk, and
a second browser opening the same data with the recovery code. With `HAYSTASH_SERVICE_KEY` set,
it also reads the rows with the backend key and checks every value is ciphertext. Each run
leaves its test account behind.

## Not built yet

- **Several staff on one hotel.** Each account sees only its own rows, and Haystash DB cannot
  share a locked value with another user yet. Today one hotel is one account, used from as many
  devices as needed (each approved from a signed-in one, or with a passkey or the recovery code).
- **The public booking engine.** A guest booking online is an anonymous write, which Haystash DB
  does not offer yet (write-only services are on its list). Until then, bookings are made by
  staff.
- Folios: charges, payments, invoices. Rates by date and rate plans. Channel managers.
- Live updates between devices: another device's changes appear when the tab comes back after
  30 seconds, or on reload.

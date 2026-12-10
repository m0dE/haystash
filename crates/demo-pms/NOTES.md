# haystash-demo-pms: notes

Prototype. The hotel example of the overview (§2), kept small: plain Rust, axum, SQLite, one
static page with vanilla JavaScript (embedded, no build step, no external requests).

## Choices

- **Availability** is a count of rooms taken per (property, room type, night). A booking takes
  one room on every night of `[from, to)` inside one SQLite transaction while holding the
  connection's lock, so two requests can never both take the last room (409). Walk-ins in one
  report are all or nothing. Prices are kept in cents.
- **Booking fetcher order**: read the booking, take the room, seal the guest details and post
  them to the inbox (relays tried in the configured order), then record the stay with the
  relay's receipt and the confirmation email. The overview lists the email before the sealing;
  here the email is recorded only once a relay has accepted, so a booking that is rolled back
  (no relay accepted: 502) never sends a confirmation.
- **Sealing** uses `Sender::deliver_in` with the member line read from the relay
  (`RelayClient::view`, which checks genesis and every signature), not the relay's unchecked
  `/box` answer.
- **What the platform keeps per stay**: a random reference (`BK-…`, `WI-…`), room type, dates,
  source, relay URL, queue position and the relay's signed receipt. No guest field exists in
  any table. The booking body is parsed by hand so a framework error cannot quote it; log lines
  carry property, room type, dates, outcome and relay position only.
- **Enrolment**: `GET /enrol/{property}` hands out relays, coordinator, gate (the platform
  itself), escrow, platform (itself, for the grant desk) and the fetcher's sender key. `POST
  /enrol/{property} {space}` registers the space only if a relay shows the fetcher listed in it
  for kind `booking`. **First enrolment wins and there is no sign-in**: whoever reaches the
  platform first can claim a property. A real platform would tie this to the property's account.
- **Gate**: `GateService` in Gate mode is mounted at `/gate/v1/*`. It takes enrolments only with
  its enrolment token (`--enroll-token`, else made and written to `<data>/enroll.token`); the
  platform hands that token, and the escrow's (`--escrow-enroll-token`), to devices in the
  enrolment answer, and a front desk passes them on in its invite to a joining PC. With no
  sign-in in the demo, that makes the token as open as `/enrol` itself; a real platform hands
  it out only after its own sign-in. Its own
  HTTP freeze routes are disabled; freezing goes through `/admin/freeze` and `/admin/unfreeze` with
  `x-admin-token` (from config, or made and written to `<data>/admin.token`).
- **Grant desk**: `GrantDesk` mounted at `/cold/v1/*` with the platform's id and vouching key.
- **Front desk to device**: the device runs in-process but the front desk talks to it only
  through its local API over HTTP with the token. The token never reaches the page.
- **Bookings on the devices**: inbox items of kind `booking` become `bookings/<ref>`, from both
  the `inbox` event and a scan of `_inbox` at start. If the booking exists it is left alone; the
  create is a PATCH of the booking's own fields (ref, property, room type, dates, guest,
  channel, source, booked_ms), never room, notes or status. Two devices online at once both
  create it (seen in the smoke run); harmless, since they write the same values. The inbox item
  is then patched `{handled: true}`, not deleted.
- **Open part**: assign → room `reserved`, check-in → `occupied`, check-out → `to clean`;
  walk-ins send room type and dates only. Room numbers are not linked to a booking reference at
  the platform.
- **Joining**: `--join-from URL` fetches the invite from the other front desk, starts joining,
  and posts the request and code to that front desk's approve route (automation standing in
  for staff typing the code). With `--manual-approval` the new front desk's page shows the code
  and request and staff approve on the other page.
- Calendar arithmetic is a few lines in `util.rs` (no date crate).
- `testing` module: helpers used by this crate's tests and by `haystash-devnet`'s tests.

## Simplified

- Walk-ins need the platform: it takes the room first, so a walk-in is refused while the
  platform is unreachable. Room status reports are best effort: the local change is kept and
  the answer says "not told", with no retry queue.
- The page polls every 2 s (bookings, sync) and 5 s (members, platform panel).
- Notes are one text field per booking (last writer wins across devices).
- References are 32 random bits: fine for a demo, not for a large platform.
- One sample property, seeded at start; no way to add properties over HTTP.

## What I would not trust

- No authentication on `/enrol`, `/open`, `/about`, `/availability` or the mock channel: anyone
  who can reach the platform can read any property's availability and room status, report
  false room status, take rooms with fake walk-ins, or claim an unenrolled property.
- The front desk page has no sign-in. It binds to 127.0.0.1 only, so any local process can read
  the bookings through `/api/bookings`, as with any local app.
- Plain HTTP everywhere locally, including the admin token.
- Guest details pass through the platform's memory while one request is handled; they are
  dropped, not wiped (Rust strings are not zeroed), so swap or a core dump could hold them.
- The platform still learns timing: when bookings arrive, for which dates and room types, and
  when rooms change status. That is the open part by design, but it is not nothing.

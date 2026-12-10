# haystash-demo-pms

The hotel example of the overview, small enough to read in an evening. Prototype, local only.

1. Run `scripts/net-dev.sh`. It builds, starts a local network (relays, coordinator, storage nodes), the platform on 7750 and two front desks on 7761 and 7762.
2. The **platform** is the hotel software company. It keeps availability (room types, dates, counts, prices) and nothing about guests.
3. Front desk 1 is the property's first PC: it created the property's space, holds the only keys, and listed the platform's booking fetcher as a sender that can deliver but not read.
4. Front desk 2 joined through front desk 1 with an approval code, as a second PC at the desk would.
5. Make a booking with the `curl` line the script prints. That is the channel manager handing a booking to the platform.
6. The platform takes the room at once (`/availability/harbour-view?from=2030-03-14`), seals the guest details to the property's key and queues them at a relay, then records that the confirmation email was sent. It keeps only the reference, dates and the relay's receipt.
7. Open http://127.0.0.1:7761: the booking is there with the guest's name. Stop the front desks and book again: it waits at the relay until a desk comes back.
8. Assign a room on one desk and watch it appear on the other. The platform is told the room is reserved for those dates, nothing more.
9. The panel "What the platform's server holds about us" shows the platform's side live. Compare it with the bookings list.
10. `scripts/net-dev.sh --smoke` does all of this unattended; `cargo test -p haystash-demo-pms` runs it in one process and scans the platform's disk for the guest's details. Choices and limits: `NOTES.md`.

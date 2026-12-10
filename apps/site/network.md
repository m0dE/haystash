<!-- Generated from apps/site/network.html by scripts/agent-docs.mjs. Edit the HTML, then rerun it. -->

# Haystash Network

> Haystash Network is a research prototype: each customer's data lives on that customer's own devices, and a network of relays and storage nodes carries and backs up only sealed bytes. What it is, how it works, a hotel software example, who can see what, the durability numbers and their limits, what is built, and how to run it locally.

A way to build business software where each customer's data lives on that customer's own devices, and everything else, including the software company and Haystash, handles only sealed bytes.

## Status

**A research prototype.** It runs today as a local test network on one machine, with every part as real code talking over HTTP. There is no public network, nothing is deployed, nobody outside the project has audited it (the reviews so far are internal), and there is no packaged desktop app. [Haystash DB](/docs.html) is the product you can use today.

## The idea

**The problem.** In ordinary business software, every customer's data sits readable in one company's cloud. An attacker gets in somewhere small, reaches something with broad access, and takes every customer's data at once.

**The rule.** The network stores and carries only sealed bytes. Only a customer's own devices hold the key. Everyone else can at worst lose or withhold data. They can never read it, and they can never push code to a customer's device.

Everything below follows from that one rule.

## How it works

- **A space per customer.** Each customer (one hotel, one clinic, one law firm) has a **space**: its data, sealed with a key that exists only on that customer's devices.
- **The data lives on the devices.** Each device keeps a full copy in a local database, so search, reports and daily work happen there, online or offline.
- **Changes are signed and sealed.** Every change is encrypted for the space and signed by the device that made it. **Relays** pass changes between a customer's devices. A relay checks signatures and membership; it cannot open anything.
- **Services can deliver without reading.** A service the customer has listed, such as a booking fetcher, can put a sealed message into the space's **inbox**. It seals with the space's public key and cannot read what is already there.
- **Backup is spread in pieces.** Older data is bundled into segments. Each sealed segment is cut into 30 pieces, any 10 of which rebuild it. The pieces go to **storage nodes**: always-on servers, and spare disk on other customers' PCs. At least 6 pieces of every segment sit on always-on servers. No place holds a whole copy.
- **Nodes are checked.** A **coordinator** asks every node to prove, at random, that it still holds its pieces, and rebuilds pieces before too many are gone. The coordinator cannot open anything. It does know which sealed segments belong to which space and which platform pays for them.
- **Members are a signed list.** A new device shows a short code; a person types it into a device that is already a member, and that device adds the new one. Removing a device for cause changes the space key, so the removed device reads nothing new.
- **The software company keeps a brake, not a key.** Unlocking a device needs a part held by the company's own server. Refusing it **freezes** a lost or stolen device. That part opens nothing by itself.

## Example: hotel software

A company sells property management software to hotels. Bookings come in from booking sites through a channel manager, day and night, whether or not the hotel's computers are on.

```
 Guest books                              THE PLATFORM (the software company's servers)
                                         +-----------------------------------------------+
 Booking sites --+                       | Booking fetcher                               |
 Hotel website --+--> Channel manager -->|  1. reads the booking once                    |
                           ^             |  2. updates availability (dates, room type)   |
                           |             |  3. seals guest details to the property's key |
                           +-- rates and |  4. queues them in the property's inbox       |
                           availability  |  5. sends the confirmation email              |
                                         | Availability database (no guest details)      |
                                         | Freeze switch (can block a device, not read)  |
                                         +-----------------------------------------------+
                                                                 | sealed booking
                                                                 v
                                         +-----------------------------------------------+
                                         | HAYSTASH NETWORK (sealed bytes only)          |
                                         |  Relays:  inbox queue and live sync           |
                                         |  Storage: 30 pieces on other customers' PCs   |
                                         |           and always-on servers; any 10       |
                                         |           rebuild the data                    |
                                         +-----------------------------------------------+
                                      comes online and collects  | ^ sealed changes, backup
                                                                 v |
                                         +-----------------------------------------------+
                                         | THE PROPERTY (holds the only key)             |
                                         |  Front desk PCs, manager's laptop             |
                                         |  full local copy: search, check-in, reports   |
                                         +-----------------------------------------------+
                                                                 | open part only
                                                                 v (room status, walk-ins)
                                            the platform's availability database
```

The platform keeps what it needs to do its job: which rooms are free on which dates, at what price. It sees each new booking once, at the moment it fetches it, because it has to send the confirmation and update availability. It seals the guest's details to the property, keeps nothing readable, and sends the confirmation only once a relay has accepted the sealed booking. When the front desk comes online, it collects its inbox, opens the bookings with its own key and works from its local copy.

Hotel software is only the example. The same shape fits any business software where each customer's records are that customer's own.

## Who can see what

| Party | Sees | Never sees |
| --- | --- | --- |
| The customer's devices | Everything of that customer | Other customers |
| A delivering service (the booking fetcher) | Each new item once, as it arrives | Stored records, edits, notes, documents |
| The platform's own database | The open data it needs (dates, room types, prices, status), and an opaque id for each backup segment of each customer | Names, contacts, documents |
| Relays and storage nodes | Sealed bytes, sizes and timing | Any content |
| The coordinator | Sealed bytes, sizes and timing; which segments belong to which space, and which platform's account pays | Any content |
| Another customer's PC holding pieces | A tenth of a sealed segment per piece | Any content, or even a whole sealed segment |

## What a breach gets

| Breached | The attacker gets |
| --- | --- |
| The platform's servers | The open data, and new items for as long as the breach lasts. No stored customer records. |
| A relay or a storage node | Sealed bytes |
| Most of the network at once | Sealed bytes |
| The coordinator | Bookkeeping. It can disrupt repair and payment, not read. |
| One of a customer's PCs | That one customer's data |
| The platform's app release process | Everything the app can read, for customers who install the update. This is the one broad risk left, and it sits with each platform. |

## Can data be lost?

Every member device holds a full copy, so the network is the backup, not the only copy. For the backup itself:

- A segment is lost only if 21 of its 30 pieces disappear before a repair. Repair starts when 22 or fewer are healthy.
- Pieces are spread so one failure cannot take many: at most 6 pieces of a segment with any one platform's customers, any one operator or any one internet provider, one piece per customer site, and at most 3 pieces on any one of 15 software release groups.
- If each piece had an independent 10% chance of vanishing before a repair, the chance of losing a given segment would be about 6 in a million billion.

**What that number leaves out.** Real failures are not independent: an office closes for a holiday, a platform goes out of business, a bad update hits many PCs. The spread rule exists for those cases, and a simulator in the repository (`crates/sim`) runs them with the real placement code. It also shows where the design is thin: with only one platform and one operator the spread rule cannot be met at all, and nobody has measured how often real office PCs are online or how often they disappear for good. Until someone has, the design keeps a sealed safety copy in ordinary cloud storage as well.

A customer PC that lends disk gives at most 500 MB and 50 MB of traffic a day. The storage part is a separate program with its own folder, and holds no key that opens data. The stricter isolation the design asks for (a sandbox, a low-privilege account, pausing on battery or metered connections) is not built.

## Limits

- **Prototype.** Not audited, not deployed, no desktop app. The network numbers above are design values and simulations, not measurements.
- **A compromised device reads its customer's data.** So does malware on it.
- **The platform's app is trusted by its customers.** A malicious update can read what the app can.
- **The platform still sees what it must.** In the example: availability, and each booking once on its way in.
- **No server-side search over sealed data.** Search and reports run on the customer's devices.
- **Lose every device and the recovery kit, lose the data.** Nobody else holds a key.
- **The recovery kit currently needs the platform's help to restore from backup pieces.** The design lets a customer recover without the platform after a public 72-hour wait. As built, reading the backup pieces still needs a permission the platform signs.
- **A stolen device that has not been frozen can be opened.** The device's own secret is a plain file until the operating system's key store is used. Freezing the device at the platform stops it.
- **A recovery kit with its code opens everything at once through the platform's server**, unless the platform froze the customer. The other devices are warned, but cannot stop it.
- **The hotel example has no sign-in.** It is for trying the network on one machine, not for real use.
- **Sizes and timing are visible** to relays and storage nodes.
- **Storing other customers' sealed pieces on a customer's PC** raises legal questions (for example under data protection law) that have not been reviewed.

## Who pays, who is paid

The design keeps payment simple for the people using the software. A platform pays in ordinary money, per space per month. Operators of relays and storage nodes are paid for bytes they store and serve, and only while they pass the checks. A customer's PC that lends spare disk earns a small credit against its platform's bill: cents a month, not an income. End users and customers never handle a wallet.

The repository has the bookkeeping for this in dollars (`crates/ledger`): prices, metering, the split between operators and the network, invoices, and a recount that anyone can run. No prices are set and nothing is charged.

## Upgrades

No vote, operator or company can read data or push code to a customer's device; that follows from the rule and no process can change it. How the network's own software and prices change is designed (a published proposal, a waiting period, a staged rollout that stops if nodes start failing) but there is no live network for it to govern yet.

## What is built

All of it is in the [repository](https://github.com/m0dE/haystash), in Rust, with tests:

| Part | Crate | What it does |
| --- | --- | --- |
| Spaces | `crates/space` | Keys, the member list, signed and sealed changes, ordering, the inbox, segments, snapshots, sync |
| Pieces | `crates/pieces` | Cutting a segment into 30 pieces, placement under the spread rule, proofs of storage, repair planning |
| Relay | `crates/relay` | Sync between devices, the inbox, recent data |
| Storage node | `crates/node` | Holds pieces, answers checks; always-on or as a guest on a PC |
| Coordinator | `crates/coordinator` | Places pieces, checks nodes, repairs, meters usage |
| Device | `crates/device` | The customer's side: local database, sync, backup, restore, recovery |
| Ledger | `crates/ledger` | Prices, metering, invoices and settlement, in dollars |
| Simulator | `crates/sim` | Durability numbers and failure scenarios |
| Test network | `crates/devnet` | Starts every part together on one machine, for end-to-end tests and for trying it by hand |
| Example | `crates/demo-pms` | The hotel software example: the platform's side and a front desk page |

**Not built:** a public network, a desktop app or installer, sync between a customer's PCs over the local network, measurements from real PCs, an outside security audit, and the legal review that paying operators would need.

## Run it locally

With Rust installed, from the repository:

```
scripts/net-dev.sh          # build and start everything on 127.0.0.1; Ctrl-C stops it
scripts/net-dev.sh --smoke  # the same, make one booking, print PASS or FAIL, stop
cargo test -p haystash-devnet         # the end-to-end tests
cargo run -p haystash-sim -- report   # the durability scenarios
```

The script starts two relays, a coordinator, storage nodes, the hotel software company's server on port 7750 and two front desks at `http://127.0.0.1:7761` and `http://127.0.0.1:7762`. It prints a `curl` line that makes a booking. Set `CARGO_TARGET_DIR` to your own build folder first. Details are in `docs/network/README.md` in the repository.

## Haystash DB and the network

[Haystash DB](/docs.html) keeps your data in Postgres on a server and encrypts the columns you lock on the user's device. It fits an app that needs a server-side database and wants its most sensitive columns unreadable to that server.

The network goes further: the whole of a customer's data lives on the customer's devices, and servers handle only sealed bytes. It asks more of the app, which has to work from a local copy. Both use the same cryptography (`crates/core`): X25519 with ML-KEM-1024 for keys, Ed25519 with ML-DSA-87 for signatures, AES-256-GCM for data.

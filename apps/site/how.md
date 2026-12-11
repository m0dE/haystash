<!-- Generated from apps/site/how.html by scripts/agent-docs.mjs. Edit the HTML, then rerun it. -->

# How Haystash works

> How Haystash works: each customer gets one sealed log that only that customer's devices can open. A library in the app writes and reads it; one small stateless service on object storage keeps it in order and holds no key. The idea, a hotel software example, who can see what, what a breach gets, the limits, what is built, and how to run it locally.

Storage a software company can run for its customers without being able to read it. Each customer gets one sealed log. A library in the app writes and reads it, and one small service keeps it in order.

## Status

**A research prototype.** Everything on this page is built and tested in the [repository](https://github.com/m0dE/haystash), and runs on one machine. Nothing is deployed. Nobody outside the project has audited it. The storage backend for S3-compatible buckets has only been run against a stand-in bucket in tests, never a real one. Do not put real data in it yet.

## The idea

**The problem.** In ordinary business software, every customer's data sits readable in one company's cloud. An attacker gets in somewhere small, reaches something with broad access, and takes every customer's data at once.

**What Haystash does.** The software company (the platform) runs its product without its servers holding anything readable about its customers. New data from integrations still reaches the customer, and the customer's devices stay in step with each other.

That is all it does. What the data means, how conflicting edits are combined, how an app searches and shows it, and how the vendor bills or suspends an account are the app's business.

## How it works

There are two parts. Neither is a database.

| Part | What it does | What it never has |
| --- | --- | --- |
| **A library** in the app and in each integration | Seals, signs, opens and checks entries. Hands keys from one of the customer's devices to the next. | Nothing to hide: it runs where the key is. |
| **A store**: one small stateless service on ordinary object storage | Keeps each customer's log in order. Checks every entry's signature and its author's rights. | Any key that opens anything. |

- **One log per customer.** Each customer (one hotel, one clinic, one law firm) has one log: an ordered list of entries. Changes, new data from integrations, adding and removing devices, and snapshots are all entries in it. There is no second queue and no side channel.
- **Changes are sealed and signed on the device.** Every change is encrypted with the customer's key and signed by the device that made it. Only the customer's devices hold that key.
- **Integrations deliver without reading.** A sender the customer has listed, such as a booking channel, seals new data to the log's public key and appends it. It cannot read it back, and it cannot read anything else in the log. It gets a signed receipt.
- **A sealed delivery never expires.** Devices keep the key of every past period, so a delivery sealed before the keys changed still opens when it arrives after. The sender seals once and is never asked to seal again.
- **The store puts entries in one order.** It gives each entry the next position and chains it to everything before. Every device applies the same entries in the same order, so a delivery takes effect once on each, and two edits made at the same time are settled the same way everywhere by the app's own rule.
- **Devices check the store.** A device stops if the chain it is shown does not continue the one it holds. Every entry a device writes names what that device had seen, so a store that shows two devices different histories is exposed by the first entry that crosses from one to the other.
- **A change is kept until it is read back.** A device saves a change the moment the app writes it, online or not, and drops it from its queue only when it reads it back at its place in the log, never on the store's word alone.
- **A new device joins with a typed code.** It shows a 24-character code; a person types it into a device with the admin right, and that device adds the new one and hands it the keys. Part of the code is a hash of the new device's keys, so whoever carried the request cannot have swapped them.
- **Removing a device changes the key in the same step.** From that position on, the removed device's entries do not count, the store answers none of its requests, and it can open nothing new.
- **A root key survives the loss of every device.** It is made when the log is created and can read everything and admit a new device. Where it is kept (printed, split between two people, in a vault) is the app's choice.
- **Snapshots keep the log short.** A device seals its whole state as one blob, and the entries before it are trimmed. A new device, or one that was away for a long time, starts from the snapshot. The log is the backup; there is no separate backup system.

## Example: hotel software

A company sells property management software to hotels. Bookings come in from booking sites through a channel manager, day and night, whether or not the hotel's computers are on.

```
 Guest books                              THE PLATFORM (the software company's servers)
                                         +-----------------------------------------------+
 Booking sites --+                       | Booking fetcher                               |
 Hotel website --+--> Channel manager -->|  1. reads the booking once                    |
                           ^             |  2. updates availability (dates, room type)   |
                           |             |  3. seals guest details to the property's key |
                           +-- rates and |  4. appends them to the property's log        |
                           availability  |  5. sends the confirmation email              |
                                         | Availability data (no guest details)          |
                                         +-----------------------------------------------+
                                                                 | sealed delivery
                                                                 v
                                         +-----------------------------------------------+
                                         | THE STORE (sealed bytes only, holds no key)   |
                                         |  one ordered, chained log per property        |
                                         |  kept as objects in an ordinary bucket        |
                                         +-----------------------------------------------+
                                         reads what is new       | ^ sealed changes
                                                                 v |
                                         +-----------------------------------------------+
                                         | THE PROPERTY (holds the only keys)            |
                                         |  Front desk PCs, manager's laptop             |
                                         |  open, check and apply every entry, in order  |
                                         +-----------------------------------------------+
```

The platform keeps what it needs to do its job: which rooms are free on which dates, at what price. It sees each new booking once, at the moment it fetches it, because it has to send the confirmation and update availability. It then seals the guest's details to the property's key and keeps nothing readable. If the channel manager seals and posts the booking itself, the platform does not see it at all.

The repository has the property's side of this as a small example (`crates/hotel`): front desks that book, move, check in, check out and take payments, and booking channels that deliver reservations. When two front desks, both offline, give the same room to two guests, the log puts one booking first; the other keeps its guest and dates and is listed as unassigned for a person to sort out. No booking is dropped and no room is held twice. The example does not include the platform's availability service.

Hotel software is only the example. The same shape fits any business software where each customer's records are that customer's own.

## Who can see what

| Party | Sees | Never sees |
| --- | --- | --- |
| The customer's devices | Everything of that customer | Other customers |
| A sender (a booking channel, or the platform delivering for one) | Each new item once, as it arrives | Anything in the log, including what it delivered |
| The platform's own servers | The non-sensitive data the platform keeps for itself (dates, room types, prices, status) | Names, contacts, payment details, notes, documents, once sealed |
| The store, and the bucket under it | Sealed bytes, padded sizes, timing, key ids, how many devices a customer has, which sender posts to which log | Any content, or any key that opens it |

## What a breach gets

| Breached | The attacker gets |
| --- | --- |
| The store, or the bucket under it | Sealed bytes, padded sizes, timing, key ids |
| The platform's servers | The non-sensitive data, and new items passing through for as long as the breach lasts, unless integrations seal them themselves. No stored customer records. |
| One of a customer's devices | That one customer's data, up to the moment another of the customer's devices removes it |
| A sender's key | The ability to deliver false items to that customer until the customer removes the sender. It reads nothing. |
| The platform's app release process | Everything the app can read, for customers who install the update. This is the one broad risk left, and it sits with each platform. |

## What the store can and cannot do

The store is not trusted with content or with history. It is trusted only to be there.

| If the store tries to | What happens |
| --- | --- |
| Read an entry | It has no key. |
| Alter or invent an entry | The signature fails and the reading device stops. |
| Reorder, drop or rewrite history | A device's next read does not continue the chain it holds, and it stops. |
| Show two devices different histories | The first entry that crosses from one history to the other exposes it. |
| Repeat a device's old change at a new position, or put its changes out of order | A device numbers its changes, and one counts only as its author's next. The repeat has no effect. |
| Acknowledge a change and drop it | The device still holds the change and sends it again; it lets go only when it reads it back. |
| Drop an integration's delivery | The sender holds the store's signed receipt for it. |
| Stop answering, or hold back the newest entries | It can. Devices keep working on what they have and keep their unsent changes. This shows as missing data, not as proof. |

The store keeps its state as objects in a bucket (or files in a folder) and nothing else. It claims each position by writing an object that must not already exist, which object stores do atomically, so two copies of the service can run side by side and never hand out the same position.

## Limits

- **Prototype.** Not audited, not deployed, and never run against a real storage bucket.
- **The platform's app is trusted by its customers.** It runs with the keys. A malicious update can read what the app can.
- **The platform sees each delivery once, in memory,** unless the integration seals and posts it directly.
- **A compromised device reads its customer's data.** So does malware on it. Every device of a customer can read all of that customer's log; roles inside a customer's team are the app's to enforce.
- **A removed device keeps what it already had.** It can open nothing new.
- **Lose every device and the root key, lose the data.** Nobody else holds a key.
- **The store can stop answering, or hide the newest entries for a while.** It can keep two devices apart only for as long as neither ever sees an entry of the other.
- **The store sees** padded sizes, timing, key ids, how many devices a customer has, and which sender posts to which log.
- **No server-side search over sealed data.** Search and reports run on the customer's devices.
- **An integration must get the customer's log id from the customer,** or trust the platform's word for it.
- **A delivery is only as protected as the key it was sealed to.** One sealed before a device was removed can be opened by that device, if it also gets hold of the stored bytes.
- **A store that misbehaves can show one delivery twice.** Both copies have the same id, and the app tells them apart by it.
- **A device that was away for a very long time trusts the snapshot for continuity.** If the log was trimmed more than 1,024 entries past where it had read, it cannot check that the snapshot continues the history it knew. It still checks that a listed device signed it.
- **A removed admin who works with the store can mislead someone who has not seen the removal.** It still holds its key and can sign another list of devices from the point before it was removed. Devices that have read past the removal are not fooled, and a device that joins is told by its approver what to expect. A device that was offline since before the removal, a sender on its first contact, and a recovery with the root key can be shown the other list, and would then seal new data to a key the removed admin holds.
- **One object per entry.** Fine for a business's records. Very high write rates would need entries packed into larger objects.

The full list, with the reasoning, is in [docs/SEALED-LOG.md](https://github.com/m0dE/haystash/blob/main/docs/SEALED-LOG.md).

## What using it looks like

```
// A device of the customer's.
let (mut device, root_key) = Device::create(store_url, vault, None).await?;
device.write(b"room 12: Ada Lovelace, 3 to 5 May")?;     // saved at once, online or not
for item in device.sync().await? {                        // everyone's entries, in one order
    apply(item);
}
device.ack()?;

// An integration. It can deliver; it can read nothing.
let mut sender = Sender::new(store_url, log_id, sender_key);
let receipt = sender.deliver(b"new booking: Grace Hopper").await?;
```

An app's whole job to stay in step is that loop: sync, apply each item, save, acknowledge. Until it acknowledges, a restart hands the same items out again.

## What is built

All of it is in the [repository](https://github.com/m0dE/haystash), in Rust: about 6,300 lines, and 4,200 lines of tests.

| Part | Crate | What it does |
| --- | --- | --- |
| Core | `crates/core` | The cryptography every other part uses: AES-256-GCM for data, X25519 with ML-KEM-1024 for keys, Ed25519 with ML-DSA-87 for signatures |
| Log | `crates/log` | The rules: entries, the chain, who may write what at each position, sealing, signed requests and receipts |
| Store | `crates/store` | The service, with folder, S3-compatible and in-memory backends |
| Client | `crates/client` | What an app links: a device, a sender, the root key |
| Example | `crates/hotel` | A small hotel's front desks and booking channels, and the stress test |

**How it is tested.** Beyond the tests of each rule, two tests try to break it as a whole. One has devices, senders and admins act in random order, with restarts, two copies of the store, and copies going down; 600 such schedules run clean, and 25 run on every change. The other runs four front desks and two booking channels at once through restarts, a store that stops and starts, snapshots, a desk joining and a desk removed; every desk must end with the same hotel, nothing lost or doubled, and no guest's name in any file the store wrote.

**Not built:** a hosted service, a desktop app or installer, a run against a real storage bucket, and an outside security audit.

An earlier design, a network of relays and storage nodes with a database on each device, was removed in favour of this one. It is at the git tag `last-network-tree`.

## Run it locally

With Rust and `curl` installed, from the repository:

```
scripts/dev.sh              # start a store on a local folder and run the hotel example against it
scripts/dev.sh --smoke      # the same, then stop: prints PASS or FAIL
cargo test --workspace      # every test, about a minute after building
```

The script starts one store on `127.0.0.1:7800` that keeps its objects as plain files under `.dev/store`. The example opens a hotel with two front desks (the second joins with a typed code), books the same room at both before either has synced, takes a reservation from a booking site, restarts a desk, makes a snapshot, then loses every device and restores with the root key. The script then looks through the store's files for any guest's name.

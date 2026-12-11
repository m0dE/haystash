# Haystash: the sealed log

**Status: a proposal. Nothing in this document is built.** It describes a smaller design that
would replace the network described in [`docs/network/`](network/README.md). No code has been
removed. Section 10 records the decisions taken so far and the one still open.

## 1. The one problem

A software company (the platform) runs its product without its servers holding anything
readable about its customers. New data from integrations still reaches the customer, and the
customer's devices stay in step with each other.

Everything else is the app's business: what the data means, how edits are combined, where a
device keeps its key, how the vendor bills or suspends an account.

## 2. Two parts

| Part | What it does | What it never has |
|---|---|---|
| **Library** (in the app and in each integration) | Seals, signs, opens and checks entries. Hands keys from device to device. | Nothing to hide: it runs where the key is. |
| **Store** (one small stateless service on ordinary object storage) | Keeps each customer's log in order. Checks signatures and rights. | Any key that opens anything. |

There is no relay network, no storage-node network, no coordinator, no ledger, no gate, no
escrow and no database. The store's only state is objects in a bucket (or files on a disk).

## 3. The log

Each customer has one log: an ordered list of entries. The store gives each entry the next
position (1, 2, 3 …). Every entry is signed by the key that wrote it, and its id is the hash of
what was signed.

| Kind | Written by | Readable by | Holds |
|---|---|---|---|
| **data** | a device | devices | One change, sealed under the current epoch's content key. The app defines what is inside. |
| **delivery** | a sender (an integration, or the platform on its behalf) | devices | New data, sealed to the log's public box key. The sender cannot read it back. |
| **control** | a device with the admin right, or the root key | anyone allowed to use the log | Public and signed: add a key with its rights, remove a key, start a new epoch (with the new secret sealed to each remaining device). |
| **snapshot** | a device | devices | "The sealed blob(s) *H* hold the full state up to position *P*." |

Large things (files, snapshot bodies) are **blobs**: sealed bytes named by their hash, stored
beside the log and referred to from entries.

The log starts with a **genesis** entry signed by a **root key**. The log's id is the hash of
genesis, so nobody can swap the root. The root key always has the admin right and every epoch
secret is sealed to it as well, so it can read everything and admit a new device when every
device is lost. Where the root key is kept (printed, split between two people, in a vault) is
the app's choice.

## 4. Four rules

Every gap in section 6 is closed by one of these, not by an extra part.

1. **Everything is an entry in the one log.** Changes, deliveries, adding and removing devices
   and senders, handing over keys, snapshots. There is no second queue and no side channel.
2. **Every entry is signed by its author, and its id is its hash.** Nothing can be forged or
   altered, and writing the same entry twice does nothing.
3. **The store chains the log, and devices sign what they saw.** Each position carries a hash
   over everything before it, and the store signs a receipt for every entry it accepts. Each
   entry a device writes names the chain value that device last saw.
4. **Rights and keys change only through control entries, and a control entry takes effect at
   its position.** Each control entry names the control entry before it, so they form one line
   with no branches. An entry from a key that was removed earlier in the log does not count. A
   device's change sealed for an old epoch is refused: the device still holds the change, so it
   seals it again. A sender's delivery is never refused for its epoch (section 5).

## 5. How it runs

**A booking arrives.** The integration (or the platform) keeps the non-sensitive part, asks
the store for the log's current public box key, seals the rest to it, signs it and appends it.
It gets a signed receipt. If the store is unreachable, it seals to the last key it saw and
retries with the same sealed entry; the plaintext is never queued.

**A sealed delivery never expires.** Devices keep the key of every past epoch, so a delivery
sealed before a key change still opens when it arrives after it. It is old data arriving late,
and the sender, which no longer holds the plaintext, is never asked to seal it again. There is
no time limit and nothing to configure.

**A device syncs.**

1. It remembers the last position it applied and the chain value there.
2. It reads everything after that position, checks the chain continues from what it saw, checks
   each signature and each author's rights at that position, and applies the entries in order.
3. It appends the changes it made offline. If the epoch changed meanwhile, the store refuses
   them; the device reads to the end, seals them again and appends.
4. Now and then one device writes a snapshot and trims the data and delivery entries before it.

**Several devices.** Each keeps its own position. They all apply the same entries in the same
order, so a delivery takes effect once on each, and conflicting edits are settled the same way
everywhere by the app's own rule. The store keeps no per-device state.

**A new device.** It makes its keys and shows a short code. An existing device checks the code
and appends one control entry: the new key, its rights, and the log's secrets (past epochs and
the current one) sealed to it.
The new device checks the control line from genesis, loads the latest snapshot and reads on
from there.

**A device is removed.** One control entry removes its key and starts a new epoch, with the new
secret sealed to every remaining device and the root key. From that position on, the removed
key's entries do not count and it cannot open anything new.

**The store.** `append` claims the next position by writing an object that must not already
exist; object stores do this atomically, so two copies of the service cannot hand out the same
position. `read`/`wait` return entries after a position. `trim` deletes data and delivery
entries up to a snapshot. `put`/`get`/`delete` handle blobs. Rights come from the control
entries, which are public, so the store needs no account database.

## 6. The gaps and what closes them

| Gap | Closed by |
|---|---|
| Two devices apply the same delivery, or one clears it before the other sees it | Rule 1: nobody clears anything; each device applies position *n* once. |
| Two devices write at the same time | Rule 1: both entries are kept, in one order every device sees. |
| A retry after a lost reply writes twice | Rule 2: same id, no effect. |
| The store alters or invents an entry | Rule 2: signatures. |
| The store rewrites or reorders history | Rule 3: a device's next read must continue the chain it holds. |
| The store shows two devices different histories | Rule 3: each device's entries name the chain value it saw; the first entry that crosses over exposes the split. |
| The store drops an integration's delivery | Rule 3: the sender holds a signed receipt for it. |
| A removed device or sender keeps writing, or back-dates an entry | Rule 4: position decides, not a clock. |
| A device that missed a key change seals under the old key | Rule 4: the store refuses it; the device catches up and seals again. |
| An integration's queued delivery arrives after a key change | A sealed delivery never expires: devices keep every past key. |
| Two admins change the member list at once | Rule 4: control entries form one line; the second names a stale predecessor and does not count. |
| A sender is tricked into sealing to the wrong key | The public box key is in the control line, which is checked from the log id. The sender holds the log id. |
| The log grows for ever; a wiped device must restore | Snapshots and trim. The log is the backup; there is no separate backup system. |
| Every device is lost | The root key is always a recipient. |
| Erasing a customer's record | The app writes the removal, snapshots, trims. The old entries and old snapshot are deleted from the store. |
| Sizes reveal content | The library pads every sealed body to a size bucket. |
| The store loses data | Ordinary object storage with the provider's replication. A second copy elsewhere can be checked against the chain. |

## 7. Limits that stay

These are not gaps to patch. They follow from the problem.

1. **The platform's app is trusted.** It runs with the keys. A bad update reads what the app
   can.
2. **The platform sees each delivery once, in memory,** unless the integration seals and posts
   it directly.
3. **The store can stop answering, or hide the newest entries for a while.** It can keep two
   devices apart only for as long as neither ever sees an entry of the other; that shows as
   missing data, not as proof. No design with a store that is not trusted does better.
4. **The store sees** padded sizes, timing, key ids, how many devices a customer has, and which
   sender posts to which log.
5. **A removed device keeps what it already had.**
6. **Lose every device and the root key, lose the data.**
7. **Members are trusted with content.** A device can write wrong data or a wrong snapshot.
8. **An integration must get the customer's log id from the customer,** or trust the platform's
   word for it.
9. **A delivery is only as protected as the key it was sealed to.** A delivery sealed before a
   device was removed can be opened by that device, if it also gets hold of the stored bytes. A
   sender seals to an old key after a removal only if it could not reach the store since.
10. **One object per entry.** Fine for a business's records; very high write rates would need
   entries packed into larger objects.

## 8. Ours and the app's

| Ours | The app's |
|---|---|
| The log: order, signatures, sealing, the chain, receipts | What an entry means |
| Who may append, read, trim; adding and removing keys | How conflicting edits are combined |
| Handing secrets to a new device; a new epoch on removal | Its local database and search |
| Snapshots as a mechanism; blobs | What goes in a snapshot |
| Padding | Where a device keeps its key (the library asks for it) |
| | Where the root key is kept; billing; suspending an account |

Handing secrets between a customer's devices is ours on purpose. If each app wrote its own key
exchange, "only the customer can read" would depend on every vendor getting cryptography right.

## 9. What is kept, what goes, how we know it works

**Kept:** `crates/core` (the primitives, the signed claim, encoding). The ideas, and many of
the tests, of member entries and rekeying in `crates/space`, of the arrival log in
`crates/relay`, and of senders and the inbox.

**Goes:** the relay network, storage nodes, coordinator, pieces, ledger and simulator; device
clocks and per-device chains; segments and the cold tier; the gate, the escrow and the recovery
kit; the records model; SQLite. The hotel example and the local test network are rewritten on
the log.

**Tests that must pass before any of the old code is removed:**

- **Random schedules.** Devices, senders and admins act in random order, go offline, crash and
  retry. Every honest device ends in the same state.
- **A hostile store.** It withholds, reorders, rolls back, splits history, replays and injects.
  Each is detected or has no effect.
- **A crash at every step** of the store's writes leaves a log that still checks.
- **Nobody else can read:** a marker written on a device and one sent by an integration appear
  on no disk of the store or the platform (the existing `nobody_else_can_read` test).
- **Removed keys:** cannot append anything that counts, cannot open anything new.

A protocol this size fits on a few pages, which makes an outside audit realistic.

## 10. Decisions

**Decided by the owner:**

1. **The root key is always a recipient.** Last-resort recovery is part of the format. An app
   that wants none destroys the root key after setup.
2. **Post-quantum signatures on every entry.** One rule everywhere; about 4.7 KB per entry,
   removed with the entry when the log is trimmed.
3. **Storage.** The store is written against the S3 interface and starts on Cloudflare R2, with
   a plain-folder backend for tests and local runs. It needs "write only if absent", which
   Amazon S3 and Cloudflare R2 support with the same request header.
4. **The old code goes only after the tests in section 9 pass** and the hotel example runs on
   the log. The old tree is tagged first and removed in one commit.

**Proposed, not yet confirmed:**

5. **A sealed delivery never expires** (section 5), in place of an earlier idea of accepting
   old-epoch deliveries for 24 hours. The cost is limit 9 in section 7.

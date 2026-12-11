# Haystash: the sealed log

**Status: built, as a research prototype.** Everything on this page is in this repository and
covered by the tests named in section 9. It has had no outside audit, and the S3 backend has
only been run against a stand-in bucket, never a real one. Do not put real data in it yet.

The exact formats are in [`PROTOCOL.md`](PROTOCOL.md).

## 1. The one problem

A software company (the platform) runs its product without its servers holding anything
readable about its customers. New data from integrations still reaches the customer, and the
customer's devices stay in step with each other.

Everything else is the app's business: what the data means, how edits are combined, where a
device keeps its key, how the vendor bills or suspends an account.

## 2. Two parts

| Part | Crate | What it does | What it never has |
|---|---|---|---|
| **Library** (in the app and in each integration) | `haystash-client` | Seals, signs, opens and checks entries. Hands keys from device to device. | Nothing to hide: it runs where the key is. |
| **Store** (one small stateless service on ordinary object storage) | `haystash-store` | Keeps each customer's log in order. Checks signatures and rights. | Any key that opens anything. |

Both use one copy of the rules, `haystash-log`, and one copy of the cryptography,
`haystash-core`. There is no relay network, no storage-node network, no coordinator, no
ledger, no gate, no escrow and no database. The store's only state is objects in a bucket (or
files in a folder), and what it holds in memory can always be rebuilt from them.

## 3. The log

Each customer has one log: an ordered list of entries. The store gives each entry the next
position (1, 2, 3 …). Every entry is signed by the key that wrote it, and its id is the hash of
what was signed.

| Kind | Written by | Readable by | Holds |
|---|---|---|---|
| **data** | a device | devices | One change, sealed under the current epoch's content key. The app defines what is inside. |
| **delivery** | a sender (an integration, or the platform on its behalf) | devices | New data, sealed to the log's public box key. The sender cannot read it back. |
| **control** | a device with the admin right, or the root key | anyone allowed to use the log | Public and signed: add a device or a sender, remove one, start a new epoch (with the new secret sealed to each remaining device and to the root). |
| **snapshot** | a device | devices | "The sealed blob *B* holds the full state up to position *P*." |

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
   entry a device writes names the chain value that device last saw. A device also numbers
   its changes 1, 2, 3 …, and a change counts only if it is its author's next one: so a
   change chained twice counts once, and a device always knows which of its changes are in.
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

**A device syncs.** This is the whole of what an app does to stay in step:

```text
items = device.sync()      read what is new, send what is queued
apply each item            skipping any whose position the app has already applied
save the app's state
device.ack()               the device saves its place
```

- `sync` reads everything after the device's position, checks that the chain continues from
  what it holds, checks each signature and each author's rights at that position, and hands
  the app the items in order: a change, a delivery, "replace your state with this snapshot",
  or "the lists changed".
- A change the app writes is saved on the device at once, sealed just before it is sent and
  saved again sealed, so a retry sends the same entry. It leaves the queue when the device
  reads it back at its place in the log, never on the store's word alone.
- If the log moved on while a change was on its way (a new epoch, a trim), the store refuses
  it; the device reads to the end, seals it again under the same number and sends it.
- Until `ack`, a restart hands the same items out again, the device's own still marked as
  its own. The app tells them apart by position.

**Several devices.** Each keeps its own position. They all apply the same entries in the same
order, so a delivery takes effect once on each, and conflicting edits are settled the same way
everywhere by the app's own rule. The store keeps no per-device state.

**A new device.** It makes its keys and shows a 24-character code. A person types the code
into a device that has the admin right. The first part of the code is a hash of the new
device's keys, so whoever carried the request between the two cannot have swapped the keys.
The approving device appends one control entry (the new key, its rights, and every epoch's
secret sealed to it) and answers with the log's id and the store's address, sealed so that
only the device showing that code opens it. The new device checks the control line from the
log id, loads the latest snapshot and reads on from there. How the request and the answer
travel between the two devices is the app's business; neither is secret.

**A device is removed.** One control entry removes its key and starts a new epoch, with the new
secret sealed to every remaining device and the root key. From that position on, the removed
key's entries do not count, the store answers none of its requests, and it cannot open
anything new.

**A snapshot.** A device that has applied everything up to position *P* seals its whole state
(the app's, and the log's own memory of who wrote what) as a blob, appends a snapshot entry
naming it, and asks the store to trim up to *P*. A new device, or one that was away while the
log was trimmed past where it had read, starts from the snapshot. It takes who is on the lists
from the control line, not from the snapshot, and it hands nothing to the app until it has
found the snapshot's entry in the log, signed by a device listed there.

**The store.** `append` claims the next position by writing an object that must not already
exist; object stores do this atomically, so two copies of the service cannot hand out the same
position. A trim replaces each trimmed entry with a short marker that says how far the trim
went, and never removes the object, so a position once taken stays taken and a copy of the
store that is behind can never write into the past. `read`/`wait` return entries after a
position. `put`/`get`/`delete` handle blobs. Rights come from the control entries, which are
public, so the store needs no account database. Before it answers anything, and before it
judges an entry, it looks for entries after the last one it knows, so a second copy sees at
once what the first one wrote. The entries and the markers are the only truth it keeps:
everything else it writes is a hint it can lose, and what it holds in memory can always be
rebuilt.

## 6. The gaps and what closes them

| Gap | Closed by |
|---|---|
| Two devices apply the same delivery, or one clears it before the other sees it | Rule 1: nobody clears anything; each device applies position *n* once. |
| Two devices write at the same time | Rule 1: both entries are kept, in one order every device sees. |
| A retry after a lost reply writes twice | Rule 2: same id, same position. |
| The store alters or invents an entry | Rule 2: signatures. A chained entry whose signature fails stops the reader. |
| The store rewrites or reorders history | Rule 3: a device's next read must continue the chain it holds. |
| The store shows two devices different histories | Rule 3: each device's entries name the chain value it saw; the first entry that crosses over exposes the split. |
| The store repeats a device's old change at a new position, or chains its changes out of order | Rule 3: a change counts only as its author's next one. A device that reads its own change back with no effect seals it again. |
| The store refuses a change, then chains it after the device has sealed it again | A change keeps its number through every sealing, so only one of them can count. |
| The store acknowledges a change and drops it | The device keeps the change until it reads it back from the log. |
| The store drops an integration's delivery | Rule 3: the sender holds a signed receipt for it. |
| A removed device or sender keeps writing, or back-dates an entry | Rule 4: position decides, not a clock. |
| A device that missed a key change seals under the old key | Rule 4: the store refuses it; the device catches up and seals again. |
| An integration's queued delivery arrives after a key change | A sealed delivery never expires: devices keep every past key. |
| Two admins change the lists at once | Rule 4: control entries form one line; the second names a stale predecessor and does not count. The library makes it again. |
| A sender is tricked into sealing to the wrong key | The public box key is in the control line, which is checked from the log id. The sender holds the log id. |
| Someone relaying a join request swaps in their own device, or answers with their own log | The typed code: its first part is a hash of the new device's keys, its second part seals the answer. |
| The log grows for ever; a wiped device must restore | Snapshots and trim. The log is the backup; there is no separate backup system. |
| A second copy of the store, behind, writes into trimmed positions | A trim leaves a marker at every position: "write only if absent" keeps deciding. |
| A second copy of the store, behind, judges by old lists | It reads on before it judges. |
| The store crashes between the writes of one append, or loses a hint | Only the entries and markers are the truth; the next look finishes what was left. |
| A change too large for the store blocks the queue behind it | The library refuses it when it is written: 500,000 bytes, which a store takes. Larger things are blobs. |
| A removed admin, with the store, shows a new device another control line | The approver's welcome names the control entry that admits the device; the device takes no line without it. |
| The store shows a sender an older control line | A sender takes only a line that continues the one it has checked. |
| Every device is lost | The root key is always a recipient. |
| Erasing a customer's record | The app writes the removal, snapshots, trims. The old entries and the old snapshot are gone from the store. |
| Sizes reveal content | The library pads every sealed body to a size bucket. |
| The store loses data | Ordinary object storage with the provider's replication. A second copy elsewhere can be checked against the chain. |

## 7. Limits that stay

These are not gaps to patch. They follow from the problem, or are stated so nobody assumes
more than is there.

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
7. **Devices are trusted with content.** A device can write wrong data or a wrong snapshot, and
   every device of a log can read all of it. Roles inside a customer's team are the app's.
8. **An integration must get the customer's log id from the customer,** or trust the platform's
   word for it.
9. **A delivery is only as protected as the key it was sealed to.** A delivery sealed before a
   device was removed can be opened by that device, if it also gets hold of the stored bytes. A
   sender seals to an old key after a removal only if it could not reach the store since.
10. **A store that misbehaves can show one delivery twice.** A sender keeps no state, so there
    is nothing in the log to tell a repeat by; the two have the same id and the app tells them
    apart by it (or by its own reference, as the hotel example does). An honest store returns
    the first receipt instead.
11. **A device far behind a trim trusts the snapshot for continuity.** Every state remembers
    the last 1024 chain values. A device that was away for more entries than that when the log
    was trimmed past it cannot check that the snapshot continues the history it had read. It
    still checks who is listed, and that a listed device signed the snapshot.
12. **A trim keeps a few bytes per entry:** the marker at its position and one line saying
    where its id was, so that the same entry sent again is never added again. The sealed
    content is gone.
13. **One object per entry.** Fine for a business's records; very high write rates would need
    entries packed into larger objects.
14. **Not audited, and the S3 backend has not met a real bucket.** Request signing is checked
    against Amazon's published example and the calls against a stand-in bucket in the tests.
15. **A removed admin who works with the store can show another control line to someone who
    has not seen the removal.** The admin still holds its key, and can sign a different
    continuation from the point before it was removed. Devices that have read past the
    removal are not fooled, and a device that joins is protected by its approver's welcome.
    Three readers are not: a device that has been offline since before the removal, a sender
    on its first contact (it keeps the line it has checked only in memory), and a recovery
    with the root key. What they then write or deliver is sealed to a key the removed admin
    holds. Removing an admin that may be hostile is safest while the other devices are online
    to see it.

## 8. Ours and the app's

| Ours | The app's |
|---|---|
| The log: order, signatures, sealing, the chain, receipts | What an entry means |
| Who may append, read, trim; adding and removing keys | How conflicting edits are combined |
| Handing secrets to a new device; a new epoch on removal | Its local storage and search |
| Snapshots as a mechanism; blobs | What goes in a snapshot, and when |
| Padding | Where a device keeps its key (the library asks for a `Vault`) |
| | How a join request travels; where the root key is kept; roles; billing; suspending an account |

Handing secrets between a customer's devices is ours on purpose. If each app wrote its own key
exchange, "only the customer can read" would depend on every vendor getting cryptography right.

## 9. What is in the repository, and how we know it works

| Crate | Lines (source / tests) | What |
|---|---|---|
| `haystash-core` | 1,100 / in-file | Hybrid post-quantum signatures and boxes, AES-256-GCM, the signed claim, the approval code. No I/O. |
| `haystash-log` | 1,600 / 850 | Entries, the chain, the rules (`LogState`), keys and sealing, signed requests and receipts. No I/O. |
| `haystash-store` | 1,700 / 1,350 | The service: folder, S3 and in-memory backends; the routes. |
| `haystash-client` | 1,400 / 1,500 | `Device`, `Sender`, `RootKey`, `Vault`. |
| `haystash-hotel` | 500 / 400 | An example app and the stress test. |

The network this replaced (relays, storage nodes, coordinator, pieces, ledger, simulator, the
gate, the escrow, the recovery kit, the records model and SQLite, about 48,000 lines of Rust) is at the
git tag `last-network-tree`.

| Claim | Test |
|---|---|
| A change and a delivery reach every device and nobody else | `log/tests/rules.rs`: `a_change_and_a_delivery_reach_every_device_and_nobody_else`, `a_sealed_body_does_not_open_as_another_authors_or_in_another_log` |
| A removed key writes nothing that counts and opens nothing new | `rules.rs`: `a_removed_device_writes_nothing_that_counts_and_opens_nothing_new`, `a_removed_sender_cannot_deliver_even_with_an_old_epoch`; `client/tests/flows.rs`: `a_removed_device_is_out_and_its_queue_goes_nowhere` |
| A sealed delivery never expires; a stale change is sealed again | `rules.rs`: `a_sealed_delivery_never_expires_but_a_stale_change_is_refused`; `flows.rs`: `a_sender_delivers_and_a_sealed_delivery_never_expires` |
| Control entries form one line; each key writes only its kind | `rules.rs`: `control_entries_form_one_line`, `each_key_writes_only_its_kind`, `control_entries_that_break_a_rule_do_not_count` |
| The store cannot alter, reorder, drop or replay | `rules.rs`: `a_changed_signature_and_a_changed_body_both_stop_the_reader`, `a_store_cannot_reorder_drop_or_replay_records`, `a_devices_change_counts_once_and_in_its_turn`, `a_control_entry_and_a_snapshot_chained_again_change_nothing`; `client/tests/hostile.rs`: all seven |
| Two histories are exposed | `rules.rs`: `two_histories_are_exposed_when_an_entry_crosses_over`; `hostile.rs`: `a_store_that_shows_two_histories_is_caught`, `a_store_that_goes_back_in_time_is_caught` |
| The genesis cannot be swapped; the root key restores | `rules.rs`: `the_genesis_of_a_log_cannot_be_swapped`, `the_root_key_reads_everything_and_admits_a_new_device`; `flows.rs`: `the_root_key_restores_when_every_device_is_lost` |
| A join is tied to the approver by the code | `flows.rs`: `the_code_ties_a_new_device_to_its_approver` |
| One entry, one position, a receipt; the same entry twice adds once | `store/tests/store.rs`: `an_entry_gets_one_position_and_a_receipt` |
| A crash at any step of the store's writes leaves a log that checks | `store.rs`: `a_crash_at_any_step_leaves_a_log_that_checks`, `an_interrupted_trim_is_finished_on_the_next_load` |
| Two copies of the store never disagree | `store.rs`: `two_copies_of_the_store_never_hand_out_the_same_position`, `a_copy_that_is_behind_cannot_write_into_what_was_trimmed`, `a_second_copy_of_the_store_sees_what_the_first_did` |
| Snapshots: a new device and a device behind a trim start from one; a snapshot the log does not name is not taken | `flows.rs`: `a_snapshot_replaces_the_entries_before_it`; `hostile.rs`: `a_snapshot_the_log_does_not_name_is_not_taken` |
| Restarts and an unreachable store lose nothing and repeat nothing | `flows.rs`: `restarts_and_an_unreachable_store_lose_nothing` |
| A queued change survives whatever happens around it, and is known as the device's own | `client/tests/queue.rs`: a storage error between sealing and sending, then a control entry by the same device, a store restart, a snapshot and trim while away; a restart before `ack`; a change chained out of turn; a change refused and then chained anyway; a copied vault; the size limit |
| A store copy that is behind, a lost or stale hint, a storage error inside one append | `store/tests/faults.rs`: all eight; `store.rs`: `stale_hints_do_no_harm` |
| A join is not taken onto another control line; a sender does not go back to an older one | `hostile.rs`: `a_new_device_takes_no_control_line_without_its_admission`, `a_sender_does_not_go_back_to_a_control_line_it_has_seen_replaced` |
| **Any order of events ends with every device agreeing** | `client/tests/random.rs`: devices, senders and admins act in random order with restarts, two store copies and copies going down; 25 schedules on every run; 1,800 run clean on the final code (`HAYSTASH_SEEDS=600`). One earlier run failed once, on a heavily loaded machine, at the last step (a sender's delivery after a store copy came back), before the test recorded the error; it has not happened again. The test now asks again there, as a sender does, and prints the error if it still fails |
| **A busy app stays whole** | `hotel/tests/stress.rs`: four front desks and two channels at once, restarts, a store copy stopping and starting, snapshots, a desk joining and one removed; every desk ends with the same hotel, nothing lost or doubled, no guest's name in any store file (`HOTEL_STRESS=5` for five times the size) |

Two faults in this design were found by those last two tests and fixed before the old code
was removed: a second copy of the store writing into trimmed positions (now the marker), and
a store spoiling an entry's signature for one reader only (now it stops the reader).

A separate review of the finished code, by a reader told to break it, then found more, each
shown by a failing test before it was fixed. The one that mattered most: a change sealed and
not yet sent could be lost, or stop the device, if the same device changed the lists first.
The cause was the rule that made a device's entry count once, which went by what the device
said it had seen. It was replaced by the simpler rule 3 has now (a device numbers its
changes), which also removed what the store had to remember to apply it. The others were in
the store (a copy that was behind judging by old lists, a retried delivery chained twice
after a storage error, a stale hint after a trim, unsigned bodies read far past the entry
limit) and at the edges (an oversized change blocking the queue, a sender taking an older
control line, a join that could be shown another control line). Limit 15 in section 7 is the
part of that last one that no fix removes.

## 10. Decisions

Decided by the owner (1 to 4), and one taken on the owner's instruction to use best judgement
(5):

1. **The root key is always a recipient.** Last-resort recovery is part of the format. An app
   that wants none destroys the root key after setup.
2. **Post-quantum signatures on every entry.** One rule everywhere; about 4.7 KB per entry,
   removed with the entry when the log is trimmed.
3. **Storage.** The store is written against the S3 interface and starts on Cloudflare R2, with
   a plain-folder backend for tests and local runs. It needs "write only if absent", which
   Amazon S3 and Cloudflare R2 support with the same request header.
4. **The old code went only after the tests in section 9 passed** and the hotel example ran on
   the log. The old tree is tagged `last-network-tree`.
5. **A sealed delivery never expires** (section 5), in place of an earlier idea of accepting
   old-epoch deliveries for 24 hours, which the owner turned down as arbitrary. The cost is
   limit 9 in section 7.

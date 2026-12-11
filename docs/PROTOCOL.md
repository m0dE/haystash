# The sealed log: protocol

The exact formats and rules. For what it is for and why, read [`SEALED-LOG.md`](SEALED-LOG.md)
first. The code is the reference: each section names its file.

Everything on the wire is JSON. Byte strings are base64url without padding. A *key id* is the
first 18 bytes of the SHA-256 of a public signing key, base64url (24 characters).

## 1. Primitives (`crates/core/src/crypto.rs`)

| Use | Algorithm |
|---|---|
| Signatures | Ed25519 + ML-DSA-87. Both halves must verify. Public key 32 + 2,592 bytes, signature 64 + 4,627 bytes. |
| Sealing to a public key ("box") | X25519 + ML-KEM-1024, key derived from both shared secrets and the context string, then AES-256-GCM. Public key 32 + 1,568 bytes. |
| Content | AES-256-GCM with a random 96-bit nonce and associated data that names the log, the epoch and the author. |
| Hashes, derivation | SHA-256, HKDF-SHA256. |
| Padding | Before sealing: a 4-byte length, the data, zeros up to 256 B, 1 KiB, 2 KiB, then the next 4 KiB step up to 64 KiB, then the next 64 KiB step. |

## 2. The claim (`crates/core/src/claim.rs`)

The only signed object.

```json
{ "kind": "log/data", "signer": "<key id>", "body": "<base64url of the exact bytes signed>", "sig": "<base64url>" }
```

`sig` is over `"haystash-claim:v3" ‖ kind ‖ signer ‖ body bytes`, each length-prefixed. The body
is verified as bytes and parsed only afterwards, as the type the caller asked for. A claim's
**id** is the SHA-256 of what the signature covers, so the same claim always has the same id.

## 3. Entries (`crates/log/src/entry.rs`)

| Kind | Signed by | Body |
|---|---|---|
| `log/genesis` | the root key | `root_sign`, `root_box`, `device_sign`, `device_box` (the first device, which has the admin right), `epoch` (epoch 0, see below), `nonce` |
| `log/control` | an admin device or the root | `log`, `prev` (the id of the control entry before it; the log id for the first), `seen` (only the root may leave it out), `ops` |
| `log/data` | a device | `log`, `epoch`, `seen`, `n` (which of its author's changes this is: 1, 2, 3 …), `iv`, `ct` |
| `log/delivery` | a sender | `log`, `epoch`, `sealed` |
| `log/snapshot` | a device | `log`, `epoch`, `seen` (the position the snapshot covers), `control_at` (the control entry in force there), `blob` |

- The **log id** is the id of the genesis entry.
- `seen` is `{ position, head }`: the last position the author had read and the chain value
  there.
- A change or a delivery holds at most 500,000 bytes before sealing. Sealed, padded and
  signed, that still fits in the megabyte a store allows a record. Larger things are blobs.
- Control `ops`, applied in order:
  `add_device { sign_pub, box_pub, admin, secrets: [{ epoch, sealed }] }` (one secret for every
  epoch so far), `add_sender { sign_pub, label, per_day }`, `remove { key }`,
  `epoch { epoch, box_pub, secrets: [{ to, sealed }] }` (must be last; sealed to every device
  not removed and to the root).

### Epochs and sealing (`crates/log/src/keys.rs`)

Each epoch has one random 32-byte secret. From it: the content key
`HKDF(secret, "log/content")` and the box key pair seeded by `HKDF(secret, "log/box")`, whose
public half is published in the control line.

| What | How |
|---|---|
| An epoch secret to a key | box, context `haystash-log/secret/{log}/{epoch}/{recipient key id}`. For epoch 0 inside genesis, `{log}` is the genesis `nonce`, since the log id does not exist yet. A receiver refuses a secret that does not give the published box key. |
| A change | AES-256-GCM under the content key, associated data `"haystash-log-data:v1" ‖ log ‖ epoch ‖ author key id`. |
| A delivery | box to the epoch's public box key, context `haystash-log/delivery/{log}/{epoch}/{sender key id}`. |
| A blob | `iv ‖ ciphertext`, AES-256-GCM under the content key, associated data `"haystash-log-blob:v1" ‖ log ‖ epoch`. Its id is the SHA-256 of the sealed bytes. |

So a sealed body moved to another log, epoch or author does not open.

## 4. Records and the chain

The store wraps each accepted entry in a record:

```json
{ "position": 7, "at_ms": 1700000000000, "control_before": 3, "head": "<32 bytes>", "entry": { ...claim... } }
```

`head(n) = SHA-256("haystash-log-chain:v1" ‖ log ‖ n ‖ entry id ‖ head(n-1))`, with
`head(0)` = 32 zero bytes. `at_ms` (the store's clock) and `control_before` (where the previous
control entry is) are conveniences: no rule depends on them.

## 5. The rules (`crates/log/src/state.rs`)

One implementation, `LogState`, used by the store to decide what to chain and by every reader
to decide what counts.

A reader **stops** (the store did not serve an honest log) when:

- a position is skipped or repeated, or `head` is not the chain value of the record;
- the genesis is not the log's, or the control line does not lead back to it;
- an entry says it saw a chain value that is not the one the reader holds for that position;
- a chained entry's signature does not verify.

Otherwise an entry **counts** only if all of these hold. One that does not has no effect, for
every reader alike.

1. Its signer is listed and not removed at that position.
2. Devices write changes and snapshots; senders write deliveries; admin devices and the root
   write control entries.
3. A control entry names the latest control entry as `prev`. Its ops are valid: keys are well
   formed and not already listed, a new device gets every epoch's secret, the root is never
   removed, removing a device comes with a new epoch, and a new epoch is the next number,
   sealed to exactly the devices that remain and the root.
4. A change or a snapshot is sealed for the current epoch. A delivery may be sealed for any
   epoch the log has had.
5. `seen.position` is not ahead of the log.
6. A snapshot names the control entry that was in force at the position it covers.
7. A change is its author's next one: its `n` is one more than the number of that device's
   changes that have counted.

The store holds an entry to rules 1 to 6 before it chains it. Rule 7 needs a count for each
device, which only a reader of the log has (from the first entry, or from a snapshot, which
carries the counts): it is the reader's rule, and it is what makes a change that a store
chains twice count once. A change keeps its number if it has to be sealed again (after a new
epoch, say), so of all the entries ever made for one change only one can count, and a device
knows its own change by its number and its bytes whichever of them that is. A device that
reads the entry it sealed for a change back with no effect seals the change again.

Nothing else needs such a rule. A control entry names the one before it, so it can count in
one place only. A snapshot entry chained again changes nothing, because the latest snapshot is
the one that covers most. A delivery has no memory behind it (a sender keeps no state), so a
store that misbehaves can chain the same delivery twice; both have the same id.

## 6. Requests and receipts (`crates/log/src/auth.rs`)

Appending needs no extra authentication: the entry is signed. Everything else needs the header
`x-haystash-auth`: the base64url of a claim of kind `log/request` with body
`{ method, path (with its query), body (SHA-256 of the body sent), to (the store's key id), at_ms }`,
signed by a key the log lists. The store accepts it within five minutes of its own clock and
remembers no used requests, because every request is safe to repeat.

For each entry it accepts the store signs a claim of kind `log/receipt`:
`{ log, position, entry (id), head, at_ms }`.

## 7. The store's routes (`crates/store/src/http.rs`, `crates/log/src/api.rs`)

| Route | Who | What |
|---|---|---|
| `GET /v1/info` | anyone | The store's public key and limits |
| `POST /v1/logs` | holder of a create token, if the store has any (`x-haystash-create`) | Body: the genesis entry. Reply: a receipt |
| `POST /v1/logs/{log}/entries` | the entry's signer | Body: an entry. Reply: a receipt. The same entry again gets the same receipt |
| `GET /v1/logs/{log}` | any listed key | Status: position, head, how far the log is trimmed, the latest snapshot, the epoch |
| `GET /v1/logs/{log}/control` | any listed key | The control records, oldest first |
| `GET /v1/logs/{log}/entries?after=&limit=&wait_ms=` | a device or the root | Records after a position; with `wait_ms`, waits for one |
| `POST /v1/logs/{log}/trim` | a device | `{ up_to }`: a snapshot must cover it |
| `PUT`, `GET`, `DELETE /v1/logs/{log}/blobs/{id}` | a device (`GET`: also the root) | Sealed bytes; the id must be their hash |

A refusal is `{ "error": "<code>", "message": "..." }`. Codes a client acts on: `stale-epoch`
(the epoch changed) and `stale-seen` (the entry says it saw a record that has since been
trimmed, so the store can no longer check what it says): read on, seal again. `stale-control`
(the lists changed): make the entry again. `forbidden`, `removed`, `unknown-signer`: this key
is not on the list. `quota`: a sender's daily limit. Default limits: 1 MiB per record, 64 MiB
per blob, 500 records per read. No route reads a body larger than it can take.

## 8. What the store keeps (`crates/store/src/store.rs`, `backend.rs`)

Per log, objects under the log's id. A backend needs four operations: create only if absent,
replace, read, delete. There is no listing.

| Object | Holds |
|---|---|
| `e/{position, 20 digits}` | The record. Created only if absent: this is what gives a position to exactly one entry. A trim replaces it with the marker `trimmed:{how far that trim went}` and never removes it. |
| `i/{entry id}` | `position:head`, so the same entry sent again gets the first receipt. |
| `head` | A hint: a recent position and the latest snapshot as of it. |
| `trim` | A hint: how far the log is trimmed, and how far the markers are written. |
| `b/{blob id}` | A sealed blob. One snapshot blob is kept: the latest. |

Only `e/` is the truth. The other three can lag or be lost: a store that loads a log starts at
the later of the two hints and reads forward, writing the `i/` line of each record before it
takes the record; where it meets a marker it goes on from where the marker says the log now
starts. The entry of the snapshot that allowed a trim always lies after the trim, so it is
found on the way.

Control records are never trimmed. Each record names the control record before it, so the
control line is found by walking back from any record.

Backends: a folder (a temporary file, `fsync`, then a hard link for "create only if absent" or
a rename for "replace"), an S3-compatible bucket (`If-None-Match: *`, requests signed with
SigV4), and memory for tests.

## 9. What a device keeps (`crates/client/src/device.rs`)

One blob, in a `Vault` the app supplies: the store's address and key id, the log id, the
device's two key seeds, the control entry it was admitted by, the log's state and every epoch
secret as of the last `ack`, and the queue of changes not yet read back (each with its sealed
entry once sealed). The root key is never in it: it is returned once when the log is created,
as one line of text.

A joining device is handed a **welcome** by the device that approved it: the log id, the
store's address and key id, and the id of the latest control entry the approver held (the one
that admits the new device, or a later one). It is sealed to the new device's box key with a
context made from the typed code, so only that device opens it and only the approver could
have made it. The new device takes no control line that does not hold that entry.

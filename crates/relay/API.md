# haystash-relay: HTTP API

Prototype. Plain HTTP JSON; binary fields are base64url (no padding); signed objects travel as
`haystash_core::Claim` (`{kind, signer, body, sig}`). Put a post-quantum TLS terminator in front.
Every route has a typed method in `client.rs` (`RelayClient` for public calls, `SpaceSession`
after login).

Refusals are `{code, reason, head?}` with an HTTP status. Codes (`error::codes`): `bad-signature`,
`too-far-ahead`, `wrong-space`, `not-authorised`, `chain`, `gap`, `quota`, `invalid`, `not-head`
(with `head`), `not-member-relay`, `bad-hash`, `stale-head`, `unauthenticated`, `not-found`,
`too-large`, `internal`. Pushes answer per item (`results[]` with `outcome` `accepted` |
`duplicate` | `refused` and a `refusal`), so one bad item does not hide the others.

**Callers.** *Public*: anyone. *Device*: a session (header `x-haystash-session`) opened by an
active member device. *Sender*: a session opened by a listed (not removed) sender. Each request
re-checks that the session's caller is still an active device / listed sender, so a revoke or a
sender removal takes effect at once. Sessions last 10 minutes and live in memory (a restart
ends them: log in again on `unauthenticated`). *Peer*: a relay named in `--peer`. *Operator*: a
key named in `--operator-key`.

| Route | Who | What is checked / done |
|---|---|---|
| `GET /v1/relay` | public | Relay key id, signing public key, version, whether it takes member writes. |
| `POST /v1/spaces/{space}/genesis` body `Genesis` | public | `Genesis::verify` (root signature, self-certifying space id, first device countersignature); path space = genesis space. Creates the space here. A different genesis for a held space: `wrong-space`. At most 60 new spaces a minute per relay (`quota`, 429); copies from peers are not counted. |
| `GET /v1/spaces/{space}/genesis` | public | Needed to join. |
| `GET /v1/spaces/{space}/members` | public | `{genesis, entries, head}`: the member line (needed to join; also how a device fetches after `not-head`). |
| `GET /v1/spaces/{space}/box` | public | `{space, epoch, space_box}`: the current published box key, **as the relay states it, unchecked**. Senders must not seal to it: use `RelayClient::verified_space_box` or `RelayClient::view` + `Sender::deliver_in`, which take the key from the member line checked against the space id. |
| `POST /v1/spaces/{space}/challenge` | public | 32 random bytes, single use, valid 5 minutes. At most 256 open per space (`quota`, 429). |
| `POST /v1/spaces/{space}/session` body `{answer}` | public | `relay_view::check_auth`: a `space-auth` claim over that challenge, within 5 minutes, from an active device or a listed sender. Returns `{session, caller, expires_ms}`. At most 16 live sessions per (space, caller): a 17th ends that caller's oldest. |
| `POST /v1/spaces/{space}/hello` body `Heads` | device | Returns `{have, batch, more}`: the relay's `sync::heads` and `sync::plan` against the caller's heads (at most 200 changes and 200 deliveries; `more` says ask again). |
| `POST /v1/spaces/{space}/push` body `Batch` | device | Member entries: the **member line**, `relay_view::check_member_entries` on all new entries together (all or nothing; a `[revoke, rekey]` pair goes in one push): each within 5 minutes of the relay clock, together extending the newest entry held, each counting there; a `revoke` only with its `rekey` right after it in the same push (`not-authorised` otherwise). Checked and stored under the space lock (compare-and-swap on the head). Otherwise `not-head` with the current `head`: fetch, re-sign on top, retry. A copy-only relay answers `not-member-relay`. Changes (per device in seq order): `relay_view::check_change` against the change held at that place or just before it: signature, membership (`last_ok`, retire, added-before), chain link with rising clock, not more than 5 minutes ahead, no second change at a filled place. Already held: `duplicate`. Deliveries in the batch are ignored. Returns per-item results, a signed **receipt** over every change now held from the batch, and the member head. At most 1000 of each. |
| `GET /v1/spaces/{space}/changes?after=&limit=` | device | Changes in arrival order after a cursor (a position in this relay's log, never an order). Each change appears once. `limit` ≤ 500. |
| `GET /v1/spaces/{space}/wait?after=&inbox_after=&timeout_ms=` | device | Long-poll: like `changes`, but waits (≤ 30 s) until a change after `after` or (if `inbox_after` is given) a delivery after it arrives. `inbox_ready` says a delivery is waiting. |
| `POST /v1/spaces/{space}/inbox` body `{claim}` | sender | The claim's signer must be the session's sender. `relay_view::check_delivery`: listed now, kind allowed, signature, size ≤ `max_size`, epoch exists, 5-minute rule, and the sender's quota for today (UTC day by the relay clock; count and bytes). A delivery already taken (even if since acknowledged and removed) is `duplicate` and costs no quota. Returns `{outcome, position, receipt}`. |
| `GET /v1/spaces/{space}/inbox?after=&limit=` | device | Waiting deliveries after a queue position. |
| `POST /v1/spaces/{space}/inbox/ack` body `{ack}` | device | `relay_view::check_member_claim` (kind `delivery-ack`, active device, this space). Removes the named deliveries; their queue slots stay, so a replay is not taken in again. Deliveries not acknowledged are removed after 30 days (sweep). |
| `GET /v1/spaces/{space}/heads` | device | `{heads, space_head, signed}`: `sync::heads` of the relay, the newest space head, and a `relay-heads` claim signed by the relay over the heads (evidence). Compare with `sync::behind`. |
| `POST /v1/spaces/{space}/segments` body `{bytes, manifest}` | device | `Manifest::open` under an active member device's key (full hybrid signature and structure), manifest space = this space, SHA-256(bytes) = the manifest's segment hash (= segment id) and size = length (`bad-hash` otherwise), ≤ 8 MiB. A segment held or dropped before: `duplicate`. |
| `GET /v1/spaces/{space}/segments` | device | Segments held (`id, kind, size, at_ms`). |
| `GET /v1/spaces/{space}/segments/{id}` | device | `{bytes, manifest}`. |
| `POST /v1/spaces/{space}/snapshot-head` body `{claim}` | device | `check_member_claim` (kind `snapshot-head`, active device); snapshot id = `snapshot_id(chunks)`; every chunk already held as a snapshot-chunk segment (`gap` otherwise); `made_ms` not more than 5 minutes ahead. |
| `GET /v1/spaces/{space}/snapshot-head` | device | The newest snapshot head (by its `made_ms`). |
| `POST /v1/spaces/{space}/space-head` body `{claim}` | device | `check_member_claim` (kind `space-head`, active device); refused with `stale-head` if not newer than the one held; `made_ms` more than 5 minutes ahead of the relay clock: `too-far-ahead`. |
| `GET /v1/spaces/{space}/space-head` | device | The newest space head. |
| `POST /v1/spaces/{space}/gc` body `{claim}` | device | `check_member_claim` (kind `gc`, active device); the named snapshot head is held; of the listed segments, drops those `snapshot::garbage` finds covered by that snapshot (per-device covers computed from the manifest's change hashes and the changes held here; unknown changes: kept). Never drops a chunk of the named or the newest snapshot. Returns `{dropped, kept}`. |
| `POST /v1/replicate` body `{claim, segment_bytes}` | peer | The claim (kind `relay-replicate`) must verify under the key of a configured peer (fetched from its `/v1/relay` and pinned by the configured key id). Every object is checked again: genesis by `Genesis::verify`; member entries and changes by `sync::apply(.., Ingress::Replicated, ..)` (member entries must extend the line held; changes fully verified); deliveries by `verify_delivery` (listed when sent; no quota); acks, segments, snapshot heads, space heads and gc records by the same checks as the device routes (signer need not be active now, but must not be revoked). Per-item results. |
| `GET /v1/meter?space=` | operator | Header `x-haystash-operator`: base64url of a `relay-operator` claim `{relay, at_ms}` signed by an operator key, for this relay, within 5 minutes. Returns per space: member entries, changes, waiting deliveries, hot segments, each as `{count, bytes}`. |

Background (each relay): copy new log entries to every peer (on arrival, and every
`replicate_every`), and about once a minute sweep: remove deliveries older than 30 days, and drop
a changes segment from the hot tier once `snapshot::hot_droppable` holds (older than 30 days and
listed with its placement in the newest member-signed space head).

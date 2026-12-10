# haystash-coordinator API

The coordinator for one cell (one region). It handles:

- registry, signed per-epoch node list and beacon
- placement, audits, health and repair
- deletion receipts
- metering into `haystash-ledger`

State is in `coordinator.sqlite` plus the outbox and cache files in its data directory. It survives a restart. The ledger is rebuilt on open from stored settlement records.

All bodies are JSON, with binary as base64url. Calls marked **signed** need the `x-haystash-auth` header (`haystash_node::auth::sign_request`), addressed to the coordinator's key id, stamped within 5 minutes of its clock, used once. `CoordinatorClient` does this itself; it learns the key id from `info` (or `with_coordinator(id)`) and stamps with the system clock (or `with_clock(clock)`, as `TestNet` does). Calls marked **admin** must be signed by the configured admin key. `/v1/node/register` is signed by the node's own key.

`status(blind)` is public and therefore leaves out the segment id (zero), the platform and the billing id (empty). The submit reply and `locate` have them. Only the 10-of-30 code is accepted, and segments of at most 8 MiB (`coordinator::MAX_SEGMENT_BYTES`).

## How a device stores and restores a segment

```rust
use haystash_coordinator::client::{CoordinatorClient, FetchOptions, prepare_submit};

let c = CoordinatorClient::new(url);
// The platform issues a grant once per member: (platform, billing id, space, member key, site).
let grant = CoordinatorClient::grant_for(&platform_key, "plat-1", "bill-42", "space-a", &member, site);
// The device seals its data itself; the coordinator only ever sees ciphertext.
let req = prepare_submit(&member, grant, &sealed, ManifestInput { placed_epoch: c.info().await?.epoch, .. }, Residency::default())?;
let reply = c.submit_segment(&member, &req).await?;   // SubmitReply: segment, blind_id, placement, status
let blind = reply.blind_id;

// Later, on any device holding the member key (or another key with a grant for the space):
let bytes = c.fetch_segment(&member, &blind, &FetchOptions::default()).await?;
```

`fetch_segment` does the whole restore:

1. Locates the segment.
2. Checks the member-signed manifest.
3. Fetches pieces from anchors directly, all at once. Light-held pieces come through the coordinator relay, polled every 50 ms until `opts.timeout`.
4. Checks every piece against its root.
5. Rebuilds the segment from any `k` pieces and checks it against the signed segment hash.

Set `opts.trusted_member` to pin the member key rather than trusting the one the coordinator returns.

Deletion: `c.delete(&member, &DeleteSubmit { request: member_signed_delete_claim, member_key, grant })` returns the `DeletionStatus`, and `c.deletion(&request_id)` polls it. Receipts arrive as nodes act on the order. Light nodes act on their next poll.

## `CoordinatorClient`

| Area | Calls |
|---|---|
| Info and registry | `info`, `nodes`, `epoch_list(epoch)` (signed list, head, beacon claim) |
| Segments | `submit_segment` (signed), `status(blind)`, `locate` (signed), `relay` (signed), `fetch_segment` |
| Deletion | `delete` (signed), `deletion(request)` |
| Audits | `faults(Some(node))` |
| Money | `settlement(epoch)`, `payout_proof(epoch, party)` (party: `operator:x`, `platform:x`, `coordinator:x`) |
| Releases | `rollout()`, `version_readiness(version)` |
| Admin | `add_group`, `mark_group_lost(group)` (marks every node of an operator or platform lost at once and starts repair), `set_rollout`, `admin_tick` |

## HTTP routes

Every call on the client maps to one route:

- `/v1/info`, `/v1/node/register`, `/v1/node/poll`, `/v1/nodes`, `/v1/epochs/{e}/list`
- `/v1/segments` (POST), `/v1/segments/{blind}/status`, `/v1/segments/{blind}/locate`, `/v1/relay`
- `/v1/delete`, `/v1/deletions/{request}`
- `/v1/faults?node=`
- `/v1/settlements/{e}`, `/v1/settlements/{e}/proof/{party}`
- `/v1/release`, `/v1/versions/{v}`
- `/v1/admin/groups`, `/v1/admin/groups/lost`, `/v1/admin/rollout`, `/v1/admin/tick`

Error statuses are 400, 401, 403, 404 and 500, with the body `{error}`.

## Driving time

The coordinator never reads the wall clock directly. Its clock is a `SharedClock`; tests use `ManualClock`.

`Coordinator::tick()` does everything that is due:

1. For each epoch that has rolled over:
   - close that epoch's audits (silence counts as a timeout, not a fault)
   - settle it into the ledger
   - declare losses past `light_loss_ms` / `anchor_loss_ms`
   - publish the next list and beacon
   - issue the new audits
2. Then send pending deletions, clean up, and run repairs.

In production `main.rs` calls `tick()` every `--tick-secs`.

## Test network (`test_util`)

```rust
let mut net = TestNet::start(TestNetConfig::default()).await?; // 16 anchors (4 operators), 32 lights (4 platforms), 8 ISPs
let sp = net.space(0, "alice");               // member key + grant on platform 0
let r = net.store(&sp, &sealed, Residency::default()).await?;
let back = net.fetch(&sp, &r.blind_id, vec![]).await?;   // exclude: node ids to avoid
net.next_epoch().await;                      // clock + one epoch, then tick/pump/tick/pump
net.anchors[0].kill(); net.lights[3].lose_piece(&blind, 7);
net.restart_coordinator().await?;
```

- `net.pump()`: every light node polls once.
- `net.tick()`: one coordinator tick.
- `net.settle()`: tick, pump, tick, pump.
- `net.clock.advance(ms)`: moves time without ticking.
- `CoordinatorConfig::for_tests()`: 1-day epochs, 2-day light loss, 1-day anchor loss.
- `start_coordinator(cfg)` gives a lone `TestCoordinator`, with `restart()`.
- `seed_for_slot(tag, slot)` gives a node key in a chosen release slot.

## Binary

Configure with `haystash-coordinator --flag value` or `HAYSTASH_COORD_FLAG`:

- `--data-dir`, `--listen`
- `--epoch-secs`, `--region`, `--id`
- `--admin-key <file with base64url public key>`
- `--tick-secs`

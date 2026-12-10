# haystash-node API

A node holds coded pieces of sealed segments. It never sees plaintext or keys to it. There are two modes.

- **Anchor**: an operator's server. It runs an HTTP server (`anchor::serve`). The coordinator pushes orders to it, and readers fetch pieces from it directly.
- **Light**: a device running a platform's app. It opens no listening socket (`light::LightNode`). It polls the coordinator, gets `Work`, and posts the results with its next poll.

All bodies are JSON. Binary values are base64url (`haystash_core::encoding`).

## Library

```rust
// Identity, store and logic shared by both modes.
let core = Arc::new(NodeCore::open(NodeSettings::anchor(dir, "op-1", "isp-a"), clock)?);
core.record_claim();               // signed NodeRecord for registration
core.vouch_body();                 // what the operator/platform key must sign (pieces::registry::Vouch)

// Anchor
anchor::serve(core.clone(), tcp_listener).await;

// Light
let uplink = uplink::Uplink::new(coordinator_url);
light::connect(&core, &uplink, vouch_claim, None, pinned_coord_key).await?; // trust on first use if None
let node = Arc::new(light::LightNode::new(core, uplink));
node.poll_once().await?;           // one round: poll, do work, post results (loops while work keeps coming)
node.clone().run(interval).await;  // forever
```

Caps: `store::Caps::LIGHT` (500 MB disk, 50 MB a day of traffic) and `Caps::ANCHOR` (1 TB / 1 TB). The node reports `full` / `traffic_exhausted` in its status. Over the disk cap a store gets `StoreOutcome::Full`. Over the traffic cap a read gets HTTP 429.

Time: every component takes a `SharedClock` (`Arc<dyn Clock>`). Use `clock::system()` in production. Tests use `ManualClock::new(start_ms)` and then `.advance(ms)` / `.set(ms)`.

## Anchor HTTP routes (`wire::routes`)

| Route | Body → reply | Notes |
|---|---|---|
| `POST /v1/pieces` | `StorePiece {order, bytes}` → `StoreReply {outcome}` | `order` is a coordinator-signed `store-order` claim. The piece is checked against its root in the order. |
| `GET /v1/pieces/{blind_b64}/{index}` | → raw bytes | Open read: pieces are ciphertext fragments. Counts toward the daily traffic cap. |
| `POST /v1/audit` | `AuditRequest {order}` → `AuditReply {answer}` | `audit-order` claim → `pieces::audit::answer`, signed by the node. |
| `POST /v1/delete` | `DeleteRequest {order}` → `DeleteReply {receipt}` | `delete-order` claim carrying the member-signed `delete`/`gc` claim → signed deletion receipt. |
| `GET /v1/status` | → `NodeStatusReport` | Version, ready versions, release slot, used bytes, caps. |

Errors return `ErrorBody {error}`:

- 400: refused (bad order, wrong root, bad signature)
- 404: no such piece
- 429: over cap
- 503: dark, or no coordinator key yet

## Client (`client::AnchorClient`)

`new(url)`, `with_timeout(url, d)`, `with_http(url, reqwest::Client)`, and then `store`, `get_piece(blind, index)`, `audit(order)`, `delete(order)`, `status()`.

`uplink::Uplink` is the light/anchor side of the coordinator API: `info`, `register`, `poll`.

## Signed requests (`auth`)

A request to the coordinator, and an order request to an anchor, is signed by the caller. The header `x-haystash-auth` carries a base64url `haystash-request` claim over `{method, path, sha256(body), to, at_ms, nonce}`. `to` is the recipient: the coordinator's key id, or the anchor's node id.

- `auth::sign_request(key, to, method, path, body, now_ms)` builds the header value.
- `auth::verify_fresh(claim, key, to, method, path, body, now_ms, &guard)` checks it on the server: signature, route, body, recipient, clock within `FRESHNESS_MS` (5 minutes), and a nonce not seen before (`ReplayGuard`).
- `Uplink::register(key, req, now_ms)` and `Uplink::poll(key, req, now_ms)` are signed by the node key. The anchor's `POST` routes need a coordinator-signed request: `AnchorClient::new(url).with_auth(coordinator_key, clock, node_id)`.

## Test helpers (`test_util`)

- `NodeOpts::new(group)`: set `isp`, `site`, `region`, `caps`, `key_seed`, `version`, `clock`, `poll_interval`.
- `start_anchor(coord_url, operator_key, opts)`: starts a real anchor on 127.0.0.1:0, vouches for it and registers it.
- `start_light(coord_url, platform_key, opts)`: same for a light node. It polls in the background if `poll_interval` is set.
- `start_anchor_standalone(coord_vk, opts)`: an anchor with no coordinator, for node-only tests.
- `TestNode` methods:
  - `go_dark` / `wake`: stop or resume answering anything.
  - `kill`: dark for good, and the server task is aborted.
  - `lose_piece`, `corrupt_piece`, `holds`
  - `poll_once` (light only)

## Binary

Configure with `haystash-node --flag value` or `HAYSTASH_NODE_FLAG`:

- `--mode anchor|light`
- `--data-dir`, `--coordinator <url>`
- `--listen`, `--public-url` (anchor)
- `--group`, `--vouch <claim.json>`: when the vouch file is missing, the node prints the vouch body to be signed and exits.
- `--identity <seed file>`
- `--isp`, `--site`, `--region`
- `--disk-cap`, `--traffic-cap`
- `--poll-secs`

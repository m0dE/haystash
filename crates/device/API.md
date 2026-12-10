# haystash-device: HTTP APIs

Prototype. Two HTTP surfaces: the **local API** a platform's front-end talks to (served by the
device, `api.rs`), and the **gate / escrow** a platform backend mounts (`gate.rs`). JSON in and
out; binary fields are base64url (no padding); signed objects are `haystash_core::Claim`.

## Local API (`api::serve`, `api::router`)

Binds to a loopback address only (`127.0.0.1` or `::1`); `api::serve` refuses anything else
before binding. Every request needs `Authorization: Bearer <token>`, where the token is the
random value in `<data dir>/api.token` (created on first serve, mode 0600). Without it: `401
{error, code: "unauthorised"}`. The platform's desktop shell hands the token to its front-end.

Browser rules (checked before the token):

- `Host` must be `127.0.0.1`, `localhost` or `[::1]` (any port), else `403 bad-host` (DNS
  rebinding).
- A request with an `Origin` header is refused (`403 bad-origin`) unless that exact origin was
  allowed with `api::serve_with_origins` / `api::router_with_origins`. Only an allowed origin gets
  CORS headers (`Access-Control-Allow-Origin: <that origin>`, never `*`) and preflight answers.
  `api::serve` and `api::router` allow none.
- Every `POST`, `PUT`, `PATCH` and `DELETE` must send `Content-Type: application/json`, even
  without a body, else `415`.
- Bodies over 1 MiB: `413`. At most 8 `/v1/events` long-polls wait at once; more are answered at
  once.
- A device the gate froze while running answers `403 frozen` to everything.

Errors are `{error, code}` with codes `not-found` (404), `invalid` (400), `wrong-code` (403),
`frozen` (403), `bad-host` (403), `bad-origin` (403), `waiting` (425), `relay-busy` (429: the
relay's quota, try again later), `offline` (503), `rekey-pending` (503: the member list ends on a
revoke whose rekey has not arrived; sync and retry), `relay` (502), `gate` (502), `internal`
(500).

| Route | Body / query | Answer |
|---|---|---|
| `GET /v1/status` | | `Status`: space, device, active, epoch, members, warnings, relays (`url, up, last_ok_ms, last_error`), changes held, records, inbox waiting, archived seq, segments, state hash. |
| `GET /v1/collections` | | `["rooms", "_inbox", ...]` |
| `GET /v1/records/{col}` | `?field=F&value=V` (V parsed as JSON, else as text) | `{records: [{id, fields}]}` (visible records; filter: field equals value). |
| `GET /v1/records/{col}/{id}` | | `{id, fields}` or 404. |
| `PUT /v1/records/{col}/{id}` | fields object | Replace the record (one change: delete + set). `{change}` (change id). |
| `PATCH /v1/records/{col}/{id}` | fields object | Set these fields; others stay. `{change}`. |
| `DELETE /v1/records/{col}/{id}` | | Tombstone. `{change}`. |
| `GET /v1/events` | `?after=N&timeout_ms=T` (≤ 30 s) | Long-poll: `{events: [{n, event}], next}`. Events: `{type: "record", col, id, fields\|null}`, `{type: "inbox", key, kind, sender, sent_ms, payload}`, `{type: "members", epoch, active}`, `{type: "warning", kind, relay?, detail, at_ms}`. Pass `next` as `after`. The last 10,000 are kept in memory. |
| `POST /v1/sync` | | Sync now: `{relays_ok, relays_failed, new_changes, new_deliveries, pushed}`. |
| `GET /v1/members` | | `{epoch, devices: [{id, status, this_device}], senders: [...], recovery_kit}` |
| `POST /v1/members/invite` | | `{space, relays, gate, escrow}`: what a new device needs to start joining. |
| `POST /v1/members/approve` | `{request, code}` (`request`: `JoinRequest` as text or JSON; `code`: what the new device shows) | Adds the device if the code matches its keys (else 403 `wrong-code`). `{device}`. |
| `POST /v1/members/{id}/retire` | | Retire (its changes so far stay valid). |
| `POST /v1/members/{id}/revoke` | | Revoke + rekey (one push). |
| `GET /v1/senders` | | Senders with kinds, quota, removed. |
| `POST /v1/senders` | `{sign_pub, kinds, quota?}` | List (or update) a sender. `{sender}`. |
| `DELETE /v1/senders/{id}` | | Remove a sender. |
| `POST /v1/recovery-kit` | | `{code, kit, shown_once}`: print the code, store the kit file apart from it. Neither is kept on the device; they cannot be shown again. |
| `POST /v1/recovery-kit/register` | `{kit, code}` (`kit` as text or JSON) | Register an existing kit again after the device that registered it was revoked (warning `recovery-kit-dropped`). Only if that device was not compromised; else make a new kit. |
| `GET /v1/export` | | `{space, exported_ms, collections: {col: {id: fields}}}` (plaintext, on purpose). |
| `POST /v1/segments/close` | | Close a segment now: `{segment}` (id or null). |
| `POST /v1/snapshot` | | Make a snapshot now: `{snapshot}`. |

Inbox items are records in the collection `_inbox` (id `sender/delivery id`, fields `kind,
sender, sent_ms, payload`); the app may patch or delete them once handled.

## Gate and escrow (`GateService::router`, `GateClient`)

One service, two modes: `Gate` (the platform's half: releases at once unless frozen) and
`Escrow { delay_ms }` (recovery escrow, not run by the platform: releases a kit's factor only
after an announced wait; cannot be frozen). Refusals: `{code, reason, release_at_ms?}` with
codes `frozen` (403), `waiting` (425), `not-found` (404), `bad-proof` (403), `exists` (409),
`unauthorised` (403), `invalid` (400).

A *proof* is a claim of kind `unlock` (fetch) or `recovery-announce` (announce) with body
`gate::GateProof {user: space id, device: device id or kit label, ts, nonce, reply?}`, signed
by the unlock key enrolled for that pair, within 5 minutes of the service's clock. `nonce` is 16
random bytes: each proof is accepted once (`bad-proof` after). `reply` is a one-time box public
key, required for `unlock` (`gate::bound_proof`); the factor comes back sealed to it under a
context bound to that proof (`GateClient::factor_bound`, `fetch_factor`).

| Route | Who | What |
|---|---|---|
| `POST /gate/v1/enroll` `{space, device, unlock_key, factor}` | the device, with header `x-haystash-enroll: <token>` | Keep a factor for `(space, device)`. First enrolment wins (`exists` after). A service without an enrolment token refuses every enrolment (`unauthorised`). |
| `POST /gate/v1/factor` `{proof}` | the enrolled device or kit | `{factor}`: the factor sealed to the proof's reply key (base64url). Gate: unless frozen; a kit's release is recorded in the announcement list. Escrow: only between the end of an announcement's delay and 7 days after it (`waiting` with `release_at_ms` before; `waiting` "expired" after: announce again). |
| `POST /gate/v1/announce` `{proof}` | a kit holder | Starts the wait (once; announcing again does not restart it until the earlier one has expired). `{release_at_ms}`. |
| `GET /gate/v1/announcements/{space}` | public | `[{space, device, at_ms, release_at_ms}]`, unexpired only. Member devices show the escrow's as `recovery-announced` and the gate's (kits opened there) as `recovery-used` warnings. |
| `POST /gate/v1/freeze` `{space, device?}` | platform admin (header `x-haystash-admin`; route disabled if no admin token) | Freeze one device, or the whole space (`device` absent), including its kits at the gate. Gate mode only. |
| `POST /gate/v1/unfreeze` `{space, device?}` | platform admin | Undo. |

`GateService::freeze` / `unfreeze` / `announcements` are also plain Rust calls for a platform
backend that embeds the service.

## Cold-tier desk (`GrantDesk::router`, platform side)

| Route | Who | What |
|---|---|---|
| `POST /cold/v1/grant` `{space, member_key, proof}` | a device | `proof`: `cold-grant-request` claim `{space, at_ms}` signed by `member_key`, within 5 minutes. The key must be an active device of the space on its relays. `{grant}`: a coordinator `billing-grant` naming that key. |
| `POST /cold/v1/index` `{space, blind_id}` | a device, after a submit | Recorded once the coordinator lets the platform's key locate it and its manifest names this space. |
| `GET /cold/v1/index/{space}` | a restoring device or kit | `[blind_id]`. |

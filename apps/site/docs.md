<!-- Generated from apps/site/docs.html by scripts/agent-docs.mjs. Edit the HTML, then rerun it. -->

# Docs

> How to build on Haystash, an encrypted, local-first database network: quickstart, concepts, JavaScript, Rust and HTTP APIs, running a node, and the security model.

Haystash is an encrypted, local-first database network. Apps keep working data on the device. The SDK encrypts and signs every change there, then writes it to independent storage nodes that hold only ciphertext. This page covers using it from an app, how it works, and running a node. The formal design, with its assumptions and proofs, is in `docs/DESIGN.md` in the repository.

**Using an AI agent?** Point it at [/llms.txt](/llms.txt). Everything here is also plain Markdown in one file: these docs at [/docs.md](/docs.md), and the demos with their sign-in details at [/demos.md](/demos.md).

## Quickstart

The quickest way to start is a **vault**: local-first data with no backend and no accounts. The [todo example](/todo/) is a complete vault app in about 150 lines (`apps/todo/todo.js`).

### In the browser

The browser SDK is the Rust SDK compiled to WebAssembly. Serve `packages/haystash-js/` and import it:

```
import { boot, openVault } from '/sdk/haystash.js';

await boot();                                   // load the WebAssembly module once
const registry = await (await fetch('/api/config')).json().then(c => c.registry);

const vault = await openVault(registry);        // a new vault...
const code = await vault.code();                // ...show this code to the user once
// later, or on another device:
const same = await openVault(registry, code);

await vault.write('todos', [
  { col: 'items', doc: 'a1', set: { title: 'Buy milk', done: false } },
]);
await vault.sync('todos');                      // push the outbox, pull what's new
console.log(await vault.list('todos', 'items'));
// [{ id: 'a1', title: 'Buy milk', done: false, _ver: …, _by: … }]
```

The **registry** is the list of storage nodes and their public keys: `{ nodes: [{ url, key }], replicas, epoch_seed }`. The SDK checks each node’s receipts against the key pinned there, so a proxy or DNS hijack can’t impersonate a node. Hard-code the registry in your app or serve it from your own origin.

### From Rust

```
use haystash_sdk::{Network, Vault, transport::native::Native};
use haystash_core::DocChange;
use serde_json::json;
use std::time::Duration;

let net = Network::from_registry(&registry, Native::new(Duration::from_secs(10)))?;
let mut vault = Vault::create(net);              // or Vault::open(net, &code)?
vault.write("todos", vec![DocChange::set("items", "a1",
    [("title".into(), json!("Buy milk")), ("done".into(), json!(false))])])?;
let (push, pull) = vault.sync("todos").await;
assert!(push.durable >= 1);
```

Add `haystash-sdk = { path = "crates/sdk", features = ["native"] }` to your `Cargo.toml`. Native apps call the same protocol code as the browser.

### From the terminal

`apps/todo-cli` is the todo example as a native app, in about 200 lines. It uses the same vault format as the browser app, so one code opens the same list in both:

```
cargo build --release -p haystash-todo
haystash-todo --network https://your-app.example new            # prints a new list's code
haystash-todo --network https://your-app.example --code CODE add Buy milk
haystash-todo --network https://your-app.example --code CODE watch   # live updates from other devices
```

## Run the network locally

```
./scripts/dev.sh        # builds everything, starts 5 nodes, a Key Gate and the demo
# http://localhost:7300/           this site
# http://localhost:7300/todo/      the todo example
# http://localhost:7300/casefile/  a demo SaaS with accounts and teams
```

The [demos page](/demos) lists Casefile’s demo accounts and what to try in each app.

State lives in `.haystash/`; delete it to start over. `./scripts/test-all.sh` runs the unit, property and browser end-to-end tests; `cargo run --release -p haystash-stress` runs the load and chaos suite.

## Use a hosted network

An app server started with `casefile --network network.json` doesn't run nodes of its own. It serves the registry of a real network, and browsers talk to those nodes directly over HTTPS. `deploy/digitalocean/` creates such a network: 4 nodes in two New York datacenters plus an app server, about $114 a month, with TLS, hardened services and firewalls.

```
./deploy/digitalocean/up.sh        # create or update (rolling restart, one node at a time)
./deploy/digitalocean/loadtest.sh  # stress-test it from a temporary in-metro load generator
./deploy/digitalocean/down.sh      # delete it
```

The [network status page](/network) polls every node's public `/v1/health` and `/v1/stats` from your browser, so you can watch writes arrive as you use the apps.

## Streams and ops

All data lives in **streams**. A stream is a set of **ops**, and its identity is its own keypair: the stream id is a hash of its public key. Every op is a *claim*, a signed envelope holding the encrypted change:

```
{ "kind": "op", "signer": "<stream key id>", "body": "<base64: ciphertext, padded>", "sig": "<Ed25519 + ML-DSA-65>" }
```

Two rules give the security properties:

- **Nodes** store an op if and only if it carries a valid signature by the stream’s key. A node can’t forge ops, and neither can a peer that gossips to it.
- **Readers** apply an op only if, in addition, it decrypts and authenticates under the stream’s content key, which nodes never have.

Whoever has a stream’s keys can write to it. Sharing a stream means sealing its keys to a recipient’s public key. Removing someone means rotating to a new stream and re-sharing it with everyone who remains.

## Documents and merges

The SDK includes a document store on top of streams: **collections** of JSON documents addressed by `(collection, doc id)`. A change sets some fields or deletes a document:

```
{ col: 'items', doc: 'a1', set: { done: true } }   // set fields
{ col: 'items', doc: 'a1', del: true }             // delete
```

Each field is a last-writer-wins register ordered by a hybrid logical clock. Two devices that edit different fields offline both keep their edits. Two devices that edit the same field converge to the same value everywhere. Ops can arrive in any order, any number of times. Long streams compact into a snapshot, so a new device downloads a single op instead of the full history.

Streams don’t require this model. An op body is just bytes, so you can store a log, a different CRDT or files (large ones are erasure-coded across nodes).

## Vaults or accounts

|  | Vault | Accounts |
| --- | --- | --- |
| Backend | None | Your platform runs a Key Gate (`crates/gate`) |
| Sign-in | One code, typed once per device | Email and password, device approval, recovery code |
| Sharing | Anyone with the code | Spaces, members, roles, revocation by rotation |
| Admin | None | Policies, offboarding, time-limited support grants, a user-visible access log |
| Example | [Todo](/demos#todo) | [Casefile](/demos#casefile), with an admin console |

With accounts, each user’s root key is stored only in wrapped form, and each wrap needs two factors held by different parties: a device secret plus the gate’s secret, a recovery code plus the gate’s recovery secret, or a recovery code plus the user’s password (the escape hatch, which works even if the platform is gone). The gate decides *whether* to unlock, but it never holds enough to unlock on its own. Public keys are published through a key-transparency log that the nodes cosign, so the platform can’t hand out a fake key for a user.

**Lost or wiped devices.** Data is on the nodes as well as the device, so a lost device loses only edits it never synced. To get back in, the user needs one of: another signed-in device (it approves the new one), or the recovery code and password (enroll a new device, or use the escape hatch if the platform is gone). The password alone isn’t enough, and the platform can’t reset access, because it never holds the keys. A user who loses the recovery code but still has a device should replace it right away (`replaceRecoveryCode`): the old code then stops working, with the gate and on the nodes.

## Replication and quorum

Each stream is placed on **3 nodes**, chosen by rendezvous hashing of the stream id over the network’s registry. Every client and node computes the same answer, and there is no directory to consult. A write goes to all 3 in parallel and counts as **durable when 2 return signed receipts**. The third catches up by gossip, and nodes pull missing ops from each other continuously.

- **One node down:** writes still reach 2. A node that comes back pulls what it missed.
- **Two nodes down:** the write stays in the device’s outbox and is retried. It is never lost, and the app keeps working locally.
- **A node that lies:** a receipt is a signed promise. If the node later can’t produce the op, or signs a statement saying it doesn’t hold it, the two signatures are evidence that anyone can check (`audit::check_evidence`). Clients audit nodes at random.
- **Reads** pull from every placement node and take the union. Since each op is signed, a node can withhold data but can’t alter it, and one honest node is enough.

Nodes batch their commits: many concurrent writes share one fsync and one Merkle-root signature. Each client receives an inclusion proof for its own op. Latency under load therefore stays flat while throughput grows.

## Regions and latency

A durable write takes one round trip to the **second-closest** of a stream’s 3 nodes, plus the node’s commit. To keep writes under 200 ms, a network runs a node set per region, and a stream is placed within its home region. On the live network (two New York datacenters), durable-write p99 is 28 ms under sustained load. If a stream’s 3 replicas sit on 3 continents, its latency is set by physics (about 230 ms p99 in the simulation), so cross-region copies are better used as archives (erasure-coded shards) than as part of the write quorum.

Local reads and writes never wait on the network: the device applies the change first, and the UI updates at 0 ms.

## JavaScript API

`packages/haystash-js/haystash.js` wraps the WebAssembly build. It contains no cryptography and makes no protocol decisions: it supplies `fetch`, a timer, WebSocket pings and encrypted local storage.

### `openVault(registry, code?)`

| Method | What it does |
| --- | --- |
| `code()` | The vault code (160 bits, grouped for typing). |
| `write(stream, changes)` | Apply locally and queue. Doesn’t touch the network. |
| `sync(stream)` | Push the outbox and pull new ops. Returns `{ durable, pending, applied, nodes_ok }`. |
| `list(stream, col)` | Documents in a collection, each with `id`, `_ver` and `_by`. |
| `pending(stream)` | Ops not yet durable. |
| `exportState(stream)` / `importState(stream, s)` | Persist the replica on the device. The state holds ciphertext and the outbox only. |
| `subscribe(stream, fn)` | Calls `fn` when any node sees a change. Pings carry no content; call `sync` to fetch the change. |
| `serverView(stream)` | The raw ops a storage node holds, useful for showing users what “encrypted” means. |
| `state.offline` | Set to `true` to simulate losing the network. |

### `new Haystash(config)`

The account client used by Casefile: `signup`, `signIn`, `recover`, `replaceRecoveryCode`, `requestApproval`, `approveDevice`, `createSpace`, `addMember`, `removeMembers`, `write`, `list`, `sync`, `grant`, `accessLog`, `lookup` and `escape`. `devices` stores this device’s credentials encrypted under a non-extractable WebCrypto key, optionally locked with a passkey (WebAuthn PRF).

## Rust API

| Item | What it is |
| --- | --- |
| `haystash_core` | The trusted core: crypto, claims, stream rules, custody, key transparency, receipts and evidence, erasure coding, placement, documents. No I/O. |
| `haystash_sdk::Network` | Placement, quorum push, pull, audits and key-log witnesses over any `Transport`. |
| `haystash_sdk::Vault` | `create`, `open`, `code`, `write`, `sync`, `export`, `import`, `stream`. |
| `haystash_sdk::Session` | Accounts: `signup`, `sign_in`, `recover`, `replace_recovery_code`, devices, spaces, members, sharing, rotation, grants, access log, KT lookups. |
| `haystash_sdk::Escaped` | Unlock with recovery code and password directly from the nodes, without the platform. |

## Node HTTP API

| Endpoint | What it does |
| --- | --- |
| `POST /v1/streams/:sid/ops` | Write ops. Each must be signed by the stream key. Returns receipt proofs. |
| `GET /v1/streams/:sid/ops?since=` or `?tail=N` | Read ops from a cursor, or just the newest N. Needs a read claim signed by the stream key in `x-haystash-auth`. |
| `GET /v1/streams/:sid/head` | Op count and digest, for convergence checks. |
| `GET /v1/streams/:sid/has/:op` | A signed storage statement: the node holds the op, or names the snapshot that compacted it. |
| `POST/GET /v1/streams/:sid/shards` | Erasure-coded archive shards. |
| `GET /v1/subscribe` | WebSocket. Send read claims, receive content-free change pings. |
| `POST /v1/witness` | Cosign a key-transparency tree head if it is consistent with the last one. |
| `GET /v1/health`, `/v1/stats` | Node id, public key and counters. |

## Running a node

```
cargo build --release -p haystash-node
./target/release/haystash-node --name n1 --data ./n1 --listen 0.0.0.0:7401 \
  --registry "<id1>,<id2>,<id3>,…" --replicas 3 --epoch-seed "<network seed>" \
  --peers https://n2.example,https://n3.example --cluster-token "$TOKEN" \
  --tls-cert cert.pem --tls-key key.pem --rate 200 --max-stream-mb 512
```

1. Start the node once and read its id and public key from `GET /v1/health`. The signing key is generated in the data directory, so back that directory up as if it were a private key.
2. Add the id to the network registry. Every node and client uses the same list, because placement is computed from it.
3. Restart the node with the full `--registry`. It stores only the streams placed on it and gossips with its peers.

Every flag can also be set as an environment variable (`HAYSTASH_REGISTRY`, `HAYSTASH_PEERS`, …). `deploy/docker-compose.yml` runs a 3-node network, and `docs/OPERATORS.md` covers TLS, backups, quotas and what an operator can and can’t see.

Today the registry is static configuration. In the planned open network, nodes join by posting a USDC bond, and the evidence above (a receipt plus a contradicting statement) is enough to slash that bond. See the project plan.

## Security model

| A node, or someone who breaches one, sees | It never learns |
| --- | --- |
| Random-looking stream ids | Which user, app or company a stream belongs to |
| When ops were written and read | Their content, field names or document ids |
| Sizes, padded to fixed buckets | Any key that decrypts anything |

The guarantees rest on stated assumptions. AES-256-GCM is secure. SHA-256 is collision-resistant. At least one of Ed25519 and ML-DSA-65 is unforgeable, and at least one of X25519 and ML-KEM-768 is secure. Secrets stay on the device that made them. A majority of nodes is honest, which matters for availability only, never for secrecy. All primitives come from audited libraries (RustCrypto, dalek, libcrux). In the Rust core, secret key types can’t be serialized, so a key can leave a device only sealed or wrapped, and the compiler enforces it.

The custody, sharing and key-transparency protocols are modelled in ProVerif (`docs/proofs/haystash.pv`). The checker proves secrecy and authentication for each, and negative controls show it finds the attack whenever a defence is removed. `docs/THREAT_MODEL.md` lists what is out of scope, such as a compromised device or traffic analysis beyond padding.

## Limits and FAQ

### Can I query it with SQL?

Not on the nodes: they can’t read the data. Queries run on the device over decrypted documents, which is the local-first model. For server-side processing, grant a service time-limited access to specific streams. The grant is shown in the user’s access log.

### What if a user loses every device?

With accounts, they use their recovery code. With a vault, the code is the only key: lose it and the data is unrecoverable by design.

### How big can a stream be?

Nodes enforce a per-stream quota (512 MB by default, set with `--max-stream-mb`) and a 32 MB request limit. Compaction keeps the op count small. Ops are padded to size buckets, so keep them small; put large blobs in erasure-coded archives.

### Is there a token?

No. The roadmap uses USDC bonds for node operators, and the platform pays storage fees, so end users never touch crypto.

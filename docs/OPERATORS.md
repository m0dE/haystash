# Running a Haystash node

A Haystash node stores and relays signed ciphertext. It verifies every op against its stream key,
stores it in SQLite, returns a signed receipt, serves reads to clients that prove they hold the
stream key, pushes content-free change notifications over WebSocket, and replicates with its
peers. It never holds key material and never sees plaintext.

> Haystash is pre-1.0 and **not yet independently audited** (see [`SECURITY.md`](../SECURITY.md)).
> Today nodes are run by the project and by platforms self-hosting their own; there is no open
> operator network yet (see [Roadmap](#roadmap-permissionless-participation)).

## Quick start

For a complete, scripted deployment (4 nodes and an app server on DigitalOcean, with TLS,
hardened services, firewalls, monitoring and rolling updates), see
[`deploy/digitalocean/`](../deploy/digitalocean/README.md). The steps below are the manual
version for one node.

### Binary

```bash
cargo build --release -p haystash-node
./target/release/haystash-node \
  --name n1 \
  --data /var/lib/haystash-node \
  --listen 0.0.0.0:7401 \
  --peers https://n2.example.org,https://n3.example.org \
  --cluster-token "$HAYSTASH_CLUSTER_TOKEN"
```

### Docker

```bash
docker build -f Dockerfile.node -t haystash-node .
docker run -d --name haystash-node \
  -v haystash-node:/data -p 7401:7401 \
  -e HAYSTASH_NAME=n1 \
  -e HAYSTASH_PEERS=https://n2.example.org,https://n3.example.org \
  -e HAYSTASH_CLUSTER_TOKEN="$HAYSTASH_CLUSTER_TOKEN" \
  haystash-node
```

The image runs as an unprivileged user, stores everything in the `/data` volume and listens
on port 7401. To try a local three-node cluster:

```bash
export HAYSTASH_CLUSTER_TOKEN="$(openssl rand -hex 32)"
docker compose -f deploy/docker-compose.yml up --build
```

## Configuration

Every flag can also be set as an environment variable named `HAYSTASH_<FLAG>` (upper case, dashes
become underscores). A flag on the command line takes precedence over the variable.

| Flag | Env var | Default | Meaning |
|---|---|---|---|
| `--name` | `HAYSTASH_NAME` | `node` | Human-readable name, shown in logs and `/v1/health`. |
| `--data` | `HAYSTASH_DATA` | `./haystash-node` | Data directory (see below). Fixed to `/data` in the Docker image. |
| `--listen` | `HAYSTASH_LISTEN` | `127.0.0.1:7401` | Address and port to listen on. Fixed to `0.0.0.0:7401` in the Docker image. |
| `--peers` | `HAYSTASH_PEERS` | none | Comma-separated base URLs of peer nodes to replicate from. |
| `--cluster-token` | `HAYSTASH_CLUSTER_TOKEN` | none | Shared secret for the peer replication feed. Required on every node of a cluster. |
| `--tls-cert`, `--tls-key` | `HAYSTASH_TLS_CERT`, `HAYSTASH_TLS_KEY` | none | PEM certificate chain and private key for built-in TLS (rustls, TLS 1.3/1.2). |
| `--registry` | `HAYSTASH_REGISTRY` | none | Comma-separated key ids of **every** node in the network, this one included. Placement is a pure function of this list; it is configuration, never discovered. Empty = hold every stream. |
| `--replicas` | `HAYSTASH_REPLICAS` | all | How many nodes hold each stream. With 3, each stream survives the loss of any one of its nodes. |
| `--epoch-seed` | `HAYSTASH_EPOCH_SEED` | empty | Placement seed shared by the whole network (Phase 3: an on-chain randomness beacon). |
| `--rate` | `HAYSTASH_RATE` | 100 | Requests per second per client IP (burst 3×). Peers with the cluster token are exempt. |
| `--max-stream-mb` | `HAYSTASH_MAX_STREAM_MB` | 512 | Ciphertext quota per stream. |
| `--trust-forwarded` | — | off | Take the client IP from `x-forwarded-for` (only behind your own proxy, and make the proxy overwrite the header: see `deploy/digitalocean/remote/node-setup.sh`). |
| `--rate-exempt` | `HAYSTASH_RATE_EXEMPT` | none | Comma-separated client IPs the per-IP rate limit doesn't apply to (your own app servers or load generators). Every verification rule and quota still applies. |

Logging uses `RUST_LOG` (default `info`).

Use a long random cluster token (for example `openssl rand -hex 32`) and the same value on
every node of the cluster. Rotate it when an operator leaves. Replicated ops are ciphertext
and are re-verified on arrival, so the token is not what protects user data; it keeps
strangers from bulk-downloading a node's ciphertext.

## Endpoints

| Path | Purpose | Exposure |
|---|---|---|
| `POST/GET /v1/streams/:sid/ops` | Write ops (signed by the stream key); read ops (signed read request) | Public |
| `GET /v1/streams/:sid/head` | Stream head (signed read request) | Public |
| `GET /v1/subscribe` | WebSocket change notifications | Public |
| `GET /v1/replicate` | Peer replication feed (needs `x-cluster-token`) | Peers only |
| `GET /v1/health` | Liveness, node id, uptime | Public or monitoring |
| `GET /v1/stats`, `GET /metrics` | Counters and store statistics: JSON on `/v1/stats`, Prometheus text format on `/metrics`. Content-free counts only; store totals are cached for 5 s, so polling is cheap. | Public (the network status page reads it) or monitoring |

## Data directory

Everything lives in one directory:

- `node.db` (plus `node.db-wal` and `node.db-shm`): a SQLite database in WAL mode holding the
  stored ops **and the node's signing key seed**. The signing key is the node's identity: its
  public key is the node id, and it signs every receipt.

Protect the directory like a private key. Anyone who copies `node.db` can sign receipts in
your node's name. Losing it gives the node a new identity.

The database carries a schema version. A build that needs a different on-disk format refuses
to start on an old directory and says so (`node database is schema vN, this build needs vM`),
instead of serving errors. Read the release notes before upgrading across a schema change.

## Backups

Your node is one replica among several; peers re-send anything it is missing through gossip.
Backups are still worth having, mainly to keep the node's identity.

- Take consistent copies with SQLite's online backup, for example
  `sqlite3 /var/lib/haystash-node/node.db ".backup /backups/node-$(date +%F).db"`, or stop the
  node and copy the directory. Don't copy `node.db` alone while the node is running.
- After restoring an old backup, the node may lack ops it has already given receipts for.
  Keep its peers configured so gossip refills it before it serves reads; a node that signs
  receipts and then denies holding those ops produces evidence of misbehavior.
- Encrypt backups at rest; they contain the node's signing key.

## TLS

Nodes must be reached over TLS in any real deployment. Two options:

1. **Terminate TLS in front of the node** with a reverse proxy or load balancer (Caddy, nginx,
   HAProxy, a cloud load balancer). Keep the node listening on `127.0.0.1` or a private
   network, and make sure the proxy forwards WebSocket upgrades for `/v1/subscribe`.
2. **Built-in TLS** with `--tls-cert` and `--tls-key`. Earlier builds lacked these flags; until your
   build lists them in `haystash-node --help`, use option 1.

Peers in `--peers` should use `https://` URLs when they cross untrusted networks.

## Abuse limits

Per-IP rate limits and storage quotas on nodes (and on the Key Gate) are part of the current
design work. Until your build exposes them, apply connection and request-rate limits at your
proxy, and monitor disk use. Nodes already cap request bodies at 16 MiB, ops per push at 1,000,
and ciphertext per op at 4 MiB.

## What operators can and cannot see

| You **can** see | You **cannot** see |
|---|---|
| Ciphertext and its padded size bucket | Plaintext, field names, record ids |
| Stream ids (hashes of stream public keys) | Which user, app, company or workspace a stream belongs to |
| Op ids and op version strings (timestamp plus a short writer tag) | Who authored an op (authorship is inside the ciphertext) |
| When streams are written and read, and how often | Any key that decrypts anything |
| Client IP addresses (until an Oblivious HTTP relay exists) | |

You also **cannot** change what you store without being caught: ops are signed and
content-addressed, so clients and peers reject anything edited or forged. See
[`THREAT_MODEL.md`](THREAT_MODEL.md) for the full analysis, including the metadata a node does
learn.

## Sizing

The node is a single binary with one SQLite database. Rough guidance:

- **CPU:** dominated by signature verification on writes and by TLS. A few cores handle
  substantial write traffic; add cores for heavy write load or many TLS connections.
- **Memory:** modest. Grows with the number of open WebSocket subscriptions and the size of
  in-flight requests.
- **Disk:** the stored ciphertext, padded to size buckets (256 B minimum per op), plus SQLite
  overhead. Compaction replaces covered ops with a snapshot, so streams that compact regularly
  stay small. Use SSDs; write latency follows fsync latency.
- **Network:** each write arrives once from the client and is replicated to and from peers;
  every read and realtime notification is egress.

Measure on your own hardware: `cargo run --release -p haystash-stress` runs a load and chaos suite
against a local cluster and writes a report.

## Regions and latency

A write is durable when 2 of the stream's 3 nodes return receipts, so its latency is one round
trip to the **second-closest** of those nodes plus that node's commit. The node itself adds
little: it group-commits concurrent writes (one transaction, one fsync, one post-quantum
signature per batch), checkpoints its WAL in the background, and caps signature work at twice
the core count so a burst queues instead of thrashing.

To keep writes under ~200 ms everywhere:

- Run a **node set per region** (at least 3 operators in different facilities) and place each
  stream within its users' home region. The stress suite's simulated same-metro p99 is under
  50 ms.
- Use **erasure-coded archives** for cross-region durability. They aren't part of the write
  quorum, so distance doesn't add latency.
- Placing one stream's 3 replicas on 3 continents works, but costs about 230 ms p99 in
  simulation. That is speed-of-light physics, not node overhead.

Clients never wait on the network for local reads and writes; this budget applies only to
durability.

## Roadmap: permissionless participation

The network opens up in stages (see the project plan):

1. **Now:** the project and self-hosting platforms run nodes.
2. **Phase 2:** a set of independent, vetted operators, with placement rules for operator,
   network and region diversity, off-chain storage audits and reputation scores.
3. **Phase 3:** open participation, with bonds posted **in USDC first** (no native token
   required) through a coordination program on Solana.

Principles that won't change:

- **Bonds are only slashed for provable faults:** a signed receipt contradicted by the same
  node's signed statement, or a failed storage proof.
- **Downtime and slowness are not provable** (node or network?), so they affect **reputation,
  rewards and assignments**, never the bond.
- **Placement isn't the operator's choice:** streams are assigned by rendezvous hashing
  (verifiable randomness later), so operators can't pick whose data they hold.
- **Nodes never hold key material.**

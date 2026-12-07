# Hosted network on DigitalOcean

> **The earlier design.** This deploys the local-first storage network, not Haystash DB. The app
> server (Casefile) and the load test (`haystash-stress`) it builds were removed in December
> 2026, so `up.sh` and `loadtest.sh` no longer work as written. The node scripts are kept until
> the network's future is decided.

Four storage nodes and one app server, created and updated by scripts. Everything is named
`data-*` and tagged `haystash-network`, so nothing else in the account is touched.

| Droplet | Size | Region | Monthly |
|---|---|---|---|
| `haystash-node-1` … `haystash-node-4` | 2 vCPU, 4 GB | nyc1, nyc3, nyc1, nyc3 | 4 × $24 |
| `haystash-app` (site, docs, network status, todo, Casefile + Key Gate) | 2 vCPU, 2 GB | nyc3 | $18 |
| `haystash-loadgen` (only while `loadtest.sh` runs, billed hourly) | 4 vCPU, 8 GB | nyc3 | about $0.07/h |
| **Total while idle** | | | **$114** |

The nodes sit in one metro area but two datacenters. A write needs 2 of a stream's 3 nodes, so
it costs one in-metro round trip, and losing a whole datacenter still leaves data available
(see "Regions and latency" in `docs/OPERATORS.md`).

## Scripts

```bash
./deploy/digitalocean/up.sh        # create or update everything (rolling restart, one node at a time)
./deploy/digitalocean/status.sh    # droplets, monthly cost, live node stats
./deploy/digitalocean/loadtest.sh  # stress-test from a temporary in-metro load generator → docs/STRESS_REPORT_HOSTED.md
./deploy/digitalocean/down.sh      # delete everything (asks first)
```

They need an authenticated `doctl`, `cargo` and `jq`. Secrets and generated files live in
`deploy/digitalocean/.state/`, which is not committed:
- two SSH keys (below)
- the cluster token and the placement seed
- the Casefile demo password
- `network.json`: the public registry, also copied to `deploy/digitalocean/network.json`

## What runs where

- **Node:**
  - `haystash-node` runs as an unprivileged `data` user under a hardened systemd unit, listening
    on 127.0.0.1 only.
  - Caddy terminates TLS (Let's Encrypt, using `<ip>.sslip.io` names) and overwrites
    `X-Forwarded-For` with the real client address, so the per-IP rate limit can't be spoofed.
  - Nodes gossip with each other over HTTPS using a shared cluster token.
- **App server:**
  - `casefile --network network.json` runs against the hosted nodes. It doesn't start its own,
    and it has no access to the nodes: no SSH keys, no special API.
  - Browsers talk to the nodes directly.
  - The homepage, docs, demos, network status page, todo example and Casefile's user app (with
    its shared demo accounts, listed on `/demos`) are public. Casefile's admin console and
    demo-control API are behind HTTP basic auth: user `demo`, password in
    `.state/demo_password`.
- **Firewalls:** a DigitalOcean cloud firewall plus `ufw` on each droplet allow inbound 22, 80
  and 443 only.

## Two SSH keys

- **`deploy_ed25519`** gives full root access. Only `up.sh` and `down.sh` use it.
- **`control_ed25519`** is what the stress suite uses. In `authorized_keys` it is bound to a
  forced command (`remote/haystash-node-ctl`), so it can only do three things:
  - `stop`: a SIGKILL crash, which systemd restarts a second later
  - `start`
  - `scan <patterns>`: grep the node's data directory for plaintext

  It can't open a shell or read files.

## Trust model of this deployment

All four nodes are run by one operator, the account owner. That demonstrates that the software
works on real machines over the real internet. It does not demonstrate independence between
operators, which comes from different people running the nodes (planned for a later phase). The
protocol already treats every node as untrusted: clients verify every receipt against the keys
pinned in `network.json`.

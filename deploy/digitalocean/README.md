# Hosted network on DigitalOcean

> **The earlier design.** This deploys the local-first storage network, not Haystash DB
> (haystash.com). Until December 2026 it also ran an app server with the Casefile and Todo demos,
> and a load generator for the stress suite; those were removed with the demos. What is left
> deploys the storage nodes only.

Four storage nodes, created and updated by scripts. Everything is named
`data-*` and tagged `haystash-network`, so nothing else in the account is touched.

| Droplet | Size | Region | Monthly |
|---|---|---|---|
| `haystash-node-1` … `haystash-node-4` | 2 vCPU, 4 GB | nyc1, nyc3, nyc1, nyc3 | 4 × $24 |
| **Total** | | | **$96** |

The nodes sit in one metro area but two datacenters. A write needs 2 of a stream's 3 nodes, so
it costs one in-metro round trip, and losing a whole datacenter still leaves data available
(see "Regions and latency" in `docs/OPERATORS.md`).

## Scripts

```bash
./deploy/digitalocean/up.sh        # create or update the nodes (rolling restart, one node at a time)
./deploy/digitalocean/status.sh    # droplets, monthly cost, live node stats
./deploy/digitalocean/down.sh      # delete everything (asks first), including droplets left from the old app server
```

They need an authenticated `doctl`, `cargo` and `jq`. Secrets and generated files live in
`deploy/digitalocean/.state/`, which is not committed:
- two SSH keys (below)
- the cluster token and the placement seed
- `network.json`: the public registry, also copied to `deploy/digitalocean/network.json`

## What runs where

- **Node:**
  - `haystash-node` runs as an unprivileged `data` user under a hardened systemd unit, listening
    on 127.0.0.1 only.
  - Caddy terminates TLS (Let's Encrypt, using `<ip>.sslip.io` names) and overwrites
    `X-Forwarded-For` with the real client address, so the per-IP rate limit can't be spoofed.
  - Nodes gossip with each other over HTTPS using a shared cluster token.
- **Clients** talk to the nodes directly, using `network.json`.
- **Firewalls:** a DigitalOcean cloud firewall plus `ufw` on each droplet allow inbound 22, 80
  and 443 only.

## Two SSH keys

- **`deploy_ed25519`** gives full root access. Only `up.sh` and `down.sh` use it.
- **`control_ed25519`** is for crash and breach checks (the removed stress suite used it). In
  `authorized_keys` it is bound to a forced command (`remote/haystash-node-ctl`), so it can only
  do three things:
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

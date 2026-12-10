# Contributing to Haystash

Thanks for helping. This project handles other people's private data, so the bar for
security-sensitive changes is high. Please read this page before opening a pull request.

**Found a vulnerability?** Don't open an issue. Follow [`SECURITY.md`](SECURITY.md).

## Development setup

You need Rust (stable) and `curl`:

```bash
rustup toolchain install stable
rustup component add rustfmt clippy
```

Node.js is needed only to refresh the website's Markdown copy (`node scripts/agent-docs.mjs`).

## Repository layout

| Path | What it is |
|---|---|
| `crates/core` (`haystash-core`) | The cryptography, no I/O: keys, encryption, signatures, signed claims, two-factor key wrapping, sealed local records. Optional post-quantum TLS helpers (`src/tls.rs`, feature `tls`). |
| `crates/space`, `crates/pieces`, `crates/ledger`, `crates/sim` | Libraries: spaces and sync rules; pieces, placement and audits; bookkeeping in dollars; the durability simulator. |
| `crates/relay`, `crates/node`, `crates/coordinator`, `crates/device` | The servers and the member device. Each has an `API.md` and a `test_util` module that starts it in-process; the relay, node and coordinator also ship a typed `client` module. |
| `crates/devnet`, `crates/demo-pms` | The end-to-end tests and local launcher (`haystash-devnet`), and the hotel software example (`haystash-demo-pms`). |
| the hosted service (`haystash-cloud`) | The website's server; the name is historical. Private, not in the public repository. |
| `apps/site` | The website. After editing `network.html`, run `node scripts/agent-docs.mjs` to refresh its Markdown copy (`network.md`) for AI agents (CI checks this). |
| `scripts/` | `net-dev.sh` (run the network and the hotel example locally; `--smoke` checks one booking end to end), `agent-docs.mjs` (the website's Markdown copy), `pq-tls-check.py` (does a server offer post-quantum TLS). |
| `docs/` | The network docs (`docs/network/`) and the algorithm list (`QUANTUM.md`). |

## Running

```bash
scripts/net-dev.sh
```

This starts two relays, a coordinator, storage nodes, the hotel example's platform on port 7750
and two front desks at <http://127.0.0.1:7761> and <http://127.0.0.1:7762>. See
[`docs/network/README.md`](docs/network/README.md#run-it-locally).

## Tests

Every test runs on one machine without the internet:

```bash
cargo test -p haystash-core            # or -space, -pieces, -relay, -node, -coordinator, -device, -ledger, -sim
cargo test -p haystash-devnet          # end-to-end, every part together
cargo test -p haystash-demo-pms        # the hotel example
scripts/net-dev.sh --smoke             # start everything, one booking end to end, PASS or FAIL
cargo run -p haystash-sim -- report    # the durability scenarios (about a minute)
```

Every behavior change needs a test. Security fixes need a test that fails without the fix.
Run one crate at a time while working; the shared build is large.

## Rules for cryptography and protocol changes

These apply to anything in `crates/core`, and to anything in the other crates that touches keys,
signatures, encryption, authentication or wire formats.

1. **No custom primitives.** Use well-reviewed libraries (RustCrypto, `ed25519-dalek`,
   `x25519-dalek`, and the ML-KEM / ML-DSA implementations the workspace has adopted). Don't implement
   ciphers, signature schemes, KDFs or constant-time comparisons yourself. Adding a new crypto
   dependency needs a justification in the pull request.
2. **Every wire-format change needs test vectors and a version bump.** This covers changes,
   inbox deliveries, AAD and signing transcripts, receipts, manifests, wrapped keys, sealed
   boxes and anything else that is signed, encrypted or stored. Bump the relevant version
   constant or domain-separation label (for example `DELIVERY_V`, `haystash-claim:v3`), add
   fixed test vectors, and say in the pull request how old data is handled.
3. **Domain-separate everything.** New signatures and derived keys get their own transcript
   label or HKDF info string.
4. **Security-sensitive pull requests need two approving reviewers**, at least one of them a
   maintainer familiar with the affected component. Label them `security-sensitive`.
5. **Update the threat model in [`docs/network/SECURITY.md`](docs/network/SECURITY.md)** when a
   change alters what a relay, node, coordinator, platform or sender can see or do.
6. **Never log secrets** (keys, gate secrets, recovery codes, passwords, tokens, plaintext).
7. **Network crates use `haystash-core` for all cryptography**: keys, sealing, signatures and
   claims go through `crypto`, `claim`, `custody` and `encoding`; no network crate adds a
   primitive. (Plain SHA-256 for the ledger's commitments is the one direct use of `sha2`.)
   Network crates store state in SQLite (`rusqlite`, bundled) and plain files.

## Code style

Before pushing:

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
```

CI runs both and fails on any difference or warning. Keep the core sans-IO: no networking,
filesystem or threads in `haystash-core`.

## Pull requests

- Keep each pull request focused on one change. Explain what and why, and how you tested it.
- If you change an on-disk format, bump the schema version so old data directories are refused
  with a clear message.
- Don't commit `target/` or `.net-dev/`.

## Developer Certificate of Origin (DCO)

All commits must be signed off under the [Developer Certificate of Origin](https://developercertificate.org/).
By signing off you certify that you wrote the change or have the right to submit it under the
project's license (Apache-2.0). Add the sign-off with `-s`:

```bash
git commit -s -m "relay: refuse a change from a removed device"
```

This appends a line like `Signed-off-by: Your Name <you@example.com>`, which must match the
commit author. To fix earlier commits on your branch: `git rebase --signoff main`.

## License

By contributing, you agree that your contributions are licensed under the Apache License 2.0
(see [`LICENSE`](LICENSE)).

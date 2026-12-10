# Contributing to Haystash

Thanks for helping. This project handles other people's private data, so the bar for
security-sensitive changes is high. Please read this page before opening a pull request.

**Found a vulnerability?** Don't open an issue. Follow [`SECURITY.md`](SECURITY.md).

## Development setup

You need Rust (stable) and, for the browser bindings, the WebAssembly target and
`wasm-bindgen-cli` at the exact version the `haystash-db-wasm` crate pins:

```bash
rustup toolchain install stable
rustup component add rustfmt clippy
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.100
```

For Haystash DB: Node.js 22 and Postgres 15 or later (the helper scripts use its `initdb`,
`pg_ctl` and `psql`). For the browser suites: Chromium (the tests look for `/usr/bin/chromium`,
or set `CHROME=/path/to/chrome`).

## Repository layout

| Path | What it is |
|---|---|
| `crates/core` (`haystash-core`) | The trusted core, no I/O: keys, encryption, signatures, custody, locked cells and the manifest rules (`src/locked/`), sealed local records. Optional post-quantum TLS helpers (`src/tls.rs`, feature `tls`). |
| `crates/sdk` (`haystash-sdk`) | The one client-protocol implementation with the Key Gate (native, and compiled to WASM for browsers). |
| `crates/gate` (`haystash-gate`) | Key Gate: the platform's key share, policy, devices, recovery, approvals, access log. |
| `crates/db` (`haystash-db`) | The Haystash DB server: data API, admin API, Key Gate, console. |
| `crates/db-wasm`, `packages/db` | The Haystash DB client (`@haystash/db`) and its WebAssembly build. |
| `crates/keeper` (`haystash-keeper`) | The Keeper: optional service holding the user's key factor for Google or Apple sign-in. Off by default, frozen (fixes only). |
| the hosted service (`haystash-cloud`) | Haystash Cloud, the hosted service. Private, not in the public repository. |
| `apps/site` | Homepage and docs for Haystash DB. After editing `docs.html`, run `node scripts/agent-docs.mjs` to refresh its Markdown copy (`docs.md`) for AI agents (CI checks this). |
| `packages/cli` | The importer for Postgres and MongoDB. |
| `apps/console` | The Haystash DB project console. |
| `apps/site/demo` (the journal, also the website's live demo), `apps/site/offline-demo` (offline notes, also the website's offline live demo), `apps/own-signin`, `apps/migrate-demo`, `apps/agent-demo`, `packages/create-haystash-app` | Example apps for Haystash DB; each has a README. |
| `crates/space`, `crates/pieces`, `crates/ledger`, `crates/sim` | Haystash Network libraries: spaces and sync rules; pieces, placement and audits; bookkeeping in dollars; the durability simulator. |
| `crates/relay`, `crates/node`, `crates/coordinator`, `crates/device` | Haystash Network servers and the member device. Each has an `API.md` and a `test_util` module that starts it in-process; the relay, node and coordinator also ship a typed `client` module. |
| `crates/devnet`, `crates/demo-pms` | The network's end-to-end tests and local launcher (`haystash-devnet`), and the hotel software example (`haystash-demo-pms`). |
| `scripts/` | `db-dev.sh` (run Haystash DB locally), `test-db.sh` (every Haystash DB test), `build-db-wasm.sh`, `net-dev.sh` (run the network and the hotel example locally; `--smoke` checks one booking end to end). |
| `docs/` | Haystash DB docs (`docs/db/`), the network docs (`docs/network/`) and the algorithm list (`QUANTUM.md`). |

## Running

```bash
scripts/db-dev.sh
```

This starts a private Postgres on port 54329 and the Haystash DB server: the console at
<http://127.0.0.1:7400/console/> and the example journal at `/journal/`. Secrets are kept in
`.haystash-db/dev`. See [`docs/db/README.md`](docs/db/README.md#try-it-in-five-minutes).

## Tests

```bash
cargo test -p haystash-core            # one crate's unit and property tests
scripts/test-db.sh --only core,gate    # chosen Haystash DB suites
scripts/test-db.sh                     # every Haystash DB suite: Rust, Node and browser
```

Every behavior change needs a test. Security fixes need a test that fails without the fix.

The Haystash Network needs no Postgres, Node or browser. Its tests run on one machine without
the internet:

```bash
cargo test -p haystash-space           # or -pieces, -relay, -node, -coordinator, -device, -ledger, -sim
cargo test -p haystash-devnet          # end-to-end, every part together
cargo test -p haystash-demo-pms        # the hotel example
scripts/net-dev.sh --smoke             # start everything, one booking end to end, PASS or FAIL
cargo run -p haystash-sim -- report    # the durability scenarios (about a minute)
```

Run one network crate at a time while working; the shared build is large.

## Rules for cryptography and protocol changes

These apply to anything in `crates/core`, and to anything in the db, gate, keeper, client or
wasm crates that touches keys, signatures, encryption, authentication or wire formats.

1. **No custom primitives.** Use well-reviewed libraries (RustCrypto, `ed25519-dalek`,
   `x25519-dalek`, and the ML-KEM / ML-DSA implementations the workspace has adopted). Don't implement
   ciphers, signature schemes, KDFs or constant-time comparisons yourself. Adding a new crypto
   dependency needs a justification in the pull request.
2. **Every wire-format change needs test vectors and a version bump.** This covers op
   envelopes, AAD and signing transcripts, receipts, read-auth headers, wrapped keys, sealed
   boxes, log entries and anything else that is signed, encrypted or stored. Bump the relevant
   version constant or domain-separation label (for example `OP_VERSION`, `haystash-op-aad:v1`),
   add fixed test vectors, and say in the pull request how old data is handled.
3. **Domain-separate everything.** New signatures and derived keys get their own transcript
   label or HKDF info string.
4. **Security-sensitive pull requests need two approving reviewers**, at least one of them a
   maintainer familiar with the affected component. Label them `security-sensitive`.
5. **Update the threat model in [`docs/db/SECURITY.md`](docs/db/SECURITY.md)** when a change
   alters what any party can see or do.
6. **Never log secrets** (keys, gate secrets, recovery codes, passwords, tokens, plaintext).
7. **Network crates use `haystash-core` for all cryptography**: keys, sealing, signatures and
   claims go through `crypto`, `claim`, `custody` and `encoding`; no network crate adds a
   primitive. (Plain SHA-256 for the ledger's commitments is the one direct use of `sha2`.)
   Network crates store state in SQLite (`rusqlite`, bundled) and plain files, never Postgres.
   Update [`docs/network/SECURITY.md`](docs/network/SECURITY.md) when a change alters what a
   relay, node, coordinator, platform or sender can see or do.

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
- If you change an on-disk format, bump the schema version (the gate's, for example) so old
  data directories are refused with a clear message.
- **Frozen areas accept only fixes:** offline tables and the Keeper work and are tested, but get
  no new features until a user needs them (decided 2026-12-09).
- Don't commit `.haystash/`, `target/` or `node_modules/`.

## Developer Certificate of Origin (DCO)

All commits must be signed off under the [Developer Certificate of Origin](https://developercertificate.org/).
By signing off you certify that you wrote the change or have the right to submit it under the
project's license (Apache-2.0). Add the sign-off with `-s`:

```bash
git commit -s -m "db: refuse plaintext in a locked column"
```

This appends a line like `Signed-off-by: Your Name <you@example.com>`, which must match the
commit author. To fix earlier commits on your branch: `git rebase --signoff main`.

## License

By contributing, you agree that your contributions are licensed under the Apache License 2.0
(see [`LICENSE`](LICENSE)).

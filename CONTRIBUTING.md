# Contributing to Haystash

Thanks for helping. This project handles other people's private data, so the bar for
security-sensitive changes is high. Please read this page before opening a pull request.

**Found a vulnerability?** Don't open an issue. Follow [`SECURITY.md`](SECURITY.md).

## Development setup

You need Rust (stable) and, for the browser bindings, the WebAssembly target and
`wasm-bindgen-cli` at the exact version the `haystash-wasm` crate pins:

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
| `crates/core` (`haystash-core`) | Sans-IO protocol core: keys, encryption, signatures, op envelopes, CRDT document store, replica state. Shared by nodes, native SDKs and the browser. |
| `crates/node` (`haystash-node`) | Storage/relay node binary and library. |
| `crates/gate` (`haystash-gate`) | Key Gate: the platform's key share, policy, devices, recovery, grants, access log. |
| `crates/sdk` (`haystash-sdk`) | The one client-protocol implementation (native, and compiled to WASM for browsers). |
| `crates/wasm` (`haystash-wasm`) | Browser bindings for `haystash-sdk`. |
| `packages/haystash-js` | The browser SDK (`haystash.js`) and its **committed** wasm-bindgen output in `pkg/`. Rebuild `pkg/` with `./scripts/build-wasm.sh` whenever `crates/core`, `crates/sdk` or `crates/wasm` changes; CI checks that it is up to date. |
| `apps/site` | Homepage and docs for Haystash DB. After editing `docs.html`, run `node scripts/agent-docs.mjs` to refresh its Markdown copy (`docs.md`) for AI agents (CI checks this). |
| `crates/db` (`haystash-db`) | The Haystash DB server: data API, admin API, Key Gate, console. |
| `crates/db-wasm`, `packages/db` | The Haystash DB client (`@haystash/db`) and its WebAssembly build. |
| `packages/cli` | The importer for Postgres and MongoDB. |
| `apps/console` | The Haystash DB project console. |
| `apps/site/demo` (the journal, also the website's live demo), `apps/site/offline-demo` (offline notes, also the website's offline live demo), `apps/own-signin`, `apps/migrate-demo`, `apps/agent-demo`, `packages/create-haystash-app` | Example apps for Haystash DB; each has a README. |
| `deploy/digitalocean` | Scripts that deploy the earlier design's storage nodes on DigitalOcean. |
| `scripts/` | `db-dev.sh` (run Haystash DB locally), `test-db.sh` (every Haystash DB test), `build-wasm.sh`, `build-db-wasm.sh`. |
| `docs/` | Plan, threat model, operator guide, stress report. |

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

## Rules for cryptography and protocol changes

These apply to anything in `crates/core`, and to anything in the node, gate, client or wasm
crates that touches keys, signatures, encryption, authentication or wire formats.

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
5. **Update [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)** when a change alters what any party
   can see or do.
6. **Never log secrets** (keys, gate secrets, recovery codes, passwords, tokens, plaintext).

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
- If you changed `crates/core`, `crates/sdk` or `crates/wasm`, run `./scripts/build-wasm.sh`
  and commit the updated `packages/haystash-js/pkg`.
- If you change an on-disk format, bump the schema version (`haystash_node::store::SCHEMA`, or the
  gate's) so old data directories are refused with a clear message.
- Don't commit `.haystash/`, `target/` or `node_modules/`.

## Developer Certificate of Origin (DCO)

All commits must be signed off under the [Developer Certificate of Origin](https://developercertificate.org/).
By signing off you certify that you wrote the change or have the right to submit it under the
project's license (Apache-2.0). Add the sign-off with `-s`:

```bash
git commit -s -m "node: reject ops with oversized covers lists"
```

This appends a line like `Signed-off-by: Your Name <you@example.com>`, which must match the
commit author. To fix earlier commits on your branch: `git rebase --signoff main`.

## License

By contributing, you agree that your contributions are licensed under the Apache License 2.0
(see [`LICENSE`](LICENSE)).

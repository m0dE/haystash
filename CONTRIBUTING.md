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
| `crates/core` (`haystash-core`) | The cryptography, no I/O: keys, encryption, signatures, the signed claim, the device approval code. Optional post-quantum TLS helpers (`src/tls.rs`, feature `tls`). |
| `crates/log` (`haystash-log`) | The sealed log's rules, no I/O: entries, the chain, `LogState` (who may write what at each position), sealing, signed requests and receipts. The store and the library both use this one copy. |
| `crates/store` (`haystash-store`) | The store: `store.rs` (the logic), `http.rs` (the routes), `backend.rs` and `s3.rs` (where objects live), `test_util.rs` (a store on a local port for tests). |
| `crates/client` (`haystash-client`) | What an app links: `Device`, `Sender`, `RootKey`, `Vault`. |
| `crates/hotel` (`haystash-hotel`) | An example app and the stress test. |
| `apps/site` | The website. After editing `how.html`, run `node scripts/agent-docs.mjs` to refresh its Markdown copy (`how.md`) for AI agents (CI checks this). |
| `scripts/` | `dev.sh` (a local store and the hotel example; `--smoke` prints PASS or FAIL), `agent-docs.mjs` (the website's Markdown copy), `pq-tls-check.py` (does a server offer post-quantum TLS). |
| `docs/` | `SEALED-LOG.md` (the design, the limits, which test backs which claim), `PROTOCOL.md` (the exact formats), `QUANTUM.md` (the algorithms). |

## Running

```bash
scripts/dev.sh
```

This starts one store on `127.0.0.1:7800` keeping its objects in `.dev/store`, and runs the
hotel example against it.

## Tests

Every test runs on one machine without the internet:

```bash
cargo test -p haystash-log             # the rules
cargo test -p haystash-store           # the store: crashes at every step, two copies, trimming
cargo test -p haystash-client          # flows over HTTP, a store that misbehaves, random schedules
cargo test -p haystash-hotel           # the stress test
scripts/dev.sh --smoke                 # the example against the real store binary
```

Every behavior change needs a test. Security fixes need a test that fails without the fix. A
change to a rule in `crates/log/src/state.rs` needs a test in `crates/log/tests/rules.rs` and a
run of the random schedules with more seeds than the default
(`HAYSTASH_SEEDS=600 cargo test -p haystash-client --test random`).

## Keep it small

Haystash does one thing: a signed, sealed, ordered log per customer. Before adding a part, a
route, a kind of entry or a setting, show which gap it closes that the existing rules cannot
(the table in `docs/SEALED-LOG.md`, section 6). What data means, how edits are merged, local
databases, search, roles and billing belong to the app, not here.

## Rules for cryptography and protocol changes

These apply to anything in `crates/core` and `crates/log`, and to anything in the other crates
that touches keys, signatures, encryption, authentication or wire formats.

1. **No custom primitives.** Use well-reviewed libraries (RustCrypto, `ed25519-dalek`,
   `x25519-dalek`, and the ML-KEM / ML-DSA implementations the workspace has adopted). Don't implement
   ciphers, signature schemes, KDFs or constant-time comparisons yourself. Adding a new crypto
   dependency needs a justification in the pull request.
2. **Every wire-format change needs a test and a version bump.** This covers entries, records,
   the chain, associated data and signing transcripts, sealing contexts, requests, receipts and
   anything else that is signed, encrypted or stored. Bump the relevant domain-separation
   label (for example `haystash-log-chain:v1`, `haystash-claim:v3`), update
   `docs/PROTOCOL.md`, and say in the pull request how old data is handled.
3. **Domain-separate everything.** New signatures and derived keys get their own transcript
   label or HKDF info string.
4. **Security-sensitive pull requests need two approving reviewers**, at least one of them a
   maintainer familiar with the affected component. Label them `security-sensitive`.
5. **Update [`docs/SEALED-LOG.md`](docs/SEALED-LOG.md)** (the gaps, the limits, the table of
   claims and tests) when a change alters what the store, the platform or a sender can see or
   do.
6. **Never log secrets** (keys, root keys, approval codes, tokens, plaintext).
7. **Every crate uses `haystash-core` for all cryptography**: keys, sealing, signatures and
   claims go through `crypto`, `claim`, `approval` and `encoding`; no other crate adds a
   primitive.
8. **No database.** The store keeps objects (a bucket or a folder) and nothing else; the
   library keeps one blob in the app's vault. CI fails if a database crate appears in
   `Cargo.lock`.

## Code style

Before pushing:

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
```

CI runs both and fails on any difference or warning. Keep `haystash-core` and `haystash-log`
free of I/O: no networking, filesystem, clock or threads.

## Pull requests

- Keep each pull request focused on one change. Explain what and why, and how you tested it.
- Don't commit `target/` or `.dev/`.

## Developer Certificate of Origin (DCO)

All commits must be signed off under the [Developer Certificate of Origin](https://developercertificate.org/).
By signing off you certify that you wrote the change or have the right to submit it under the
project's license (Apache-2.0). Add the sign-off with `-s`:

```bash
git commit -s -m "store: refuse an entry from a removed device"
```

This appends a line like `Signed-off-by: Your Name <you@example.com>`, which must match the
commit author. To fix earlier commits on your branch: `git rebase --signoff main`.

## License

By contributing, you agree that your contributions are licensed under the Apache License 2.0
(see [`LICENSE`](LICENSE)).

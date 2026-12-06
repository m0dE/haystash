# Security policy

> **Status: not yet independently audited.** Haystash has had no external security audit. Do not
> use it for production data until an external audit is complete. The design and its known
> limits are described in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

> **Haystash DB** (Postgres with locked columns: `crates/db`, `crates/db-wasm`, `packages/db`,
> `packages/cli`, `apps/console`, `apps/journal`) is in scope too, reported the same way. Its
> threat model, guarantees with their tests, and known limits are in
> [`docs/db/SECURITY.md`](docs/db/SECURITY.md).

## Reporting a vulnerability

Please report vulnerabilities **privately**. Do not open a public issue, pull request or
discussion for a suspected vulnerability.

- **GitHub:** open the [Security tab of m0dE/haystash](https://github.com/m0dE/haystash/security)
  and choose **Report a vulnerability** (GitHub private vulnerability reporting). Only the
  maintainers see the report.

> **Maintainers:** private vulnerability reporting must stay enabled on `m0dE/haystash`
> (Settings › Code security); the publishing script refuses to publish while it is off.
> TODO: add a monitored email address (and a PGP key) as a second channel.

Include as much of the following as you can:

- the component and version (or commit) affected
- a description of the issue and its impact (what an attacker gains, under which assumptions)
- steps to reproduce, a proof of concept, or a failing test
- whether you believe it is already being exploited
- how you would like to be credited, if at all

We will acknowledge your report within **3 business days** and send an initial assessment
within **10 business days**.

## Scope

| In scope | Path |
|---|---|
| Core cryptography and protocol: keys, encryption, signatures, op envelopes, encoding, CRDT, replica state | `crates/core` |
| Storage/relay node: op verification, receipts, read authentication, gossip, storage | `crates/node` |
| Key Gate: split-key custody, policy and risk checks, devices, recovery, mailbox, consent grants, access log | `crates/gate` |
| Client SDK: the one implementation of the client protocol (native and WASM) | `crates/sdk`, `crates/wasm` |
| Browser bindings | `crates/wasm`, `apps/casefile/web/sdk.js` |
| Casefile demo app, including the platform console | `apps/casefile` |

Especially interesting: anything that lets a node, a peer, the platform or a network attacker
read plaintext, forge or silently drop data, substitute keys, bypass the Key Gate, unlock
without all required factors, or edit the access log without detection.

**Out of scope:**

- Findings that depend on running Casefile in **demo mode** (the default): demo mode
  deliberately exposes the admin token, recovery codes, seed accounts, and breach and
  node-control endpoints. Run with `--no-demo` when testing the platform side.
- Limits already documented in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) under
  "Out of scope / cannot be prevented" (for example metadata such as timing and size buckets,
  or malware on the user's device). New ways to make those worse are in scope.
- Volumetric denial of service, spam, social engineering of maintainers, and physical attacks.
- Vulnerabilities in third-party dependencies with no demonstrated impact on Haystash (report those
  upstream; we track them with `cargo audit`).

## Supported versions

Haystash is pre-1.0. Only the latest release receives security fixes.

| Version | Supported |
|---|---|
| 0.x (latest release) | Yes |
| Older 0.x releases | No, please upgrade |

Wire formats may change between 0.x releases; such changes are versioned and noted in the
release notes.

## Disclosure timeline

We follow coordinated disclosure with a **90-day** default:

1. Day 0: report received and acknowledged.
2. We confirm the issue, assess severity and agree on a fix plan with you.
3. We develop and test a fix, and prepare an advisory (and a CVE where appropriate).
4. We release the fix and publish the advisory, crediting you unless you prefer otherwise.
5. If no fix is released within 90 days, you may disclose publicly. We may ask for a short
   extension for complex issues, and we will agree to earlier disclosure if the issue is
   being actively exploited.

## Safe harbor

We will not pursue or support legal action against anyone who researches and reports
vulnerabilities in good faith under this policy. Good faith means you:

- only test against systems you own or run yourself (for example a local `./scripts/dev.sh`
  devnet), or have explicit permission to test;
- do not access, change or destroy data that is not yours, and stop as soon as you reach
  someone else's data;
- do not degrade service for others (no denial-of-service testing on shared infrastructure);
- give us reasonable time to fix the issue before disclosure, as described above.

If in doubt about whether something is allowed, ask us first at the address above. This safe
harbor covers this project only; it cannot authorize testing of third-party deployments of
Haystash, which are run by their own operators.

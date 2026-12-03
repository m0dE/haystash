# Security

*This page is for a security-minded reviewer deciding whether Haystash DB's claims are honest,
and for a developer deciding what it protects. It gives the threat model in one table, each
guarantee with the test that checks it, every known limit, and how to report a problem. Where
something is not tested or not built, it says so.*

**Status: prototype, not audited.** No one outside the project has reviewed this code. The tests
below are the project's own.

## In one paragraph

A locked column's values are encrypted on the owner's device under a key derived from the
owner's root key, which the server never holds. The database, its backups, the server process
and its operator see ciphertext for those columns. Postgres refuses plaintext in a locked column.
The list of locked columns is signed by the Key Gate and checked by every device, so a
compromised database or server cannot quietly switch a lock off for a device that has seen it,
or for an app that pins its locked columns. What a locked column does **not** give: integrity
against the server, protection from a malicious app update, protection for values that were
readable before the lock, or any protection for the other columns.

## Threat model

"Locked values" means values written by a device, or sealed by the server, after the column was
locked. "Earlier values" means what the column held before the lock.

| Who | What they have | Locked values | Earlier values | Everything else | Can change data |
|---|---|---|---|---|---|
| **Database thief** | A copy of Postgres: a dump, a backup, a disk | Ciphertext only (L1, L4) | Readable while they wait for an owner who has not signed in yet (limit 9), and in backups, write-ahead logs and old table pages made before the lock or before a scrub (limit 3) | Readable: other columns, row ids, owners, timestamps, the size range of each cell | No |
| **Database administrator** | SQL access as any role, including the owner | Ciphertext only. Cannot insert plaintext while the constraint is there (L2). Changing the constraint by hand does not make devices send plaintext: the list of locked columns lives in the Key Gate (L5, L9), the server keeps refusing plaintext for the column, and it reports the changed constraint as a mismatch when it checks Postgres against the list. | As the thief | Readable | Yes: can delete rows, set cells to `NULL`, swap one user's cells (limit 1) |
| **Server operator** | The machine running `haystash-db`: its data directory (Key Gate database and master key), the admin token, the service key, logs | Ciphertext only. The Key Gate holds one factor of each user's key; the other is on the user's device or is their recovery code. | As the thief | Readable, plus every user's email (limit 6), the imported password hashes not yet claimed, and the passwords sent at sign-in | Yes, as the administrator; can suspend users and revoke devices |
| **Malicious server** | The operator's access, plus the running process, changed | Cannot read stored cells. Can sign a false list of locked columns for devices that have never seen the real one and whose app pins nothing (limit 8). If apps load the client from the server's `/sdk/`, can serve altered client code (limit 2). | As above | Readable | Yes; can replace a locked value with one of its own (limit 1) |
| **App publisher** | The app code that runs on the user's device | A malicious update can read what the user unlocks (limit 2) | — | Whatever the app reads | Through the user's session |
| **Another user** | Their own account and devices | Cannot read or change other users' rows (L3); another user's cell does not open with their keys (L6) | — | Rows of `public_read` tables | Only their own rows |
| **Network attacker** | The path between users and the server | With TLS in front of the server: nothing. Without it: everything, because the attacker can also change the app and client code a browser loads (limit 2). | — | Without TLS: everything else, and passwords, session tokens and the admin token. The server itself serves plain HTTP (see [Self-hosting](SELF_HOSTING.md#tls-in-front)). | Without TLS, yes |

The user's device is trusted: malware there sees what the user sees.

## Guarantees and their tests

Each guarantee is stated in [SPEC §11](SPEC.md#11-security-properties-and-their-tests). The test
names below are the ones in the repository; "what the test does" is a plain description of the
code, so you can judge whether it would catch a break.

| # | Guarantee | Test | What the test does |
|---|---|---|---|
| L1 | After users write locked values, a full `pg_dump` plus the Key Gate database contain none of the plaintext. | `crates/db/tests/properties.rs` `l1_dump_contains_no_plaintext` | Two users write marked values through `/v1` (insert and update) and as Sealed cells; runs `pg_dump` and reads every `gate.db*` file; searches for each marker raw, in hex and in base64 at every alignment. Checks the search works by finding the unlocked markers. Also checks the service key sees only cells. |
| L2 | Postgres rejects plaintext in a locked column for every role. | `properties.rs` `l2_postgres_rejects_plaintext_for_every_role` | Removes the server's policies and grants open ones, so only the constraint is left; then, as `hs_user`, `hs_anon` and the owner role, inserts and updates plaintext and malformed cells into a locked and a locking column. Each must fail on `hs_lock_body`. Waiting cells pass only while locking, and never for `hs_user` under the server's own policy. |
| L3 | A user cannot read or change another user's rows through the API; as `hs_user` with one user's id set, another user's rows are invisible and unwritable. | `properties.rs` `l3_users_are_isolated` | Through `/v1`: read, filter by id, update, delete, settle and insert with a forged owner. Directly in Postgres as `hs_user`: select, update, delete, insert, change owner; with `hs.uid` unset or empty; `hs_anon` on every table and on the server's own schema; `public_read` writes; and with a permissive policy added by hand. |
| L4 | Locking a populated column leaves no plaintext for users with keys; Waiting cells only for imported users who have not signed in; sealed after they claim; a deleted user's values are removed; every value of every allowed type round-trips exactly. | `properties.rs` `l4_lock_migration`; deleted users: `crates/db/tests/lock.rs` `deleted_users_waiting_cells_are_removed` | Locks ten columns, one per type, holding values of a user with keys and an imported user. Checks every cell's form and that each opens to exactly the original value; `pg_dump` has no trace of the first user's text and still has the imported user's; after the claim and one sealer pass every cell is Sealed, every column `locked`, and the dump has neither. The second test deletes an account and an import before and during a lock and checks their cells become `NULL`. |
| L5 | A device refuses a manifest with a bad signature, another project, a lower version, a missing column or a missing pin. | `crates/core/src/locked.rs` `l5_manifest_rules`; `crates/db-wasm/tests/client.rs` `l5_refusals_are_distinct_and_final`; `packages/db/test/l5.test.mjs` `l5_client_refuses_bad_manifests` | Core: each rule refused with its own error, and the stored state unchanged. Bindings: each refusal is final; every later call returns the same error. JavaScript client: against a real Key Gate, each bad manifest stops the client, nothing more is sent, and a reload with the same storage refuses at start. |
| L6 | A cell does not open under another user, project, table or column; a modified cell does not open. | `crates/core/src/locked.rs` `l6_cell_does_not_open_elsewhere` | Property test, 48 random cases per run, for Device and Sealed cells: another user's keys, or another project, table, column or owner, fails; flipping any bits of any one character fails. |
| L7 | An imported account cannot be claimed without its password; guesses are locked out; without the password it looks like an unknown email at sign-in and like an existing account at sign-up. | `crates/gate/tests/imports.rs` `l7_claim_needs_the_password`, `l7_lockout_counts_claims_and_unknown_emails`, `l7_failed_attempts_take_the_same_time` | Compares the full responses for an imported email and an unknown one at `/login`, and for an imported email and an existing account at `/signup` (short password, long wrong password, invite-only). Checks that claim guesses and sign-in guesses share one lockout, that an unknown email locks the same way, and that failed attempts take at least 500 ms and within 100 ms of each other whether the email is imported (with a costlier bcrypt hash) or unknown. |
| L8 | A revoked device can no longer unlock; a suspended user is refused by `/v1`. | `properties.rs` `l8_revoked_or_suspended_is_refused`; sessions: `crates/gate/tests/sessions.rs` `revoking_a_device_ends_its_sessions` | Signed out, suspended and deleted users are refused on `/v1` reads, writes and schema; a pending account is refused; an admin-revoked device cannot sign in with its stored factors. The second test checks that revoking a device ends its sessions at once and leaves the user's other devices signed in. |
| L9 | The Key Gate never signs a manifest that drops a column, moves a state backwards or reuses a version, whatever Postgres contains. | `crates/core/src/locked.rs` `l9_advance_only_moves_forward`; `crates/gate/tests/imports.rs` `l9_gate_never_shrinks_the_manifest`, `concurrent_advances_never_reuse_a_version` | Property test, 256 cases: any change to any previous manifest is accepted only if it moves forward, keeps every column and bumps the version by one. Gate: backwards moves, no-op changes, another project, a new column starting `dropped` and type changes are refused and leave the stored manifest unchanged; it survives a restart; racing advances never share a version. |

What these tests do **not** cover, stated so you can weigh them:

- L1 and L4 search a logical dump (`pg_dump`), not Postgres's table files, write-ahead log or
  backups. Old row versions that still hold plaintext are a known limit (3); the scrub test
  (`crates/db/tests/admin_api.rs` `scrub_route_rewrites_the_table_on_a_clean_connection`) reads
  the table file before and after a scrub when it can.
- L1 encrypts with the Rust client directly. That the JavaScript client never sends plaintext
  for a locked column rests on it using the same Rust code (compiled to WebAssembly) and on the
  server refusing any value that is not a cell: `crates/db/tests/data_api.rs`
  `plaintext_or_stale_writes_are_manifest_stale`.
- L8's "a revoked device's open session ends at once" is tested at the Key Gate, not through
  `/v1`; it was checked by hand through `/v1` with the JavaScript client while writing these
  docs (the next request answered `401 unauthorized` and the client signed itself out).
- Timing (L7) is measured on one machine with a 100 ms tolerance; it is not a proof of
  constant time.
- Nothing tests the browser's storage of device secrets against other scripts on the page.

To run them (needs the private Postgres from `scripts/pg-dev.sh`):

```sh
cargo test -p haystash-core --lib locked
cargo test -p haystash-gate --test imports --test sessions
cargo test -p haystash-db --test properties
cargo test -p haystash-db-wasm --test client l5
node --test packages/db/test/l5.test.mjs
```

All of these passed on 3 December 2026 against Postgres 15.

## Known limits

From the design (the design notes):

1. **A compromised server can replace a locked value** with one of its own, or swap two of one
   user's cells in the same column. It cannot read them. Locked values are confidential, not
   tamper-proof.
2. **The platform ships the app code.** A malicious update can read data after the user
   unlocks. This includes the client itself: an app that imports it from the database server's
   `/sdk/` lets that server change the code that runs with the user's keys. Bundling
   `@haystash/db` with your app keeps the two apart.
3. **Values that were readable before a column was locked** may survive in backups, logs,
   replicas and old database pages. Scrub removes old row versions from the table file only. The
   claim is "unreadable to the server since this date".
4. **Losing every device and the recovery code loses the locked data.** Nobody can recover it.
5. **Wiping the Key Gate's database locks every user out.** It is the server's data directory.
   Back it up together with Postgres ([Self-hosting](SELF_HOSTING.md#backups)).
6. **Account emails are held by the Key Gate** so it can sign users in.
7. **A write already in flight at the moment a column is locked** can reach the server readable.
   It is refused and never stored.
8. **The Key Gate and the API run in one process.** Someone who takes over that process can sign
   a false list of locked columns for devices that have never seen the real one. Apps close this
   by pinning their locked columns (`pinned`) and the Key Gate's key (`gateKey`).

Found while building:

9. **Waiting values are readable** in the database until their owner first signs in, or until
   you purge them, which deletes them.
10. **Metadata is not hidden:** row ids, owners, timestamps, every unlocked column, whether a
    locked value is empty, when it changes, and its size range (cells are padded to size
    buckets).
11. **Imported accounts are claimed with the password alone.** Whoever claims first creates the
    keys and sees the recovery code. A second factor the old system had is not checked. Users
    without a password hash cannot be imported, and their rows block a lock.
12. **The Key Gate sees passwords** at sign-in (it checks them) and keeps imported password
    hashes until each account is claimed or its import is deleted.
13. **One admin token with full power.** Whoever holds it can create and delete tables and users,
    purge waiting values, import users and rotate the service key. It cannot read locked values.
    Ten wrong tokens from one address block that address for 2 seconds.
14. **Restoring an older backup, or resetting a development server,** makes devices that saw a
    newer list of locked columns refuse the server until their site data is cleared. This is the
    rollback protection, and it is also an availability risk.
15. **One server process per database.** The lock that serialises schema changes lives in the
    process; two servers against one database are not supported. There is no failover.
16. **The server speaks plain HTTP.** TLS must come from a reverse proxy in front of it.
17. **Not audited**, and a prototype: version 1.

What is planned next is listed in the [README](README.md#whats-next).

## Reporting a vulnerability

Report privately, as described in the repository's [`SECURITY.md`](../../SECURITY.md). Do not
open a public issue. Haystash DB is in scope: `crates/db`, `crates/gate`, `crates/core`
(`locked.rs`), `crates/db-wasm`, `packages/db`, `packages/cli`, `apps/console` and
`apps/journal`. A failing test, or a change to one of the tests above that shows a guarantee
does not hold, is the most useful report.

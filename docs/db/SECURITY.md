# Security

*This page is for a security-minded reviewer deciding whether Haystash DB's claims are honest,
and for a developer deciding what it protects. It gives the threat model in one table, each
guarantee with the test that checks it, what the internal reviews found, every known limit, and
how to report a problem. Where something is not tested or not built, it says so.*

**Status: prototype, not audited.** No one outside the project has reviewed this code. Two
internal reviews were run (see [Independent review](#independent-review)); they were done by AI
reviewers and are not an audit. The tests below are the project's own.

## In one paragraph

A locked column's values are encrypted on the owner's device under a key derived from the
owner's root key, which the server never holds. The database, its backups, the server process
and its operator see ciphertext for those columns. Postgres refuses plaintext in a locked column.
The list of locked columns is signed by the Key Gate and checked by every device, so a
compromised database or server cannot quietly switch a lock off for a device that has seen it
(in any tab of that browser), or for an app that pins its locked columns. What a locked column
does **not** give: integrity against the server or the database administrator, protection from
a malicious app update, protection for values that were readable before the lock, or any
protection for the other columns.

## Threat model

"Locked values" means values written by a device, or sealed by the server, after the column was
locked. "Earlier values" means what the column held before the lock.

| Who | What they have | Locked values | Earlier values | Everything else | Can change data |
|---|---|---|---|---|---|
| **Database thief** | A copy of Postgres: a dump, a backup, a disk | Ciphertext only (L1, L4) | Readable while they wait for an owner who has not signed in yet (limit 9), and in backups, write-ahead logs and old table pages made before the lock or before a scrub (limit 3) | Readable: other columns, row ids, owners, timestamps, the size range of each cell, and the Key Gate's users' emails and names (schema `hs_gate`). Not usable: the Key Gate's secrets, password hashes (its own and imported users'), are encrypted under the master key, which is not in the database; session tokens, tickets and invite codes are kept only as keyed hashes (HMAC under a key derived from the master key), so a copied one signs nobody in | No |
| **Database administrator** | SQL access as any role, including the owner | Cannot read them. Cannot insert plaintext while the constraint is there (L2). Dropping or changing the constraint does not make devices send plaintext: the list of locked columns lives in the Key Gate (L5, L9). The running server keeps refusing plaintext for the column, shows it (`constraint_ok: false`), and refuses schema changes on that table until the constraint is back; a server that restarts refuses to start (limit 22). Settling sends only cells, so statement logs hold no opened value. | As the thief | Readable | Yes: can delete rows, set cells to `NULL`, swap one user's cells within a column, and plant values of their choosing in a user's row at any time: a Sealed cell needs only the owner's public key, which is in the Key Gate's tables, and while a column is `locking` a Waiting cell works too. The owner's device shows either as the owner's own value (limit 1). In the Key Gate's tables (`hs_gate`), the rows that grant power carry a MAC under a key derived from the master key (users' status, password and keys; devices; sessions; tickets; the user policy; wrapped-key records; the access log), so a row they write or change is refused and an integrity error is logged: they cannot mint a session, reactivate a suspended user or a revoked device by editing it, or rewrite the access log. Deleting the newest rows of the list of locked columns is refused too: the server keeps the newest version in an anchor outside Postgres and will not start, or serve the list, while the database is behind it. They **can** still delete Key Gate rows (sign users out, remove devices, lock users out), cut the end off the access log, put back an older copy of a whole row it once held (a device row from before its revocation, a user row from before a suspension), reset the sign-in attempt counters, and change the rows without a MAC (pending approvals, imported users' metadata). The Key Gate also checks at start that no role but the server's owns or holds any right on `hs_gate` (limit 32) |
| **Server operator** | The machine running `haystash-db`: its data directory (Key Gate database and master key), the admin token, the service key, logs | Cannot read them. The Key Gate holds one factor of each user's key; the other is on the user's device, or is their recovery code or a passkey's secret answer. For an account with a Keeper copy, the other factor comes from the Keeper ([The Keeper](#the-keeper-a-weaker-promise-off-by-default)): an operator who also runs the Keeper, or reads its master key, can read that account's locked values, and so can a dishonest app backend. | As the thief | Readable, plus every user's email (limit 6), the imported password hashes not yet claimed, and the passwords sent at sign-in | Yes, as the administrator, and with the master key also as the Key Gate itself: can compute every MAC, so the [integrity checks](#known-limits) do not apply to them (limit 32); can suspend users and revoke devices |
| **Malicious server** | The operator's access, plus the running process, changed | **Cannot:** read stored cells; make a device send back an opened value by naming a locked column as a row's key (the device refuses, C1 below); obtain a user's root key through device approval, or give a new device a root key it knows (C2, H1); roll the list of locked columns back on a device that has seen it, in any tab (H2); make a device delete its own factors (M1). **Can:** replace a locked value with one of its own (it holds every user's public key, so it can make Sealed cells), withhold rows, show stale rows and old cells, refuse service, and sign a false list of locked columns for devices that have never seen the real one and whose app pins nothing (limit 8). If apps load the client from the server's `/sdk/`, it can serve altered client code, which defeats all of the above (limit 2). | As above | Readable | Yes; can replace a locked value with one of its own (limit 1) |
| **App publisher** | The app code that runs on the user's device | A malicious update can read what the user unlocks (limit 2) | — | Whatever the app reads | Through the user's session |
| **Someone holding a user's session** | A stolen session token for one user (not their keys), or the app's backend signing in as the user with a ticket (limit 29) | Cannot read them. On an [offline table](SPEC.md#64-offline-tables), can write Offline cells (`hs1.o.…`, sealed to the user's public key) into that user's rows: the user's device opens them and settles them as the user's own values (limit 1). Elsewhere can only clear the user's cells or copy one of them into another of the user's rows | — | The user's rows (other columns readable), the user's change feed and pings | The user's rows only |
| **Another user** | Their own account and devices | Cannot read or change other users' rows (L3); another user's cell does not open with their keys (L6) | — | Rows of `public_read` tables; that some row, possibly another user's, holds a value under a unique or foreign-key constraint (limit 18) | Only their own rows |
| **Another database role on the same Postgres cluster** | Login to another database on the cluster, for example another project's server role | Nothing: each project has its own API roles (`hs_user_<id>`, `hs_anon_<id>`), `CONNECT` on the database is taken from `PUBLIC`, and the server refuses to start while any other role is a member of its API roles (L3). On Postgres 15 a role with `CREATEROLE` can still alter this server's roles (limit 21). | — | — | No |
| **Passkey provider** (Apple, Google, a password manager), or whoever controls the person's account there | The person's synced passkey | With a session for the account as well (the password, or a ticket), can open that person's keys, as with the recovery code ([Passkeys](#passkeys)) | — | — | — |
| **Keeper operator** (only where `HAYSTASH_KEEPER=on` and the account has a Keeper copy) | The Keeper's master key; this version is not sealed | With any way to get a session for the person (the service key, a stolen ticket), can open that account's keys. So can whoever controls the person's Google or Apple account, and the app's backend if it acts dishonestly ([The Keeper](#the-keeper-a-weaker-promise-off-by-default)) | — | — | — |
| **Network attacker** | The path between users and the server | With TLS in front of the server: nothing. Without it: everything, because the attacker can also change the app and client code a browser loads (limit 2). | — | Without TLS: everything else, and passwords, session tokens and the admin token. The server itself serves plain HTTP (see [Self-hosting](SELF_HOSTING.md#tls-in-front)). | Without TLS, yes |

The user's device is trusted: malware there sees what the user sees.

## Guarantees and their tests

Each guarantee is stated in [SPEC §11](SPEC.md#11-security-properties-and-their-tests). The test
names below are the ones in the repository; "what the test does" is a plain description of the
code, so you can judge whether it would catch a break. Tests added for the review findings are
named in the last column after "Added:".

| # | Guarantee | Test | What the test does |
|---|---|---|---|
| L1 | After users write locked values, a full `pg_dump`, Postgres's planner statistics and the Key Gate database contain none of the plaintext. A device never sends an opened value. | `crates/db/tests/properties.rs` `l1_dump_contains_no_plaintext`. Added: `crates/db/tests/lock.rs` `planner_statistics_keep_no_sample_of_a_locked_column`, `a_locked_column_is_never_reported_as_the_primary_key`; `crates/db-wasm/tests/client.rs` `settle_key_is_the_primary_key_as_received`, `a_read_without_the_key_still_settles`, `filters_on_any_manifest_column_are_refused`; `packages/db/test/leak.test.mjs` (three `c1_` tests) | Two users write marked values through `/v1` (insert and update) and as Sealed cells; runs `pg_dump`, runs `ANALYZE` and adds every `pg_stats` row (checking the statistics really hold the readable markers); the dump includes the Key Gate's tables (schema `hs_gate`); searches for each marker raw, in hex and in base64 at every alignment. Checks the search works by finding the unlocked markers. Also checks the service key sees only cells. The added tests check that a locked column keeps no statistics sample; that the server never reports a locked column as a primary key and refuses a settle keyed on one; and that a device facing a server that names a locked column as the key refuses the rows and sends nothing opened. |
| L2 | Postgres rejects plaintext in a locked column for every role. A missing or altered constraint is shown and stops schema changes on its table. | `properties.rs` `l2_postgres_rejects_plaintext_for_every_role`. Added: `crates/db/tests/admin_api.rs` `a_missing_lock_constraint_is_shown_and_stops_schema_changes_until_repaired` | Removes the server's policies and grants open ones, so only the constraint is left; then, as the API roles and the owner role, inserts and updates plaintext and malformed cells into a locked and a locking column. Each must fail on `hs_lock_body`. Waiting cells pass only while locking, and never for the user role under the server's own policy. The added test drops the constraint, plants plaintext, and checks `constraint_ok: false`, the `409 manifest_mismatch` on every schema change, and that repair refuses until the value is gone and then puts the constraint back. |
| L3 | A user cannot read or change another user's rows through the API; as the user role with one user's id set, another user's rows are invisible and unwritable. No other role on the cluster can act as a user. | `properties.rs` `l3_users_are_isolated`. Added: `l3_users_are_isolated_after_moving_from_the_shared_roles`; `crates/db/tests/data_api.rs` `api_roles_are_the_projects_own_and_the_database_is_closed`, `two_projects_on_one_cluster_share_no_role`, `conflicts_are_generic_for_users_and_detailed_for_the_service_key` | Through `/v1`: read, filter by id, update, delete, settle and insert with a forged owner. Directly in Postgres as the user role: select, update, delete, insert, change owner; with `hs.uid` unset or empty; the anonymous role on every table and on the server's own schema; `public_read` writes; and with a permissive policy added by hand. The added tests run the same checks on a database moved from the earlier shared roles, check that `CONNECT` is closed and that another member of the API roles stops startup, that two projects on one cluster get different roles, and that a unique or foreign-key violation answers a user with a `409 conflict` that names nothing. |
| L4 | Locking a populated column leaves no plaintext for users with keys; Waiting cells only for imported users who have not signed in; sealed after they claim; a deleted user's values are removed; every value of every allowed type round-trips exactly. A purge never removes the values of a user who claims meanwhile. | `properties.rs` `l4_lock_migration`; deleted users: `crates/db/tests/lock.rs` `deleted_users_waiting_cells_are_removed`. Added: `lock.rs` `a_purge_never_removes_the_values_of_a_user_who_claims_during_it` | Locks ten columns, one per type, holding values of a user with keys and an imported user. Checks every cell's form and that each opens to exactly the original value; `pg_dump` has no trace of the first user's text and still has the imported user's; after the claim and one sealer pass every cell is Sealed, every column `locked`, and the dump has neither. The second test deletes an account and an import before and during a lock and checks their cells become `NULL`. The added test pauses a purge between its lookup and its update, lets a user claim, and checks that user's values are sealed, not removed. |
| L5 | A device refuses a manifest with a bad signature, another project, a lower version, a missing column, a missing pin, a column moved back to an earlier state, or a second list at a version it has already accepted. Tabs of one browser never overwrite each other's knowledge. | `crates/core/src/locked/manifest.rs` `l5_manifest_rules`; `crates/db-wasm/tests/client.rs` `l5_refusals_are_distinct_and_final`; `packages/db/test/l5.test.mjs` `l5_client_refuses_bad_manifests`. Added: `locked.rs` `merge_keeps_the_furthest_of_both`, `rule_7_two_lists_at_one_version`; `client.rs` `tabs_merge_their_manifest_state`, `rule_7_two_lists_at_one_version_leave_no_lasting_mark`; `packages/db/test/tabs.test.mjs` | Core: each rule refused with its own error, and the stored state unchanged. Bindings: each refusal is final; every later call returns the same error. JavaScript client: against a real Key Gate, each bad manifest stops the client, nothing more is sent, and a reload with the same storage refuses at start. The added tests check that a tab shown an old list cannot store it over the newer state, that a stale tab fetches the newer list before it writes, with and without Web Locks, and that a second signed list at an accepted version is refused, lets no readable value leave the device, and leaves no lasting mark (a later, higher version that covers everything is accepted). |
| L6 | A cell does not open under another user, project, table or column; a modified cell does not open. | `crates/core/src/locked/cell.rs` `l6_cell_does_not_open_elsewhere` | Property test, 48 random cases per run, for Device and Sealed cells: another user's keys, or another project, table, column or owner, fails; flipping any bits of any one character fails. |
| L7 | An imported account cannot be claimed without its password; guesses are locked out; without the password it looks like an unknown email at sign-in and like an existing account at sign-up, also while the server is under load. | `crates/gate/tests/imports.rs` `l7_claim_needs_the_password`, `l7_lockout_counts_claims_and_unknown_emails`, `l7_failed_attempts_take_the_same_time`. Added: `crates/gate/tests/password_checks.rs` `l7_timing_does_not_depend_on_load`, `a_full_queue_answers_the_same_for_every_email`, `one_address_cannot_keep_others_from_signing_in`, `the_floor_counts_from_the_start_of_the_check`; `crates/gate/tests/signup.rs` `login_refuses_an_unfinished_signup_like_a_wrong_password` | Compares the full responses for an imported email and an unknown one at `/login`, and for an imported email and an existing account at `/signup` (short password, long wrong password, invite-only). Checks that claim guesses and sign-in guesses share one lockout, that an unknown email locks the same way, and that failed attempts take at least 500 ms and within 100 ms of each other whether the email is imported (with a costlier bcrypt hash) or unknown. The added tests repeat the timing comparison while other requests load the server, fill the password-check queue and check every kind of email gets the same `429`, and check that one address holding its two places does not keep another address from signing in. |
| L8 | A revoked device can no longer unlock; a suspended user is refused by `/v1`. | `properties.rs` `l8_revoked_or_suspended_is_refused`; sessions: `crates/gate/tests/sessions.rs` `revoking_a_device_ends_its_sessions` | Signed out, suspended and deleted users are refused on `/v1` reads, writes and schema; a pending account is refused; an admin-revoked device cannot sign in with its stored factors. The second test checks that revoking a device ends its sessions at once and leaves the user's other devices signed in. |
| L9 | The Key Gate never signs a manifest that drops a column, moves a state backwards or reuses a version, whatever Postgres contains; skipping versions after a restore keeps the list as it is. | `crates/core/src/locked/manifest.rs` `l9_advance_only_moves_forward`; `crates/gate/tests/imports.rs` `l9_gate_never_shrinks_the_manifest`, `concurrent_advances_never_reuse_a_version`. Added: `locked.rs` `l9_advance_and_skip_only_move_forward`; `imports.rs` `manifest_skip_jumps_the_version_and_keeps_the_list`; `crates/db/tests/admin_api.rs` `manifest_skip_recovers_from_a_restored_backup` | Property test, 256 cases: any change to any previous manifest is accepted only if it moves forward, keeps every column and bumps the version by one. Gate: backwards moves, no-op changes, another project, a new column starting `dropped` and type changes are refused and leave the stored manifest unchanged; it survives a restart; racing advances never share a version. The added tests mix advances and skips, and restore a backup on a real server and check that a device's manifest state with history refuses the restored list and accepts it after the skip. |
| — | Device approval: a server can neither swap in a device of its own nor hand the new device a root key it knows. | Added: `crates/sdk/tests/account.rs` `a_new_device_never_shows_a_code_the_server_sent`, `a_new_device_opens_only_a_root_sealed_with_its_secret`, `an_approval_from_another_account_does_not_open`; `crates/db-wasm/tests/client.rs` `a_planted_root_abandons_the_approval`; `packages/db/test/approval.test.mjs` `c2_the_new_device_shows_its_own_code_and_the_attacker_device_is_not_approved`, `h1_a_root_the_server_routes_through_another_account_does_not_open` | A server that sends its own code, lists an attacker's device, or seals a root it knows (directly or through another account) is refused: the new device shows only its own code, the approving device refuses keys that do not match it, and the new device gives up after one root that does not open. |
| — | A server's answer alone never deletes a device's factors; recovery stores them under the email the person typed. | Added: `packages/db/test/factors.test.mjs` `m1_a_device_revoked_answer_keeps_the_factors_until_recovery_completes`, `m1_a_login_naming_another_user_keeps_the_factors`, `l2_recovery_stores_the_factors_under_the_email_typed`, `i2_a_forged_claim_leaves_the_stored_record_untouched`, `a forged sign-up reusing the device id leaves the old factors retrievable` | Against a real Key Gate with forged answers: the stored factors are still there after `device_revoked`, after a sign-in naming another user and after a forged "claim this account" answer, and are replaced only when recovery or approval completes. An explicit sign-up for an email whose factors the device holds keeps the earlier ones aside. |

Offline tables (server side; the device side, O4 to O8, follows below):

| # | Guarantee | Test | What the test does |
|---|---|---|---|
| O1 | A user's change feed never contains another user's rows or tombstones, through the API or as the user role directly. | `crates/db/tests/offline.rs` `o1_the_feed_holds_only_the_callers_rows` | Two users insert and delete rows; each one's full and incremental feeds hold only their own rows and keys. As the user role with one user's id: only that user's tombstones, no row of the other's, no write to `haystash_sync`, no read of the server's state; with no id, nothing. |
| O2 | The cursor never misses a row, including one written by a transaction that commits after a later one. | `offline.rs` `o2_a_late_commit_is_never_missed` | A transaction writes and stays open; another writes and commits; the device syncs; the first commits; the device syncs again and has received each row exactly once. |
| O3 | Deleted rows reach the device; a purged range answers `410` and a full sync converges (server half). | `offline.rs` `o3_deletes_reach_the_device_and_a_purge_answers_410` | Pages of two bring every row once; a delete arrives as a key; a key deleted and written again is not deleted; the service key moving a row to another user is a delete for the first; after tombstones pass the retention, a cursor from before them gets `410` and one past them goes on; a full sync matches the table; deleting an account and dropping the table remove their tombstones. |
| O9 | Pings carry no row data and reach only the streams of the rows' owners; a stream ends when its session does. | `offline.rs` `o9_pings_reach_only_the_owners_streams` | Two users' streams: a write by one (and a service-key write of the other's row) is heard only by the owner, as `{"table":"notes"}` and nothing else; a third stream for one session is `429`; a suspended user's stream gets `closed` at the next check. |
| O10 | The server accepts an Offline cell only on an offline table, only into the writer's own rows, never from the service key; it opens only with the owner's keys. | `offline.rs` `o10_offline_cells_only_from_the_owner_on_offline_tables`; `crates/core/src/locked/cell.rs` `offline_cell_round_trips_and_is_its_own_kind` | Through the API and in Postgres: refused on a table that is not offline (`400 not_offline`, and the constraint), from the service key, into another user's row (also as the user role directly). Core: another user's keys, project, table, column or owner do not open it, and an Offline cell relabelled as Sealed (or the reverse) does not open. |
| O11 | Settling is compare-and-swap: a cell changed since the device read it is not replaced. | `offline.rs` `o11_settle_refuses_a_changed_cell` | For an Offline and a Sealed cell: the device reads, the cell changes, the settle replaces nothing; the old request shape is refused; read again, it settles. |
| O12 | A cursor survives nothing it should not. | `offline.rs` `o12_the_cursor_survives_nothing_it_should_not` | `410` for a tampered or garbage cursor, another user's, another table's, another `system_identifier` (a restore into another cluster, simulated), after `TRUNCATE`, a column added, and offline turned off and on. Added: `a_restored_watermark_resets_the_table_once`: a stored state from another cluster, or a purge watermark above the current transaction counter, resets the table once (one `410`, one full sync) instead of refusing for ever. Not tested: a cursor above the current transaction counter (a database restored to an earlier point in the same cluster), which cannot be forged without the server's key. |
| O13 | A replayed operation is applied once and answered with its first outcome. | `offline.rs` `o13_a_replayed_operation_is_applied_once` | An insert, an update and a delete sent twice with one operation id change the database once; the replay gets the first status; one id reused for another request is `409 op_reused`; an update or delete of a missing row is `404 row_gone`, also when replayed; bad ids and the service key are `400 invalid_op`; records go after 30 days. |

Offline tables (device side, in `packages/db/test/offline.test.mjs` against a real server, and
`scripts/e2e-offline.mjs` in a real browser):

| # | Guarantee | Test | What the test does |
|---|---|---|---|
| O4 | The local copy and the outbox hold no readable value at rest, ordinary columns included. | `O4: the local copy and the outbox hold no readable value, ordinary columns included`; e2e step `IndexedDB holds no readable value`; `crates/core/src/local.rs` tests | Writes known values, syncs, and searches every stored record (in Node and in the browser's IndexedDB) for them. Core: a record opens only with its key and its binding (server, user, store, key); a changed byte is refused; sizes are padded into buckets. |
| O5 | Offline writes replay in order, exactly once; a refused one is reported and dropped with what depends on it, not retried for ever. | `O5: offline writes replay in order, coalesced, exactly once`; `O5: a refused write is reported and dropped…`; `O13: a write whose answer was lost…` | Writes offline, reconnects, and checks the server's rows and the number of requests; a write the server refuses fires `error` and later writes to that row are dropped as `depends_on_refused`. |
| O6 | A column locked while a device was offline never receives plaintext from its outbox. | `O6: a column locked while a device was offline never receives plaintext` | Queues a write, locks the column on the server, reconnects: what reaches the server is a cell, never the text. |
| O7 | After an offline restart, ordinary columns read and locked values stay locked; writes to locked columns are sealed to the user's own public key and settle at the next unlock. | `O7: strict offline restart…` | Restarts with no network: locked values read as `{ locked: true }`, a new locked value is stored as an Offline cell, and after sign-in it is opened and settled into a Device cell with compare-and-swap. |
| O8 | Sign-out and a revoked device wipe the local copy; an ended session keeps it. | `O8: signOut is refused while writes are pending, then wipes…`; `O8: a revoked device wipes…`; e2e step `signing out in one tab wipes the local copy…` | Sign-out with pending writes is refused unless told to discard them, then the records and the storage key are gone; a revoked device's copy is gone at its next resume; an expired session keeps rows and outbox and replays after signing in again; sign-out in one tab wipes the copy in another. |

What these tests do **not** cover, stated so you can weigh them:

- L1 and L4 search a logical dump (`pg_dump`) and the planner statistics, not Postgres's table
  files, write-ahead log or backups. Old row versions that still hold plaintext are a known
  limit (3); the scrub test (`crates/db/tests/admin_api.rs`
  `scrub_route_rewrites_the_table_on_a_clean_connection`) reads the table file before and after
  a scrub when it can.
- L1 encrypts with the Rust client directly. The JavaScript client makes its decisions about
  what may be sent through the same Rust code (compiled to WebAssembly): which columns a request
  may name, what each written row becomes, and which rows are settled under which key. The
  server also refuses any value that is not a cell (`crates/db/tests/data_api.rs`
  `plaintext_or_stale_writes_are_manifest_stale`). JavaScript still decides when to fetch the
  manifest, how often to retry, where it stores things and whether it takes a Web Lock, and
  which stored factors it offers at sign-in; the list is at the top of
  `crates/db-wasm/src/lib.rs`, for a reviewer to check.
- L8's "a revoked device's open session ends at once" is tested at the Key Gate, not through
  `/v1`; it was checked by hand through `/v1` with the JavaScript client while writing these
  docs (the next request answered `401 unauthorized` and the client signed itself out).
- Timing (L7) is measured on one machine with a 100 ms tolerance, idle and under load; it is
  not a proof of constant time. When the slowest password hash comes near the 500 ms floor
  (an Argon2 hash at 64 MiB and 4 passes on a slow CPU can), the Key Gate logs a warning and
  raises the floor to twice that time, at most 2 s, until it restarts.
- Nothing tests the browser's storage of device secrets against other scripts on the page.

To run them (needs the private Postgres from `scripts/pg-dev.sh`):

```sh
cargo test -p haystash-core --lib locked
cargo test -p haystash-gate --test imports --test sessions --test password_checks --test signup
cargo test -p haystash-sdk --test account
cargo test -p haystash-db --test properties --test lock --test admin_api --test data_api
cargo test -p haystash-db-wasm --test client
node --test packages/db/test/
```

The guarantee tests passed on 3 December 2026 against Postgres 15. The tests marked "Added"
passed in the runs recorded for each fix the same day; this page was updated without running
them all again together.

## Independent review

Two internal adversarial reviews were run on 3 December 2026, by AI reviewers (Claude models,
each given the code and the contract but not the authors' reasoning) rather than by people:
one of the server side (the data
API, Postgres roles and policies, the lock procedure, the Key Gate) and one of the device side
(the client, the manifest checks, device approval, the importer). Each reviewer worked on its
own, read the code, and tried attacks against a real server and Key Gate in throwaway
databases and directories.

What they found, by class (the codes are the reviews' own and appear in commit messages):

- **A malicious server could obtain an opened value through settling (C1).** The device named
  each row to settle by the column the server called the primary key; a server could name a
  locked column and receive its opened value back. Now the key is taken from the row as the
  server sent it, before anything is opened, in Rust; a device refuses a table whose key is a
  locked column, and the server never reports one.
- **Device approval trusted a code the server sent (C2, H1).** A server could show the new
  device a code matching a device of its own, and so receive the user's root key, or hand the
  new device a root key it knew. Now the code is made on the new device, and half of it is a
  secret the server never sees.
- **The list of locked columns could be rolled back across browser tabs (H2).** Tabs overwrote
  each other's stored knowledge, so an old tab could store an older list. Now tabs only ever
  store a merge, and a tab that knows less than the stored state fetches the list again before
  it sends anything.
- **Pool exhaustion (H1, server side).** One anonymous client could take every Postgres
  connection. Now each address may have 8 `/v1` requests in flight, and the admin API and the
  background job have connections of their own.
- **Timing under load (H2, server side).** With the server loaded, an imported email could be
  told from an unknown one by how long sign-in took. Now password checks are limited and
  queued, the floor counts from the start of the check, and one address holds at most two
  places.
- **Shared database roles (H3).** The API roles were shared by every database on a cluster,
  and every database was open to `CONNECT`, so another project's role could act as any user.
  Now each project has its own roles and the database is closed to other roles.
- Smaller findings: unique-constraint errors that revealed other users' values; planner
  statistics that kept sampled plaintext; a dropped lock constraint that nothing showed;
  unlimited unfinished sign-ups; a purge that could remove a user's values while they claimed;
  two servers on one database; the example app on the console's origin; a server answer that
  made the client delete its factors; recovery under an email the server chose; key material
  not wiped; the importer's handling of source passwords, redirects and control characters.

Each of these was fixed with a regression test (the ones for the guarantees are named in the
table above). What the fixes left open, or what was not fixed, is in the known limits (18 to
28).

**This is not an external audit.** The reviews were done inside the project, by reviewers who
had the same repository and documents as the authors, and may share their blind spots. No
formal model covers Haystash DB; the earlier design's protocol models were removed in December
2026.

## Sign-in by your app (tickets)

An app that signs its users in itself gets a one-time **ticket** for a user from its backend
(`POST /v1/auth/ticket`, service key only) and the client hands it to the Key Gate in place of a
password ([Concepts](CONCEPTS.md#sign-in-by-your-app-tickets), [SPEC §7, item 17](SPEC.md#7-key-gate-changes)).
A ticket says who the user is; it never releases or replaces a key.

**Review status: this path is newer than the reviews above.** On 3 December 2026 it had two
security reviews by AI reviewers (Claude models), one of the server side and one of the client,
each reading the code once; neither found a way to reach keys. They found three things that
were then fixed: an email lookup that a backend could have pointed at another account, a session
that could revoke devices before it belonged to a device, and device factors that were not
offered when an account moved from passwords to tickets. The fixes on the client were read again
by a reviewer, who found one more thing (a server staging six failed first sign-ins in a row
could push a device's real factors out of its storage); that was fixed with a limit of three.
The fixes on the server, and that last fix on the client, were read by the project's
coordinator (also an AI), not by an independent reviewer. No outside audit.

**What the platform can and cannot do with this.** Whoever holds the service key (your backend,
and so anyone who takes it, and the server operator) can get a ticket for any user, including
users who sign in with a password. With it they can:

- act as that user for data that is not locked. They could already: the service key reads and
  writes every row.
- enrol the first device of a user who has never signed in. The real user then finds the
  account taken and cannot get in. That is visible to them, not silent, but it is a takeover:
  values waiting for that user would then be sealed to the attacker's device (while they
  waited, the service key could read them anyway).
- start a request to approve a new device. It goes through only if the real user types the
  code shown on that device into one of their own devices.

They cannot unlock a device's keys without that device, cannot open a recovery wrap without
the recovery code, and so cannot read anything a user's own device has locked.

This holds whether or not your app uses tickets: the route is there for every server, and the
service key is enough.

What else is true of tickets, and what your app must do:

- A ticket is 256 random bits, good for 60 seconds and for one use. The Key Gate keeps only its
  SHA-256 hash, and at most five unused tickets per user (the oldest is dropped). Unknown, used
  and expired tickets get the same answer, and redemption is limited per client address.
- **Your backend must mint a ticket only for the user its own session proves.** Take the id
  from your session, never from the request. A backend that mints for whatever id it is sent
  lets anyone sign in as anyone (to everything not locked, and to the keys of accounts that
  have never signed in).
- **Sign the person out of Haystash when your app signs them out:** call `signOut()` on the
  client. A Haystash session is separate from yours; it does not end when your cookie does.
- With `HAYSTASH_PASSWORD_SIGNIN=off` the Key Gate's own password routes (`/gate/v1/signup` and
  `/gate/v1/login`) are closed (`403 password_signin_off`), so nobody can create an account
  with a password beside the ones your app manages. An account made through tickets has no
  password, and `/login` answers it as an unknown email.
- The email and name sent with a ticket are for display in the console. They never sign anyone
  in, a mint never changes an account that has a password, and a display email is never a
  lookup key: the Key Gate's directory finds only accounts that have a password.
- **Mint only for ids your app assigned.** Ids the Key Gate makes for password accounts
  (`u_…`) and your app's ids share one namespace, and ids are visible to other users in
  `owner` columns. A backend that mints for an id a user could choose (a username they pick)
  can hand a stranger a session for someone else's account.
- A session that does not belong to a device yet (straight after a ticket or a password, before
  this device has unlocked or enrolled) cannot revoke a device
  (`403 device_required`). So a stolen ticket, or the service key, cannot lock a user's devices
  out through the Key Gate. (The service key can still delete rows; that was always so.)
- If the first sign-in on a device loses its connection at the last step, the device marks what
  it stored as unconfirmed and enrols again with the next ticket. It never does this over
  factors it knows were confirmed, whatever the server says.
- Smaller things that are as they are: when a device the server lists as active is refused all
  the same, the app must fetch a new ticket (nothing is lost; the device then signs in as a new
  device). And as with a password, if the answer to "replace my recovery code" is lost on the
  network after the server applied it, the old code has stopped and the new one was never
  shown: ask for another one from a signed-in device.

## Passkeys

A passkey can take the place of the recovery code for a person whose browser can do it
([Concepts](CONCEPTS.md#ways-into-an-accounts-keys), [SPEC §7, item 18](SPEC.md#7-key-gate-changes)).
It is one more sealed copy of the way into the person's keys, kept by the Key Gate beside the
recovery copy. An account can hold up to 10.

**Review status.** On 4 December 2026 passkeys had two security reviews by AI reviewers (Claude
models), one of the server side and one of the client, each reading the code once, and a second
read of the client's fixes. Neither found a way to reach keys. What they found and what was
done: a server could steer a password sign-in's passkey prompt towards another account of the
same person (fixed: the browser's passkey chooser now shows the account's email); the client
made a request to the server between the click and the browser's prompt, which strict browsers
refuse (fixed); a server can claim a passkey copy was stored when it was not (not fixable from
the client: an app should keep offering a second way back). The browser checks use Chromium's
simulated authenticator; **no real phone, fingerprint reader or password manager was tried**,
and a passkey carried to a second device could not be simulated (the check clears the site's
storage instead, which is the same situation for the code). No outside audit.

**What protects the copy.** Two halves, held by different parties, and the copy opens only with
both:

- the passkey's **secret answer**: 32 bytes the passkey gives for a fixed question (the WebAuthn
  "PRF" extension). The passkey gives it only after the person's fingerprint, face or device
  PIN, and only to a page on the site's own address. It goes from the browser straight into
  the client's Rust code, and is never stored, logged or sent to any server;
- the **Key Gate's half**, stored under the Key Gate's master key, as the recovery secret is.

The copy is also bound to the user and to that passkey's id, so a server cannot make one
account's copy open for another.

**The server never checks a passkey signature, and that is fine.** Usually a passkey is a way
to sign in: the server sends a challenge and checks the signature that comes back. Here the
passkey signs nobody in. The person signs in as before (password or ticket), and the passkey
only supplies the secret answer. Any live session of the account can fetch the copy and the
Key Gate's half (counted against the account's recoveries per day, 5 by default, shared with
the recovery code and the Keeper). Without the passkey's answer that is useless, and nobody,
the server included, can work the answer out. A signature check would add nothing: what
protects the copy is the answer, not a check the server could skip.

**Who is now trusted.** Whoever keeps the passkey: Apple (iCloud Keychain), Google (Google
Password Manager), a password manager such as 1Password or Bitwarden, or a hardware security
key. Synced passkeys are copied to every device signed in to that Apple, Google or
password-manager account. So anyone who can use the person's passkey, and can also get a
session for the Haystash account, can open their keys. Getting a session takes the password,
or a ticket, which your backend (and anyone with the service key) can mint for any user. This
is the same shape as the recovery code (the code plus a session opens the keys); what changes
is that the person's Apple, Google or password-manager account now guards the secret, in
place of a piece of paper. Those providers say passkeys are end-to-end encrypted in their
sync; Haystash relies on that and cannot check it.

**A passkey works only on the site's own address.** A passkey belongs to one site: by default
the host name of the page that made it (an app can set a parent domain with
`createClient(url, { passkeys: { rpId: 'example.com' } })`). Move the app to another domain and
browsers will not offer the passkey there, so it can no longer open anything. Before moving,
make sure people have a recovery code or a second signed-in device, which can approve a device
on the new address.

**Which browsers.** The secret answer (PRF) is newer than passkeys themselves, and support
depends on the browser, the system and the passkey provider together. Recent versions of the
big browsers with their platforms' own passkeys have it; older systems, some password managers
and some security keys do not. The client cannot always tell in advance:
`passkeys.supported()` only says the browser does not report it missing. If the passkey that
gets made gives no answer, `addPasskey` fails with `passkey_unsupported` and nothing is stored.
These docs do not list versions because none were tried for them; the repository's tests use a
stand-in for the browser's passkey interface.

**People who end up with no backup.** An app shows the recovery code only when a passkey is not
possible or the person declines it. A person with one device, no passkey and no saved recovery
code loses their locked data if that device is lost. A person whose only backup is a synced
passkey loses it if they lose the device and also lose their Apple, Google or password-manager
account.

Smaller things:

- Deleting a passkey in the provider (for example in iCloud Keychain) does not remove it from
  the account's list; `removePasskey` does. The list then shows a passkey that can no longer be
  used, which does no harm.
- Removing a passkey needs a session that belongs to a device, and no signed proof. A stolen
  device session can remove a way in; it cannot add one or open one.
- The challenge sent to the passkey is random and checked by nobody; it is there only because
  WebAuthn requires one.

## The Keeper: a weaker promise, off by default

**Read this before turning it on.** The Keeper is an optional service that lets a person set up
a new device with nothing but their Google or Apple sign-in
([SPEC §7, item 19](SPEC.md#7-key-gate-changes), [§13](SPEC.md#13-the-keeper-optional-not-sealed-in-this-version)).
It is off unless the server runs with `HAYSTASH_KEEPER=on`, and even then it applies only to
the accounts where the app stored a Keeper copy (`setKeeper`). Everything else on this page
holds for accounts without one.

**Review status.** On 4 December 2026 the Keeper, the Key Gate's side of it and the client had
the same AI reviews as passkeys (above). Their main findings are stated in this section rather
than fixed, because they follow from the design: a dishonest app backend can open accounts that
have a Keeper copy, and can forge a copy for accounts that do not. One practical defect was
fixed (a copy set up on the web did not open from a phone app, because the secret depended on
the client id). The fixes to the Keeper itself were read by the project's coordinator (also an
AI), not by an independent reviewer. **The Keeper has never been run sealed, against real
Google or Apple sign-in, or behind real TLS**: its tests use a local stand-in for the sign-in
provider. No outside audit.

**This is a much weaker promise than passkeys or the recovery code. Turn it on only if your
app accepts that.** With a passkey or the recovery code, the server's operator and your backend
can open nothing. With a Keeper copy, several parties can, each on their own.

**This version of the Keeper is not sealed: it runs as an ordinary program, so its operator can
derive every secret.** The Keeper holds one master key, and each person's Keeper secret is
worked out from that key, the app's label and the person's Google or Apple account id. Whoever
runs the Keeper, or gets onto its machine, or reads its master key file, can work out any
person's secret without their sign-in. The Keeper says so in its log at every start, and
`/v1/info` answers `sealed: false`.

**For an account with a Keeper copy, each of these can open its keys, on their own:**

- **Whoever controls the person's Google or Apple account.** With it they sign in to your app,
  get a session, and get the Keeper's secret. A stolen or taken-over Google or Apple account
  is enough. (Google or Apple themselves can issue a valid sign-in for any of their accounts,
  so they are on this list too.)
- **Your app's backend, if it acts dishonestly.** It runs your app's Google or Apple sign-in,
  so it can ask Google or Apple for a token made for a one-time key of its own (the next time
  the person signs in, or silently while they are signed in to Google or Apple), get the
  Keeper's secret with it, and fetch the Keeper copy and the Key Gate's half with a ticket it
  mints. So can anyone who takes over that backend.
- **Whoever runs the Keeper, together with any way to get a session for the person** (the
  service key, or a stolen ticket). In this version that is anyone who runs it or reads its
  master key. A sealed Keeper would narrow this to whoever can change the program that runs
  sealed. If the same people run the Keeper and the database server, they alone can open every
  such account.

**What it still protects against:** a copy of the database or a backup, a database
administrator, and a stolen service key, each on their own; and a token merely copied from
logs, a database or the network (see the nonce, below).

**It reaches accounts that never chose it.** Once your app's client is configured with a
Keeper, a new device will accept a Keeper copy for any account. A dishonest backend working
with the database server can hand a new device a copy it forged around keys of its own choosing
(a new device has nothing to check the account's real keys against), and everything that device
then writes is readable by them. A passkey copy or a recovery-code copy cannot be forged this
way, because the forger would need the passkey's answer or the code. Configuring a Keeper is a
decision for all of your app's users, not only those who use it.

**Nobody is told.** The only trace of a Keeper recovery is the `keeper_recovery_started`
event in the account's log. The person is not notified.

**What the nonce does, and does not do.** Before the sign-in, the client makes a one-time key
in its Rust code and gives the app a nonce computed from it; the app passes that nonce to
Google or Apple, so the id token that comes back names it. The Keeper accepts a token only
together with the one-time key it names, and seals its answer to that key. So a token that an
honest app's page obtained is of no use to anyone who merely copies it. It does not stop a
backend that runs the sign-in itself: it can ask for a token with a nonce of its own (above).
The Keeper refuses every bad token with the same answer (`401 invalid_token`) and allows 30
requests a minute per address.

**A leaked secret stays valid.** A person's Keeper secret never changes. Setting the Keeper copy
again does not shut out a secret that leaked; removing the copy (`removeKeeper`) does.

**It only fits apps that sign people in with Google or Apple** (another OpenID Connect provider
can be configured by its issuer and key address; Google and Apple are the presets). If your app
signs people in some other way, the Keeper has nothing to check.

**What sealing still needs.** None of this is built or tested:

- an enclave image (the Keeper built to run in sealed hardware);
- the master key released only to that image, by the cloud's key service, on the strength of
  the enclave's attestation;
- TLS that ends inside the enclave, so the machine around it cannot see tokens or feed it false
  Google or Apple keys;
- a published, reproducible build;
- a check of the attestation by the client, or by outside auditors.

How to run the Keeper as it is today, and that list as a checklist:
[`deploy/keeper.md`](../../deploy/keeper.md).

## Known limits

From the design:

1. **A compromised server can replace a locked value** with one of its own, or swap two of one
   user's cells in the same column. It cannot read them. A database administrator can do the
   same at any time: every user's public key is in the Key Gate's tables, so they can write a
   Sealed cell that the owner's device opens and settles as the owner's own value (and, while
   a column is `locking`, a Waiting cell). They can also swap cells at any time. On an offline table, anyone holding the owner's session (a stolen token, or the
   service key through a ticket) can do the same: an Offline cell needs only the owner's public
   key, and the owner's device settles it as its own value. Settling is compare-and-swap, so a
   planted cell never overwrites a newer one, but nothing tells an Offline cell the owner's
   device wrote from one written by someone with the session. Locked values are confidential,
   not tamper-proof.
2. **The platform ships the app code.** A malicious update can read data after the user
   unlocks. This includes the client itself: an app that imports it from the database server's
   `/sdk/` lets that server change the code that runs with the user's keys. Bundling
   `@haystash/db` with your app keeps the two apart. The fingerprint (SHA-384) of every file of
   the client is published in `packages/db/FINGERPRINTS.json`, and
   `node scripts/sdk-fingerprints.mjs --verify <server address>` compares what a server serves
   with it. That check catches a server that serves changed code to everyone. It does not catch
   one that serves changed code to a single visitor; only bundling does.
3. **Values that were readable before a column was locked** may survive in backups, logs,
   replicas and old database pages. Scrub removes old row versions from the table file only. The
   claim is "unreadable to the server since this date".
4. **Losing every way in loses the locked data:** every device, every passkey and the recovery
   code (and the Keeper, for an account that has one). Nobody can recover it.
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
    purge waiting values, import users, rotate the service key and skip manifest versions. It
    cannot read locked values. Ten wrong tokens from one address block that address for 2
    seconds.
14. **Restoring an older backup, or resetting a development server,** makes devices that saw a
    newer list of locked columns refuse the server. After a restore the operator can recover
    them ([Self-hosting](SELF_HOSTING.md#restoring-a-backup)); after a reset, users must clear
    the site's data. This is the rollback protection, and it is also an availability risk.
15. **One server process per database, and no failover.** A second server on the same database
    refuses to start (a Postgres advisory lock, held on a connection of its own).
16. **The server speaks plain HTTP.** TLS must come from a reverse proxy in front of it.
17. **Not audited**, and a prototype: version 1. See [Independent review](#independent-review).

Found by the reviews, or left by their fixes:

18. **Unique and foreign-key constraints reveal that a value exists.** Postgres checks them
    across every user's rows. A user is told only `409 conflict`, with nothing named, but that
    answer still says some row, possibly another user's, holds the value. Make uniqueness per
    owner (`UNIQUE (owner, x)`), not global, wherever a value is personal.
19. **No email verification.** Anyone can sign up with an address they do not own. Unfinished
    sign-ups are removed after 24 hours, and one address may start 100 sign-ups per hour
    (`HAYSTASH_SIGNUPS_PER_HOUR`).
20. **Many addresses can still fill the sign-in queue.** One address holds at most two places
    in the password-check queue, so one address cannot keep others out; many addresses
    together can (`429` for everyone until they stop). That needs a filter upstream (a proxy or
    a service that limits abusive traffic); proof of work or fair queueing is not built.
21. **Postgres 15 and other `CREATEROLE` roles.** On Postgres 15 any role with `CREATEROLE` can
    alter any non-superuser role on the cluster, including this server's. Do not share a
    Postgres 15 cluster with another such role (another project's server included). From
    Postgres 16 this is no longer so; the Postgres 16 path was not run on the machine these docs
    were written on.
22. **The server refuses to start when a lock constraint is missing or altered.** A running
    server shows it and offers Repair (`POST /admin/tables/{t}/policies/repair`); a server
    starting finds it and stops, with an error naming the table and column. Put it back by hand
    ([Self-hosting](SELF_HOSTING.md#a-lock-constraint-is-missing)), then start the server.
23. **Planner statistics.** Postgres keeps samples of column values for its query planner. When a
    lock starts, the column's statistics target is set to 0, so Postgres keeps no samples of it,
    and scrub runs `VACUUM (FULL, ANALYZE)`, which rebuilds the table's statistics. A column
    locked before this change keeps its old target until its constraint is next written or the
    table is scrubbed. Statistics in backups taken before are out of reach, as in limit 3.
24. **A purge on a very large table holds it.** A purge locks the table exclusively while it
    looks up the remaining owners in the Key Gate, and again just before it commits. Nothing
    else can read or write the table meanwhile.
25. **The lock's background job has known gaps.** If the step that tightens a column's
    constraint and the step that signs the list saying `locked` are separated by an
    interruption (the request that ran them was cancelled, or the process stopped), the column
    shows `locking` until the next schema change or the next start completes it; the
    background job does not. Values are protected throughout: the constraint is the stricter
    one.
26. **Key material in memory.** The Rust code wipes secrets, key seeds, the approval secret and
    the post-quantum private keys when it drops them (by overwriting, not with a dedicated
    crate). It cannot wipe copies left by moves, the working copies the post-quantum library
    makes on the stack while it signs or opens, or anything in JavaScript: the device factors
    as read from storage, passwords as typed, the session token, the recovery code, the
    approval code, and every opened value. Those stay in memory until it is reused.
27. **Device factors on disk outside a browser.** `fileStorage(path)` keeps a device's factors
    and session in a plain JSON file, readable only by its owner (mode 0600) but not encrypted:
    anyone who can read the file can act as that device. Browsers keep them encrypted under a
    non-extractable key in IndexedDB.
28. **Without Web Locks** (Node, or a browser too old to have them), tabs and processes sharing
    storage cannot take a lock: each write of the list's state is read back and merged again if
    another wrote meanwhile, and a tab's knowledge of locked columns can lag until its next
    request, which reads the stored state first.
29. **The service key can sign in as any user through tickets** (see
    [Sign-in by your app](#sign-in-by-your-app-tickets)): it can take an account that has
    never signed in, and start device-approval requests the real user must confirm. It cannot
    read locked values. This path has had AI security reviews only (see that section), and no
    outside audit.

Added with passkeys and the Keeper (AI reviews only; see those sections):

30. **Passkeys move trust to the passkey provider and tie the account to one site address.**
    Whoever can use a person's passkey (their Apple, Google or password-manager account) and
    can get a session for them opens their keys. A passkey works only on the site's own
    address: moving the app to another domain strands it. Browser support for the passkey's
    secret answer is recent and uneven, and was not tried on real browsers for these docs. See
    [Passkeys](#passkeys).
31. **The Keeper is a much weaker promise, and this version is not sealed.** For an account
    with a Keeper copy, each of these can open the person's keys on their own: whoever
    controls the person's Google or Apple account; the app's backend, if it acts dishonestly;
    and whoever runs the Keeper, with any way to get a session for the person (the service
    key, a stolen ticket). The only trace is a `keeper_recovery_started` event in the
    account's log. The Keeper runs as an ordinary program, so its operator can derive every
    secret it gives out. Off by default. See
    [The Keeper](#the-keeper-a-weaker-promise-off-by-default).

What is planned next is listed in the [README](README.md#whats-next).

32. **The Key Gate's integrity checks are against SQL access, not against the server.** Rows that
    grant power in `hs_gate` carry a MAC, and the list of locked columns is anchored outside
    Postgres (`manifest.anchor` in the data directory; Haystash Cloud keeps it in its control
    database). These stop someone who has SQL access but not the master key. They do not stop
    deleting rows, cutting the end off the access log, putting back an older copy of a whole
    row, or resetting the attempt counters, and the tables of pending approvals and imported
    users' metadata carry no MAC. Whoever holds the master key (the server operator)
    can rewrite anything. The anchor trusts the first version it sees, so a database rolled back
    before the anchor existed is not caught. Restoring a backup needs the `manifest.anchor` of
    the same backup, or the server will not start
    ([Self-hosting](SELF_HOSTING.md#restoring-a-backup)).
33. **End-to-end post-quantum protection covers locked values only.** Locked cells and keys use
    hybrid X25519 + ML-KEM-1024 and Ed25519 + ML-DSA-87 end to end. Everything else (unlocked
    columns, passwords sent at sign-in, the admin token and service key, Waiting cells) is
    protected in transit by TLS. Haystash's own TLS (rustls with `aws-lc-rs`) and the Caddy that
    the reference deployment installs (2.10+) offer the hybrid post-quantum key exchange
    X25519MLKEM768. A proxy you put in front yourself must offer it too; check with
    `scripts/pq-tls-check.py`. Traffic sent before December 2026 used classical TLS, so rotate
    the service key and admin token. See [Is Haystash quantum-proof?](../QUANTUM.md).

Added with offline tables (server side; see [SPEC §6.4](SPEC.md#64-offline-tables)):

34. **A long or idle transaction anywhere on the Postgres cluster delays sync** for every
    offline table (it never loses rows). The server ends its own transactions left idle for 60 s
    (`idle_in_transaction_session_timeout`, set on each connection after it connects, so it also
    works through PgBouncer); other sessions on the cluster are not its to limit.
    `GET /admin/overview` shows the lag (`sync_lag`).
35. **Deletions leave metadata for 30 days.** `haystash_sync.tombstones` keeps each deleted
    row's key, owner and time (`HAYSTASH_TOMBSTONE_DAYS`), and `haystash_sync.applied` keeps
    each outbox operation's id, a hash of the request and its status for 30 days. No row data is
    kept in either.
36. **A restore into the same cluster is not always detected.** A cursor is refused after a
    restore into another cluster, a point-in-time recovery or a failover (a new timeline, seen as
    soon as the new primary writes), `TRUNCATE`, schema changes and offline being turned off and
    on. After a restore into another cluster, or when a restored purge watermark is ahead of the
    cluster's transaction counter, each offline table is reset at its first sync: devices sync
    from the start once instead of being refused for ever. A logical dump restored into the same
    cluster keeps its identity and its counter, so a device may keep rows deleted between the
    backup and the restore. After restoring, turn offline off and on for each offline table (a
    new generation makes every device sync again from the start).
37. **Pings come only from writes through `/v1`.** Writes made with SQL, by the sealer or by the
    admin bulk insert reach devices at their next poll (every 45 s, on focus and on `online`).
    A ping tells a user's own devices when their rows changed, and nothing to anyone else.
38. **The ping stream checks the session every 60 s.** A revoked or suspended session's stream
    stays open until the next check; every request it leads to is refused at once.
39. **Turning offline on widens lock constraints without rechecking old rows first.** The wider
    check is added `NOT VALID` (it cannot fail a row that passed the narrower one) and validated
    just after, without blocking writes. Until then the server accepts that one form unvalidated,
    on an offline table only, and devices don't see the table as offline. Someone who can change
    the table's constraints directly could leave non-cell values behind it, but could already
    write to the table directly; validation then keeps failing, with a warning in the log.

Added with offline tables (device side; see [SPEC §8.1](SPEC.md#81-offline-tables-client)):

40. **The device's copy is as safe as the device.** Each record is encrypted under a storage key
    kept on the device (in a browser, wrapped by a WebCrypto key that can't be exported, in the
    same browser profile). This keeps values out of the browser's storage files in readable
    form; it does not stop malware on the device, or someone using the unlocked profile.
    Locked values in the copy are cells, and stay unreadable until the user unlocks.
41. **Some metadata is readable on the device.** The storage keys of records show the server
    address, the user id, table names, row primary keys, how many rows there are and when
    writes were queued. Values are not.
42. **The copy is wiped only when the device can tell.** Sign-out wipes it. A revoked device
    wipes it at its next resume or sign-in (with `persistSession: false` there is no resume).
    An expired session, a suspended user and a deleted account keep it, because the device
    cannot tell a deletion from a suspension; it stays until someone signs out on that device.
43. **Conflicts are settled per column, last writer wins.** Two devices editing the same column
    of the same row offline: the one that reaches the server last wins; text is not merged.
44. **A write queued for more than 29 days is dropped, not sent** (`op_expired`), because the
    server keeps the record that makes a replay safe for 30 days.

## When Haystash hosts your project

Haystash DB can also be run for you by Haystash (see the
site's `hosted.html`; the hosted control plane is not part of this repository). Then Haystash is the **server operator** and the
**malicious server** of the [threat model](#threat-model), for every hosted project. Nothing
about locked columns changes; who holds what does.

What Haystash holds for each project:

- **The project's Postgres**, one database per project, at Neon (our database provider): your
  tables, and the Key Gate's tables (schema `hs_gate`) with their secrets encrypted under the
  project's master key.
- **The project's master key, admin token and database connection string**, encrypted under
  one control master key, in our own control database. The control master key is never in a
  database: it is a file given to the program (`HAYSTASH_CLOUD_MASTER_KEY_FILE`), and the plan
  is to keep a second, offline copy.
- **Your developer account**: email, Argon2id password hash, plan, usage, Stripe customer id.
  Card details are held by Stripe; we never see card numbers.
- **Each project's manifest anchor** (the newest version of its list of locked columns and the
  hash of that list) in the control database, outside the project's database, so that rows of
  that list rolled back in the project's database stop the project from loading (limit 32).

What Haystash **can** do with that, like any operator of a self-hosted server: read and change
every column that is not locked; see every app user's email, the password hashes of imported
users, and the passwords sent at sign-in (they pass through our program); act as the Key Gate,
so act as any user for unlocked data and take over accounts that have never signed in; replace
a locked value with one of its own (limit 1); pause, delete and restore projects; and serve
altered client code to apps that load it from the project's `/sdk/` (limit 2: bundle the
client).

What Haystash **cannot** do: read a locked value. Each user's key needs a factor that only the
user's device, recovery code or passkey holds; the Key Gate's factor, which we hold, does not
open it alone. A copy of a project's database, even together with our control master key and
every project's master key, opens no locked value. Neon, holding the databases, sees locked
values and the key store only encrypted, and your unlocked columns in the clear.

Other things to know:

- **One program serves every project**, each project in its own compartment with its own
  database, pools and keys. Only the host router picks a compartment, and a request for one
  project (wrong host, path or header tricks, another project's tokens) must never reach
  another. A bug in that one program could still affect every project at once.
- **Developers never get the admin token.** The dashboard acts on a project through the
  program, adding the token itself; the command-line tool uses a revocable per-project CLI
  token.
- **Every action on the operator's admin page is in an audit list** (who, what, when). That
  records what the admin page does; it does not stop someone with access to the machine.
- **Backups:** Neon keeps 7 days of history per project; a restore brings data and key store
  back to the same moment. Losing the control master key would lock every hosted project's
  users out of their locked data for good, which is why it is kept in two places.
- **Not reviewed from outside**, like the rest of Haystash DB.

## Reporting a vulnerability

Report privately, as described in the repository's [`SECURITY.md`](../../SECURITY.md). Do not
open a public issue. Haystash DB is in scope: `crates/db`, `crates/gate`, `crates/core`
(`src/locked/`, `custody.rs`), `crates/keeper`, `crates/db-wasm`, `packages/db`, `packages/cli`, `apps/console`
and the journal (`apps/site/demo`), and so is the hosted service. A failing test, or a change to one of the tests above that shows a guarantee
does not hold, is the most useful report.

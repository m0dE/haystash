# Self-hosting

*This page is for whoever runs a Haystash DB server: on one machine with Docker Compose, or by
hand. It lists every setting, how to put TLS in front, TLS to Postgres, what to back up and how,
upgrades, limits and timeouts, and how to run the tests. Read the warnings in bold; most of them
are about not losing every user's data.*

## What runs

```
 browsers, apps, backends
        │ HTTPS
        ▼
 reverse proxy (TLS)                      ← you provide it
        │ HTTP
        ▼
 haystash-db  (one process)               data directory (back it up)
   /gate   Key Gate ───────────────────▶  gate.master.key            the key that opens the Key Gate's secrets
   /v1     data API                       admin.token, service.key.hash
   /admin  admin API
   /console/  /sdk/                       static files (and /journal/, /offline-notes/ with HAYSTASH_EXAMPLES=1)
        │ SQL (TLS if sslmode=require)
        ▼
 Postgres 15 or later                     tables, metadata schema "haystash",
                                          Key Gate schema "hs_gate" (users, devices, keys,
                                          signed list of locked columns)
```

- **One server process per database, enforced.** The lock that serialises schema changes lives in
  the process, so the server also holds a Postgres advisory lock on a connection of its own: a
  second server started on the same database refuses to start ("another haystash-db server is
  already running on this database"). If that connection drops and another server takes the
  lock first, the running server stops. There is no failover.
- **The data directory and Postgres belong together.** Back them up together and restore them
  together (see [Backups](#backups)).

## Docker Compose

> **Not verified on the machine these docs were written on:** `docker build -f Dockerfile.db`
> and the CI workflow were not run. `docker compose -f deploy/docker-compose.db.yml config`
> was, and parses.

`deploy/docker-compose.db.yml` runs Postgres 17 and the server.

```sh
cp deploy/db.env.example deploy/.env
# Put two different long random passwords in deploy/.env (letters and digits only):
#   POSTGRES_PASSWORD=$(openssl rand -hex 32)
#   HAYSTASH_DB_PASSWORD=$(openssl rand -hex 32)
docker compose -f deploy/docker-compose.db.yml up -d --build

# First start: the server prints the admin token and the service key once, in its log.
docker compose -f deploy/docker-compose.db.yml logs server | grep -E 'Admin token|Service key'
```

Then open <http://127.0.0.1:7400/console/> and sign in with the admin token. The admin token is
also in the data volume (`docker compose -f deploy/docker-compose.db.yml exec server cat /data/admin.token`).
The service key is kept only as a hash: copy it now, or rotate it later in the console.

What the compose file sets up:

- Postgres is not published on the host; only the server reaches it.
- The server connects as `haystash_server`, created on the first start by
  `deploy/db-init/10-haystash-role.sh`: it can log in, owns the `haystash` database, can create
  roles, and is not a superuser.
- The server is published on `127.0.0.1:7400` only. To serve other machines, put a reverse proxy
  with TLS in front (below).
- Two volumes: `postgres-data` and `haystash-data`. **Keep `haystash-data`.** It holds the Key
  Gate's database and master key. If it is lost, every user is locked out of their locked data
  for good, and nobody, including you, can get it back.
- Keep `deploy/.env`: the passwords are written into the Postgres volume on the first start.

## Running the binary yourself

```sh
cargo build --release -p haystash-db          # or a debug build to try it
DATABASE_URL=postgres://app_owner:PASSWORD@db-host:5432/myapp \
HAYSTASH_DATA_DIR=/var/lib/haystash-db \
HAYSTASH_WEB_DIR=/path/to/haystash \
  target/release/haystash-db
```

(The commands in these docs were run with a debug build.) The server stops cleanly on SIGTERM or
Ctrl-C.

## Settings

Each setting is an environment variable or a flag (`--port 9000` or `--port=9000`); a flag wins.
An unknown flag, or a value that does not parse, stops the server with a message.

| Variable | Flag | Default | Meaning |
|---|---|---|---|
| `DATABASE_URL` | `--database-url` | required | Postgres 15+ connection string. See [The Postgres role](#the-postgres-role) and [TLS to Postgres](#tls-to-postgres). At start the server waits up to 60 s for Postgres to accept connections. |
| `HAYSTASH_DATA_DIR` | `--data-dir` | `.haystash-db` | The data directory: the Key Gate's master key, the admin token, the service key's hash. Created with mode 0700; secret files 0600. Back up all of it together with Postgres. |
| `PORT` | `--port` | `7400` | Listen port. |
| `HAYSTASH_BIND` | `--bind` | `127.0.0.1` | Listen address. The Docker image sets `0.0.0.0`. |
| `HAYSTASH_ORIGINS` | `--origins` | none | Comma-separated browser origins allowed to call `/v1` and `/gate` from another site (CORS), e.g. `https://app.example.com`. `*` allows any. `/admin` never sends CORS headers. `/sdk/` is always importable from any origin. |
| `HAYSTASH_WEB_DIR` | `--web-dir` | the repository the binary was built from, else the current directory | Where `apps/` and `packages/` are found for the console, the client and the example app. |
| `HAYSTASH_EXAMPLES` | `--examples` | `0` | `1` serves the example apps at `/journal/` and `/offline-notes/`. They share the console's origin, so they are off unless asked for; for trying the product, not for production. `scripts/db-dev.sh` turns it on. |
| `HAYSTASH_CONSOLE` | `--console` | `1` | `0` stops serving the console: `/console/` (and `/`, which leads there) answer 404. The admin API (`/admin`, behind the admin token) stays, for the CLI or your own tools. |
| `HAYSTASH_TRUST_PROXY` | `--trust-proxy` | `0` | Set to `1` only behind a reverse proxy that sets `X-Forwarded-For`. The per-address limits then use the last address in that header. Without a proxy, leave it off: clients could choose their own address. |
| `HAYSTASH_RATE_PER_SEC` | `--rate-per-sec` | unset | Requests per second from one client address, for `/v1` and the Key Gate alike, with bursts of twice that. 1 to 10000; the limit can be raised, not switched off. Unset: 50 for `/v1` and 20 for the Key Gate. |
| `HAYSTASH_SIGNUPS_PER_HOUR` | `--signups-per-hour` | `100` | Sign-ups one client address may start per hour, 1 to 100000. Raise it when many people sign up from behind one shared address. |
| `HAYSTASH_PASSWORD_SIGNIN` | `--password-signin` | `on` | `off` when your app has its own sign-in and signs people in to Haystash with tickets ([README](README.md#your-app-keeps-its-own-sign-in)): the Key Gate's own `/gate/v1/signup` and `/gate/v1/login` then answer `403` with code `password_signin_off`. Tickets work either way. Any other value stops the server. |
| `HAYSTASH_KEEPER` | `--keeper` | `off` | `on` lets accounts keep one more way into their keys with a Keeper, a separate service that trusts the person's Google or Apple sign-in ([Running a Keeper](#running-a-keeper)). A much weaker promise; read [Security](SECURITY.md#the-keeper-a-weaker-promise-off-by-default) first. Off: every `/gate/v1/keeper` route answers `403` with code `keeper_off`. Any other value stops the server. |
| `RUST_LOG` | | `info` | Log level (`warn`, `debug`, …). Logs go to standard output. |
| `NO_COLOR` | | | Set to turn off coloured logs (they are only coloured on a terminal anyway). |

Compose-only, in `deploy/.env`: `POSTGRES_PASSWORD`, `HAYSTASH_DB_PASSWORD` (required);
`HAYSTASH_PUBLISH` (default `127.0.0.1:7400`), `HAYSTASH_DB_IMAGE`, and the server settings
above.

A page on another origin also needs that origin listed: from a page at `http://127.0.0.1:27315`
with `HAYSTASH_ORIGINS=http://127.0.0.1:27315`, the client signed up and read back a locked
value; the same page at `http://localhost:27315` was blocked by the browser.

## Running a Keeper

Most servers do not need one: it is for apps that sign people in with Google or Apple and
accept a much weaker promise (for an account that uses it, the app's backend acting
dishonestly, or whoever runs the Keeper with the service key, can open the person's keys) ([Security](SECURITY.md#the-keeper-a-weaker-promise-off-by-default)).
The Keeper is a separate program, `haystash-keeper`, run apart from this server, ideally by
other people. **This version is not sealed: whoever runs it can work out every secret it gives
out.** How to run it, and what a sealed one would still need:
[`deploy/keeper.md`](../../deploy/keeper.md). Then set `HAYSTASH_KEEPER=on` here. Turning it
off again closes the routes; the Keeper copies already stored stay in the Key Gate's database
until each person removes theirs or their account is deleted.

## The Postgres role

The server's role must **own its database** and be able to **create roles** (`CREATEROLE`). At
start it:

- creates this project's two API roles if they are missing, `hs_user_<id>` and `hs_anon_<id>`,
  where `<id>` is the project id in lower case without its `p_` (both `NOLOGIN`, used with
  `SET ROLE` for each request). Roles belong to the whole Postgres cluster, so each project has
  its own; two projects on one cluster share none;
- takes `CONNECT` and `TEMPORARY` on its database from `PUBLIC`, so no other role on the
  cluster can connect to it. Another login role that should (a reporting tool, say) needs
  `GRANT CONNECT ON DATABASE myapp TO that_role`;
- refuses to start while any role other than its own is a member of its API roles (the message
  names the role);
- creates a schema `haystash` for its metadata, and removes `CREATE` on schema `public` from
  `PUBLIC`;
- moves a database from the earlier shared role names (`hs_user`, `hs_anon`) to its own roles:
  policies and grants are rebuilt and the old roles lose their grants on it. Drop the old roles
  once no database uses them.

```sql
CREATE ROLE app_owner LOGIN CREATEROLE PASSWORD '…';
CREATE DATABASE myapp OWNER app_owner;
```

- **Not a superuser.** The server needs no more than the above (tested:
  `runs_as_a_non_superuser_database_owner`), and a smaller role does less harm if its password
  leaks.
- **Not named `haystash`.** A role's default `search_path` starts with a schema of its own name,
  so tables a role named `haystash` creates by hand land in the server's metadata schema, not in
  `public` (checked: `CREATE TABLE docs_probe(x int)` as `haystash` went to schema `haystash`).
  The private cluster from `scripts/pg-dev.sh` uses a superuser named `haystash`; that is for
  development only.
- **Postgres 15 on a shared cluster.** On Postgres 15 a role with `CREATEROLE` can alter any
  non-superuser role on the cluster, this server's included. Do not share a Postgres 15 cluster
  with another `CREATEROLE` role, such as another project's server. From Postgres 16 this is no
  longer so (the server grants itself `SET` on its roles there); that path was not run on the
  machine these docs were written on, which runs Postgres 15 ([SPEC §4.1](SPEC.md#41-roles)).
- `scripts/db-dev.sh` makes such a role for development: `haystash_server`, with `LOGIN
  CREATEROLE NOSUPERUSER`, owning a database `haystash_dev` (both can be changed with
  `HAYSTASH_DEV_ROLE` and `HAYSTASH_DEV_DB`).
- The server only changes tables it manages: those with a row in `haystash.tables` or a locked
  column. Tables you create by hand in `public` are `private` (unreachable for users and
  visitors; the service key reaches them) until you set an access mode.

## The data directory

| File | Holds | If lost |
|---|---|---|
| `gate.master.key` | The key that encrypts the Key Gate's secrets, which are in Postgres (schema `hs_gate`) | **Every user is locked out of their locked data, for good.** |
| `admin.token` | The admin token, readable | A new one is made at the next start |
| `service.key.hash` | The SHA-256 of the service key | A new key is made and printed at the next start |
| `manifest.anchor` | The newest version of the list of locked columns the Key Gate signed, and its hash. The server refuses to start while Postgres holds an older list, so locks cannot be rolled back by deleting rows in SQL | Made again at the next start from what Postgres holds (the rollback check starts over from there) |

The Key Gate's tables (users, emails, password hashes, devices, wrapped key shares, imported
users, the signed list of locked columns) are in Postgres, schema `hs_gate`, which only the
server's own role can read. Their secrets are encrypted under `gate.master.key`, so a database
dump without the data directory opens nothing, and the data directory without the dump holds no
users. Losing the `hs_gate` tables locks every user out just as losing the key does.
Password hashes are encrypted too, and session tokens, tickets and invite codes are kept only as
keyed hashes, so the invite list (`GET /gate/admin/invites`) no longer shows codes: a code is
shown once, when it is made. Rows that grant power carry a MAC under the master key: a row
changed in SQL is refused and logged as `Key Gate integrity`. At start the server checks that its
own role owns `hs_gate` and everything in it and that no other role holds any right on it, and
refuses to start otherwise.

**Upgrading from a release that kept the Key Gate in `gate.db`.** The first start of this
release moves `gate.db` into Postgres, all of it in one transaction, and renames the file
`gate.db.migrated`; the log says how many rows moved. It does this once: it refuses if
`hs_gate` already holds users, or if the file's secrets do not open under `gate.master.key`
(the wrong data directory), and then stops without changing anything. Users signed in before
device-bound sessions sign in again. The move also checks the master key against a wrapped key
and the signed list of locked columns. A NUL character in a name is dropped; anywhere else the
move stops and names the table, column and row (no values), with the `sqlite3` command that
removes it. `gate.db.migrated` still holds the encrypted secrets and
password hashes: keep it with your backups until you trust the move, then delete it. Back up
both Postgres and the data directory before upgrading.

Keep the directory on persistent storage, readable by the server's user only. Resetting it on a
development server makes browsers that used the old one refuse the new one until their site data
is cleared ([Concepts](CONCEPTS.md#the-list-of-locked-columns)).

`scripts/db-dev.sh` prints the admin token at every start. That is for development only; in
production the token is printed once, on the first start.

## TLS in front

The server speaks plain HTTP. Anything beyond `127.0.0.1` must reach it through a reverse proxy
that terminates TLS: passwords, session tokens and the admin token travel in requests. Set
`HAYSTASH_TRUST_PROXY=1` so the per-address limits count the client, not the proxy.

An nginx server block that was run in front of a test server (with a self-signed certificate; the
console, `/v1`, `/gate` and the Node client all worked through it):

```nginx
server {
  listen 443 ssl;
  server_name db.example.com;
  ssl_certificate     /etc/ssl/db.example.com/fullchain.pem;
  ssl_certificate_key /etc/ssl/db.example.com/privkey.pem;
  client_max_body_size 8m;                     # the server's own request limit

  location / {
    proxy_pass http://127.0.0.1:7400;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
  }
}
```

Caddy (`reverse_proxy 127.0.0.1:7400`) or Traefik work the same way; they were not tried.

Make the proxy offer the hybrid post-quantum key exchange X25519MLKEM768, so recorded traffic
can't be decrypted later by a quantum computer. Caddy 2.10 or later does this by default. nginx
needs OpenSSL 3.5 or later and `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`. Check with
`python3 scripts/pq-tls-check.py db.example.com`.

## TLS to Postgres

Set `sslmode` in `DATABASE_URL`. The server takes it out of the string and handles TLS itself
(rustls), so its meanings differ from `libpq`'s:

| `sslmode` | Connection |
|---|---|
| none, `disable`, `allow`, `prefer` | **Plain, not encrypted.** For a Postgres on the same machine or a private network only. |
| `require`, `verify-ca`, `verify-full` | TLS, with the certificate chain **and** the host name checked against the system's trusted roots (stricter than `libpq`'s `require`, which checks nothing). Hosted Postgres needs one of these. |
| `sslrootcert=/path/ca.pem` (with one of the above) | Use that PEM file instead of the system's roots, for a database with its own certificate authority. |

- The `PGSSLMODE` environment variable is ignored: only the URL counts.
- The system's roots are `SSL_CERT_FILE`, else the usual bundle files (`/etc/ssl/certs/ca-certificates.crt`
  and others); the Docker image installs them.
- A connection that cannot do TLS fails at once with a message naming the host and port, never
  the URL (it may hold a password). An unknown `sslmode` is refused, with the list of accepted
  values.
- A plain connection to a host beyond the local network (not loopback, a Unix socket, or a
  private or link-local address) is allowed, with a warning in the log at start.
- The query cancel the server sends when a request is abandoned uses the same TLS settings as
  the connection.

Checked here: `require`, `verify-ca` and `verify-full` against a Postgres without TLS were each
refused (`server does not support TLS`); a missing `sslrootcert` file was refused; `prefer` with
`PGSSLMODE=require` connected in plain text. A TLS connection to a real TLS Postgres was not
tried on this machine.

## Backups

**Back up Postgres and the data directory together, at the same moment.** One without the other
is not a backup: Postgres holds your tables and the Key Gate's (users, their encrypted keys,
the signed list of locked columns), and the data directory holds the master key that opens
those keys.

The simplest consistent backup stops the server for the moment of the copy:

```sh
# stop the server (docker compose -f deploy/docker-compose.db.yml stop server, or SIGTERM)
pg_dump -Fc -f backup.dump "$DATABASE_URL"
cp -a "$HAYSTASH_DATA_DIR" backup-data            # all of it
# start the server again
```

Start the server only after `pg_dump` has finished: at start the server needs a brief lock on
each table it manages, and a dump still running holds those tables, so the server gives up
after 5 seconds with a message naming the table (a restart once the dump is done recovers).
When stopping, the server finishes work in progress first, which can take up to about a minute;
the Compose file allows 90 seconds.

Backups made before a column was locked, or before it was scrubbed, still hold its earlier values
in plaintext. Expire them on your own schedule.

## Restoring a backup

A restore brings back an older Key Gate, which signs an older list of locked columns than some
devices have already seen. Those devices refuse it (`manifest_rollback`), because they cannot
tell a restore from a server rolling a lock back. The steps below let them accept the restored
server again. They were run once for these docs, on a test server: a device that had seen
version 2 refused the restored version 1, refused the list after the skip while a column was
still missing (`manifest_downgrade`), and accepted it once that column was locked again.

1. **Keep users away until step 5.** Stop the reverse proxy, or leave the server listening on
   `127.0.0.1` only, so no device fetches the list halfway through.
2. **Restore Postgres and the data directory together, from the same backup**, with the server
   stopped:

   ```sh
   psql "$ADMIN_URL" -c "DROP DATABASE myapp WITH (FORCE)" -c "CREATE DATABASE myapp OWNER app_owner"
   pg_restore --no-owner -d postgres://app_owner@db-host:5432/myapp backup.dump
   rm -rf "$HAYSTASH_DATA_DIR" && cp -a backup-data "$HAYSTASH_DATA_DIR"
   ```

   Start the server. `GET /admin/manifest` shows the restored version. The data directory's
   `manifest.anchor` must come from the same backup: with a newer one the server refuses to
   start ("behind the version ... the manifest anchor holds"), because that is what a rollback
   in SQL looks like. If you restored Postgres alone on purpose, delete `manifest.anchor`
   before starting, then continue with step 3.
3. **Skip versions** past the highest one any device can have seen:

   ```sh
   curl -s -X POST $URL/admin/manifest/skip -H "x-admin-token: $TOKEN" \
     -H 'content-type: application/json' -d '{"by": 1000, "confirm": "skip"}'
   # {"manifest_version": <the restored version plus 1000>}
   ```

   This signs the same list again at the restored version plus `by` (1 to 1,000,000). It
   cannot drop a column or move a state back. To choose `by`: if you know the version just
   before the incident (from your logs, or a `GET /admin/manifest` you saved), use the
   difference plus a margin; if not, use a generous number such as 1000. Too small a number
   leaves some devices refusing; there is no harm in a large one. Skip **before** step 4, so
   that no version number devices have seen is signed again with a different list (devices
   refuse a second list at a version they have accepted, `manifest_equivocation`).
4. **Redo every change to the list made after the backup.** Lock again each column that was
   locked after it (in the console or with `POST …/lock`); drop again each locked column that
   was dropped after it. Devices refuse a list that lacks a column they have seen, or shows it
   in an earlier state.
5. **Let users back in.** Restart the proxy.

What users see:

- Everything since the backup is gone, including accounts created since (their locked data with
  them), devices enrolled since, and values written since.
- A device that opened the app between step 2 and step 5 got an error (`manifest_rollback` or
  `manifest_downgrade`) and stopped; reloading the app after step 5 works. With step 1, no
  device sees this.
- Devices enrolled since the backup are unknown to the restored Key Gate, so their users
  approve or recover them again, as on a new device (what the design says; not tried here).

Without the skip, every device that saw a newer list keeps refusing the server until its site
data is cleared.

## A lock constraint is missing

Each locked column has a constraint `hs_lock_<column>` that makes Postgres refuse plaintext.
Someone with direct access to Postgres can drop or change it.

- **While the server runs**, it goes on refusing plaintext through the API, shows the column
  with `constraint_ok: false` and the table with `policies_intact: false` (the console flags
  both), and refuses schema changes on that table with `409 manifest_mismatch`. **Repair** in
  the console, or `POST /admin/tables/{t}/policies/repair`, puts the constraint back when every
  value in the column is a cell or null; otherwise it answers `409 not_cells` with how many are
  not, and changes nothing.
- **A server that starts** with a constraint missing refuses to start, naming the table and
  column:

  ```
  haystash-db: column notes.body is locked in the manifest but has no hs_lock_body constraint in Postgres; the server will not treat a locked column as open. Restore the constraint (or the column from a backup)
  ```

  Put it back by hand, as the server's role, then start the server:

  ```sql
  ALTER TABLE notes ADD CONSTRAINT hs_lock_body
    CHECK (body IS NULL OR body ~ '^hs1\.[ks]\.[0-9]{1,10}\.[A-Za-z0-9_-]+$');
  ```

  That is the form for a `locked` column ([SPEC §4.4](SPEC.md#44-locked-columns-in-sql)). For a
  column that is still `locking`, the pattern also accepts Waiting cells:
  `'^hs1\.[ks]\.[0-9]{1,10}\.[A-Za-z0-9_-]+$|^hs0\.'`. If Postgres refuses the constraint,
  some value in the column is not a cell: find it with the same pattern
  (`SELECT … WHERE body !~ '…'`), and set it to `NULL` or restore it from a backup.

This was run once for these docs: the server refused to start with the message above, started
after the `ALTER TABLE`, and showed `constraint_ok: true`.

## Upgrades

1. Back up (above).
2. Stop the server, replace the binary and the static files (`apps/`, `packages/db/`), start it.
3. At start the server adds what is missing to its metadata schema and to the Key Gate database,
   and checks every lock constraint against the signed list of locked columns; a missing one
   stops it ([A lock constraint is missing](#a-lock-constraint-is-missing)). A database that
   used the earlier shared role names is moved to its own roles (see
   [The Postgres role](#the-postgres-role)).

There is one released version so far; an upgrade between versions has not been tested. There is
no downgrade.

## Limits and timeouts

| What | Value |
|---|---|
| Request body | 8 MiB |
| Rows per read / per insert / per admin bulk insert | 1000 / 1000 / 5000 |
| Filters per request / values in one `in` | 50 / 500 |
| Response size | 32 MiB |
| Query time | 10 s signed-in user, 3 s visitor, 60 s service key |
| Database connections | 16 for `/v1`; 4 more for the admin API and the background job, so a busy data API cannot stall them |
| Waiting for a database connection | 5 s, then `503 busy` |
| Schema changes waiting for a table in use | 5 s, then `409 busy` |
| `/v1` rate per client address | 50 per second, bursts of 100 (`HAYSTASH_RATE_PER_SEC`) |
| `/v1` requests in flight per client address | 8, then `429 rate_limited` |
| Key Gate rate per client address | 20 per second (`HAYSTASH_RATE_PER_SEC`) |
| Password checks | one per CPU core at a time, a queue of 8 per core, at most 2 places per client address; then `429` |
| Sign-ups started per client address | 100 per hour (`HAYSTASH_SIGNUPS_PER_HOUR`) |
| Unfinished sign-ups | removed after 24 hours |
| Failed sign-ins per email | 8, then that email is locked for 10 minutes |
| Wrong admin tokens per address | 10, then 2 s |
| Failed sign-in answer | at least 500 ms, counted from the start of the password check; raised to twice the slowest hashing time, at most 2 s, when hashing comes near it |
| Sealer | right after a lock starts, then every 60 s while a column is locking |
| Row counts in admin responses | `null` if counting takes over 10 s |
| Startup wait for Postgres | 60 s |
| Admin deletions of users or imports | 20 per hour (fixed in this version) |
| Sessions | 7 days |

## Running the tests

```sh
scripts/pg-dev.sh start          # the private Postgres on port 54329 the tests use
scripts/test-db.sh               # every suite, in order; a summary at the end
scripts/test-db.sh --no-browser  # without the console and browser suites
scripts/test-db.sh --only db     # one suite: core gate keeper sdk db-wasm db pkg node-db cli console e2e-db e2e-console e2e-own-signin e2e-passkey
```

The browser suites need `playwright-core` and Chromium (`/usr/bin/chromium`, or `CHROME=…`).
`--pg-image postgres:17` runs the server's Rust tests against that Postgres image in Docker. The
tests create their own databases on the private cluster and remove them afterwards. The
guarantee tests alone are listed in [Security](SECURITY.md#guarantees-and-their-tests).

> **Not verified on this machine:** the CI workflow (`.github/workflows/ci.yml`). The full
> `scripts/test-db.sh` run was not repeated while writing these docs; the guarantee tests and the
> tests cited in these pages were.

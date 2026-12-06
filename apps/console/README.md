# Haystash DB console

The admin console for a Haystash DB project: create tables, choose who can reach them, lock
columns (dry run, confirmation, progress), see exactly what the database stores, manage users,
and get connection details. Static files only: ES modules and CSS, no build step, no framework,
no requests outside the server it is served from.

The server serves this directory at `/console/` and the API at the same origin (`/admin/*`,
`/gate/admin/*`). Every API call goes through `api.js`, which resolves paths against the
origin root, so the console works under any path.

The hosted service's dashboard (not in this repository) reuses the views for a project's Overview, Tables, Users
and Connect pages: it calls `configure({base, auth: 'cookie', origin, hashPrefix, hosted, cliUrl})`
from `api.js`, so the same paths resolve against `/api/projects/<ref>/`, no admin token is sent
(the session cookie is), and the views' links use `href()` (`#/p/<ref>/tables/…`).

## Run it

Against a real server (the server serves this directory; see `scripts/db-dev.sh`), or against
the mock:

```sh
node apps/console/dev-mock.mjs          # http://127.0.0.1:7499/console/  token: dev-admin-token
node apps/console/test.mjs              # browser test against the mock (starts and stops it)
node scripts/e2e-console.mjs            # browser test against a real server; refreshes shots/
```

`PORT`, `ADMIN_TOKEN` and `SEAL_TICK_MS` (how fast the mock's sealer works) can be set in the
environment. The browser scripts need `playwright-core` and `/usr/bin/chromium` (or
`CHROME=…`). `scripts/e2e-console.mjs` starts its own server on its own database (through
`packages/db/test/server.mjs`), drives every screen, checks what the server stores through the
admin API, takes the screenshots in `shots/` (`SHOTS=0` to skip them), and finally reads the
same routes from the mock and compares the key sets of every response, so the mock cannot
drift from the server unnoticed.

`dev-mock.mjs` holds in-memory fixtures: a locked column (`notes.body`), a column still locking
with waiting values for imported users (`profiles.phone`), a table with lock blockers (`orders`:
an indexed column and rows without an owner), a `public_read` table whose access rules were
changed outside the server (`articles`), a locked column whose `hs_lock_` constraint was dropped
(`contacts.email`), a table without an owner column, nine users, seven
imported users and a dropped (retired) column in the manifest. Its cells are random text in the
right form (SPEC §2.1); it does no cryptography.

## Files

| File | What |
|---|---|
| `index.html` | Shell, with a Content-Security-Policy that allows only this origin |
| `app.js` | Routing (hash based), the rail, sign-in, theme |
| `api.js` | Every request; the admin token lives in `sessionStorage` (this tab only) |
| `ui.js` | DOM helper, formatting, sheets (dialogs), typed confirmation, cell helpers |
| `views/` | One module per screen; `lock.js` is the lock flow |
| `styles.css` | All styles, light and dark |
| `fonts/` | Instrument Sans and JetBrains Mono, SIL Open Font License 1.1 (see `fonts/NOTICE.txt`) |

## Response shapes

The console relies on the shapes pinned in `docs/db/SPEC.md` §6.3, and the mock returns the
same. Two server behaviours it depends on beyond those shapes:

- `503 manifest_pending` means the change was made and Postgres enforces it; only the signed
  list of locked columns lags. The console reports it as done, with a note.
- Sign-in checks the token with `GET /admin/whoami` (it counts nothing), and falls back to
  `GET /admin/overview` on a server that answers 404.
- A purge's counts are worded before the typed confirmation from the purge's own dry run
  (`{"dry_run": true}` → `{to_seal, to_remove, kept_for_active_users}`). When
  `kept_for_active_users` is above 0 the sheet says the purge will stop, and why.
- `policies_intact: false` offers **Repair** (`POST …/policies/repair`). A locked column with
  `lock.constraint_ok: false` is flagged on the column, the table and the tables list; the
  server's `409 manifest_mismatch` on a schema change reads "repair this table first", and a
  repair refused with `409 not_cells` shows the server's `count`.
- Users come a page at a time from `GET /gate/admin/users?limit&offset` (`{users, total}`):
  the total is shown, and "Show more" loads the next page.

Errors are `{error: code, message}`; the Key Gate's `{error: sentence}` is also understood.
`busy` offers "Try again"; `rate_limited` says to wait.

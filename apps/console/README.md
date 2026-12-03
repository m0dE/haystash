# Haystash DB console

The admin console for a Haystash DB project: create tables, choose who can reach them, lock
columns (dry run, confirmation, progress), see exactly what the database stores, manage users,
and get connection details. Static files only: ES modules and CSS, no build step, no framework,
no requests outside the server it is served from.

The server serves this directory at `/console/` and the API at the same origin (`/admin/*`,
`/gate/admin/*`). Every API call goes through `api.js`, which resolves paths against the
origin root, so the console works under any path.

## Run it against the mock

```sh
node apps/console/dev-mock.mjs          # http://127.0.0.1:7499/console/  token: dev-admin-token
node apps/console/test.mjs              # browser test (starts and stops its own mock)
node apps/console/shots.mjs             # screenshots into apps/console/shots/
```

`PORT`, `ADMIN_TOKEN` and `SEAL_TICK_MS` (how fast the mock's sealer works) can be set in the
environment. The test and screenshot scripts need `playwright-core` and `/usr/bin/chromium`
(or `CHROME=…`); run them from the repository root if `playwright-core` does not resolve.

`dev-mock.mjs` holds in-memory fixtures: a locked column (`notes.body`), a column still locking
with waiting values for imported users (`profiles.phone`), a table with lock blockers (`orders`:
an indexed column and rows without an owner), a `public_read` table, a table without an owner
column, nine users, seven imported users and a dropped (retired) column in the manifest. Its
cells are random text in the right form (SPEC §2.1); it does no cryptography.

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

## Response shapes the console relies on

SPEC §6.3 does not fix every field name. The console and the mock use these; the server should
return the same:

- `GET /admin/overview` → `{project, postgres, tables, locked_columns, locking_columns, waiting_cells, users, imported_unclaimed, manifest_version}`
- `GET /admin/tables` → `{tables: [Table]}`; `GET /admin/tables/{t}` → `Table`, where
  `Table = {name, access, pk, row_count, columns: [{name, type, nullable, default, lock}]}` and
  `lock` is `null` or `{state, since, waiting_rows, sealed_rows, device_rows}`
- `POST …/lock` with `{dry_run: true}` → the §5 report; blockers are `{code, count, detail}`.
  Codes the console words: `no_primary_key`, `no_owner_column`, `access_public_read`,
  `rows_without_owner`, `column_is_primary_key`, `column_is_owner`, `already_locked`,
  `column_has_index`, `column_has_default`, `column_has_foreign_key`, `column_is_generated`
  (others are shown by their code and detail)
- `POST …/purge` → `{purged}`; `GET /admin/tables/{t}/rows` → `{rows, total}`
- `GET /admin/keys` → `{suffix, created}`; `POST /admin/keys/rotate` → `{key, created}`
- `GET /admin/manifest` → `{version, claim}`, where `claim.body` is the manifest JSON text
- Errors: `{error: code, message}`; the Key Gate's `{error: sentence}` is also understood

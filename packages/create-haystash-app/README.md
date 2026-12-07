# create-haystash-app

Scaffolds a full-stack Haystash DB starter: a Vite + React notes app whose `body` column is
encrypted on the user's device, a small Express backend that uses the backend key for a job
that needs no private data, and a setup script that creates the table.

```sh
npm create haystash-app my-app                                # once published
node packages/create-haystash-app/index.js my-app             # from the Haystash repository, today
node index.js my-app --client /path/to/haystash/packages/db   # take the client from elsewhere
```

It copies `template/` into `my-app`, names the package after the folder, and prints the next
steps. It has no dependencies and does not run `npm install`.

**The client.** `@haystash/db` is not on npm yet. When the generator finds it (in
`../db` next to this package, or at `--client`), it copies its published files into
`my-app/vendor/haystash-db` and points the dependency at `file:vendor/haystash-db`, so the new
app installs with nothing unpublished. Without it, the app depends on `@haystash/db` from npm
and the generator says that will not install yet.

What the app is, what each part can read, and how to deploy it: `template/README.md`.

## Tests

```sh
node --test packages/create-haystash-app/test/*.test.mjs   # the generator, no npm (under a second)
node scripts/e2e-starter.mjs                               # the whole starter, in Chromium
```

The end-to-end run scaffolds an app, runs `npm install` (it needs the npm registry), `npm run
setup` against a fresh local haystash-db, builds, starts the backend, and in Chromium signs up,
adds a note and checks that the stored view and the backend's `/api/stats` show the body as
ciphertext; then it runs `npm run dev` and signs in from a second browser with the recovery
code.

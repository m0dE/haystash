# Notes: a Haystash starter

A small notes app in three parts. Each note has a `title` (an ordinary column) and a `body` (a
**locked** column: encrypted in the user's browser before it is sent, with keys only the user's
devices hold).

| Part | Where it runs | What it can read |
|---|---|---|
| **Frontend** (`src/`, Vite + React) | The user's browser | What the user can: their own notes, titles and bodies, in the clear. Their keys are kept in this browser's storage. |
| **Backend** (`server/index.js`, Express) | Your server, e.g. DigitalOcean | Every row, with the backend key, but only ordinary columns: titles, owners, dates. Bodies arrive as ciphertext (`hs1.…`), and it cannot write them. |
| **Haystash** | Self-hosted, or a hosted project | Ciphertext for `body`. Titles and owners in the clear, as any database would. |

The backend key (`HAYSTASH_SERVICE_KEY`, `hsk_…`) stays on the backend. The browser never gets it
and needs none: users sign in to Haystash themselves.

## What is in it

- `src/haystash.js`: connects the client with `pinned: ['notes.body']`, so the app refuses to run
  if the server does not list `notes.body` as locked.
- `src/App.jsx`: sign-up and sign-in with a password; then **a way back in**: a passkey, or a
  recovery code shown once. On a browser the account has not used, the passkey or the recovery
  code opens the notes. Without either, a person who loses every device loses their notes:
  nobody can reset the keys, not you and not the server.
- `src/Notes.jsx`: list, add, delete. **Show what the server stores** puts each body next to the
  ciphertext the server holds (`includeStored()`). The panel at the bottom shows what your
  backend sees.
- `server/index.js`: `/api/stats`, a job that needs no private data (notes per person, from the
  `owner` column). It also counts bodies, to show they are ciphertext to it. In production it
  also serves the built frontend.
- `scripts/setup.mjs`: `npm run setup` creates the `notes` table (owner access: each person
  reaches only their own rows; `body` locked). Safe to run again.
- `scripts/dev.mjs`: `npm run dev` runs the backend and Vite together.

## Run it locally (self-hosted Haystash)

1. Run a Haystash server. From the Haystash repository: `scripts/db-dev.sh`. It prints the
   address, the admin token and, at its first start only, the backend key.
2. `cp .env.example .env` and fill in `HAYSTASH_URL`, `HAYSTASH_ADMIN_TOKEN` and
   `HAYSTASH_SERVICE_KEY`. Lost the backend key? `npm run setup -- --new-backend-key` makes a new
   one and writes it into `.env` (the old one stops working everywhere).
3. `npm install`, `npm run setup`, `npm run dev`, and open http://localhost:5173.

In development the browser talks to one origin: Vite serves the page and forwards `/api` to the
backend and `/v1` and `/gate` to Haystash, so no allowed origin is needed.

## Run it against a hosted project

In `.env`: `HAYSTASH_URL` is the address on your project's **Connect** page,
`HAYSTASH_SERVICE_KEY` the backend key you saved when you made the project (or a new one from
**Connect**). For `npm run setup`, make a **CLI token** in the dashboard and set
`HAYSTASH_CLI_URL` (`https://app.<domain>/api/cli/<ref>`) and `HAYSTASH_CLI_TOKEN`. Then
`npm install`, `npm run setup`, `npm run dev`.

## The Haystash client

`@haystash/db` is not on npm yet. `create-haystash-app` copies it from the Haystash repository
into `vendor/haystash-db`, and `package.json` depends on `file:vendor/haystash-db`, so
`npm install` needs nothing unpublished. Commit `vendor/` with your app. To update it, copy a newer
`packages/db` over it (or scaffold again with `--client /path/to/haystash/packages/db`). Once the
client is published, replace the dependency with a version and delete `vendor/`.

The client is bundled into your build rather than loaded from the server's `/sdk/`, so whoever runs
Haystash cannot serve your users different code.

## Deploy

Build once: `npm run build` writes the frontend to `dist/`. `VITE_HAYSTASH_URL` (default
`HAYSTASH_URL`) is the Haystash address the browser will call; it is fixed at build time.

**Allow your app's address.** The browser now calls Haystash from your app's origin, so list it:
hosted, under **Allowed app addresses** (e.g. `https://notes.example.com`, no path); self-hosted,
in `HAYSTASH_ORIGINS`. Passkeys belong to the host name they were made on: pick the final domain
before users add them.

**The simplest setup: one server.** `npm start` serves `dist/` and `/api` on `PORT`, with a
Content-Security-Policy that lets the page reach only itself and Haystash.

- **DigitalOcean App Platform:** create an app from your repository, one Web Service. Build
  command `npm run build`, run command `npm start`. Add `HAYSTASH_URL` and
  `HAYSTASH_SERVICE_KEY` (as an encrypted secret) under environment variables, at build and run
  time. App Platform sets `PORT`.
- **A droplet:** install Node 22, copy the app, `npm ci && npm run build`, put the variables in
  `.env` (mode 600) or the service's environment, and run `npm start` under systemd. Put Caddy or
  nginx in front for HTTPS.

**Or split it:** serve `dist/` from any static host (App Platform Static Site, a CDN) and run the
backend separately. The page calls `/api` on its own origin, so route `/api` to the backend
(App Platform: a Static Site at `/` and the service at `/api`, with the path prefix kept), or
change the `fetch('/api/stats')` in `src/Notes.jsx` and add CORS to the backend. Static hosts
should send the same security headers as `server/index.js`.

**Never** put `HAYSTASH_SERVICE_KEY` in a `VITE_` variable (the build refuses one that holds a
backend key), in frontend code, or in the repository. `HAYSTASH_ADMIN_TOKEN` and
`HAYSTASH_CLI_TOKEN` are for `npm run setup` on your machine; the deployed app needs neither.

## Next

- `/api/stats` answers anyone. Before you add endpoints that return per-person data, put them
  behind a sign-in.
- **Your app already has its own login?** Then users do not sign in to Haystash with a password:
  your backend vouches for them with a one-time ticket (`svc.auth.createTicket`) and the browser
  calls `db.auth.signInWithTicket`. See `apps/own-signin` in the Haystash repository, and "Your
  app keeps its own sign-in" in its `docs/db/README.md`.
- A signed-in device can also approve a new one (`requestApproval`, `approveDevice`); the
  journal example in the Haystash repository shows the screens. The client's full reference is
  `vendor/haystash-db/README.md`.

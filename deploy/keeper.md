# Running a Keeper (`haystash-keeper`)

> **This Keeper is not sealed.** It runs as an ordinary program. Whoever runs it (and anyone
> who gets onto its machine, or reads its master key file) can work out the secret it would
> give any person, without that person's Google or Apple sign-in. Together with the database
> server's Key Gate data, that opens the locked data of every account that turned the Keeper
> on. It prints a warning saying so every time it starts. Read
> [Security: the Keeper](../docs/db/SECURITY.md#the-keeper-a-weaker-promise-off-by-default)
> before running one for real users.

## What it is for

The Keeper is an optional, separate service. It lets a person set up a new device with nothing
but their Google or Apple sign-in: no recovery code, no passkey, no other device. It only
fits apps that already sign people in with Google or Apple. The database server's
`HAYSTASH_KEEPER` setting is off by default; with it off, nothing on this page matters
([Self-hosting](../docs/db/SELF_HOSTING.md#settings)).

How it works, briefly: the Keeper holds one master key and nothing else. A browser sends it a
Google or Apple id token and a one-time public key; the Keeper checks the token and answers
with a secret worked out from the master key and the person's Google or Apple account id,
sealed so that only that browser page can open it. That secret, together with the Key Gate's
half, opens the person's Keeper copy of their keys ([SPEC §13](../docs/db/SPEC.md#13-the-keeper-optional-not-sealed-in-this-version)).

## Run it the way it is built today

What this gives you: a working Keeper whose operator could open the secrets it hands out.
Run it apart from the database server: on another machine, and if you can, run by other
people. If the same people run both, the Keeper protects nothing against them.

Build it (a debug build is enough to try it; the commands on this page were not run against a
real Google or Apple sign-in):

```sh
cargo build --release -p haystash-keeper
```

Settings (environment variables only):

| Variable | Default | Meaning |
|---|---|---|
| `KEEPER_PORT` | `7500` | Listen port. |
| `KEEPER_BIND` | `127.0.0.1` | Listen address. |
| `KEEPER_MASTER_KEY_FILE` | required | The file holding the 32-byte master key. Made at the first start (mode 600) when it does not exist. Refused if it is a link, not a plain file, has any permission beyond read and write for its owner, or is not 32 bytes long. |
| `KEEPER_ISSUERS` | required | Which sign-ins to accept, as JSON. Presets: `[{"preset": "google", "audiences": ["<your Google client id>"]}]`, `"apple"` likewise (audience: your Apple services id). Any other OpenID Connect provider: `[{"issuer": "https://…", "jwks_uri": "https://…", "audiences": ["…"]}]`. |
| `KEEPER_ORIGINS` | none | Comma-separated browser origins allowed to call it (CORS), for example `https://app.example.com`. Without your app's origin, browsers cannot reach it. `*` allows any. |
| `RUST_LOG` | `info` | Log level. |

Example, with the Google preset:

```sh
KEEPER_MASTER_KEY_FILE=/var/lib/haystash-keeper/master.key \
KEEPER_ISSUERS='[{"preset": "google", "audiences": ["1234567890-abc.apps.googleusercontent.com"]}]' \
KEEPER_ORIGINS=https://app.example.com \
  target/release/haystash-keeper
```

It speaks plain HTTP. Put it behind a reverse proxy with TLS, at its own address (for example
`https://keeper.example.com`), as for the database server
([TLS in front](../docs/db/SELF_HOSTING.md#tls-in-front)). Then:

- on the database server, set `HAYSTASH_KEEPER=on`;
- in your app's code, `createClient(url, { keeper: { url: 'https://keeper.example.com' } })`.
  The Keeper's address comes from your app's code, never from the database server.

Check it: `curl https://keeper.example.com/v1/info` answers
`{"sealed": false, "issuers": [...]}`; `GET /health` answers `{"ok": true}`.

**Keep the master key file, and back it up somewhere the database server's operator cannot
read.** If it is lost or replaced, every Keeper copy stops opening. People who also have a
device, a passkey or a recovery code are not locked out; people who relied on the Keeper alone
lose their locked data. Anyone who reads the file can work out every person's Keeper secret.

Things to know when running it:

- **Behind a proxy, the rate limit is shared.** The Keeper allows 30 requests a minute per
  client address and has no setting to trust a proxy's `X-Forwarded-For`. Behind a reverse
  proxy every person appears to come from the proxy, so 30 a minute is the limit for everyone
  together. Until that setting exists, keep the volume low or put the limit in the proxy.
- **Changing an audience changes the secrets.** The secret depends on the issuer, the
  audience (your client id) and the person's account id at Google or Apple. A new client id
  means every existing Keeper copy stops opening.
- When Google's or Apple's signing keys cannot be fetched and none less than an hour old are
  held, it answers `503 issuer_unavailable`. It never uses older keys.
- Tokens, secrets and the master key are never logged.

## What a sealed deployment needs

**This section is a plan. None of it is built, and none of it has been run or tested.** A
sealed Keeper is one whose operator cannot read the master key or the secrets, and whose
users can check that. That needs every item below:

- [ ] **An enclave image.** The Keeper built into an image for sealed hardware offered by a
      cloud (for example AWS Nitro Enclaves, or confidential virtual machines with AMD
      SEV-SNP or Intel TDX).
- [ ] **The master key released only to that image.** The master key is kept by the cloud's
      key service and released only to an enclave that proves (by attestation) it is running
      exactly that image. The operator never holds it in readable form.
- [ ] **TLS that ends inside the enclave.** Otherwise the machine around the enclave sees the
      tokens, and could feed the Keeper false Google or Apple keys.
- [ ] **A reproducible build, with its measurement published,** so anyone can rebuild the
      image and get the same measurement the enclave reports.
- [ ] **Someone checks the attestation:** the client before it sends a token, or outside
      auditors on a schedule, published.

Until all of these exist, `/v1/info` answers `sealed: false`, and the docs must say the
Keeper is not sealed.

# Running a Keeper (`haystash-keeper`)

> **Frozen (decided 2026-12-09).** The Keeper works and is tested, and stays off by default. No
> new features until a user needs it; only fixes are accepted.

> **This Keeper is not sealed, and it is a much weaker promise than passkeys or the recovery
> code.** It runs as an ordinary program: whoever runs it (and anyone who gets onto its
> machine, or reads its master key file) can work out the secret it would give any person,
> without that person's Google or Apple sign-in. It prints a warning saying so every time it
> starts. For an account with a Keeper copy, each of these can open the person's keys on their
> own:
>
> - whoever controls the person's Google or Apple account;
> - the app's backend, if it acts dishonestly: it runs the app's Google or Apple sign-in, so it
>   can ask for a token made for a one-time key of its own, then fetch the Keeper copy with a
>   ticket;
> - whoever runs the Keeper, together with any way to get a session for the person (the
>   service key, a stolen ticket).
>
> What it still protects against: a copy of the database or a backup, a database
> administrator, a stolen service key on its own, and a token merely copied from logs or the
> network. The only trace of a Keeper recovery is the `keeper_recovery_started` event in the
> account's log. Turn it on only if your app accepts this. Read
> [Security: the Keeper](../docs/db/SECURITY.md#the-keeper-a-weaker-promise-off-by-default)
> first.

## What it is for

The Keeper is an optional, separate service. It lets a person set up a new device with nothing
but their Google or Apple sign-in: no recovery code, no passkey, no other device. It only
fits apps that already sign people in with Google or Apple. The database server's
`HAYSTASH_KEEPER` setting is off by default; with it off, nothing on this page matters
([Self-hosting](../docs/db/SELF_HOSTING.md#settings)).

How it works, briefly: the Keeper holds one master key and nothing else. A browser sends it a
Google or Apple id token and a one-time public key; the Keeper checks the token and answers
with a secret worked out from the master key, the app's label and the person's Google or
Apple account id, sealed so that only the holder of that one-time key can open it. That secret, together with the Key Gate's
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
| `KEEPER_ISSUERS` | required | Which sign-ins to accept, as JSON. Each entry needs an `app` label (`a` to `z`, `0` to `9` and `-`, 1 to 32 characters) naming the app it belongs to. Presets: `[{"app": "myapp", "preset": "google", "audiences": ["<your Google client ids>"]}]`, `"apple"` likewise (audiences: your Apple ids). Any other OpenID Connect provider: `[{"app": "myapp", "issuer": "https://…", "jwks_uri": "https://…", "audiences": ["…"]}]`. Put all of one app's client ids for one issuer (web, iPhone, Android) in **one** entry's `audiences`: the secret comes from the `app` label, not the client id, so a Keeper copy set on one platform then opens on another. An audience may appear in only one entry per issuer (otherwise the Keeper refuses to start), and a token naming audiences of two entries is refused. |
| `KEEPER_ORIGINS` | none | Comma-separated browser origins allowed to call it (CORS), for example `https://app.example.com`. Without your app's origin, browsers cannot reach it. `*` allows any. |
| `KEEPER_TRUST_PROXY` | `0` | `1` only behind a reverse proxy that sets `X-Forwarded-For`: the limit of 30 requests a minute per address then uses the client's address from that header, not the proxy's. Without a proxy leave it off, or clients could choose their own address. |
| `RUST_LOG` | `info` | Log level. |

Example, with the Google preset:

```sh
KEEPER_MASTER_KEY_FILE=/var/lib/haystash-keeper/master.key \
KEEPER_ISSUERS='[{"app": "myapp", "preset": "google", "audiences": ["1234567890-abc.apps.googleusercontent.com"]}]' \
KEEPER_ORIGINS=https://app.example.com \
KEEPER_TRUST_PROXY=1 \
  target/release/haystash-keeper
```

**It speaks plain HTTP: put TLS in front of it.** Run it behind a reverse proxy with TLS
(this is why the example sets `KEEPER_TRUST_PROXY=1`), at its own address (for example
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

- **Changing the `app` label changes every secret.** The secret depends on the issuer, the
  `app` label and the person's account id at Google or Apple. A new label (or moving people to
  another issuer) means every existing Keeper copy stops opening. Adding or removing a client
  id in `audiences`, or reordering entries, does not change it.
- **A person's secret never changes.** If one leaks, setting the Keeper copy again does not
  shut it out; removing the copy does.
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

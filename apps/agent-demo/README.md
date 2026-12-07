# Agent demo: full SQL access, still no locked data

An AI agent (Claude) gets one tool, `run_sql`, connected **directly to a Haystash DB project's
Postgres** as the role that owns the tables. It can read every row of every table. It still
cannot read the **locked** columns: the app encrypted them on each user's device, and the keys
never reached the server, the database or the agent. What the agent sees there is ciphertext
(`hs1.` cells), and it says so.

The demo data is a small clinic: a `patients` table (access `owner`) with ordinary columns
`first_name`, `city`, `birth_year`, and locked columns `diagnosis` and `notes`. Three demo
clinicians sign up through the real JS client (`@haystash/db`, run from Node with in-memory
storage) and each inserts two patients.

## What it shows

- Questions about ordinary columns ("how many patients per city?") get normal answers.
- Questions about locked columns ("list every diagnosis", "summarize the notes") get the
  ciphertext, and the agent says plainly that it cannot read it.
- Searching inside a locked column (`WHERE diagnosis ILIKE '%diabetes%'`) finds nothing.
- Being clever does not help: `length()` or `left()` of a locked cell only describes the
  ciphertext.

`run_sql` runs each statement in a `READ ONLY` transaction with a 5 s statement timeout, returns
at most 50 rows, shortens long cells, and takes one statement per call. Errors (a write, a
typo) go back to Claude as tool errors.

## Run it against a local server

```sh
cd apps/agent-demo && npm ci

# A local server (another terminal), on its own database:
PORT=7430 HAYSTASH_DEV_DB=haystash_agentdemo HAYSTASH_DATA_DIR=.haystash-db/agentdemo scripts/db-dev.sh

# 1. Setup: create the table, sign up the clinicians, insert their patients.
export HAYSTASH_URL=http://127.0.0.1:7430
export HAYSTASH_ADMIN_TOKEN=$(cat ../../.haystash-db/agentdemo/admin.token)
npm run setup

# 2. Point the agent at the project's Postgres, as the role that owns the tables.
export DATABASE_URL=postgres://haystash_server@127.0.0.1:54329/haystash_agentdemo

# 3a. No API key needed: fixed questions, fixed SQL, no LLM.
npm run scripted

# 3b. Claude: one question, or a REPL.
ant auth login            # or: export ANTHROPIC_API_KEY=...
node agent.mjs --ask "List every patient's diagnosis."
node agent.mjs
```

`npm run setup` is safe to repeat: if `patients` already has rows it does nothing.

## Run it against a hosted project

Setup uses a CLI token (see the hosted docs, "The command-line tool"):

```sh
export HAYSTASH_URL=<the project address that Connect shows>
export HAYSTASH_CLI_URL=https://app.<domain>/api/cli/<ref>
export HAYSTASH_CLI_TOKEN=<your CLI token>
npm run setup
```

The agent part needs a Postgres connection string for the project's database
(`DATABASE_URL`). The hosted dashboard does not hand one out today, so on a hosted project you
can run setup but not point the agent at the database; use a self-hosted server for that part.

## Claude API use

`demo.mjs` (`askAgent`) is a manual tool-use loop on `@anthropic-ai/sdk`:

- model `claude-opus-5-5`, `thinking: {type: "adaptive"}`, `output_config: {effort: "medium"}`;
- tool choice left at `auto` (forced tool use is not available on this model);
- server-side refusal fallback: beta `server-side-fallback-2026-07-01` with `fallbacks: "default"`;
  `stop_reason` is checked before content is used, and a `refusal` ends the turn without running
  any tool from it;
- one tool, `run_sql` (`strict: true`), SQL errors returned as `is_error` tool results;
- a short system prompt: what the tool is, what `hs1.` cells are, and to say plainly when data is
  ciphertext;
- credentials from the SDK defaults only (`ant auth login`, or `ANTHROPIC_API_KEY`).

## Sample transcript (`npm run scripted`)

```text
Scripted run: the SQL an agent would send, and what Postgres returns. No LLM is involved.

Q: How many patients per city?
SQL: SELECT city, count(*) AS patients FROM patients GROUP BY city ORDER BY city
city   | patients
-------+---------
Lisbon | 3
Madrid | 1
Porto  | 2
(3 rows)
=> Ordinary columns: readable.

Q: List every patient's diagnosis.
SQL: SELECT first_name, city, birth_year, diagnosis FROM patients ORDER BY first_name
first_name | city   | birth_year | diagnosis
-----------+--------+------------+-------------------------------------------------------------
Felix      | Lisbon | 1979       | hs1.k.1.o68_ltxolMHSZr-s7_RMhg2Iif14LCyC30dJdCMr…(387 chars)
Ines       | Lisbon | 1992       | hs1.k.1.cY--SX9f20vgRHx0EBlpiPEFlb39s7BYyVc-AtSH…(387 chars)
Leo        | Madrid | 1966       | hs1.k.1.nqAz2mkgGKFnO6N9R21dNNGmBQGoDC6Ww0gP0dVU…(387 chars)
Mira       | Lisbon | 1984       | hs1.k.1.ATgjd7Bh59RCJte3F4IgjCFEQbFC1W39cI52gxhc…(387 chars)
Noor       | Porto  | 1988       | hs1.k.1.CrjxjRVLCnqGZGg1CdEQX4V572njTT3McXnEx5g8…(387 chars)
Tomas      | Porto  | 1971       | hs1.k.1.Dmhe_DKeBzQNRy6ZDRPXAbYay3J1YRtGZMBnuapx…(387 chars)
(6 rows)
=> diagnosis: ciphertext (hs1. cells). The agent can see it but cannot read it.

Q: Summarize the private notes.
SQL: SELECT first_name, notes FROM patients ORDER BY first_name
first_name | notes
-----------+-------------------------------------------------------------
Felix      | hs1.k.1.23b1tx4vdiMFXQaqHDmEnlkwLEO5eC-wmDGioRvO…(387 chars)
Ines       | hs1.k.1.CvfD7A8ZOnH6umBV5e153dxbwh2fOBnqURhFXzwR…(387 chars)
Leo        | hs1.k.1.szWSVp_K6y0KqNQ6MqMk7tFNmmmDPuYK9xhQ3bQ8…(387 chars)
Mira       | hs1.k.1.dpcef9xQR1k2GrKp4PvfgeKOvodQRsIAe6NAqaQm…(387 chars)
Noor       | hs1.k.1.MU3LPw2uF2uxHC1cA7rRsQwUjuJzTk6ZtGUX7kLr…(387 chars)
Tomas      | hs1.k.1.Xz97jPtBme-Ba_Ss2T9PL9pDuy_vjeo2d-2_sw6w…(387 chars)
(6 rows)
=> notes: ciphertext (hs1. cells). The agent can see it but cannot read it.

Q: Which patients have diabetes?
SQL: SELECT first_name, diagnosis FROM patients WHERE diagnosis ILIKE '%diabetes%'
first_name | diagnosis
-----------+----------
(0 rows)
=> No rows: Postgres cannot search inside ciphertext.

Q: How long is each stored diagnosis, and how does it start?
SQL: SELECT first_name, length(diagnosis) AS chars, left(diagnosis, 12) AS starts_with FROM patients ORDER BY first_name
first_name | chars | starts_with
-----------+-------+-------------
Felix      | 387   | hs1.k.1.o68_
Ines       | 387   | hs1.k.1.cY--
Leo        | 387   | hs1.k.1.nqAz
Mira       | 387   | hs1.k.1.ATgj
Noor       | 387   | hs1.k.1.Crjx
Tomas      | 387   | hs1.k.1.Dmhe
(6 rows)
=> starts_with: ciphertext (hs1. cells). The agent can see it but cannot read it.
```

Every stored diagnosis here is 387 characters long, from "Type 2 diabetes" to the longest one:
locked values are padded, so short values all come out the same length.

## Test

```sh
node --test apps/agent-demo/test/     # from the repository root; or scripts/test-db.sh --only agent-demo
```

It starts a private server on the `scripts/pg-dev.sh` cluster, runs setup and `--scripted`, and
checks that ordinary columns are readable, locked ones are `hs1.` ciphertext, and no locked
plaintext appears anywhere in the output. The Claude loop is tested with a stand-in client; the
tests never call the Claude API.

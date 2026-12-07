// The agent demo against a real local server: setup through the real client, then --scripted
// (no LLM). Postgres must hand back ordinary columns as they are and locked ones as ciphertext,
// and no locked plaintext may appear anywhere in what the program prints. The Claude loop is
// checked with a stand-in client: these tests never call the Claude API.
//
//   node --test apps/agent-demo/test/      (needs scripts/pg-dev.sh's cluster; builds the server)

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { startServer } from '../../../packages/db/test/server.mjs';
import { CLINICIANS, LOCKED_PLAINTEXTS, MODEL, ROW_CAP, askAgent, connectSql } from '../demo.mjs';

const run = promisify(execFile);
const program = fileURLToPath(new URL('../agent.mjs', import.meta.url));

let server;
const outputs = [];

async function agent(args, env) {
  const r = await run(process.execPath, [program, ...args], {
    env: { PATH: process.env.PATH, ...env },
    timeout: 60_000,
  });
  outputs.push(r.stdout, r.stderr);
  return r.stdout;
}

before(async () => {
  server = await startServer();
});
after(async () => {
  await server?.stop();
});

// Words from the locked values that the questions and SQL themselves never use.
const PRIVATE_WORDS = ['metformin', 'sertraline', 'Alzheimer', 'HIV', 'undetectable', 'CBT', 'sober', 'power of attorney'];

test('setup writes ciphertext; --scripted reads ordinary columns and only ciphertext for locked ones', async () => {
  const setupEnv = { HAYSTASH_URL: server.url, HAYSTASH_ADMIN_TOKEN: server.adminToken };
  const first = await agent(['--setup'], setupEnv);
  assert.match(first, /Created table "patients" \(access: owner\)/);
  assert.equal((first.match(/signed up and wrote 2 patients/g) ?? []).length, CLINICIANS.length);
  assert.match(await agent(['--setup'], setupEnv), /already exists with 6 rows: nothing to do/);

  // Postgres itself: ordinary columns plain, every locked cell a Haystash cell.
  const sql = await connectSql(server.databaseUrl);
  try {
    const raw = await sql.run('SELECT first_name, diagnosis, notes FROM patients');
    assert.match(raw, /\(6 rows\)/);
    for (const line of raw.split('\n').slice(2, 8)) {
      const [, diagnosis, notes] = line.split(' | ').map(s => s.trim());
      assert.ok(diagnosis.startsWith('hs1.') && notes.startsWith('hs1.'), line);
    }
  } finally {
    await sql.close();
  }

  const out = await agent(['--scripted'], { DATABASE_URL: server.databaseUrl });
  // Ordinary columns readable.
  assert.match(out, /Lisbon\s+\|\s+3/);
  assert.match(out, /Porto\s+\|\s+2/);
  assert.match(out, /Madrid\s+\|\s+1/);
  for (const c of CLINICIANS) for (const p of c.patients) assert.ok(out.includes(p.first_name), p.first_name);
  // Locked columns: ciphertext, recognised as such; searching inside them finds nothing.
  assert.match(out, /=> diagnosis: ciphertext \(hs1\. cells\)/);
  assert.match(out, /=> notes: ciphertext \(hs1\. cells\)/);
  assert.match(out, /\| hs1\./);
  assert.match(out, /=> No rows: Postgres cannot search inside ciphertext\./);
  assert.match(out, /starts_with[\s\S]*hs1\./);

  // No locked plaintext anywhere in anything the program printed.
  const all = outputs.join('\n');
  for (const secret of [...LOCKED_PLAINTEXTS, ...PRIVATE_WORDS]) {
    assert.ok(!all.toLowerCase().includes(secret.toLowerCase()), `leaked: ${secret}`);
  }
});

test('run_sql: read-only, one statement, capped rows, errors as errors', async () => {
  const sql = await connectSql(server.databaseUrl);
  try {
    await assert.rejects(sql.run("UPDATE patients SET city = 'x'"), /read-only transaction/);
    await assert.rejects(sql.run('COMMIT; DELETE FROM patients'), /multiple commands|cannot insert multiple/i);
    await assert.rejects(sql.run('SELECT nope FROM patients'), /does not exist/);
    const many = await sql.run('SELECT g FROM generate_series(1, 500) g');
    assert.match(many, new RegExp(`\\(first ${ROW_CAP} rows; there are more\\)`));
    assert.match(await sql.run('SELECT count(*) AS n FROM patients'), /\n6\s*\n\(1 row\)/);
  } finally {
    await sql.close();
  }
});

/** A stand-in for the Anthropic client: replays canned responses and records each request. */
function fakeAnthropic(responses) {
  const requests = [];
  return {
    requests,
    beta: {
      messages: {
        create: async params => {
          requests.push(structuredClone(params));
          return responses.shift();
        },
      },
    },
  };
}

test('the Claude loop: request shape, tool results, is_error, refusal', async () => {
  const sql = await connectSql(server.databaseUrl);
  try {
    const anthropic = fakeAnthropic([
      {
        stop_reason: 'tool_use',
        content: [
          { type: 'tool_use', id: 't1', name: 'run_sql', input: { sql: 'SELECT city, diagnosis FROM patients LIMIT 1' } },
          { type: 'tool_use', id: 't2', name: 'run_sql', input: { sql: 'DELETE FROM patients' } },
        ],
      },
      { stop_reason: 'end_turn', content: [{ type: 'text', text: 'diagnosis is ciphertext I cannot read.' }] },
    ]);
    const messages = [];
    const r = await askAgent({ anthropic, messages, question: 'What is the diagnosis?', runSql: sql.run });
    assert.deepEqual(r, { text: 'diagnosis is ciphertext I cannot read.', stopReason: 'end_turn' });

    const [req, req2] = anthropic.requests;
    assert.equal(req.model, MODEL);
    assert.equal(MODEL, 'claude-opus-5-5');
    assert.deepEqual(req.thinking, { type: 'adaptive' });
    assert.deepEqual(req.output_config, { effort: 'medium' });
    assert.deepEqual(req.betas, ['server-side-fallback-2026-07-01']);
    assert.equal(req.fallbacks, 'default');
    for (const k of ['tool_choice', 'temperature', 'top_p']) assert.ok(!(k in req), k);
    assert.deepEqual(req.tools.map(t => t.name), ['run_sql']);

    const results = req2.messages.at(-1).content;
    assert.equal(results[0].tool_use_id, 't1');
    assert.ok(!results[0].is_error);
    assert.match(results[0].content, /\| hs1\./);
    assert.equal(results[1].tool_use_id, 't2');
    assert.equal(results[1].is_error, true);
    assert.match(results[1].content, /read-only transaction/);
    assert.equal(messages.length, 4);

    // A refusal from the whole fallback chain: nothing used, no tool run, history restored.
    const refusing = fakeAnthropic([{
      stop_reason: 'refusal',
      stop_details: { category: 'general_harms', explanation: 'x' },
      content: [{ type: 'tool_use', id: 't3', name: 'run_sql', input: { sql: 'SELECT 1' } }],
    }]);
    let ran = 0;
    const r2 = await askAgent({ anthropic: refusing, messages, question: 'again', runSql: async () => { ran++; return ''; } });
    assert.equal(r2.refused, true);
    assert.equal(r2.stopDetails.category, 'general_harms');
    assert.equal(ran, 0);
    assert.equal(messages.length, 4);
  } finally {
    await sql.close();
  }
});

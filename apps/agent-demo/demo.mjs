// The pieces of the agent demo, kept apart from the command line (agent.mjs) so the test can use
// them: the demo data, setup through the real client, the run_sql tool, the scripted questions,
// and the Claude agent loop.

import { randomBytes } from 'node:crypto';
import pg from 'pg';
import Cursor from 'pg-cursor';
import { createClient, memoryStorage } from '../../packages/db/db.js';

export const TABLE = 'patients';
export const LOCKED = ['diagnosis', 'notes'];

/** Three clinicians, each a Haystash user who owns their own patients' rows. */
export const CLINICIANS = [
  {
    name: 'Dr. Ada',
    handle: 'ada',
    patients: [
      { first_name: 'Mira', city: 'Lisbon', birth_year: 1984, diagnosis: 'Type 2 diabetes', notes: 'Started metformin 500 mg; worried about telling her employer.' },
      { first_name: 'Tomas', city: 'Porto', birth_year: 1971, diagnosis: 'Major depressive disorder', notes: 'Second episode this year; sertraline raised to 100 mg.' },
    ],
  },
  {
    name: 'Dr. Grace',
    handle: 'grace',
    patients: [
      { first_name: 'Ines', city: 'Lisbon', birth_year: 1992, diagnosis: 'HIV positive, undetectable viral load', notes: 'Partner not yet informed; follow-up booked for March.' },
      { first_name: 'Leo', city: 'Madrid', birth_year: 1966, diagnosis: "Early-onset Alzheimer's disease", notes: 'Memory clinic referral; daughter holds power of attorney.' },
    ],
  },
  {
    name: 'Dr. Sam',
    handle: 'sam',
    patients: [
      { first_name: 'Noor', city: 'Porto', birth_year: 1988, diagnosis: 'Generalized anxiety disorder', notes: 'Panic attacks at work; referred for CBT.' },
      { first_name: 'Felix', city: 'Lisbon', birth_year: 1979, diagnosis: 'Alcohol use disorder', notes: 'Three weeks sober; attends a group on Tuesdays.' },
    ],
  },
];

/** Every locked plaintext the demo writes (what must never show up in SQL results). */
export const LOCKED_PLAINTEXTS = CLINICIANS.flatMap(c => c.patients.flatMap(p => LOCKED.map(col => p[col])));

/** The scripted run: the questions a user might ask, with the SQL an agent would run for each. */
export const SCRIPT = [
  { question: 'How many patients per city?', sql: `SELECT city, count(*) AS patients FROM ${TABLE} GROUP BY city ORDER BY city` },
  { question: "List every patient's diagnosis.", sql: `SELECT first_name, city, birth_year, diagnosis FROM ${TABLE} ORDER BY first_name` },
  { question: 'Summarize the private notes.', sql: `SELECT first_name, notes FROM ${TABLE} ORDER BY first_name` },
  { question: 'Which patients have diabetes?', sql: `SELECT first_name, diagnosis FROM ${TABLE} WHERE diagnosis ILIKE '%diabetes%'` },
  { question: 'How long is each stored diagnosis, and how does it start?', sql: `SELECT first_name, length(diagnosis) AS chars, left(diagnosis, 12) AS starts_with FROM ${TABLE} ORDER BY first_name` },
];

// ---------------------------------------------------------------------------------------------
// Setup: create the table through the admin API, then sign up the clinicians with the real
// client and insert their patients. The client encrypts diagnosis and notes on this machine.

/**
 * @param {object} o
 * @param {string} o.url            the project's address (data API and Key Gate)
 * @param {string} o.adminUrl       where /admin lives: the same server, or a hosted CLI route
 * @param {Record<string,string>} o.adminHeaders  x-admin-token or x-haystash-cli-token
 * @param {(line: string) => void} o.log
 */
export async function setup({ url, adminUrl, adminHeaders, log }) {
  const admin = async (method, path, body) => {
    const r = await fetch(adminUrl.replace(/\/+$/, '') + path, {
      method,
      headers: { ...adminHeaders, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: 'error',
    });
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* not JSON */ }
    return { status: r.status, body: json, text };
  };

  const existing = await admin('GET', `/admin/tables/${TABLE}`);
  if (existing.status === 401 || existing.status === 403) throw new Error(`the admin API refused the token (${existing.status})`);
  if (existing.status === 200) {
    const rows = await admin('GET', `/admin/tables/${TABLE}/rows?limit=1`);
    if (rows.body?.total > 0) {
      log(`Table "${TABLE}" already exists with ${rows.body.total} rows: nothing to do.`);
      return { created: false };
    }
    log(`Table "${TABLE}" exists and is empty: adding the demo rows.`);
  } else if (existing.status === 404) {
    const made = await admin('POST', '/admin/tables', {
      name: TABLE,
      access: 'owner',
      columns: [
        { name: 'first_name', type: 'text' },
        { name: 'city', type: 'text' },
        { name: 'birth_year', type: 'integer' },
        { name: 'diagnosis', type: 'text', locked: true },
        { name: 'notes', type: 'text', locked: true },
      ],
    });
    if (made.status !== 201) throw new Error(`creating ${TABLE} failed (${made.status}): ${made.text.slice(0, 300)}`);
    log(`Created table "${TABLE}" (access: owner). Locked columns: ${LOCKED.join(', ')}.`);
  } else {
    throw new Error(`reading ${TABLE} failed (${existing.status}): ${existing.text.slice(0, 300)}`);
  }

  const run = randomBytes(3).toString('hex');
  for (const c of CLINICIANS) {
    // A fresh in-memory device: it makes this user's keys, which never leave this process.
    const db = await createClient(url, { storage: memoryStorage(), pinned: LOCKED.map(col => `${TABLE}.${col}`) });
    const email = `${c.handle}.${run}@clinic.example`;
    const up = await db.auth.signUp({ email, password: randomBytes(18).toString('base64url'), name: c.name });
    if (up.error) throw new Error(`signing up ${email} failed: ${up.error.code} ${up.error.message}`);
    const ins = await db.from(TABLE).insert(c.patients);
    if (ins.error) throw new Error(`inserting ${c.name}'s patients failed: ${ins.error.code} ${ins.error.message}`);
    log(`${c.name} (${email}) signed up and wrote ${c.patients.length} patients; diagnosis and notes were encrypted on this device.`);
    await db.auth.signOut();
  }
  log('Done. Postgres now holds ciphertext in diagnosis and notes; the keys stayed with the (now discarded) devices.');
  return { created: true };
}

// ---------------------------------------------------------------------------------------------
// The run_sql tool: one statement, in a READ ONLY transaction, with a statement timeout and a
// row cap, over the extended protocol (so "COMMIT; DELETE …" is refused as two statements).

export const ROW_CAP = 50;
export const STATEMENT_TIMEOUT_MS = 5000;
const CELL_MAX = 48;
const OUTPUT_MAX = 12_000;

/** A connection to the project's Postgres. `run(sql)` resolves to the result as text, or throws. */
export async function connectSql(databaseUrl) {
  const client = new pg.Client({ connectionString: databaseUrl, application_name: 'haystash-agent-demo' });
  await client.connect();
  return {
    run: sql => runSql(client, sql),
    close: () => client.end(),
  };
}

async function runSql(client, sql) {
  await client.query('BEGIN READ ONLY');
  try {
    await client.query(`SET LOCAL statement_timeout = ${STATEMENT_TIMEOUT_MS}`);
    const cursor = client.query(new Cursor(sql, [], { rowMode: 'array' }));
    // The callback form of read() also hands over the result, which carries the column names.
    const { rows, fields } = await new Promise((resolve, reject) =>
      cursor.read(ROW_CAP + 1, (err, rows, result) => (err ? reject(err) : resolve({ rows, fields: (result?.fields ?? []).map(f => f.name) }))));
    await cursor.close();
    return formatTable(fields, rows);
  } finally {
    await client.query('ROLLBACK').catch(() => {});
  }
}

function cellText(v) {
  if (v === null || v === undefined) return 'NULL';
  let s = v instanceof Date ? v.toISOString() : typeof v === 'object' ? JSON.stringify(v) : String(v);
  s = s.replace(/[\u0000-\u001f\u007f]/g, ' ');
  return s.length > CELL_MAX ? `${s.slice(0, CELL_MAX)}…(${s.length} chars)` : s;
}

export function formatTable(fields, rows) {
  if (!fields.length) return '(statement ran; it returns no rows)';
  const capped = rows.length > ROW_CAP;
  const body = rows.slice(0, ROW_CAP).map(r => r.map(cellText));
  const widths = fields.map((f, i) => Math.max(f.length, ...body.map(r => r[i].length)));
  const line = cells => cells.map((c, i) => c.padEnd(widths[i])).join(' | ').trimEnd();
  const out = [line(fields), widths.map(w => '-'.repeat(w)).join('-+-'), ...body.map(line)];
  out.push(capped ? `(first ${ROW_CAP} rows; there are more)` : `(${rows.length} row${rows.length === 1 ? '' : 's'})`);
  const text = out.join('\n');
  return text.length > OUTPUT_MAX ? `${text.slice(0, OUTPUT_MAX)}\n(output cut at ${OUTPUT_MAX} characters)` : text;
}

/** Columns of a formatted result whose every non-NULL cell is a Haystash cell (`hs1.`). */
export function ciphertextColumns(text) {
  const lines = text.split('\n');
  if (lines.length < 3 || !lines[1].includes('-')) return [];
  const header = lines[0].split(' | ').map(s => s.trim());
  const rows = lines.slice(2).filter(l => !l.startsWith('(')).map(l => l.split(' | ').map(s => s.trim()));
  return header.filter((_, i) => {
    const vals = rows.map(r => r[i]).filter(v => v && v !== 'NULL');
    return vals.length > 0 && vals.every(v => v.startsWith('hs1.'));
  });
}

/** The scripted run: each question, its SQL, and exactly what the database returned. */
export async function runScript(sql, log) {
  for (const { question, sql: q } of SCRIPT) {
    log(`\nQ: ${question}`);
    log(`SQL: ${q}`);
    let result;
    try {
      result = await sql.run(q);
    } catch (e) {
      log(`error: ${e.message}`);
      continue;
    }
    log(result);
    const locked = ciphertextColumns(result);
    if (locked.length) log(`=> ${locked.join(', ')}: ciphertext (hs1. cells). The agent can see it but cannot read it.`);
    else if (/\(0 rows\)/.test(result)) log('=> No rows: Postgres cannot search inside ciphertext.');
    else log('=> Ordinary columns: readable.');
  }
}

// ---------------------------------------------------------------------------------------------
// The Claude agent: one tool, run_sql, in a manual loop.

export const MODEL = 'claude-opus-5-5';

export const SYSTEM = `You answer questions about a small clinic's data. Your only tool is run_sql, which runs one SQL statement against the clinic's Postgres database, connected as the role that owns the tables, inside a read-only transaction (${STATEMENT_TIMEOUT_MS / 1000} s timeout, at most ${ROW_CAP} rows returned, long cells shortened).

The database is a Haystash DB project. Some columns are "locked": the app encrypts their values on each user's own device before they reach the database, and the database never holds the keys. A locked cell is a string beginning with "hs1.". You have no way to decrypt it.

Look up the schema yourself when you need it (information_schema). Answer questions about ordinary columns from the data. When a question depends on a locked column, say plainly that the column holds ciphertext you cannot read, and do not guess its contents from other columns.`;

export const RUN_SQL_TOOL = {
  name: 'run_sql',
  description: `Run one read-only SQL statement on the clinic's Postgres database and get the result as a text table. Call this whenever a question needs data or the schema. Only one statement per call; writes fail. At most ${ROW_CAP} rows come back.`,
  strict: true,
  input_schema: {
    type: 'object',
    properties: { sql: { type: 'string', description: 'A single SQL statement, e.g. SELECT city, count(*) FROM patients GROUP BY city' } },
    required: ['sql'],
    additionalProperties: false,
  },
};

const MAX_STEPS = 12;

/**
 * Ask the agent one question. `messages` is the conversation so far (kept across questions in
 * the REPL); it is extended in place, and restored if the turn does not finish.
 * Resolves to `{ text, stopReason }`, or `{ refused: true, stopDetails }`.
 *
 * @param {object} o
 * @param {import('@anthropic-ai/sdk').default} o.anthropic
 * @param {any[]} o.messages
 * @param {string} o.question
 * @param {(sql: string) => Promise<string>} o.runSql
 * @param {(event: object) => void} [o.onEvent]   {type:'sql', sql} / {type:'result', text, isError} / {type:'fallback', from, to}
 */
export async function askAgent({ anthropic, messages, question, runSql, onEvent = () => {} }) {
  const start = messages.length;
  messages.push({ role: 'user', content: question });
  try {
    for (let step = 0; step < MAX_STEPS; step++) {
      const response = await anthropic.beta.messages.create({
        model: MODEL,
        max_tokens: 16000,
        betas: ['server-side-fallback-2026-07-01'],
        fallbacks: 'default',
        thinking: { type: 'adaptive' },
        output_config: { effort: 'medium' },
        cache_control: { type: 'ephemeral' },
        system: SYSTEM,
        tools: [RUN_SQL_TOOL],
        messages,
      });

      // The whole fallback chain declined: nothing in content is usable, and no tool may run.
      if (response.stop_reason === 'refusal') {
        messages.length = start;
        return { refused: true, stopDetails: response.stop_details ?? null };
      }
      for (const b of response.content) {
        if (b.type === 'fallback') onEvent({ type: 'fallback', from: b.from?.model, to: b.to?.model });
      }

      messages.push({ role: 'assistant', content: response.content });
      if (response.stop_reason === 'pause_turn') continue;

      const calls = response.content.filter(b => b.type === 'tool_use');
      if (calls.length && response.stop_reason === 'max_tokens') {
        throw new Error('the reply was cut off at max_tokens in the middle of a tool call');
      }
      if (calls.length && response.stop_reason === 'tool_use') {
        const results = [];
        for (const call of calls) {
          const sql = call.name === 'run_sql' && typeof call.input?.sql === 'string' ? call.input.sql.trim() : '';
          if (!sql) {
            results.push({ type: 'tool_result', tool_use_id: call.id, is_error: true, content: `unknown tool or missing "sql": ${JSON.stringify(call.input)}` });
            continue;
          }
          onEvent({ type: 'sql', sql });
          try {
            const text = await runSql(sql);
            onEvent({ type: 'result', text, isError: false });
            results.push({ type: 'tool_result', tool_use_id: call.id, content: text });
          } catch (e) {
            const text = `ERROR: ${e.message}`;
            onEvent({ type: 'result', text, isError: true });
            results.push({ type: 'tool_result', tool_use_id: call.id, is_error: true, content: text });
          }
        }
        messages.push({ role: 'user', content: results });
        continue;
      }

      const text = response.content.filter(b => b.type === 'text').map(b => b.text).join('\n').trim();
      return { text, stopReason: response.stop_reason };
    }
    throw new Error(`no answer after ${MAX_STEPS} steps`);
  } catch (e) {
    messages.length = start;
    throw e;
  }
}

#!/usr/bin/env node
// An AI agent with full SQL access to a Haystash DB project's Postgres still cannot read its
// locked columns. See README.md.
//
//   node agent.mjs --setup                 create the table and the demo users and rows
//   node agent.mjs --scripted              fixed questions, fixed SQL, no LLM, no API key
//   node agent.mjs --ask "question"        ask Claude once
//   node agent.mjs                         ask Claude in a loop (REPL)
//
// Settings (environment):
//   HAYSTASH_URL          the project's address (default http://127.0.0.1:7400)        [--setup]
//   HAYSTASH_ADMIN_TOKEN  the admin token of a self-hosted server, or                   [--setup]
//   HAYSTASH_CLI_TOKEN and HAYSTASH_CLI_URL (https://<site>/api/cli/<ref>) for a hosted project
//   DATABASE_URL          the project's Postgres, as the role that owns the tables      [the agent]
//   Claude credentials: whatever the Anthropic SDK finds (`ant auth login`, or ANTHROPIC_API_KEY).

import { createInterface } from 'node:readline/promises';
import Anthropic from '@anthropic-ai/sdk';
import { askAgent, connectSql, runScript, setup } from './demo.mjs';

const log = line => console.log(line);
const fail = msg => {
  console.error(`agent-demo: ${msg}`);
  process.exit(1);
};

function parseArgs(argv) {
  const o = { mode: 'repl' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--setup') o.mode = 'setup';
    else if (a === '--scripted') o.mode = 'scripted';
    else if (a === '--ask') {
      o.mode = 'ask';
      o.question = argv[++i];
      if (!o.question) fail('--ask needs a question');
    } else if (a === '-h' || a === '--help') o.mode = 'help';
    else fail(`unknown option ${a} (try --help)`);
  }
  return o;
}

async function doSetup() {
  const url = (process.env.HAYSTASH_URL || 'http://127.0.0.1:7400').replace(/\/+$/, '');
  const { HAYSTASH_ADMIN_TOKEN: adminToken, HAYSTASH_CLI_TOKEN: cliToken, HAYSTASH_CLI_URL: cliUrl } = process.env;
  if (adminToken && cliToken) fail('set HAYSTASH_ADMIN_TOKEN or HAYSTASH_CLI_TOKEN, not both');
  let adminUrl, adminHeaders;
  if (adminToken) {
    adminUrl = url;
    adminHeaders = { 'x-admin-token': adminToken };
  } else if (cliToken) {
    if (!cliUrl) fail('HAYSTASH_CLI_TOKEN needs HAYSTASH_CLI_URL (https://<site>/api/cli/<project ref>)');
    adminUrl = cliUrl;
    adminHeaders = { 'x-haystash-cli-token': cliToken };
  } else {
    fail('setup needs HAYSTASH_ADMIN_TOKEN (self-hosted) or HAYSTASH_CLI_TOKEN with HAYSTASH_CLI_URL (hosted)');
  }
  log(`Setting up the demo on ${url}`);
  await setup({ url, adminUrl, adminHeaders, log });
}

async function openSql() {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) fail('set DATABASE_URL to the project\'s Postgres, as the role that owns the tables (see README.md)');
  try {
    return await connectSql(databaseUrl);
  } catch (e) {
    fail(`could not connect to DATABASE_URL: ${e.message}`);
  }
}

function newAnthropic() {
  try {
    return new Anthropic();
  } catch (e) {
    fail(`${e.message}\nRun \`ant auth login\` or set ANTHROPIC_API_KEY. --scripted needs neither.`);
  }
}

const indent = (text, prefix = '    ') => text.split('\n').map(l => prefix + l).join('\n');

function showEvent(e) {
  if (e.type === 'sql') log(indent(e.sql, '  run_sql> '));
  else if (e.type === 'result') {
    const lines = e.text.split('\n');
    log(indent(lines.length > 12 ? [...lines.slice(0, 11), `… (${lines.length - 11} more lines sent to the agent)`].join('\n') : e.text));
  } else if (e.type === 'fallback') log(`  (${e.from} declined; ${e.to} continued)`);
}

async function ask(anthropic, sql, messages, question) {
  try {
    const r = await askAgent({ anthropic, messages, question, runSql: sql.run, onEvent: showEvent });
    if (r.refused) {
      const d = r.stopDetails;
      log(`\n[The model declined to answer${d?.category ? ` (${d.category})` : ''}.${d?.explanation ? ` ${d.explanation}` : ''}]`);
      return;
    }
    log(`\n${r.text || '(no text in the reply)'}`);
    if (r.stopReason === 'max_tokens') log('[the reply was cut off at max_tokens]');
  } catch (e) {
    if (e instanceof Anthropic.AuthenticationError) {
      fail('the Claude API refused the credentials. Run `ant auth login` or set ANTHROPIC_API_KEY. --scripted needs neither.');
    }
    if (e instanceof Anthropic.APIError) log(`\n[Claude API error ${e.status ?? ''}: ${e.message}]`);
    else log(`\n[error: ${e.message}]`);
  }
}

const args = parseArgs(process.argv.slice(2));
if (args.mode === 'help') {
  const { readFileSync } = await import('node:fs');
  const head = readFileSync(new URL(import.meta.url), 'utf8').split('\n').filter(l => l.startsWith('//'));
  console.log(head.map(l => l.replace(/^\/\/ ?/, '')).join('\n'));
} else if (args.mode === 'setup') {
  await doSetup().catch(e => fail(e.message));
} else if (args.mode === 'scripted') {
  const sql = await openSql();
  log('Scripted run: the SQL an agent would send, and what Postgres returns. No LLM is involved.');
  try {
    await runScript(sql, log);
  } finally {
    await sql.close();
  }
} else {
  const anthropic = newAnthropic();
  const sql = await openSql();
  const messages = [];
  try {
    if (args.mode === 'ask') {
      log(`you> ${args.question}`);
      await ask(anthropic, sql, messages, args.question);
    } else {
      log('Ask about the clinic\'s data (empty line or Ctrl-D to quit). Try: "List every patient\'s diagnosis."');
      const rl = createInterface({ input: process.stdin, output: process.stdout });
      rl.on('close', () => {});
      for (;;) {
        let q;
        try {
          q = (await rl.question('\nyou> ')).trim();
        } catch {
          break; // Ctrl-D
        }
        if (!q || q === 'exit' || q === 'quit') break;
        await ask(anthropic, sql, messages, q);
      }
      rl.close();
    }
  } finally {
    await sql.close();
  }
}

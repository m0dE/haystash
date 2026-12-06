// Hosted projects: HAYSTASH_URL=<site>/api/cli/<ref> with HAYSTASH_CLI_TOKEN, sent as
// x-haystash-cli-token (the hosted service's `ANY /api/cli/:ref/admin/*`). Fake servers only.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { runCli, secrets, fakeServer } from './helpers.mjs';

const OVERVIEW = { project: 'p', postgres: '17', tables: 0 };
const newToken = () => {
  const t = `hscli_${randomBytes(12).toString('hex')}`;
  secrets.add(t);
  return t;
};

test('hosted: the CLI token goes in x-haystash-cli-token, under the /api/cli/<ref> prefix', async () => {
  const token = newToken();
  const site = await fakeServer(r => (r.path === '/api/cli/abc123/admin/overview' ? { status: 200, body: OVERVIEW } : undefined));
  const r = await runCli(['status', '--json'], { env: { HAYSTASH_URL: `${site.url}/api/cli/abc123/`, HAYSTASH_CLI_TOKEN: token } });
  assert.equal(r.code, 0, r.stderr);
  assert.equal(r.json.project, 'p');
  assert.equal(site.requests.length, 1);
  assert.equal(site.requests[0].headers['x-haystash-cli-token'], token);
  assert.equal(site.requests[0].headers['x-admin-token'], undefined, 'no admin token header');
});

test('hosted: both tokens set is refused before anything is sent', async () => {
  const cliToken = newToken();
  const adminToken = newToken();
  const site = await fakeServer(() => ({ status: 200, body: OVERVIEW }));
  const fromEnv = await runCli(['status'], { env: { HAYSTASH_URL: site.url, HAYSTASH_CLI_TOKEN: cliToken, HAYSTASH_ADMIN_TOKEN: adminToken } });
  assert.equal(fromEnv.code, 1);
  assert.match(fromEnv.stderr, /both HAYSTASH_ADMIN_TOKEN and HAYSTASH_CLI_TOKEN are set; set only one/);
  const fromFlag = await runCli(['status', '--admin-token', adminToken], { env: { HAYSTASH_URL: site.url, HAYSTASH_CLI_TOKEN: cliToken } });
  assert.equal(fromFlag.code, 1);
  assert.match(fromFlag.stderr, /both --admin-token and HAYSTASH_CLI_TOKEN are set/);
  assert.equal(site.requests.length, 0);
});

test('hosted: a refused CLI token names HAYSTASH_CLI_TOKEN and reads the service error shape', async () => {
  const token = newToken();
  const site = await fakeServer(() => ({ status: 401, body: { error: { code: 'unauthorized', message: 'the CLI token is missing' } } }));
  const r = await runCli(['status'], { env: { HAYSTASH_URL: `${site.url}/api/cli/abc123`, HAYSTASH_CLI_TOKEN: token } });
  assert.equal(r.code, 1);
  assert.match(r.stderr, /the CLI token was refused.*check HAYSTASH_CLI_TOKEN.*\(unauthorized, HTTP 401\)/);
  const limited = await fakeServer(() => ({ status: 403, body: { error: { code: 'project_paused', message: 'the project is paused' } } }));
  const p = await runCli(['status'], { env: { HAYSTASH_URL: `${limited.url}/api/cli/abc123`, HAYSTASH_CLI_TOKEN: token } });
  assert.equal(p.code, 1);
  assert.match(p.stderr, /the project is paused \(project_paused, HTTP 403\)/);
});

test('hosted: a redirect is an error and the CLI token is not sent on', async () => {
  const token = newToken();
  const elsewhere = await fakeServer(() => ({ status: 200, body: OVERVIEW }));
  const redirector = await fakeServer(r => ({ status: 307, headers: { location: elsewhere.url + r.path } }));
  const r = await runCli(['status'], { env: { HAYSTASH_URL: `${redirector.url}/api/cli/abc123`, HAYSTASH_CLI_TOKEN: token } });
  assert.equal(r.code, 1, r.stdout);
  assert.match(r.stderr, /answered with a redirect/);
  assert.equal(redirector.requests.length, 1);
  assert.equal(elsewhere.requests.length, 0, 'the redirect was not followed');
});

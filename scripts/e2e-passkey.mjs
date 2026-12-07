// End-to-end: passkeys first, the recovery code second (docs/db/SPEC.md §8), in a real browser.
//   node scripts/e2e-passkey.mjs            (CHROME=/path/to/chromium to use another browser)
//
// The own-sign-in demo (apps/own-signin) and, briefly, the journal (apps/site/demo), against a real
// haystash-db server started with packages/db/test/server.mjs (its own database on the
// scripts/pg-dev.sh cluster, its own data directory and port, all removed at the end) and the
// demo server on a free port; both are stopped by their own handles at the end.
//
// Each browser context stands in for a device and gets Chromium's virtual authenticator through
// CDP (WebAuthn.addVirtualAuthenticator), which answers every prompt as a fingerprint would. The
// pages are opened as http://localhost:<port>/: a passkey cannot be made for an IP address.

import { chromium } from 'playwright-core';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { startServer } from '../packages/db/test/server.mjs';

const DEMO = fileURLToPath(new URL('../apps/own-signin/server.mjs', import.meta.url));
const SECRET = `The boat key is in the red tin ${Math.random().toString(36).slice(2, 8)}.`;
const PW = 'a long enough password';
const AUTHENTICATOR = { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true };
const local = url => url.replace('//127.0.0.1:', '//localhost:').replace(/\/$/, '');

/** Start the demo server (as scripts/e2e-own-signin.mjs does); resolves to `{ url, stop, output }`. */
function startDemo(env) {
  const child = spawn(process.execPath, [DEMO], { env: { PATH: process.env.PATH, PORT: '0', ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  child.stdout.on('data', d => { out += d; });
  child.stderr.on('data', d => { out += d; });
  const exited = new Promise(resolve => child.once('exit', code => resolve(code)));
  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) { child.kill('SIGTERM'); await exited; }
  };
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => { stop(); reject(new Error(`the demo did not start:\n${out}`)); }, 10_000);
    child.stdout.on('data', () => {
      const m = /listening on (http:\/\/127\.0\.0\.1:\d+)/.exec(out);
      if (m) { clearTimeout(t); resolve({ url: m[1], stop, output: () => out }); }
    });
    exited.then(code => { clearTimeout(t); reject(new Error(`the demo exited (${code})`)); });
  });
}

const srv = await startServer({ examples: true });
const created = await srv.admin('POST', '/admin/tables', { name: 'entries', access: 'owner', columns: [{ name: 'title', type: 'text' }, { name: 'body', type: 'text', locked: true }] });
if (created.status !== 201) { await srv.stop(); throw new Error(`create table: ${created.status}`); }
const demo = await startDemo({ HAYSTASH_URL: srv.url, HAYSTASH_SERVICE_KEY: srv.serviceKey });
const BASE = local(demo.url);
const JOURNAL = local(srv.url);
const browser = await chromium.launch({ executablePath: process.env.CHROME || '/usr/bin/chromium', args: ['--no-sandbox'] });
const finish = async () => {
  await browser.close().catch(() => {});
  await demo.stop();
  await srv.stop();
};

const errors = [];
const offOrigin = [];
let passed = 0;
let lastPage = null;

/**
 * A browser context standing in for one device, on `base`. `authenticator`: the virtual
 * authenticator's options, or null for none; `webauthn: false` removes WebAuthn from the page.
 * Every page records whether a recovery code was ever on screen (`codeShown()`).
 */
async function device(name, { base = BASE, authenticator = AUTHENTICATOR, webauthn = true } = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  await ctx.addInitScript(({ webauthn }) => {
    if (!webauthn) delete window.PublicKeyCredential;
    new MutationObserver(() => { if (document.querySelector('figure.recovery')) window.__codeShown = true; })
      .observe(document, { childList: true, subtree: true });
  }, { webauthn });
  const page = await ctx.newPage();
  page.on('pageerror', e => errors.push(`${name} pageerror: ${e.message}`));
  page.on('console', m => { if (m.type() === 'error') errors.push(`${name} console: ${m.text()} (${m.location()?.url ?? ''})`); });
  page.on('request', r => {
    const u = new URL(r.url());
    if (u.protocol === 'data:' || u.protocol === 'blob:') return;
    if (u.origin !== base) offOrigin.push(`${name}: ${r.url()}`);
  });
  page.cdp = await ctx.newCDPSession(page);
  if (authenticator) {
    await page.cdp.send('WebAuthn.enable');
    page.authenticatorId = (await page.cdp.send('WebAuthn.addVirtualAuthenticator', { options: authenticator })).authenticatorId;
  }
  page.codeShown = () => page.evaluate(() => window.__codeShown === true);
  page.ctx = ctx;
  page.base = base;
  lastPage = page;
  return page;
}

/** The passkeys on `page`'s virtual authenticator. */
const passkeysOn = async page => (await page.cdp.send('WebAuthn.getCredentials', { authenticatorId: page.authenticatorId })).credentials;

/** Make `page` a new device that keeps its authenticator: leave the site, clear its storage. */
async function forgetSite(page) {
  await page.goto('about:blank');
  await page.cdp.send('Storage.clearDataForOrigin', { origin: page.base, storageTypes: 'all' });
}

async function step(name, fn) {
  const t = Date.now();
  try {
    await fn();
    passed++;
    console.log(`  ok ${name} (${Date.now() - t} ms)`);
  } catch (e) {
    console.log(`  FAILED ${name}\n    ${e.message.split('\n').slice(0, 6).join('\n    ')}`);
    await lastPage?.screenshot({ path: '/tmp/passkey-e2e-fail.png', fullPage: true }).catch(() => {});
    console.log('    (screenshot of the last page: /tmp/passkey-e2e-fail.png)');
    if (errors.length) console.log('Browser errors:\n  ' + errors.join('\n  '));
    await finish();
    process.exit(1);
  }
}
function assert(cond, msg) { if (!cond) throw new Error(msg); }

const notesReady = page => page.locator('.notes-page #new-body').waitFor({ timeout: 20000 });
const note = (page, text) => page.locator('.entry', { hasText: text });
const heading = (page, name) => page.getByRole('heading', { name, exact: true });
const button = (page, name) => page.getByRole('button', { name, exact: true });
const ways = page => page.locator('.ways');
async function signInAs(page, who) {
  await page.goto(`${page.base}/`);
  await button(page, `Sign in as ${who}`).click({ timeout: 20000 });
}
async function addNote(page, text) {
  await page.fill('#new-body', text);
  await page.click('#save');
  await note(page, text).waitFor({ timeout: 15000 });
}

console.log(`Passkeys end to end: demo ${BASE}, journal ${JOURNAL}/journal/`);

const a = await device('A');
await step('First sign-in as Ada: "Protect your notes", the passkey button opens the notes; no recovery code is shown', async () => {
  await signInAs(a, 'Ada');
  await heading(a, 'Protect your notes').waitFor({ timeout: 20000 });
  await a.getByRole('button', { name: 'Use a recovery code instead' }).waitFor();
  await button(a, 'Use fingerprint, face or screen lock').click();
  await notesReady(a);
  assert(!(await a.codeShown()), 'a recovery code was displayed');
  assert((await passkeysOn(a)).length === 1, 'the authenticator holds one passkey');
  await addNote(a, SECRET);
});

await step('"Ways back in" lists the passkey with its name and the date it was added', async () => {
  const row = ways(a).locator('li', { hasText: 'Ada' });
  await row.waitFor({ timeout: 15000 });
  assert(/Added \d{1,2} \w+ \d{4}/.test(await row.innerText()), `added date: ${await row.innerText()}`);
  await button(ways(a), 'Add a passkey').waitFor();
});

let sameContext = false;
await step('A new device with the same passkey: "Use your passkey" opens the note', async () => {
  const b = await device('B');
  const [credential] = await passkeysOn(a);
  await b.cdp.send('WebAuthn.addCredential', { authenticatorId: b.authenticatorId, credential });
  await signInAs(b, 'Ada');
  await heading(b, 'This browser is new to your account').waitFor({ timeout: 20000 });
  for (const option of ['Use your passkey', 'Approve from another device', 'Use your recovery code']) await heading(b, option).waitFor();
  const order = await b.locator('.option h2').allInnerTexts();
  assert(order[0].trim() === 'Use your passkey', `the passkey option comes first: ${order.join(' / ')}`);
  await button(b, 'Use your passkey').click();
  const opened = await Promise.race([
    notesReady(b).then(() => true),
    b.locator('.passkey-error:not(:empty)').waitFor({ timeout: 20000 }).then(() => false),
  ]);
  if (!opened) {
    // The PRF secret is not part of what WebAuthn.getCredentials/addCredential carry, so the
    // copy answers without the same PRF output. A synced passkey on a new device is then
    // the same context with the site's storage cleared: the authenticator stays, the keys go.
    sameContext = true;
    console.log(`    (the copied passkey did not open the keys: "${await b.locator('.passkey-error').innerText()}"; using the same context with the site's storage cleared)`);
    for (const option of ['Approve from another device', 'Use your recovery code']) await heading(b, option).waitFor();
    await b.ctx.close();
    await forgetSite(a);
    await signInAs(a, 'Ada');
    await heading(a, 'This browser is new to your account').waitFor({ timeout: 20000 });
    await button(a, 'Use your passkey').click();
    await notesReady(a);
    await note(a, SECRET).waitFor({ timeout: 15000 });
    return;
  }
  await note(b, SECRET).waitFor({ timeout: 15000 });
  await b.ctx.close();
});

await step('A reload on "Protect your notes" shows it again; without PRF, a new recovery code; then the notes', async () => {
  const c = await device('C', { authenticator: { ...AUTHENTICATOR, hasPrf: false } });
  await signInAs(c, 'Grace');
  await heading(c, 'Protect your notes').waitFor({ timeout: 20000 });
  await c.reload();
  await heading(c, 'Protect your notes').waitFor({ timeout: 20000 });
  await c.getByText('Grace has no passkey yet').waitFor();
  assert(await c.locator('.notes-page').count() === 0, 'the notes opened');
  await button(c, 'Use fingerprint, face or screen lock').click();
  await c.getByText('could not be used to protect your notes. Use a recovery code instead.').waitFor({ timeout: 20000 });
  await button(c, 'Use a recovery code instead').click();
  await heading(c, 'Save your recovery code').waitFor({ timeout: 20000 });
  await c.getByText('This new code replaces any recovery code you had before.').waitFor();
  await c.check('#saved');
  await button(c, 'I saved it, open my notes').click();
  await notesReady(c);
  assert(!(await c.evaluate(() => JSON.stringify(localStorage)).then(t => /[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}/.test(t))), 'a recovery code is in localStorage');
  await c.reload();
  await notesReady(c);
  await c.ctx.close();
});

await step('No WebAuthn at all: straight to the recovery code, and the code opens a new device', async () => {
  const d = await device('D', { authenticator: null, webauthn: false });
  await signInAs(d, 'Sam');
  await heading(d, 'Save your recovery code').waitFor({ timeout: 20000 });
  await d.getByText('This browser cannot use a passkey').waitFor();
  const code = await d.locator('figure.recovery').getAttribute('data-code');
  await d.check('#saved');
  await button(d, 'I saved it, open my notes').click();
  await notesReady(d);
  assert(await ways(d).locator('li').count() === 0 && await button(ways(d), 'Add a passkey').count() === 0, 'no passkey offered without WebAuthn');
  await addNote(d, 'Sam was here.');
  const e = await device('E', { authenticator: null, webauthn: false });
  await signInAs(e, 'Sam');
  await heading(e, 'This browser is new to your account').waitFor({ timeout: 20000 });
  assert(await heading(e, 'Use your passkey').count() === 0, 'a passkey option without a passkey');
  await e.fill('#recovery-code', code);
  await button(e, 'Use recovery code').click();
  await notesReady(e);
  await note(e, 'Sam was here.').waitFor({ timeout: 15000 });
  await d.ctx.close();
  await e.ctx.close();
});

await step('Remove the passkey in "Ways back in": a new device then has no passkey option', async () => {
  const row = ways(a).locator('li', { hasText: 'Ada' });
  await row.waitFor({ timeout: 15000 });
  await button(row, 'Remove').click();
  await row.waitFor({ state: 'detached', timeout: 15000 });
  const f = await device('F');
  await signInAs(f, 'Ada');
  await heading(f, 'This browser is new to your account').waitFor({ timeout: 20000 });
  await heading(f, 'Use your recovery code').waitFor();
  assert(await heading(f, 'Use your passkey').count() === 0, 'the removed passkey is still offered');
  await f.ctx.close();
});

await step('The journal: "Protect your journal", the passkey, "Ways back in" in Devices, and a new device', async () => {
  const j = await device('J', { base: JOURNAL });
  const email = `passkey-${Date.now()}@journal.test`;
  await j.goto(`${JOURNAL}/journal/`);
  await j.getByRole('button', { name: 'Create an account' }).click({ timeout: 20000 });
  await j.fill('#email', email);
  await j.fill('#password', PW);
  await button(j, 'Create account').click();
  await heading(j, 'Protect your journal').waitFor({ timeout: 20000 });
  await button(j, 'Use fingerprint, face or screen lock').click();
  await j.waitForSelector('.composer', { timeout: 20000 });
  assert(!(await j.codeShown()), 'a recovery code was displayed');
  await j.click('#devices');
  await ways(j).locator('li', { hasText: email }).waitFor({ timeout: 15000 });
  await j.keyboard.press('Escape');
  await forgetSite(j);
  await j.goto(`${JOURNAL}/journal/`);
  await j.fill('#email', email);
  await j.fill('#password', PW);
  await button(j, 'Sign in').click();
  await heading(j, 'This browser is new to your account').waitFor({ timeout: 20000 });
  await button(j, 'Use your passkey').click();
  await j.waitForSelector('.composer', { timeout: 20000 });
  await j.ctx.close();
});

await step('The journal without PRF: the code screen with the reason; after a reload, the password makes a new code', async () => {
  const k = await device('K', { base: JOURNAL, authenticator: { ...AUTHENTICATOR, hasPrf: false } });
  await k.goto(`${JOURNAL}/journal/`);
  await k.getByRole('button', { name: 'Create an account' }).click({ timeout: 20000 });
  await k.fill('#email', `noprf-${Date.now()}@journal.test`);
  await k.fill('#password', PW);
  await button(k, 'Create account').click();
  await heading(k, 'Protect your journal').waitFor({ timeout: 20000 });
  await button(k, 'Use fingerprint, face or screen lock').click();
  await heading(k, 'Save your recovery code').waitFor({ timeout: 20000 });
  await k.getByText('could not be used to protect your journal').waitFor();
  // A reload before confirming loses the code: "Protect" again, and the password makes a new one.
  await k.reload();
  await heading(k, 'Protect your journal').waitFor({ timeout: 20000 });
  await button(k, 'Use a recovery code instead').click();
  await k.fill('#renew-password', PW);
  await button(k, 'Get a new recovery code').click();
  await k.getByText('This new code replaces any recovery code you had before.').waitFor({ timeout: 15000 });
  await k.check('#saved');
  await button(k, 'Open my journal').click();
  await k.waitForSelector('.composer', { timeout: 20000 });
  await k.reload();
  await k.waitForSelector('.composer', { timeout: 20000 });
  await k.ctx.close();
});

await step('No console errors and no request to another origin', async () => {
  assert(errors.length === 0, `browser errors:\n  ${errors.join('\n  ')}`);
  assert(offOrigin.length === 0, `requests to other origins:\n  ${offOrigin.join('\n  ')}`);
});

await finish();
console.log(`${passed} steps passed${sameContext ? ' (new device: same context, site storage cleared)' : ''}`);
process.exit(0);

// End-to-end: the journal (apps/journal) in a real browser against a real haystash-db server.
//   node scripts/e2e-db.mjs            (CHROME=/path/to/chromium to use another browser)
//   SHOTS=0 node scripts/e2e-db.mjs    (skip the screenshots in apps/journal/shots)
//
// The server is started with packages/db/test/server.mjs: its own database on the
// scripts/pg-dev.sh cluster, its own data directory and port, all removed at the end. Browser
// contexts stand in for devices: each has its own IndexedDB, so its own keys.

import { chromium } from 'playwright-core';
import { mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { startServer } from '../packages/db/test/server.mjs';

const SHOTS = fileURLToPath(new URL('../apps/journal/shots', import.meta.url));
const shooting = process.env.SHOTS !== '0';
const PW = 'a long enough password';
const IMPORTED_HASH = '$2b$04$vZtATkZEmxM6xJEuqJMz0.SFZ9L1rzM4ezPZZONDfWdQNVlTNlcu2'; // bcrypt of IMPORTED_PW
const IMPORTED_PW = 'the imported password';
const EMAIL = `e2e-${Date.now()}@journal.test`;
const SECRET = `Booked the clinic for Tuesday ${Math.random().toString(36).slice(2, 8)}. Nobody else needs to know yet.`;

const srv = await startServer({ examples: true });
const BASE = srv.url;
const browser = await chromium.launch({ executablePath: process.env.CHROME || '/usr/bin/chromium', args: ['--no-sandbox'] });
let failed = false;
const finish = async () => {
  await browser.close().catch(() => {});
  await srv.stop();
};

const errors = [];
const offOrigin = [];
let passed = 0;
let allowed = null; // statuses a step expects the server to answer with (console errors), or null
let lastPage = null;

/** A browser context standing in for one device. */
async function device(name, { phone = false } = {}) {
  const ctx = await browser.newContext({ viewport: phone ? { width: 390, height: 844 } : { width: 1440, height: 900 }, deviceScaleFactor: 1, colorScheme: 'light' });
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: BASE });
  const page = await ctx.newPage();
  page.on('pageerror', e => errors.push(`${name} pageerror: ${e.message}`));
  page.on('console', m => { if (m.type() === 'error' && !(allowed && allowed.test(m.text()))) errors.push(`${name} console: ${m.text()}`); });
  page.on('request', r => {
    const u = new URL(r.url());
    if (u.protocol === 'data:' || u.protocol === 'blob:') return;
    if (u.origin !== BASE) offOrigin.push(`${name}: ${r.url()}`);
    page.paths.push(u.pathname);
  });
  page.paths = [];
  page.ctx = ctx;
  lastPage = page;
  return page;
}

async function step(name, fn) {
  const t = Date.now();
  try {
    await fn();
    passed++;
    console.log(`  ok ${name} (${Date.now() - t} ms)`);
  } catch (e) {
    failed = true;
    console.log(`  FAILED ${name}\n    ${e.message.split('\n').slice(0, 6).join('\n    ')}`);
    await lastPage?.screenshot({ path: '/tmp/journal-e2e-fail.png', fullPage: true }).catch(() => {});
    console.log('    (screenshot of the last page: /tmp/journal-e2e-fail.png)');
    if (errors.length) console.log('Browser errors:\n  ' + errors.join('\n  '));
    await finish();
    process.exit(1);
  }
}
function assert(cond, msg) { if (!cond) throw new Error(msg); }

/** Save a screenshot of `page` as `<name>-<desktop|phone>-<light|dark>.png`. */
async function shoot(page, name, { phone = false, dark = false, full = false } = {}) {
  if (!shooting) return;
  const vp = page.viewportSize();
  const wasPhone = vp.width < 500;
  await page.emulateMedia({ colorScheme: dark ? 'dark' : 'light' });
  if (phone !== wasPhone) await page.setViewportSize(phone ? { width: 390, height: 844 } : { width: 1440, height: 900 });
  await page.evaluate(() => document.fonts.ready);
  await page.locator('.toast').first().waitFor({ state: 'detached', timeout: 8000 }).catch(() => {});
  await page.mouse.move(1, 1);
  await page.waitForTimeout(120);
  await page.screenshot({ path: `${SHOTS}/${name}-${phone ? 'phone' : 'desktop'}-${dark ? 'dark' : 'light'}.png`, fullPage: full, animations: 'disabled' });
  await page.emulateMedia({ colorScheme: 'light' });
  if (phone !== wasPhone) await page.setViewportSize(vp);
}

async function adminRows() {
  const r = await srv.admin('GET', '/admin/tables/entries/rows?limit=200');
  assert(r.status === 200, `admin rows: ${r.status}`);
  return r;
}

const journalReady = page => page.waitForSelector('.composer', { timeout: 15000 });
const entry = (page, text) => page.locator('.entry', { hasText: text });

if (shooting) mkdirSync(SHOTS, { recursive: true });
console.log(`Journal end to end against ${BASE}`);

const a = await device('A');
let recoveryCode;

await step('Before the table exists, the journal explains how to set it up and sends nothing', async () => {
  await a.goto(`${BASE}/journal/`);
  await a.getByRole('heading', { name: 'Set up the journal’s table' }).waitFor();
  await a.getByText('Reload this page.').waitFor();
  const sent = a.paths.filter(p => p.startsWith('/v1/') || p.startsWith('/gate/'));
  assert(sent.length === 1 && sent[0] === '/v1/manifest', `only the manifest was fetched: ${sent.join(', ')}`);
  await shoot(a, '01-setup');
});

await step('The entries table is created through the admin API, with body locked', async () => {
  const r = await srv.admin('POST', '/admin/tables', { name: 'entries', access: 'owner', columns: [{ name: 'title', type: 'text' }, { name: 'body', type: 'text', locked: true }] });
  assert(r.status === 201, `create table: ${r.status} ${r.text}`);
});

await step('Sign up on device A and keep the recovery code shown once', async () => {
  await a.reload();
  await a.getByRole('heading', { name: 'Sign in to your journal' }).waitFor();
  await shoot(a, '02-sign-in');
  await shoot(a, '02-sign-in', { phone: true, dark: true });
  await a.getByRole('button', { name: 'Create an account' }).click();
  await a.fill('#email', EMAIL);
  await a.fill('#password', PW);
  await a.getByRole('button', { name: 'Create account' }).click();
  await a.getByRole('heading', { name: 'Protect your journal' }).waitFor({ timeout: 15000 });
  await a.getByRole('button', { name: 'Use a recovery code instead' }).click();
  const fig = a.locator('figure.recovery');
  await fig.waitFor({ timeout: 15000 });
  recoveryCode = await fig.getAttribute('data-code');
  assert(/^[0-9A-Z]{4}(-[0-9A-Z]{4}){7}$/.test(recoveryCode), `recovery code shape: ${recoveryCode}`);
  const next = a.getByRole('button', { name: 'Open my journal' });
  assert(await next.isDisabled(), 'continuing needs the confirmation');
  await shoot(a, '03-recovery-code', { dark: true });
  await a.check('#saved');
  await next.click();
  await journalReady(a);
  await a.getByText('No entries yet').waitFor();
  await a.locator('.stored-empty').waitFor();
  await shoot(a, '04-empty-journal');
});

let rowId;
await step('Write an entry: A reads it, the server stores ciphertext, and the panel shows exactly that', async () => {
  await a.fill('#new-title', 'Thursday');
  await a.fill('#new-body', SECRET);
  await a.click('#save');
  await entry(a, SECRET).waitFor();
  const record = a.locator('.record').first();
  await record.waitFor();
  rowId = await record.getAttribute('data-id');
  const cell = (await record.locator('.cell').textContent()).trim();
  assert(/^hs1\.k\.1\.[A-Za-z0-9_-]+$/.test(cell), `the panel shows a Device cell: ${cell.slice(0, 40)}`);
  await record.getByText('Locked on your device').waitFor();
  assert(await record.locator('.plain', { hasText: 'Thursday' }).count() === 1, 'the title is shown readable');

  const panel = await a.locator('#stored').evaluate(el => el.textContent);
  assert(!panel.includes(SECRET) && !panel.includes(SECRET.slice(0, 30)), 'the entry text appears in the stored rows panel');
  const rawText = await a.locator('.raw pre').evaluate(el => el.textContent);
  assert(rawText.includes(cell) && !rawText.includes(SECRET.slice(0, 30)), 'the raw response holds the cell and not the text');

  const { body, text } = await adminRows();
  const held = body.rows.find(r => r.id === rowId);
  assert(held && held.body === cell, 'the panel shows exactly the cell the database holds');
  assert(!text.includes(SECRET.slice(0, 30)), 'the database holds the text somewhere');
  await a.waitForTimeout(1400); // let the arrival of the new row finish
  await shoot(a, '05-journal');
  await shoot(a, '05-journal', { dark: true });
  await shoot(a, '06-journal', { phone: true });
  await a.setViewportSize({ width: 390, height: 844 });
  await a.getByRole('button', { name: 'What the server stores' }).click();
  await shoot(a, '07-what-the-server-stores', { phone: true, dark: true, full: true });
  await a.getByRole('button', { name: 'Your journal' }).click();
  await a.setViewportSize({ width: 1440, height: 900 });
});

await step('Edit the entry: the new text is stored as a new cell', async () => {
  const before = (await adminRows()).body.rows.find(r => r.id === rowId).body;
  await entry(a, SECRET).getByRole('button', { name: 'Edit' }).click();
  const body = a.locator('.edit-body');
  await body.fill(`${SECRET} Moved to Wednesday.`);
  await shoot(a, '08-edit-entry');
  await a.getByRole('button', { name: 'Save changes' }).click();
  await entry(a, 'Moved to Wednesday.').waitFor();
  const after = (await adminRows()).body.rows.find(r => r.id === rowId).body;
  assert(after !== before && after.startsWith('hs1.k.'), 'the stored cell changed and is still a Device cell');
});

await step('Delete an entry: its row is gone from the database', async () => {
  await a.fill('#new-title', 'Scratch');
  await a.fill('#new-body', 'To be deleted.');
  await a.click('#save');
  await entry(a, 'To be deleted.').waitFor();
  const id = await entry(a, 'To be deleted.').getAttribute('data-id');
  assert((await adminRows()).body.rows.some(r => r.id === id), 'the row was stored');
  await entry(a, 'To be deleted.').getByRole('button', { name: 'Delete' }).click();
  await a.locator('dialog[open]').getByRole('button', { name: 'Delete entry' }).click();
  await entry(a, 'To be deleted.').waitFor({ state: 'detached' });
  assert(!(await adminRows()).body.rows.some(r => r.id === id), 'the row is gone');
  assert(await a.locator(`.record[data-id="${id}"]`).count() === 0, 'and gone from the panel');
});

await step('Reload A: still signed in, with no password', async () => {
  await a.reload();
  await journalReady(a);
  await entry(a, 'Moved to Wednesday.').waitFor();
});

const b = await device('B');
await step('Device B signs in, is asked for approval, and A approves it with the code', async () => {
  await b.goto(`${BASE}/journal/`);
  await b.fill('#email', EMAIL);
  await b.fill('#password', PW);
  await b.getByRole('button', { name: 'Sign in' }).click();
  await b.getByRole('heading', { name: 'This browser is new to your account' }).waitFor({ timeout: 15000 });
  await b.getByRole('button', { name: 'Show the approval code' }).click();
  const shown = b.locator('[data-approval-code]');
  await shown.waitFor();
  const code = await shown.getAttribute('data-approval-code');
  assert(/^[0-9A-Z]{4}(-[0-9A-Z]{4}){5}$/.test(code), `approval code shape: ${code}`); // keys, then a secret part
  await shoot(b, '09-new-device');

  await a.locator('#devices .badge:not([hidden])').waitFor({ timeout: 15000 });
  await a.click('#devices');
  const form = a.locator('.pending-list form').first();
  await form.waitFor({ timeout: 10000 });
  await form.locator('input').fill(code.replace(/^./, c => (c === 'A' ? 'B' : 'A')));
  await form.getByRole('button', { name: 'Approve' }).click();
  await form.getByText('That code does not match').waitFor();
  await form.locator('input').fill(code);
  await shoot(a, '10-approve-device', { dark: true });
  await form.getByRole('button', { name: 'Approve' }).click();
  await a.getByText('No device is waiting').waitFor();
  await a.keyboard.press('Escape');

  // B has no passkey and no saved code of its own: it asks for one before the journal.
  await b.getByRole('heading', { name: 'Protect your journal' }).waitFor({ timeout: 15000 });
  await b.getByRole('button', { name: 'Use a recovery code instead' }).click();
  await b.fill('#renew-password', PW);
  await b.getByRole('button', { name: 'Get a new recovery code' }).click();
  await b.getByText('This new code replaces any recovery code you had before.').waitFor({ timeout: 15000 });
  recoveryCode = await b.locator('figure.recovery').getAttribute('data-code'); // the earlier one no longer works
  await b.check('#saved');
  await b.getByRole('button', { name: 'Open my journal' }).click();
  await journalReady(b);
  await entry(b, 'Moved to Wednesday.').waitFor();
  const cell = (await b.locator(`.record[data-id="${rowId}"] .cell`).textContent()).trim();
  assert(cell.startsWith('hs1.k.'), 'B sees the same stored cell');
});

await step('Sign out on A: a reload stays signed out', async () => {
  await a.click('#sign-out');
  await a.getByRole('heading', { name: 'Sign in to your journal' }).waitFor();
  await a.reload();
  await a.getByRole('heading', { name: 'Sign in to your journal' }).waitFor();
  await a.waitForTimeout(300);
  assert(await a.locator('.composer').count() === 0, 'the journal opened after sign-out');
});

await step('A third device recovers with the recovery code', async () => {
  const c = await device('C', { phone: true });
  await c.goto(`${BASE}/journal/`);
  await c.fill('#email', EMAIL);
  allowed = /401/; // one wrong password: the server answers 401 after its 500 ms floor
  await c.fill('#password', 'not the password at all');
  await c.getByRole('button', { name: 'Sign in' }).click();
  await c.getByText('That email and password do not match an account.').waitFor({ timeout: 10000 });
  allowed = null;
  await c.fill('#password', PW);
  await c.getByRole('button', { name: 'Sign in' }).click();
  await c.getByRole('heading', { name: 'This browser is new to your account' }).waitFor({ timeout: 15000 });
  await c.fill('#recovery-code', recoveryCode);
  await shoot(c, '11-recover', { phone: true, full: true });
  await c.getByRole('button', { name: 'Use recovery code' }).click();
  await journalReady(c);
  await entry(c, 'Moved to Wednesday.').waitFor();
  await c.ctx.close();
});

await step('An imported user\'s first sign-in shows the new recovery code', async () => {
  const mail = `imported-${Date.now()}@journal.test`;
  const r = await srv.admin('POST', '/admin/import/users', [{ id: `u_e2e_${Date.now()}`, email: mail, password_hash: IMPORTED_HASH }]);
  assert(r.status === 200 && r.body.imported === 1, `import: ${r.text}`);
  const d = await device('D', { phone: true });
  await d.goto(`${BASE}/journal/`);
  await d.fill('#email', mail);
  await d.fill('#password', IMPORTED_PW);
  await d.getByRole('button', { name: 'Sign in' }).click();
  await d.getByRole('heading', { name: 'Protect your journal' }).waitFor({ timeout: 15000 });
  await d.getByText('your account moved here').waitFor();
  await d.getByRole('button', { name: 'Use a recovery code instead' }).click();
  await d.getByRole('heading', { name: 'Your account is ready on this device' }).waitFor({ timeout: 15000 });
  assert(/^[0-9A-Z-]{39}$/.test(await d.locator('figure.recovery').getAttribute('data-code')), 'a recovery code is shown');
  await shoot(d, '12-imported-first-sign-in', { phone: true, dark: true, full: true });
  await d.check('#saved');
  await d.getByRole('button', { name: 'Open my journal' }).click();
  await journalReady(d);
  await d.getByText('No entries yet').waitFor();
  await d.ctx.close();
});

let userId;
await step('A session ended by the administrator: B\'s next save says so and shows sign-in', async () => {
  const { body } = await srv.admin('GET', `/gate/admin/users?q=${encodeURIComponent(EMAIL)}`);
  userId = body.users.find(u => u.email === EMAIL).id;
  const ended = await srv.admin('POST', `/gate/admin/users/${userId}/signout`);
  assert(ended.status === 200, `admin signout: ${ended.text}`);
  allowed = /401/;
  await b.fill('#new-title', 'After');
  await b.fill('#new-body', 'This should not be saved.');
  await b.click('#save');
  await b.getByText('Your session ended').waitFor({ timeout: 10000 });
  await b.getByRole('heading', { name: 'Sign in to your journal' }).waitFor();
  allowed = null;
  const { text } = await adminRows();
  assert(!text.includes('"After"'), 'nothing was stored');
});

await step('B signs in again with its password: this browser is still enrolled', async () => {
  await b.fill('#email', EMAIL);
  await b.fill('#password', PW);
  await b.getByRole('button', { name: 'Sign in' }).click();
  await journalReady(b);
  await entry(b, 'Moved to Wednesday.').waitFor();
});

await step('The administrator revokes device B: its next save shows it signed out, and nothing is stored', async () => {
  const { body } = await srv.admin('GET', `/gate/admin/users/${userId}`);
  // B unlocked last: it just signed in again.
  const devB = body.devices.filter(d => d.status === 'active').sort((x, y) => (y.last_unlock ?? 0) - (x.last_unlock ?? 0))[0];
  assert(devB.name === 'Chrome on Linux', `the default device name: ${devB.name}`);
  const revoked = await srv.admin('POST', `/gate/admin/devices/${devB.id}/revoke`);
  assert(revoked.status === 200, `admin revoke: ${revoked.text}`);
  allowed = /401/;
  await b.fill('#new-title', 'Revoked');
  await b.fill('#new-body', 'This should not be saved either.');
  await b.click('#save');
  await b.getByText('Your session ended').waitFor({ timeout: 10000 });
  await b.getByRole('heading', { name: 'Sign in to your journal' }).waitFor();
  allowed = null;
  assert(!(await adminRows()).text.includes('"Revoked"'), 'nothing was stored');
  await shoot(b, '13-session-ended');
});

await step('B signs in again: it is offered the new-device path, and recovers', async () => {
  allowed = /403/; // the unlock with the revoked device's old factors is refused
  await b.fill('#email', EMAIL);
  await b.fill('#password', PW);
  await b.getByRole('button', { name: 'Sign in' }).click();
  await b.getByRole('heading', { name: 'This browser is new to your account' }).waitFor({ timeout: 15000 });
  allowed = null;
  await b.fill('#recovery-code', recoveryCode);
  await b.getByRole('button', { name: 'Use recovery code' }).click();
  await journalReady(b);
  await entry(b, 'Moved to Wednesday.').waitFor();
});

await step('No console errors and no request to another origin', async () => {
  assert(errors.length === 0, `browser errors:\n  ${errors.join('\n  ')}`);
  assert(offOrigin.length === 0, `requests to other origins:\n  ${offOrigin.join('\n  ')}`);
});

await finish();
console.log(`${passed} steps passed${shooting ? `; screenshots in ${SHOTS}` : ''}`);
process.exit(failed ? 1 : 0);

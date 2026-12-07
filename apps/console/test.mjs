// Browser test of the console against the mock (starts and stops it).
//   node apps/console/test.mjs            (port 7499, or PORT=…)
import { chromium } from 'playwright-core';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const DIR = fileURLToPath(new URL('.', import.meta.url));
const PORT = +(process.env.PORT || 7499);
const BASE = `http://127.0.0.1:${PORT}`;
const TOKEN = 'dev-admin-token';

const mock = spawn(process.execPath, [DIR + 'dev-mock.mjs'], { env: { ...process.env, PORT: String(PORT), ADMIN_TOKEN: TOKEN, SEAL_TICK_MS: '150', OFFLINE_BUILD_MS: '1500' }, stdio: ['ignore', 'pipe', 'inherit'] });
await new Promise((res, rej) => { mock.stdout.once('data', res); mock.once('exit', c => rej(new Error('mock exited ' + c))); });
const browser = await chromium.launch({ executablePath: process.env.CHROME || '/usr/bin/chromium', args: ['--no-sandbox'] });
const finish = code => { browser.close().catch(() => {}).finally(() => { mock.kill(); process.exit(code); }); };
process.on('exit', () => mock.kill());
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => process.exit(1));

const errors = [], offOrigin = [];
let allow401 = false, passed = 0;
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
const page = await ctx.newPage();
page.on('pageerror', e => errors.push('pageerror: ' + e.message));
page.on('console', m => { if (m.type() === 'error' && !(allow401 && /\b(400|401|409|503)\b/.test(m.text()))) errors.push('console: ' + m.text()); });
page.on('request', r => { const u = new URL(r.url()); if (!['http:', 'https:'].includes(u.protocol) ? u.protocol !== 'data:' : u.origin !== BASE) offOrigin.push(r.url()); });
const requested = [];
page.on('request', r => requested.push(new URL(r.url()).pathname));

async function step(name, fn) {
  const t = Date.now();
  try { await fn(); passed++; console.log(`  ✓ ${name} (${Date.now() - t} ms)`); }
  catch (e) {
    console.log(`  ✗ ${name}\n    ${e.message.split('\n')[0]}`);
    await page.screenshot({ path: '/tmp/console-test-fail.png' }).catch(() => {});
    if (errors.length) console.log('Browser errors:\n  ' + errors.join('\n  '));
    finish(1);
    await new Promise(() => {});
  }
}
function assert(cond, msg) { if (!cond) throw new Error(msg); }
const dialog = () => page.locator('dialog[open]');
const columnRow = c => page.locator('.columns-grid tbody tr').filter({ has: page.locator('th .mono', { hasText: new RegExp(`^${c}$`) }) });
async function go(hash) { await page.evaluate(h => { location.hash = h; }, hash); await page.waitForSelector('.main .page'); }

console.log('Console against the mock');

await step('Sign-in gate: no data request without a token, and a wrong token is refused', async () => {
  await page.goto(BASE + '/console/#/tables/notes/data');
  await page.waitForSelector('#token');
  assert(!requested.some(p => p.startsWith('/admin/') || p.startsWith('/gate/')), 'an API request was made before sign-in');
  assert(await page.locator('.main').count() === 0, 'the console shell rendered before sign-in');
  allow401 = true;
  await page.fill('#token', 'not-the-token');
  await page.click('button[type=submit]');
  await page.getByText('did not accept that token').waitFor();
  allow401 = false;
  assert(await page.evaluate(() => sessionStorage.length) === 0, 'a refused token was stored');
});

await step('Signing in keeps the token for the tab only and opens the requested screen', async () => {
  await page.fill('#token', TOKEN);
  await page.click('button[type=submit]');
  await page.waitForSelector('.held-grid');
  assert(await page.evaluate(() => localStorage.getItem('haystash.console.token')) === null, 'token was put in localStorage');
  assert(await page.evaluate(() => sessionStorage.getItem('haystash.console.token')) === 'dev-admin-token', 'token not in sessionStorage');
  assert(requested.includes('/admin/whoami'), 'sign-in did not check the token with /admin/whoami');
});

await step('Table list renders every table with its access mode and lock summary', async () => {
  await go('#/tables');
  const rows = page.locator('.tables-grid tbody tr');
  assert(await rows.count() === 6, `expected 6 tables, saw ${await rows.count()}`);
  for (const n of ['notes', 'profiles', 'orders', 'articles', 'audit_events', 'contacts']) await page.locator('.tables-grid', { hasText: n }).waitFor();
  const profiles = await page.locator('.tables-grid tr', { hasText: 'profiles' }).innerText();
  assert(/Owner/.test(profiles) && /phone/.test(profiles) && /locking/.test(profiles), 'profiles row lacks access or lock summary: ' + profiles);
});

await step('What the database holds shows the stored ciphertext, not a placeholder', async () => {
  await go('#/tables/profiles/data');
  await page.waitForSelector('.held-grid .cell');
  const sealed = page.locator('.held-grid .cell.sealed').first();
  assert(/^hs1\.s\.1\.[A-Za-z0-9_-]{8}/.test(await sealed.textContent()), 'sealed cell does not show its ciphertext');
  const waiting = page.locator('.held-grid .cell.waiting').first();
  assert(/^hs0\."/.test(await waiting.textContent()) && /readable/.test(await waiting.textContent()), 'waiting cell is not shown readable and flagged');
  await sealed.click();
  const full = await dialog().locator('pre.cell-full').innerText();
  assert(/^hs1\.s\.1\.[A-Za-z0-9_-]{100,}$/.test(full.trim()), 'cell sheet does not show the whole cell');
  await page.keyboard.press('Escape');
});

await step('Lock dry run with blockers disables Confirm', async () => {
  await go('#/tables/orders');
  await page.locator('tr', { hasText: 'email' }).getByRole('button', { name: 'Lock' }).click();
  await dialog().locator('.blockers').waitFor();
  const text = await dialog().locator('.blockers').innerText();
  assert(/index/i.test(text) && /no known owner/i.test(text), 'blockers not listed: ' + text);
  assert(await dialog().getByRole('button', { name: 'Lock column' }).isDisabled(), 'Lock column is enabled despite blockers');
  assert(await dialog().locator('#lock-confirm').isDisabled(), 'confirmation input is enabled despite blockers');
  await page.keyboard.press('Escape');
});

await step('A clean dry run needs the exact name typed, then shows progress to locked', async () => {
  await go('#/tables/notes');
  await page.locator('tr', { hasText: 'title' }).getByRole('button', { name: 'Lock' }).click();
  await dialog().locator('.outcomes').waitFor();
  const go_ = dialog().getByRole('button', { name: 'Lock column' });
  assert(await go_.isDisabled(), 'Lock column enabled before typing');
  await dialog().locator('#lock-confirm').fill('notes.titl');
  assert(await go_.isDisabled(), 'Lock column enabled on a partial name');
  await dialog().locator('#lock-confirm').fill('notes.title');
  assert(await go_.isEnabled(), 'Lock column still disabled after typing the name');
  await go_.click();
  await dialog().locator('.steps').waitFor();
  await dialog().getByText('notes.title is locked.').waitFor({ timeout: 15000 });
  await page.keyboard.press('Escape');
});

await step('Purge counts come from the purge dry run; values of active users without keys stop it', async () => {
  await go('#/tables/profiles');
  const purgeUrl = '**/admin/tables/profiles/columns/phone/purge';
  await page.route(purgeUrl, r => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ to_seal: 1, to_remove: 2, kept_for_active_users: 3 }) }), { times: 1 });
  await page.getByRole('button', { name: 'Purge waiting values' }).click();
  await dialog().locator('.purge-steps').waitFor();
  const said = await dialog().innerText();
  assert(/1\s+sealed first/.test(said) && /2\s+removed/.test(said), 'purge does not show the dry run counts: ' + said);
  assert(/The purge will stop without removing anything/.test(said) && /3 values belong to accounts that are active but have no keys/.test(said), 'purge does not say it will stop: ' + said);
  assert(!requested.includes('/admin/tables/profiles/columns/phone/lock'), 'purge still uses a lock dry run');
  await page.keyboard.press('Escape');
  await dialog().waitFor({ state: 'detached' });
});

await step('Purge needs the column name typed', async () => {
  await go('#/tables/profiles');
  await page.getByRole('button', { name: 'Purge waiting values' }).click();
  const btn = dialog().getByRole('button', { name: 'Purge and complete the lock' });
  await dialog().locator('.purge-steps').waitFor();
  const said = await dialog().innerText();
  assert(/sealed first/.test(said) && /\d+ values, belonging to users who have never signed in since the import or to deleted accounts, are set to NULL/.test(said) && /No one can recover them/.test(said) && !/will stop/.test(said), 'purge does not say what it seals and removes: ' + said);
  assert(await btn.isDisabled(), 'Purge enabled before typing');
  await dialog().locator('#confirm-phrase').fill('profiles');
  assert(await btn.isDisabled(), 'Purge enabled with the wrong text');
  await dialog().locator('#confirm-phrase').fill('profiles.phone');
  await btn.click();
  await dialog().waitFor({ state: 'detached' });
  await page.locator('tr', { hasText: 'phone' }).locator('.tag.locked').waitFor();
});

await step('Available offline: only on owner tables; a refusal in plain words; Preparing… until ready; access then stays Owner', async () => {
  await go('#/tables/orders');
  assert(await page.locator('.offline-switch').count() === 0, 'a private table offers Available offline');
  await go('#/tables/profiles');
  const sw = page.getByRole('switch', { name: 'Available offline' });
  assert(!(await sw.isChecked()), 'profiles starts offline');
  assert(/keep a copy of their own rows and can work offline; locked columns stay encrypted on the device/.test(await page.locator('.offline-switch').innerText()), 'the switch does not say what it means');

  allow401 = true;
  await page.route('**/admin/tables/profiles', r => r.request().method() === 'PATCH' ? r.fulfill({ status: 400, contentType: 'application/json', body: JSON.stringify({ error: 'offline_needs_pk', message: 'table "profiles" needs a single uuid primary key' }) }) : r.fallback(), { times: 1 });
  await sw.click();
  await page.locator('.offline-switch .form-error', { hasText: 'primary key must be a single uuid column' }).waitFor();
  assert(!(await sw.isChecked()), 'the switch stays on after a refusal');
  allow401 = false;

  await sw.click();
  await page.locator('.offline-switch .tag.preparing', { hasText: 'Preparing…' }).waitFor();
  assert(await page.getByRole('switch', { name: 'Available offline' }).isChecked(), 'the switch is off while preparing');
  await page.locator('.offline-switch .tag.preparing').waitFor({ state: 'detached', timeout: 10000 });
  assert(await page.getByRole('switch', { name: 'Available offline' }).isChecked(), 'the switch is off once ready');

  await go('#/tables/profiles/access');
  assert(await page.locator('input[name=access][value=private]').isDisabled(), 'Private can be chosen while offline');
  await page.getByText('Not available while the table is available offline.').first().waitFor();
});

await step('Turning offline off needs the table name typed; unsettled Offline cells refuse it in plain words', async () => {
  await go('#/tables/notes/data');
  await page.locator('.legend', { hasText: 'Offline cell' }).waitFor();
  assert(/^hs1\.o\.1\./.test(await page.locator('.held-grid .cell.offline').first().textContent()), 'an Offline cell is not shown as one');

  await go('#/tables/notes');
  await page.locator('.cell-counts', { hasText: '3 offline cells' }).waitFor();
  await page.getByRole('switch', { name: 'Available offline' }).click();
  const off = dialog().getByRole('button', { name: 'Turn off' });
  assert(await off.isDisabled(), 'Turn off enabled before typing');
  await dialog().locator('#confirm-phrase').fill('notes');
  allow401 = true;
  await off.click();
  await dialog().locator('.form-error', { hasText: '3 values were written on a device while it was offline and are not settled yet' }).waitFor();
  allow401 = false;
  await page.keyboard.press('Escape');
  await dialog().waitFor({ state: 'detached' });
  assert(await page.getByRole('switch', { name: 'Available offline' }).isChecked(), 'the switch shows off after a refused or cancelled turn-off');

  await go('#/tables/profiles');
  await page.getByRole('switch', { name: 'Available offline' }).click();
  await dialog().locator('#confirm-phrase').fill('profiles');
  await dialog().getByRole('button', { name: 'Turn off' }).click();
  await page.locator('.toast', { hasText: 'profiles is no longer available offline' }).waitFor();
  await page.waitForFunction(() => document.querySelector('#offline-switch') && !document.querySelector('#offline-switch').checked);
});

await step('The overview mentions sync lag only when there is some', async () => {
  await go('#/');
  assert(await page.locator('.sync-lag').count() === 0, 'sync lag shown with none');
  await page.route('**/admin/overview', async r => {
    const res = await r.fetch();
    const body = await res.json();
    body.sync_lag = { xids: 4, oldest_transaction_seconds: 754 };
    await r.fulfill({ response: res, json: body });
  }, { times: 1 });
  await go('#/tables');
  await go('#/');
  const said = await page.locator('.sync-lag').innerText();
  assert(/open for 13 minutes/.test(said) && /Nothing is lost/.test(said), 'sync lag not said plainly: ' + said);
});

await step('A table whose access rules were changed outside the server says so, and one click reapplies them', async () => {
  await go('#/tables');
  await page.locator('.tables-grid tr', { hasText: 'articles' }).getByText('Rules changed outside the server').waitFor();
  await go('#/tables/articles');
  const alert = page.locator('.policy-alert');
  await alert.getByText('Users cannot reach this table').waitFor();
  await alert.getByRole('button', { name: 'Repair' }).click();
  await alert.waitFor({ state: 'detached' });
  assert(requested.includes('/admin/tables/articles/policies/repair'), 'repair did not use POST …/policies/repair');
});

await step('A locked column whose database check is missing: warned on the column and the table; schema changes say repair first; Repair', async () => {
  await go('#/tables');
  await page.locator('.tables-grid tr', { hasText: 'contacts' }).getByText('Database check missing').waitFor();
  await go('#/tables/contacts');
  const alert = page.locator('.policy-alert');
  await alert.getByText('the database’s own check on a locked column is missing', { exact: false }).waitFor();
  assert(/email/.test(await alert.innerText()), 'the table warning does not name the column');
  await columnRow('email').getByText('The database’s own check on this column is missing').waitFor();

  allow401 = true; // the 409s are logged as failed loads
  await page.locator('.add-column #ac-name').fill('later');
  await page.locator('.add-column').getByRole('button', { name: 'Add column' }).click();
  await page.locator('.add-column .form-error', { hasText: 'Repair this table first' }).waitFor();

  await page.route('**/admin/tables/contacts/policies/repair', r => r.fulfill({ status: 409, contentType: 'application/json', body: JSON.stringify({ error: 'not_cells', message: '2 values are in contacts.email neither a cell nor null', count: 2, columns: [{ name: 'email', count: 2 }] }) }), { times: 1 });
  await alert.getByRole('button', { name: 'Repair' }).click();
  await alert.locator('.form-error', { hasText: '2 values' }).waitFor();
  allow401 = false;
  await alert.getByRole('button', { name: 'Repair' }).click();
  await alert.waitFor({ state: 'detached' });
  assert(!/check on this column is missing/.test(await columnRow('email').innerText()), 'the column still warns after repair');
});

await step('Users shows the total and pages with Show more', async () => {
  // A page of 5 instead of the console's own size, so the mock's 9 users need two pages.
  await page.route('**/gate/admin/users?*', r => r.continue({ url: r.request().url().replace(/limit=\d+/, 'limit=5') }));
  await go('#/users');
  await page.locator('.users-grid').waitFor();
  const head = await page.locator('.block-head', { hasText: 'Accounts' }).innerText();
  assert(/9 accounts in all/.test(head) && !/most recently joined/.test(head), 'the total is not shown: ' + head);
  const before = await page.locator('.users-grid tbody tr').count();
  await page.getByRole('button', { name: 'Show more' }).click();
  await page.waitForFunction(n => document.querySelectorAll('.users-grid tbody tr').length > n, before);
  assert(await page.getByRole('button', { name: 'Show more' }).count() === 0, 'Show more is still offered with every user listed');
  await page.unroute('**/gate/admin/users?*');
});

await step('An imported user can be deleted, with typed confirmation', async () => {
  await go('#/users');
  await page.getByRole('button', { name: 'Delete import zara.ahmed@example.com' }).click();
  const btn = dialog().getByRole('button', { name: 'Delete import' });
  assert(await btn.isDisabled(), 'Delete import enabled before typing');
  await dialog().locator('#confirm-phrase').fill('zara.ahmed@example.com');
  await btn.click();
  await page.waitForFunction(() => !document.querySelector('dialog[open]') && !document.querySelector('.imports-grid').innerText.includes('zara.ahmed@example.com'));
});

await step('An account or import without an email shows "no email", muted, and its id', async () => {
  // `id:<user id>` is how the Key Gate stores an account with no email (SPEC §7 item 17).
  const add = (url, key, item) => page.route(url, async r => {
    const res = await r.fetch();
    const body = await res.json();
    body[key].unshift(item);
    await r.fulfill({ response: res, json: body });
  });
  await add('**/gate/admin/users?*', 'users', { id: 'player_77', email: 'id:player_77', name: null, status: 'active', devices: 1, risk_7d: 0, last_seen: null, created: Date.now() });
  await add('**/gate/admin/imports', 'imports', { id: 'player_88', email: 'id:player_88', name: 'Rin', created: Date.now() });
  await go('#/'); // the previous step ends on #/users; leave it so the view loads again
  await go('#/users');
  for (const [grid, id] of [['.users-grid', 'player_77'], ['.imports-grid', 'player_88']]) {
    const row = page.locator(`${grid} tbody tr`, { hasText: id });
    await row.waitFor();
    const text = await row.innerText();
    assert(!text.includes('id:'), `${grid} shows the id: form as an email: ${text}`);
    assert(await row.locator('.muted', { hasText: 'no email' }).count() === 1, `${grid} does not say "no email" in the muted style: ${text}`);
  }
  assert(await page.getByRole('button', { name: 'Manage player_77' }).count() === 1, 'the account is not named by its id');
  await page.unroute('**/gate/admin/users?*');
  await page.unroute('**/gate/admin/imports');
});

await step('Delete table and delete user need typed confirmation', async () => {
  await go('#/tables/articles');
  await page.getByRole('button', { name: 'Delete table' }).click();
  const del = dialog().getByRole('button', { name: 'Delete table' });
  assert(await del.isDisabled(), 'Delete table enabled before typing');
  await dialog().locator('#confirm-phrase').fill('Articles');
  assert(await del.isDisabled(), 'Delete table enabled with the wrong case');
  await dialog().locator('#confirm-phrase').fill('articles');
  await del.click();
  await page.waitForFunction(() => location.hash === '#/tables');
  await page.waitForSelector('.tables-grid');
  assert(await page.locator('.tables-grid tbody tr').count() === 5, 'articles still listed');

  await go('#/users');
  await page.getByRole('button', { name: 'Manage sam.whitfield@example.com' }).click();
  await dialog().getByRole('button', { name: 'Delete user' }).click();
  const confirm = page.locator('dialog[open]').last();
  const btn = confirm.getByRole('button', { name: 'Delete user' });
  assert(await btn.isDisabled(), 'Delete user enabled before typing');
  await confirm.locator('#confirm-phrase').fill('sam.whitfield@example.com');
  await btn.click();
  await page.waitForFunction(() => !document.querySelector('dialog[open]'));
  await page.waitForFunction(() => !document.querySelector('.users-grid').innerText.includes('sam.whitfield@example.com'));
});

await step('Busy offers Try again; manifest_pending counts as done; uncounted rows say so', async () => {
  // Answers the real server gives under load, injected in front of the mock.
  const once = (url, status, body) => page.route(url, r => r.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) }), { times: 1 });
  allow401 = true; // the injected 409 and 503 are logged as failed loads
  await go('#/tables/notes');
  await once('**/admin/tables/notes/scrub', 409, { error: 'busy', message: 'the table is in use by another change; try again shortly' });
  await page.getByRole('button', { name: 'Scrub table' }).click();
  await dialog().locator('#confirm-phrase').fill('notes');
  await dialog().getByRole('button', { name: 'Scrub table' }).click();
  await dialog().getByText('Something else is changing the schema or using this table right now.').waitFor();
  await dialog().getByRole('button', { name: 'Try again' }).click();
  await dialog().waitFor({ state: 'detached' });

  await page.locator('.add-column #ac-name').fill('extra');
  await page.locator('.add-column').getByRole('button', { name: 'Add column' }).click();
  await columnRow('extra').waitFor();
  await once('**/admin/tables/notes/columns/extra', 503, { error: 'manifest_pending', message: 'the change is made and enforced in Postgres, but the manifest could not be updated yet' });
  await columnRow('extra').getByRole('button', { name: 'Drop' }).click();
  await dialog().locator('#confirm-phrase').fill('notes.extra');
  await dialog().getByRole('button', { name: 'Drop column' }).click();
  await dialog().waitFor({ state: 'detached' });
  await page.locator('.toast', { hasText: 'Dropped notes.extra. The change was made' }).waitFor();
  allow401 = false;

  await page.route('**/admin/tables', async r => {
    const res = await r.fetch();
    const body = await res.json();
    for (const t of body.tables) { t.row_count = null; for (const c of t.columns) if (c.lock) Object.assign(c.lock, { waiting_rows: null, sealed_rows: null, device_rows: null }); }
    await r.fulfill({ response: res, json: body });
  });
  await go('#/tables');
  const notes = await page.locator('.tables-grid tr', { hasText: 'notes' }).innerText();
  const profiles = await page.locator('.tables-grid tr', { hasText: 'profiles' }).innerText();
  await page.unroute('**/admin/tables');
  assert(/not counted/.test(notes) && !/\b0\b/.test(notes.split('\t')[2] || ''), 'an uncounted table shows a number: ' + notes);
  assert(/not counted/.test(profiles), 'uncounted waiting values show a number: ' + profiles);
});

await step('Every screen renders, and nothing says unlock', async () => {
  for (const h of ['#/', '#/tables', '#/tables/notes', '#/tables/notes/data', '#/tables/notes/access', '#/users', '#/connect']) {
    await go(h);
    const text = await page.locator('body').innerText();
    assert(!/unlock/i.test(text), `"unlock" appears on ${h}`);
  }
  await go('#/users');
  await page.getByRole('button', { name: 'Manage ada.okafor@example.com' }).click();
  await dialog().locator('.device-list').waitFor();
  assert(!/unlock/i.test(await dialog().innerText()), '"unlock" appears in the user sheet');
  await page.keyboard.press('Escape');
});

await step('Signing out forgets the token', async () => {
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.waitForSelector('#token');
  assert(await page.evaluate(() => sessionStorage.getItem('haystash.console.token')) === null, 'token kept after sign-out');
});

await step('No request left the origin', async () => { assert(offOrigin.length === 0, 'off-origin requests: ' + offOrigin.join(', ')); });
await step('No console errors', async () => { assert(errors.length === 0, errors.join('\n')); });

console.log(`${passed} passed`);
finish(0);

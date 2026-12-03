// End-to-end: the console (apps/console) in a real browser against a real haystash-db server.
//   node scripts/e2e-console.mjs            (CHROME=/path/to/chromium to use another browser)
//   SHOTS=0 node scripts/e2e-console.mjs    (skip the screenshots in apps/console/shots)
//
// The server is started with packages/db/test/server.mjs: its own database on the
// scripts/pg-dev.sh cluster, its own data directory and port, all removed at the end. Users are
// made the real way: one signs up through @haystash/db in Node, one is imported with a bcrypt
// hash. Every step checks what the server stores through the admin API as well as what the
// page shows. At the end the same GET routes are read from apps/console/dev-mock.mjs and the
// key sets of the responses are compared, so the mock cannot drift from the server unnoticed.

import { chromium } from 'playwright-core';
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createClient, memoryStorage } from '../packages/db/db.js';
import { leftoverDatabases, startServer } from '../packages/db/test/server.mjs';
import { deflateSync, inflateSync } from 'node:zlib';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const SHOTS = join(REPO, 'apps/console/shots');
const shooting = process.env.SHOTS !== '0';
const PW = 'a long enough password';
/** bcrypt (cost 4) of IMPORTED_PW, as another system would have stored it. */
const IMPORTED_HASH = '$2b$04$vZtATkZEmxM6xJEuqJMz0.SFZ9L1rzM4ezPZZONDfWdQNVlTNlcu2';
const RUN = Date.now().toString(36);
const USER_EMAIL = `ada-${RUN}@console.test`;
const IMPORTED = { id: `imp_${RUN}_grace`, email: `grace-${RUN}@console.test`, name: 'Grace Liu' };
const IMPORTED_2 = { id: `imp_${RUN}_noah`, email: `noah-${RUN}@console.test`, name: 'Noah Price' };
const mark = what => `${what} ${Math.random().toString(36).slice(2, 10)}`;
const USER_BODIES = [mark('Ask Dr. Patel about the new dosage'), mark('Landlord said the deposit comes back in May'), mark('Gift ideas for Ana: the blue scarf')];
const USER_MOODS = [mark('calm'), mark('tired'), mark('hopeful')];
const IMPORTED_BODIES = [mark('Old note from before the move'), mark('Bank PIN hint: the first flat')];
const SECRETS = [...USER_BODIES, ...USER_MOODS, ...IMPORTED_BODIES];

const srv = await startServer();
const BASE = srv.url;
const browser = await chromium.launch({ executablePath: process.env.CHROME || '/usr/bin/chromium', args: ['--no-sandbox'] });
let mock = null;
process.on('exit', () => mock?.kill());
const finish = async () => {
  await browser.close().catch(() => {});
  mock?.kill();
  await srv.stop();
};

const errors = [];
const offOrigin = [];
let passed = 0;
let allowStatus = new Set(); // HTTP statuses a step expects the browser to log as failed loads
let lastPage = null;

async function context(name, { phone = false, scheme = 'light' } = {}) {
  const ctx = await browser.newContext({ viewport: phone ? { width: 390, height: 844 } : { width: 1440, height: 900 }, deviceScaleFactor: 1, colorScheme: scheme, reducedMotion: 'reduce' });
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: BASE });
  const page = await ctx.newPage();
  page.on('pageerror', e => errors.push(`${name} pageerror: ${e.message}`));
  page.on('console', m => {
    if (m.type() !== 'error') return;
    const status = /status of (\d{3})/.exec(m.text())?.[1];
    if (status && allowStatus.has(+status)) return;
    errors.push(`${name} console: ${m.text()} ${m.location()?.url || ''}`);
  });
  page.on('request', r => {
    const u = new URL(r.url());
    if (u.protocol === 'data:' || u.protocol === 'blob:') return;
    if (u.origin !== BASE) offOrigin.push(`${name}: ${r.url()}`);
    page.paths.push(`${r.method()} ${u.pathname}`);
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
    console.log(`  FAILED ${name}\n    ${e.message.split('\n').slice(0, 8).join('\n    ')}`);
    await lastPage?.screenshot({ path: '/tmp/console-e2e-fail.png', fullPage: true }).catch(() => {});
    console.log('    (screenshot of the last page: /tmp/console-e2e-fail.png)');
    if (errors.length) console.log('Browser errors:\n  ' + errors.join('\n  '));
    await finish();
    process.exit(1);
  } finally {
    allowStatus = new Set();
  }
}
function assert(cond, msg) { if (!cond) throw new Error(msg); }

async function admin(method, path, body, status) {
  const r = await srv.admin(method, path, body);
  if (status !== undefined) assert(r.status === status, `${method} ${path}: expected ${status}, got ${r.status} ${r.text.slice(0, 300)}`);
  return r;
}
const tableNow = async t => (await admin('GET', `/admin/tables/${t}`, undefined, 200)).body;
const lockOf = async (t, c) => (await tableNow(t)).columns.find(x => x.name === c).lock;
const stored = async t => admin('GET', `/admin/tables/${t}/rows?limit=200`, undefined, 200);
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function until(check, what, ms = 30000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await check();
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out waiting: ${what}`);
    await sleep(200);
  }
}

/**
 * Make a screenshot small enough to keep in the repository: reduce it to a palette of at most
 * 256 colours (median cut over 15-bit colour bins, each colour the mean of the pixels it stands
 * for) and deflate it at the highest level. Flat interface colours survive exactly; only the
 * edges of anti-aliased text lose a little precision.
 */
function compressPng(buf) {
  let w, h, depth, type, interlace;
  const idat = [];
  for (let o = 8; o < buf.length;) {
    const len = buf.readUInt32BE(o), kind = buf.toString('latin1', o + 4, o + 8), data = buf.subarray(o + 8, o + 8 + len);
    if (kind === 'IHDR') { w = data.readUInt32BE(0); h = data.readUInt32BE(4); depth = data[8]; type = data[9]; interlace = data[12]; }
    if (kind === 'IDAT') idat.push(data);
    o += 12 + len;
  }
  if (depth !== 8 || interlace || (type !== 6 && type !== 2)) return buf;
  const bpp = type === 6 ? 4 : 3, stride = w * bpp, raw = inflateSync(Buffer.concat(idat));
  const paeth = (a, b, c) => { const p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c); return pa <= pb && pa <= pc ? a : pb <= pc ? b : c; };
  const px = Buffer.alloc(h * stride);
  for (let y = 0; y < h; y++) {
    const f = raw[y * (stride + 1)], src = y * (stride + 1) + 1, row = y * stride, up = row - stride;
    for (let x = 0; x < stride; x++) {
      const a = x >= bpp ? px[row + x - bpp] : 0, b = y ? px[up + x] : 0, c = x >= bpp && y ? px[up + x - bpp] : 0;
      px[row + x] = (raw[src + x] + [0, a, b, (a + b) >> 1, paeth(a, b, c)][f]) & 255;
    }
  }
  // 15-bit bins with pixel counts and colour sums.
  const n = w * h, key = new Uint16Array(n), count = new Float64Array(32768), sum = new Float64Array(32768 * 3);
  for (let i = 0; i < n; i++) {
    const r = px[i * bpp], g = px[i * bpp + 1], b = px[i * bpp + 2], k = (r >> 3) << 10 | (g >> 3) << 5 | b >> 3;
    key[i] = k; count[k]++; sum[k * 3] += r; sum[k * 3 + 1] += g; sum[k * 3 + 2] += b;
  }
  const bins = [];
  for (let k = 0; k < 32768; k++) if (count[k]) bins.push(k);
  const chan = (k, c) => (k >> (10 - 5 * c)) & 31;
  let boxes = [bins];
  while (boxes.length < 256) {
    // Split the box with the most pixels times colour spread, at its weighted median.
    let pick = -1, score = 0, axis = 0;
    boxes.forEach((box, i) => {
      if (box.length < 2) return;
      let weight = 0; const lo = [31, 31, 31], hi = [0, 0, 0];
      for (const k of box) { weight += count[k]; for (let c = 0; c < 3; c++) { const v = chan(k, c); if (v < lo[c]) lo[c] = v; if (v > hi[c]) hi[c] = v; } }
      const spans = hi.map((v, c) => v - lo[c]), widest = spans.indexOf(Math.max(...spans));
      if (spans[widest] * weight > score) { score = spans[widest] * weight; pick = i; axis = widest; }
    });
    if (pick < 0) break;
    const box = boxes[pick].sort((a, b) => chan(a, axis) - chan(b, axis));
    let half = box.reduce((t, k) => t + count[k], 0) / 2, cut = 1;
    for (let acc = 0; cut < box.length - 1; cut++) { acc += count[box[cut - 1]]; if (acc >= half) break; }
    boxes.splice(pick, 1, box.slice(0, cut), box.slice(cut));
  }
  const index = new Uint8Array(32768), palette = Buffer.alloc(boxes.length * 3);
  boxes.forEach((box, i) => {
    let c = 0, r = 0, g = 0, b = 0;
    for (const k of box) { index[k] = i; c += count[k]; r += sum[k * 3]; g += sum[k * 3 + 1]; b += sum[k * 3 + 2]; }
    palette[i * 3] = Math.round(r / c); palette[i * 3 + 1] = Math.round(g / c); palette[i * 3 + 2] = Math.round(b / c);
  });
  const rows = Buffer.alloc(h * (w + 1));
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) rows[y * (w + 1) + 1 + x] = index[key[y * w + x]];
  const crcTable = Array.from({ length: 256 }, (_, k) => { let c = k; for (let j = 0; j < 8; j++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
  const crc = b => { let c = 0xffffffff; for (const x of b) c = crcTable[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
  const chunk = (kind, data) => { const head = Buffer.alloc(8); head.writeUInt32BE(data.length); head.write(kind, 4, 'latin1'); const tail = Buffer.alloc(4); tail.writeUInt32BE(crc(Buffer.concat([head.subarray(4), data]))); return Buffer.concat([head, data, tail]); };
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(w); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 3;
  const png = Buffer.concat([buf.subarray(0, 8), chunk('IHDR', ihdr), chunk('PLTE', palette), chunk('IDAT', deflateSync(rows, { level: 9, memLevel: 9 })), chunk('IEND', Buffer.alloc(0))]);
  return png.length < buf.length ? png : buf;
}

/** Save `<name>-<desktop|phone>-<light|dark>.png`, compressed. */
async function shoot(page, name, { phone = false, dark = false, full = false } = {}) {
  if (!shooting) return;
  const vp = page.viewportSize();
  const wasPhone = vp.width < 500;
  await page.emulateMedia({ colorScheme: dark ? 'dark' : 'light' });
  if (phone !== wasPhone) await page.setViewportSize(phone ? { width: 390, height: 844 } : { width: 1440, height: 900 });
  await page.evaluate(() => document.fonts.ready);
  await page.locator('.toast').first().waitFor({ state: 'detached', timeout: 10000 }).catch(() => {});
  await page.mouse.move(1, 1);
  await page.waitForTimeout(150);
  const file = `${SHOTS}/${name}-${phone ? 'phone' : 'desktop'}-${dark ? 'dark' : 'light'}.png`;
  writeFileSync(file, compressPng(await page.screenshot({ fullPage: full, animations: 'disabled' })));
  await page.emulateMedia({ colorScheme: 'light' });
  if (phone !== wasPhone) await page.setViewportSize(vp);
}

const dialog = page => page.locator('dialog[open]').last();
async function go(page, hash, ready = '.main .page') {
  await page.evaluate(h => { location.hash = h; }, hash);
  await page.waitForSelector(ready);
}
const columnRow = (page, c) => page.locator('.columns-grid tbody tr').filter({ has: page.locator('th .mono', { hasText: new RegExp(`^${c}$`) }) });

/** The pg-dev cluster's URL for this server's database, found by its project id. */
function serverDatabaseUrl(project) {
  const r = spawnSync(join(REPO, 'scripts/pg-dev.sh'), ['start'], { encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`scripts/pg-dev.sh start failed: ${r.stderr}`);
  const url = r.stdout.trim().split('\n').at(-1);
  if (!url.includes(':54329/')) throw new Error('only the pg-dev cluster on port 54329 is used');
  const base = url.slice(0, url.lastIndexOf('/'));
  for (const db of leftoverDatabases()) {
    const q = spawnSync('psql', [`${base}/${db}`, '-qAtc', "SELECT value #>> '{}' FROM haystash.meta WHERE key = 'project_id'"], { encoding: 'utf8' });
    if (q.status === 0 && q.stdout.trim() === project) return `${base}/${db}`;
  }
  throw new Error(`no hs_it_* database holds project ${project}`);
}

if (shooting) {
  mkdirSync(SHOTS, { recursive: true });
  for (const f of readdirSync(SHOTS)) if (f.endsWith('.png')) unlinkSync(join(SHOTS, f));
}
console.log(`Console end to end against ${BASE}`);

const page = await context('console');

await step('The sign-in screen makes no API request, and names where the token lives', async () => {
  await page.goto(`${BASE}/console/`);
  await page.waitForSelector('#token');
  assert(!page.paths.some(p => / \/(admin|gate)\//.test(p)), `an API request before sign-in: ${page.paths.join(', ')}`);
  const text = await page.locator('main').innerText();
  assert(/admin\.token/.test(text) && /new data directory/.test(text) && /clear this site’s data/.test(text), 'the sign-in help is missing: ' + text);
  await shoot(page, '01-sign-in');
  await shoot(page, '01-sign-in', { phone: true, dark: true });
});

await step('A wrong admin token is refused with a clear message, and nothing is stored', async () => {
  allowStatus = new Set([401]);
  await page.fill('#token', 'not-the-admin-token');
  await page.click('button[type=submit]');
  await page.getByText('The server did not accept that token.').waitFor();
  assert(await page.evaluate(() => sessionStorage.length) === 0, 'a refused token was stored');
});

await step('After repeated wrong tokens the server waits, and the console says to wait a moment', async () => {
  allowStatus = new Set([401, 429]);
  for (let i = 0; i < 10; i++) await fetch(`${BASE}/admin/overview`, { headers: { 'x-admin-token': `wrong-${i}` } });
  await page.fill('#token', 'still-not-the-admin-token');
  await page.click('button[type=submit]');
  await page.getByText('Wait a few seconds, then try again.').waitFor();
  assert(await page.evaluate(() => sessionStorage.length) === 0, 'a token was stored while refused');
  await sleep(2200);
  await page.fill('#token', srv.adminToken);
});

await step('Signing in with the admin token opens the overview; the token is kept for this tab only', async () => {
  await page.click('button[type=submit]');
  await page.waitForSelector('.facts');
  assert(await page.evaluate(() => sessionStorage.getItem('haystash.console.token')) === srv.adminToken, 'token not in sessionStorage');
  assert(await page.evaluate(() => localStorage.getItem('haystash.console.token')) === null, 'token in localStorage');
  assert(page.paths.includes('GET /admin/whoami'), 'sign-in did not check the token with /admin/whoami');
  const project = (await admin('GET', '/admin/overview', undefined, 200)).body.project;
  await page.locator('.facts', { hasText: project }).waitFor();
  await page.getByText('No column is locked yet.').waitFor();
});

await step('Create a table in the console: owner access, three readable columns', async () => {
  await go(page, '#/tables');
  await page.getByRole('button', { name: 'Create table' }).first().click();
  const d = dialog(page);
  await d.locator('#ct-name').fill('notes');
  await d.locator('tbody tr').nth(1).locator('[name=locked]').uncheck();
  await d.getByRole('button', { name: 'Add column' }).click();
  await d.locator('tbody tr').nth(2).locator('[name=name]').fill('mood');
  await shoot(page, '02-create-table');
  await d.getByRole('button', { name: 'Create table' }).click();
  await page.waitForFunction(() => location.hash === '#/tables/notes');
  await columnRow(page, 'mood').waitFor();
  const t = await tableNow('notes');
  assert(t.access === 'owner' && t.pk === 'id' && t.policies_intact === true, `stored table: ${JSON.stringify(t).slice(0, 200)}`);
  assert(['id', 'owner', 'created_at', 'title', 'body', 'mood'].every(n => t.columns.some(c => c.name === n && !c.lock)), 'columns as created');
});

let ada, adaId;
await step('Rows arrive through the API: a user who signed up, and a user imported with a bcrypt hash', async () => {
  ada = await createClient(BASE, { storage: memoryStorage() });
  const up = await ada.auth.signUp({ email: USER_EMAIL, password: PW, name: 'Ada Okafor' });
  assert(!up.error, `sign-up: ${up.error?.message}`);
  adaId = up.data.user.id;
  const ins = await ada.from('notes').insert(USER_BODIES.map((body, i) => ({ title: ['Monday', 'Flat', 'Gifts'][i], body, mood: USER_MOODS[i] })));
  assert(!ins.error && ins.data.length === 3, `user insert: ${ins.error?.message}`);

  const imp = await admin('POST', '/admin/import/users', [{ ...IMPORTED, password_hash: IMPORTED_HASH }, { ...IMPORTED_2, password_hash: IMPORTED_HASH }], 200);
  assert(imp.body.imported === 2, `import: ${imp.text}`);
  const bulk = await admin('POST', '/admin/tables/notes/rows', IMPORTED_BODIES.map((body, i) => ({ owner: IMPORTED.id, title: ['Moving', 'Bank'][i], body, mood: null })), 201);
  assert(bulk.body.inserted === 2, `bulk insert: ${bulk.text}`);
  assert((await tableNow('notes')).row_count === 5, 'five rows stored');
});

await step('Lock notes.mood: every value has an owner with keys, so it reaches locked', async () => {
  await page.reload();
  await columnRow(page, 'mood').getByRole('button', { name: 'Lock' }).click();
  const d = dialog(page);
  await d.locator('.outcomes').waitFor();
  const said = await d.locator('.outcomes').innerText();
  assert(/3\s+sealed now/.test(said) && /2\s+empty/.test(said) && !/waiting/.test(said), `dry run: ${said}`);
  const go_ = d.getByRole('button', { name: 'Lock column' });
  assert(await go_.isDisabled(), 'Lock column enabled before typing');
  await d.locator('#lock-confirm').fill('notes.moo');
  assert(await go_.isDisabled(), 'Lock column enabled on a partial name');
  await d.locator('#lock-confirm').fill('notes.mood');
  await go_.click();
  await d.locator('.steps').waitFor();
  await d.getByText('notes.mood is locked.').waitFor({ timeout: 90000 });
  await page.keyboard.press('Escape');
  const lock = await lockOf('notes', 'mood');
  assert(lock.state === 'locked' && lock.waiting_rows === 0 && lock.sealed_rows === 3, `stored lock: ${JSON.stringify(lock)}`);
  const { body } = await stored('notes');
  assert(body.rows.every(r => r.mood === null || /^hs1\.s\.\d+\./.test(r.mood)), 'mood holds only sealed cells or NULL');
});

await step('A dry run with a blocker explains it and keeps Confirm disabled', async () => {
  await admin('POST', '/admin/tables', { name: 'drafts', access: 'owner', columns: [{ name: 'body', type: 'text' }] }, 201);
  await admin('POST', '/admin/tables/drafts/rows?unknown_owners=allow', [{ owner: 'someone-nobody-knows', body: 'an orphan' }], 201);
  const refused = await admin('POST', '/admin/tables/drafts/columns/body/lock', {}, 409);
  assert(refused.body.error === 'lock_blocked' && refused.body.blockers?.[0]?.code === 'rows_without_owner' && refused.body.report?.rows_total === 1, `lock_blocked: ${refused.text}`);
  await page.evaluate(() => { location.hash = '#/tables/drafts'; });
  await columnRow(page, 'body').getByRole('button', { name: 'Lock' }).click();
  const d = dialog(page);
  await d.locator('.blockers').waitFor();
  const text = await d.locator('.blockers').innerText();
  assert(/Some rows have no known owner \(1 row\)/.test(text) && /Import those users/.test(text), `blocker not explained: ${text}`);
  assert(await d.getByRole('button', { name: 'Lock column' }).isDisabled(), 'Lock column enabled despite a blocker');
  assert(await d.locator('#lock-confirm').isDisabled(), 'confirmation enabled despite a blocker');
  await shoot(page, '03-lock-blocked', { dark: true });
  await page.keyboard.press('Escape');
  assert((await lockOf('drafts', 'body')) === null, 'drafts.body changed');
});

await step('Lock notes.body: the dry run counts sealed and waiting values, then progress shows locking', async () => {
  await page.evaluate(() => { location.hash = '#/tables/notes'; });
  await columnRow(page, 'body').getByRole('button', { name: 'Lock' }).click();
  const d = dialog(page);
  await d.locator('.outcomes').waitFor();
  const said = await d.locator('.outcomes').innerText();
  assert(/3\s+sealed now/.test(said) && /2\s+waiting/.test(said) && /1 user who has not signed in since the import/.test(said), `dry run: ${said}`);
  await shoot(page, '04-lock-dry-run');
  await d.locator('#lock-confirm').fill('notes.body');
  await d.getByRole('button', { name: 'Lock column' }).click();
  await d.getByText('Waiting for 1 user to sign in').waitFor({ timeout: 30000 });
  await d.locator('.purge-offer').waitFor({ timeout: 90000 });
  await shoot(page, '05-lock-waiting');
  await page.keyboard.press('Escape');
  const lock = await until(async () => { const l = await lockOf('notes', 'body'); return l.sealed_rows === 3 && l; }, 'the sealer seals the user’s values');
  assert(lock.state === 'locking' && lock.waiting_rows === 2, `stored lock: ${JSON.stringify(lock)}`);
  const m = (await admin('GET', '/admin/manifest', undefined, 200)).body;
  assert(m.manifest.columns.some(c => c.table === 'notes' && c.column === 'body' && c.state === 'locking'), 'the manifest lists notes.body as locking');
});

await step('Columns show the lock in progress with its waiting count', async () => {
  await page.reload();
  const row = page.locator('.detail-row.locking');
  await row.waitFor();
  const text = await row.innerText();
  assert(/2 waiting, readable/.test(text) && /3 ciphertext/.test(text), `locking row: ${text}`);
  assert(/Locking/.test(await columnRow(page, 'body').innerText()), 'body is not tagged Locking');
  await shoot(page, '06-columns-locking', { dark: true });
});

await step('What the database holds: sealed cells as ciphertext, waiting values labelled readable', async () => {
  await go(page, '#/tables/notes/data', '.held-grid');
  const waiting = page.locator('.held-grid .cell.waiting');
  assert(await waiting.count() === 2, `expected 2 waiting cells, saw ${await waiting.count()}`);
  assert(/^hs0\."/.test(await waiting.first().textContent()) && /readable/.test(await waiting.first().textContent()), 'waiting cell not shown readable');
  assert(await page.locator('.held-grid .cell.sealed').count() === 6, 'six sealed cells (body and mood of three rows)');
  const legend = await page.locator('.legend').innerText();
  assert(/has not signed in since the import/.test(legend), `legend does not say whose: ${legend}`);
  await shoot(page, '07-held-locking');
  await waiting.first().click();
  const sheetText = await dialog(page).innerText();
  assert(/Still readable/.test(sheetText) && /not signed in since the import/.test(sheetText) && /Anyone with database access can read this value/.test(sheetText), `waiting cell sheet: ${sheetText}`);
  await shoot(page, '08-cell-waiting', { dark: true });
  await page.keyboard.press('Escape');
});

await step('The user who signed up reads the sealed values back as plaintext', async () => {
  const r = await ada.from('notes').select('*');
  assert(!r.error, `select: ${r.error?.message}`);
  for (const b of USER_BODIES) assert(r.data.some(row => row.body === b), 'a sealed body did not open');
  for (const m of USER_MOODS) assert(r.data.some(row => row.mood === m), 'a sealed mood did not open');
});

let purgePlan;
await step('Purge says what it seals and removes, needs the name typed, and completes the lock', async () => {
  purgePlan = (await admin('POST', '/admin/tables/notes/columns/body/purge', { dry_run: true }, 200)).body;
  assert(purgePlan.to_seal === 0 && purgePlan.to_remove === 2 && purgePlan.kept_for_active_users === 0, `purge dry run: ${JSON.stringify(purgePlan)}`);
  assert((await lockOf('notes', 'body')).state === 'locking', 'the purge dry run changed the column');
  await go(page, '#/tables/notes');
  const from = page.paths.length;
  await page.locator('.locking-side').getByRole('button', { name: 'Purge waiting values' }).click();
  const d = dialog(page);
  await d.locator('.purge-steps').waitFor();
  const said = await d.innerText();
  assert(/0\s+sealed first/.test(said) && /2 values, belonging to users who have never signed in since the import or to deleted accounts, are set to NULL/.test(said) && /No one can recover them/.test(said) && !/will stop/.test(said), `purge wording: ${said}`);
  const asked = page.paths.slice(from);
  assert(asked.includes('POST /admin/tables/notes/columns/body/purge') && !asked.includes('POST /admin/tables/notes/columns/body/lock'), 'the purge sheet did not use the purge dry run');
  await shoot(page, '09-purge');
  const btn = d.getByRole('button', { name: 'Purge and complete the lock' });
  assert(await btn.isDisabled(), 'Purge enabled before typing');
  await d.locator('#confirm-phrase').fill('notes');
  assert(await btn.isDisabled(), 'Purge enabled with the wrong text');
  await d.locator('#confirm-phrase').fill('notes.body');
  await btn.click();
  await page.locator('dialog[open]').waitFor({ state: 'detached' });
  await page.getByText(/removed 2 values\. notes\.body is locked\./).waitFor();
  await columnRow(page, 'body').locator('.tag.locked').waitFor();
  const lock = await lockOf('notes', 'body');
  assert(lock.state === 'locked' && lock.waiting_rows === 0, `stored lock: ${JSON.stringify(lock)}`);
  const { body, text } = await stored('notes');
  assert(body.rows.every(r => r.body === null || /^hs1\.[sk]\.\d+\./.test(r.body)), 'body holds only ciphertext or NULL');
  assert(body.rows.filter(r => r.body === null).length === 2, 'the two waiting values are NULL');
  for (const s of SECRETS) assert(!text.includes(s), 'a locked value is still readable in the database');
});

await step('What the database holds shows only ciphertext or NULL for the locked columns', async () => {
  await go(page, '#/tables/notes/data', '.held-grid');
  assert(await page.locator('.held-grid .cell.waiting').count() === 0, 'a waiting cell is still shown');
  const shown = await page.locator('.held-grid').innerText();
  for (const s of SECRETS) assert(!shown.includes(s), 'a locked value is shown readable');
  const bodyCells = await page.locator('.held-grid tbody tr').evaluateAll(rows => rows.map(r => r.children[4].textContent.trim()));
  assert(bodyCells.length === 5 && bodyCells.every(t => t === 'NULL' || /^hs1\.[sk]\.\d+\./.test(t)), `body cells: ${bodyCells.join(' | ').slice(0, 300)}`);
  await shoot(page, '10-held-locked', { dark: true });
});

await step('Scrub needs the table name typed and says it may need to be run again', async () => {
  await go(page, '#/tables/notes');
  await page.getByRole('button', { name: 'Scrub table' }).click();
  const d = dialog(page);
  assert(/run it again later/.test(await d.innerText()) && /outside the server’s reach/.test(await d.innerText()), 'scrub wording');
  await d.locator('#confirm-phrase').fill('notes');
  await d.getByRole('button', { name: 'Scrub table' }).click();
  await page.locator('dialog[open]').waitFor({ state: 'detached', timeout: 30000 });
  await page.getByText(/Scrubbed notes\./).waitFor();
  const r = await admin('POST', '/admin/tables/notes/scrub', {}, 200);
  assert(r.body.scrubbed === true, `scrub: ${r.text}`);
});

await step('Access: public read is unavailable with locked columns; owner → private → owner', async () => {
  await go(page, '#/tables/notes/access', '.access-form');
  assert(await page.locator('input[name=access][value=public_read]').isDisabled(), 'public read offered for a table with locked columns');
  await page.locator('label.choice:has(input[value=private])').click();
  await page.getByRole('button', { name: 'Change access' }).click();
  await page.locator('label.choice:has(input[value=private])').locator('.current').waitFor();
  assert((await tableNow('notes')).access === 'private', 'access not stored as private');
  await shoot(page, '11-access');
  await page.locator('label.choice:has(input[value=owner])').click();
  await page.getByRole('button', { name: 'Change access' }).click();
  await page.locator('label.choice:has(input[value=owner])').locator('.current').waitFor();
  assert((await tableNow('notes')).access === 'owner', 'access not stored as owner');
});

let serverDb;
const psql = sql => { const r = spawnSync('psql', [serverDb, '-v', 'ON_ERROR_STOP=1', '-qAtc', sql], { encoding: 'utf8' }); assert(r.status === 0, `psql: ${r.stderr}`); return r.stdout.trim(); };
await step('Access rules changed outside the server: the table warns, and Repair rebuilds them', async () => {
  const project = (await admin('GET', '/admin/overview', undefined, 200)).body.project;
  serverDb = serverDatabaseUrl(project);
  psql('ALTER TABLE public.notes DISABLE ROW LEVEL SECURITY');
  assert((await tableNow('notes')).policies_intact === false, 'policies_intact is not false after RLS was switched off');
  await go(page, '#/tables');
  await page.locator('.tables-grid tr', { hasText: 'notes' }).getByText('Rules changed outside the server').waitFor();
  await go(page, '#/tables/notes');
  const alert = page.locator('.policy-alert');
  await alert.getByText('Users cannot reach this table').waitFor();
  await alert.getByRole('button', { name: 'Repair' }).click();
  await alert.waitFor({ state: 'detached' });
  assert(page.paths.includes('POST /admin/tables/notes/policies/repair'), 'Repair did not use POST …/policies/repair');
  const t = await tableNow('notes');
  assert(t.policies_intact === true && t.access === 'owner', `after repairing: ${JSON.stringify({ p: t.policies_intact, a: t.access })}`);
});

let repaired;
await step('A dropped lock check: warned on the column and the table, schema changes say repair first, Repair counts what blocks it, then puts it back', async () => {
  psql('ALTER TABLE public.notes DROP CONSTRAINT hs_lock_body');
  let t = await tableNow('notes');
  assert(t.columns.find(c => c.name === 'body').lock.constraint_ok === false && t.policies_intact === false, `after dropping the check: ${JSON.stringify(t.columns.find(c => c.name === 'body').lock)}, policies_intact ${t.policies_intact}`);
  await go(page, '#/tables');
  await page.locator('.tables-grid tr', { hasText: 'notes' }).getByText('Database check missing').waitFor();
  await go(page, '#/tables/notes');
  const alert = page.locator('.policy-alert');
  await alert.getByText('The database’s own check on a locked column is missing').waitFor();
  await columnRow(page, 'body').getByText('The database’s own check on this column is missing').waitFor();
  await shoot(page, '12-check-missing');

  allowStatus = new Set([409]);
  await page.locator('.add-column #ac-name').fill('later');
  await page.locator('.add-column').getByRole('button', { name: 'Add column' }).click();
  await page.locator('.add-column .form-error', { hasText: 'Repair this table first' }).waitFor();
  assert((await admin('POST', '/admin/tables/notes/columns', { name: 'later', type: 'text' }, 409)).body.error === 'manifest_mismatch', 'add column was not refused with manifest_mismatch');

  psql("UPDATE public.notes SET body = 'readable again' WHERE body IS NULL");
  await alert.getByRole('button', { name: 'Repair' }).click();
  await alert.locator('.form-error', { hasText: '2 values are neither a cell nor NULL, in body (2)' }).waitFor();
  assert((await tableNow('notes')).columns.find(c => c.name === 'body').lock.constraint_ok === false, 'a refused repair changed the table');
  psql("UPDATE public.notes SET body = NULL WHERE body = 'readable again'");
  await alert.getByRole('button', { name: 'Repair' }).click();
  await alert.waitFor({ state: 'detached' });
  await columnRow(page, 'body').waitFor();
  assert(!/check on this column is missing/.test(await columnRow(page, 'body').innerText()), 'the column still warns after repair');
  t = await tableNow('notes');
  assert(t.columns.find(c => c.name === 'body').lock.constraint_ok === true && t.policies_intact === true, 'repair did not put the check back');
  repaired = (await admin('POST', '/admin/tables/notes/policies/repair', {}, 200)).body;
});

await step('Deleting a table with a locked column needs the name typed; the name is then retired', async () => {
  await admin('POST', '/admin/tables', { name: 'scratch', access: 'owner', columns: [{ name: 'secret', type: 'text', locked: true }] }, 201);
  await go(page, '#/tables/scratch');
  await page.getByRole('button', { name: 'Delete table' }).click();
  const d = dialog(page);
  assert(/scratch\.secret/.test(await d.innerText()) && /retired for good/.test(await d.innerText()), 'delete does not say the name is retired');
  const del = d.getByRole('button', { name: 'Delete table' });
  assert(await del.isDisabled(), 'Delete enabled before typing');
  await d.locator('#confirm-phrase').fill('Scratch');
  assert(await del.isDisabled(), 'Delete enabled with the wrong case');
  await d.locator('#confirm-phrase').fill('scratch');
  await del.click();
  await page.waitForFunction(() => location.hash === '#/tables');
  assert((await admin('GET', '/admin/tables/scratch')).status === 404, 'scratch still exists');
  const m = (await admin('GET', '/admin/manifest', undefined, 200)).body.manifest;
  assert(m.columns.some(c => c.table === 'scratch' && c.column === 'secret' && c.state === 'dropped'), 'scratch.secret is not dropped in the manifest');

  allowStatus = new Set([409]);
  await page.getByRole('button', { name: 'Create table' }).first().click();
  const c = dialog(page);
  await c.locator('#ct-name').fill('scratch');
  await c.getByRole('button', { name: 'Create table' }).click();
  await c.getByText(/cannot be used again/).waitFor();
  await page.keyboard.press('Escape');
  const again = await admin('POST', '/admin/tables', { name: 'scratch', columns: [] }, 409);
  assert(again.body.error === 'name_retired', `retired name: ${again.text}`);
});

await step('Users lists accounts and imported users, and an import can be deleted', async () => {
  await go(page, '#/users', '.users-grid');
  await page.locator('.users-grid', { hasText: USER_EMAIL }).waitFor();
  const listed = (await admin('GET', '/gate/admin/users?limit=100&offset=0', undefined, 200)).body;
  assert(listed.total === 1 && page.paths.includes('GET /gate/admin/users'), `users total: ${listed.total}`);
  assert(/^1 account\.$/m.test(await page.locator('.block-head', { hasText: 'Accounts' }).innerText()) && !(await page.getByRole('button', { name: 'Show more' }).count()), 'the accounts total');
  for (const i of [IMPORTED, IMPORTED_2]) await page.locator('.imports-grid', { hasText: i.email }).waitFor();
  await shoot(page, '13-users');
  await page.getByRole('button', { name: `Delete import ${IMPORTED_2.email}` }).click();
  const d = dialog(page);
  const btn = d.getByRole('button', { name: 'Delete import' });
  assert(await btn.isDisabled(), 'Delete import enabled before typing');
  await d.locator('#confirm-phrase').fill(IMPORTED_2.email);
  await btn.click();
  await page.waitForFunction(email => !document.querySelector('dialog[open]') && !document.querySelector('.imports-grid')?.innerText.includes(email), IMPORTED_2.email);
  const imports = (await admin('GET', '/gate/admin/imports', undefined, 200)).body;
  assert(imports.count === 1 && imports.imports[0].id === IMPORTED.id, `imports: ${JSON.stringify(imports)}`);
  await page.getByRole('button', { name: `Manage ${USER_EMAIL}` }).click();
  await dialog(page).locator('.device-list').waitFor();
  assert((await dialog(page).innerText()).includes(adaId), 'the user sheet shows the user id');
  await page.keyboard.press('Escape');
});

await step('Overview: what is locked, from the decoded manifest, with the signed form devices receive', async () => {
  await go(page, '#/', '.ledger');
  const ledger = await page.locator('.ledger').innerText();
  assert(/notes\.body/.test(ledger) && /notes\.mood/.test(ledger) && /scratch\.secret/.test(ledger) && /Name retired/.test(ledger), `ledger: ${ledger}`);
  const m = (await admin('GET', '/admin/manifest', undefined, 200)).body;
  await page.locator('.rail-meta', { hasText: `Manifest version ${m.version}` }).waitFor();
  await page.locator('details.signed summary').click();
  const claim = await page.locator('details.signed pre').innerText();
  assert(claim.includes(m.claim.body) && claim.includes(m.claim.sig), 'the signed claim is not shown as devices receive it');
  await page.locator('details.signed summary').click();
  await shoot(page, '14-overview', { full: true });
  await shoot(page, '14-overview', { phone: true });
});

let newKey;
await step('Connect: URL, admin token location; rotating the service key shows the new key once', async () => {
  await go(page, '#/connect', '.key-line');
  const text = await page.locator('main').innerText();
  assert(text.includes(BASE) && /<data dir>\/admin\.token/.test(text) && /shown only once/.test(text), 'Connect lacks the URL, the token location or the key note');
  await shoot(page, '15-connect', { dark: true });
  await page.getByRole('button', { name: 'Rotate key' }).click();
  await dialog(page).locator('#confirm-phrase').fill('rotate');
  await dialog(page).getByRole('button', { name: 'Rotate key' }).click();
  const secret = page.locator('dialog[open] pre.secret');
  await secret.waitFor();
  newKey = (await secret.innerText()).trim();
  assert(/^hsk_[A-Za-z0-9_-]{43}$/.test(newKey), 'the new key has the wrong form');
  await dialog(page).getByRole('button', { name: 'Done' }).click();
  assert(!(await page.locator('main').innerText()).includes(newKey), 'the key is still on the page after Done');
  await page.reload();
  await page.waitForSelector('.key-line');
  assert(!(await page.content()).includes(newKey), 'the key is shown again after a reload');
  assert((await admin('GET', '/admin/keys', undefined, 200)).body.suffix === newKey.slice(-4), 'stored key suffix');
  const old = await fetch(`${BASE}/v1/rows/notes`, { headers: { apikey: srv.serviceKey } });
  const now = await fetch(`${BASE}/v1/rows/notes`, { headers: { apikey: newKey } });
  assert(old.status === 401 && now.status === 200, `old key ${old.status}, new key ${now.status}`);
});

await step('The backend snippet on Connect works as shown, with the new key', async () => {
  const snippet = await page.locator('.code', { hasText: 'Backend' }).locator('pre').innerText();
  const dir = mkdtempSync(join(tmpdir(), 'hs-console-snippet-'));
  try {
    const file = join(dir, 'backend.mjs');
    const local = pathToFileURL(join(REPO, 'packages/db/db.js')).href;
    assert(snippet.includes(`'${BASE}/sdk/db.js'`), 'the snippet does not import the client from this server');
    writeFileSync(file, `${snippet.replace(`${BASE}/sdk/db.js`, local)}\nconsole.log(JSON.stringify({ n: data?.length, error, locked: data?.every(r => r.body === null || isLocked(r.body)) }))\n`);
    const r = spawnSync(process.execPath, [file], { env: { PATH: process.env.PATH, HAYSTASH_SERVICE_KEY: newKey }, encoding: 'utf8' });
    assert(r.status === 0, `the snippet failed: ${r.stderr.slice(0, 400)}`);
    const out = JSON.parse(r.stdout.trim().split('\n').at(-1));
    assert(out.error === null && out.n === 5 && out.locked === true, `snippet result: ${r.stdout}`);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

await step('The browser snippet on Connect works as shown, in a fresh browser profile', async () => {
  const snippet = await page.locator('.code', { hasText: 'Browser' }).locator('pre').innerText();
  assert(/pinned: \['notes\.body', 'notes\.mood'\]/.test(snippet), `pinned columns: ${snippet}`);
  const app = await context('snippet');
  // A bare page on the server's origin with no CSP of its own (the console's forbids WebAssembly
  // compilation, which the client needs). The browser asks for a favicon the server has none of.
  await app.route(`${BASE}/favicon.ico`, r => r.fulfill({ status: 204 }));
  await app.goto(`${BASE}/health`);
  const body = snippet.replace(/^import \{ (\w+) \} from '([^']+)'$/m, 'const { $1 } = await import(\'$2\')');
  const result = await app.evaluate(`(async () => {
    const email = 'snippet-${RUN}@console.test', password = ${JSON.stringify(PW)};
    let shown = null; const showOnce = code => { shown = code };
    ${body}
    return { n: data?.length, error, shown: typeof shown };
  })()`);
  assert(result.error === null && result.n === 0 && result.shown === 'string', `browser snippet: ${JSON.stringify(result)}`);
  await app.ctx.close();
  lastPage = page;
});

await step('Phone width: columns and what the database holds', async () => {
  await go(page, '#/tables/notes');
  await shoot(page, '16-columns', { phone: true });
  await go(page, '#/tables/notes/data', '.held-grid');
  await shoot(page, '17-held', { phone: true, dark: true, full: true });
  await go(page, '#/tables', '.tables-grid');
  await shoot(page, '18-tables');
});

await step('Nothing on any screen offers to unlock', async () => {
  for (const hash of ['#/', '#/tables', '#/tables/notes', '#/tables/notes/data', '#/tables/notes/access', '#/users', '#/connect']) {
    await go(page, hash);
    assert(!/unlock/i.test(await page.locator('body').innerText()), `"unlock" appears on ${hash}`);
  }
});

// ---- The mock keeps the server's shapes ------------------------------------------------------
/** Every key path in `v`: `a.b`, `a[].c`. Arrays contribute the union of their elements. */
function paths(v, prefix = '', out = new Set()) {
  if (Array.isArray(v)) { for (const x of v) paths(x, `${prefix}[]`, out); return out; }
  if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) { const p = prefix ? `${prefix}.${k}` : k; out.add(p); paths(x, p, out); }
  return out;
}
/** Paths in `a` missing from `b`, ignoring those under an array or object that is empty or null in `b`. */
function missing(a, b) {
  return [...a].filter(p => {
    if (b.has(p)) return false;
    const parent = p.slice(0, Math.max(p.lastIndexOf('.'), 0));
    return !parent || [...b].some(q => q.startsWith(parent + '.') || q.startsWith(parent + '[].'));
  });
}

async function startMock() {
  const port = 20000 + Math.floor(Math.random() * 20000);
  const p = spawn(process.execPath, [join(REPO, 'apps/console/dev-mock.mjs')], { env: { PATH: process.env.PATH, PORT: String(port), ADMIN_TOKEN: 'mock-token' }, stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise((res, rej) => { p.stdout.once('data', res); p.once('exit', c => rej(new Error(`the mock exited with ${c}`))); });
  const get = async path => (await fetch(`http://127.0.0.1:${port}${path}`, { headers: { 'x-admin-token': 'mock-token' } })).json();
  const post = async (path, body) => (await fetch(`http://127.0.0.1:${port}${path}`, { method: 'POST', headers: { 'x-admin-token': 'mock-token', 'content-type': 'application/json' }, body: JSON.stringify(body) })).json();
  return { p, get, post };
}

await step('The dev mock answers every route the console reads with the server’s shapes', async () => {
  const m = await startMock();
  mock = m.p;
  const mockUser = (await m.get('/gate/admin/users')).users[0].id;
  const routes = [
    ['/admin/whoami'], ['/admin/overview'], ['/admin/tables'], ['/admin/tables/notes'], ['/admin/keys'], ['/admin/manifest'],
    ['/admin/tables/notes/rows?limit=5', 1], ['/gate/admin/users'], ['/gate/admin/imports'],
    [`/gate/admin/users/${adaId}`, 1, `/gate/admin/users/${mockUser}`],
  ];
  const problems = [];
  const compare = (label, real, fake, depth) => {
    const cut = s => new Set([...s].filter(p => !depth || p.split(/\.|\[\]\./).length <= depth));
    const a = cut(paths(real)), b = cut(paths(fake));
    const notInMock = missing(a, b), notInServer = missing(b, a);
    if (notInMock.length) problems.push(`${label}: the mock lacks ${notInMock.join(', ')}`);
    if (notInServer.length) problems.push(`${label}: the server lacks ${notInServer.join(', ')}`);
  };
  for (const [path, depth, mockPath] of routes) compare(path, (await admin('GET', path, undefined, 200)).body, await m.get(mockPath || path), depth);
  // The lock report (a dry run changes nothing) and the refusal of a blocked lock.
  compare('lock dry run', (await admin('POST', '/admin/tables/notes/columns/title/lock', { dry_run: true }, 200)).body, await m.post('/admin/tables/notes/columns/title/lock', { dry_run: true }));
  compare('purge dry run', purgePlan, await m.post('/admin/tables/profiles/columns/phone/purge', { dry_run: true }));
  compare('policies repair', repaired, await m.post('/admin/tables/contacts/policies/repair', {}));
  compare('lock_blocked', (await admin('POST', '/admin/tables/drafts/columns/body/lock', {}, 409)).body, await m.post('/admin/tables/orders/columns/email/lock', {}));
  mock.kill();
  mock = null;
  assert(!problems.length, problems.join('\n'));
});

await step('No console errors and no request to another origin', async () => {
  assert(errors.length === 0, `browser errors:\n  ${errors.join('\n  ')}`);
  assert(offOrigin.length === 0, `requests to other origins:\n  ${offOrigin.join('\n  ')}`);
});

await finish();
console.log(`${passed} steps passed${shooting ? `; screenshots in ${SHOTS}` : ''}`);
process.exit(0);

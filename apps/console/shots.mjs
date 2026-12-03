// Screenshots of every console screen, light and dark, desktop and phone, against the mock.
//   node apps/console/shots.mjs [outdir]       (starts and stops the mock on port 7499)
import { chromium } from 'playwright-core';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mkdirSync } from 'node:fs';

const DIR = fileURLToPath(new URL('.', import.meta.url));
const OUT = process.argv[2] || DIR + 'shots';
const PORT = 7499, BASE = `http://127.0.0.1:${PORT}`;
mkdirSync(OUT, { recursive: true });

let current = null;
process.on('exit', () => current?.kill());
process.on('uncaughtException', e => { console.error(e); current?.kill(); process.exit(1); });
process.on('unhandledRejection', e => { console.error(e); current?.kill(); process.exit(1); });
function startMock() {
  const p = current = spawn(process.execPath, [DIR + 'dev-mock.mjs'], { env: { ...process.env, PORT: String(PORT) }, stdio: ['ignore', 'pipe', 'inherit'] });
  return new Promise((res, rej) => { p.stdout.once('data', () => res(p)); p.once('exit', c => rej(new Error('mock exited ' + c))); });
}

const browser = await chromium.launch({ executablePath: process.env.CHROME || '/usr/bin/chromium', args: ['--no-sandbox'] });
const passes = [['desktop', 1440, 900], ['phone', 390, 844]].flatMap(v => ['light', 'dark'].map(s => [...v, s]));
for (const [size, width, height, scheme] of passes) {
  const mock = await startMock();
  const ctx = await browser.newContext({ viewport: { width, height }, colorScheme: scheme, deviceScaleFactor: 1, reducedMotion: 'reduce' });
  const page = await ctx.newPage();
  page.on('pageerror', e => console.error('pageerror', e.message));
  const shot = async (name, full = false) => { await page.waitForTimeout(250); await page.screenshot({ path: `${OUT}/${name}-${size}-${scheme}.png`, fullPage: full }); };
  const go = async hash => { await page.evaluate(h => { location.hash = h; }, hash); await page.waitForSelector('.main .page'); await page.waitForTimeout(200); };

  await page.goto(BASE + '/console/');
  await page.waitForSelector('#token');
  await shot('01-sign-in');
  await page.fill('#token', 'dev-admin-token');
  await page.click('button[type=submit]');
  await page.waitForSelector('.facts');
  await shot('02-overview', true);
  await go('#/tables'); await shot('03-tables');
  await page.getByRole('button', { name: 'Create table' }).first().click();
  await page.waitForSelector('dialog[open]'); await shot('04-create-table');
  await page.keyboard.press('Escape');
  await go('#/tables/profiles'); await shot('05-columns-locking', true);
  await go('#/tables/profiles/data'); await page.waitForSelector('.held-grid'); await shot('06-what-the-database-holds');
  await page.locator('.cell.sealed').first().click(); await page.waitForSelector('dialog[open]'); await shot('07-cell-sealed');
  await page.keyboard.press('Escape');
  await page.locator('.cell.waiting').first().click(); await page.waitForSelector('dialog[open]'); await shot('08-cell-waiting');
  await page.keyboard.press('Escape');
  await go('#/tables/notes/data'); await page.waitForSelector('.held-grid'); await shot('09-held-notes');
  await go('#/tables/notes/access'); await shot('10-access');
  await go('#/tables/orders');
  await page.locator('tr', { hasText: 'email' }).getByRole('button', { name: 'Lock' }).click();
  await page.waitForSelector('.blockers'); await shot('11-lock-blocked');
  await page.keyboard.press('Escape');
  await go('#/tables/profiles');
  await page.locator('tr', { hasText: 'birth_date' }).getByRole('button', { name: 'Lock' }).click();
  await page.waitForSelector('.outcomes'); await shot('12-lock-dry-run');
  await page.fill('#lock-confirm', 'profiles.birth_date');
  await shot('13-lock-confirm-typed');
  await page.getByRole('button', { name: 'Lock column' }).click();
  await page.waitForSelector('.steps .step'); await page.waitForTimeout(600); await shot('14-lock-progress');
  await page.waitForSelector('.purge-offer', { timeout: 20000 }); await shot('15-lock-waiting');
  await page.keyboard.press('Escape');
  await go('#/users'); await shot('16-users', true);
  await page.getByRole('button', { name: /Manage ada/ }).click(); await page.waitForSelector('.device-list'); await shot('17-user');
  await page.keyboard.press('Escape');
  await go('#/connect'); await shot('18-connect', true);
  await ctx.close();
  mock.kill();
  console.log('shots', size, scheme);
}
await browser.close();

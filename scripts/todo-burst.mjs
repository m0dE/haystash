// Burst check for the todo app: 45 quick adds, then everything synced and the ciphertext pane showing
// the newest ops.   node scripts/todo-burst.mjs <base URL, e.g. http://localhost:7300>
import { chromium } from 'playwright-core';
const A = process.argv[2];
const b = await chromium.launch({ executablePath: '/usr/bin/chromium', args: ['--no-sandbox'] });
const p = await (await b.newContext({ viewport: { width: 1360, height: 860 } })).newPage();
await p.goto(A + '/todo/?embed');
await p.getByLabel('New item').waitFor();
const t = Date.now();
for (let i = 0; i < 45; i++) { await p.getByLabel('New item').fill('n' + i); await p.keyboard.press('Enter'); await p.waitForTimeout(60); }
await p.locator('#status', { hasText: 'Synced' }).waitFor({ timeout: 30000 });
await p.locator('#cipher .row').first().waitFor({ timeout: 15000 });
console.log(`all synced and shown ${Date.now() - t} ms after the first add; rows: ${await p.locator('#cipher .row').count()}`);
await p.screenshot({ path: '/tmp/burst.png' });
await b.close();

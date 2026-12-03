// Screenshot helper: node scripts/shot.mjs <url> <out.png> [width] [height]
import { chromium } from 'playwright-core';
const [url, out, w = 1360, hgt = 860] = process.argv.slice(2);
const b = await chromium.launch({ executablePath: process.env.CHROME || '/usr/bin/chromium', args: ['--no-sandbox'] });
const p = await (await b.newContext({ viewport: { width: +w, height: +hgt } })).newPage();
await p.goto(url); await p.waitForTimeout(2500);
await p.screenshot({ path: out, fullPage: process.env.FULL === '1' });
await b.close();

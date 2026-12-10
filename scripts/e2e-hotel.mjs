// End-to-end: Stash Hotel (apps/site/hotel) in a real browser against a real Haystash DB
// project, the live one by default. Each run signs up a fresh account, so it leaves that
// account and its rows behind.
//
//   node scripts/e2e-hotel.mjs                                  (the app at haystash.com/hotel/)
//   HOTEL_URL=http://localhost:5173/hotel/ node scripts/e2e-hotel.mjs
//     (serve apps/site there, e.g. `python3 -m http.server 5173 -d apps/site`; the project must
//     allow that origin)
//   HAYSTASH_SERVICE_KEY=hsk_… also checks, as the provider would, that the rows hold only ciphertext.
//   CHROME=/path/to/chrome   SHOTS=dir (screenshots)
//
// Browser contexts stand in for devices: each has its own IndexedDB, so its own keys.

import { chromium } from 'playwright-core';
import { mkdirSync } from 'node:fs';
import { PROJECT_URL } from '../apps/site/hotel/config.js';

const URL_ = process.env.HOTEL_URL || 'https://haystash.com/hotel/';
const SHOTS = process.env.SHOTS;
const EMAIL = `e2e-${Date.now()}@stash-hotel.test`;
const PW = 'a long enough password';
const GUEST = `Ada Lovelace ${Math.random().toString(36).slice(2, 7)}`;
const NOTE = 'Late arrival, quiet room please';

const browser = await chromium.launch({ executablePath: process.env.CHROME || '/usr/bin/google-chrome', args: ['--no-sandbox'] });
const errors = [];
let passed = 0;
const ok = what => { passed++; console.log(`ok ${passed} - ${what}`); };
const shot = async (page, name) => { if (SHOTS) { mkdirSync(SHOTS, { recursive: true }); await page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage: true }); } };

async function device() {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: 'light' });
  const page = await ctx.newPage();
  page.on('pageerror', e => errors.push(`pageerror: ${e.message}`));
  page.on('console', m => { if (m.type() === 'error') errors.push(`console: ${m.text()}`); });
  return { ctx, page };
}

try {
  // ---- Device A: sign up, keep the recovery code, set the hotel up -------------------------
  const a = await device();
  await a.page.goto(URL_);
  await a.page.getByRole('button', { name: 'Create an account' }).click();
  await a.page.fill('#email', EMAIL);
  await a.page.fill('#password', PW);
  await shot(a.page, '0-sign-up');
  await a.page.getByRole('button', { name: 'Create account' }).click();
  // A passkey is offered first where the browser may have one; take the recovery code.
  await a.page.waitForSelector('.code-screen');
  const offer = a.page.getByRole('button', { name: 'Use a recovery code instead' });
  if (await offer.count()) await offer.click();
  const code = await a.page.getAttribute('.recovery', 'data-code');
  if (!/^[A-Z0-9]{4}(-[A-Z0-9]{4})+$/.test(code)) throw new Error(`recovery code looks wrong: ${code}`);
  await a.page.check('#saved');
  await a.page.getByRole('button', { name: 'Open my hotel' }).click();
  ok('sign-up made keys in the browser and showed a recovery code');

  await a.page.waitForSelector('.setup');
  await a.page.fill('#s-name', 'Harbour View Inn');
  await a.page.selectOption('#s-cur', 'EUR');
  await a.page.fill('#t-name', 'Double');
  await a.page.fill('#t-code', 'DBL');
  await a.page.fill('#t-rate', '120');
  await a.page.fill('#s-rooms', '101-103');
  await shot(a.page, '0-set-up');
  await a.page.getByRole('button', { name: 'Open the calendar' }).click();
  await a.page.waitForSelector('.cal');
  const rooms = await a.page.locator('.cal .room-name').allTextContents();
  if (rooms.join() !== '101,102,103') throw new Error(`rooms on the calendar: ${rooms}`);
  ok('set-up created the hotel, a room type and rooms 101-103');

  // ---- A reservation from the calendar --------------------------------------------------------
  await a.page.locator('.cal-row', { has: a.page.locator('.room-name', { hasText: '101' }) }).locator('.cal-cell.today').click();
  await a.page.fill('#b-guest', GUEST);
  await a.page.fill('#b-email', 'ada@example.com');
  await a.page.fill('#b-out', await a.page.$eval('#b-in', el => { const d = new Date(`${el.value}T00:00:00Z`); d.setUTCDate(d.getUTCDate() + 3); return d.toISOString().slice(0, 10); }));
  await a.page.dispatchEvent('#b-out', 'change');
  await a.page.fill('#b-notes', NOTE);
  const total = await a.page.textContent('.totals');
  if (!/3 nights/.test(total) || !/360/.test(total)) throw new Error(`totals: ${total}`);
  await shot(a.page, '1-booking-sheet');
  await a.page.getByRole('button', { name: 'Make booking' }).click();
  await a.page.waitForSelector(`.bar:has-text("${GUEST}")`);
  ok('a reservation for 3 nights at the room type’s rate shows on the calendar');
  await shot(a.page, '1-calendar');

  // The same room on the same night is refused, on the device.
  await a.page.locator('.cal-row', { has: a.page.locator('.room-name', { hasText: '101' }) }).locator('.cal-cell.today').click({ force: true });
  await a.page.fill('#b-guest', 'Someone Else');
  await a.page.getByRole('button', { name: 'Make booking' }).click();
  await a.page.waitForSelector('.booking-form .form-error:has-text("is taken")');
  await a.page.keyboard.press('Escape');
  ok('a second booking for the same room and night is refused');

  // ---- Reload: the session resumes and everything is decrypted again -------------------------
  await a.page.reload();
  await a.page.waitForSelector(`.bar:has-text("${GUEST}")`);
  await a.page.locator(`.bar:has-text("${GUEST}")`).click();
  if (await a.page.inputValue('#b-notes') !== NOTE) throw new Error('notes did not round-trip');
  await a.page.keyboard.press('Escape');
  ok('after a reload the booking is read back and decrypted, notes included');

  // ---- What the server holds ------------------------------------------------------------------
  await a.page.goto(`${URL_}#stored`);
  await a.page.waitForSelector('.records');
  await a.page.getByRole('button', { name: /^Guests/ }).click();
  const held = await a.page.textContent('.records');
  if (held.includes('Ada') || held.includes('example.com')) throw new Error('the server view shows plaintext');
  if (!held.includes('hs1.k.')) throw new Error('the server view shows no device cells');
  ok('the server holds device-encrypted cells for the guest, no plaintext');
  await shot(a.page, '2-server-view');

  if (process.env.HAYSTASH_SERVICE_KEY) {
    // The provider's view: the backend key reaches every row, and still sees only ciphertext.
    const { createServiceClient, isLocked } = await import('../packages/db/db.js');
    const svc = createServiceClient(PROJECT_URL, process.env.HAYSTASH_SERVICE_KEY);
    for (const t of ['guests', 'bookings']) {
      const r = await svc.from(t).select('*').order('created_at', { ascending: false }).limit(20);
      if (r.error) throw new Error(`${t}: ${r.error.code}`);
      for (const row of r.data) for (const [k, v] of Object.entries(row)) {
        if (['id', 'owner', 'created_at'].includes(k) || v === null) continue;
        if (!isLocked(v)) throw new Error(`${t}.${k} is not ciphertext to the service key`);
      }
    }
    ok('with the backend key, every guest and booking value is ciphertext');
  }

  // ---- Front desk: check the guest in ---------------------------------------------------------
  await a.page.goto(`${URL_}#desk`);
  const arrival = a.page.locator('.desk-item', { hasText: GUEST });
  await arrival.getByRole('button', { name: 'Check in' }).click();
  await a.page.waitForSelector(`section[aria-labelledby=desk-house] .desk-item:has-text("${GUEST}")`);
  ok('front desk: the arrival is checked in and listed in house');
  await shot(a.page, '3-front-desk');
  await a.page.goto(`${URL_}#guests`); await a.page.waitForSelector('table.list'); await shot(a.page, '4-guests');
  await a.page.goto(`${URL_}#rooms`); await a.page.waitForSelector('.type-card'); await shot(a.page, '5-rooms');
  await a.page.setViewportSize({ width: 390, height: 844 });
  await a.page.goto(`${URL_}#calendar`); await a.page.waitForSelector('.cal'); await shot(a.page, '6-calendar-phone');

  // ---- Device B: a new browser opens the hotel with the recovery code -------------------------
  const b = await device();
  await b.page.goto(URL_);
  await b.page.fill('#email', EMAIL);
  await b.page.fill('#password', PW);
  await b.page.getByRole('button', { name: 'Sign in' }).click();
  await b.page.waitForSelector('.new-device');
  await b.page.fill('#recovery-code', code);
  await b.page.getByRole('button', { name: 'Use recovery code' }).click();
  await b.page.waitForSelector(`.bar:has-text("${GUEST}")`);
  ok('a second browser opens the same bookings with the recovery code');

  await a.ctx.close(); await b.ctx.close();
  const real = errors.filter(e => !/status of 40[14]/.test(e));
  if (real.length) throw new Error(`browser errors:\n${real.join('\n')}`);
  console.log(`\nall ${passed} passed (${EMAIL})`);
} catch (e) {
  console.error(`\nFAILED after ${passed} passed: ${e.message}`);
  if (errors.length) console.error(errors.join('\n'));
  process.exitCode = 1;
} finally {
  await browser.close();
}

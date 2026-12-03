// End-to-end browser test of the monorepo's web surfaces against the real stack: the site and
// docs, the local-first todo example on two devices, and Casefile from both sides (several end
// users in separate browsers, and the platform admin console).
//   node scripts/e2e-browser.mjs http://localhost:7300 [screenshot dir]
// Against a hosted deployment, set E2E_PASSWORD to the demo password (Casefile's admin console
// is behind HTTP basic auth there); steps that need local control of the nodes are reported as skipped.
import { chromium } from 'playwright-core';

const base = process.argv[2] || 'http://localhost:7300';
const shots = process.argv[3] || null;
const browser = await chromium.launch({ executablePath: process.env.CHROME || '/usr/bin/chromium', args: ['--no-sandbox'] });
const errors = [];
const CONFIG = await (await fetch(base + '/api/config')).json();
const NODES = CONFIG.registry.nodes.length, HOSTED = !!CONFIG.hosted;
const AUTH = process.env.E2E_PASSWORD ? { username: 'demo', password: process.env.E2E_PASSWORD } : undefined;
const pages = new Map();   // label → page, for failure screenshots
let passed = 0;

async function newDevice(label) {
  const ctx = await browser.newContext({ viewport: { width: 1360, height: 860 }, httpCredentials: AUTH });
  const page = await ctx.newPage();
  pages.set(label, page);
  page.on('pageerror', e => errors.push(`[${label}] pageerror: ${e.message}`));
  page.on('console', m => { if (m.type() === 'error' && !/Failed to load resource|502|WebSocket/.test(m.text())) errors.push(`[${label}] console: ${m.text()}`); });
  return page;
}
async function step(name, fn) {
  const t = Date.now();
  try { await fn(); passed++; console.log(`  ✓ ${name} (${Date.now() - t} ms)`); }
  catch (e) {
    console.log(`  ✗ ${name}\n    ${e.message.split('\n')[0]}`);
    if (shots) for (const [label, p] of pages) if (!p.isClosed()) await p.screenshot({ path: `${shots}/fail-${label}.png` }).catch(() => {});
    if (errors.length) console.log('Browser errors:\n' + errors.join('\n'));
    await browser.close(); process.exit(1);
  }
}
let skipped = 0;
/** A step that needs operator control of the nodes (local devnet only). */
async function localStep(name, fn) {
  if (HOSTED) { skipped++; console.log(`  - ${name} (skipped: hosted nodes can't be controlled from the platform)`); return; }
  await step(name, fn);
}
async function shot(page, name) { if (shots) await page.screenshot({ path: `${shots}/${name}.png` }); }
async function signIn(page, who) {
  await page.goto(base + '/casefile/');
  await page.getByRole('button', { name: new RegExp(who) }).click();
  await page.getByRole('button', { name: 'Sign in', exact: true }).last().click();
}
async function enroll(page, who) {
  await signIn(page, who);
  await page.getByRole('button', { name: 'Enroll this browser' }).click();
  await page.locator('.case-item').first().waitFor({ timeout: 30000 });
}
const openCase = (page, title) => page.locator('.case-item', { hasText: title }).click();
const unique = 'marmalade-' + Math.random().toString(36).slice(2, 8);

console.log('Site and docs');
await step('Homepage, docs and demos render, and every internal link resolves', async () => {
  const page = await newDevice('site');
  for (const path of ['/', '/docs', '/demos']) {
    await page.goto(base + path);
    await page.locator('h1').first().waitFor();
    const links = await page.$$eval('a[href^="/"]', as => [...new Set(as.map(a => a.getAttribute('href').split('#')[0]))]);
    for (const l of links) { const r = await page.request.get(base + l); if (r.status() !== 200) throw new Error(`${path}: link ${l} → ${r.status()}`); }
  }
  const anchors = await page.$$eval('aside a[href^="#"]', as => as.map(a => a.getAttribute('href').slice(1)));
  for (const id of anchors) if (!(await page.locator('#' + id).count())) throw new Error('docs: missing section #' + id);
  await shot(page, 'site-docs');
  await page.goto(base + '/');
  await page.frameLocator('iframe.demo-frame').getByRole('button', { name: /Start a new list|Go offline/ }).first().waitFor({ timeout: 20000 });
  await shot(page, 'site-home');
  await page.context().close();
});

await step('Agents get the docs as Markdown: /llms.txt and every page it links resolve', async () => {
  const get = async path => { const r = await fetch(base + path); if (r.status !== 200) throw new Error(`${path} → ${r.status}`); return [r.headers.get('content-type') || '', await r.text()]; };
  const [, index] = await get('/llms.txt');
  const links = [...index.matchAll(/\]\((\/[^)\s]*)\)/g)].map(m => m[1]);
  if (!links.includes('/docs.md') || !links.includes('/demos.md')) throw new Error('llms.txt must link /docs.md and /demos.md');
  for (const l of links) await get(l);
  const [type, docs] = await get('/llms-full.txt');
  if (!/^text\//.test(type) || !docs.includes('## JavaScript API')) throw new Error('/llms-full.txt is not the Markdown docs');
  const [, demos] = await get('/demos.md');
  const { accounts } = await (await fetch(base + '/api/dev/demo')).json();
  for (const a of accounts) if (!demos.includes(a.email) || !demos.includes(a.password)) throw new Error(`demos page doesn't match demo account ${a.email}`);
});

await step('Network status: every node answers the browser directly and shows live numbers', async () => {
  const page = await newDevice('network');
  await page.goto(base + '/network');
  await page.getByText(`${NODES} of ${NODES}`).waitFor({ timeout: 20000 });
  await page.locator('.node-card .status.up').nth(NODES - 1).waitFor();
  await shot(page, 'network');
  await page.context().close();
});

console.log('Local-first todo example');
const t1 = await newDevice('todo-1');
const t2 = await newDevice('todo-2');
const todoWord = 'quince-' + Math.random().toString(36).slice(2, 8);
const item = (page, text) => page.locator('#items li', { hasText: text });
let todoCode = '';
await step('Device 1 starts a new list and adds items; nodes hold only ciphertext', async () => {
  await t1.goto(base + '/todo/');
  await t1.getByRole('button', { name: 'Start a new list' }).click();
  for (const t of [`Buy ${todoWord}`, 'Call the plumber']) { await t1.getByLabel('New item').fill(t); await t1.keyboard.press('Enter'); }
  await item(t1, todoWord).waitFor();
  await t1.locator('#status', { hasText: 'Synced' }).waitFor({ timeout: 15000 });
  await t1.locator('#cipher .row').first().waitFor({ timeout: 15000 });
  if ((await t1.locator('#cipher').innerText()).includes(todoWord)) throw new Error('plaintext visible in the node view');
  todoCode = (await t1.locator('#vault-code').textContent()).trim();
  if (!/^[0-9A-Z]{4}(-[0-9A-Z]{4})+$/.test(todoCode)) throw new Error('bad vault code: ' + todoCode);
  await shot(t1, 'todo-device-1');
});
await step('Device 2 opens the list with its code', async () => {
  await t2.goto(base + '/todo/');
  await t2.getByLabel(/Already have a list/).fill(todoCode);
  await t2.getByRole('button', { name: 'Open list' }).click();
  await item(t2, todoWord).waitFor({ timeout: 15000 });
  await item(t2, 'Call the plumber').waitFor();
});
await step('Device 2 ticks an item; device 1 sees it in real time', async () => {
  await t2.getByLabel(`Done: Buy ${todoWord}`).check();
  await t1.locator('#items li.done', { hasText: todoWord }).waitFor({ timeout: 8000 });
});
await step('Offline: device 1 keeps working; the change syncs when it reconnects', async () => {
  await t1.getByRole('button', { name: 'Go offline' }).click();
  await t1.getByLabel('New item').fill('Written offline');
  await t1.keyboard.press('Enter');
  await item(t1, 'Written offline').waitFor();
  await t1.locator('#status', { hasText: /waiting/ }).waitFor({ timeout: 8000 });
  await t2.waitForTimeout(1500);
  if (await item(t2, 'Written offline').count()) throw new Error('offline write leaked');
  await t1.getByRole('button', { name: 'Go online' }).click();
  await item(t2, 'Written offline').waitFor({ timeout: 10000 });
});
await step('Concurrent edits merge: delete on one device, rename-free add on the other', async () => {
  await t1.getByRole('button', { name: 'Delete Call the plumber' }).click();
  await t2.getByLabel('New item').fill('From device 2');
  await t2.keyboard.press('Enter');
  for (const p of [t1, t2]) { await item(p, 'From device 2').waitFor({ timeout: 10000 }); await item(p, 'Call the plumber').waitFor({ state: 'detached', timeout: 10000 }); }
});
await step('Reload: the list and its code persist on the device (encrypted at rest)', async () => {
  await t1.reload();
  await item(t1, 'Written offline').waitFor({ timeout: 15000 });
  const raw = await t1.evaluate(() => Object.keys(localStorage).map(k => k + '=' + localStorage.getItem(k)).join('\n'));
  if (raw.includes(todoWord) || raw.includes(todoCode)) throw new Error('plaintext or vault code in localStorage');
  await t1.context().close(); await t2.context().close();
});

console.log('Casefile: end user perspective');
const alice = await newDevice('alice');
const bob = await newDevice('bob');
await step('Alice enrolls a new browser with her recovery code and sees decrypted cases', async () => {
  await enroll(alice, 'Alice Moreno');
  await openCase(alice, 'Harlow v. Brightline');
  await alice.getByText('Brightline is represented by Feld & Ames').waitFor();
});
await step('Bob enrolls on his own browser', async () => {
  await enroll(bob, 'Bob Chen');
  await openCase(bob, 'Harlow v. Brightline');
});
await step('Alice writes a note; it reaches Bob in real time without reloading', async () => {
  await alice.getByLabel('Note title').fill('Settlement range');
  await alice.getByLabel('Note text').fill(`Client will accept 60k. Code word ${unique}.`);
  await alice.getByRole('button', { name: 'Add note' }).click();
  await bob.getByText(unique).waitFor({ timeout: 8000 });
});
await step('Bob sees Alice as the verified author', async () => {
  await bob.locator('.note-card', { hasText: unique }).getByText('Alice Moreno').waitFor();
});
await step('Offline mode: Bob keeps working, changes sync on reconnect', async () => {
  await bob.locator('#sync button').click();
  await bob.getByText(/Working offline/).waitFor();
  await bob.getByLabel('Note title').fill('Written offline');
  await bob.getByLabel('Note text').fill('Drafted on the train.');
  await bob.getByRole('button', { name: 'Add note' }).click();
  await bob.getByText(/1 change waiting/).waitFor();
  await bob.locator('#sync button').click();
  await bob.getByText(/All changes saved/).waitFor({ timeout: 8000 });
  await alice.getByText('Drafted on the train.').waitFor({ timeout: 8000 });
});
await step('Server lens shows only ciphertext', async () => {
  await alice.getByRole('button', { name: 'What the servers see' }).click();
  await alice.locator('.cipher .row').first().waitFor();
  const txt = await alice.locator('.cipher').innerText();
  if (txt.includes(unique) || txt.includes('Settlement')) throw new Error('plaintext leaked into node storage');
  await shot(alice, 'e2e-server-lens');
  await alice.getByRole('button', { name: 'Your view' }).click();
});

console.log('Platform perspective');
const admin = await newDevice('admin');
await step('Admin console opens and lists users without any data access', async () => {
  await admin.goto(base + '/casefile/admin');
  await admin.getByRole('heading', { name: 'Users' }).waitFor();
  await admin.getByText('What nobody here can do').waitFor();
  await admin.getByText('alice@moreno-chen.law').waitFor();
  await shot(admin, 'e2e-admin-users');
});
await localStep('Crash a storage node: Alice still saves (each stream tolerates one lost node)', async () => {
  await admin.getByRole('button', { name: 'Network & breach test' }).click();
  await admin.getByRole('button', { name: 'Crash this node' }).first().click();
  await admin.getByText(`${NODES - 1} of ${NODES} nodes online`).waitFor();
  await alice.getByLabel('Note title').fill('During outage');
  await alice.getByLabel('Note text').fill('Written while a node was down.');
  await alice.getByRole('button', { name: 'Add note' }).click();
  await alice.getByText(/All changes saved/).waitFor({ timeout: 8000 });
  await bob.getByText('Written while a node was down.').waitFor({ timeout: 8000 });
});
await localStep('Restart the node: it catches up from its peers', async () => {
  await admin.getByRole('button', { name: 'Restart' }).first().click();
  await admin.getByText(`${NODES} of ${NODES} nodes online`).waitFor();
  await shot(admin, 'e2e-admin-network');
});
await step('Key transparency: every node witness agrees on the platform’s key log', async () => {
  await admin.getByRole('button', { name: 'Key transparency' }).click();
  await admin.locator('#kt-size').waitFor();
  const agree = await admin.getByText('same log').count();
  if (agree < 3) throw new Error(`only ${agree} witnesses agree`);
  await shot(admin, 'e2e-admin-kt');
});
await localStep('A node that drops data it promised to keep is caught with verifiable evidence', async () => {
  await admin.getByRole('button', { name: 'Network & breach test' }).click();
  await admin.getByRole('button', { name: 'Make it cheat' }).nth(1).click();
  for (let i = 0; i < 40; i++) {
    await admin.waitForTimeout(1500);
    await admin.getByRole('button', { name: 'Network & breach test' }).click();
    if (await admin.getByText(/Proof of misbehavior/).count()) break;
  }
  await admin.getByText(/Proof of misbehavior/).first().waitFor({ timeout: 2000 });
  await admin.getByText('caught cheating').first().waitFor();
  await shot(admin, 'e2e-admin-evidence');
});
await step('Breach simulation: the note text is on no disk', async () => {
  await admin.getByRole('button', { name: 'Network & breach test' }).click();
  await admin.getByLabel('Text to look for').fill(unique);
  await admin.getByRole('button', { name: 'Search every disk' }).click();
  await admin.getByText(new RegExp(`No trace of “${unique}”`)).waitFor();
});
await step('Admin adds Dave to the workspace; Alice’s device shares the key automatically', async () => {
  await admin.getByRole('button', { name: 'Workspaces' }).click();
  await admin.getByLabel('Add by email').fill('dave@moreno-chen.law');
  await admin.getByRole('button', { name: 'Add member' }).click();
  await admin.getByText('waiting for key from a workspace admin').waitFor();
  // Alice's app polls the platform for pending work and shares the key.
  await admin.waitForFunction(async () => {
    const r = await fetch('/api/admin/workspaces', { headers: { 'x-admin-token': localStorage.getItem('cf.admin') || (await (await fetch('/api/dev/admin')).json()).admin_token } });
    const d = await r.json();
    return d.workspaces[0].members.find(m => m.email === 'dave@moreno-chen.law').status === 'active';
  }, null, { timeout: 30000, polling: 1000 });
});
const dave = await newDevice('dave');
await step('Dave signs in and can read the cases', async () => {
  await enroll(dave, 'Dave Patel');
  await openCase(dave, 'Harlow v. Brightline');
  await dave.getByText(unique).waitFor({ timeout: 10000 });
});
await step('Admin removes Carol; Alice’s device rotates every key', async () => {
  await admin.getByRole('button', { name: 'Workspaces' }).click();
  await admin.locator('tr', { hasText: 'carol@moreno-chen.law' }).getByRole('button', { name: 'Remove' }).click();
  await admin.getByText('removed, key rotation pending').waitFor();
  await admin.waitForFunction(async () => {
    const tok = (await (await fetch('/api/dev/admin')).json()).admin_token;
    const d = await (await fetch('/api/admin/workspaces', { headers: { 'x-admin-token': tok } })).json();
    return !d.workspaces[0].members.find(m => m.email === 'carol@moreno-chen.law').rotation_pending;
  }, null, { timeout: 30000, polling: 1000 });
  await alice.getByRole('button', { name: 'Team' }).click();
  await alice.getByText(/Epoch 1 of the workspace key/).waitFor({ timeout: 20000 }); // whichever admin rotated, Alice follows
});
await step('Remaining members follow the rotation and keep working together', async () => {
  await alice.getByRole('button', { name: 'Cases' }).click();
  await openCase(alice, 'Estate of Gordon Pike');
  await alice.getByLabel('Note title').fill('After rotation');
  await alice.getByLabel('Note text').fill('Only current members can read this.');
  await alice.getByRole('button', { name: 'Add note' }).click();
  await bob.waitForTimeout(500);
  await bob.reload();
  await bob.getByRole('button', { name: /Bob Chen/ }).click();
  await bob.getByRole('button', { name: 'Sign in', exact: true }).last().click();
  await bob.locator('.case-item').first().waitFor({ timeout: 20000 });
  await openCase(bob, 'Estate of Gordon Pike');
  await bob.getByText('Only current members can read this.').waitFor({ timeout: 15000 });
});
await step('Alice grants support access to one case', async () => {
  await alice.getByRole('button', { name: 'Security' }).click();
  await alice.getByRole('heading', { name: 'Support access' }).waitFor();
  await alice.locator('select[name=case]').selectOption({ label: 'Harlow v. Brightline Logistics' });
  await alice.getByRole('button', { name: 'Grant access' }).click();
  await alice.getByText(/Active until/).waitFor();
});
await step('Support opens exactly that case; it lands in Alice’s verified log', async () => {
  await admin.getByRole('button', { name: 'Support access' }).click();
  await admin.getByRole('button', { name: 'Open case' }).click();
  await admin.getByText(/Opened with Alice Moreno’s consent/).waitFor();
  await admin.getByText(unique).waitFor();
  await shot(admin, 'e2e-admin-support');
  await alice.getByRole('button', { name: 'Cases' }).click();
  await alice.getByRole('button', { name: 'Security' }).click();
  await alice.getByText('Platform support opened granted data').first().waitFor();
  await alice.locator('#log-verified').waitFor();
  await shot(alice, 'e2e-alice-security');
});
await step('Admin revokes Bob’s browser; it can no longer unlock', async () => {
  await admin.getByRole('button', { name: 'Users' }).click();
  await admin.locator('tr', { hasText: 'bob@moreno-chen.law' }).click();
  const detail = admin.locator('#user-detail');
  await detail.waitFor();
  // Revoke every active device of Bob's (the seeding script's and the browser).
  while (await detail.getByRole('button', { name: 'Revoke' }).count()) {
    await detail.getByRole('button', { name: 'Revoke' }).first().click();
    await admin.waitForTimeout(400);
  }
  await bob.reload();
  await bob.getByRole('button', { name: /Bob Chen/ }).click();
  await bob.getByRole('button', { name: 'Sign in', exact: true }).last().click();
  await bob.getByText(/revoked|new to your account/).first().waitFor({ timeout: 10000 });
});
await step('Admin suspends Dave; his sign-in is refused', async () => {
  await admin.locator('tr', { hasText: 'dave@moreno-chen.law' }).click();
  await admin.locator('#user-detail').getByRole('button', { name: 'Suspend' }).click();
  await admin.waitForTimeout(400);
  await dave.reload();
  await dave.getByRole('button', { name: /Dave Patel/ }).click();
  await dave.getByRole('button', { name: 'Sign in', exact: true }).last().click();
  await dave.getByText(/suspended/).waitFor();
});
await step('Admin security feed shows the refused unlock as high risk', async () => {
  await admin.getByRole('button', { name: 'Security events' }).click();
  await admin.getByText('Unlock refused').first().waitFor();
});

console.log('Resilience and device security');
await step('Escape hatch: open files from the storage nodes with no platform involved', async () => {
  const esc = await newDevice('escape');
  await esc.goto(base + '/casefile/');
  await esc.getByRole('button', { name: /Can’t reach Casefile/ }).click();
  await esc.getByRole('button', { name: 'Unlock from storage nodes' }).click();
  await esc.locator('#escape-ok').waitFor({ timeout: 30000 });
  await esc.getByText('Harlow v. Brightline Logistics').first().waitFor();
  await shot(esc, 'e2e-escape');
});
await step('Passkey: protect a browser, then unlock with the passkey', async () => {
  const carolPage = await newDevice('carol');
  const cdp = await carolPage.context().newCDPSession(carolPage);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true } });
  await enroll(carolPage, 'Carol Diaz').catch(async () => { await carolPage.getByText(/workspace|You’ve been added|Create your/).first().waitFor(); });
  await carolPage.getByRole('button', { name: 'Security' }).click();
  await carolPage.locator('#passkey-add').click();
  await carolPage.locator('#passkey-on').waitFor({ timeout: 15000 });
  await carolPage.getByRole('button', { name: 'Sign out' }).click();
  await carolPage.getByRole('button', { name: /Carol Diaz/ }).click();
  await carolPage.getByRole('button', { name: 'Sign in', exact: true }).last().click();
  await carolPage.getByRole('button', { name: 'Security' }).waitFor({ timeout: 15000 });
  await carolPage.getByRole('button', { name: 'Security' }).click();
  await carolPage.locator('#passkey-on').waitFor();
});

await localStep('Lost recovery code: a signed-in user replaces it, and only the new one opens the files', async () => {
  const p = await newDevice('newcode');
  const email = `erin-${unique}@example.com`, pw = 'a long enough password';
  await p.goto(base + '/casefile/');
  await p.getByRole('tab', { name: 'Create account' }).click();
  await p.getByLabel('Your name').fill('Erin Example');
  await p.getByLabel('Work email').fill(email);
  await p.getByLabel('Password (10+ characters)').fill(pw);
  await p.getByRole('button', { name: 'Create account' }).click();
  const oldCode = (await p.locator('#recovery-code').textContent({ timeout: 30000 })).trim();
  await p.getByLabel('I’ve stored my recovery code somewhere safe').check();
  await p.getByRole('button', { name: 'Continue to Casefile' }).click();
  await p.getByRole('button', { name: 'Security' }).click();
  await p.locator('#recovery-replace').click();
  await p.locator('dialog input[name=password]').fill(pw);
  await p.getByRole('button', { name: 'Create new code' }).click();
  await p.locator('#new-recovery-code').waitFor({ timeout: 30000 });
  const newCode = (await p.locator('#new-recovery-code').textContent()).trim();
  if (!/^[0-9A-Z]{4}(-[0-9A-Z]{4}){7}$/.test(newCode) || newCode === oldCode) throw new Error(`bad new code: ${newCode}`);
  await p.getByLabel('I’ve stored my new recovery code somewhere safe').check();
  await p.locator('#recovery-done').click();
  await p.getByText('Recovery code replaced').first().waitFor({ timeout: 15000 });
  await shot(p, 'e2e-new-recovery-code');
  const esc = await newDevice('newcode-escape');
  const escape = async code => {
    await esc.goto(base + '/casefile/');
    await esc.getByRole('button', { name: /Can’t reach Casefile/ }).click();
    await esc.getByLabel('Email').fill(email);
    await esc.getByLabel('Password').fill(pw);
    await esc.getByLabel('Recovery code').fill(code);
    await esc.getByRole('button', { name: 'Unlock from storage nodes' }).click();
    await esc.locator('#escape-ok, .error').first().waitFor({ timeout: 30000 });
    return esc.locator('#escape-ok').isVisible();
  };
  if (await escape(oldCode)) throw new Error('the replaced code still opens the files');
  if (!(await escape(newCode))) throw new Error('the new code does not open the files');
});

await browser.close();
console.log(`\n${passed} steps passed${skipped ? `, ${skipped} skipped` : ''}.`);
if (errors.length) { console.log('Browser errors:\n' + errors.join('\n')); process.exit(1); }
console.log('No browser errors.');

// Casefile — the end-user app. Every protocol step runs in the Haystash SDK (Rust → WebAssembly);
// this file is only screens. Casefile's servers and the storage nodes only ever see ciphertext.

import { boot, Haystash, api, devices, ApiError } from '/sdk/haystash.js';
import { h, mount, toast, ago, when, dialog, KIND_LABELS, describe } from './ui.js';

const app = document.getElementById('app');
const S = { cfg: null, demo: null, data: null, me: null, token: null, infos: [], ws: null, view: 'cases', caseId: null, lens: 'plain', filter: '', unsub: null, timer: null, removed: false, cache: {} };

const deviceName = () => {
  const ua = navigator.userAgent;
  const b = /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : 'Browser';
  const os = /Mac OS/.test(ua) ? 'Mac' : /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Linux/.test(ua) ? 'Linux' : '';
  return `${b}${os ? ' on ' + os : ''}`;
};
const call = (m, p, b) => api(m, p, b, S.token);
function fail(e) {
  console.error(e);
  if (e instanceof ApiError && e.status === 401 && S.me) return signOut('Your session ended. Sign in again.');
  toast(e.message || String(e), true);
}

async function main() {
  try {
    await boot();
    S.cfg = await api('GET', '/api/config');
    S.haystash = new Haystash(S.cfg);
    S.haystash.onHealth(() => renderSync());
    if (S.cfg.demo) S.demo = await api('GET', '/api/dev/demo').catch(() => null);
  } catch (e) {
    return mount(app, h('div', { class: 'empty' }, h('h2', {}, 'Casefile couldn’t start'), h('p', {}, e.message)));
  }
  renderAuth('signin');
}

// =========================================================================================
// Sign in, sign up, new devices, escape hatch

function authFrame(panel) {
  mount(app, h('div', { class: 'auth' },
    h('section', { class: 'auth-story' },
      h('div', {},
        h('div', { class: 'brand', style: 'color:#fff;margin-bottom:56px' }, h('span', { class: 'brand-mark' }), 'Casefile'),
        h('h1', {}, 'Client files your firm can read and nobody else can.'),
        h('p', { style: 'margin-top:16px' }, 'Cases and notes are encrypted on your device before they’re saved. Casefile’s servers store only scrambled bytes, across several independent storage nodes. A breach of any of them exposes nothing.')),
      h('div', { class: 'split-demo' },
        h('div', {}, 'unlock = ', h('b', {}, 'this device’s key'), ' + ', h('b', {}, 'Casefile’s gate key')),
        h('div', {}, 'Casefile alone: can block access, can’t read'),
        h('div', {}, 'A stolen laptop alone: can’t read, and Casefile can block it'),
        h('div', {}, 'Every signature and key exchange is post-quantum hybrid'))),
    h('section', { class: 'auth-panel' }, panel)));
}

function renderAuth(mode, err) {
  const tab = (m, label) => h('button', { role: 'tab', 'aria-selected': mode === m ? 'true' : 'false', onclick: () => renderAuth(m) }, label);
  const field = (label, attrs) => h('label', { class: 'field' }, h('span', {}, label), h('input', attrs));
  const form = mode === 'signin'
    ? h('form', { onsubmit: e => { e.preventDefault(); doSignIn(new FormData(e.target)); } },
      field('Email', { type: 'email', name: 'email', required: true, autocomplete: 'username', id: 'email' }),
      field('Password', { type: 'password', name: 'password', required: true, autocomplete: 'current-password', id: 'password' }),
      h('button', { class: 'btn primary', type: 'submit', style: 'width:100%;justify-content:center' }, 'Sign in'))
    : h('form', { onsubmit: e => { e.preventDefault(); doSignUp(new FormData(e.target), e.target); } },
      field('Your name', { type: 'text', name: 'name', required: true, autocomplete: 'name' }),
      field('Work email', { type: 'email', name: 'email', required: true, autocomplete: 'username' }),
      field('Password (10+ characters)', { type: 'password', name: 'password', required: true, minlength: '10', autocomplete: 'new-password' }),
      h('button', { class: 'btn primary', type: 'submit', style: 'width:100%;justify-content:center' }, 'Create account'));
  const demo = mode === 'signin' && S.demo?.accounts?.length ? h('div', { class: 'demo-list' },
    h('h3', {}, 'Demo accounts'),
    h('p', { class: 'small muted' }, 'A seeded law firm, Moreno & Chen LLP. Pick someone to fill in their details. On a new browser you’ll also use their recovery code to enroll this device.'),
    S.demo.accounts.map(a => h('button', { type: 'button', onclick: () => { document.getElementById('email').value = a.email; document.getElementById('password').value = a.password; } }, h('b', {}, a.name), h('span', { class: 'small muted' }, a.title)))) : null;
  authFrame([h('h2', {}, mode === 'signin' ? 'Welcome back' : 'Start using Casefile'),
    h('div', { class: 'tabs-inline', role: 'tablist' }, tab('signin', 'Sign in'), tab('signup', 'Create account')),
    err ? h('div', { class: 'error' }, err) : null, form,
    mode === 'signin' ? h('p', { class: 'small', style: 'margin-top:18px' }, h('button', { class: 'btn ghost small', type: 'button', onclick: () => renderEscape() }, 'Can’t reach Casefile? Open your files from the storage nodes')) : null,
    demo]);
}

async function doSignIn(fd) {
  const email = fd.get('email').trim().toLowerCase();
  try {
    const creds = await devices.get(email);
    const r = await S.haystash.signIn(email, fd.get('password'), creds ? JSON.stringify(creds) : '');
    if (r.status === 'unlocked') return enter();
    renderEnroll(email);
  } catch (e) {
    if (/revoked|not registered|unknown device/.test(e.message)) await devices.drop(email);
    renderAuth('signin', e.message);
  }
}

async function doSignUp(fd, form) {
  form.querySelector('button[type=submit]').disabled = true;
  try {
    const email = fd.get('email').trim().toLowerCase();
    const r = await S.haystash.signup(email, fd.get('name'), fd.get('password'), deviceName());
    await devices.put(email, r.creds);
    authFrame([
      h('h2', {}, 'Save your recovery code'),
      h('p', {}, 'If you lose every device you use Casefile on, this code is the way back into your files. Casefile can’t reset it for you, because Casefile never has your keys.'),
      h('div', { class: 'codebox', id: 'recovery-code' }, r.recovery_code),
      h('p', { class: 'small muted' }, 'Store it in a password manager or print it. With your password it also opens your files straight from the storage nodes if Casefile is ever unreachable.'),
      h('label', { style: 'display:flex;gap:8px;align-items:center;margin:14px 0' }, h('input', { type: 'checkbox', style: 'width:auto', onchange: e => { document.getElementById('cont').disabled = !e.target.checked; } }), 'I’ve stored my recovery code somewhere safe'),
      h('button', { class: 'btn primary', id: 'cont', disabled: true, onclick: () => enter() }, 'Continue to Casefile')]);
  } catch (e) { renderAuth('signup', e.message); }
}

let pollTimer = null;
function renderEnroll(email, tab = 'code', err) {
  clearInterval(pollTimer);
  const demoAcct = S.demo?.accounts?.find(a => a.email === email);
  const tabBtn = (t, label) => h('button', { role: 'tab', 'aria-selected': tab === t ? 'true' : 'false', onclick: () => renderEnroll(email, t) }, label);
  const body = tab === 'code'
    ? h('form', { onsubmit: async e => {
      e.preventDefault();
      try { const r = await S.haystash.recover(new FormData(e.target).get('code'), deviceName()); await devices.put(email, r.creds); toast('This browser is now one of your devices.'); enter(); }
      catch (x) { renderEnroll(email, 'code', x.message); }
    } },
    h('label', { class: 'field' }, h('span', {}, 'Recovery code'), h('input', { type: 'text', name: 'code', required: true, class: 'mono', placeholder: 'XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX', value: demoAcct?.recovery_code || '' })),
    demoAcct ? h('p', { class: 'small muted' }, 'Filled in from the demo account.') : null,
    h('button', { class: 'btn primary', type: 'submit' }, 'Enroll this browser'))
    : h('div', { id: 'approve-box' }, h('p', { class: 'muted' }, 'Requesting approval…'));
  authFrame([h('h2', {}, 'This browser is new to your account'),
    h('p', {}, 'Your password proved who you are. To read your files, this browser also needs your keys: get them with your recovery code, or approve it from a device you already use.'),
    h('div', { class: 'tabs-inline', role: 'tablist' }, tabBtn('code', 'Use recovery code'), tabBtn('approve', 'Approve from another device')),
    err ? h('div', { class: 'error' }, err) : null, body,
    h('p', { style: 'margin-top:20px' }, h('button', { class: 'btn ghost small', onclick: () => renderAuth('signin') }, 'Use a different account'))]);
  if (tab === 'approve') (async () => {
    try {
      const p = await S.haystash.requestApproval(deviceName());
      mount(document.getElementById('approve-box'), [h('p', {}, 'On a device where you’re signed in, open Security and approve the new device. Check it shows this code:'), h('div', { class: 'codebox' }, p.code), h('p', { class: 'small muted' }, 'Waiting for approval…')]);
      pollTimer = setInterval(async () => {
        try { const r = await S.haystash.pollApproval(deviceName()); if (r) { clearInterval(pollTimer); await devices.put(email, r.creds); toast('Approved. This browser is now one of your devices.'); enter(); } }
        catch (e) { clearInterval(pollTimer); renderEnroll(email, 'approve', e.message); }
      }, 2000);
    } catch (e) { renderEnroll(email, 'code', e.message); }
  })();
}

function renderEscape(err) {
  const d = S.demo?.accounts?.[0];
  const field = (label, name, type, value) => h('label', { class: 'field' }, h('span', {}, label), h('input', { type, name, required: true, value: value || '', class: name === 'code' ? 'mono' : null }));
  authFrame([h('h2', {}, 'Open your files without Casefile'),
    h('p', {}, 'If Casefile’s servers are down or the company is gone, your encrypted files are still on independent storage nodes. Your recovery code and password unlock them directly; Casefile isn’t involved.'),
    err ? h('div', { class: 'error' }, err) : null,
    h('form', { onsubmit: async e => {
      e.preventDefault();
      const fd = new FormData(e.target), btn = e.target.querySelector('button');
      btn.disabled = true; btn.textContent = 'Unlocking (this takes a few seconds)…';
      try { renderEscaped(await S.haystash.escape(fd.get('email'), fd.get('password'), fd.get('code'))); } catch (x) { renderEscape(x.message); }
    } },
    field('Email', 'email', 'email', d?.email), field('Password', 'password', 'password', d?.password), field('Recovery code', 'code', 'text', d?.recovery_code),
    d ? h('p', { class: 'small muted' }, 'Filled in with Alice’s demo account. In this local demo the nodes are reached through the same port as the app; in production they are separate servers run by other operators.') : null,
    h('button', { class: 'btn primary', type: 'submit' }, 'Unlock from storage nodes')),
    h('p', { style: 'margin-top:20px' }, h('button', { class: 'btn ghost small', onclick: () => renderAuth('signin') }, 'Back to sign in'))]);
}

function renderEscaped(spaces) {
  mount(app, h('div', { class: 'page' }, h('div', { class: 'page-inner' },
    h('div', { class: 'ok-note', style: 'margin-bottom:16px', id: 'escape-ok' }, 'Unlocked directly from the storage nodes, with no Casefile server involved. Read-only view.'),
    spaces.length ? spaces.map(s => h('div', { class: 'panel' }, h('h2', {}, s.label),
      s.cases.map(c => h('article', { class: 'note-card' }, h('h3', {}, c.case.title), h('p', { class: 'small muted' }, c.case.client || ''),
        c.notes.slice(0, 3).map(n => h('p', { class: 'small' }, h('b', {}, n.title + ': '), n.body)))))) : h('p', {}, 'No workspaces found.'),
    h('button', { class: 'btn', onclick: () => renderAuth('signin') }, 'Done'))));
}

function signOut(msg) {
  S.unsub?.(); clearTimeout(S.timer);
  call('POST', '/gate/v1/logout').catch(() => {});
  Object.assign(S, { me: null, token: null, ws: null, infos: [], caseId: null, view: 'cases', unsub: null, removed: false, cache: {} });
  S.haystash = new Haystash(S.cfg);
  S.haystash.onHealth(() => renderSync());
  renderAuth('signin', msg);
}

// =========================================================================================
// Workspaces: the platform says who belongs; keys follow through the SDK

async function enter() {
  S.me = await S.haystash.me();
  S.token = await S.haystash.token();
  await loadWorkspaces();
  render();
  const tick = async () => {
    if (!S.me) return;
    await refresh().catch(() => {});
    S.timer = setTimeout(tick, !S.ws && S.infos.some(w => w.my_status === 'invited') ? 3000 : 12000);
  };
  S.timer = setTimeout(tick, !S.ws ? 3000 : 12000);
}

async function loadWorkspaces() {
  const [{ workspaces }] = await Promise.all([call('GET', '/api/workspaces'), S.haystash.receive()]);
  S.infos = workspaces;
  let spaces = await S.haystash.spaces();
  const pick = S.infos.find(w => w.id === S.ws?.id && spaces.some(s => s.space === w.id)) || S.infos.find(w => spaces.some(s => s.space === w.id));
  if (!pick) { S.ws = null; resubscribe(); return; }
  if (pick.role === 'owner' || pick.role === 'admin') {
    let work = 0;
    for (const uid of pick.pending_shares || []) {
      const m = pick.members.find(x => x.user_id === uid);
      try { await S.haystash.addMember(pick.id, m.email, m.role); await call('POST', `/api/workspaces/${pick.id}/members/${uid}/shared`); work++; toast(`Shared workspace access with ${m.name || m.email}.`); }
      catch (e) { console.warn(e); }
    }
    if ((pick.pending_removals || []).length && (await call('POST', `/api/workspaces/${pick.id}/rotation/claim`)).granted) {
      await S.haystash.removeMembers(pick.id, JSON.stringify(pick.pending_removals));
      await call('POST', `/api/workspaces/${pick.id}/rotated`, { user_ids: pick.pending_removals });
      toast('Removed members can no longer read new work. Keys rotated.');
      work++;
    }
    if (work) { S.infos = (await call('GET', '/api/workspaces')).workspaces; spaces = await S.haystash.spaces(); }
  }
  const sp = spaces.find(s => s.space === pick.id);
  S.ws = { id: pick.id, index: sp.index, epoch: sp.epoch, info: S.infos.find(w => w.id === pick.id) || pick };
  await S.haystash.sync(S.ws.index);
  S.removed = !!(await S.haystash.rotatedTo(S.ws.index));
  resubscribe();
}

async function refresh() {
  const before = S.ws && S.ws.index;
  await loadWorkspaces();
  render(!!S.ws && S.ws.index === before);
}

function streamsInView() {
  const out = [];
  if (S.ws) { out.push(S.ws.index); const c = currentCase(); if (c) out.push(c.stream); }
  return out;
}

function resubscribe() {
  S.unsub?.();
  let queued = new Set(), timer = null;
  S.unsub = S.haystash.subscribe(streamsInView, stream => {
    queued.add(stream);
    clearTimeout(timer);
    timer = setTimeout(async () => {
      const ids = [...queued]; queued = new Set();
      try {
        for (const id of streamsInView()) if (ids.includes(null) || ids.includes(id)) await S.haystash.sync(id);
        if (S.ws && await S.haystash.rotatedTo(S.ws.index)) await loadWorkspaces();
        render();
      } catch (e) { console.warn(e); }
    }, 120);
  });
}

// =========================================================================================
// Shell

async function render() {
  if (!S.me) return;
  if (S.ws) [S.cache.cases, S.cache.members] = await Promise.all([S.haystash.list(S.ws.index, 'cases'), S.haystash.list(S.ws.index, 'members')]);
  const nav = h('nav', { 'aria-label': 'Main' }, [['cases', 'Cases'], ['team', 'Team'], ['security', 'Security']].map(([k, label]) =>
    h('button', { 'aria-current': S.view === k ? 'page' : null, onclick: () => { S.view = k; render(); } }, label)));
  const top = h('header', { class: 'topbar' },
    h('div', { class: 'brand' }, h('span', { class: 'brand-mark' }), 'Casefile'), h('span', { class: 'muted' }, '/'),
    h('span', { style: 'font-weight:600' }, S.ws ? S.ws.info.name : ''), nav, h('div', { class: 'spacer' }),
    h('div', { id: 'sync' }), h('span', { class: 'small muted' }, S.me.email),
    h('button', { class: 'btn ghost small', onclick: () => signOut() }, 'Sign out'));
  const body = S.view === 'security' ? renderSecurity() : !S.ws ? renderNoWorkspace() : S.view === 'team' ? renderTeam() : await renderCases();
  mount(app, h('div', { class: 'shell' }, top, h('main', { class: 'main', id: 'main' }, body)));
  renderSync();
}

async function renderSync() {
  const el = document.getElementById('sync');
  if (!el || !S.me) return;
  const waiting = await S.haystash.pending().catch(() => 0);
  const up = S.haystash.health.filter(x => x === true).length, n = S.haystash.nodes.length;
  const label = S.haystash.offline ? `Working offline${waiting ? `, ${waiting} change${waiting > 1 ? 's' : ''} waiting` : ''}`
    : waiting ? `${waiting} change${waiting > 1 ? 's' : ''} not yet on ${S.haystash.quorum} nodes` : `All changes saved (${up} of ${n} nodes online)`;
  mount(el, h('button', { class: 'btn ghost small sync', title: 'Click to toggle offline mode', onclick: toggleOffline },
    h('span', { class: 'dots', 'aria-hidden': 'true' }, S.haystash.health.map(x => h('span', { class: 'dot ' + (S.haystash.offline ? '' : x === true ? 'ok' : x === false ? 'down' : '') }))), label));
}

async function toggleOffline() {
  S.haystash.offline = !S.haystash.offline;
  if (!S.haystash.offline) {
    const left = await S.haystash.syncAll();
    toast(left ? `Back online; ${left} change(s) still waiting for nodes.` : 'Back online. Everything synced.');
    render();
  } else { toast('Offline mode: keep working; changes sync when you reconnect.'); renderSync(); }
}

function renderNoWorkspace() {
  const invited = S.infos.filter(w => w.my_status === 'invited');
  return h('div', { class: 'page' }, h('div', { class: 'page-inner' }, h('div', { class: 'empty' },
    h('h2', {}, invited.length ? `You’ve been added to ${invited[0].name}` : 'Create your firm’s workspace'),
    h('p', {}, invited.length ? 'An admin of that workspace needs to come online so their device can share the workspace key with you. This happens automatically.' : 'A workspace holds your cases. You’ll be its owner and can add colleagues.'),
    h('div', { style: 'display:flex;gap:8px;justify-content:center;margin-top:16px' },
      invited.length ? h('button', { class: 'btn', onclick: () => refresh() }, 'Check again') : null,
      h('button', { class: 'btn primary', onclick: createWorkspace }, 'Create a workspace')))));
}

async function createWorkspace() {
  const v = await dialog('New workspace', 'Usually your firm or team name.', { submit: 'Create workspace', fields: [{ name: 'name', label: 'Name', required: true }] });
  if (!v) return;
  try {
    const id = await S.haystash.createSpace(v.name);
    await call('POST', '/api/workspaces', { id, name: v.name });
    await loadWorkspaces(); S.view = 'cases'; render(); toast('Workspace created.');
  } catch (e) { fail(e); }
}

// =========================================================================================
// Cases

const currentCase = () => (S.cache.cases || []).find(c => c.id === S.caseId);
function memberName(key) {
  if (!key) return 'Unknown';
  if (key === S.me.sign_key) return 'You';
  const m = (S.cache.members || []).find(x => x.sign_key === key);
  return m ? (m.name || m.email) : 'Someone outside this workspace';
}

async function renderCases() {
  const all = (S.cache.cases || []).sort((a, b) => (a.status === 'closed') - (b.status === 'closed') || (b.opened || 0) - (a.opened || 0));
  const q = S.filter.toLowerCase();
  const list = all.filter(c => !q || `${c.title} ${c.client} ${c.practice}`.toLowerCase().includes(q));
  if (!S.caseId && list.length) S.caseId = list[0].id;
  const side = h('aside', { class: 'case-list', 'aria-label': 'Cases' },
    h('div', { class: 'tools' },
      h('input', { type: 'search', placeholder: 'Filter cases', value: S.filter, 'aria-label': 'Filter cases', oninput: e => { S.filter = e.target.value; render().then(() => { const i = document.querySelector('.case-list input'); i?.focus(); i?.setSelectionRange(S.filter.length, S.filter.length); }); } }),
      h('button', { class: 'btn primary', onclick: newCase, disabled: S.removed }, 'New case')),
    S.removed ? h('div', { class: 'error', style: 'margin:12px' }, 'You were removed from this workspace. You can still see what was shared before, but new work is encrypted with keys you don’t have.') : null,
    list.length ? list.map(c => h('button', { class: 'case-item', 'aria-current': c.id === S.caseId ? 'true' : null, onclick: () => openCase(c.id) },
      h('span', { class: 't' }, c.title), h('span', { class: 'm' }, `${c.client || 'No client'}, ${c.practice || 'General'}`, c.status === 'closed' ? ', closed' : '')))
      : h('div', { class: 'empty small' }, all.length ? 'No cases match.' : 'No cases yet.'));
  return h('div', { class: 'cases' }, side, h('section', { class: 'case-detail', id: 'case-detail' }, await renderCaseDetail()));
}

async function openCase(id) {
  S.caseId = id; S.lens = 'plain';
  const c = currentCase();
  if (c) await S.haystash.sync(c.stream).catch(fail);
  resubscribe();
  render();
}

async function renderCaseDetail() {
  const c = currentCase();
  if (!c) return h('div', { class: 'empty' }, h('h2', {}, 'No case selected'), h('p', {}, 'Create a case to start keeping notes and tasks for a client.'));
  const [infoList, notes, tasks] = await Promise.all(['info', 'notes', 'tasks'].map(col => S.haystash.list(c.stream, col).catch(() => [])));
  const info = infoList.find(d => d.id === 'case') || {};
  const head = h('div', { class: 'case-head' }, h('div', {}, h('h1', {}, c.title)),
    h('div', { class: 'lens', role: 'group', 'aria-label': 'View' },
      h('button', { 'aria-pressed': S.lens === 'plain' ? 'true' : 'false', onclick: () => { S.lens = 'plain'; render(); } }, 'Your view'),
      h('button', { 'aria-pressed': S.lens === 'server' ? 'true' : 'false', onclick: () => { S.lens = 'server'; render(); } }, 'What the servers see')));
  const meta = h('div', { class: 'case-meta' }, `${c.client || 'No client'}, ${c.practice || 'General'}, opened ${ago(c.opened)} `,
    h('select', { 'aria-label': 'Case status', style: 'width:auto;padding:2px 6px;margin-left:6px', onchange: e => writeTo(S.ws.index, [{ col: 'cases', doc: c.id, set: { status: e.target.value } }]) },
      h('option', { value: 'open', selected: c.status !== 'closed' }, 'Open'), h('option', { value: 'closed', selected: c.status === 'closed' }, 'Closed')));
  if (S.lens === 'server') return [head, meta, renderServerView(c)];
  return [head, meta,
    h('div', { class: 'section' }, h('header', {}, h('h2', {}, 'Summary'), h('button', { class: 'btn small', onclick: async () => {
      const v = await dialog('Edit summary', null, { fields: [{ name: 'summary', label: 'Summary', type: 'textarea', value: info.summary || '' }] });
      if (v) writeTo(c.stream, [{ col: 'info', doc: 'case', set: { summary: v.summary } }]);
    } }, 'Edit')), h('p', { style: 'white-space:pre-wrap' }, info.summary || h('span', { class: 'muted' }, 'No summary yet.'))),
    h('div', { class: 'section' },
      h('header', {}, h('h2', {}, 'Notes'), h('span', { class: 'small muted' }, `${notes.length} note${notes.length === 1 ? '' : 's'}`)),
      h('form', { class: 'composer', onsubmit: e => { e.preventDefault(); const fd = new FormData(e.target); e.target.reset(); writeTo(c.stream, [{ col: 'notes', doc: 'n' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6), set: { title: fd.get('title'), body: fd.get('body'), at: Date.now() } }]); } },
        h('input', { type: 'text', name: 'title', placeholder: 'Note title', required: true, 'aria-label': 'Note title', style: 'margin-bottom:8px' }),
        h('textarea', { name: 'body', placeholder: 'Write a note. It’s encrypted before it leaves this browser.', required: true, 'aria-label': 'Note text' }),
        h('div', { class: 'row' }, h('button', { class: 'btn primary', type: 'submit' }, 'Add note'))),
      notes.sort((a, b) => (b.at || 0) - (a.at || 0)).map(n => h('article', { class: 'note-card' }, h('h3', {}, n.title), h('p', {}, n.body),
        h('div', { class: 'by' }, `${memberName(n._by)}, ${ago(n.at)}`, h('button', { class: 'btn ghost small', onclick: () => writeTo(c.stream, [{ col: 'notes', doc: n.id, del: true }]) }, 'Delete'))))),
    h('div', { class: 'section' }, h('header', {}, h('h2', {}, 'Tasks')),
      tasks.map(t => h('label', { class: 'task' + (t.done ? ' done' : '') }, h('input', { type: 'checkbox', checked: t.done, onchange: e => writeTo(c.stream, [{ col: 'tasks', doc: t.id, set: { done: e.target.checked } }]) }), h('span', {}, t.title))),
      h('form', { class: 'inline-form', style: 'margin-top:10px', onsubmit: e => { e.preventDefault(); const t = new FormData(e.target).get('t'); e.target.reset(); if (t) writeTo(c.stream, [{ col: 'tasks', doc: 't' + Date.now().toString(36), set: { title: t, done: false } }]); } },
        h('label', { class: 'field' }, h('span', {}, 'New task'), h('input', { type: 'text', name: 't', placeholder: 'e.g. Request medical records' })),
        h('button', { class: 'btn', type: 'submit' }, 'Add task')))];
}

function renderServerView(c) {
  const box = h('div', { class: 'cipher', id: 'cipher' }, 'Fetching what a storage node holds for this case…');
  S.haystash.serverView(c.stream).then(r => mount(box, r.ops.length ? r.ops.slice(-10).reverse().map(o => h('div', { class: 'row' },
    h('div', {}, h('span', { class: 'k' }, 'kind '), o.kind, h('span', { class: 'k' }, '  signer '), o.signer),
    h('div', {}, h('span', { class: 'k' }, 'body '), o.body.slice(0, 300) + (o.body.length > 300 ? `… (${o.body.length} chars)` : '')),
    h('div', {}, h('span', { class: 'k' }, 'signature '), o.sig.slice(0, 48) + `… (Ed25519 + ML-DSA-87, ${o.sig.length} chars)`))) : 'This node has nothing for this case yet.'))
    .catch(e => mount(box, 'That node is offline right now. (' + e.message + ')'));
  return h('div', {},
    h('p', {}, 'This is exactly what a storage node holds for this case: what a hacker who breaks into a node, or a curious operator, would get.'),
    h('div', { class: 'cipher-legend' },
      h('div', { class: 'ok-note' }, h('b', {}, 'The node can see'), h('ul', {}, h('li', {}, 'A random stream id'), h('li', {}, 'When changes happened'), h('li', {}, 'Rough sizes (padded to fixed buckets)'))),
      h('div', { class: 'note' }, h('b', {}, 'The node never learns'), h('ul', {}, h('li', {}, 'That this is “' + c.title + '”'), h('li', {}, 'The client, the notes, the tasks'), h('li', {}, 'Who wrote them, or which firm this is')))),
    box);
}

async function writeTo(stream, changes) {
  try { await S.haystash.write(stream, JSON.stringify(changes)); await render(); await S.haystash.sync(stream); } catch (e) { fail(e); }
  render();
}

async function newCase() {
  const v = await dialog('New case', null, { submit: 'Create case', fields: [
    { name: 'title', label: 'Case name', required: true, placeholder: 'e.g. Estate of Jane Doe' }, { name: 'client', label: 'Client', required: true },
    { name: 'practice', label: 'Practice area', type: 'select', value: 'General', options: ['General', 'Employment', 'Family', 'Immigration', 'Probate', 'Corporate'].map(x => [x, x]) },
    { name: 'summary', label: 'Summary', type: 'textarea' }] });
  if (!v) return;
  try {
    const id = 'c' + Date.now().toString(36);
    const stream = await S.haystash.createChild(S.ws.index, 'cases', id, JSON.stringify({ title: v.title, client: v.client, practice: v.practice, status: 'open', opened: Date.now() }));
    await S.haystash.write(stream, JSON.stringify([{ col: 'info', doc: 'case', set: { title: v.title, client: v.client, summary: v.summary || '' } }]));
    await S.haystash.sync(stream);
    S.caseId = id; resubscribe(); render(); toast('Case created and encrypted.');
  } catch (e) { fail(e); }
}

// =========================================================================================
// Team

function renderTeam() {
  const ws = S.ws, manage = ws.info.role === 'owner' || ws.info.role === 'admin';
  const pill = m => m.status === 'active' ? h('span', { class: 'pill good' }, 'Has access') : m.status === 'invited' ? h('span', { class: 'pill warn' }, 'Waiting for key')
    : m.rotation_pending ? h('span', { class: 'pill bad' }, 'Removed, keys rotating') : h('span', { class: 'pill' }, 'Removed');
  const removed = ws.info.members.filter(m => m.status === 'removed' && !m.rotation_pending);
  return h('div', { class: 'page' }, h('div', { class: 'page-inner' },
    h('h1', { style: 'margin-bottom:6px' }, ws.info.name),
    h('p', { class: 'muted' }, `Epoch ${ws.epoch} of the workspace key. Each time someone is removed, every key they knew is replaced.`),
    h('div', { class: 'panel' }, h('h2', {}, 'Members'),
      h('p', { class: 'lede' }, 'Casefile manages who belongs here. Access itself comes from keys that members’ devices share with each other, after checking each person’s keys against a public, witnessed log.'),
      h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Person'), h('th', {}, 'Role'), h('th', {}, 'Access'), h('th', {}))),
        h('tbody', {}, ws.info.members.filter(m => m.status !== 'removed' || m.rotation_pending).map(m => h('tr', {},
          h('td', {}, h('div', {}, m.name || m.email), h('div', { class: 'small muted' }, m.email)), h('td', {}, m.role), h('td', {}, pill(m)),
          h('td', { style: 'text-align:right' }, manage && m.user_id !== S.me.id && m.status !== 'removed' ? h('button', { class: 'btn danger small', onclick: () => removeMember(m) }, 'Remove') : null))))),
      removed.length ? h('p', { class: 'small muted', style: 'margin-top:10px' }, `Former members: ${removed.map(m => m.name || m.email).join(', ')}`) : null),
    manage ? h('div', { class: 'panel' }, h('h2', {}, 'Add a colleague'),
      h('p', { class: 'lede' }, 'They need a Casefile account. Your browser seals the workspace key to their public key (post-quantum hybrid); only their devices can open it.'),
      h('form', { class: 'inline-form', onsubmit: async e => {
        e.preventDefault(); const fd = new FormData(e.target);
        try {
          const info = await call('POST', `/api/workspaces/${ws.id}/members`, { email: fd.get('email'), role: fd.get('role') });
          const m = info.members.find(x => x.email === String(fd.get('email')).trim().toLowerCase());
          await S.haystash.addMember(ws.id, m.email, m.role);
          await call('POST', `/api/workspaces/${ws.id}/members/${m.user_id}/shared`);
          await loadWorkspaces(); render(); toast(`${m.name || m.email} can now open this workspace.`);
        } catch (x) { fail(x); }
      } },
      h('label', { class: 'field' }, h('span', {}, 'Email'), h('input', { type: 'email', name: 'email', required: true })),
      h('label', { class: 'field', style: 'max-width:160px' }, h('span', {}, 'Role'), h('select', { name: 'role' }, h('option', { value: 'member' }, 'Member'), h('option', { value: 'admin' }, 'Admin'))),
      h('button', { class: 'btn primary', type: 'submit' }, 'Add'))) : null));
}

async function removeMember(m) {
  const ok = await dialog(`Remove ${m.name || m.email}?`, h('div', {},
    h('p', {}, 'They lose access to everything written from now on. Your browser will create new keys for the workspace and every case, and send them to the remaining members.'),
    h('p', { class: 'small muted' }, 'Anything they already downloaded can’t be taken back. That’s true of every system; this one is just honest about it.')), { submit: 'Remove and rotate keys', danger: true });
  if (!ok) return;
  try { toast('Rotating keys…'); await call('DELETE', `/api/workspaces/${S.ws.id}/members/${m.user_id}`); await loadWorkspaces(); render(); } catch (e) { fail(e); }
}

// =========================================================================================
// Security: devices, approvals, passkey, support access, verified access log

async function replaceRecoveryCode() {
  const v = await dialog('Create a new recovery code?', h('div', {},
    h('p', {}, 'Your current recovery code will stop working, here and on the storage nodes. Your devices stay signed in.'),
    h('p', { class: 'small muted' }, 'Enter your password: it also protects the new code’s way into your files if Casefile is ever unreachable.')),
  { submit: 'Create new code', fields: [{ name: 'password', label: 'Password', type: 'password', required: true }] });
  if (!v) return;
  try {
    toast('Creating a new recovery code…');
    const r = await S.haystash.replaceRecoveryCode(v.password);
    mount(document.getElementById('recovery-panel'), [
      h('h2', {}, 'Save your new recovery code'),
      h('p', {}, 'Your old code no longer works. If you lose every device you use Casefile on, this code is the way back into your files.'),
      h('div', { class: 'codebox', id: 'new-recovery-code' }, r.recovery_code),
      r.old_escape_removed ? null : h('p', { class: 'small muted' }, 'An older copy of your keys may still be on the storage nodes. It opens only with your old code together with your password.'),
      h('label', { style: 'display:flex;gap:8px;align-items:center;margin:14px 0' }, h('input', { type: 'checkbox', style: 'width:auto', onchange: e => { document.getElementById('recovery-done').disabled = !e.target.checked; } }), 'I’ve stored my new recovery code somewhere safe'),
      h('button', { class: 'btn primary', id: 'recovery-done', disabled: true, onclick: () => render() }, 'Done')]);
  } catch (e) { fail(e); }
}

function renderSecurity() {
  const page = h('div', { class: 'page' }, h('div', { class: 'page-inner' }, h('p', { class: 'muted' }, 'Loading…')));
  (async () => {
    try {
      const [me, pend, grants] = await Promise.all([call('GET', '/gate/v1/me'), call('GET', '/gate/v1/pending'), call('GET', '/gate/v1/grants')]);
      let log, logErr;
      try { log = await S.haystash.accessLog(); } catch (e) { logErr = e.message; }
      const cases = S.cache.cases || [];
      const passkey = await devices.hasPasskey(S.me.email);
      mount(page.firstChild, [
        h('h1', { style: 'margin-bottom:6px' }, 'Security'),
        h('p', { class: 'muted' }, 'Who and what can reach your files, and proof of every time they did.'),
        pend.pending.length ? h('div', { class: 'panel', style: 'border-color:var(--brass)' }, h('h2', {}, 'A new device wants access'),
          pend.pending.map(p => h('form', { class: 'inline-form', style: 'margin-top:10px', onsubmit: async e => {
            e.preventDefault();
            try { await S.haystash.approveDevice(p.id, new FormData(e.target).get('code')); toast('Device approved.'); render(); } catch (x) { fail(x); }
          } }, h('div', { style: 'flex:1' }, h('b', {}, p.name), h('div', { class: 'small muted' }, `Asked ${ago(p.created)}. Type the code shown on that device.`)),
          h('label', { class: 'field', style: 'max-width:300px' }, h('span', {}, 'Code'), h('input', { type: 'text', name: 'code', required: true, class: 'mono', autocomplete: 'off', placeholder: 'XXXX-XXXX-XXXX-XXXX-XXXX-XXXX' })),
          h('button', { class: 'btn primary', type: 'submit' }, 'Approve')))) : null,
        h('div', { class: 'panel' }, h('h2', {}, 'Your devices'), h('p', { class: 'lede' }, 'Each device holds half of your key. Removing a device makes its half useless.'),
          h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Device'), h('th', {}, 'Added'), h('th', {}, 'Last unlock'), h('th', {}))),
            h('tbody', {}, me.devices.map(d => h('tr', {},
              h('td', {}, d.name, d.id === S.me.device ? h('span', { class: 'pill good', style: 'margin-left:8px' }, 'This browser') : null, d.status !== 'active' ? h('span', { class: 'pill bad', style: 'margin-left:8px' }, d.status) : null),
              h('td', {}, ago(d.created)), h('td', {}, ago(d.last_unlock)),
              h('td', { style: 'text-align:right' }, d.status === 'active' && d.id !== S.me.device ? h('button', { class: 'btn danger small', onclick: async () => { try { await call('DELETE', `/gate/v1/devices/${d.id}`); toast('Device removed.'); render(); } catch (e) { fail(e); } } }, 'Remove') : null)))))),
        h('div', { class: 'panel' }, h('h2', {}, 'Protect this browser with a passkey'),
          h('p', { class: 'lede' }, 'This browser’s half of your key is already encrypted with a key the browser won’t let any script read. A passkey adds one more lock: unlocking will also need your fingerprint, face or security key.'),
          passkey ? h('span', { class: 'pill good', id: 'passkey-on' }, 'Passkey required on this browser')
            : h('button', { class: 'btn', id: 'passkey-add', onclick: async () => {
              try { const creds = await devices.get(S.me.email); await devices.addPasskey(S.me.email, creds); toast('This browser now needs your passkey to unlock.'); render(); } catch (x) { fail(x); }
            } }, 'Require a passkey')),
        h('div', { class: 'panel' }, h('h2', {}, 'Support access'),
          h('p', { class: 'lede' }, 'Casefile support can’t open your cases. If you need help with one, give support time-limited access to that case only. Every time they open it, it shows up in your log below.'),
          cases.length ? h('form', { class: 'inline-form', onsubmit: async e => {
            e.preventDefault(); const fd = new FormData(e.target); const c = cases.find(x => x.id === fd.get('case'));
            try { await S.haystash.grant('support', c.stream, c.title, Number(fd.get('minutes'))); toast(`Support can open “${c.title}” until the grant expires.`); render(); } catch (x) { fail(x); }
          } },
          h('label', { class: 'field' }, h('span', {}, 'Case'), h('select', { name: 'case' }, cases.map(c => h('option', { value: c.id }, c.title)))),
          h('label', { class: 'field', style: 'max-width:160px' }, h('span', {}, 'For'), h('select', { name: 'minutes' }, h('option', { value: '30' }, '30 minutes'), h('option', { value: '240' }, '4 hours'), h('option', { value: '1440' }, '1 day'))),
          h('button', { class: 'btn primary', type: 'submit' }, 'Grant access')) : h('p', { class: 'small muted' }, 'No cases to share.'),
          grants.grants.length ? h('table', { style: 'margin-top:14px' }, h('tbody', {}, grants.grants.map(g => h('tr', {},
            h('td', {}, g.label), h('td', {}, g.state === 'active' ? h('span', { class: 'pill warn' }, 'Active until ' + when(g.expires)) : h('span', { class: 'pill' }, g.state)),
            h('td', {}, `opened ${g.uses} time${g.uses === 1 ? '' : 's'}`),
            h('td', { style: 'text-align:right' }, g.state === 'active' ? h('button', { class: 'btn danger small', onclick: async () => { try { await call('DELETE', `/gate/v1/grants/${g.id}`); toast('Support access revoked.'); render(); } catch (e) { fail(e); } } }, 'Revoke') : null))))) : null),
        h('div', { class: 'panel' },
          h('div', { style: 'display:flex;justify-content:space-between;align-items:baseline' }, h('h2', {}, 'Access log'),
            log ? h('span', { class: 'verified', id: 'log-verified' }, '✓ Verified: complete and unaltered') : h('span', { class: 'verified bad' }, '✕ ' + logErr)),
          h('p', { class: 'lede' }, 'Every unlock, new device, refusal and support access. Your browser re-checks the hash chain and Casefile’s signature, so history can’t be quietly edited or deleted.'),
          h('div', { class: 'log' }, (log || []).slice().reverse().map(e => h('div', { class: 'ev' }, h('span', { class: 'muted small' }, when(e.at)),
            h('span', {}, KIND_LABELS[e.kind] || e.kind, describe(e) ? h('span', { class: 'muted' }, ', ' + describe(e)) : null),
            e.risk === 'high' ? h('span', { class: 'pill bad' }, 'high risk') : e.risk === 'medium' ? h('span', { class: 'pill warn' }, 'review') : h('span'))))),
        h('div', { class: 'panel', id: 'recovery-panel' }, h('h2', {}, 'Recovery'),
          h('p', { class: 'lede' }, 'Your recovery code plus Casefile’s gate key can enroll a new device if you lose all of yours. Your recovery code plus your password also open your files straight from the storage nodes if Casefile is ever unreachable. Neither works alone.'),
          h('p', { class: 'small muted' }, 'Lost your recovery code, or think someone saw it? Replace it now, while you still have this device. Without a device or the code, nobody can get your files back, not even Casefile.'),
          h('button', { class: 'btn', id: 'recovery-replace', onclick: () => replaceRecoveryCode() }, 'Create a new recovery code'))]);
    } catch (e) { fail(e); }
  })();
  return page;
}

main();

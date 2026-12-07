// Casefile platform console: how the company running Casefile manages users, devices,
// workspaces and security without ever being able to read customer data.

// The console only talks to the platform's own API (it never handles customer keys or data).
const api = {
  adminToken: null,
  async call(method, path, body) {
    const headers = { 'content-type': 'application/json' };
    if (this.adminToken) headers['x-admin-token'] = this.adminToken;
    const r = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || `Request failed (${r.status})`);
    return data;
  },
  gate(method, path, body) { return this.call(method, '/gate/v1' + path, body); },
};
import { h, mount, toast, ago, when, dialog, KIND_LABELS, describe } from './ui.js';

const app = document.getElementById('app');
const S = { view: 'users', userId: null, q: '', elevated: false, support: null, breach: null, search: null, demo: false };

// A signed claim with its (long, post-quantum) signature shortened for display.
const short = c => ({ ...c, sig: c.sig.slice(0, 40) + `… (${c.sig.length} chars)` });
function fail(e) { console.error(e); toast(e.message || String(e), true); }

async function main() {
  const cfg = await api.call('GET', '/api/config').catch(() => ({}));
  S.demo = !!cfg.demo;
  api.adminToken = localStorage.getItem('cf.admin') || null;
  if (!api.adminToken && S.demo) {
    const d = await api.call('GET', '/api/dev/admin').catch(() => null);
    if (d && d.admin_token) api.adminToken = d.admin_token;
  }
  if (!api.adminToken) return renderLogin();
  try { await api.gate('GET', '/admin/overview'); } catch { return renderLogin('That admin token wasn’t accepted.'); }
  render();
}

function renderLogin(err) {
  mount(app, h('div', { class: 'page' }, h('div', { class: 'page-inner', style: 'max-width:420px;margin:80px auto' },
    h('div', { class: 'brand', style: 'margin-bottom:24px' }, h('span', { class: 'brand-mark' }), 'Casefile platform console'),
    err ? h('div', { class: 'error' }, err) : null,
    h('form', { onsubmit: e => { e.preventDefault(); const t = new FormData(e.target).get('t'); localStorage.setItem('cf.admin', t); api.adminToken = t; main(); } },
      h('label', { class: 'field' }, h('span', {}, 'Admin token'), h('input', { type: 'password', name: 't', required: true })),
      h('button', { class: 'btn primary' }, 'Open console')))));
}

const VIEWS = [['users', 'Users'], ['workspaces', 'Workspaces'], ['events', 'Security events'], ['support', 'Support access'], ['policy', 'Policies'], ['transparency', 'Key transparency'], ['network', 'Network & breach test']];

function render() {
  const top = h('header', { class: 'topbar' },
    h('div', { class: 'brand' }, h('span', { class: 'brand-mark' }), 'Casefile'), h('span', { class: 'muted' }, 'Platform console'),
    h('nav', { 'aria-label': 'Console' }, VIEWS.map(([k, l]) => h('button', { 'aria-current': S.view === k ? 'page' : null, onclick: () => { S.view = k; render(); } }, l))),
    h('div', { class: 'spacer' }),
    h('a', { href: '/casefile/', class: 'small' }, 'Open the user app'));
  const page = h('div', { class: 'page' }, h('div', { class: 'page-inner', style: 'max-width:1100px' }, h('p', { class: 'muted' }, 'Loading…')));
  mount(app, h('div', { class: 'shell' }, top, h('main', { class: 'main' }, page)));
  const inner = page.firstChild;
  const fn = { users: viewUsers, workspaces: viewWorkspaces, events: viewEvents, support: viewSupport, policy: viewPolicy, transparency: viewTransparency, network: viewNetwork }[S.view];
  fn(inner).catch(fail);
}

function limitsPanel() {
  return h('div', { class: 'panel' },
    h('div', { class: 'grid2' },
      h('div', {}, h('h3', {}, 'What you can do here'), h('ul', { class: 'small' },
        h('li', {}, 'Invite, suspend, reactivate and delete accounts'), h('li', {}, 'Revoke devices and end sessions'), h('li', {}, 'Manage workspace membership and roles'),
        h('li', {}, 'Set security policy and review risk events'), h('li', {}, 'Open data a customer explicitly granted to support'))),
      h('div', {}, h('h3', {}, 'What nobody here can do'), h('ul', { class: 'small' },
        h('li', {}, 'Read any case, note or client detail'), h('li', {}, 'Add a device to someone’s account'), h('li', {}, 'Recover someone’s files without their recovery code'),
        h('li', {}, 'Quietly edit a user’s access log (it’s hash-chained and checked by their browser)')))));
}

// ---- Users -------------------------------------------------------------------------------------

async function viewUsers(root) {
  const [ov, { users }] = await Promise.all([api.gate('GET', '/admin/overview'), api.gate('GET', '/admin/users?q=' + encodeURIComponent(S.q))]);
  const stat = (n, label) => h('div', {}, h('div', { style: 'font-size:22px;font-weight:600' }, n), h('div', { class: 'small muted' }, label));
  const statusPill = s => h('span', { class: 'pill ' + (s === 'active' ? 'good' : s === 'suspended' || s === 'deleted' ? 'bad' : 'warn') }, s);
  mount(root, [
    h('h1', { style: 'margin-bottom:16px' }, 'Users'),
    h('div', { class: 'panel', style: 'display:flex;gap:40px;flex-wrap:wrap' },
      stat(ov.active_users, 'active accounts'), stat(ov.suspended_users, 'suspended'), stat(ov.devices, 'enrolled devices'),
      stat(ov.unlocks_24h, 'unlocks in 24 h'), stat(ov.risk_events_24h, 'risk events in 24 h'), stat(ov.active_grants, 'active support grants')),
    limitsPanel(),
    h('div', { class: 'panel' },
      h('div', { class: 'inline-form', style: 'margin-bottom:12px' },
        h('label', { class: 'field' }, h('span', {}, 'Search'), h('input', { type: 'search', value: S.q, placeholder: 'Name or email', onchange: e => { S.q = e.target.value; render(); } })),
        h('button', { class: 'btn', onclick: invite }, 'Invite someone')),
      h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Person'), h('th', {}, 'Status'), h('th', {}, 'Devices'), h('th', {}, 'Last seen'), h('th', {}, 'Risk (7 days)'))),
        h('tbody', {}, users.map(u => h('tr', { style: 'cursor:pointer', onclick: () => { S.userId = u.id; render(); } },
          h('td', {}, h('b', {}, u.name), h('div', { class: 'small muted' }, u.email)), h('td', {}, statusPill(u.status)), h('td', {}, u.devices),
          h('td', {}, ago(u.last_seen)), h('td', {}, u.risk_7d ? h('span', { class: 'pill warn' }, u.risk_7d) : '0')))))),
    S.userId ? await userDetail(S.userId) : null,
  ]);
  if (S.userId) document.getElementById('user-detail')?.scrollIntoView({ behavior: 'smooth' });
}

async function userDetail(id) {
  const u = await api.gate('GET', `/admin/users/${id}`);
  const act = (label, fn, cls = 'btn') => h('button', { class: cls, onclick: async () => { try { await fn(); render(); } catch (e) { fail(e); } } }, label);
  return h('div', { class: 'panel', id: 'user-detail' },
    h('div', { style: 'display:flex;justify-content:space-between;align-items:baseline;gap:12px;flex-wrap:wrap' },
      h('div', {}, h('h2', {}, u.name), h('div', { class: 'muted small' }, `${u.email}, joined ${ago(u.created)}, ${u.sessions} active session${u.sessions === 1 ? '' : 's'}`)),
      h('div', { style: 'display:flex;gap:8px;flex-wrap:wrap' },
        u.status === 'active' ? act('Suspend', async () => { await api.gate('POST', `/admin/users/${id}/suspend`); toast('Suspended. Their devices can’t unlock.'); }, 'btn danger') : null,
        u.status === 'suspended' ? act('Reactivate', async () => { await api.gate('POST', `/admin/users/${id}/reactivate`); toast('Reactivated.'); }) : null,
        u.status !== 'deleted' ? act('Sign out everywhere', async () => { const r = await api.gate('POST', `/admin/users/${id}/signout`); toast(`Ended ${r.sessions_ended} session${r.sessions_ended === 1 ? '' : 's'}.`); }) : null,
        u.status !== 'deleted' ? act('Delete account', async () => {
          const ok = await dialog(`Delete ${u.name}’s account?`, h('div', {},
            h('p', {}, 'This destroys the platform’s half of every key they have. No device or recovery code can unlock their data again, on any node, ever.'),
            h('p', { class: 'small muted' }, 'They’re also removed from their workspaces; the remaining members’ devices rotate keys automatically.')), { submit: 'Delete and destroy keys', danger: true });
          if (!ok) return;
          await api.gate('DELETE', `/admin/users/${id}`);
          await api.call('POST', `/api/admin/users/${id}/offboard`);
          toast('Account deleted. Their keys are gone.');
        }, 'btn danger') : null)),
    h('div', { class: 'grid2', style: 'margin-top:16px' },
      h('div', {}, h('h3', {}, 'Devices'),
        u.devices.length ? h('table', {}, h('tbody', {}, u.devices.map(d => h('tr', {},
          h('td', {}, d.name, h('div', { class: 'small muted' }, `added ${ago(d.created)}, last unlock ${ago(d.last_unlock)}`)),
          h('td', {}, d.status === 'active' ? h('span', { class: 'pill good' }, 'active') : h('span', { class: 'pill bad' }, d.status)),
          h('td', { style: 'text-align:right' }, d.status === 'active' ? act('Revoke', async () => { await api.gate('POST', `/admin/devices/${d.id}/revoke`); toast('Device revoked. It can no longer unlock.'); }, 'btn danger small') : null)))))
          : h('p', { class: 'small muted' }, 'No devices.'),
        h('h3', { style: 'margin-top:16px' }, 'Support grants'),
        u.grants.length ? h('ul', { class: 'small' }, u.grants.map(g => h('li', {}, `“${g.label}”, ${g.state}, opened ${g.uses}×`))) : h('p', { class: 'small muted' }, 'None.')),
      h('div', {}, h('h3', {}, 'Access log'), h('div', { class: 'log' }, u.events.slice().reverse().map(e => h('div', { class: 'ev', style: 'grid-template-columns:120px 1fr auto' },
        h('span', { class: 'muted small' }, when(e.at)), h('span', { class: 'small' }, KIND_LABELS[e.kind] || e.kind, describe(e) ? h('span', { class: 'muted' }, ', ' + describe(e)) : null),
        e.risk === 'high' ? h('span', { class: 'pill bad' }, 'high') : e.risk === 'medium' ? h('span', { class: 'pill warn' }, 'medium') : h('span')))))));
}

async function invite() {
  const v = await dialog('Invite someone', 'They’ll use this code when creating their account if the platform is invite-only.', { submit: 'Create invite', fields: [{ name: 'name', label: 'Name', required: true }, { name: 'email', label: 'Email', type: 'email', required: true }] });
  if (!v) return;
  try {
    const r = await api.gate('POST', '/admin/invites', v);
    await dialog('Invite created', h('div', {}, h('p', {}, `Send this code to ${r.email}:`), h('div', { class: 'codebox' }, r.code)), { submit: 'Done' });
  } catch (e) { fail(e); }
}

// ---- Workspaces -----------------------------------------------------------------------------

async function viewWorkspaces(root) {
  const { workspaces } = await api.call('GET', '/api/admin/workspaces');
  const pill = m => m.status === 'active' ? h('span', { class: 'pill good' }, 'has access') : m.status === 'invited' ? h('span', { class: 'pill warn' }, 'waiting for key from a workspace admin')
    : m.rotation_pending ? h('span', { class: 'pill bad' }, 'removed, key rotation pending') : h('span', { class: 'pill' }, 'removed');
  mount(root, [
    h('h1', { style: 'margin-bottom:6px' }, 'Workspaces'),
    h('p', { class: 'muted', style: 'max-width:70ch' }, 'You decide who belongs to which workspace. Keys follow automatically: when you add someone, a workspace admin’s device shares the key with them; when you remove someone, it rotates every key they knew. You never touch a key.'),
    workspaces.length ? workspaces.map(w => h('div', { class: 'panel' },
      h('div', { style: 'display:flex;justify-content:space-between;align-items:baseline' }, h('h2', {}, w.name), h('span', { class: 'small muted' }, `created ${ago(w.created)}`)),
      h('table', { style: 'margin-top:10px' }, h('thead', {}, h('tr', {}, h('th', {}, 'Member'), h('th', {}, 'Role'), h('th', {}, 'Access'), h('th', {}))),
        h('tbody', {}, w.members.filter(m => m.status !== 'removed' || m.rotation_pending).map(m => h('tr', {},
          h('td', {}, h('b', {}, m.name || m.email), h('div', { class: 'small muted' }, m.email)),
          h('td', {}, h('select', { style: 'width:auto', disabled: m.status === 'removed', onchange: async e => { try { await api.call('POST', `/api/admin/workspaces/${w.id}/members/${m.user_id}/role`, { role: e.target.value }); toast('Role updated.'); } catch (x) { fail(x); render(); } } },
            ['owner', 'admin', 'member'].map(r => h('option', { value: r, selected: m.role === r }, r)))),
          h('td', {}, pill(m)),
          h('td', { style: 'text-align:right' }, m.status !== 'removed' ? h('button', { class: 'btn danger small', onclick: async () => {
            try { await api.call('DELETE', `/api/admin/workspaces/${w.id}/members/${m.user_id}`); toast('Removed. Keys rotate the next time a workspace owner or admin is online.'); render(); } catch (x) { fail(x); }
          } }, 'Remove') : null))))),
      h('form', { class: 'inline-form', style: 'margin-top:12px', onsubmit: async e => {
        e.preventDefault(); const fd = new FormData(e.target);
        try { await api.call('POST', `/api/admin/workspaces/${w.id}/members`, { email: fd.get('email'), role: fd.get('role') }); toast('Added. They get access once a workspace admin’s device shares the key.'); render(); } catch (x) { fail(x); }
      } },
      h('label', { class: 'field' }, h('span', {}, 'Add by email'), h('input', { type: 'email', name: 'email', required: true })),
      h('label', { class: 'field', style: 'max-width:140px' }, h('span', {}, 'Role'), h('select', { name: 'role' }, h('option', { value: 'member' }, 'member'), h('option', { value: 'admin' }, 'admin'))),
      h('button', { class: 'btn', type: 'submit' }, 'Add member')))) : h('div', { class: 'empty' }, 'No workspaces yet.'),
  ]);
}

// ---- Events -------------------------------------------------------------------------------------

async function viewEvents(root) {
  const { events } = await api.gate('GET', `/admin/events?limit=300${S.elevated ? '&risk=elevated' : ''}`);
  mount(root, [
    h('h1', { style: 'margin-bottom:6px' }, 'Security events'),
    h('p', { class: 'muted' }, 'Risk signals come from behavior (devices, unlock attempts, recoveries), never from customer data, which you can’t see.'),
    h('label', { style: 'display:flex;gap:8px;align-items:center;margin:12px 0' }, h('input', { type: 'checkbox', style: 'width:auto', checked: S.elevated, onchange: e => { S.elevated = e.target.checked; render(); } }), 'Only medium and high risk'),
    h('div', { class: 'panel' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'When'), h('th', {}, 'Who'), h('th', {}, 'What'), h('th', {}, 'Risk'))),
      h('tbody', {}, events.map(e => h('tr', {},
        h('td', { class: 'small muted' }, when(e.at)), h('td', { class: 'small' }, e.email || e.user),
        h('td', {}, KIND_LABELS[e.kind] || e.kind, describe(e) ? h('div', { class: 'small muted' }, describe(e)) : null),
        h('td', {}, e.risk === 'high' ? h('span', { class: 'pill bad' }, 'high') : e.risk === 'medium' ? h('span', { class: 'pill warn' }, 'medium') : h('span', { class: 'pill' }, e.risk))))))),
  ]);
}

// ---- Support ---------------------------------------------------------------------------------------

async function viewSupport(root) {
  const { grants } = await api.gate('GET', '/admin/grants');
  mount(root, [
    h('h1', { style: 'margin-bottom:6px' }, 'Support access'),
    h('p', { class: 'muted', style: 'max-width:70ch' }, 'Customers can give support time-limited access to a single case from their Security page. Only then can the support service decrypt it, and every opening is written to that customer’s access log.'),
    h('div', { class: 'panel' }, grants.length ? h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Customer'), h('th', {}, 'Case'), h('th', {}, 'Status'), h('th', {}, 'Opened'), h('th', {}))),
      h('tbody', {}, grants.map(g => h('tr', {},
        h('td', {}, g.user_name, h('div', { class: 'small muted' }, g.user_email)), h('td', {}, g.label),
        h('td', {}, g.state === 'active' ? h('span', { class: 'pill warn' }, 'active until ' + when(g.expires)) : h('span', { class: 'pill' }, g.state)),
        h('td', {}, g.uses + '×'),
        h('td', { style: 'text-align:right' }, g.state === 'active' ? h('button', { class: 'btn small', onclick: () => openGrant(g.id) }, 'Open case') : null)))))
      : h('p', { class: 'muted' }, 'No customer has granted support access yet. Ask them to use “Support access” on their Security page.')),
    S.support ? supportCase(S.support) : null,
  ]);
}

async function openGrant(id) {
  try { S.support = await api.call('GET', `/api/admin/support/${id}`); render(); } catch (e) { S.support = null; fail(e); render(); }
}

function supportCase(d) {
  const info = (d.data.info || [])[0] || {};
  const notes = d.data.notes || [];
  const tasks = d.data.tasks || [];
  return h('div', { class: 'panel', style: 'border-color:var(--brass)' },
    h('div', { class: 'note', style: 'margin-bottom:14px' }, `Opened with ${d.user.name}’s consent. This view was recorded in their access log. Access ends ${when(d.expires)}.`),
    h('h2', {}, info.title || d.label), h('p', { class: 'muted' }, info.client || ''), h('p', {}, info.summary || ''),
    h('h3', { style: 'margin-top:12px' }, 'Notes'), notes.map(n => h('div', { class: 'note-card' }, h('b', {}, n.title), h('p', {}, n.body))),
    h('h3', { style: 'margin-top:12px' }, 'Tasks'), h('ul', {}, tasks.map(t => h('li', {}, (t.done ? '✓ ' : '') + t.title))),
    h('button', { class: 'btn', onclick: () => { S.support = null; render(); } }, 'Close'));
}

// ---- Policy -------------------------------------------------------------------------------------

async function viewPolicy(root) {
  const p = await api.gate('GET', '/admin/policy');
  const num = (name, label, hint) => h('label', { class: 'field' }, h('span', {}, label), h('input', { type: 'number', name, value: p[name], min: 0 }), hint ? h('div', { class: 'small muted', style: 'margin-top:4px' }, hint) : null);
  mount(root, [
    h('h1', { style: 'margin-bottom:6px' }, 'Policies'),
    h('p', { class: 'muted' }, 'Enforced by the Key Gate every time a device asks to unlock.'),
    h('form', { class: 'panel', style: 'max-width:560px', onsubmit: async e => {
      e.preventDefault(); const fd = new FormData(e.target);
      const body = { offline_grace_minutes: +fd.get('offline_grace_minutes'), max_unlocks_per_minute: +fd.get('max_unlocks_per_minute'), max_recoveries_per_day: +fd.get('max_recoveries_per_day'),
        session_hours: +fd.get('session_hours'), lock_after_failed_logins: +fd.get('lock_after_failed_logins'), invite_only: fd.get('invite_only') === 'on', allow_escape_hatch: fd.get('allow_escape_hatch') === 'on' };
      try { await api.gate('PUT', '/admin/policy', body); toast('Policy saved.'); } catch (x) { fail(x); }
    } },
    num('offline_grace_minutes', 'Offline grace (minutes)', 'How long a device may keep working without checking in. 0 means devices must reach the gate to unlock.'),
    num('max_unlocks_per_minute', 'Max unlocks per user per minute'),
    num('max_recoveries_per_day', 'Max recovery attempts per user per day'),
    num('session_hours', 'Session length (hours)'),
    num('lock_after_failed_logins', 'Lock sign-in after this many wrong passwords'),
    h('label', { style: 'display:flex;gap:8px;align-items:center;margin:8px 0' }, h('input', { type: 'checkbox', name: 'invite_only', style: 'width:auto', checked: p.invite_only }), 'Invite-only sign-ups'),
    h('label', { style: 'display:flex;gap:8px;align-items:flex-start;margin:8px 0 16px' }, h('input', { type: 'checkbox', name: 'allow_escape_hatch', style: 'width:auto;margin-top:4px', checked: p.allow_escape_hatch }),
      h('span', {}, 'Let new users keep a platform-independent way in', h('span', { class: 'small muted', style: 'display:block' }, 'Recovery code plus password unlock their data straight from the storage nodes if Casefile is ever unreachable. Recommended.'))),
    h('button', { class: 'btn primary', type: 'submit' }, 'Save policy')),
  ]);
}

// ---- Key transparency ------------------------------------------------------------------------

async function viewTransparency(root) {
  const claim = await api.gate('GET', '/kt/sth');
  const head = c => JSON.parse(atob(c.body.replace(/-/g, '+').replace(/_/g, '/')));
  const sth = { ...head(claim), log: claim.signer };
  const cfg = await api.call('GET', '/api/config');
  const witnesses = (await Promise.all(cfg.registry.nodes.map(n => fetch(`${n.url}/v1/witness/${sth.log}`).then(r => r.json()).catch(() => null))))
    .map(w => w && w.sth ? { ...w, sth: head(w.sth) } : w);
  mount(root, [
    h('h1', { style: 'margin-bottom:6px' }, 'Key transparency'),
    h('p', { class: 'muted', style: 'max-width:72ch' }, 'Every user’s public keys go into an append-only log. Users’ apps check that the keys they’re given are in it, and independent storage nodes act as witnesses that refuse to sign a log that rewrites history. So not even Casefile can quietly swap someone’s key to read what others share with them.'),
    h('div', { class: 'panel' },
      h('h2', {}, 'Signed tree head'),
      h('table', {}, h('tbody', {},
        h('tr', {}, h('td', {}, 'Entries'), h('td', { id: 'kt-size' }, sth.size)),
        h('tr', {}, h('td', {}, 'Root'), h('td', { class: 'mono' }, sth.root)),
        h('tr', {}, h('td', {}, 'Signed'), h('td', {}, when(sth.at) + ' with a hybrid Ed25519 + ML-DSA-87 key'))))),
    h('div', { class: 'panel' },
      h('h2', {}, 'Witnesses'),
      h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Node'), h('th', {}, 'Has seen'), h('th', {}, 'Agrees'))),
        h('tbody', {}, witnesses.map((w, i) => h('tr', {},
          h('td', {}, `node-${i + 1}`),
          h('td', {}, w && w.sth ? `${w.sth.size} entries` : 'nothing yet'),
          h('td', {}, w && w.fork ? h('span', { class: 'pill bad' }, 'caught a fork') : w && w.sth && w.sth.root === sth.root ? h('span', { class: 'pill good' }, 'same log') : w && w.sth ? h('span', { class: 'pill warn' }, 'older head (consistent)') : h('span', { class: 'pill' }, '–'))))))),
  ]);
}

// ---- Network & breach simulation ------------------------------------------------------------------

async function viewNetwork(root) {
  if (!S.demo) { mount(root, h('div', { class: 'empty' }, 'Network controls are available in the local demo only.')); return; }
  const [{ nodes, quorum, replicas, hosted }, audits] = await Promise.all([api.call('GET', '/api/dev/nodes'), api.call('GET', '/api/dev/audits')]);
  const up = nodes.filter(n => n.online).length;
  const repOf = i => { const id = audits.node_ids && audits.node_ids[i]; return id && audits.nodes[id]; };
  mount(root, [
    h('h1', { style: 'margin-bottom:6px' }, 'Network & breach test'),
    h('p', { class: 'muted', style: 'max-width:72ch' }, `${nodes.length} independent storage nodes. Each piece of data lives on ${replicas} of them, chosen by a placement rule nobody can steer, and counts as saved once ${quorum} confirm with a signed receipt. ${hosted ? 'These are real, independently operated servers: Casefile can watch and audit them, but has no way to crash, edit or read them.' : 'Crash nodes and the app keeps working; restart them and they catch up from their peers.'}`),
    h('div', { class: up >= quorum ? 'ok-note' : 'error', style: 'margin:12px 0' }, up >= quorum ? `${up} of ${nodes.length} nodes online: writes and reads work.` : `Only ${up} of ${nodes.length} nodes online: apps keep working offline and sync when nodes return.`),
    h('div', { class: 'grid2', style: 'grid-template-columns:repeat(auto-fill,minmax(200px,1fr))' }, nodes.map(n => h('div', { class: 'panel' },
      h('div', { style: 'display:flex;justify-content:space-between' }, h('h2', {}, n.name), n.online ? h('span', { class: 'pill good' }, 'online') : h('span', { class: 'pill bad' }, hosted ? 'unreachable' : 'crashed')),
      hosted ? h('div', { class: 'small muted mono', style: 'word-break:break-all' }, n.url.replace(/^https?:\/\//, '')) : null,
      repOf(n.index) ? h('div', { class: 'small', style: 'margin-top:6px' }, 'Reputation ', h('b', { class: 'node-rep' }, repOf(n.index).reputation),
        repOf(n.index).score.faults ? h('span', { class: 'pill bad', style: 'margin-left:6px' }, 'caught cheating') : null,
        h('div', { class: 'muted' }, `${repOf(n.index).score.held} of ${repOf(n.index).score.audits} storage audits passed`)) : null,
      n.stats && n.stats.store ? h('div', { class: 'small', style: 'margin:10px 0' },
        h('div', {}, `${n.stats.store.ops} encrypted ops in ${n.stats.store.streams} streams`), h('div', {}, `${(n.stats.store.bytes / 1024).toFixed(1)} KB ciphertext, ${n.stats.store.shards} archive shards`),
        h('div', {}, `${n.stats.replicated} op${n.stats.replicated === 1 ? '' : 's'} healed from peers`), h('div', {}, `${n.stats.rejected} forged ops rejected, ${n.stats.auth_failures} unauthorized reads refused`))
        : h('p', { class: 'small muted', style: 'margin:10px 0' }, 'Not responding.'),
      hosted ? null : h('button', { class: n.online ? 'btn danger' : 'btn primary', onclick: async () => {
        try { await api.call('POST', `/api/dev/nodes/${n.index}/${n.online ? 'stop' : 'start'}`); toast(n.online ? `${n.name} crashed.` : `${n.name} restarted and is catching up.`); render(); } catch (e) { fail(e); }
      } }, n.online ? 'Crash this node' : 'Restart'),
      n.online && !hosted ? h('button', { class: 'btn ghost small', style: 'margin-top:6px', onclick: async () => {
        try { const r = await api.call('POST', `/api/dev/nodes/${n.index}/cheat`); toast(`${n.name} silently dropped ${r.dropped} items it had promised to keep. Audits will catch it.`); render(); } catch (e) { fail(e); }
      } }, 'Make it cheat') : null))),
    h('div', { class: 'panel', style: 'margin-top:8px' },
      h('h2', {}, 'Storage audits'),
      h('p', { class: 'lede' }, `Casefile continuously writes its own probe data and later asks nodes for a signed statement that they still hold it (${audits.rounds} rounds so far). A node that signed a receipt and then signs “I don’t have it” produces evidence anyone can verify: in the open network that evidence costs the operator their bond. Not answering isn’t provable, so it only lowers reputation.`),
      audits.evidence.length ? [...audits.evidence.slice(-5).reverse().map(ev => h('div', { class: 'error', style: 'margin-bottom:8px' },
        h('b', {}, `Proof of misbehavior by node ${ev.fault.node.slice(0, 10)}…`), ' (both claims are signed by the node)',
        h('div', { class: 'small' }, `Acknowledged op ${ev.fault.op} at ${when(ev.fault.acknowledged_at)}, then signed that it doesn’t have it at ${when(ev.fault.denied_at)}.`),
        h('details', {}, h('summary', { class: 'small' }, 'Evidence'), h('div', { class: 'cipher', style: 'max-height:180px' }, JSON.stringify({ receipt: { ...ev.receipt, receipt: short(ev.receipt.receipt) }, statement: short(ev.statement) }, null, 1))))),
        audits.evidence.length > 5 ? h('div', { class: 'small muted' }, `${audits.evidence.length - 5} more proofs not shown.`) : null]
        : h('div', { class: 'ok-note' }, 'No node has been caught misbehaving.')),
    h('div', { class: 'panel', style: 'margin-top:8px' },
      h('h2', {}, 'Breach simulation'),
      h('p', { class: 'lede' }, hosted
        ? 'Pretend an attacker copied Casefile’s entire disk: accounts, the Key Gate and everything else the platform stores. Search it for something a customer typed. (The nodes’ disks belong to their operators; the network’s own stress suite scans those.)'
        : `Pretend an attacker copied every disk: all ${nodes.length} nodes plus Casefile’s own database. Search them for something a customer typed.`),
      h('form', { class: 'inline-form', onsubmit: async e => {
        e.preventDefault();
        try { S.search = await api.call('POST', '/api/dev/breach/search', { needle: new FormData(e.target).get('needle') }); render(); } catch (x) { fail(x); }
      } },
      h('label', { class: 'field' }, h('span', {}, 'Text to look for'), h('input', { type: 'text', name: 'needle', required: true, placeholder: 'e.g. overtime, Brightline, A4927731', value: S.search ? S.search.needle : '' })),
      h('button', { class: 'btn primary', type: 'submit' }, 'Search every disk'),
      h('button', { class: 'btn', type: 'button', onclick: async () => { try { S.breach = await api.call('GET', '/api/dev/breach'); render(); } catch (x) { fail(x); } } }, 'Show raw stolen data')),
      S.search ? h('div', { style: 'margin-top:14px' },
        h('div', { class: S.search.matches ? 'error' : 'ok-note' }, S.search.matches
          ? `${S.search.matches} match${S.search.matches === 1 ? '' : 'es'} for “${S.search.needle}” across ${(S.search.bytes_scanned / 1024 / 1024).toFixed(1)} MB. That text is account metadata the platform holds (such as names or emails), not customer data.`
          : `No trace of “${S.search.needle}” in ${(S.search.bytes_scanned / 1024 / 1024).toFixed(1)} MB across ${S.search.files.length} files.`),
        h('table', { style: 'margin-top:8px' }, h('tbody', {}, S.search.files.map(f => h('tr', {}, h('td', { class: 'mono' }, f.file), h('td', { class: 'small muted' }, `${(f.bytes / 1024).toFixed(1)} KB`), h('td', {}, f.matches ? h('span', { class: 'pill bad' }, f.matches + ' found') : h('span', { class: 'pill good' }, 'none'))))))) : null,
      S.breach ? h('div', { style: 'margin-top:16px' },
        S.breach.nodes.map(n => h('div', { style: 'margin-bottom:14px' }, h('h3', {}, `${n.name}: ${n.stats.ops} rows`),
          h('div', { class: 'cipher', style: 'max-height:240px' }, n.rows.slice(0, 5).map(r => h('div', { class: 'row' }, JSON.stringify(r.row)))))),
        h('h3', {}, 'Casefile’s own database (Key Gate)'),
        h('div', { class: 'cipher', style: 'max-height:260px' },
          S.breach.gate.users.map(u => h('div', { class: 'row' }, JSON.stringify(u))),
          S.breach.gate.devices.map(d => h('div', { class: 'row' }, JSON.stringify(d))),
          S.breach.gate.mailbox.map(m => h('div', { class: 'row' }, JSON.stringify(m)))),
        h('p', { class: 'small muted', style: 'margin-top:8px' }, 'The platform’s database holds emails and names (it has to, to run accounts), wrapped keys that need a device secret or recovery code to open, and gate shares encrypted under a master key that in production lives in an HSM. Even with all of it, plus every node, the attacker still lacks the device half of every key.')) : null),
  ]);
}

main();

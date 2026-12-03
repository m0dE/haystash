// A complete local-first todo app on Haystash, in one file. No backend, no accounts:
// a vault code is the only key, the list works offline, and storage nodes see ciphertext.
import { boot, openVault, devices } from '/sdk/haystash.js';

const LIST = 'todos';                       // one stream per list
const SAVED = 'vault:todo';                 // where this device keeps its code (encrypted at rest)
const $ = (sel, el = document) => el.querySelector(sel);
const h = (tag, attrs = {}, ...kids) => {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (v === true) el.setAttribute(k, '');
    else if (v !== false && v != null) el.setAttribute(k, v);
  }
  el.append(...kids.flat().filter(k => k != null && k !== false));
  return el;
};

let v, sid, items = [], pending = 0, status = 'Not synced yet', unsubscribe;
const app = $('#app');

async function start() {
  await boot();
  const { registry } = await (await fetch('/api/config')).json();
  const saved = await devices.get(SAVED).catch(() => null);
  if (saved?.code) return open(registry, saved.code);
  // Embedded on the homepage: go straight to a fresh list. Creating one is local and free;
  // nothing reaches the network until the first item is added.
  if (new URLSearchParams(location.search).has('embed')) return open(registry, '');
  renderStart(registry);
}

function renderStart(registry, error) {
  app.replaceChildren(h('div', { class: 'start' },
    h('h1', { style: 'font-size:34px' }, 'Todo'),
    h('p', { class: 'muted' }, 'A local-first list that syncs between your devices through Haystash. The storage nodes never see what you write.'),
    h('button', { class: 'btn', id: 'new', onclick: () => open(registry, '') }, 'Start a new list'),
    h('form', { style: 'margin-top:36px', onsubmit: e => { e.preventDefault(); open(registry, $('#code').value); } },
      h('label', { for: 'code' }, h('b', {}, 'Already have a list?'), h('br'), h('span', { class: 'note' }, 'Enter its code from your other device.')),
      h('div', { class: 'row' },
        h('input', { type: 'text', id: 'code', autocomplete: 'off', spellcheck: 'false', placeholder: 'XXXX-XXXX-…', required: true }),
        h('button', { class: 'btn ghost', type: 'submit' }, 'Open list'))),
    error && h('p', { class: 'note', style: 'color:var(--warn);margin-top:12px', role: 'alert' }, error)));
}

async function open(registry, code) {
  try { v = await openVault(registry, code); }
  catch (e) { return renderStart(registry, 'That code isn’t valid. Check it and try again. (' + e.message + ')'); }
  await devices.put(SAVED, { code: await v.code() });
  sid = await v.streamId(LIST);
  const local = localStorage.getItem('todo:' + sid);           // ciphertext + outbox only
  if (local) await v.importState(LIST, local).catch(() => {});
  v.state.listeners.add(renderHealth);
  await refresh();
  sync();
  unsubscribe = v.subscribe(LIST, () => sync());
  addEventListener('online', () => sync());
  setInterval(() => pending && sync(), 5000);
}

// ---- data ---------------------------------------------------------------------------------

async function refresh() {
  items = (await v.list(LIST, 'items')).sort((a, b) => (a.at || 0) - (b.at || 0));
  pending = await v.pending(LIST);
  renderList();
}
async function persist() { localStorage.setItem('todo:' + sid, await v.exportState(LIST)); }

// One sync at a time. Requests that arrive meanwhile collapse into a single follow-up pass,
// so a burst of edits costs at most two round trips, not one per edit.
let syncing = null, again = false;
async function sync() {
  if (syncing) { again = true; return syncing; }
  syncing = (async () => {
    do {
      again = false;
      try {
        const r = await v.sync(LIST);
        status = r.pending ? `${r.pending} change${r.pending > 1 ? 's' : ''} waiting for the network` : 'Synced';
      } catch (e) { status = 'Offline. Changes are saved on this device.'; }
      await persist();
      await refresh();
    } while (again);
    renderCipher();
  })();
  try { await syncing; } finally { syncing = null; }
}

async function change(changes) {
  await v.write(LIST, changes);    // local first: encrypted, signed and applied before any network
  await persist();
  await refresh();
  sync();
}
const add = title => change([{ col: 'items', doc: crypto.randomUUID(), set: { title, done: false, at: Date.now() } }]);
const toggle = t => change([{ col: 'items', doc: t.id, set: { done: !t.done } }]);
const remove = t => change([{ col: 'items', doc: t.id, del: true }]);
const clearDone = () => change(items.filter(t => t.done).map(t => ({ col: 'items', doc: t.id, del: true })));

// ---- view ---------------------------------------------------------------------------------

function renderList() {
  if (!$('.todo')) layout();
  const left = items.filter(t => !t.done).length;
  $('#items').replaceChildren(...items.map(t => h('li', { class: t.done ? 'done' : '' },
    h('input', { type: 'checkbox', checked: !!t.done, 'aria-label': 'Done: ' + t.title, onchange: () => toggle(t) }),
    h('span', {}, t.title),
    h('button', { title: 'Delete', 'aria-label': 'Delete ' + t.title, onclick: () => remove(t) }, '×'))));
  if (!items.length) $('#items').append(h('li', { class: 'muted' }, 'Nothing here yet. Add your first item above.'));
  $('#count').textContent = items.length ? `${left} left` : '';
  $('#clear').hidden = !items.some(t => t.done);
  // Never claim "Synced" while something is still on its way.
  $('#status').textContent = v.state.offline ? `Offline${pending ? ` · ${pending} waiting` : ''}`
    : pending && status === 'Synced' ? 'Saving…' : status;
}

function renderHealth() {
  const box = $('#dots'); if (!box) return;
  box.replaceChildren(...v.state.health.map((ok, i) => h('span', { class: 'dot' + (ok === true ? ' up' : ok === false ? ' down' : ''), title: `Node ${i + 1}: ${ok === true ? 'reachable' : ok === false ? 'unreachable' : 'not contacted yet'}` })));
}

let cipherTimer;
function renderCipher() {
  clearTimeout(cipherTimer);
  cipherTimer = setTimeout(async () => {
    const box = $('#cipher'); if (!box) return;
    try {
      const r = await v.serverView(LIST);
      const seen = new Set([...box.querySelectorAll('.row')].map(r => r.dataset.sig));
      const rows = r.ops.slice().reverse();
      box.replaceChildren(...(rows.length ? rows.map(o => h('div', { class: 'row' + (seen.size && !seen.has(o.sig.slice(0, 32)) ? ' fresh' : ''), 'data-sig': o.sig.slice(0, 32) },
        h('div', {}, h('b', {}, 'stream '), sid.slice(0, 24) + '…'),
        h('div', {}, h('b', {}, 'body '), o.body.slice(0, 220) + `… (${o.body.length} chars)`),
        h('div', {}, h('b', {}, 'signature '), o.sig.slice(0, 40) + '… (Ed25519 + ML-DSA-65)'))) : [h('p', {}, 'Node ' + (r.node + 1) + ' holds nothing for this list yet.')]));
      $('#node').textContent = `Node ${r.node + 1}, newest first`;
    } catch { box.replaceChildren(h('p', {}, 'Can’t reach a node right now.')); }
  }, 250);
}

function layout() {
  const input = h('input', { type: 'text', id: 'new-item', placeholder: 'Add an item and press Enter', autocomplete: 'off', 'aria-label': 'New item' });
  app.replaceChildren(h('div', { class: 'todo' },
    h('section', { class: 'plain' },
      h('div', { class: 'bar' },
        h('a', { class: 'logo', href: '/', style: 'text-decoration:none;color:inherit;display:flex;gap:8px;align-items:center;font-weight:600' }, h('span', { class: 'logo-mark' }), 'Todo'),
        h('span', { class: 'grow' }),
        h('span', { class: 'dots', id: 'dots', 'aria-label': 'Storage nodes' }),
        h('span', { class: 'sync', id: 'status', role: 'status' }),
        h('button', { class: 'btn ghost small', id: 'offline', onclick: e => {
          v.state.offline = !v.state.offline;
          e.target.textContent = v.state.offline ? 'Go online' : 'Go offline';
          v.state.offline ? renderList() : sync();
        } }, 'Go offline')),
      h('form', { onsubmit: e => { e.preventDefault(); const t = input.value.trim(); input.value = ''; if (t) add(t); } }, input),
      h('ul', { class: 'items', id: 'items' }),
      h('div', { class: 'bar' }, h('span', { class: 'note', id: 'count' }), h('span', { class: 'grow' }),
        h('button', { class: 'btn ghost small', id: 'clear', onclick: clearDone }, 'Clear done')),
      h('details', { style: 'margin-top:40px' },
        h('summary', {}, 'Open this list on another device'),
        h('p', { class: 'note', style: 'margin-top:10px' }, 'Enter this code on the other device. Anyone with it can read and edit the list, so keep it private.'),
        h('div', { class: 'codebox', id: 'vault-code' }, '…'),
        h('p', { style: 'margin-top:14px' }, h('button', { class: 'btn ghost small', onclick: forget }, 'Forget this list on this device')))),
    h('section', { class: 'cipher' },
      h('h2', {}, 'What the storage nodes see'),
      h('p', { class: 'note', id: 'node' }, ''),
      h('p', { class: 'note' }, 'Each change is encrypted and signed on this device before it leaves. Nodes store and relay it but can’t read it, forge it or tell which app it belongs to.'),
      h('div', { class: 'cipher-rows', id: 'cipher' }, h('p', {}, 'Loading…')))));
  v.code().then(c => $('#vault-code').textContent = c);
  renderHealth();
  input.focus();
}

async function forget() {
  if (pending && !confirm(`${pending} change(s) haven’t reached the network yet and will be lost. Forget anyway?`)) return;
  if (!confirm('Remove this list from this device? It stays on your other devices and can be reopened with its code.')) return;
  unsubscribe?.();
  localStorage.removeItem('todo:' + sid);
  await devices.drop(SAVED);
  location.reload();
}

start().catch(e => app.replaceChildren(h('p', { class: 'start' }, 'The todo app couldn’t start: ' + e.message)));

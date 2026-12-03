// Haystash DB console: shell, routing and sign-in. Screens live in views/.
import { api, token, whenUnauthorized } from './api.js';
import { h, mount, icon, num } from './ui.js';
import { overview } from './views/overview.js';
import { tablesList } from './views/tables.js';
import { tableView } from './views/table.js';
import { usersView } from './views/users.js';
import { connectView } from './views/connect.js';

const root = document.getElementById('app');
const THEME_KEY = 'haystash.console.theme';

// ---- Theme: follows the system unless the developer picks one ---------------------------
function applyTheme(t) {
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
  else delete document.documentElement.dataset.theme;
}
applyTheme(localStorage.getItem(THEME_KEY));
function themeControl() {
  const current = localStorage.getItem(THEME_KEY) || 'system';
  const opts = [['system', 'System'], ['light', 'Light'], ['dark', 'Dark']];
  return h('fieldset', { class: 'theme-switch' },
    h('legend', { class: 'sr-only' }, 'Theme'),
    opts.map(([v, label]) => h('label', null,
      h('input', { type: 'radio', name: 'theme', value: v, checked: v === current, onchange: () => { if (v === 'system') localStorage.removeItem(THEME_KEY); else localStorage.setItem(THEME_KEY, v); applyTheme(v); } }),
      h('span', null, label))));
}

// ---- Routing -----------------------------------------------------------------------------
function route() {
  const parts = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean).map(decodeURIComponent);
  if (parts[0] === 'tables' && parts[1]) return { name: 'table', table: parts[1], tab: parts[2] || 'columns', nav: 'tables' };
  if (['tables', 'users', 'connect'].includes(parts[0])) return { name: parts[0], nav: parts[0] };
  return { name: 'overview', nav: 'overview' };
}
export const go = path => { location.hash = '#/' + path; };

// ---- Shell -------------------------------------------------------------------------------
const ctx = { overview: null, tables: [], refreshRail: null };
let cleanup = null;

function mark() {
  return h('span', { class: 'mark', 'aria-hidden': 'true' }, h('span'), h('span'));
}

function lockBadge(t) {
  const cols = t.columns.filter(c => c.lock && c.lock.state !== 'dropped');
  if (!cols.length) return null;
  const locking = cols.some(c => c.lock.state === 'locking');
  return h('span', { class: ['rail-dot', locking ? 'locking' : 'locked'], title: locking ? 'A column is locking' : 'Has locked columns' });
}

function rail(r) {
  const link = (href, label, key, extra) => h('a', { href: '#/' + href, class: 'rail-link', 'aria-current': r.nav === key && (key !== 'tables' || r.name === 'tables') ? 'page' : null }, label, extra);
  const tableLinks = h('ul', { class: 'rail-tables', 'aria-label': 'Tables' },
    ctx.tables.map(t => h('li', null, h('a', { href: `#/tables/${encodeURIComponent(t.name)}`, class: 'rail-table', 'aria-current': r.table === t.name ? 'page' : null }, h('span', { class: 'mono' }, t.name), lockBadge(t)))));
  const o = ctx.overview;
  return h('nav', { class: 'rail', 'aria-label': 'Console' },
    h('a', { href: '#/', class: 'brand' }, mark(), h('span', { class: 'brand-name' }, 'Haystash DB')),
    o && h('p', { class: 'rail-project' }, h('span', { class: 'mono' }, o.project)),
    h('ul', { class: 'rail-nav' },
      h('li', null, link('', 'Overview', 'overview')),
      h('li', { class: 'has-tables' }, link('tables', 'Tables', 'tables'), tableLinks),
      h('li', null, link('users', 'Users', 'users')),
      h('li', null, link('connect', 'Connect', 'connect'))),
    h('div', { class: 'rail-foot' },
      o && h('p', { class: 'rail-meta' }, `Manifest version ${num(o.manifest_version)}`),
      themeControl(),
      h('button', { class: 'btn quiet small', type: 'button', onclick: signOut }, 'Sign out')));
}

async function refreshContext() {
  const [o, t] = await Promise.all([api.overview(), api.tables()]);
  ctx.overview = o; ctx.tables = t;
}

async function render() {
  if (cleanup) { cleanup(); cleanup = null; }
  if (!token.get()) return signIn();
  const r = route();
  if (!ctx.overview) {
    try { await refreshContext(); } catch (e) { if (e.status === 401) return; return fatal(e); }
  }
  const main = h('main', { class: 'main', id: 'main', tabindex: '-1' });
  const railSlot = h('div', { class: 'rail-slot' }, rail(r));
  ctx.refreshRail = async () => { await refreshContext().catch(() => {}); mount(railSlot, rail(route())); };
  mount(root, h('a', { class: 'skip', href: '#main', onclick: e => { e.preventDefault(); main.focus(); } }, 'Skip to content'), railSlot, main);
  main.append(h('div', { class: 'loading', 'aria-busy': 'true' }, 'Loading'));
  const views = { overview, tables: tablesList, table: tableView, users: usersView, connect: connectView };
  try {
    cleanup = await views[r.name](main, r, ctx) || null;
  } catch (e) {
    if (e.status === 401) return;
    mount(main, h('div', { class: 'page' }, h('div', { class: 'notice error' }, icon('alert'), h('div', null, h('h2', null, e.status === 404 ? 'Not found' : 'Something failed'), h('p', null, e.message),
      e.retryable || e.status >= 500 ? h('button', { class: 'btn secondary small retry', type: 'button', onclick: render }, 'Try again') : null))));
  }
  if (document.activeElement === document.body || !document.activeElement) main.focus({ preventScroll: true });
}

function fatal(e) {
  mount(root, h('main', { class: 'signin' }, h('div', { class: 'signin-form' }, h('h1', null, 'The console cannot reach the server'), h('p', null, e.message),
    h('button', { class: 'btn primary', type: 'button', onclick: () => location.reload() }, 'Try again'))));
}

function signOut() {
  token.clear(); ctx.overview = null; ctx.tables = [];
  history.replaceState(null, '', location.pathname);
  signIn();
}

// ---- Sign in -----------------------------------------------------------------------------
function signIn(message) {
  const input = h('input', { class: 'field mono', id: 'token', type: 'password', autocomplete: 'off', spellcheck: 'false', required: true, autofocus: true, 'aria-describedby': 'token-help' });
  const err = h('p', { class: 'form-error', role: 'alert' }, message || '');
  const btn = h('button', { class: 'btn primary wide', type: 'submit' }, 'Sign in');
  const form = h('form', { class: 'signin-form', novalidate: true, onsubmit: async e => {
    e.preventDefault();
    const t = input.value.trim();
    if (!t) { err.textContent = 'Paste the admin token first.'; input.focus(); return; }
    btn.disabled = true; btn.classList.add('busy'); err.textContent = '';
    try {
      ctx.overview = await api.check(t);
      token.set(t);
      ctx.tables = await api.tables();
      render();
    } catch (x) {
      err.textContent = x.status === 401 ? 'The server did not accept that token. Check for missing characters and try again.' : x.message;
      btn.disabled = false; btn.classList.remove('busy'); input.select();
    }
  } },
    h('div', { class: 'brand' }, mark(), h('span', { class: 'brand-name' }, 'Haystash DB')),
    h('h1', null, 'Sign in to the console'),
    h('label', { class: 'label', for: 'token' }, 'Admin token'),
    input,
    h('p', { id: 'token-help', class: 'help' }, 'The server printed it the first time it started. It is also in the file ', h('code', null, 'admin.token'), ' in the server’s data directory, ', h('code', null, '.haystash-db'), ' by default. The console keeps it for this tab only and forgets it when the tab closes.'),
    err,
    btn,
    h('p', { class: 'help reset-hint' }, h('strong', null, 'Started the server over with a new data directory?'), ' It then has a new admin token and a new signing key. Apps in this browser that used the old server will refuse the new one, as they should, until you clear this site’s data in the browser’s settings.'));

  mount(root, h('main', { class: 'signin' }, form, specimen()));
  input.focus();
}

/** The one illustration: the same value as its owner reads it and as the database holds it. */
function specimen() {
  const cipher = 'hs1.k.1.' + 'q3VhZk9mT2xQeW1Yc0JnTnRSd2FLdUhpRWpDeVpMbW9WcFFzY0dGdE5oWWJ4UmtJYU1lU3pkVHVXb2Z5QmNuR2xQaXJWamtOeEhzZQ'.slice(0, 96);
  return h('aside', { class: 'specimen', 'aria-label': 'Example of a locked value' },
    h('figure', null,
      h('div', { class: 'spec-row' },
        h('p', { class: 'spec-who' }, 'What the owner reads'),
        h('p', { class: 'spec-plain' }, 'Ask Dr. Patel about the new dosage')),
      h('div', { class: 'spec-row' },
        h('p', { class: 'spec-who' }, 'What the database holds'),
        h('p', { class: 'spec-cipher mono' }, h('span', { class: 'cell-prefix' }, cipher.slice(0, 8)), cipher.slice(8))),
      h('figcaption', null, 'An example value in a locked column. The key that opens it stays on the owner’s devices.')));
}

whenUnauthorized(() => { token.clear(); ctx.overview = null; signIn('Your session ended: the server no longer accepts this token.'); });
addEventListener('hashchange', render);
render();

// Small DOM and formatting helpers shared by every screen. No framework.

/** h('div', {class, onclick, style: {width: '3px'}, ...attrs}, ...children) */
export function h(tag, attrs, ...children) {
  const el = tag === 'svg' || attrs?.ns === 'svg' ? document.createElementNS('http://www.w3.org/2000/svg', tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false || k === 'ns') continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'style') Object.assign(el.style, v);
    else if (k === 'class') el.setAttribute('class', Array.isArray(v) ? v.filter(Boolean).join(' ') : v);
    else if (k === 'value' && 'value' in el) el.value = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  append(el, children);
  return el;
}
function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false || c === true) continue;
    el.append(c instanceof Node ? c : String(c));
  }
}
export function mount(el, ...children) { el.replaceChildren(); append(el, children); return el; }

/** Inline SVG icon from a small fixed set, drawn on a 16px grid. */
const PATHS = {
  copy: 'M5.5 5.5V3.25c0-.41.34-.75.75-.75h6.5c.41 0 .75.34.75.75v6.5c0 .41-.34.75-.75.75H10.5M3.25 5.5h6.5c.41 0 .75.34.75.75v6.5c0 .41-.34.75-.75.75h-6.5a.75.75 0 0 1-.75-.75v-6.5c0-.41.34-.75.75-.75Z',
  check: 'M3.5 8.5l3 3 6-7',
  close: 'M4 4l8 8M12 4l-8 8',
  plus: 'M8 3.5v9M3.5 8h9',
  alert: 'M8 5.5v3.25M8 11v.01M7.13 2.5 1.8 11.75A1 1 0 0 0 2.67 13.25h10.66a1 1 0 0 0 .87-1.5L8.87 2.5a1 1 0 0 0-1.74 0Z',
  lock: 'M4.75 7.25V5.5a3.25 3.25 0 0 1 6.5 0v1.75M3.75 7.25h8.5c.41 0 .75.34.75.75v5c0 .41-.34.75-.75.75h-8.5a.75.75 0 0 1-.75-.75V8c0-.41.34-.75.75-.75Z',
  clock: 'M8 4.75V8l2 1.5M14 8A6 6 0 1 1 2 8a6 6 0 0 1 12 0Z',
  chevron: 'M6 3.5 10.5 8 6 12.5',
  back: 'M10 3.5 5.5 8 10 12.5',
  theme: 'M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2Zm0 0v12',
};
export function icon(name, cls = '') {
  return h('svg', { ns: 'svg', class: ['icon', cls], viewBox: '0 0 16 16', 'aria-hidden': 'true', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.5', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' },
    h('path', { ns: 'svg', d: PATHS[name] }));
}

// ---- Shell pieces (the console and the dashboard) ----------------------------------------
/** The Haystash mark beside the product name. */
export function mark() {
  return h('span', { class: 'mark', 'aria-hidden': 'true' }, h('span'), h('span'));
}

/** The dot beside a table in the rail: it has locked columns, or one is locking. */
export function lockBadge(t) {
  const cols = t.columns.filter(c => c.lock && c.lock.state !== 'dropped');
  if (!cols.length) return null;
  const locking = cols.some(c => c.lock.state === 'locking');
  return h('span', { class: ['rail-dot', locking ? 'locking' : 'locked'], title: locking ? 'A column is locking' : 'Has locked columns' });
}

/**
 * The theme follows the system unless the developer picks one, kept in localStorage under
 * `key`. Applies the stored choice now; returns a function that builds the System / Light /
 * Dark switch.
 */
export function theme(key) {
  const apply = t => {
    if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
    else delete document.documentElement.dataset.theme;
  };
  apply(localStorage.getItem(key));
  return () => {
    const current = localStorage.getItem(key) || 'system';
    return h('fieldset', { class: 'theme-switch' },
      h('legend', { class: 'sr-only' }, 'Theme'),
      [['system', 'System'], ['light', 'Light'], ['dark', 'Dark']].map(([v, label]) => h('label', null,
        h('input', { type: 'radio', name: 'theme', value: v, checked: v === current, onchange: () => { if (v === 'system') localStorage.removeItem(key); else localStorage.setItem(key, v); apply(v); } }),
        h('span', null, label))));
  };
}

// ---- Formatting --------------------------------------------------------------------------
const NF = new Intl.NumberFormat('en-US');
export const num = n => NF.format(n ?? 0);
export const plural = (n, one, many = one + 's') => `${num(n)} ${n === 1 ? one : many}`;
/** A count the server may not have finished (`null` when counting took too long). */
export const counted = (n, one, many) => n == null ? 'not counted' : plural(n, one, many);
const DF = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
const DTF = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
export const date = ms => ms ? DF.format(new Date(ms)) : '';
export const dateTime = ms => ms ? DTF.format(new Date(ms)) : '';
export function ago(ms) {
  if (!ms) return 'never';
  const s = Math.max(0, (Date.now() - ms) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return plural(Math.floor(s / 3600), 'hour') + ' ago';
  if (s < 86400 * 30) return plural(Math.floor(s / 86400), 'day') + ' ago';
  return date(ms);
}

// ---- Feedback ----------------------------------------------------------------------------
let toastRegion;
export function toast(message, kind = 'ok') {
  if (!toastRegion) { toastRegion = h('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' }); document.body.append(toastRegion); }
  const t = h('div', { class: ['toast', kind] }, icon(kind === 'ok' ? 'check' : 'alert'), h('span', null, message));
  toastRegion.append(t);
  setTimeout(() => { t.classList.add('leaving'); setTimeout(() => t.remove(), 300); }, kind === 'ok' ? 3200 : 8000);
}

/** The toast after a schema change: `done`, or the server's note that the manifest lags behind. */
export function toastMade(r, done) {
  if (r?.manifest_pending) toast(`${done}. ${r.message}`, 'note');
  else toast(done);
}

export async function copy(text, what = 'Copied') {
  try { await navigator.clipboard.writeText(text); toast(`${what} to the clipboard`); }
  catch { toast('The clipboard is not available here. Select the text and copy it.', 'error'); }
}

export function copyButton(text, label = 'Copy', what) {
  return h('button', { class: 'btn quiet small', type: 'button', onclick: () => copy(typeof text === 'function' ? text() : text, what) }, icon('copy'), label);
}

// ---- Dialogs -----------------------------------------------------------------------------
/**
 * A modal sheet built on <dialog>. `render(close)` returns the content. Resolves with the value
 * passed to close(), or undefined if dismissed. `locked`: Escape and a click outside do not
 * close it (for a secret shown once, until its owner says it is saved).
 */
export function sheet({ label, wide = false, render, onClose, locked = false }) {
  return new Promise(resolve => {
    const d = h('dialog', { class: ['sheet', wide && 'wide'], 'aria-label': label });
    let value;
    const close = v => { value = v; d.close(); };
    d.addEventListener('close', () => { onClose?.(); d.remove(); resolve(value); });
    d.addEventListener('mousedown', e => { if (e.target === d && !locked) close(); });
    if (locked) d.addEventListener('cancel', e => e.preventDefault());
    d.append(render(close));
    document.body.append(d);
    d.showModal();
    const first = d.querySelector('[autofocus]');
    if (first) first.focus();
  });
}

export function sheetHead(title, sub, close) {
  return h('header', { class: 'sheet-head' },
    h('div', null, h('h2', null, title), sub && h('p', { class: 'sheet-sub' }, sub)),
    h('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Close', onclick: () => close() }, icon('close')));
}

/**
 * A destructive action that needs the exact phrase typed. `run()` performs it; errors are
 * shown in the sheet. Resolves with run()'s result, or undefined if cancelled.
 */
export function confirmTyped({ title, body, phrase, action, run, tone = 'danger' }) {
  return sheet({
    label: title,
    render: close => {
      const input = h('input', { class: 'field mono', id: 'confirm-phrase', autocomplete: 'off', spellcheck: 'false', autofocus: true, 'aria-describedby': 'confirm-hint' });
      const btn = h('button', { class: ['btn', tone], type: 'submit', disabled: true }, action);
      const err = h('p', { class: 'form-error', role: 'alert' });
      input.addEventListener('input', () => { btn.disabled = input.value !== phrase; });
      const form = h('form', { class: 'sheet-body', novalidate: true, onsubmit: async e => {
        e.preventDefault();
        if (input.value !== phrase) return;
        busy(btn, err);
        try { close(await run()); } catch (x) { failed(btn, err, x); }
      } },
        h('div', { class: 'prose' }, body),
        h('label', { class: 'label', for: 'confirm-phrase' }, 'Type ', h('code', { class: 'phrase' }, phrase), ' to confirm'),
        input,
        h('span', { id: 'confirm-hint', class: 'sr-only' }, `The button stays disabled until the text matches ${phrase} exactly.`),
        err,
        h('footer', { class: 'sheet-foot' },
          h('button', { class: 'btn quiet', type: 'button', onclick: () => close() }, 'Cancel'), btn));
      return h('div', null, sheetHead(title, null, close), form);
    },
  });
}

/** A button whose request is under way: disabled and spinning; `err` (if given) is cleared. */
export function busy(btn, err) {
  btn.disabled = true; btn.classList.add('busy');
  if (err) err.textContent = '';
}
/** The button can be used again. */
export function idle(btn) {
  btn.disabled = false; btn.classList.remove('busy');
}

/**
 * Shows a failed request under a form and re-enables its button. When the same request can
 * simply be sent again (the server was busy), the button says so.
 */
export function failed(btn, err, x) {
  err.textContent = x.message;
  idle(btn);
  if (x.retryable) {
    if (!btn.dataset.label) btn.dataset.label = btn.textContent;
    btn.textContent = 'Try again';
  } else if (btn.dataset.label) btn.textContent = btn.dataset.label;
}

// ---- Cells -------------------------------------------------------------------------------
/** What a stored cell is, by prefix only (SPEC §2.1). */
export function cellForm(v) {
  if (typeof v !== 'string') return null;
  if (/^hs1\.k\.\d+\./.test(v)) return 'device';
  if (/^hs1\.s\.\d+\./.test(v)) return 'sealed';
  if (/^hs1\.o\.\d+\./.test(v)) return 'offline';
  if (v.startsWith('hs0.')) return 'waiting';
  return null;
}
export const FORM_TEXT = {
  device: { name: 'Device cell', line: 'Encrypted on the owner’s device under the column key. Only the owner’s devices can open it.' },
  sealed: { name: 'Sealed cell', line: 'Sealed by the server to the owner’s public key while the column was locking. Only the owner can open it; their device re-encrypts it as a device cell the next time they read it.' },
  offline: { name: 'Offline cell', line: 'Encrypted on the owner’s device while it worked offline, sealed to the owner’s own public key. Only the owner can open it; their device re-encrypts it as a device cell the next time it syncs.' },
  waiting: { name: 'Waiting', line: 'Still readable by anyone with database access. Its owner has no keys yet (not signed in since the import, or not finished signing up). It is sealed to them when they sign in, or removed by a purge. If the owner already has keys, it is sealed on the sealer’s next pass.' },
};

/** Splits a cell into its visible prefix and the rest. */
export function cellParts(v) {
  const m = /^(hs1\.[kso]\.\d+\.)(.*)$/s.exec(v) || /^(hs0\.)(.*)$/s.exec(v);
  return m ? [m[1], m[2]] : ['', v];
}

/** A plain stored value, as Postgres would print it. */
export function plain(v) {
  if (v === null || v === undefined) return h('span', { class: 'null' }, 'NULL');
  if (typeof v === 'object') return h('span', { class: 'json' }, JSON.stringify(v));
  if (typeof v === 'boolean') return h('span', { class: 'bool' }, String(v));
  return String(v);
}

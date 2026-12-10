// DOM helpers, icons, toasts and sheets: apps/journal/app.js's, unchanged, so the two example
// apps behave alike. No framework and no build step.

export function h(tag, attrs, ...children) {
  const svg = tag === 'svg' || tag === 'path';
  const el = svg ? document.createElementNS('http://www.w3.org/2000/svg', tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.setAttribute('class', Array.isArray(v) ? v.filter(Boolean).join(' ') : v);
    else if (k === 'value' && 'value' in el) el.value = v;
    // Through the CSSOM, which the page's CSP allows (it refuses style attributes in markup).
    else if (k === 'style' && typeof v === 'object') for (const [p, x] of Object.entries(v)) el.style.setProperty(p.replace(/[A-Z]/g, c => `-${c.toLowerCase()}`), x);
    else el.setAttribute(k, v === true ? '' : v);
  }
  append(el, children);
  return el;
}
export function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false || c === true) continue;
    el.append(c instanceof Node ? c : String(c));
  }
}
export function mount(el, ...children) { el.replaceChildren(); append(el, children); return el; }

const PATHS = {
  lock: 'M4.75 7.25V5.5a3.25 3.25 0 0 1 6.5 0v1.75M3.75 7.25h8.5c.41 0 .75.34.75.75v5c0 .41-.34.75-.75.75h-8.5a.75.75 0 0 1-.75-.75V8c0-.41.34-.75.75-.75Z',
  open: 'M4.75 7.25V5.5a3.25 3.25 0 0 1 6.32-1.06M3.75 7.25h8.5c.41 0 .75.34.75.75v5c0 .41-.34.75-.75.75h-8.5a.75.75 0 0 1-.75-.75V8c0-.41.34-.75.75-.75Z',
  copy: 'M5.5 5.5V3.25c0-.41.34-.75.75-.75h6.5c.41 0 .75.34.75.75v6.5c0 .41-.34.75-.75.75H10.5M3.25 5.5h6.5c.41 0 .75.34.75.75v6.5c0 .41-.34.75-.75.75h-6.5a.75.75 0 0 1-.75-.75v-6.5c0-.41.34-.75.75-.75Z',
  check: 'M3.5 8.5l3 3 6-7',
  close: 'M4 4l8 8M12 4l-8 8',
  alert: 'M8 5.5v3.25M8 11v.01M7.13 2.5 1.8 11.75A1 1 0 0 0 2.67 13.25h10.66a1 1 0 0 0 .87-1.5L8.87 2.5a1 1 0 0 0-1.74 0Z',
  device: 'M5 2.5h6c.41 0 .75.34.75.75v9.5c0 .41-.34.75-.75.75H5a.75.75 0 0 1-.75-.75v-9.5c0-.41.34-.75.75-.75ZM7.25 11h1.5',
  key: 'M10.25 2.75a3 3 0 1 1-2.6 4.5L3 11.9v1.6h1.6v-1.1h1.1v-1.1h1.1l1.4-1.4a3 3 0 0 1 2.05-7.15ZM10.75 5.25v.01',
  theme: 'M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2Zm0 0v12',
  pen: 'M10.5 3 13 5.5 6 12.5H3.5V10L10.5 3Z',
  trash: 'M3 4.5h10M6.5 4.5V3h3v1.5M4.5 4.5l.6 8.4c.03.4.37.6.75.6h4.3c.38 0 .72-.2.75-.6l.6-8.4',
  touch: 'M3.2 5.5a5.75 5.75 0 0 1 9.6 0M3.4 11.5c.4-.8.6-1.6.6-2.5a4 4 0 0 1 8 0c0 1.5-.2 2.9-.6 4.2M5.6 13.6c.8-1.2 1.15-2.8 1.15-4.6a1.25 1.25 0 0 1 2.5 0c0 2-.4 3.8-1.2 5.2',
  plus: 'M8 3v10M3 8h10',
  left: 'M10 3.5 5.5 8l4.5 4.5',
  right: 'M6 3.5 10.5 8 6 12.5',
  calendar: 'M3.25 4h9.5c.41 0 .75.34.75.75v8c0 .41-.34.75-.75.75h-9.5a.75.75 0 0 1-.75-.75v-8c0-.41.34-.75.75-.75ZM2.5 7h11M5.5 2.5V5M10.5 2.5V5',
  desk: 'M2.5 6.5h11M3.5 6.5v6.5M12.5 6.5v6.5M5 4h6l1.5 2.5h-9L5 4Z',
  guests: 'M6 7.5a2.25 2.25 0 1 0 0-4.5 2.25 2.25 0 0 0 0 4.5ZM2 13c0-2.2 1.8-3.75 4-3.75s4 1.55 4 3.75M10.5 3.2a2.25 2.25 0 0 1 0 4.1M11.5 9.4c1.5.4 2.5 1.7 2.5 3.6',
  rooms: 'M3 13.5V3.25c0-.41.34-.75.75-.75h8.5c.41 0 .75.34.75.75V13.5M1.75 13.5h12.5M10 8.25v.01',
  server: 'M3 3h10v4H3V3ZM3 9h10v4H3V9ZM5.5 5h.01M5.5 11h.01',
  search: 'M7 12a5 5 0 1 0 0-10 5 5 0 0 0 0 10ZM10.75 10.75 14 14',
};
export function icon(name, cls) {
  return h('svg', { class: ['icon', cls], viewBox: '0 0 16 16', 'aria-hidden': 'true', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.5', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' },
    h('path', { d: PATHS[name] }));
}
export function mark() { return h('span', { class: 'mark', 'aria-hidden': 'true' }, h('span'), h('span')); }
export function brand(text = 'Stash Hotel') { return h('div', { class: 'brand' }, mark(), h('span', null, text)); }

let toastRegion;
export function toast(message, kind = 'ok') {
  if (!toastRegion) { toastRegion = h('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' }); document.body.append(toastRegion); }
  const t = h('div', { class: ['toast', kind] }, icon(kind === 'error' ? 'alert' : 'check'), h('span', null, message));
  toastRegion.append(t);
  setTimeout(() => { t.classList.add('leaving'); setTimeout(() => t.remove(), 300); }, kind === 'error' ? 6000 : 3200);
}

export async function copyText(text, what) {
  try { await navigator.clipboard.writeText(text); toast(`${what} copied`); }
  catch { toast('The clipboard is not available here. Select the text and copy it.', 'error'); }
}

/** A modal sheet on <dialog>. `render(close)` returns its content. */
export function sheet(label, render, onClose, cls) {
  const d = h('dialog', { class: ['sheet', cls], 'aria-label': label });
  const close = () => d.close();
  d.addEventListener('close', () => { onClose?.(); d.remove(); });
  d.addEventListener('mousedown', e => { if (e.target === d) close(); });
  d.append(render(close));
  document.body.append(d);
  d.showModal();
  d.querySelector('[autofocus]')?.focus();
  return close;
}
export function sheetHead(title, close) {
  return h('header', { class: 'sheet-head' }, h('h2', null, title),
    h('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Close', onclick: close }, icon('close')));
}

/** Mark a button busy with `label` while `fn` runs. */
export async function busy(btn, label, fn) {
  const was = [...btn.childNodes];
  btn.disabled = true; btn.classList.add('busy'); btn.textContent = label;
  try { return await fn(); } finally { btn.disabled = false; btn.classList.remove('busy'); btn.replaceChildren(...was); }
}

/** A labelled form field. `input` is the control; `help` an optional line under it. */
export function field(label, input, help) {
  return h('div', { class: 'field-row' }, h('label', { class: 'label', for: input.id }, label), input, help && h('p', { class: 'help' }, help));
}

// ---- Theme: follows the system unless the person picks one --------------------------------
const THEME_KEY = 'stash-hotel.theme';
function applyTheme(t) {
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
  else delete document.documentElement.dataset.theme;
}
applyTheme(localStorage.getItem(THEME_KEY));
export function themeButton() {
  const names = { system: 'System theme', light: 'Light theme', dark: 'Dark theme' };
  const order = ['system', 'light', 'dark'];
  const current = () => localStorage.getItem(THEME_KEY) || 'system';
  const btn = h('button', { class: 'icon-btn', type: 'button', title: names[current()], 'aria-label': names[current()],
    onclick: () => {
      const next = order[(order.indexOf(current()) + 1) % 3];
      if (next === 'system') localStorage.removeItem(THEME_KEY); else localStorage.setItem(THEME_KEY, next);
      applyTheme(next);
      btn.title = names[next]; btn.setAttribute('aria-label', names[next]);
    } }, icon('theme'));
  return btn;
}

export function ago(ms) {
  const s = Math.max(0, (Date.now() - ms) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  return `${Math.floor(s / 3600)} h ago`;
}

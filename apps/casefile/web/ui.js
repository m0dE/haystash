// Tiny DOM helpers shared by the user app and the platform console.

export function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'class') el.className = v;
    else if (k === 'value') el.value = v;
    else if (k === 'checked') el.checked = !!v;
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, v);
  }
  for (const c of kids.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : String(c));
  }
  return el;
}

/** Replace `root`'s content. Anything the user has typed (but not submitted) survives, along
 *  with focus and cursor position, so a re-render triggered by a remote change never eats a draft. */
export function mount(root, ...nodes) {
  const fields = el => [...el.querySelectorAll('input, textarea')].filter(f => !/checkbox|radio|hidden|file/.test(f.type));
  const keyed = el => { const seen = {}; return fields(el).map(f => { const k = f.name || f.getAttribute('aria-label') || f.placeholder || ''; seen[k] = (seen[k] || 0) + 1; return [k + '#' + seen[k], f]; }); };
  const focused = document.activeElement;
  const drafts = new Map(keyed(root).filter(([, f]) => f.value !== f.defaultValue || f === focused).map(([k, f]) => [k, { value: f.value, focus: f === focused, sel: [f.selectionStart, f.selectionEnd] }]));
  root.replaceChildren(...nodes.flat(Infinity).filter(n => n !== null && n !== undefined && n !== false));
  for (const [k, f] of keyed(root)) {
    const d = drafts.get(k); if (!d) continue;
    f.value = d.value;
    if (d.focus) { f.focus(); try { f.setSelectionRange(...d.sel); } catch {} }
  }
}

export function toast(msg, bad = false) {
  const box = document.getElementById('toasts');
  const t = h('div', { class: 'toast' + (bad ? ' bad' : '') }, msg);
  box.append(t);
  setTimeout(() => t.remove(), bad ? 6000 : 3500);
}

export function ago(ms) {
  if (!ms) return 'never';
  const s = Math.round((Date.now() - ms) / 1000);
  if (s < 45) return 'just now';
  if (s < 3600) return Math.round(s / 60) + ' min ago';
  if (s < 86400) return Math.round(s / 3600) + ' h ago';
  return new Date(ms).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

export function when(ms) {
  return new Date(ms).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

/** Modal dialog that resolves with the form values (or null if cancelled). */
export function dialog(title, body, { submit = 'Save', danger = false, fields = [] } = {}) {
  return new Promise(resolve => {
    const form = h('form', { method: 'dialog' },
      h('h2', {}, title),
      body ? h('div', { style: 'margin:10px 0 14px' }, body) : null,
      fields.map(f => h('label', { class: 'field' }, h('span', {}, f.label),
        f.type === 'textarea' ? h('textarea', { name: f.name, required: f.required, placeholder: f.placeholder || '' }, f.value || '')
          : f.type === 'select' ? h('select', { name: f.name }, f.options.map(o => h('option', { value: o[0], selected: o[0] === f.value }, o[1])))
            : h('input', { type: f.type || 'text', name: f.name, required: f.required, value: f.value || '', placeholder: f.placeholder || '', min: f.min, max: f.max }))),
      h('div', { class: 'row' },
        h('button', { type: 'button', class: 'btn', onclick: () => { d.close(); resolve(null); } }, 'Cancel'),
        h('button', { type: 'submit', class: 'btn ' + (danger ? 'danger' : 'primary') }, submit)));
    const d = h('dialog', {}, form);
    form.addEventListener('submit', e => {
      e.preventDefault();
      const vals = Object.fromEntries(new FormData(form).entries());
      d.close();
      resolve(vals);
    });
    d.addEventListener('close', () => setTimeout(() => d.remove(), 0));
    document.body.append(d);
    d.showModal();
    const first = d.querySelector('input,textarea,select');
    if (first) first.focus();
  });
}

export const KIND_LABELS = {
  account_created: 'Account created',
  unlock: 'Unlocked on a device',
  unlock_denied: 'Unlock refused',
  login_failed: 'Wrong password entered',
  login_locked: 'Sign-in locked after failed attempts',
  recovery_started: 'Recovery code used',
  recovery_denied: 'Recovery refused',
  recovery_replaced: 'Recovery code replaced',
  recovery_replace_denied: 'Recovery code change refused',
  device_added: 'New device added',
  device_denied: 'New device refused',
  device_revoked: 'Device removed',
  device_approval_requested: 'New device asked for approval',
  device_approved: 'New device approved',
  grant_created: 'Access granted to platform support',
  grant_used: 'Platform support opened granted data',
  grant_revoked: 'Support access revoked',
  account_suspended: 'Account suspended by the platform',
  account_reactivated: 'Account reactivated by the platform',
  signed_out_everywhere: 'Signed out everywhere by the platform',
  account_deleted: 'Account deleted (keys destroyed)',
};

export function describe(e) {
  const d = e.detail || {};
  const parts = [];
  if (d.device_name) parts.push(d.device_name);
  if (d.reason) parts.push(d.reason);
  if (d.label) parts.push('“' + d.label + '”');
  if (d.minutes) parts.push(d.minutes + ' min');
  if (d.by === 'platform') parts.push('by the platform');
  return parts.join(', ');
}

// Users: accounts on the Key Gate, their devices, and imported users who have not signed in.
import { api } from '../api.js';
import { h, mount, num, plural, date, ago, toast, confirmTyped, sheet, sheetHead } from '../ui.js';

/** Accounts asked for at a time; the Key Gate returns at most 500. */
const PAGE = 100;
const STATUS = { active: 'Active', suspended: 'Suspended', pending: 'Signing up', deleted: 'Deleted' };

/** `id:<user id>` is how the Key Gate stores an account or import with no email (SPEC §7 item 17). */
const hasEmail = e => !!e && !e.startsWith('id:');
/** A user or import named in text (buttons, titles, toasts): the email, or the id when there is none. */
const label = x => (hasEmail(x.email) ? x.email : x.id);
/** Name over email; without an email, "no email" in the muted style, and the id unless shown beside it. */
function who(x, { idShown = false } = {}) {
  if (hasEmail(x.email)) return h('span', { class: 'who' }, h('span', { class: 'who-name' }, x.name || x.email), x.name ? h('span', { class: 'who-email' }, x.email) : null);
  return h('span', { class: 'who' }, h('span', { class: 'who-name' }, x.name || x.id), h('span', { class: 'who-email muted' }, x.name && !idShown ? `no email · ${x.id}` : 'no email'));
}

export async function usersView(main) {
  const [first, imports] = await Promise.all([api.users({ limit: PAGE }), api.imports()]);
  const users = first.users;
  let total = first.total;
  const redraw = () => usersView(main);
  const accounts = h('section', { class: 'block', 'aria-labelledby': 'u-h' });

  function drawAccounts() {
    const live = users.filter(u => u.status !== 'deleted');
    const deleted = users.length - live.length;
    const more = users.length < total;
    const btn = more ? h('button', { class: 'btn secondary small', type: 'button', onclick: async () => {
      btn.disabled = true; btn.classList.add('busy');
      try { const next = await api.users({ limit: PAGE, offset: users.length }); users.push(...next.users); total = next.total; drawAccounts(); }
      catch (e) { btn.disabled = false; btn.classList.remove('busy'); toast(e.message, 'error'); }
    } }, 'Show more') : null;
    mount(accounts,
      h('div', { class: 'block-head' }, h('h2', { id: 'u-h' }, 'Accounts'), h('p', { class: 'help' }, more
          ? `${plural(total, 'account')} in all, deleted ones included. The newest ${num(users.length)} are listed.`
          : `${plural(live.length, 'account')}${deleted ? `, plus ${num(deleted)} deleted` : ''}.`)),
      live.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'grid stack-grid users-grid' },
        h('thead', null, h('tr', null, ['User', 'Status', 'Devices', 'Last seen', 'Joined'].map(x => h('th', { scope: 'col', class: x === 'Devices' ? 'num' : null }, x)), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, 'Actions')))),
        h('tbody', null, live.map(u => h('tr', null,
          h('th', { scope: 'row' }, who(u)),
          h('td', { 'data-label': 'Status' }, h('span', { class: ['status', u.status] }, STATUS[u.status] || u.status), u.risk_7d ? h('span', { class: 'risk' }, plural(u.risk_7d, 'risk event') + ' this week') : null),
          h('td', { class: 'num', 'data-label': 'Devices' }, num(u.devices)),
          h('td', { 'data-label': 'Last seen' }, ago(u.last_seen)),
          h('td', { 'data-label': 'Joined' }, date(u.created)),
          h('td', { class: 'actions' }, h('button', { class: 'btn secondary small', type: 'button', 'aria-label': `Manage ${label(u)}`, onclick: () => manage(u.id, redraw) }, 'Manage')))))))
        : h('p', { class: 'empty' }, more ? 'Every account listed so far is deleted.' : 'No one has an account yet. Users sign up through your app, or you import them from your existing database.'),
      btn && h('p', { class: 'pager' }, btn));
  }
  drawAccounts();

  mount(main, h('div', { class: 'page' },
    h('header', { class: 'page-head' }, h('h1', null, 'Users')),
    h('p', { class: 'lede' }, 'Accounts on this project’s Key Gate. From here you manage accounts and devices; you never see a user’s keys or their locked values.'),
    accounts,
    h('section', { class: 'block', 'aria-labelledby': 'i-h' },
      h('div', { class: 'block-head' }, h('h2', { id: 'i-h' }, 'Imported, waiting to sign in'),
        h('p', { class: 'help' }, imports.count ? `${plural(imports.count, 'user')}. They sign in with their old password, or through your app if it signs users in itself; that first sign-in creates their keys. Until then, their values in a locking column stay readable, marked as waiting.` : 'No imported users are waiting.')),
      imports.count ? h('div', { class: 'table-wrap' }, h('table', { class: 'grid stack-grid imports-grid' },
        h('thead', null, h('tr', null, ['User', 'Id from your old database', 'Imported'].map(x => h('th', { scope: 'col' }, x)), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, 'Actions')))),
        h('tbody', null, imports.imports.map(i => h('tr', null,
          h('th', { scope: 'row' }, who(i, { idShown: true })),
          h('td', { 'data-label': 'Id' }, h('code', null, i.id)),
          h('td', { 'data-label': 'Imported' }, date(i.created)),
          h('td', { class: 'actions' }, h('button', { class: 'btn danger-quiet small', type: 'button', 'aria-label': `Delete import ${label(i)}`, onclick: () => removeImport(i).then(x => { if (x) redraw(); }) }, 'Delete')))))),
        imports.count > imports.imports.length ? h('p', { class: 'help' }, `Showing the first ${num(imports.imports.length)}.`) : null) : null)));
}

function manage(id, redraw) {
  let changed = false;
  return sheet({
    label: 'Manage user', wide: true,
    onClose: () => { if (changed) redraw(); },
    render: close => {
      const wrap = h('div', null, h('p', { class: 'loading sheet-body' }, 'Loading'));
      const draw = async () => {
        let u;
        try { u = await api.user(id); } catch (e) { mount(wrap, sheetHead('User', null, close), h('div', { class: 'sheet-body' }, h('p', { class: 'form-error' }, e.message))); return; }
        const act = async (fn, done) => { try { await fn(); changed = true; toast(done); draw(); } catch (e) { toast(e.message, 'error'); } };
        const devices = u.devices.filter(d => d.status === 'active');
        const old = u.devices.length - devices.length;
        mount(wrap,
          sheetHead(u.name || label(u), hasEmail(u.email) ? (u.name ? u.email : null) : 'no email', close),
          h('div', { class: 'sheet-body' },
            h('dl', { class: 'facts small' },
              [['Status', h('span', { class: ['status', u.status] }, STATUS[u.status] || u.status)], ['Joined', date(u.created)], ['Last seen', ago(u.last_seen)], ['Signed-in sessions', num(u.sessions)], ['User id', h('code', null, u.id)]]
                .map(([k, v]) => h('div', null, h('dt', null, k), h('dd', null, v)))),
            h('h3', null, 'Devices'),
            devices.length ? h('ul', { class: 'device-list' }, devices.map(d => h('li', null,
              h('div', null, h('p', { class: 'device-name' }, d.name), h('p', { class: 'help' }, `Added ${date(d.created)}. Last used ${ago(d.last_unlock)}, ${plural(d.unlocks, 'time')} in all.`)),
              h('button', { class: 'btn danger-quiet small', type: 'button', onclick: () => revoke(u, d).then(x => { if (x) { changed = true; draw(); } }) }, 'Revoke')))) : h('p', { class: 'help' }, 'No active devices.'),
            old ? h('p', { class: 'help' }, `${plural(old, 'device')} already revoked.`) : null,
            h('h3', null, 'Account'),
            h('div', { class: 'account-actions' },
              u.status === 'suspended'
                ? h('div', { class: 'action-line' }, h('p', null, 'Let this user sign in again.'), h('button', { class: 'btn secondary small', type: 'button', onclick: () => act(() => api.reactivate(u.id), `Reactivated ${label(u)}`) }, 'Reactivate'))
                : h('div', { class: 'action-line' }, h('p', null, 'Ends their sessions and refuses every request until you reactivate them. Their data stays as it is.'), h('button', { class: 'btn secondary small', type: 'button', disabled: !['active', 'pending'].includes(u.status), onclick: () => act(() => api.suspend(u.id), `Suspended ${label(u)}`) }, 'Suspend')),
              h('div', { class: 'action-line' }, h('p', null, 'Ends every session. Their devices stay enrolled and sign in again with the password.'), h('button', { class: 'btn secondary small', type: 'button', onclick: () => act(async () => { const r = await api.signOut(u.id); return r; }, `Signed ${label(u)} out everywhere`) }, 'Sign out everywhere')),
              h('div', { class: 'action-line danger' }, h('p', null, 'Destroys this user’s key material. Their locked values become unreadable to everyone, for good.'), h('button', { class: 'btn danger small', type: 'button', onclick: () => remove(u).then(x => { if (x) { changed = true; close(); } }) }, 'Delete user')))));
      };
      draw();
      return wrap;
    },
  });
}

function revoke(u, d) {
  return confirmTyped({
    title: 'Revoke device', phrase: 'revoke', action: 'Revoke device',
    body: [h('p', null, `${d.name}, belonging to ${label(u)}, can no longer reach this account’s keys. The user can enrol it again with their password and another device or their recovery code.`)],
    run: async () => { const r = await api.revokeDevice(d.id); toast(`Revoked ${d.name}`); return r; },
  });
}

function remove(u) {
  return confirmTyped({
    title: `Delete ${label(u)}`, phrase: label(u), action: 'Delete user',
    body: [h('p', null, 'The Key Gate destroys every key share and recovery secret for this account and revokes all of its devices.'),
      h('p', null, 'Their locked values stay in the database as ciphertext that no one can open, ever. This cannot be undone.')],
    run: async () => { const r = await api.deleteUser(u.id); toast(`Deleted ${label(u)}`); return r; },
  });
}

function removeImport(i) {
  return confirmTyped({
    title: `Delete the import of ${label(i)}`, phrase: label(i), action: 'Delete import',
    body: [hasEmail(i.email)
      ? h('p', null, 'The Key Gate wipes the password hash imported for this user, if any. They can no longer sign in, and neither the id ', h('code', null, i.id), ' nor this email can be claimed or imported again.')
      : h('p', null, 'The Key Gate wipes the password hash imported for this user, if any. They can no longer sign in, and the id ', h('code', null, i.id), ' cannot be claimed or imported again.'),
      h('p', null, 'Their values still waiting in a locking column are set to NULL on the sealer’s next pass. Their rows stay in your tables, owned by an account that no longer exists. This cannot be undone.')],
    run: async () => { const r = await api.deleteImport(i.id); toast(`Deleted the import of ${label(i)}`); return r; },
  });
}

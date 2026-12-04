// Connect: the server URL, the service key, a client quickstart and the CLI import commands.
import { api, hosted, cliUrl, href } from '../api.js';
import { h, mount, date, copyButton, confirmTyped, sheet, sheetHead, toast } from '../ui.js';

function code(text, label) {
  return h('div', { class: 'code' },
    h('div', { class: 'code-bar' }, h('span', null, label), copyButton(text, 'Copy', `${label} copied`)),
    h('pre', null, h('code', null, text.split('\n').map((line, i) => [i ? '\n' : '', /^\s*(\/\/|#)/.test(line) ? h('span', { class: 'comment' }, line) : line]))));
}

export async function connectView(main) {
  const [keys, tables] = await Promise.all([api.keys(), api.tables()]);
  const url = api.origin;
  const pinned = tables.flatMap(t => t.columns.filter(c => c.lock).map(c => `'${t.name}.${c.name}'`));
  const firstLocked = tables.find(t => t.access === 'owner' && t.columns.some(c => c.lock));
  const firstOwned = (firstLocked || tables.find(t => t.access === 'owner'))?.name || 'notes';

  const client = `import { createClient } from '${url}/sdk/db.js'

const db = await createClient('${url}', {
  // Refuse to run if the server ever stops listing these as locked.
  pinned: [${pinned.join(', ')}],
})

// A new user: the keys are made on this device. Show the recovery code once.
// A returning user: db.auth.signIn({ email, password }) instead.
const up = await db.auth.signUp({ email, password })
if (up.data?.recoveryCode) showOnce(up.data.recoveryCode)
if (up.error) throw new Error(up.error.message)

// Locked columns are encrypted on this device before the request is built.
const { data, error } = await db.from('${firstOwned}').select('*').limit(20)`;

  const backend = `import { createServiceClient, isLocked } from '${url}/sdk/db.js'

const db = createServiceClient('${url}', process.env.HAYSTASH_SERVICE_KEY)
const { data, error } = await db.from('${firstOwned}').select('*')
// Locked values come back as ciphertext: isLocked(value) === true`;

  const cli = (hosted() ? `# Make a token on the CLI tokens page first.
export HAYSTASH_URL=${cliUrl() || url}
export HAYSTASH_CLI_TOKEN=<your CLI token>
` : `export HAYSTASH_URL=${url}
export HAYSTASH_ADMIN_TOKEN=$(cat .haystash-db/admin.token)   # in the server's data directory
`) + `
# Copy tables from an existing database. Map the column that names each row's user to owner.
haystash import postgres postgres://user@host/app --tables notes,profiles --owner notes=user_id
haystash import mongodb mongodb://host --db app --collections notes --owner notes=userId

# Bring users across with their password hashes (bcrypt or Argon2). They keep their passwords.
haystash import users --from postgres://user@host/app --source users \\
  --id id --email email --hash password_hash --name name

# See what locking a column would do, then lock it.
haystash lock notes.body --dry-run
haystash lock notes.body`;

  const keySlot = h('div');
  const drawKey = k => mount(keySlot, h('div', { class: 'key-line' },
    h('div', null,
      h('p', { class: 'key-mask mono' }, 'hsk_', h('span', { class: 'mask', 'aria-label': 'hidden characters' }, '•'.repeat(12)), k.suffix),
      h('p', { class: 'help' }, hosted()
        ? `Created ${date(k.created)}. The key itself is shown only once, when it is made: when the project was created, or here after Rotate. Only its hash is stored.`
        : `Created ${date(k.created)}. The key itself is shown only once, when it is made: the server printed it at its first start, and Rotate shows the new one here. Only its hash is stored.`)),
    h('button', { class: 'btn secondary', type: 'button', onclick: rotate }, 'Rotate key')));

  async function rotate() {
    const r = await confirmTyped({
      title: 'Rotate the service key', phrase: 'rotate', action: 'Rotate key',
      body: [h('p', null, 'Creates a new service key and stops accepting the current one at once. Every backend using it fails until you give it the new key.')],
      run: () => api.rotateKey(),
    });
    if (!r) return;
    drawKey({ suffix: r.key.slice(-4), created: r.created });
    sheet({
      label: 'New service key',
      render: close => h('div', null, sheetHead('New service key', 'Copy it now. This is the only time it is shown.', close),
        h('div', { class: 'sheet-body' },
          h('pre', { class: 'secret' }, r.key),
          h('p', { class: 'help' }, 'Keep it on your backend only. Anyone with it can read and write every table, but sees locked columns only as ciphertext.'),
          h('footer', { class: 'sheet-foot' }, copyButton(r.key, 'Copy key', 'Service key copied'), h('button', { class: 'btn primary', type: 'button', onclick: () => close() }, 'Done')))),
    });
    toast('Service key rotated');
  }
  drawKey(keys);

  mount(main, h('div', { class: 'page' },
    h('header', { class: 'page-head' }, h('h1', null, 'Connect')),
    h('p', { class: 'lede' }, 'Everything an app, a backend or the command-line tool needs to reach this database.'),
    h('section', { class: 'block', 'aria-labelledby': 'url-h' },
      h('div', { class: 'block-head' }, h('h2', { id: 'url-h' }, 'Server URL')),
      h('div', { class: 'key-line' }, h('p', { class: 'mono url' }, url), copyButton(url, 'Copy', 'URL copied')),
      hosted()
        ? h('p', { class: 'help' }, 'Browser apps need their address listed under Allowed app addresses in ', h('a', { href: href('settings') }, 'Settings'), '.')
        : h('p', { class: 'help' }, 'Browser apps on another origin need it listed in ', h('code', null, 'HAYSTASH_ORIGINS'), ' on the server.')),
    hosted() ? h('section', { class: 'block', 'aria-labelledby': 'tok-h' },
      h('div', { class: 'block-head' }, h('h2', { id: 'tok-h' }, 'Command-line tool'),
        h('p', { class: 'help' }, 'The command-line tool signs in with a CLI token made for this project on the ', h('a', { href: href('cli') }, 'CLI tokens'), ' page. A token works only for this project and can be revoked at any time.'))) : h('section', { class: 'block', 'aria-labelledby': 'tok-h' },
      h('div', { class: 'block-head' }, h('h2', { id: 'tok-h' }, 'Admin token'),
        h('p', { class: 'help' }, 'For this console and the command-line tool. It is in ', h('code', null, '<data dir>/admin.token'), ' on the server; the data directory is ', h('code', null, '.haystash-db'), ' unless the server was started with ', h('code', null, 'HAYSTASH_DATA_DIR'), '. Anyone with it can change every table and manage every user, but cannot read locked values.'))),
    h('section', { class: 'block', 'aria-labelledby': 'key-h' },
      h('div', { class: 'block-head' }, h('h2', { id: 'key-h' }, 'Service key'),
        h('p', { class: 'help' }, 'For your backend. It reaches every row in every table, but locked columns only as ciphertext, and it can write only null to them.')),
      keySlot),
    h('section', { class: 'block', 'aria-labelledby': 'qs-h' },
      h('div', { class: 'block-head' }, h('h2', { id: 'qs-h' }, 'In your app'),
        h('p', { class: 'help' }, 'The client is served by this server, so a page can import it with no build step. Each user’s device holds the keys for their locked values.')),
      code(client, 'Browser'),
      code(backend, 'Backend')),
    h('section', { class: 'block', 'aria-labelledby': 'cli-h' },
      h('div', { class: 'block-head' }, h('h2', { id: 'cli-h' }, 'Import with the command-line tool'),
        h('p', { class: 'help' }, 'Every import can be run again: tables that already exist are reported and skipped.')),
      code(cli, 'Shell'))));
}

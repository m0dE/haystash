// `haystash import users` (SPEC §9, §7 item 1): read accounts from the source and send them to
// `/admin/import/users` in batches. A password hash is never printed, logged or returned: only
// counts, reasons and email addresses leave this module.

export const USER_BATCH = 1000; // the server takes up to 10000 per request

const EXAMPLES = 3;

/**
 * @param {object} a
 * @param {import('./client.js').AdminClient|null} a.client  null for a dry run without a server
 * @param {object} a.source  postgresSource or mongoSource
 * @param {object} a.opts    { table, id, email, hash, name, where, filter, dryRun }
 */
export async function importUsers({ client, source, opts, io }) {
  const result = {
    command: 'import users',
    dry_run: !!opts.dryRun,
    table: opts.table,
    read: 0,
    sent: 0,
    imported: 0,
    skipped: [],
  };
  const skipped = new Map();
  const skip = (reason, email) => {
    let s = skipped.get(reason);
    if (!s) skipped.set(reason, (s = { reason, count: 0, examples: [] }));
    s.count++;
    if (email && s.examples.length < EXAMPLES) s.examples.push(email);
  };

  let batch = [];
  const send = async () => {
    if (!batch.length) return;
    const users = batch;
    batch = [];
    result.sent += users.length;
    if (opts.dryRun) return;
    const r = await client.importUsers(users);
    result.imported += r.imported;
    for (const s of r.skipped) skip(s.reason, s.email);
    io.progress(`users: ${result.imported} imported, ${result.sent - result.imported} skipped by the Key Gate so far`);
  };

  for await (const u of source.users(opts)) {
    result.read++;
    const email = u.email?.trim();
    if (!u.hash) {
      skip('empty password hash (an account that signs in another way; it cannot be claimed with a password)', email);
      continue;
    }
    if (!u.id) {
      skip(`no id in ${opts.id}`, email);
      continue;
    }
    if (!email) {
      skip(`no email in ${opts.email}`, null);
      continue;
    }
    const user = { id: u.id, email, password_hash: u.hash };
    if (u.name) user.name = u.name;
    batch.push(user);
    if (batch.length >= USER_BATCH) await send();
  }
  await send();
  result.skipped = [...skipped.values()].sort((a, b) => b.count - a.count);
  return result;
}

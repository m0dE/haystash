// The only place that prints. Results go to stdout, progress and warnings to stderr. Every
// line passes through `redact`, which removes the admin token and any source password, so a
// secret cannot reach the terminal even through an error message we did not foresee, and then
// through `escapeControls`, so a name or value from a source database cannot drive the terminal.

export function createIo({ stdout = process.stdout, stderr = process.stderr, secrets = [] } = {}) {
  const clean = text => escapeControls(redact(String(text), secrets));
  return {
    secrets,
    progress: msg => stderr.write(`  … ${clean(msg)}\n`),
    warn: msg => stderr.write(`warning: ${clean(msg)}\n`),
    error: msg => stderr.write(`error: ${clean(msg)}\n`),
    print: text => stdout.write(clean(text).replace(/\n?$/, '\n')),
  };
}

/** Replace every occurrence of each secret (and its URL-encoded form) with `***`. */
function redact(text, secrets) {
  let out = text;
  for (const s of secrets) {
    if (!s || s.length < 4) continue;
    for (const form of new Set([s, encodeURIComponent(s)])) out = out.split(form).join('***');
  }
  return out;
}

// C0 controls but the newline, DEL, C1 controls, and the bidirectional overrides and isolates.
// eslint-disable-next-line no-control-regex
const CONTROLS = /[\x00-\x09\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g;

/**
 * Write every control character as `\uXXXX` (escape sequences, carriage returns, bells and the
 * like reach the terminal as text). The same spelling is a valid JSON escape, so `--json` output
 * still parses to the same value.
 */
function escapeControls(text) {
  return text.replace(CONTROLS, ch => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

/** The password (and the whole userinfo) of a source URL, to redact. */
export function urlSecrets(url) {
  const m = /^[a-z+]+:\/\/([^@/]*)@/i.exec(url ?? '');
  if (!m) return [];
  const userinfo = m[1];
  const colon = userinfo.indexOf(':');
  const out = [];
  if (colon >= 0) {
    const pw = userinfo.slice(colon + 1);
    out.push(pw);
    try {
      out.push(decodeURIComponent(pw));
    } catch { /* not encoded */ }
  }
  return out.filter(s => s.length >= 4);
}

// ---- Tables --------------------------------------------------------------------------------------

function table(rows, { right = [] } = {}) {
  const widths = rows[0].map((_, i) => Math.max(...rows.map(r => String(r[i] ?? '').length)));
  return rows
    .map(r => r.map((c, i) => (right.includes(i) ? String(c ?? '').padStart(widths[i]) : String(c ?? '').padEnd(widths[i]))).join('  ').trimEnd())
    .join('\n');
}

const indent = (text, n = 2) => text.split('\n').map(l => (l ? ' '.repeat(n) + l : l)).join('\n');
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

// ---- Commands ------------------------------------------------------------------------------------

export function render(r) {
  switch (r.command) {
    case 'status': return renderStatus(r);
    case 'access': return renderAccess(r);
    case 'import postgres':
    case 'import mongodb': return renderImport(r);
    case 'import users': return renderUsers(r);
    case 'lock': return renderLock(r);
    default: return JSON.stringify(r, null, 2);
  }
}

function renderStatus(o) {
  return [
    `Haystash DB at ${o.server}`,
    `  Connection:        ${o.connection}`,
    `  Project:           ${o.project}`,
    `  Postgres:          ${o.postgres}`,
    `  Tables:            ${o.tables}`,
    `  Locked columns:    ${o.locked_columns} locked${o.locking_columns ? `, ${o.locking_columns} still locking (${o.waiting_cells === null ? 'waiting values not counted' : `${plural(o.waiting_cells, 'value')} waiting`})` : ''}`,
    `  Users:             ${o.users}`,
    `  Imported users:    ${o.imported_unclaimed} not signed in yet`,
    `  Manifest version:  ${o.manifest_version}`,
  ].join('\n');
}

const ACCESS_MEANS = {
  private: 'Only your backend (with the service key) and the admin API can reach it.',
  owner: 'Each signed-in user can read and change only the rows whose owner is their id.',
  public_read: 'Anyone can read every row; signed-in users can change only their own rows.',
};

function renderAccess(r) {
  const lines = [`${r.table}: access is now ${r.access}.`, ACCESS_MEANS[r.access] ?? ''];
  if (r.policies_intact === false) lines.push('Warning: the table\'s policies were changed by hand; users cannot reach it until they match again.');
  return lines.filter(Boolean).join('\n');
}

function skippedTotal(t) {
  return Object.values(t.skipped).reduce((a, b) => a + b, 0);
}

function renderImport(r) {
  const out = [];
  out.push(r.dry_run ? `Dry run: reading ${r.source}. Nothing is created or changed.` : `Importing from ${r.source}`);
  for (const t of r.tables) {
    if (!t.columns.length || !(r.dry_run || ['created', 'appended'].includes(t.status) || t.status === 'refused')) continue;
    out.push('');
    out.push(`${t.target}  ←  ${t.source}`);
    out.push(indent(table([
      ['source', 'column', 'type', 'null', 'notes'],
      ...t.columns.map(c => [c.source, c.name, c.type, c.primary_key ? 'primary key' : c.nullable ? 'yes' : 'no', c.note ?? '']),
    ])));
  }
  out.push('');
  out.push(table([
    ['Source', 'Target', 'Result', 'Read', 'Written', 'Already there', 'Skipped'],
    ...r.tables.map(t => [t.source, t.target, t.status, t.read, t.written, t.already_present, skippedTotal(t)]),
  ], { right: [3, 4, 5, 6] }));
  for (const t of r.tables) {
    const lines = [];
    if (t.error) lines.push(`${t.status === 'refused' ? 'Refused' : 'Failed'}: ${t.error}`);
    for (const [reason, n] of Object.entries(t.skipped)) lines.push(`skipped ${n}: ${reason}`);
    for (const n of t.notes) lines.push(n);
    if (t.access) lines.push(`access set to ${t.access}`);
    if (lines.length) {
      out.push('');
      out.push(`${t.target}:`);
      out.push(...lines.map(l => `  - ${l}`));
    }
  }
  if (r.stopped) out.push('', renderStopped(r.stopped));
  out.push(...nextSteps(r.next));
  return out.join('\n');
}

/** The "Next:" block of a result's next steps, after a blank line; none without any. */
function nextSteps(next) {
  return next?.length ? ['', 'Next:', ...next.map(n => `  ${n}`)] : [];
}

/** The import stopped at rows whose owner the Key Gate does not know: why, and the ways forward. */
function renderStopped(s) {
  const examples = s.examples.map(e => (e === null || e === undefined ? '(no owner)' : typeof e === 'string' ? JSON.stringify(e) : String(e)));
  return [
    `Stopped at ${s.table}: rows ${s.rows[0]}–${s.rows[1]} (in read order) include ${s.count ?? 'some'} whose owner is not a user or imported user in the Key Gate${examples.length ? `, for example ${examples.join(', ')}` : ''}.`,
    `Such rows would block every lock on the table, so the server refused them and nothing more was imported or changed${s.last_batch ? '' : '; the rows after these were not checked yet'}.`,
    'Two ways forward:',
    '  - import those users first (haystash import users …), then run the same command with --append;',
    '  - or leave such rows out: run the same command with --skip-unknown-owners --append.',
  ].join('\n');
}

function renderUsers(r) {
  const out = [];
  out.push(`${r.dry_run ? 'Dry run: users that would be sent' : 'Users'} from ${r.source} (${r.table})`);
  out.push(`  Read: ${r.read}   Sent to the Key Gate: ${r.sent}${r.dry_run ? '' : `   Imported: ${r.imported}`}`);
  if (r.skipped.length) {
    out.push('  Skipped:');
    out.push(indent(table(r.skipped.map(s => [s.count, s.reason, s.examples.length ? `e.g. ${s.examples.join(', ')}` : '']), { right: [0] }), 4));
  }
  if (!r.dry_run && r.imported) {
    out.push(r.external
      ? '  Imported users get their keys when they first sign in through your app (with a ticket from your backend).'
      : '  Imported users get their keys when they first sign in with their old password.');
  }
  out.push(...nextSteps(r.next));
  return out.join('\n');
}

const BLOCKER_FIX = {
  no_primary_key: 'Give the table a single-column primary key (in the source), then import it again.',
  no_owner_column: 'The table needs a text column "owner", not null, holding user ids: import it again with --owner <table>=<column>.',
  access_public_read: 'Make the table owner or private first: haystash access <table> owner',
  rows_without_owner: 'Import the missing users (haystash import users …), re-import the table with --skip-unknown-owners, or delete those rows.',
  column_is_primary_key: 'The primary key cannot be locked; lock another column.',
  column_is_owner: 'The owner column cannot be locked; lock another column.',
  already_locked: 'Nothing to do: it is locked already.',
  column_has_index: 'Drop the index on this column first (in Postgres).',
  column_has_default: 'Drop the column\'s default first (in Postgres).',
  column_has_foreign_key: 'Drop the foreign key on this column first (in Postgres).',
  column_is_generated: 'A generated column cannot be locked.',
  column_has_dependents: 'Something (a view, a constraint, a policy) depends on this column; drop it first.',
  unsupported_type: 'Convert the column to one of the supported types first.',
  unrepresentable_values: 'Set those values (NaN, infinities, or JSON numbers too large to keep exactly) to NULL or a finite value first.',
  value_too_large: 'Shorten those values (over 1 MiB) or set them to NULL first.',
  column_name_too_long: 'The name is too long for the lock constraint; import the table again with a shorter column name.',
};

/** `sealed, waiting` counts of a lock state; a count the server did not finish is "not counted". */
export function lockCounts(lock) {
  const sealed = lock.sealed_rows === null || lock.device_rows === null ? 'not counted' : lock.sealed_rows + lock.device_rows;
  return `${sealed} sealed, ${lock.waiting_rows ?? 'not counted'} waiting`;
}

/** What to do about a blocker; `current` is the column's lock state when it has one. */
function blockerFix(b, rep, current) {
  if (b.code === 'already_locked' && current?.state === 'locking') {
    return `nothing; ${rep.table}.${rep.column} is still locking (${lockCounts(current)}): it becomes locked when the last waiting owner signs in. Follow it with haystash status.`;
  }
  return (BLOCKER_FIX[b.code] ?? 'see the console').replace('<table>', rep.table);
}

function renderReport(rep, current = null) {
  const out = [];
  out.push(`Locking ${rep.table}.${rep.column} (${rep.type})`);
  const values = rep.rows_total - rep.rows_null;
  out.push(`  ${plural(rep.rows_total, 'row')}; ${plural(rep.rows_null, 'is', 'are')} empty (NULL) and will stay empty.`);
  if (values === 0) out.push('  There are no values to seal: the column will be locked at once.');
  out.push(`  ${plural(rep.rows_sealable_now, 'value')} will be sealed right away: ${rep.rows_sealable_now === 1 ? 'its owner has' : 'their owners have'} keys.`);
  if (rep.rows_waiting) {
    out.push(`  ${plural(rep.rows_waiting, 'value')} will wait for a first sign-in by ${plural(rep.owners_waiting, 'user')} (imported, not signed in yet).`);
    out.push('    Until then the database still holds them readable, marked as waiting.');
  }
  if (rep.rows_owner_without_keys) {
    out.push(`  ${plural(rep.rows_owner_without_keys, 'value')} belong${rep.rows_owner_without_keys === 1 ? 's' : ''} to accounts that are active but have no keys, which should not happen; they stay waiting. The server logs it; check those accounts in the console.`);
  }
  if (rep.rows_owner_deleted) out.push(`  ${plural(rep.rows_owner_deleted, 'value')} belong${rep.rows_owner_deleted === 1 ? 's' : ''} to deleted accounts and will be removed.`);
  if (rep.blockers.length) {
    out.push('');
    out.push(`The lock cannot start: ${plural(rep.blockers.length, 'blocker')}.`);
    for (const b of rep.blockers) {
      out.push(`  - ${b.detail}${b.count ? ` (${b.count})` : ''}`);
      out.push(`    What to do: ${blockerFix(b, rep, current)} [${b.code}]`);
    }
  } else {
    out.push('');
    out.push('No blockers.');
  }
  return out.join('\n');
}

/** A count the server may leave `null` when counting took too long (SPEC §6.3). */
const counted = (n, what) => (n === null || n === undefined ? `${what} values not counted` : `${n} ${what}`);

function progressText(p) {
  const sealed = p.sealed_rows === null || p.device_rows === null ? null : p.sealed_rows + p.device_rows;
  return `${counted(sealed, 'sealed')}, ${counted(p.waiting_rows, 'waiting')}`;
}

function renderLock(r) {
  const out = [renderReport(r.report, r.current)];
  const target = `${r.table}.${r.column}`;
  if (r.dry_run) {
    if (!r.blocked) out.push(`To lock it: haystash lock ${target}`);
    return out.join('\n');
  }
  if (r.blocked) return out.join('\n');
  if (r.aborted) {
    out.push(`Not locked: the confirmation did not match ${target}.`);
    return out.join('\n');
  }
  out.push('');
  const p = r.progress;
  if (r.state === 'locked') {
    out.push(`${target} is locked: every value in it is now sealed.`);
    out.push('Older copies of the rows can remain in the table file until a scrub (console, or POST /admin/tables/<table>/scrub), and in backups made before the lock.');
  } else if (r.waiting_for_users) {
    out.push(`${target} is locking: ${p.sealed_rows + p.device_rows} values sealed, ${p.waiting_rows} waiting for their owners' first sign-in.`);
    out.push('The column becomes locked when the last of those users signs in. To finish sooner, purge the waiting values in the console (they are deleted).');
  } else if (r.stalled) {
    out.push(`${target} is locking: ${progressText(p)}. ${p.waiting_rows === null ? 'The server could not count the cells in time.' : 'The count of waiting values stopped going down.'} The server keeps sealing every 60 s; check again with haystash status or in the console.`);
  } else if (p) {
    out.push(`${target} is ${r.state}: ${progressText(p)}. Follow it in the console or with haystash status.`);
  } else {
    out.push(`${target} is ${r.state}.`);
  }
  if (r.state === 'locking' && r.report.rows_waiting > 0) {
    out.push('The waiting values stay readable in the database until each owner next signs in; see progress with haystash status.');
  }
  out.push(...r.notes);
  return out.join('\n');
}

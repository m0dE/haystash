// The move, step by step, with the haystash CLI (packages/cli). It only reads MongoDB.
//   node migrate.mjs
//
// 1. Users with their bcrypt hashes go to the Key Gate (dry run first).
// 2. The profiles collection becomes a Postgres table, each row owned by its player (dry run first).
// 3. Access: each signed-in player reaches only their own row.
// 4. The private columns are locked (dry run first, then the lock).
// 5. The counts the console shows: values sealed, and values waiting for players who have not
//    signed in yet.
//
// Run it once. A second run is refused before anything is sent: the table is already there and
// its columns are locked, which cannot be undone (docs/db/MIGRATING.md, "Undoing things").

import { mongoUrl, haystashUrl, PRIVATE, step, say, note, haystash, admin, lockTable, table } from './config.mjs';

const source = mongoUrl;

step(`Connecting to Haystash DB at ${haystashUrl}`);
await haystash(['status']);

const existing = await admin('GET', '/admin/tables/profiles');
if (existing.status === 200) {
  say('', 'Refused: Haystash DB already has a table "profiles", so this migration has run before.');
  say('Nothing was changed. Locked columns cannot be unlocked, and importing again would only skip what is there.');
  say('To see where things stand: node after.mjs (or haystash status). To start over, use a fresh server');
  say('(another HAYSTASH_DEV_DB and HAYSTASH_DATA_DIR) and run node seed.mjs and node migrate.mjs again.');
  process.exit(3);
}
if (existing.status !== 404) throw new Error(`GET /admin/tables/profiles: ${existing.status} ${JSON.stringify(existing.body)}`);

const users = ['import', 'users', '--from', source, '--source', 'users',
  '--id', '_id', '--email', 'email', '--hash', 'passwordHash', '--name', 'username'];

step('1. Users, with their password hashes: dry run');
note('  Each player keeps their id (the ObjectId as hex) and their password. Their email and hash',
  '  go to the Key Gate, never into a table.');
await haystash([...users, '--dry-run']);

step('1. Users: import');
await haystash(users);
note('  Dee signs in with Discord, so the old app has no hash for her: she is skipped. Her profile',
  '  will be left out below and keep being served by the old app (or import her with --external',
  '  if the app signs its players in itself; docs/db/MIGRATING.md).');

const profiles = ['import', 'mongodb', source, '--collections', 'profiles',
  '--owner', 'profiles=userId', '--skip-unknown-owners'];

step('2. The profiles collection: dry run');
await haystash([...profiles, '--dry-run']);

step('2. The profiles collection: import');
await haystash(profiles);

step('3. Access: each player reaches only their own row');
await haystash(['access', 'profiles', 'owner']);
note('  displayName, level and bio stay ordinary columns: your backend and the admin API read them,',
  '  and you can still query, sort and index them.');

step(`4. Lock the private columns (${PRIVATE.join(', ')}): dry runs`);
for (const c of PRIVATE) await haystash(['lock', `profiles.${c}`, '--dry-run']);

step('4. Lock them');
note('  This cannot be undone. From now on every device encrypts these columns before sending.');
for (const c of PRIVATE) await haystash(['lock', `profiles.${c}`, '--yes']);

step('5. Where it stands (what the console shows)');
await haystash(['status']);
say('');
table(await lockTable('profiles'), ['column', 'state', 'on devices', 'sealed', 'waiting']);
note('', '  Waiting values are still readable in Postgres, marked hs0., until their owner first signs in',
  '  with their old password: then the server seals them and the player\'s device re-encrypts them.');
say('', 'Next: node after.mjs            (signs in as Ada with her old password)');

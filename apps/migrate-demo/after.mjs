// After the move: a player signs in with their OLD password through the JS client, reads their
// profile with the private fields opened on their device, and we look at what Postgres holds.
//   node after.mjs [ada|bo|cy]        (default ada)
//
// Each player's device is kept in MIGRATE_DEMO_STATE (default .state/<player>.json), so a second
// run is the same device. Delete that file after the first sign-in and the account needs its
// recovery code on the "new" device, exactly as in a real app.

import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { connect, login, myProfile, takeRecoveryCode } from './new-app.mjs';
import { haystashUrl, stateDir, PRIVATE, step, say, note, table, storedProfiles, cellKind, lockTable } from './config.mjs';
import { USERS } from './data.mjs';

const who = process.argv[2] ?? 'ada';
const player = USERS.find(u => u.key === who && u.password);
if (!player) {
  console.error(`after.mjs: no player "${who}" who signs in with a password; choose one of ${USERS.filter(u => u.password).map(u => u.key).join(', ')}`);
  process.exit(2);
}

const kinds = row => PRIVATE.map(c => `${c}: ${cellKind(row[c])}`).join(', ');
const showStored = async title => {
  step(title);
  const rows = await storedProfiles();
  table(rows, ['owner', 'displayName', ...PRIVATE]);
  return rows;
};

const before = await showStored('What Postgres holds now');
note('', '  hs0."…" is a Waiting cell: the value is still readable, marked, because its owner has no keys',
  '  yet. hs1.k.… is a Device cell, encrypted on the owner\'s device. hs1.s.… is Sealed, by the server,',
  '  to the owner\'s public key. Neither of the last two can be read without the owner\'s device.');

mkdirSync(stateDir, { recursive: true, mode: 0o700 });
const db = await connect(haystashUrl, join(stateDir, `${who}.json`));

step(`${player.email} signs in with the password from the old app`);
const r = await login(db, player.email, player.password);
if (r.error) {
  console.error(`  sign-in failed: ${r.error.code}: ${r.error.message}`);
  process.exit(1);
}
const code = takeRecoveryCode();
say(`  status: ${r.data.status}   user id: ${db.auth.user?.id} (the old MongoDB _id)`);
if (r.data.status !== 'signed_in') {
  say(`  This device has no keys for ${player.email} (its file in ${stateDir} was removed after the first`,
    '  sign-in). A real app now asks for the recovery code or an approval from another device.');
  process.exit(1);
}
if (code) {
  say('  First sign-in since the move: the account was claimed. This device made the player\'s keys,',
    '  the Key Gate re-hashed the password with Argon2 and deleted the old bcrypt hash.',
    `  Recovery code (a real app shows it once, for the player to keep): ${code}`);
} else {
  say('  Signed in again on the same device: the account was claimed on an earlier run.');
}

step('The app reads the player\'s profile');
const p = await myProfile(db);
if (p.error) {
  console.error(`  read failed: ${p.error.code}: ${p.error.message}`);
  process.exit(1);
}
say('  What the app sees (opened on this device):');
say(`    ${JSON.stringify(p.data)}`);
say('  What the server sent for the same row:');
say(`    ${JSON.stringify(Object.fromEntries(Object.entries(p.stored).map(([k, v]) => [k, typeof v === 'string' && v.length > 48 ? `${v.slice(0, 44)}…` : v])))}`);

// The client re-encrypts Sealed and Waiting cells as Device cells in the background after a read.
const owner = db.auth.user.id;
let mine;
for (let i = 0; i < 50; i++) {
  mine = (await storedProfiles()).find(row => row.owner === owner);
  if (PRIVATE.every(c => ['device', 'empty'].includes(cellKind(mine[c])))) break;
  await new Promise(res => setTimeout(res, 200));
}

step('The old password still works');
await db.auth.signOut();
const again = await login(db, player.email, player.password);
say(`  sign out, sign in again with the same password: ${again.error ? `${again.error.code}` : again.data.status}`);
await db.auth.signOut();

const after = await showStored('What Postgres holds now');
const was = before.find(row => row.owner === owner);
say('', `  ${player.username}'s row before: ${kinds(was)}`, `  ${player.username}'s row now:    ${kinds(mine)}`);
const waiting = after.filter(row => PRIVATE.some(c => cellKind(row[c]) === 'waiting'));
if (waiting.length) {
  note(`  Still waiting (readable, marked hs0.): ${waiting.map(w => w.displayName).join(', ')}. They settle the same way when`,
    '  each signs in. To stop waiting, purge in the console: their values are deleted (docs/db/MIGRATING.md).');
}

step('The counts the console shows');
table(await lockTable('profiles'), ['column', 'state', 'on devices', 'sealed', 'waiting']);

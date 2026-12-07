// Before the move: the old app works, and everything it stores is readable in the database.
//   node before.mjs

import { connect, login, myProfile } from './old-app.mjs';
import { mongoUrl, step, say, note, table } from './config.mjs';
import { USERS } from './data.mjs';

const { client, db } = await connect(mongoUrl);
try {
  const ada = USERS[0];
  step('The old app: Ada signs in and opens her profile');
  const user = await login(db, ada.email, ada.password);
  if (!user) throw new Error('the old app could not sign Ada in: run node seed.mjs first');
  say(`  login(${ada.email}): ok, user ${user._id}`);
  say(`  myProfile(): ${JSON.stringify(await myProfile(db, user))}`);

  step('What MongoDB holds (anyone with database access, a backup or a dump sees this)');
  const profiles = await db.collection('profiles').find({}, { projection: { _id: 0, updatedAt: 0, bio: 0 } }).toArray();
  table(profiles.map(p => ({ ...p, userId: String(p.userId), birthDate: p.birthDate?.toISOString().slice(0, 10) })),
    ['userId', 'displayName', 'level', 'realName', 'birthDate', 'privateNotes']);
  const users = await db.collection('users').find().toArray();
  say('');
  table(users.map(u => ({ _id: String(u._id), email: u.email, passwordHash: u.passwordHash || '(empty)' })), ['_id', 'email', 'passwordHash']);
  note('', '  Real names, birthdays and private notes are plain text, readable by the server, every',
    '  admin, every backup and anyone who copies the database.');
  say('', 'Next: node migrate.mjs');
} finally {
  await client.close();
}

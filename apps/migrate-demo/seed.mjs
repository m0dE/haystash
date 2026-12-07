// Fill the old app's MongoDB with a few players: `users` (email, bcrypt hash, username) and
// `profiles` (public and private fields). Replaces only these two collections in MONGO_URL's
// database.
//   node seed.mjs

import bcrypt from 'bcryptjs';
import { connect } from './old-app.mjs';
import { mongoUrl, step, say, table } from './config.mjs';
import { USERS, PROFILES } from './data.mjs';

const { client, db } = await connect(mongoUrl);
try {
  step(`Seeding the old app's MongoDB (${mongoUrl.replace(/\/\/[^@/]*@/, '//')})`);
  await db.collection('users').drop().catch(() => {});
  await db.collection('profiles').drop().catch(() => {});

  const ids = {};
  for (const u of USERS) {
    const r = await db.collection('users').insertOne({
      email: u.email,
      username: u.username,
      // bcrypt, cost 10, as the old app stored it; empty for a player who signs in with Discord.
      passwordHash: u.password ? await bcrypt.hash(u.password, 10) : '',
      createdAt: new Date('2025-06-01T12:00:00Z'),
    });
    ids[u.key] = r.insertedId;
  }
  for (const [key, p] of Object.entries(PROFILES)) {
    await db.collection('profiles').insertOne({ userId: ids[key], ...p, updatedAt: new Date('2026-11-20T09:30:00Z') });
  }
  await db.collection('users').createIndex({ email: 1 }, { unique: true });
  await db.collection('profiles').createIndex({ userId: 1 }, { unique: true });

  say(`  users:    ${await db.collection('users').countDocuments()} documents`);
  say(`  profiles: ${await db.collection('profiles').countDocuments()} documents`);
  table(USERS.map(u => ({ email: u.email, username: u.username, 'signs in with': u.password ? 'password (bcrypt)' : 'Discord (no hash)' })),
    ['email', 'username', 'signs in with']);
  say('', 'Next: node before.mjs');
} finally {
  await client.close();
}

// The old app's data code, as it was before the move: MongoDB, with its own password check.
// before.mjs uses it. Compare new-app.mjs, the same two functions on Haystash DB.

import { MongoClient } from 'mongodb';
import bcrypt from 'bcryptjs';

export async function connect(mongoUrl) {
  const client = new MongoClient(mongoUrl, { serverSelectionTimeoutMS: 3000 });
  await client.connect();
  return { client, db: client.db() };
}

/** Sign in: the app looks the user up and checks the bcrypt hash itself. */
export async function login(db, email, password) {
  const user = await db.collection('users').findOne({ email: email.toLowerCase() });
  if (!user?.passwordHash || !(await bcrypt.compare(password, user.passwordHash))) return null;
  return user;
}

/** The signed-in player's own profile, private fields included. */
export async function myProfile(db, user) {
  return db.collection('profiles').findOne(
    { userId: user._id },
    { projection: { _id: 0, displayName: 1, level: 1, realName: 1, birthDate: 1, privateNotes: 1 } },
  );
}

// The same data code after the move: Haystash DB through its JS client. after.mjs uses it.
// Compare old-app.mjs. The password check moved to the Key Gate, and the private columns are
// opened on the player's device: the server only ever holds them encrypted.

import { createClient, fileStorage } from '@haystash/db';

export const PINNED = ['profiles.realName', 'profiles.birthDate', 'profiles.privateNotes'];

/** One device. `pinned` refuses to run unless the server says these columns are locked. */
export function connect(url, deviceFile) {
  return createClient(url, { pinned: PINNED, storage: fileStorage(deviceFile), persistSession: false });
}

/** Sign in with the same email and password as before. */
export async function login(db, email, password) {
  const r = await db.auth.signIn({ email, password });
  if (r.data?.recoveryCode) showOnce(r.data.recoveryCode); // first sign-in after the move only
  return r;
}

/** The signed-in player's own profile, private fields included. Owner access returns only
 * their own row, so there is nothing to filter on. */
export function myProfile(db) {
  return db.from('profiles')
    .select('displayName, level, realName, birthDate, privateNotes')
    .includeStored() // only for this walkthrough: also return the cells as the server sent them
    .single();
}

/** A real app shows the recovery code once, in its own UI; here it goes to the terminal. */
let shown = null;
function showOnce(code) { shown = code; }
export const takeRecoveryCode = () => { const c = shown; shown = null; return c; };

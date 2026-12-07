// The one Haystash client of this page. It runs in the browser: it holds this device's keys
// (in IndexedDB, under a key the page cannot read out) and encrypts locked columns before they
// are sent. It never sees the backend key, and needs none.
import { createClient } from '@haystash/db';

// Set by vite.config.js: '' in development (this page's origin; Vite forwards /v1 and /gate to
// Haystash), the Haystash address in a build.
const url = __HAYSTASH_URL__ || window.location.origin;

let client;
/**
 * Connect once. `pinned` makes the client refuse to run unless the server's signed list of
 * locked columns includes notes.body, so a server that "forgot" to lock it cannot get bodies
 * in the clear. Rejects with `manifest_pin_missing` before `npm run setup` has run.
 */
export function connect() {
  return (client ??= createClient(url, { pinned: ['notes.body'] }));
}

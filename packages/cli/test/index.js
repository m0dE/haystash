// `node --test packages/cli/test/` runs this file: Node 22 treats a directory argument as a
// module, not a glob. It loads every *.test.mjs here, so they all run (one after another, in one
// process, sharing one private mongod).

import { readdirSync } from 'node:fs';

for (const f of readdirSync(new URL('.', import.meta.url)).filter(f => f.endsWith('.test.mjs')).sort()) {
  await import(new URL(f, import.meta.url));
}

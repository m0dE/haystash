// npm run dev: the backend (server/index.js, restarted when a file under server/ changes) and
// Vite, together. Open http://localhost:5173: Vite serves the frontend and forwards /api to the
// backend and /v1 and /gate to Haystash, so the browser talks to one origin. Ctrl-C stops both.
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';

if (existsSync('.env')) process.loadEnvFile('.env');

const children = [
  spawn(process.execPath, ['--watch-path=server', 'server/index.js'], {
    stdio: 'inherit',
    env: { ...process.env, SERVE_FRONTEND: '0' }, // Vite serves the frontend in development
  }),
  spawn(process.execPath, ['node_modules/vite/bin/vite.js'], { stdio: 'inherit' }),
];

let stopping = false;
function stop(code) {
  if (stopping) return;
  stopping = true;
  for (const c of children) if (c.exitCode === null) c.kill('SIGTERM');
  process.exitCode = code;
}
for (const c of children) c.on('exit', code => stop(code ?? 0));
process.on('SIGINT', () => stop(130));
process.on('SIGTERM', () => stop(143));

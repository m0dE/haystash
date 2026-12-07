import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig(({ command, mode }) => {
  // Every variable from .env and the shell; only for this file. The browser gets VITE_* ones
  // and __HAYSTASH_URL__ below, nothing else.
  const env = loadEnv(mode, process.cwd(), '');
  for (const [name, value] of Object.entries(env)) {
    if (name.startsWith('VITE_') && /hsk_/.test(value)) {
      throw new Error(`${name} holds a backend key (hsk_…). That key is for the backend only; remove it from VITE_ variables.`);
    }
  }
  const haystash = (env.HAYSTASH_URL || 'http://127.0.0.1:7400').replace(/\/+$/, '');
  const forward = { target: haystash, changeOrigin: true };

  return {
    plugins: [react()],
    define: {
      // In development the page calls its own origin and Vite forwards /v1 and /gate (below),
      // so the empty string here means "this page's origin". A build calls Haystash directly.
      __HAYSTASH_URL__: JSON.stringify(command === 'build' ? (env.VITE_HAYSTASH_URL || haystash).replace(/\/+$/, '') : ''),
    },
    // The client loads its WebAssembly with new URL(..., import.meta.url): keep it unbundled
    // in development so that URL points at the real file.
    optimizeDeps: { exclude: ['@haystash/db'] },
    server: {
      port: Number(env.DEV_PORT) || 5173,
      proxy: {
        '/api': `http://127.0.0.1:${env.PORT || 3001}`,
        '/v1/': forward,
        '/gate/': forward,
      },
    },
  };
});

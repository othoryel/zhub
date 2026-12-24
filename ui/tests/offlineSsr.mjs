import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';

// These harnesses only transform local source for SSR. They never serve a browser.
export function createOfflineSsrServer({ cacheDir } = {}) {
  return createServer({
    root: fileURLToPath(new URL('../', import.meta.url)),
    cacheDir,
    configFile: false,
    appType: 'custom',
    esbuild: { jsx: 'automatic' },
    server: { middlewareMode: true, ws: false, hmr: false, watch: null },
    optimizeDeps: { noDiscovery: true, include: [] },
  });
}

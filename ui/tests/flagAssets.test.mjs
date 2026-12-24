import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { readFile } from 'node:fs/promises';
import { build } from 'vite';

test('country flags stay local image assets rather than being parsed inside the entry JavaScript', async () => {
  const ui = new URL('../', import.meta.url);
  const output = await build({
    root: fileURLToPath(ui), configFile: false, publicDir: false, logLevel: 'error',
    esbuild: { jsx: 'automatic' },
    build: { write: false, target: 'es2022', rollupOptions: {
      input: fileURLToPath(new URL('src/components/IpFlag.tsx', ui)),
      preserveEntrySignatures: 'strict',
      external: ['react', 'react/jsx-runtime', '../api', '../utils/ipCountry', './ui'],
    } },
  });
  const entry = output.output.find(item => item.type === 'chunk' && item.isEntry);
  assert.ok(entry);
  assert.ok(!entry.code.includes('data:image/svg+xml'), 'the flag collection was inlined in JavaScript');
  const assets = output.output.filter(item => item.type === 'asset' && item.fileName.endsWith('.svg'));
  for (const cc of ['US', 'DE']) {
    const original = await readFile(new URL('node_modules/country-flag-icons/3x2/' + cc + '.svg', ui));
    // Rollup deduplicates identical artwork, e.g. US.svg and UM.svg.
    const asset = assets.find(item => Buffer.from(item.source).equals(original));
    assert.ok(asset, cc + ' must be available offline as the unchanged original image');
    assert.ok(entry.code.includes(asset.fileName));
  }
});

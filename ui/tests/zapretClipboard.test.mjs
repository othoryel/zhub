import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createOfflineSsrServer } from './offlineSsr.mjs';

let vite, copy;
before(async () => {
  vite = await createOfflineSsrServer();
  ({ copyDaemonEnableCommand: copy } = await vite.ssrLoadModule('/src/components/ZapretBanner.tsx'));
});
after(async () => { await vite?.close(); });

test('daemon command is not reported as copied when clipboard is missing', async () => {
  assert.equal(await copy(undefined), false);
});

test('daemon command is not reported as copied when clipboard rejects', async () => {
  const denied = Promise.reject(new Error('permission denied'));
  denied.catch(() => {}); // Exercise the false-success path without an unhandled rejection in a failing test.
  assert.equal(await copy({ writeText: () => denied }), false);
});

test('daemon command confirmation waits for the actual clipboard write', async () => {
  let release, copied = false, written;
  const wait = new Promise((resolve) => { release = resolve; });
  const result = copy({ writeText: (text) => { written = text; return wait; } })
    .then((ok) => { copied = ok; });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(copied, false);
  release();
  await result;
  assert.equal(copied, true);
  assert.equal(written, 'sudo systemctl enable --now zhub-daemon.socket');
});

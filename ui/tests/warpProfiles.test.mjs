import test from 'node:test';
import assert from 'node:assert/strict';
import { createOfflineSsrServer } from './offlineSsr.mjs';

test('WARP preview creates profiles without replacing earlier profiles or selections', async () => {
  const vite = await createOfflineSsrServer();
  try {
    const { api } = await vite.ssrLoadModule('/src/api.ts');
    const before = await api.getState();
    const wg = await api.generateWarpProfile('wireguard');
    const awg = await api.generateWarpProfile('amneziawg');
    const again = await api.generateWarpProfile('wireguard');
    assert.equal(wg.profiles.length, before.profiles.length + 1);
    assert.equal(awg.profiles.length, wg.profiles.length + 1);
    assert.equal(again.profiles.length, awg.profiles.length + 1);
    assert.deepEqual(again.profiles.slice(0, before.profiles.length), before.profiles);
    const created = [wg, awg, again].map((state) => state.profiles.at(-1));
    assert.deepEqual(created.map((p) => p.name), [
      'Cloudflare WARP', 'Cloudflare WARP (AmneziaWG)', 'Cloudflare WARP (2)',
    ]);
    assert.equal(new Set(created.map((p) => p.id)).size, 3);
    assert.deepEqual(created.map(p => p.kind), ['wireguard', 'wireguard', 'wireguard']);
    assert.equal(created[1].native_only, undefined);
    const combined = await api.connectCombined(created[1].id);
    assert.equal(combined.mode, 'combined');
    assert.equal(combined.active_profile, created[1].id);
    assert.equal(combined.zapret_active, true);
    assert.equal(again.active_profile, before.active_profile);
    assert.equal(again.startup_vpn_profile, before.startup_vpn_profile);
    assert.equal(again.history[0].detail, 'Generated Cloudflare WARP (2) profile');
  } finally {
    await vite.close();
  }
});

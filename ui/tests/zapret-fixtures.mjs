// node ui/tests/zapret-fixtures.mjs cases.json
// Pass cases.json as the third argument to the check_winws example.
import { createOfflineSsrServer } from './offlineSsr.mjs';
import { writeFileSync } from 'node:fs';

const vite = await createOfflineSsrServer();
try {
  const { buildZapret1Config, buildZapret1Import, buildZapret2Preset } =
    await vite.ssrLoadModule('/src/pages/ZapretConfigPage.tsx');
  const cases = [];
  for (const method of ['multisplit_seqovl', 'fake_split', 'hostfakesplit', 'multidisorder']) {
    for (const fooling of ['none', 'badseq', 'ts', 'autottl']) {
      for (const fakePacket of ['tls_google', 'quic_4pda', 'quic_google', 'stun']) {
        const masks = fakePacket === 'tls_google' && fooling === 'none' ? [31, 1, 2, 4, 8, 16] : [31];
        for (const mask of masks) {
          const targets = Object.fromEntries(['youtube', 'discord', 'general', 'games', 'custom']
            .map((key, index) => [key, !!(mask & (1 << index))]));
          const opts = { method, fooling, fakePacket, targets, customDomainsRaw: 'https://test.example.org/path,example.net' };
          const cfg = buildZapret1Config(opts);
          cases.push([[method, fooling, fakePacket, mask].join(' '), cfg, buildZapret2Preset(opts), buildZapret1Import(cfg)]);
        }
      }
    }
  }
  writeFileSync(process.argv[2], JSON.stringify(cases));
} finally {
  await vite.close();
}

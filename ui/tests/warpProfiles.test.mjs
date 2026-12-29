import test from 'node:test';
import assert from 'node:assert/strict';
import { createOfflineSsrServer } from './offlineSsr.mjs';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

test('WARP generator offers all regional and LTE servers, updated DNS and no duplicate routing controls', async () => {
  const vite = await createOfflineSsrServer();
  try {
    const { WarpGeneratorModal } = await vite.ssrLoadModule('/src/components/WarpGeneratorModal.tsx');
    const modal = (lang) => renderToStaticMarkup(createElement(WarpGeneratorModal, { open: true, lang }));
    const ru = modal('ru');
    for (const label of ['Финляндия', 'Нидерланды', 'Польша', 'Латвия', 'Германия', 'Эстония', 'Россия',
      'LTE', '37.221.93.141', '2.27.169.10',
      'Свой адрес', 'FRA #1']) assert.ok(ru.includes(label), label);
    const en = modal('en');
    assert.ok(en.includes('Finland') && en.includes('Netherlands'));
    assert.ok(ru.includes('ZHub не аффилирован с llimonix') && ru.includes('@warp_generator_bot'));
    assert.ok(ru.includes('создать кабинет') && ru.includes('Создать кабинет в боте'));
    assert.ok(en.includes('ZHub is not affiliated with llimonix') && en.includes('@warp_generator_bot'));
    assert.ok(en.includes('creating an account') && en.includes('Create an account in the bot'));
    assert.ok(ru.includes('text-[var(--text-primary)]') && !ru.includes('text-amber-100'));
    assert.doesNotMatch(ru, /Раздельное туннелирование|Исключить LAN|Сервисы через WARP|HDrezka/);
    assert.doesNotMatch(en, /Split tunneling|Exclude LAN|Services via WARP/);
  } finally {
    await vite.close();
  }
});

test('WARP preview uses the selected relay without a routing override', async () => {
  const vite = await createOfflineSsrServer();
  try {
    const { api } = await vite.ssrLoadModule('/src/api.ts');
    const state = await api.generateWarpProfile('amneziawg', {server: 'lte-pl'});
    const profile = state.profiles.at(-1);
    assert.equal(profile.server, 'tel.pl.llimonix.pw');
    assert.equal(profile.port, 500);
    assert.match(profile.name, /PL LTE/);
    assert.ok(!profile.warp_routing);
    const next = await api.generateWarpProfile('wireguard', {server: 'ru'});
    assert.equal(next.profiles.at(-1).server, 'ru0.llimonix.pw');
    assert.ok(!next.profiles.at(-1).warp_routing);
  } finally {
    await vite.close();
  }
});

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

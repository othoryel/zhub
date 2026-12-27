import { test } from 'node:test';
import assert from 'node:assert/strict';
import { missingSingbox, acceptsCombined, processKey, splitRules, validProcess, isProtectedProcess, acceptState, normalizeDomainRule, validDomain } from '../src/utils/routing.ts';

test('combined mode requires a built-in sing-box profile', () => {
  for (const kind of ['vless', 'trojan', 'wireguard']) assert.equal(acceptsCombined(kind), true);
  assert.equal(acceptsCombined('amneziawg', false), true);
  assert.equal(acceptsCombined('amneziawg', true), false);
  assert.equal(acceptsCombined('amneziawg'), false);
});

test('VPN can use native AmneziaWG while combined mode still needs sing-box', () => {
  const state = {
    capabilities: { singbox_found: false, amneziawg_found: true },
    profiles: ['amneziawg', 'wireguard', 'masque'].map(kind => ({ id: kind, kind })),
  };
  assert.equal(missingSingbox(state, 'vpn', 'amneziawg'), false);
  assert.equal(missingSingbox(state, 'combined', 'amneziawg'), true);
  assert.equal(missingSingbox(state, 'vpn', 'wireguard'), true);
  assert.equal(missingSingbox(state, 'vpn', 'masque'), true);
  state.capabilities.amneziawg_found = false;
  assert.equal(missingSingbox(state, 'vpn', 'amneziawg'), true);
});

test('both defaults send only exceptions to the other route', () => {
  const rules = [{ process: 'editor', route: 'zapret' }, { process: 'chat', route: 'vpn' }];
  assert.deepEqual(splitRules(rules, 'zapret'), { exceptions: [rules[1]], main: 'Zapret', other: 'VPN' });
  assert.deepEqual(splitRules(rules, 'vpn'), { exceptions: [rules[0]], main: 'VPN', other: 'Zapret' });
});

test('process key preserves case on Linux and treats Windows paths case-insensitively', () => {
  assert.equal(processKey('app.exe', true, true), processKey('app', true, true));
  assert.equal(processKey('app.exe', true, false), processKey('app', true, false));
  assert.notEqual(processKey('Chat', true), processKey('chat', true));
  assert.equal(processKey(' C:/Games/Steam.EXE ', false), processKey('c:\\games\\steam.exe', false));
  assert.notEqual(processKey('C:/Games/Steam.exe', false), processKey('Steam.exe', false));
});

test('manual process input accepts absolute paths and rejects globs and incompatible paths', () => {
  for (const linux of [true, false]) {
    for (const s of ['', ' ', '.', '..', 'a*', 'a?', 'app/', 'some/chat', 'a\nb', 'abc'.repeat(171)]) {
      assert.equal(validProcess(s, linux), false, s);
    }
    assert.equal(validProcess('firefox', linux), true);
    assert.equal(validProcess('/opt/Очень длинное имя/Пример', linux), linux);
    assert.equal(validProcess('C:\\Program Files\\Chat.exe', linux), !linux);
    assert.equal(validProcess('C:/Games/Game.exe', linux), !linux);
  }
});

test('revision order is scoped to the current manager, only trusted events change source', () => {
  const linux = (revision, daemon_connected) => ({ platform: 'linux', revision, capabilities: { daemon_connected } });
  assert.equal(acceptState(linux(50, true), linux(2, false), true), true);
  assert.equal(acceptState(linux(20, false), linux(1, true), true), true);
  assert.equal(acceptState(linux(3, false), linux(51, true), false), false);
  assert.equal(acceptState(linux(21, true), linux(20, true), true), false);
  assert.equal(acceptState(linux(3, true), linux(4, true), false), true);
});

test('a missing sing-box blocks only the modes that need it', () => {
  const state = {
    capabilities: { singbox_found: false },
    profiles: ['amneziawg', 'wireguard'].map(kind => ({ id: kind, kind })),
    combined_rules: [], combined_default_route: 'zapret',
  };
  for (const id of ['amneziawg', 'wireguard']) assert.equal(missingSingbox(state, 'vpn', id), true);
  assert.equal(missingSingbox(state, 'combined'), true);
  assert.equal(missingSingbox(state, 'zapret'), false);
  state.domain_rules = [{domain_suffix: 'example.org', route: 'direct'}];
  assert.equal(missingSingbox(state, 'zapret'), true);
  state.domain_rules = [];
  state.combined_rules.push({ route: 'direct' });
  assert.equal(missingSingbox(state, 'zapret'), true);
  assert.equal(missingSingbox(state, 'off'), false);
  state.capabilities.singbox_found = true;
  assert.equal(missingSingbox(state, 'combined'), false);
});

test('domain rules normalize suffixes, punycode and IP literals', () => {
  assert.equal(normalizeDomainRule(' *.Example.COM. '), 'example.com');
  assert.equal(normalizeDomainRule('пример.рф'), 'xn--e1afmkfd.xn--p1ai');
  assert.equal(normalizeDomainRule('[2001:DB8::1]'), '2001:db8::1');
  assert.equal(normalizeDomainRule('192.0.2.10'), '192.0.2.10');
  assert.equal(validDomain('*.example.com'), true);
  for (const s of ['https://example.com', 'example.com/path', 'bad_host.example', 'example', '-bad.example', 'exa mple.com']) {
    assert.equal(validDomain(s), false, s);
    assert.equal(normalizeDomainRule(s), null, s);
  }
});

test('protected ZHub internal processes are detected across names, extensions and full paths', () => {
  for (const raw of [
    'zhub',
    'zhub.exe',
    'ZHUB.EXE',
    'zhub-daemon',
    'zhub-daemon.exe',
    'sing-box',
    'sing-box.exe',
    'winws',
    'winws.exe',
    'winws2.exe',
    'nfqws',
    'nfqws2',
    'C:\\Program Files\\ZHub\\zhub.exe',
    '/usr/bin/zhub-daemon',
    '/var/lib/zhub/bin/sing-box',
  ]) {
    assert.equal(isProtectedProcess(raw), true, raw);
  }
  for (const raw of ['', ' ', 'firefox.exe', 'zhub-helper.exe', '/usr/bin/firefox', 'C:\\Apps\\myzhub.exe']) {
    assert.equal(isProtectedProcess(raw), false, raw);
  }
});

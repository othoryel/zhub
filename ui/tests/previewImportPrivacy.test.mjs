import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { createOfflineSsrServer } from './offlineSsr.mjs';

const server = await createOfflineSsrServer();
after(() => server.close());
const { api } = await server.ssrLoadModule('/src/api.ts');

for (const method of ['importVpnProfiles', 'importVpnSmart']) {
  test(method + ' reports physical row numbers without echoing rejected fields', async () => {
    const marker = 'QA_PRIVATE_FIELD';
    const input = '\r\nss://example@192.0.2.1:1234\r\n\r\nprivate-field=' + marker;
    const { added, rejected } = await api[method](input, 'QA');
    assert.equal(added, 1);
    assert.equal(rejected.length, 1);
    assert.equal(rejected[0].includes(marker), false);
    assert.match(rejected[0], /\b4\b/);
  });
}

test('encrypted-link diagnostic does not echo any part of the submitted link', async () => {
  const marker = 'QA_PRIVATE_FIELD';
  const { rejected } = await api.importVpnSmart('\nhapp://crypt/' + marker, 'QA');
  assert.equal(rejected.length, 1);
  assert.equal(rejected[0].includes(marker), false);
  assert.match(rejected[0], /\b2\b/);
  assert.match(rejected[0], /encrypt/i);
});

test('preview imports all rows and matches native forgiving percent decoding for display labels', async () => {
  const cases = [
    ['valid%20%E2%98%83', 'valid \u2603'],
    ['50% off', '50% off'],
    ['A+B&C%20%FF', 'A+B&C \ufffd'],
  ];
  const before = await api.getState();
  const result = await api.importVpnSmart(cases.map(([fragment], i) =>
    'socks5://192.0.2.' + (i + 1) + ':1080#' + fragment).join('\n'), 'Synthetic');
  assert.equal(result.added, cases.length);
  assert.deepEqual(result.rejected, []);
  assert.ok(result.state.revision > before.revision);
  assert.deepEqual(result.state.profiles.slice(before.profiles.length).map(p => p.name), cases.map(([, name]) => name));
});

test('INI preview respects case, comments, AWG markers and IPv6 endpoints', async () => {
  for (const [option, kind] of [['S3', 'amneziawg'], ['I5', 'amneziawg'], ['# Jc', 'wireguard']]) {
    const text = '  [interface] # profile\r\n' + option + '=1\r\n [PEER]\r\n# Endpoint=ignored:1\r\nEndpoint=[2001:db8::1]:2408 # export';
    const result = await api.importVpnSmart(text);
    assert.equal(result.added, 1);
    const profile = result.state.profiles.at(-1);
    assert.deepEqual([profile.kind, profile.server, profile.port], [kind, '2001:db8::1', 2408]);
  }
});

test('INI preview never fabricates a profile or echoes rejected endpoint data', async () => {
  const marker = 'QA_PRIVATE_FIELD';
  for (const endpoint of [marker + '@example.test:2408', '[bad]:2408', 'host:0', 'host:65536', '']) {
    const result = await api.importVpnSmart('[Interface]\n[Peer]\nEndpoint=' + endpoint);
    assert.equal(result.added, 0);
    assert.equal(result.rejected.length, 1);
    assert.equal(result.rejected[0].includes(marker), false);
  }
});

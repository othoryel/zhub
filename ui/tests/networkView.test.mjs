import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseTarget, stageText, trafficInfo } from '../src/utils/networkView.ts';

test('route each address to exactly one checker', () => {
  for (const raw of [
    'virustotal.com',
    'пример.рф',
    'https://example.org:8443/path',
    'http://example.org',
    'example.org/page',
  ]) {
    assert.equal(parseTarget(raw)?.kind, 'site', raw);
  }
  for (const raw of [
    '1.1.1.1',
    '[2001:db8::1]:443',
    '::1',
    'example.org:443',
    'stun.discord.gg:3478',
    '8.8.8.8:53',
  ]) {
    assert.equal(parseTarget(raw)?.kind, 'endpoint', raw);
  }
  assert.equal(parseTarget('example.org:443').port, 443);
  assert.equal(parseTarget('https://example.org/p?q=1#tab').url, 'https://example.org/p?q=1');
  for (const raw of [
    'ftp://bad.org',
    'bad host',
    'user:pass@example.com',
    'example.org:99999',
    'example.org:0',
    'https://me:password@example.org',
  ])
    assert.equal(parseTarget(raw), null, raw);
});

test('missing timing is distinct from failure or an untested stage', () => {
  assert.equal(stageText({ ok: true, detail: 'Not reached' }, true), 'Без замера');
  assert.equal(stageText({ ok: false, severity: 'info', detail: 'Not reached' }, true), 'Пропущено');
  assert.equal(stageText({ ok: true, detail: '41 ms' }, true), '41 мс');
  assert.equal(stageText({ ok: true, detail: 'HTTP 302' }, true), 'HTTP 302');
});

test('subscription data hides unknown limits and clamps excess traffic', () => {
  assert.equal(trafficInfo({ total: 0 }), null);
  assert.equal(trafficInfo({}), null);
  assert.deepEqual(trafficInfo({ total: 100, upload: 15, download: 20 }), { remaining: 65, percent: 65 });
  assert.deepEqual(trafficInfo({ total: 100, upload: 110 }), { remaining: 0, percent: 0 });
});

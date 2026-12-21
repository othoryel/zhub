import { test } from 'node:test';
import assert from 'node:assert/strict';
import { customHost, endpointState, reportState, endpointLabel } from '../src/utils/siteChecks.ts';
test('custom domains discard URL paths and secrets, accept IDNs, reject invalid inputs', () => {
  assert.equal(customHost('https://YouTube.com/watch?v=abc'), 'youtube.com');
  assert.equal(customHost('*.Example.Org'), 'example.org');
  assert.equal(customHost('пример.рф'), 'xn--e1afmkfd.xn--p1ai');
  for (const raw of [
    'http://127.0.0.1/',
    'bad..test',
    'a/b',
    'a_b.org',
    'https://me:password@example.org',
    '10.0.0.0/8',
    '',
  ])
    assert.equal(customHost(raw), null, raw);
});
test('HTTP refusals are distinct from network errors and healthy endpoints', () => {
  for (const status of [401, 403, 404, 429]) assert.equal(endpointState({ status, ok: false }), 'warn');
  assert.equal(endpointState({ status: 302, ok: true }), 'ok');
  assert.equal(endpointState({ status: 302, ok: true, failure_stage: 'isp_redirect' }), 'err');
  assert.equal(endpointState({ status: 503, ok: true }), 'err');
  assert.equal(endpointState({ status: null, ok: false }), 'err');
});
test('partial service failure remains visible without marking the main URL broken', () => {
  const report = {
    verdict: 'healthy',
    related: [
      { ok: true, status: 204 },
      { ok: false, status: null },
    ],
  };
  assert.equal(reportState(report), 'warn');
  assert.equal(report.verdict, 'healthy');
  assert.equal(reportState({ verdict: 'healthy' }), 'ok');
  assert.equal(reportState({ verdict: 'broken', related: [{ ok: true }] }), 'err');
  assert.equal(endpointLabel('https://youtube.googleapis.com/', true), 'YouTube Data API');
  assert.equal(endpointLabel('https://redirector.googlevideo.com/', true), 'Видеосервер');
});

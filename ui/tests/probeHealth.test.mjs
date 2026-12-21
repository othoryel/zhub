import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  isProbeFailed, isProbeDegraded, isRedirectProbe, probeHostname, summarizeServiceProbes,
} from '../src/utils/probeHealth.ts';

const good = {ok: true, ms: 56, failure_stage: '', error: '', detail: ''};

test('probe boundary and empty state', () => {
  assert.equal(summarizeServiceProbes([]).health, 'pending');
  for (const ms of [0, 2999, 3000, 3001]) {
    const p = {...good, ms};
    assert.equal(isProbeDegraded(p), ms >= 3000);
    assert.equal(summarizeServiceProbes([p]).health, ms >= 3000 ? 'degraded' : 'ok');
  }
});

test('ISP redirect takes priority over slow failures', () => {
  const redirect = {...good, failure_stage: 'isp_redirect'};
  const slow = {...good, ok: false, ms: 9000};
  assert.ok(isProbeFailed(redirect));
  assert.equal(isProbeDegraded(slow), false);
  assert.equal(isRedirectProbe(redirect), true);
  assert.equal(isRedirectProbe(null), false);
  assert.equal(isRedirectProbe({...slow,error:'Redirect'}), true);
  assert.equal(isRedirectProbe({...slow,detail:'REDIRECT'}), true);
  const summary = summarizeServiceProbes([good, slow, redirect]);
  assert.equal(summary.health, 'fail');
  assert.equal(summary.failedCount, 2);
  assert.equal(summary.representative, redirect);
  assert.equal(summarizeServiceProbes([redirect, slow]).representative, redirect);
});

test('first UDP and throughput samples retain false and zero', () => {
  const a = {...good, udp_ok:false, throughput_kbps:0};
  const b = {...good, ms:4000, udp_ok:true, throughput_kbps:200};
  const summary = summarizeServiceProbes([a,b]);
  assert.equal(summary.udpOk,false);
  assert.equal(summary.throughputKbps,0);
  assert.equal(summary.representative,b);
  assert.equal(probeHostname('https://example.org:8080/a'), 'example.org');
  assert.equal(probeHostname('invalid url'), 'invalid url');
});

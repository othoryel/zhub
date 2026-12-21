import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { addressBytes, lookupCountry } from '../src/utils/ipCountry.ts';
test('Local country table handles both address families and skips local networks', () => {
  for (const [n, ips] of [
    [4, ['8.8.8.8', '127.0.0.1', '192.168.1.1']],
    [6, ['2001:4860:4860::8888', '::1', 'fe80::1']],
  ]) {
    const db = readFileSync(new URL('../public/country' + n + '.dat', import.meta.url));
    assert.equal(lookupCountry(addressBytes(ips[0]), db), n === 4 ? 'US' : 'CA');
    for (const ip of ips.slice(1)) assert.equal(lookupCountry(addressBytes(ip), db), '');
  }
  assert.equal(addressBytes('localhost'), null);
  assert.equal(addressBytes('999.0.0.0'), null);
});

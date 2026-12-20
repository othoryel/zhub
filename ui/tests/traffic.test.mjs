import { test } from 'node:test';
import assert from 'node:assert/strict';
import { duration, bytes, speed } from '../src/utils/traffic.ts';

test('session clock can cross midnight and never goes negative', () => {
  assert.equal(duration(90062.8), '25:01:02');
  assert.equal(duration(-1), '00:00:00');
});
test('interface counters use binary units and actual elapsed time', () => {
  assert.equal(bytes(1536, true), '1,5 КиБ');
  assert.equal(bytes(2 ** 30, false), '1.0 GiB');
  assert.equal(speed(3000, 1000, 2000), 1000);
  assert.equal(speed(0, 5000, 1000), null);
  assert.equal(speed(5000, 5000, 0), null);
});

import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { createOfflineSsrServer } from './offlineSsr.mjs';

const vite = await createOfflineSsrServer();
after(() => vite.close());

const fields = Object.freeze({
  name: 'Local QA', privateKey: 'synthetic-private', publicKey: 'synthetic-public',
  endpoint: '192.0.2.1:51820', address: '192.0.2.3/32',
  allowedIps: '192.0.2.0/24', dns: '', mtu: '', presharedKey: '', keepalive: '',
});
const studio = () => vite.ssrLoadModule('/src/utils/profileStudio.ts');

test('local WireGuard builder preserves explicit partial routes and omits unset optional fields', async () => {
  const { buildLocalWireGuardConfig } = await studio();
  const result = buildLocalWireGuardConfig(fields);
  assert.match(result, /AllowedIPs = 192\.0\.2\.0\/24/);
  assert.doesNotMatch(result, /0\.0\.0\.0\/0|::\/0|DNS =|MTU =|PresharedKey =|PersistentKeepalive =/);
  const optional = buildLocalWireGuardConfig({ ...fields, dns:'192.0.2.53', mtu:'1380', keepalive:'off', presharedKey:'synthetic-psk' });
  assert.match(optional, /DNS = 192\.0\.2\.53/);
  assert.match(optional, /MTU = 1380/);
  assert.match(optional, /PersistentKeepalive = off/);
  assert.match(optional, /PresharedKey = synthetic-psk/);
});

test('local builder cannot inject fields or default omitted route policy', async () => {
  const { buildLocalWireGuardConfig } = await studio();
  for (const [field, value] of [
    ['allowedIps',''], ['address',' '], ['privateKey','synthetic\nPostUp = PRIVATE_MARKER'],
    ['endpoint','192.0.2.1:51820#PRIVATE_MARKER'], ['dns','\nPRIVATE_MARKER'],
    ['publicKey','synthetic\0PRIVATE_MARKER'], ['mtu','1380\rPRIVATE_MARKER']
  ]) {
    assert.throws(() => buildLocalWireGuardConfig({ ...fields, [field]:value }), error => !String(error).includes('PRIVATE_MARKER'));
  }
});

test('browser with no desktop validation refuses to pretend a local configuration is validated', async () => {
  const { api } = await vite.ssrLoadModule('/src/api.ts');
  assert.equal(typeof api.previewLocalVpnProfile, 'function');
  await assert.rejects(api.previewLocalVpnProfile('PRIVATE_MARKER'), error => !String(error).includes('PRIVATE_MARKER'));
});

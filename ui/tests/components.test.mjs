import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as routing from '../src/utils/routing.ts';

for (const [kind, flag, product] of [
  ['OpenVPN','openvpn_found','OpenVPN'],
  ['wireguard','singbox_found','sing-box'],
  ['vless','singbox_found','sing-box'],
]) {
  test('missing component for ' + kind, () => {
    const caps = {openvpn_found:true, amneziawg_found:true, singbox_found:true};
    assert.equal(routing.missingComponent(kind,{...caps, [flag]:false}), product);
    assert.equal(routing.missingComponent(kind,caps), null);
  });
}

test('missing component for amneziawg requires sing-box only when native is missing', () => {
  assert.equal(routing.missingComponent('amneziawg', {openvpn_found:true, amneziawg_found:false, singbox_found:false}), 'sing-box');
  assert.equal(routing.missingComponent('amneziawg', {openvpn_found:true, amneziawg_found:false, singbox_found:true}), null);
  assert.equal(routing.missingComponent('amneziawg', {openvpn_found:true, amneziawg_found:true, singbox_found:false}), null);
});

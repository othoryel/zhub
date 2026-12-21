import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as routing from '../src/utils/routing.ts';

for (const [kind, flag, product] of [
  ['OpenVPN','openvpn_found','OpenVPN'],
  ['amneziawg','amneziawg_found','AmneziaWG'],
  ['wireguard','singbox_found','sing-box'],
  ['vless','singbox_found','sing-box'],
]) {
  test('missing component for ' + kind, () => {
    const caps = {openvpn_found:true, amneziawg_found:true, singbox_found:true};
    assert.equal(routing.missingComponent(kind,{...caps, [flag]:false}), product);
    assert.equal(routing.missingComponent(kind,caps), null);
  });
}

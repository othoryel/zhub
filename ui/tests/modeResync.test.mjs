import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { createOfflineSsrServer } from './offlineSsr.mjs';

let vite, api, store, sample;
before(async () => {
  vite = await createOfflineSsrServer();
  ({ api } = await vite.ssrLoadModule('/src/api.ts'));
  sample = await api.getState();
  ({ useZhubStore: store } = await vite.ssrLoadModule('/src/store.ts'));
});
after(async () => { await vite?.close(); });
const turn = () => new Promise(resolve => setImmediate(resolve));

async function fixture(method, start, testCase) {
  const priorWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
  const originals = { mutate: api[method], read: api.getState };
  const initial = { ...sample, platform: 'windows', mode: start, revision: 10,
    capabilities: { ...sample.capabilities, singbox_found: true } };
  const calls = { mutations: 0, reads: 0 };
  const reply = Promise.withResolvers();
  Object.assign(globalThis, { window: { setTimeout: () => 1, clearTimeout() {} } });
  store.setState({ state: initial, lang: 'en', toast: null, error: null });
  api[method] = async () => { calls.mutations++; throw new Error('original action error'); };
  api.getState = () => { calls.reads++; return reply.promise; };
  try { await testCase(initial, calls, reply); }
  finally {
    reply.resolve(initial);
    await turn();
    api[method] = originals.mutate;
    api.getState = originals.read;
    if (priorWindow) Object.defineProperty(globalThis, 'window', priorWindow); else delete globalThis.window;
  }
}
for (const [method, arg, start, committed] of [
  ['connectVpn', 'local-fixture', 'off', 'vpn'],
  ['connectCombined', 'local-fixture', 'zapret', 'combined'],
  ['setMode', 'off', 'vpn', 'off'],
]) {
  test(method + ' reconciles once if the backend committed before reporting an error', () =>
    fixture(method, start, async (old, calls, reply) => {
      const action = store.getState()[method](arg);
      await turn();
      assert.equal(store.getState().toast.kind, 'error');
      assert.match(store.getState().toast.text, /original action error/);
      assert.deepEqual(calls, { mutations: 1, reads: 1 });
      reply.resolve({ ...old, mode: committed, revision: 11 });
      await action; await turn();
      assert.equal(store.getState().state.mode, committed);
      assert.match(store.getState().toast.text, /original action error/);
    }));
  test(method + ' does not infer a state change from an early refusal', () =>
    fixture(method, start, async (old, calls, reply) => {
      const action = store.getState()[method](arg);
      await turn();
      reply.resolve({ ...old, revision: old.revision + 1 });
      await action; await turn();
      assert.equal(store.getState().state.mode, start);
      assert.match(store.getState().toast.text, /original action error/);
      assert.deepEqual(calls, { mutations: 1, reads: 1 });
    }));
  test(method + ' leaves the last known state alone when both action and refresh fail', () =>
    fixture(method, start, async (old, calls, reply) => {
      const action = store.getState()[method](arg);
      await turn();
      assert.deepEqual(calls, { mutations: 1, reads: 1 });
      reply.reject(new Error('unavailable status'));
      await action; await turn();
      assert.equal(store.getState().state, old);
      assert.match(store.getState().toast.text, /original action error/);
    }));
}
test('a failed combined switch returns before resync and keeps a newer mode event', () =>
  fixture('connectCombined', 'zapret', async (old, calls, reply) => {
    let result;
    store.getState().connectCombined('local-fixture').then(value => { result = value; });
    await turn();
    assert.equal(result, false);
    assert.deepEqual(calls, { mutations: 1, reads: 1 });
    const newState = { ...old, mode: 'off', revision: 12 };
    store.getState().applyState(newState, true);
    reply.resolve({ ...old, mode: 'combined', revision: 11 });
    await turn();
    assert.equal(store.getState().state, newState);
    assert.match(store.getState().toast.text, /original action error/);
  }));

test('a late read after an unconfirmed stop does not block the UI or undo a newer state event', () =>
  fixture('setMode', 'vpn', async (old, calls, reply) => {
    let settled = false;
    store.getState().setMode('off').then(() => { settled = true; });
    await turn();
    assert.equal(settled, true);
    assert.deepEqual(calls, { mutations: 1, reads: 1 });
    const newState = { ...old, mode: 'combined', revision: 20 };
    store.getState().applyState(newState, true);
    reply.resolve({ ...old, mode: 'off', revision: 11 });
    await turn();
    assert.equal(store.getState().state, newState);
  }));

for (const dead of ['sing-box', 'Zapret']) {
  test('combined exit toast names the backend: ' + dead, () =>
    fixture('connectCombined','combined',async old => {
      const row = { detail: 'Combined mode stopped: ' + dead + ' exited', event:'mode', ok:false, when: Date.now() };
      store.getState().applyState({ ...old, mode:'off', revision: old.revision+1,
        ui_prefs:{ ...old.ui_prefs, language:'en' }, history:[row] },true);
      const toast=store.getState().toast;
      assert.equal(toast.kind,'error');
      assert.ok(toast.text.includes(dead + ' exited'), 'name the actual failed child, not a generic exit');
    }));
}
test('combined exit toast does not repeat unexpected diagnostic text', () =>
  fixture('connectCombined','combined',async old => {
    const row={ detail:'Combined mode stopped: sensitive-example exited', event:'mode', ok:false, when:Date.now() };
    store.getState().applyState({ ...old, mode:'off', revision:old.revision+1,
      ui_prefs:{...old.ui_prefs,language:'en'}, history:[row] },true);
    assert.ok(!store.getState().toast.text.includes('sensitive-example'));
  }));

test('VPN restore toast never prints arbitrary imported history', () =>
  fixture('connectCombined','combined',async old => {
    const row={ detail:'VPN exited, private-fixture-not-a-diagnostic',event:'mode',ok:false,when:Date.now() };
    store.getState().applyState({ ...old, mode:'off',revision:old.revision+1,history:[row],
      ui_prefs:{...old.ui_prefs,language:'en'} },true);
    assert.ok(!store.getState().toast?.text?.includes('private-fixture-not-a-diagnostic'));
  }));


// Delayed successful commands must never overwrite a later authoritative
// connection status or notification. Every API response below is synthetic.
for (const [method, arg, initial, requested, newerMode] of [
  ['connectCombined', 'local-fixture', 'off', 'combined', 'off'],
  ['connectVpn', 'local-fixture', 'off', 'vpn', 'off'],
  ['setMode', 'off', 'vpn', 'off', 'vpn'],
]) {
  test(method + ' ignores an obsolete success confirmation', () =>
    fixture(method, initial, async old => {
      const delayed = Promise.withResolvers();
      api[method] = () => delayed.promise;
      const task = store.getState()[method](arg);
      const newer = { ...old, mode: newerMode, revision: 14, active_profile: newerMode === 'off' ? null : 'previous-fixture' };
      store.getState().applyState(newer, true);
      delayed.resolve({ ...old, mode: requested, revision: 11,
        active_profile: requested === 'off' ? null : 'local-fixture' });
      const result = await task;
      assert.deepEqual(store.getState().state, newer);
      assert.notEqual(store.getState().toast?.kind, 'ok');
      if (method === 'connectCombined') assert.equal(result, false);
    }));
}

test('older failure preserves latest request confirmation', () =>
  fixture('connectCombined', 'off', async (old, calls, reply) => {
    const previousConnectVpn = api.connectVpn;
    const delayed = Promise.withResolvers();
    api.connectCombined = () => delayed.promise;
    api.connectVpn = async () => ({ ...old, active_profile:'local-fixture', mode:'vpn', revision:12 });
    try {
      const older = store.getState().connectCombined('local-fixture');
      await store.getState().connectVpn('local-fixture');
      const confirmation = store.getState().toast;
      assert.equal(confirmation.kind,'ok');
      delayed.reject(new Error('superseded fixture failure'));
      assert.equal(await older,false);
      reply.resolve({ ...old, active_profile:'local-fixture', mode:'vpn', revision:12 });
      await turn();
      assert.equal(calls.reads,1);
      assert.deepEqual(store.getState().toast,confirmation);
      assert.equal(store.getState().state.mode,'vpn');
    } finally { api.connectVpn = previousConnectVpn; }
  }));

test('older success preserves a newer genuine error', () =>
  fixture('connectCombined', 'off', async (old,calls,reply) => {
    const previousConnectVpn = api.connectVpn;
    const delayed = Promise.withResolvers();
    api.connectCombined = () => delayed.promise;
    api.connectVpn = async () => { throw new Error('latest fixture failure'); };
    try {
      const older = store.getState().connectCombined('local-fixture');
      await store.getState().connectVpn('local-fixture');
      reply.resolve({ ...old, mode:'off', revision:14, active_profile:null });
      await turn();
      const newerError = store.getState().toast;
      assert.equal(newerError.kind,'error');
      assert.match(newerError.text,/latest fixture failure/);
      delayed.resolve({ ...old, mode:'combined', revision:11, active_profile:'local-fixture' });
      assert.equal(await older,false);
      assert.deepEqual(store.getState().toast,newerError);
      assert.equal(store.getState().state.mode,'off');
      assert.equal(calls.reads,1);
    } finally { api.connectVpn = previousConnectVpn; }
  }));

for (const [language, message] of [
  ['en', /not confirmed/i],
  ['ru', /не подтвержд[её]н/i],
]) {
  test('reply with unconfirmed mode does not promise a successful combined start (' + language + ')', () =>
    fixture('connectCombined','off', async old => {
      api.connectCombined = async () => ({ ...old, mode:'off', revision:11,
        ui_prefs:{ ...old.ui_prefs, language } });
      assert.equal(await store.getState().connectCombined('local-fixture'),false);
      assert.equal(store.getState().state.mode,'off');
      assert.equal(store.getState().toast.kind,'error');
      assert.match(store.getState().toast.text,message);
    }));

  test('reply naming another active profile cannot confirm the selected one (' + language + ')', () =>
    fixture('connectVpn','off', async old => {
      api.connectVpn = async () => ({ ...old, mode:'vpn', active_profile:'other-fixture', revision:11,
        ui_prefs:{ ...old.ui_prefs, language } });
      await store.getState().connectVpn('local-fixture');
      assert.equal(store.getState().state.active_profile,'other-fixture');
      assert.equal(store.getState().toast.kind,'error');
      assert.match(store.getState().toast.text,message);
    }));
}

test('applyState synchronizes combinedChoice when VPN-only mode activates and keeps it after disconnect', async () => {
  const old = { ...await api.getState(), mode:'off', active_profile:null, revision:50 };
  store.setState({ state: old, combinedChoice: 'stale-profile', homeTab: 'vpn' });
  store.getState().applyState({ ...old, mode:'vpn', active_profile:'polyandia-fixture', revision:51 });
  assert.equal(store.getState().combinedChoice, 'polyandia-fixture');
  store.getState().applyState({ ...old, mode:'off', active_profile:null, revision:52 });
  assert.equal(store.getState().combinedChoice, 'polyandia-fixture');
});

test('Linux daemon_connected mismatch rejects non-event applyState without overwriting combinedChoice', async () => {
  const base = await api.getState();
  const linuxDaemon = {
    ...base,
    platform: 'linux',
    mode: 'vpn',
    active_profile: 'daemon-vpn',
    revision: 10,
    capabilities: { ...base.capabilities, daemon_connected: true },
  };
  store.setState({ state: linuxDaemon, combinedChoice: 'daemon-vpn', homeTab: 'vpn' });
  // A non-event local fallback with daemon_connected=false must be rejected on Linux.
  store.getState().applyState({
    ...linuxDaemon,
    mode: 'vpn',
    active_profile: 'stale-local-vpn',
    revision: 99,
    capabilities: { ...base.capabilities, daemon_connected: false },
  }, false);
  assert.equal(store.getState().state.active_profile, 'daemon-vpn');
  assert.equal(store.getState().combinedChoice, 'daemon-vpn');
});

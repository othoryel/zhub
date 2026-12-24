import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { createOfflineSsrServer } from './offlineSsr.mjs';

let vite, subscribeEvents, api, store, sample;
before(async () => {
  vite = await createOfflineSsrServer();
  ({ subscribeEvents, api } = await vite.ssrLoadModule('/src/api.ts'));
  sample = await api.getState();
  ({ useZhubStore: store } = await vite.ssrLoadModule('/src/store.ts'));
});
after(async () => { await vite?.close(); });

async function nativeFixture(failAt, check) {
  const priorWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
  const priorTauri = Object.getOwnPropertyDescriptor(globalThis, 'isTauri');
  const live = new Map(), removed = [], callbacks = new Map();
  let seq = 0, calls = 0;
  Object.assign(globalThis, {
    isTauri: true,
    window: {
      __TAURI_EVENT_PLUGIN_INTERNALS__: { unregisterListener() {} },
      __TAURI_INTERNALS__: {
        transformCallback(fn) { const id = ++seq; callbacks.set(id, fn); return id; },
        async invoke(cmd, args) {
          if (cmd === 'plugin:event|listen') {
            if (++calls === failAt) throw new Error('registration fixture');
            live.set(calls, { event: args.event, callback: args.handler });
            return calls;
          }
          if (cmd === 'plugin:event|unlisten') {
            removed.push(args.eventId);
            live.delete(args.eventId);
            return;
          }
          throw new Error('unexpected IPC command: ' + cmd);
        },
      },
    },
  });
  try {
    await check(live, removed, (event, payload) => {
      for (const handle of live.values()) {
        if (handle.event === event) callbacks.get(handle.callback)({ payload });
      }
    });
  } finally {
    if (priorWindow) Object.defineProperty(globalThis, 'window', priorWindow); else delete globalThis.window;
    if (priorTauri) Object.defineProperty(globalThis, 'isTauri', priorTauri); else delete globalThis.isTauri;
  }
}
const handlers = { onState() {}, onScan() {}, onDownload() {} };
for (const failAt of [1, 2, 3, 4]) {
  test('failure registering app event ' + failAt + ' rolls back earlier listeners and preserves the error', () =>
    nativeFixture(failAt, async (live, removed) => {
      await assert.rejects(subscribeEvents(handlers), /registration fixture/);
      assert.equal(live.size, 0);
      assert.equal(removed.length, failAt - 1);
    }));
}
test('cleanup after a successful mount is idempotent; another mount starts clean', () =>
  nativeFixture(0, async (live, removed) => {
    for (let mount = 1; mount <= 2; mount++) {
      const cleanup = await subscribeEvents(handlers);
      assert.equal(live.size, 4);
      cleanup();
      cleanup();
      assert.equal(live.size, 0);
      assert.equal(removed.length, 4 * mount);
    }
  }));

// Model an unresponsive IPC read without a timer, network or real Tauri process.
function heldStateRead() {
  const started = Promise.withResolvers();
  const reply = Promise.withResolvers();
  return { started: started.promise, reply, read: () => { started.resolve(); return reply.promise; } };
}
const turn = () => new Promise(resolve => setImmediate(resolve));

test('unmount releases active listeners immediately while get_state is still pending', () =>
  nativeFixture(0, async (live) => {
    const saved = api.getState;
    const pending = heldStateRead();
    api.getState = pending.read;
    store.setState({ state: null, error: null, loading: false });
    const dispose = store.getState().init();
    try {
      await pending.started;
      assert.equal(live.size, 4);
      assert.equal(typeof dispose, 'function', 'startup must hand ownership to the mounted view immediately');
      dispose();
      dispose();
      assert.equal(live.size, 0, 'must not depend on a hung IPC call to release event handlers');
      pending.reply.resolve(sample);
      await turn();
      assert.equal(store.getState().state, null, 'a late reply cannot mutate a disposed view');
    } finally {
      pending.reply.resolve(sample);
      (await dispose)();
      api.getState = saved;
    }
  }));

test('late error from a disposed startup must not overwrite a successful remount', () =>
  nativeFixture(0, async (live) => {
    const saved = api.getState, first = heldStateRead(), second = heldStateRead();
    const reads = [first, second];
    api.getState = () => reads.shift().read();
    store.setState({ state: null, error: null, loading: false });
    const disposeFirst = store.getState().init();
    let disposeSecond;
    try {
      await first.started;
      assert.equal(typeof disposeFirst, 'function');
      disposeFirst();
      disposeSecond = store.getState().init();
      await second.started;
      second.reply.resolve(sample);
      await turn();
      assert.ok(store.getState().state);
      first.reply.reject(new Error('late obsolete IPC error'));
      await turn();
      assert.equal(store.getState().error, null);
      assert.equal(store.getState().loading, false);
      assert.equal(live.size, 4);
    } finally {
      first.reply.resolve(sample);
      second.reply.resolve(sample);
      (await disposeFirst)();
      if (disposeSecond) (await disposeSecond)();
      api.getState = saved;
    }
  }));

test('late progress from an older run cannot undo a newer result or its ratings', () =>
  nativeFixture(0, async (_live, _removed, emit) => {
    const saved = api.getState;
    api.getState = async () => sample;
    store.setState({ state: null, error: null, loading: false });
    const dispose = store.getState().init();
    try {
      await turn();
      const latest = structuredClone(sample);
      latest.revision += 50;
      latest.scan = { ...latest.scan, started_at: 200, finished_at: 204, running: false, done: 7, total: 7, entries: [] };
      latest.ratings.fixture = { ok: 7, total: 7, score: 99, avg_ms: 1, tested_at: 204 };
      emit('state-changed', latest);
      const older = { ...latest.scan, started_at: 100, finished_at: null, running: true, done: 1,
        entries: [{ strategy_id: 'fixture', status: 'passed', total: 7, ok: 1, score: 1, avg_ms: 50 }] };
      emit('scan-progress', older);
      assert.equal(store.getState().state.scan, latest.scan);
      assert.equal(store.getState().state.ratings.fixture.score, 99);

      // Seconds are not unique IDs: do not veto a different run just because its timestamp is equal.
      emit('scan-progress', { ...older, started_at: 200 });
      assert.equal(store.getState().state.scan.done, 1);
      const fresh = { ...latest, revision: latest.revision + 1, scan: { ...latest.scan, started_at: 90 } };
      emit('state-changed', fresh);
      assert.equal(store.getState().state.scan.started_at, 90, 'the event filter must not strip an authoritative snapshot');
      emit('scan-progress', { ...older, started_at: null });
      assert.equal(store.getState().state.scan.started_at, null, 'legacy events without a timestamp remain usable');
    } finally { dispose(); api.getState = saved; }
  }));

test('an earlier completion timer cannot dismiss a newer completion notice', () =>
  nativeFixture(0, async (_live, _removed, emit) => {
    const saved = api.getState, timers = [];
    api.getState = async () => sample;
    window.setTimeout = cb => (timers.push(cb), timers.length);
    store.setState({ state: null, error: null, loading: false, downloadProgress: null });
    const dispose = store.getState().init();
    try {
      await turn();
      const first = { stage: 'done', message: 'A' }, second = { stage: 'done', message: 'B' };
      emit('download-progress', first); emit('download-progress', second);
      assert.equal(timers.length, 2);
      timers[0]();
      assert.equal(store.getState().downloadProgress, second);
      timers[1]();
      assert.equal(store.getState().downloadProgress, null);
    } finally { dispose(); api.getState = saved; }
  }));

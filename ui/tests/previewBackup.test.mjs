import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createOfflineSsrServer } from './offlineSsr.mjs';

const vite = await createOfflineSsrServer();
after(() => vite.close());
const { api } = await vite.ssrLoadModule('/src/api.ts');
const sample = await api.getState();
const store = (await vite.ssrLoadModule('/src/store.ts')).useZhubStore;
const { SettingsPage, BackupRestoreNotice } = await vite.ssrLoadModule('/src/pages/SettingsPage.tsx');

test('browser preview never claims to export or restore a real backup', async () => {
  const before = (await api.getState()).revision;
  await assert.rejects(api.exportEncryptedBackup('synthetic-only'), /desktop app/i);
  await assert.rejects(api.importEncryptedBackup('synthetic-only','synthetic-only'), /desktop app/i);
  assert.equal((await api.getState()).revision,before);
});

for (const [lang, message] of [
  ['en', 'Create and restore backups in the ZHub desktop app.'],
  ['ru', '\u0421\u043e\u0437\u0434\u0430\u0432\u0430\u0442\u044c \u0438 \u0432\u043e\u0441\u0441\u0442\u0430\u043d\u0430\u0432\u043b\u0438\u0432\u0430\u0442\u044c \u0440\u0435\u0437\u0435\u0440\u0432\u043d\u044b\u0435 \u043a\u043e\u043f\u0438\u0438 \u043c\u043e\u0436\u043d\u043e \u0432 \u043f\u0440\u0438\u043b\u043e\u0436\u0435\u043d\u0438\u0438 ZHub.'],
]) {
  test(lang + ' preview explains why the backup controls are unavailable', () => {
    Object.assign(store.getInitialState(), {state: sample, lang, loading: false, settingsTab:'backup'});
    const html = renderToStaticMarkup(createElement(SettingsPage));
    assert.ok(html.includes(message));
    assert.ok(!html.includes('id="backup-password"'), 'do not ask the visitor for a password');
    assert.ok(!html.includes('accept=".zhub,.txt"'), 'never ask for a personal file in preview');
  });
}

for (const [ru, note, empty] of [[false, 'replaces your current list', 'An empty list'], [true, 'полностью заменит текущий', 'Пустой список']]) {
  test((ru ? 'ru' : 'en') + ' backup restore warning stays visible alongside a file error', () => {
    const html = renderToStaticMarkup(createElement(BackupRestoreNotice, {ru, error:'Synthetic file error'}));
    assert.ok(html.includes('id="backup-restore-warning"') && html.includes(note) && html.includes(empty));
    assert.ok(html.includes('role="alert"') && html.includes('Synthetic file error'));
  });
}

test('native Settings and both native command contracts remain available', async () => {
  const savedFlag = globalThis.isTauri;
  const savedWindow = globalThis.window;
  const calls = [];
  try {
    globalThis.isTauri = true;
    globalThis.window = { __TAURI_INTERNALS__: { invoke: async (method, args) => {
      calls.push([method, args]);
      return method === 'export_encrypted_backup' ? 'synthetic-result' : sample;
    } } };
    Object.assign(store.getInitialState(), {state:sample, lang:'en', loading:false, settingsTab:'backup'});
    const html = renderToStaticMarkup(createElement(SettingsPage));
    assert.ok(html.includes('id="backup-password"'));
    assert.equal(await api.exportEncryptedBackup('synthetic-only'),'synthetic-result');
    assert.equal(await api.importEncryptedBackup('synthetic-blob','synthetic-only'),sample);
    assert.deepEqual(calls, [
      ['export_encrypted_backup',{passphrase:'synthetic-only'}],
      ['import_encrypted_backup',{base64_blob:'synthetic-blob',passphrase:'synthetic-only'}],
    ]);
  } finally {
    if (savedFlag === undefined) delete globalThis.isTauri; else globalThis.isTauri = savedFlag;
    if (savedWindow === undefined) delete globalThis.window; else globalThis.window = savedWindow;
  }
});

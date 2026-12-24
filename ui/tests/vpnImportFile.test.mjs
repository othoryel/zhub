import test from 'node:test';
import assert from 'node:assert/strict';
import { readVpnImportFile } from '../src/utils/vpnImportFile.ts';

const sample = '# Профиль 🌐\r\n[Interface]\r\nAddress = 192.0.2.1/32\r\n';

function config(bytes) {
  return new File([bytes], 'Сеть 1.conf');
}

for (const [encoding, bytes] of [
  ['UTF-8', Buffer.from(sample)],
  ['UTF-8 BOM', Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(sample)])],
  ['UTF-16LE BOM', Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(sample, 'utf16le')])],
  ['UTF-16BE BOM', Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(sample, 'utf16le').swap16()])],
]) {
  test('file import preserves config text and line endings: ' + encoding, async () => {
    assert.equal(await readVpnImportFile(config(bytes)), sample);
  });
}

test('reads text from content, not the extension or path', async () => {
  assert.equal(await readVpnImportFile(new File([sample], 'профиль #1.bin')), sample);
});

test('rejects empty or whitespace-only files instead of silently clearing the editor', async () => {
  for (const body of ['', ' \r\n\t']) {
    await assert.rejects(readVpnImportFile(config(body)), { message: 'empty' });
  }
});

test('rejects malformed explicitly marked UTF-8 rather than corrupting a path', async () => {
  const bytes = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('auth-user-pass profiles/'),
    Buffer.from([0xff]), Buffer.from('.txt')]);
  await assert.rejects(readVpnImportFile(config(bytes)), { message: 'encoding' });
});

test('retains the UTF-8 fallback for legacy comments without a BOM', async () => {
  const body = Buffer.concat([Buffer.from('# '), Buffer.from([0xff]), Buffer.from('\r\n[Interface]')]);
  assert.equal(await readVpnImportFile(config(body)), '# \uFFFD\r\n[Interface]');
});

test('reports binary or malformed UTF-16 input instead of importing replacement characters', async () => {
  for (const bytes of [[0x01, 0x00, 0x7f], [0xff, 0xfe, 0x61]]) {
    await assert.rejects(readVpnImportFile(config(Uint8Array.from(bytes))), { message: 'encoding' });
  }
});

test('rejects oversized file before reading any bytes', async () => {
  let read = false;
  const tooLarge = { size: 16 * 1024 * 1024 + 1, arrayBuffer() { read = true; throw Error(); } };
  await assert.rejects(readVpnImportFile(tooLarge), { message: 'size' });
  assert.equal(read, false);
});

test('VPN file picker allows content-matched files such as .vpn and extensionless profiles', async () => {
  const { createOfflineSsrServer } = await import('./offlineSsr.mjs');
  const { createElement } = await import('react');
  const { renderToStaticMarkup } = await import('react-dom/server');
  const vite = await createOfflineSsrServer();
  try {
    const { api } = await vite.ssrLoadModule('/src/api.ts');
    const { useZhubStore } = await vite.ssrLoadModule('/src/store.ts');
    Object.assign(useZhubStore.getInitialState(), { state: await api.getState(), loading: false, lang: 'en' });
    const { VpnPage } = await vite.ssrLoadModule('/src/pages/VpnPage.tsx');
    const markup = renderToStaticMarkup(createElement(VpnPage));
    const input = markup.match(/<input\b[^>]*type="file"[^>]*>/)?.[0];
    assert.ok(input, 'file picker absent');
    assert.doesNotMatch(input, /\bhidden\b/, 'the file input must receive the user gesture directly');
    assert.match(markup, /<label[^>]*vpn-file-picker[^>]*>[^]*?From file[^]*?<input[^>]*type="file"[^>]*><\/label>/);
    assert.doesNotMatch(input, /\baccept=/, 'configured extension filter hides supported content');
  } finally {
    await vite.close();
  }
});

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { LANGUAGES, resolveLang, t } from '../src/i18n.ts';

test('settings offer exactly Russian and English', () => {
  assert.deepEqual(LANGUAGES.map(({code}) => code), ['ru', 'en']);
  assert.equal(t(resolveLang('en'), 'nav.home'), 'Home');
  assert.equal(t(resolveLang('ru'), 'nav.home'), 'Главная');
});

test('legacy preferences never fall back to the system language', () => {
  for (const old of ['auto', 'uk', 'es', 'de', '', 'invalid']) {
    assert.equal(resolveLang(old), 'ru');
  }
  assert.equal(resolveLang(' EN '), 'en');
});

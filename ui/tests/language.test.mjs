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

import {
  formatCountdown, formatInterval, formatRelativeTime, formatHistoryDetail,
  formatHistoryEvent, formatDiagnosticLabel
} from '../src/i18n.ts';

test('time labels use the selected language across unit boundaries', (ctx) => {
  const now = 1800000000;
  ctx.mock.method(Date, 'now', () => now * 1000);
  for (const lang of ['ru', 'en']) {
    assert.equal(formatInterval(lang, -5), '1 ' + t(lang, 'time.minShort'));
    assert.equal(formatInterval(lang, 60), '1 ' + t(lang, 'time.hourShort'));
    assert.match(formatInterval(lang, 121), /^2 .*1 /);
    assert.equal(formatCountdown(lang, null), '—');
    assert.equal(formatCountdown(lang, now - 1), t(lang, 'time.now'));
    assert.equal(formatRelativeTime(lang, null), t(lang, 'common.never'));
    assert.equal(formatRelativeTime(lang, now), t(lang, 'time.now'));
    for (const delta of [15, 61, 3660, 90000]) {
      assert.match(formatRelativeTime(lang, now - delta), /[0-9]/);
      assert.match(formatCountdown(lang, now + delta), /[0-9]/);
    }
  }
});

test('labels, interpolation, and fallback text survive unknown inputs', () => {
  assert.equal(t('ru', 'missing {n} {extra}', {n: 0}), 'missing 0 {extra}');
  assert.equal(formatHistoryEvent('ru',''), '');
  assert.equal(formatHistoryEvent('en','SOME_EVENT'), 'Some event');
  assert.ok(formatHistoryEvent('ru','vpn'));
  assert.equal(formatDiagnosticLabel('en', 'missing', 'original'), 'original');
  assert.notEqual(formatDiagnosticLabel('ru','admin_rights','original','linux'), 'original');
  assert.equal(formatHistoryDetail('ru','mode','unknown'), 'unknown');
  assert.equal(formatHistoryDetail('ru','mode',''), '');
});

test('Russian history covers startup, recovery, VPN, routing, game and strategy events', () => {
  for (const message of [
    'VPN exited, Zapret restored without VPN', 'VPN exited, failed to restore Zapret',
    'Backup restored, skipped 2 Zapret + VPN paths for another operating system',
    'Combined mode active (Lab)', 'Combined mode stopped: sing-box exited', 'Saved 3 combined routing rules',
    'Start failed, previous mode restored', 'Start failed, protection off', 'Protection turned off',
    'Zapret started (zapret1, strategy: A)', 'Zapret started (zapret2, strategy: A)',
    'Zapret started (strategy: A)', 'VPN mode active (Lab)', 'Enabled Zapret mode', 'Switched mode to vpn',
    'Checked 3 services (2 reachable)', 'Checked 3 services (2/3 reachable)', '2/3 services reachable (81 ms avg)',
    'Applied strategy A (score 90, 2/3)', 'Applied strategy A (forced)', 'Applied strategy A',
    'Switched to A (score 88)', 'Selected strategy A after testing 3 candidates', 'Selected A (score 90)',
    'Failover aborted: control endpoints unreachable', 'Scan finished (5 tested, no better strategy found)',
    'Scan cancelled', 'Failover stopped: reason', 'Restored previous strategy: A', 'Reverted to A',
    'Saved and applied Zapret configuration', 'Saved Zapret config', 'Saved custom strategy: X',
    'Created custom strategy "X"', 'Imported custom strategy: X', 'Deleted custom strategy: X',
    'Game settings updated (Test)', 'Updated Flowseal IPSet (42)', 'Applied game fix: X', 'Disabled game fix: X',
    'Added custom game IP (bypass): 192.0.2.3', 'Removed custom game IP (exclude): 192.0.2.3',
    'Applied game scenario: X', 'Switched DPI engine to zapret2', 'Installed official Zapret 2 (v2)',
    'Installed official Zapret (v1)', 'Zapret 2 install failed: network', 'Saved 4 app routing rules',
    'Saved 2 routing rules (default: direct)', 'Imported 3 VPN profile(s) (2 rejected)', 'Imported 2 VPN profiles',
    'Connected VPN profile: X', 'Deleted VPN profile: X', 'Restored settings from encrypted backup',
    'Autostart enabled', 'Autostart disabled', 'DC1 TLS handshake timeout',
  ]) {
    assert.equal(formatHistoryDetail('en', 'mode', message), message);
    const localized = formatHistoryDetail('ru', 'mode', message);
    assert.match(localized, /[а-яё]/i, message);
    assert.doesNotMatch(localized, /undefined/);
  }
});
